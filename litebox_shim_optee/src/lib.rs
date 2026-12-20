// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A shim that provides an OP-TEE-compatible ABI via LiteBox

#![cfg(target_arch = "x86_64")]
#![no_std]

extern crate alloc;

use crate::syscalls::pta::PseudoTa;
use aes::{Aes128, Aes192, Aes256};
use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use core::{
    cell::{Cell, RefCell},
    ops::Deref,
};
use ctr::Ctr128BE;
use hashbrown::{HashMap, HashSet};
use litebox::{
    LiteBox,
    event::wait::WaitState,
    platform::{RawConstPointer as _, RawMutPointer as _},
    shim::ContinueOperation,
    utils::TruncateExt,
};
use litebox_broker_protocol::key::{KeyScope, ProgramId};
use litebox_common_linux::{MapFlags, ProtFlags, errno::Errno, mm::VmemManager};
use litebox_common_optee::PAGE_SIZE;
use litebox_common_optee::{
    LdelfArg, LdelfSyscallRequest, SHDR_BOOTSTRAP_TA, SHDR_MAGIC, SHDR_UUID_LEN, SHDR_VERSION_LEN,
    Shdr, SyscallContext, SyscallRequest, TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256, TaFlags,
    TeeAlgorithm, TeeAlgorithmClass, TeeAttributeType, TeeCrypStateHandle, TeeHandleFlag,
    TeeIdentity, TeeLogin, TeeObjHandle, TeeObjectInfo, TeeObjectType, TeeOperationMode, TeeResult,
    TeeUuid, UteeAttribute,
};
use litebox_platform::time::{Instant as _, TimeProvider};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zerocopy::FromBytes;
use zeroize::Zeroizing;

pub mod loader;
pub mod rpc_context;
pub mod session;
pub(crate) mod syscalls;

pub mod msg_handler;

/// Deployments accepting unsigned TAs must mark their endorsements as debug.
pub const ACCEPTS_UNSIGNED_DYNAMIC_TAS: bool = cfg!(feature = "allow-unsigned-dynamic-ta");

mod idk;

pub use loader::elf::ElfLoaderError;
// Re-export session management types for convenience
pub use session::{OpenSessionTarget, SessionManager, SessionToken, TaInstance};
pub use syscalls::pta::ClientPta;

const MAX_KERNEL_BUF_SIZE: usize = 0x80_000;
pub(crate) const TA_DIGEST_LEN: usize = 32;
pub(crate) type TaDigest = [u8; TA_DIGEST_LEN];

fn syscall_context_from_pt_regs(ctx: &litebox_common_linux::PtRegs) -> SyscallContext {
    SyscallContext::new(&[
        ctx.rdi, ctx.rsi, ctx.rdx, ctx.r10, ctx.r8, ctx.r9, ctx.r12, ctx.r13,
    ])
}

/// Platform capabilities required by the OP-TEE shim.
pub trait OpteeShimPlatform:
    litebox::platform::RawPointerProvider
    + litebox_platform::time::TimeProvider
    + litebox::platform::PageManagementProvider<
        { PAGE_SIZE },
        Reservations = <Self as OpteeShimPlatform>::VmemReservations,
    >
    + litebox_common_linux::vmem::VmemPageFaultHandler
    + litebox_platform::sync::RawMutexProvider
    + litebox::sync::RawSyncPrimitivesProvider
    + litebox::platform::SystemInfoProvider
    + litebox::platform::ArchSpecificProvider
    + litebox::mm::vmap::VmapManager<{ PAGE_SIZE }>
    + 'static
    + Sized
{
    type VmemReservations: litebox_common_linux::vmem::LinuxReservationStore<Self, PAGE_SIZE>;
}

impl<T> OpteeShimPlatform for T
where
    T: litebox::platform::RawPointerProvider
        + litebox_platform::time::TimeProvider
        + litebox::platform::PageManagementProvider<{ PAGE_SIZE }>
        + litebox_common_linux::vmem::VmemPageFaultHandler
        + litebox_platform::sync::RawMutexProvider
        + litebox::sync::RawSyncPrimitivesProvider
        + litebox::platform::SystemInfoProvider
        + litebox::platform::ArchSpecificProvider
        + litebox::mm::vmap::VmapManager<{ PAGE_SIZE }>
        + 'static,
    T::Reservations: litebox_common_linux::vmem::LinuxReservationStore<T, PAGE_SIZE>,
{
    type VmemReservations = T::Reservations;
}

/// OP-TEE memory manager.
pub struct MemoryManager<Platform: OpteeShimPlatform> {
    vmem: VmemManager<Platform, PAGE_SIZE>,
}

impl<Platform: OpteeShimPlatform> MemoryManager<Platform> {
    fn new(platform: &'static Platform) -> Self {
        Self {
            vmem: VmemManager::new(platform),
        }
    }
}

impl<Platform: OpteeShimPlatform> Deref for MemoryManager<Platform> {
    type Target = VmemManager<Platform, PAGE_SIZE>;

    fn deref(&self) -> &Self::Target {
        &self.vmem
    }
}

pub struct OpteeShimEntrypoints<Platform: OpteeShimPlatform> {
    task: Task<Platform>,
    // The task should not be moved once it's bound to a platform thread so that
    // we preserve the ability to use TLS in the future.
    _not_send: core::marker::PhantomData<*const ()>,
}

impl<Platform: OpteeShimPlatform> litebox::shim::EnterShim for OpteeShimEntrypoints<Platform> {
    type ExecutionContext = litebox_common_linux::PtRegs;

    fn init(&self, ctx: &mut Self::ExecutionContext) -> ContinueOperation {
        self.enter_shim(true, ctx, Task::handle_init_request)
    }

    fn reenter(&self, ctx: &mut Self::ExecutionContext) -> ContinueOperation {
        self.enter_shim(false, ctx, Task::handle_reenter_request)
    }

    fn syscall(&self, ctx: &mut Self::ExecutionContext) -> ContinueOperation {
        self.enter_shim(false, ctx, Task::handle_syscall_request)
    }

    fn exception(
        &self,
        ctx: &mut Self::ExecutionContext,
        info: &litebox::shim::ExceptionInfo,
    ) -> ContinueOperation {
        if info.exception == litebox::shim::Exception::PAGE_FAULT {
            let result = unsafe {
                self.task
                    .global
                    .mm
                    .handle_page_fault(info.cr2, info.error_code.into())
            };
            if info.kernel_mode {
                return if result.is_ok() {
                    ContinueOperation::Resume
                } else {
                    // It is recoverable via exception-table fixup. The TA keeps
                    // running, so we shouldn't clear the TA context.
                    ContinueOperation::Terminate
                };
            } else if result.is_ok() {
                return ContinueOperation::Resume;
            }
            // User-mode page fault that couldn't be resolved;
            // fall through to kill the TA below.
        }
        // OP-TEE has no signal handling. Kill the TA on any non-PF exception.
        ctx.rax = (TeeResult::TargetDead as u32) as usize;
        self.task.clear_ta_context();
        ContinueOperation::Terminate
    }

    /// Resumes: OP-TEE has no signals, so an interrupt is for what the
    /// platform handles itself, before this (e.g., broker notifications, which
    /// it dispatches).
    fn interrupt(&self, _ctx: &mut Self::ExecutionContext) -> ContinueOperation {
        ContinueOperation::Resume
    }
}

impl<Platform: OpteeShimPlatform> OpteeShimEntrypoints<Platform> {
    fn enter_shim(
        &self,
        _is_init: bool,
        ctx: &mut litebox_common_linux::PtRegs,
        f: impl FnOnce(&Task<Platform>, &mut litebox_common_linux::PtRegs) -> ContinueOperation,
    ) -> ContinueOperation {
        f(&self.task, ctx)
    }
}

/// The shim entry point structure.
pub struct OpteeShimBuilder<Platform: OpteeShimPlatform> {
    platform: &'static Platform,
    session_manager: &'static session::SessionManager<Platform>,
    litebox: LiteBox<Platform>,
    ta_signing_cert: &'static [u8],
    log_file: Option<litebox::fs::File<Platform>>,
}

impl<Platform: OpteeShimPlatform> OpteeShimBuilder<Platform> {
    /// Returns a new shim builder.
    ///
    /// Every shim for this platform instance shares the same `session_manager`.
    pub fn new(
        platform: &'static Platform,
        session_manager: &'static session::SessionManager<Platform>,
    ) -> Self {
        Self::new_with_litebox(platform, session_manager, LiteBox::new(platform))
    }

    /// Creates a builder backed by an existing LiteBox instance.
    pub fn new_with_litebox(
        platform: &'static Platform,
        session_manager: &'static session::SessionManager<Platform>,
        litebox: LiteBox<Platform>,
    ) -> Self {
        Self {
            platform,
            session_manager,
            litebox,
            ta_signing_cert: &[],
            log_file: None,
        }
    }

    /// A certificate for TA signature verification. Defaults to empty (no certificate).
    #[must_use]
    pub fn with_ta_signing_cert(mut self, ta_signing_cert: &'static [u8]) -> Self {
        self.ta_signing_cert = ta_signing_cert;
        self
    }

    /// Where TA and ldelf messages (`utee_log`) go, as written, instead of
    /// the log: a file of [`Self::litebox`], such as the broker's
    /// `/dev/stdout`. A message waits while the file has no room, as a write to
    /// a Linux terminal does; one the file fails to take is logged.
    #[must_use]
    pub fn with_log_file(mut self, log_file: litebox::fs::File<Platform>) -> Self {
        self.log_file = Some(log_file);
        self
    }

    /// Returns the litebox object for the shim.
    pub fn litebox(&self) -> &LiteBox<Platform> {
        &self.litebox
    }

    /// Build the shim.
    pub fn build(self) -> OpteeShim<Platform> {
        let ta_signing_key = if self.ta_signing_cert.is_empty() {
            None
        } else {
            TaVerifyKey::from_der(self.ta_signing_cert)
                .map_err(|error| {
                    litebox_util_log::error!(error:% = error; "TA signing certificate is invalid");
                })
                .ok()
        };
        let global = Arc::new(GlobalState {
            platform: self.platform,
            session_manager: self.session_manager,
            boot_instant: TimeProvider::now(self.platform),
            mm: MemoryManager::new(self.platform),
            litebox: self.litebox,
            embedded_ta_uuid_map: embedded_ta_uuid_map(),
            ta_signing_key,
            pta_busy: spin::mutex::SpinMutex::new(HashSet::new()),
            log_file: self.log_file,
            page_table_keepalive: None,
        });
        OpteeShim(global)
    }
}

/// Global shim state, shared across all tasks.
struct GlobalState<Platform: OpteeShimPlatform> {
    /// The platform instance used throughout the shim.
    platform: &'static Platform,
    /// The session registry, owned by the composition root (the runner).
    session_manager: &'static session::SessionManager<Platform>,
    /// Monotonic baseline captured when this instance was created; the
    /// arbitrary origin for GP "system time" (`TEE_GetSystemTime`).
    /// See [`GlobalState::system_time`].
    boot_instant: <Platform as TimeProvider>::Instant,
    /// The memory manager for managing virtual memory.
    mm: MemoryManager<Platform>,
    /// The LiteBox instance used throughout the shim.
    litebox: litebox::LiteBox<Platform>,
    /// TA binaries embedded in the runner image and shared across shim instances.
    embedded_ta_uuid_map: &'static TaUuidMap,
    ta_signing_key: Option<TaVerifyKey>,
    /// Tracks which non-concurrent PTAs (i.e., PTAs w/o `TaFlags::CONCURRENT`)
    /// are currently busy. A busy PTA is *rejected* with `TeeResult::Busy`
    /// rather than queued.
    ///
    /// TODO: OP-TEE serializes concurrent access to a non-concurrent PTA by
    /// blocking/queuing the caller until the PTA is free. We currently reject
    /// instead of serialize; revisit if a PTA needs true serialization.
    pta_busy: spin::mutex::SpinMutex<HashSet<PseudoTa>>,
    /// See [`OpteeShimBuilder::with_log_file`].
    log_file: Option<litebox::fs::File<Platform>>,
    /// Keeps the TA page table alive; declared last to drop after all other shim state.
    // TODO: Replace type erasure with a typed platform page-table handle.
    page_table_keepalive: Option<Box<dyn Send + Sync>>,
}

impl<Platform: OpteeShimPlatform> GlobalState<Platform> {
    /// Verify a signed dynamic TA, also allowing raw ELF in unsigned test builds. The returned
    /// image keeps any signed header in front of the ELF.
    pub(crate) fn verify_dynamic_ta(
        &self,
        ta_uuid: &TeeUuid,
        ta_bin: Vec<u8>,
    ) -> Option<TaInfo<TaImage>> {
        let TaInfo { head, ta_svn, elf } =
            if ACCEPTS_UNSIGNED_DYNAMIC_TAS && !ta_bin.starts_with(&SHDR_MAGIC.to_le_bytes()) {
                TaInfo::raw(&ta_bin)
            } else {
                verify_signed_ta(&ta_bin, self.ta_signing_key.as_ref())
            }?;
        if head.uuid != *ta_uuid {
            return None;
        }
        // `elf_start` requires `elf` to be a suffix of `ta_bin`.
        if ta_bin.as_ptr_range().end != elf.as_ptr_range().end {
            litebox_util_log::error!("BUG: verified TA image is not a suffix of its input");
            debug_assert!(false, "verified TA image is not a suffix of its input");
            return None;
        }
        let elf_start = ta_bin.len().checked_sub(elf.len())?;
        Some(TaInfo {
            head,
            ta_svn,
            elf: TaImage::Dynamic {
                bin: ta_bin,
                elf_start,
            },
        })
    }

    /// Monotonic time elapsed since this instance was created, used as GP
    /// "system time" (`TEE_GetSystemTime`).
    ///
    /// The clock source is the platform's monotonic clock; the origin is
    /// [`Self::boot_instant`] which is instance private.
    fn system_time(&self) -> core::time::Duration {
        TimeProvider::now(self.platform).duration_since(&self.boot_instant)
    }
}

type UserMutPtr<Platform, T> =
    <Platform as litebox::platform::RawPointerProvider>::RawMutPointer<T>;
pub type UserConstPtr<Platform, T> =
    <Platform as litebox::platform::RawPointerProvider>::RawConstPointer<T>;

/// Where the shim placed a TA entry's `UteeParams` block and memref buffers.
///
/// The TA can rewrite the memory at these addresses, including the memref
/// addresses in `UteeParams`, but not this record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TaParamLayout {
    params_address: usize,
    /// `(address, len)` of each memref output or inout parameter's TA buffer.
    memref_buffers: [Option<(usize, usize)>; litebox_common_optee::UteeParams::TEE_NUM_PARAMS],
}

type MutPtr<Platform, T> = <Platform as litebox::platform::RawPointerProvider>::RawMutPointer<T>;

pub struct OpteeShim<Platform: OpteeShimPlatform>(Arc<GlobalState<Platform>>);

impl<Platform: OpteeShimPlatform> Clone for OpteeShim<Platform> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<Platform: OpteeShimPlatform> OpteeShim<Platform> {
    /// Keeps the TA page table alive until all other shim state is dropped.
    /// Must be called before the shim is shared.
    #[must_use]
    pub fn with_page_table_keepalive<T: Send + Sync + 'static>(
        mut self,
        page_table: T,
    ) -> Option<Self> {
        let global = Arc::get_mut(&mut self.0)?;
        if global.page_table_keepalive.is_some() {
            return None;
        }
        global.page_table_keepalive = Some(Box::new(page_table));
        Some(self)
    }

    /// Load the given `ldelf` binary into memory while making it ready to load the TA binary specified
    /// by `ta_uuid`.
    ///
    /// The TA is `dynamic_ta_bin` if given, else the embedded TA with UUID `ta_uuid`.
    /// `dynamic_ta_bin` must be a signed TA whose UUID is `ta_uuid`, else
    /// [`ElfLoaderError::UnverifiedTa`].
    ///
    /// With `allow-unsigned-dynamic-ta`, raw ELF TAs are also accepted. Signed TAs
    /// still require a valid signature and a configured signing certificate.
    ///
    /// `ldelf_bin` is read in place: it must be trusted memory the normal world cannot modify.
    ///
    /// The loaded program is an *instance*: a single instance can serve many
    /// sessions. The active session id is supplied per entry via
    /// [`OpteeShimEntrypoints::load_ta_context`], and the caller's identity is
    /// recorded per session in the session registry via
    /// [`session::SessionManager::set_session_client_identity`].
    pub fn load_ldelf(
        &self,
        ldelf_bin: &[u8],
        ta_uuid: TeeUuid,
        dynamic_ta_bin: Option<Vec<u8>>,
    ) -> Result<LoadedProgram<Platform>, loader::elf::ElfLoaderError> {
        let ta_dynamic = dynamic_ta_bin.is_some();
        let ta: TaInfo<TaImage> = match dynamic_ta_bin {
            Some(ta_bin) => self
                .0
                .verify_dynamic_ta(&ta_uuid, ta_bin)
                .ok_or(ElfLoaderError::UnverifiedTa)?,
            None => self
                .0
                .embedded_ta_uuid_map
                .get(&ta_uuid)
                .ok_or(ElfLoaderError::OpenError(Errno::ENOENT))?
                .map_elf(TaImage::Embedded),
        };
        let ta_digest = Sha256::digest(&*ta.elf).into();
        let entrypoints = crate::OpteeShimEntrypoints {
            _not_send: core::marker::PhantomData,
            task: Task {
                global: self.0.clone(),
                thread: ThreadState::new(),
                wait_state: WaitState::new(self.0.platform),
                ta_app_id: ta_uuid,
                ta_svn: ta.ta_svn,
                ta_digest,
                ta_dynamic,
                ta_elf: RefCell::new(Some(ta.elf)),
                tee_cryp_state_map: TeeCrypStateMap::new(),
                tee_obj_map: TeeObjMap::new(),
                ta_handle_map: TaHandleMap::new(),
                pta_sessions: spin::mutex::SpinMutex::new(HashMap::new()),
                ta_entry_point: Cell::new(0),
                ta_stack_base_addr: Cell::new(0),
                ta_prepared: Cell::new(false),
                ta_trampoline_page_range: Cell::new(None),
                #[cfg(target_arch = "x86_64")]
                tls_base_addr: Cell::new(0),
            },
        };
        let mut elf_loader = loader::elf::ElfLoader::new(&entrypoints.task, ldelf_bin)?;
        let init_state = elf_loader.load_ldelf(&LdelfArg::new(ta_uuid))?;
        entrypoints.task.thread.init_state.set(init_state);
        Ok(LoadedProgram {
            entrypoints: Some(entrypoints),
            ta_flags: ta.head.flags,
        })
    }

    /// The platform this shim was built against.
    #[must_use]
    pub fn platform(&self) -> &'static Platform {
        self.0.platform
    }

    /// The session registry this shim was built against.
    #[must_use]
    pub fn session_manager(&self) -> &'static session::SessionManager<Platform> {
        self.0.session_manager
    }

    /// Returns the global memory manager.
    pub fn memory_manager(&self) -> &MemoryManager<Platform> {
        &self.0.mm
    }

    /// Store a raw or signed TA embedded in the runner image.
    ///
    /// `ta_bin` is read in place: it must be trusted memory the normal world cannot modify.
    pub fn store_embedded_ta_bin(&self, ta_bin: &'static [u8]) -> bool {
        let ta = if ta_bin.starts_with(&SHDR_MAGIC.to_le_bytes()) {
            verify_signed_ta(ta_bin, self.0.ta_signing_key.as_ref())
        } else {
            TaInfo::raw(ta_bin)
        };
        let Some(ta) = ta else {
            return false;
        };
        self.0.embedded_ta_uuid_map.insert(ta)
    }

    /// Return whether an embedded TA is registered for the given UUID.
    pub fn contains_embedded_ta_bin(&self, ta_uuid: &TeeUuid) -> bool {
        self.0.embedded_ta_uuid_map.contains(ta_uuid)
    }
}

impl<Platform: OpteeShimPlatform> OpteeShimEntrypoints<Platform> {
    /// Load the CPU context to (re)enter the loaded TA for `request`, in session
    /// `request.session`.
    ///
    /// `request.cmd_id` is passed only to `InvokeCommand`. Records in `request` where its
    /// `params` are placed in TA memory, for
    /// [`update_optee_msg_args`](msg_handler::update_optee_msg_args); a failed load
    /// leaves no placement.
    pub fn load_ta_context(
        &self,
        request: &mut msg_handler::TaRequestInfo<PAGE_SIZE>,
    ) -> Result<(), loader::elf::ElfLoaderError> {
        request.ta_layout = None;
        let cmd_id = (request.entry_func == litebox_common_optee::UteeEntryFunc::InvokeCommand)
            .then_some(request.cmd_id);
        let init_state = self.task.load_ta_context(
            &request.params,
            &request.shm_info,
            request.session,
            request.entry_func as u32,
            cmd_id,
        )?;
        let ThreadInitState::Ta { layout, .. } = init_state else {
            return Err(loader::elf::ElfLoaderError::InvalidStackAddr);
        };
        self.task.thread.init_state.set(init_state);
        request.ta_layout = Some(layout);
        Ok(())
    }
}

/// Information about a loaded TA program.
pub struct LoadedProgram<Platform: OpteeShimPlatform> {
    /// The entrypoints for the TA (syscall handling, context loading, etc.)
    pub entrypoints: Option<OpteeShimEntrypoints<Platform>>,
    /// TA flags parsed from the `.ta_head` section
    pub ta_flags: TaFlags,
}

impl<Platform: OpteeShimPlatform> Task<Platform> {
    fn key_scope(&self) -> KeyScope {
        KeyScope::Program(ProgramId::Ta {
            uuid: self.ta_app_id.to_le_bytes(),
        })
    }

    /// Handle OP-TEE syscalls
    ///
    /// It dispatches the syscall handling based on the current thread initialization state (ldelf or TA).
    ///
    /// # Panics
    ///
    /// Unsupported syscalls or arguments would trigger a panic for development purposes.
    fn handle_syscall_request(&self, ctx: &mut litebox_common_linux::PtRegs) -> ContinueOperation {
        match self.thread.init_state.get() {
            ThreadInitState::None => ContinueOperation::Terminate,
            ThreadInitState::Ldelf { .. } => self.handle_ldelf_syscall_request(ctx),
            ThreadInitState::Ta { .. } => self.handle_ta_syscall_request(ctx),
        }
    }

    fn handle_ta_syscall_request(
        &self,
        ctx: &mut litebox_common_linux::PtRegs,
    ) -> ContinueOperation {
        let syscall_context = syscall_context_from_pt_regs(ctx);
        let request = match SyscallRequest::<Platform>::try_from_raw(ctx.orig_rax, &syscall_context)
        {
            Ok(request) => request,
            Err(err) => {
                ctx.rax = err as usize;
                return ContinueOperation::Resume;
            }
        };

        if let SyscallRequest::Return { ret } = request {
            ctx.rax = self.sys_return(ret);
            self.clear_ta_context();
            return ContinueOperation::Terminate;
        } else if let SyscallRequest::Panic { code } = request {
            ctx.rax = self.sys_panic(code);
            self.clear_ta_context();
            return ContinueOperation::Terminate;
        }
        let res: Result<(), TeeResult> = match request {
            SyscallRequest::Log { buf, len } => match buf.to_owned_slice(len) {
                Some(buf) => self.sys_log(&buf),
                None => Err(TeeResult::BadParameters),
            },
            SyscallRequest::GetProperty {
                prop_set,
                index,
                name,
                name_len,
                buf,
                blen,
                prop_type,
            } => {
                if let Some(buf_length) = blen.read_at_offset(0)
                    && (buf_length as usize) <= MAX_KERNEL_BUF_SIZE
                {
                    let mut prop_buf = vec![0u8; buf_length as usize];
                    if name.as_usize() != 0 || name_len.as_usize() != 0 {
                        #[cfg(debug_assertions)]
                        todo!("return the name of a given property index");
                        #[cfg(not(debug_assertions))]
                        Err(TeeResult::NotSupported)
                    } else {
                        self.sys_get_property(
                            prop_set,
                            index,
                            None,
                            None,
                            &mut prop_buf,
                            blen,
                            prop_type,
                        )
                        .and_then(|()| {
                            buf.copy_from_slice(0, &prop_buf)
                                .ok_or(TeeResult::ShortBuffer)?;
                            Ok(())
                        })
                    }
                } else {
                    Err(TeeResult::BadParameters)
                }
            }
            SyscallRequest::GetPropertyNameToIndex {
                prop_set,
                name,
                name_len,
                index,
            } => match name.to_owned_slice(name_len) {
                Some(name) => {
                    Task::<Platform>::sys_get_property_name_to_index(prop_set, &name, index)
                }
                None => Err(TeeResult::BadParameters),
            },
            SyscallRequest::OpenTaSession {
                ta_uuid,
                cancel_req_to,
                usr_params,
                ta_sess_id,
                ret_orig,
            } => {
                if let Some(ta_uuid) = ta_uuid.read_at_offset(0)
                    && let Some(usr_params) = usr_params.read_at_offset(0)
                {
                    self.sys_open_ta_session(
                        ta_uuid,
                        cancel_req_to,
                        usr_params,
                        ta_sess_id,
                        ret_orig,
                    )
                } else {
                    Err(TeeResult::BadParameters)
                }
            }
            SyscallRequest::CloseTaSession { ta_sess_id } => self.sys_close_ta_session(ta_sess_id),
            SyscallRequest::InvokeTaCommand {
                ta_sess_id,
                cancel_req_to,
                cmd_id,
                params,
                ret_orig,
            } => {
                if let Some(mut params_copied) = params.read_at_offset(0) {
                    let result = self.sys_invoke_ta_command(
                        ta_sess_id,
                        cancel_req_to,
                        cmd_id,
                        &mut params_copied,
                        ret_orig,
                    );
                    match result {
                        Ok(cleanup) => {
                            if !params_copied.needs_copy_back()
                                || params.write_at_offset(0, params_copied).is_some()
                            {
                                Ok(())
                            } else {
                                cleanup.run(self);
                                Err(TeeResult::AccessDenied)
                            }
                        }
                        Err(TeeResult::ShortBuffer) => {
                            if !params_copied.needs_copy_back()
                                || params.write_at_offset(0, params_copied).is_some()
                            {
                                Err(TeeResult::ShortBuffer)
                            } else {
                                Err(TeeResult::AccessDenied)
                            }
                        }
                        Err(error) => Err(error),
                    }
                } else {
                    Err(TeeResult::BadParameters)
                }
            }
            SyscallRequest::CheckAccessRights { flags, buf, len } => {
                self.sys_check_access_rights(flags, buf, len)
            }
            SyscallRequest::CrypStateAlloc {
                algo,
                op_mode,
                key1,
                key2,
                state,
            } => self.sys_cryp_state_alloc(algo, op_mode, key1, key2, state),
            SyscallRequest::CrypStateFree { state } => self.sys_cryp_state_free(state),
            SyscallRequest::CipherInit { state, iv, iv_len } => match iv.to_owned_slice(iv_len) {
                Some(iv) => self.sys_cipher_init(state, &iv),
                None => Err(TeeResult::BadParameters),
            },
            SyscallRequest::CipherUpdate {
                state,
                src,
                src_len,
                dst,
                dst_len,
            } => handle_cipher_update_or_final(
                self,
                state,
                src,
                src_len,
                dst,
                dst_len,
                Task::sys_cipher_update,
            ),
            SyscallRequest::CipherFinal {
                state,
                src,
                src_len,
                dst,
                dst_len,
            } => handle_cipher_update_or_final(
                self,
                state,
                src,
                src_len,
                dst,
                dst_len,
                Task::sys_cipher_final,
            ),
            SyscallRequest::CrypObjGetInfo { obj, info } => self.sys_cryp_obj_get_info(obj, info),
            SyscallRequest::CrypObjAlloc { typ, max_size, obj } => {
                self.sys_cryp_obj_alloc(typ, max_size, obj)
            }
            SyscallRequest::CrypObjClose { obj } => self.sys_cryp_obj_close(obj),
            SyscallRequest::CrypObjReset { obj } => self.sys_cryp_obj_reset(obj),
            SyscallRequest::CrypObjPopulate {
                obj,
                attrs,
                attr_count,
            } => match attrs.to_owned_slice(attr_count) {
                Some(attrs) => self.sys_cryp_obj_populate(obj, &attrs),
                None => Err(TeeResult::BadParameters),
            },
            SyscallRequest::CrypObjCopy { dst_obj, src_obj } => {
                self.sys_cryp_obj_copy(dst_obj, src_obj)
            }
            SyscallRequest::CrypRandomNumberGenerate { buf, blen } => {
                // This could take a long time for large sizes. But OP-TEE OS limits
                // the maximum size of random data generation to 4096 bytes, so
                // let's do the same rather than something more complicated.
                if blen > 4096 {
                    Err(TeeResult::OutOfMemory)
                } else {
                    let mut kernel_buf = Zeroizing::new(vec![0u8; blen]);
                    self.sys_cryp_random_number_generate(&mut kernel_buf)
                        .and_then(|()| {
                            buf.copy_from_slice(0, &kernel_buf)
                                .ok_or(TeeResult::AccessDenied)
                        })
                }
            }
            SyscallRequest::GetTime { cat, time } => self.sys_get_time(cat, time),
            _ => {
                #[cfg(debug_assertions)]
                todo!("unsupported syscall request");
                #[cfg(not(debug_assertions))]
                Err(TeeResult::NotSupported)
            }
        };

        ctx.rax = match res {
            Ok(()) => u32::from(TeeResult::Success),
            Err(e) => e.into(),
        } as usize;
        ContinueOperation::Resume
    }

    fn handle_init_request(&self, ctx: &mut litebox_common_linux::PtRegs) -> ContinueOperation {
        // Ensure handle_init_request is invoked at most once.
        if self.thread.initialized.replace(true) {
            return ContinueOperation::Terminate;
        }

        match self.thread.init_state.get() {
            ThreadInitState::None | ThreadInitState::Ta { .. } => ContinueOperation::Terminate,
            ThreadInitState::Ldelf {
                ldelf_arg_address,
                entry_point,
                stack_top,
            } => {
                #[cfg(target_arch = "x86_64")]
                {
                    ctx.rdi = ldelf_arg_address;
                    ctx.rip = entry_point;
                    ctx.rsp = stack_top;
                    ctx.cs = 0x33; // __USER_CS
                    ctx.ss = 0x2b; // __USER_DS
                    ctx.eflags = 0x202; // IF (interrupt enable) and reserved bit 1
                }
                ContinueOperation::Resume
            }
        }
    }

    /// Handle a reentry request for an already loaded TA.
    ///
    /// Unlike `handle_init_request`, this function is used to re-enter
    /// a program or library that is already loaded in memory.
    ///
    /// TODO: We can re-enter `ldelf` as well to use its extra functions
    /// such as ftrace. Let's revisit this later.
    fn handle_reenter_request(&self, ctx: &mut litebox_common_linux::PtRegs) -> ContinueOperation {
        let state = self.thread.init_state.get();
        match state {
            ThreadInitState::None | ThreadInitState::Ldelf { .. } => ContinueOperation::Terminate,
            ThreadInitState::Ta {
                cmd_id,
                session_id,
                func_id,
                entry_point,
                stack_top,
                layout,
            } => {
                #[cfg(target_arch = "x86_64")]
                {
                    ctx.rdi = func_id;
                    ctx.rsi = session_id;
                    ctx.rdx = layout.params_address;
                    ctx.rcx = cmd_id;
                    ctx.rip = entry_point;
                    ctx.rsp = stack_top;
                    ctx.cs = 0x33; // __USER_CS
                    ctx.ss = 0x2b; // __USER_DS
                    ctx.eflags = 0x202; // IF (interrupt enable) and reserved bit 1
                }
                ContinueOperation::Resume
            }
        }
    }

    fn handle_ldelf_syscall_request(
        &self,
        ctx: &mut litebox_common_linux::PtRegs,
    ) -> ContinueOperation {
        let syscall_context = syscall_context_from_pt_regs(ctx);
        let request =
            match LdelfSyscallRequest::<Platform>::try_from_raw(ctx.orig_rax, &syscall_context) {
                Ok(request) => request,
                Err(err) => {
                    ctx.rax = err as usize;
                    return ContinueOperation::Resume;
                }
            };

        if matches!(
            request,
            LdelfSyscallRequest::Return { .. } | LdelfSyscallRequest::Panic { .. }
        ) {
            // `ldelf` is not re-entered, so its handles are dead.
            self.ta_handle_map.clear();
        }
        if let LdelfSyscallRequest::Return { ret } = request {
            ctx.rax = self.sys_return(ret);
            if ctx.rax == 0 {
                self.get_ldelf_result();
            }
            return ContinueOperation::Terminate;
        } else if let LdelfSyscallRequest::Panic { code } = request {
            ctx.rax = self.sys_panic(code);
            return ContinueOperation::Terminate;
        }
        let res: Result<(), TeeResult> = match request {
            LdelfSyscallRequest::Log { buf, len } => match buf.to_owned_slice(len) {
                Some(buf) => self.sys_log(&buf),
                None => Err(TeeResult::BadParameters),
            },
            LdelfSyscallRequest::MapZi {
                va,
                num_bytes,
                pad_begin,
                pad_end,
                flags,
            } => match va.read_at_offset(0) {
                Some(hint) => self
                    .sys_map_zi(hint, num_bytes, pad_begin, pad_end, flags)
                    .and_then(|(mapped, cleanup)| {
                        if va.write_at_offset(0, mapped).is_some() {
                            Ok(())
                        } else {
                            cleanup.run(self);
                            Err(TeeResult::AccessDenied)
                        }
                    }),
                None => Err(TeeResult::BadParameters),
            },
            LdelfSyscallRequest::OpenBin {
                uuid,
                uuid_size,
                handle,
            } => {
                if uuid_size == core::mem::size_of::<TeeUuid>()
                    && let Some(ta_uuid) = uuid.read_at_offset(0)
                {
                    self.sys_open_bin(ta_uuid, handle)
                } else {
                    Err(TeeResult::BadParameters)
                }
            }
            LdelfSyscallRequest::CloseBin { handle } => self.sys_close_bin(handle),
            LdelfSyscallRequest::MapBin {
                va,
                num_bytes,
                handle,
                offs,
                pad_begin,
                pad_end,
                flags,
            } => self.sys_map_bin(va, num_bytes, handle, offs, pad_begin, pad_end, flags),
            LdelfSyscallRequest::CpFromBin {
                dst,
                offs,
                num_bytes,
                handle,
            } => self.sys_cp_from_bin(dst, offs, num_bytes, handle),
            LdelfSyscallRequest::GenRndNum { buf, num_bytes } => {
                // This could take a long time for large sizes. But OP-TEE OS limits
                // the maximum size of random data generation to 4096 bytes, so
                // let's do the same rather than something more complicated.
                if num_bytes > 4096 {
                    Err(TeeResult::OutOfMemory)
                } else {
                    let mut kernel_buf = Zeroizing::new(vec![0u8; num_bytes]);
                    self.sys_cryp_random_number_generate(&mut kernel_buf)
                        .and_then(|()| {
                            buf.copy_from_slice(0, &kernel_buf)
                                .ok_or(TeeResult::AccessDenied)
                        })
                }
            }
            _ => Err(TeeResult::NotSupported),
        };

        ctx.rax = match res {
            Ok(()) => u32::from(TeeResult::Success),
            Err(e) => e.into(),
        } as usize;
        ContinueOperation::Resume
    }

    /// Load the CPU context to (re)enter the loaded TA.
    fn load_ta_context(
        &self,
        params: &[litebox_common_optee::UteeParamOwned],
        shm_info: &[Option<msg_handler::ShmInfo<PAGE_SIZE>>],
        session_id: u32,
        func_id: u32,
        cmd_id: Option<u32>,
    ) -> Result<ThreadInitState, ElfLoaderError> {
        if !self.ta_prepared.get() {
            {
                let ta_elf = self.ta_elf.borrow();
                let ta_elf = ta_elf
                    .as_deref()
                    .ok_or(ElfLoaderError::OpenError(Errno::ENOENT))?;
                let ta_entry_point = self.get_ta_entry_point();
                let mut elf_loader = loader::elf::ElfLoader::new(self, ta_elf)?;
                elf_loader.load_ta_trampoline(ta_entry_point)?;
            }
            self.allocate_guest_tls(None).map_err(|_| {
                ElfLoaderError::MappingError(litebox_common_linux::vmem::MappingError::OutOfMemory)
            })?;
            self.ta_prepared.set(true);
            // Release the image only once prepared, so a failed attempt can be retried.
            drop(self.ta_elf.take());
        }

        #[cfg(target_arch = "x86_64")]
        self.restore_guest_tls();

        let mut ta_stack =
            crate::loader::ta_stack::allocate_stack(self, self.get_ta_stack_base_addr()).ok_or(
                ElfLoaderError::MappingError(litebox_common_linux::vmem::MappingError::OutOfMemory),
            )?;
        let mut stack_canary = [0; 16];
        self.global.litebox.fill_random(&mut stack_canary)?;
        let layout = ta_stack
            .init(self.global.platform, params, shm_info, stack_canary)
            .ok_or(ElfLoaderError::InvalidStackAddr)?;

        Ok(ThreadInitState::Ta {
            cmd_id: cmd_id.unwrap_or(0) as usize,
            session_id: session_id as usize,
            func_id: func_id as usize,
            entry_point: self.get_ta_entry_point(),
            stack_top: ta_stack.get_cur_stack_top(),
            layout,
        })
    }

    /// The session id currently executing in this task (set per entry by
    /// [`Self::load_ta_context`], cleared on entry termination by
    /// [`Self::clear_ta_context`]). Returns `None` outside a TA entry.
    fn current_session_id(&self) -> Option<u32> {
        match self.thread.init_state.get() {
            ThreadInitState::Ta { session_id, .. } => Some(session_id.trunc()),
            _ => None,
        }
    }

    /// The client identity of the session currently executing in this task.
    /// Falls back to the anonymous public client outside a TA entry.
    fn current_client_identity(&self) -> TeeIdentity {
        self.current_session_id().map_or(
            TeeIdentity {
                login: TeeLogin::Public,
                uuid: TeeUuid::NIL,
            },
            |session_id| self.global.session_manager.client_identity(session_id),
        )
    }

    /// Clear the per-entry TA execution state once a TA entry has terminated.
    fn clear_ta_context(&self) {
        if matches!(self.thread.init_state.get(), ThreadInitState::Ta { .. }) {
            self.thread.init_state.set(ThreadInitState::None);
        }
    }

    /// Allocate the guest TLS for an OP-TEE TA.
    ///
    /// This function is required to overcome the compatibility issue coming from
    /// system and build toolchain differences. OP-TEE OS only supports a single thread and
    /// thus does not explicitly set up the TLS area. In contrast, we do use an x86 toolchain to
    /// compile OP-TEE TAs and this toolchain assumes there is a valid TLS areas for various purposes
    /// including stack protection. To this end, the toolchain generates binaries using
    /// the `FS` register for TLS access.
    /// This function allocates a TLS area on behalf of the TA to satisfy the toolchain's assumption.
    /// Instead of using this function, we could change the flags of the toolchain to not use TLS
    /// (e.g., `-fno-stack-protector`), but this might be insecure. Also, the toolchain might have
    /// other features relying on TLS.
    #[cfg(target_arch = "x86_64")]
    fn allocate_guest_tls(
        &self,
        tls_size: Option<usize>,
    ) -> Result<(), litebox_common_linux::errno::Errno> {
        let tls_size = tls_size.unwrap_or(PAGE_SIZE).next_multiple_of(PAGE_SIZE);
        let addr = self.sys_mmap(
            0,
            tls_size,
            ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
            MapFlags::MAP_PRIVATE | MapFlags::MAP_ANONYMOUS,
            -1,
            0,
        )?;
        // Store TLS address for later restoration
        self.tls_base_addr.set(addr.as_usize());
        self.restore_guest_tls();
        Ok(())
    }

    /// Restore the guest TLS (FS base) before entering the TA.
    ///
    /// FS base is cleared across VTL switches, so we must restore it before
    /// every TA entry.
    #[cfg(target_arch = "x86_64")]
    fn restore_guest_tls(&self) {
        let addr = self.tls_base_addr.get();
        if addr == 0 {
            return; // TLS not allocated yet
        }
        self.global
            .platform
            .set_arch_specific_register(&litebox::platform::ArchSpecificRegister::FsBase, addr)
            .expect("requires guaranteed platform support for FsBase");
    }

    /// Retrieve the result of the `ldelf` execution.
    fn get_ldelf_result(&self) {
        let ldelf_arg_address = match self.thread.init_state.get() {
            ThreadInitState::Ldelf {
                ldelf_arg_address, ..
            } => Some(ldelf_arg_address),
            _ => None,
        };
        if let Some(ldelf_arg_address) = ldelf_arg_address {
            let ldelf_arg_ptr = UserConstPtr::<Platform, LdelfArg>::from_usize(ldelf_arg_address);
            if let Some(ldef_arg) = ldelf_arg_ptr.read_at_offset(0) {
                let entry_func = ldef_arg.entry_func.trunc();
                // If `ldelf` has been successfully executed, it loads the given TA and stores the TA's entry
                // point into `ldelf_arg.entry_func`.
                self.set_ta_entry_point(entry_func);
            }
        }
        // Note: `ldelf` allocates stack (returned via `ldelf_arg_out.stack_ptr`) but we don't use it.
        // Need to revisit this to see whether the stack is large enough for our use cases (e.g.,
        // copy owned data through stack to minimize TOCTTOU threats).
    }

    /// Set the base address of the TA stack for the current task.
    ///
    /// The TA stack base is provided by LiteBox and trusted.
    pub(crate) fn set_ta_stack_base_addr(&self, addr: usize) {
        self.ta_stack_base_addr.set(addr);
    }

    /// Get the base address of the TA stack for the current task.
    pub(crate) fn get_ta_stack_base_addr(&self) -> Option<usize> {
        let addr = self.ta_stack_base_addr.get();
        if addr == 0 { None } else { Some(addr) }
    }

    /// Set the entry point of the TA for the current task.
    ///
    /// Since the TA entry point is provided by `ldelf` which is untrusted, we checks whether
    /// the given `addr` is within the user space.
    pub(crate) fn set_ta_entry_point(&self, addr: usize) {
        let ptr = UserConstPtr::<Platform, u8>::from_usize(addr);
        if ptr.read_at_offset(0).is_some() {
            self.ta_entry_point.set(addr);
        }
    }

    /// Get the entry point of the TA for the current task.
    pub(crate) fn get_ta_entry_point(&self) -> usize {
        self.ta_entry_point.get()
    }
}

#[inline]
fn handle_cipher_update_or_final<Platform: OpteeShimPlatform, F>(
    task: &Task<Platform>,
    state: TeeCrypStateHandle,
    src: UserConstPtr<Platform, u8>,
    src_len: usize,
    dst: UserMutPtr<Platform, u8>,
    dst_len: UserMutPtr<Platform, u64>,
    syscall_fn: F,
) -> Result<(), TeeResult>
where
    F: Fn(
        &Task<Platform>,
        TeeCrypStateHandle,
        &[u8],
        &mut [u8],
        &mut usize,
    ) -> Result<(), TeeResult>,
{
    if let Some(src_slice) = src.to_owned_slice(src_len).map(Zeroizing::new)
        && let Some(length) = dst_len.read_at_offset(0)
        && length <= MAX_KERNEL_BUF_SIZE as u64
    {
        let mut length: usize = length.trunc();
        let mut kernel_buf = Zeroizing::new(vec![0u8; length]);
        let result = syscall_fn(task, state, &src_slice, &mut kernel_buf, &mut length);
        match result {
            Ok(()) => {
                dst.copy_from_slice(0, &kernel_buf[..length])
                    .ok_or(TeeResult::OutOfMemory)?;
                dst_len
                    .write_at_offset(0, length as u64)
                    .ok_or(TeeResult::AccessDenied)
            }
            Err(TeeResult::ShortBuffer) => {
                dst_len
                    .write_at_offset(0, length as u64)
                    .ok_or(TeeResult::AccessDenied)?;
                Err(TeeResult::ShortBuffer)
            }
            Err(error) => Err(error),
        }
    } else {
        Err(TeeResult::BadParameters)
    }
}

/// A data structure to represent a TEE object referenced by `TeeObjHandle`.
/// This is an in-kernel data structure such that we can have our own
/// representation (i.e., doesn't have to match the original OP-TEE data structure).
///
/// NOTE: This data structure is unstable and can be changed in the future.
#[derive(Clone)]
pub(crate) struct TeeObj {
    info: TeeObjectInfo,
    busy: bool,
    key: Option<Zeroizing<Box<[u8]>>>,
}

impl TeeObj {
    pub fn new(typ: TeeObjectType, max_size: u32) -> Self {
        Self {
            info: TeeObjectInfo::new(typ, max_size),
            busy: false,
            key: None,
        }
    }

    #[expect(dead_code)]
    pub fn info(&self) -> &TeeObjectInfo {
        &self.info
    }

    pub fn initialize(&mut self) {
        self.info
            .handle_flags
            .set(TeeHandleFlag::TEE_HANDLE_FLAG_INITIALIZED, true);
    }

    pub fn reset(&mut self) {
        self.info
            .handle_flags
            .set(TeeHandleFlag::TEE_HANDLE_FLAG_INITIALIZED, false);
        self.key = None;
    }

    pub fn set_key(&mut self, key: Zeroizing<Box<[u8]>>) {
        self.key = Some(key);
        self.info
            .handle_flags
            .set(TeeHandleFlag::TEE_HANDLE_FLAG_KEY_SET, true);
    }

    pub fn get_key(&self) -> Option<&[u8]> {
        if self.info.handle_flags.contains(
            TeeHandleFlag::TEE_HANDLE_FLAG_INITIALIZED | TeeHandleFlag::TEE_HANDLE_FLAG_KEY_SET,
        ) {
            self.key.as_deref().map(|k| &**k)
        } else {
            None
        }
    }
}

pub(crate) struct TeeObjMap {
    inner: spin::mutex::SpinMutex<HashMap<TeeObjHandle, TeeObj>>,
}

impl TeeObjMap {
    pub fn new() -> Self {
        Self {
            inner: spin::mutex::SpinMutex::new(HashMap::new()),
        }
    }

    pub fn allocate(&self, tee_obj: &TeeObj) -> Option<TeeObjHandle> {
        let mut inner = self.inner.lock();
        let handle = TeeObjHandle(next_free_handle(inner.keys().map(|h| h.0).max(), |h| {
            inner.contains_key(&TeeObjHandle(h))
        })?);
        inner.insert(handle, tee_obj.clone());
        Some(handle)
    }

    pub fn replace(&self, handle: TeeObjHandle, tee_obj: &TeeObj) {
        let mut inner = self.inner.lock();
        inner.insert(handle, tee_obj.clone());
    }

    pub fn populate<Platform: OpteeShimPlatform>(
        &self,
        handle: TeeObjHandle,
        user_attrs: &[UteeAttribute],
    ) -> Result<(), TeeResult> {
        let mut inner = self.inner.lock();
        if let Some(tee_obj) = inner.get_mut(&handle) {
            if user_attrs.is_empty() {
                tee_obj.initialize();
                return Ok(());
            }

            // TODO: support multiple attributes (e.g., two-key crypto algorithms like AES-XTS)
            if user_attrs[0].attribute_id == TeeAttributeType::SecretValue {
                let key_addr: usize = user_attrs[0].a.trunc();
                let key_len: usize = user_attrs[0].b.trunc();
                // TODO: revisit buffer size limits based on OP-TEE spec and deployment constraints
                if key_len > MAX_KERNEL_BUF_SIZE {
                    return Err(TeeResult::BadParameters);
                }
                let key_ptr = UserConstPtr::<Platform, u8>::from_usize(key_addr);
                let Some(key_box) = key_ptr.to_owned_slice(key_len) else {
                    return Err(TeeResult::BadParameters);
                };
                tee_obj.set_key(Zeroizing::new(key_box));
            } else {
                #[cfg(debug_assertions)]
                todo!(
                    "handle attribute ID: {}",
                    user_attrs[0].attribute_id.value()
                );
                #[cfg(not(debug_assertions))]
                return Err(TeeResult::NotSupported);
            }

            tee_obj.initialize();
            Ok(())
        } else {
            Err(TeeResult::ItemNotFound)
        }
    }

    pub fn reset(&self, handle: TeeObjHandle) -> Result<(), TeeResult> {
        let mut inner = self.inner.lock();
        if let Some(tee_obj) = inner.get_mut(&handle) {
            tee_obj.reset();
            Ok(())
        } else {
            Err(TeeResult::ItemNotFound)
        }
    }

    pub fn remove(&self, handle: TeeObjHandle) {
        self.inner.lock().remove(&handle);
    }

    pub fn exists(&self, handle: TeeObjHandle) -> bool {
        self.inner.lock().contains_key(&handle)
    }

    pub fn is_busy(&self, handle: TeeObjHandle) -> bool {
        self.inner.lock().get(&handle).is_some_and(|obj| obj.busy)
    }

    pub fn set_busy(&self, handle: TeeObjHandle, busy: bool) {
        if let Some(obj) = self.inner.lock().get_mut(&handle) {
            obj.busy = busy;
        }
    }

    pub fn get_copy(&self, handle: TeeObjHandle) -> Option<TeeObj> {
        self.inner.lock().get(&handle).cloned()
    }
}

/// A data structure to represent a TEE cryptography state referenced by `TeeCrypStateHandle`.
/// This is an in-kernel data structure such that we can have our own
/// representation (i.e., doesn't have to match the original OP-TEE data structure).
/// It has primary and secondary cryptography object and a cipher.
///
/// NOTE: This data structure is unstable and can be changed in the future.
#[derive(Clone)]
pub(crate) struct TeeCrypState {
    algo: TeeAlgorithm,
    mode: TeeOperationMode,
    objs: [Option<TeeObjHandle>; 2],
    cipher: Option<Box<Cipher>>,
}

impl TeeCrypState {
    pub fn new(
        algo: TeeAlgorithm,
        mode: TeeOperationMode,
        primary_object: Option<TeeObjHandle>,
        secondary_object: Option<TeeObjHandle>,
    ) -> Self {
        Self {
            algo,
            mode,
            objs: [primary_object, secondary_object],
            cipher: None,
        }
    }

    pub fn algorithm(&self) -> TeeAlgorithm {
        self.algo
    }

    pub fn algorithm_class(&self) -> TeeAlgorithmClass {
        TeeAlgorithmClass::from(self.algo)
    }

    #[expect(dead_code)]
    pub fn operation_mode(&self) -> TeeOperationMode {
        self.mode
    }

    pub fn get_object_handle(&self, is_primary: bool) -> Option<TeeObjHandle> {
        let index = usize::from(!is_primary);
        self.objs[index]
    }

    #[expect(dead_code)]
    pub fn set_cipher(&mut self, cipher: Box<Cipher>) {
        self.cipher = Some(cipher);
    }

    pub fn get_mut_cipher(&mut self) -> Option<&mut Cipher> {
        self.cipher.as_deref_mut()
    }
}

#[allow(clippy::enum_variant_names)]
#[non_exhaustive]
#[derive(Clone)]
pub(crate) enum Cipher {
    Aes128Ctr(Ctr128BE<Aes128>),
    Aes192Ctr(Ctr128BE<Aes192>),
    Aes256Ctr(Ctr128BE<Aes256>),
}

/// A data structure to manage `TeeCrypState` per handle.
///
/// NOTE: This data structure is unstable and can be changed in the future.
pub(crate) struct TeeCrypStateMap {
    inner: spin::mutex::SpinMutex<HashMap<TeeCrypStateHandle, TeeCrypState>>,
}

impl TeeCrypStateMap {
    pub fn new() -> Self {
        Self {
            inner: spin::mutex::SpinMutex::new(HashMap::new()),
        }
    }

    pub fn allocate(&self, tee_cryp_state: &TeeCrypState) -> Option<TeeCrypStateHandle> {
        let mut inner = self.inner.lock();
        let handle = TeeCrypStateHandle(next_free_handle(inner.keys().map(|h| h.0).max(), |h| {
            inner.contains_key(&TeeCrypStateHandle(h))
        })?);
        inner.insert(handle, tee_cryp_state.clone());
        Some(handle)
    }

    pub fn set_cipher(
        &self,
        handle: TeeCrypStateHandle,
        cipher: Box<Cipher>,
    ) -> Result<(), TeeResult> {
        let mut inner = self.inner.lock();
        if let Some(state) = inner.get_mut(&handle) {
            state.cipher = Some(cipher);
            Ok(())
        } else {
            Err(TeeResult::ItemNotFound)
        }
    }

    pub fn remove(&self, handle: TeeCrypStateHandle) {
        self.inner.lock().remove(&handle);
    }

    #[expect(dead_code)]
    pub fn exists(&self, handle: TeeCrypStateHandle) -> bool {
        self.inner.lock().contains_key(&handle)
    }

    pub fn get_copy(&self, handle: TeeCrypStateHandle) -> Option<TeeCrypState> {
        self.inner.lock().get(&handle).cloned()
    }

    pub fn get_mut(
        &self,
        handle: TeeCrypStateHandle,
    ) -> Option<spin::mutex::SpinMutexGuard<'_, HashMap<TeeCrypStateHandle, TeeCrypState>>> {
        let inner = self.inner.lock();
        if inner.contains_key(&handle) {
            Some(inner)
        } else {
            None
        }
    }
}

/// ELF image of the TA a [`Task`] loads. Not `Clone`: TA images are never copied.
pub(crate) enum TaImage {
    Embedded(&'static [u8]),
    /// Verified. `bin` keeps any signed header; the ELF starts at `elf_start`.
    Dynamic {
        bin: Vec<u8>,
        elf_start: usize,
    },
}

impl Deref for TaImage {
    type Target = [u8];

    /// The ELF.
    fn deref(&self) -> &[u8] {
        match self {
            Self::Embedded(elf) => elf,
            Self::Dynamic { bin, elf_start } => &bin[*elf_start..],
        }
    }
}

/// TA image an `ldelf` handle refers to, resolved at open.
#[derive(Clone, Copy)]
pub(crate) enum TaBin {
    /// [`Task::ta_elf`]; invalid once released.
    Loading,
    Embedded(&'static [u8]),
}

/// Data structure to maintain a mapping from handles to their TA images.
pub(crate) struct TaHandleMap {
    inner: spin::mutex::SpinMutex<HashMap<u32, TaBin>>,
}

impl TaHandleMap {
    pub(crate) fn new() -> Self {
        Self {
            inner: spin::mutex::SpinMutex::new(HashMap::new()),
        }
    }

    pub(crate) fn insert(&self, ta_bin: TaBin) -> Option<u32> {
        let mut inner = self.inner.lock();
        let handle = next_free_handle(inner.keys().copied().max(), |h| inner.contains_key(&h))?;
        inner.try_reserve(1).ok()?;
        inner.insert(handle, ta_bin);
        Some(handle)
    }

    pub(crate) fn get(&self, handle: u32) -> Option<TaBin> {
        self.inner.lock().get(&handle).copied()
    }

    pub(crate) fn remove(&self, handle: u32) -> Option<TaBin> {
        self.inner.lock().remove(&handle)
    }

    pub(crate) fn clear(&self) {
        self.inner.lock().clear();
    }
}

/// Handle 0 is invalid; never wrap into it or onto a live handle.
fn next_free_handle(max_in_use: Option<u32>, in_use: impl Fn(u32) -> bool) -> Option<u32> {
    match max_in_use {
        None => Some(1),
        Some(max) => max
            .checked_add(1)
            .or_else(|| (1..u32::MAX).find(|&h| !in_use(h))),
    }
}

/// A trusted TA: embedded, or dynamic and verified.
#[derive(Clone, Copy)]
struct TaInfo<Elf> {
    /// Parsed TA head from .ta_head section
    head: litebox_common_optee::TaHead,
    /// TA security version from the signed bootstrap header; raw ELF defaults to 0.
    ta_svn: u32,
    /// The TA's ELF image
    elf: Elf,
}

impl<'a> TaInfo<&'a [u8]> {
    /// An unsigned TA ELF; `None` if `.ta_head` doesn't parse.
    fn raw(elf: &'a [u8]) -> Option<Self> {
        Some(Self {
            head: litebox_common_optee::parse_ta_head(elf)?,
            // Raw ELF has no signed-header version; preserve the default version.
            ta_svn: 0,
            elf,
        })
    }
}

impl<Elf> TaInfo<Elf> {
    fn map_elf<T>(self, f: impl FnOnce(Elf) -> T) -> TaInfo<T> {
        TaInfo {
            head: self.head,
            ta_svn: self.ta_svn,
            elf: f(self.elf),
        }
    }
}

/// Data structure to maintain a mapping from TA UUIDs to their binary data and flags.
pub(crate) struct TaUuidMap {
    inner: spin::rwlock::RwLock<HashMap<TeeUuid, TaInfo<&'static [u8]>>>,
}

impl TaUuidMap {
    pub(crate) fn new() -> Self {
        Self {
            inner: spin::rwlock::RwLock::new(HashMap::new()),
        }
    }

    /// Returns `false` if out of memory.
    pub(crate) fn insert(&self, ta: TaInfo<&'static [u8]>) -> bool {
        let mut inner = self.inner.write();
        if inner.try_reserve(1).is_err() {
            return false;
        }
        let _replaced = inner.insert(ta.head.uuid, ta);
        true
    }

    pub(crate) fn get(&self, uuid: &TeeUuid) -> Option<TaInfo<&'static [u8]>> {
        self.inner.read().get(uuid).copied()
    }

    pub(crate) fn contains(&self, uuid: &TeeUuid) -> bool {
        self.inner.read().contains_key(uuid)
    }
}

/// Get the TA binaries embedded in the runner image.
fn embedded_ta_uuid_map() -> &'static TaUuidMap {
    static EMBEDDED_TA_UUID_MAP: once_cell::race::OnceBox<TaUuidMap> =
        once_cell::race::OnceBox::new();
    EMBEDDED_TA_UUID_MAP.get_or_init(|| alloc::boxed::Box::new(TaUuidMap::new()))
}

struct TaVerifyKey(rsa::RsaPublicKey);

impl TaVerifyKey {
    fn from_der(der: &[u8]) -> Result<Self, SignedTaError> {
        use x509_cert::{
            Certificate,
            der::{Decode, referenced::OwnedToRef},
        };

        let certificate =
            Certificate::from_der(der).map_err(|_| SignedTaError::InvalidCertificateDer)?;
        rsa::RsaPublicKey::try_from(
            certificate
                .tbs_certificate
                .subject_public_key_info
                .owned_to_ref(),
        )
        .map(Self)
        .map_err(|_| SignedTaError::InvalidCertificatePublicKey)
    }
}

#[derive(Debug, Error)]
enum SignedTaError {
    #[error("invalid X.509 certificate DER")]
    InvalidCertificateDer,
    #[error("X.509 certificate does not contain a valid RSA public key")]
    InvalidCertificatePublicKey,
    #[error("invalid signed TA file")]
    InvalidFile,
    #[error("invalid signed TA header")]
    InvalidHeader,
    #[error("invalid TA magic")]
    InvalidMagic,
    #[error("unsupported signed TA image type")]
    UnsupportedImageType,
    #[error("signed TA hash size {actual} does not match SHA-256 size {expected}")]
    InvalidHashSize { actual: usize, expected: usize },
    #[error("signed TA image hash does not match its contents")]
    HashMismatch,
    #[error("invalid TA ELF binary")]
    InvalidElf,
    #[error("signed TA UUID {signed_uuid:?} does not match ELF UUID {elf_uuid:?}")]
    UuidMismatch {
        signed_uuid: TeeUuid,
        elf_uuid: TeeUuid,
    },
    #[error("invalid PSS signature")]
    InvalidPssSignature,
    #[error("signature verification failed")]
    SignatureVerificationFailed,
    #[error("unsupported TA signature algorithm: {0:#x}")]
    UnsupportedAlgorithm(u32),
}

fn verify_signed_ta<'a>(
    ta_bin: &'a [u8],
    verify_key: Option<&TaVerifyKey>,
) -> Option<TaInfo<&'a [u8]>> {
    let Some(verify_key) = verify_key else {
        litebox_util_log::error!("TA signing certificate is missing or invalid");
        return None;
    };
    parse_and_verify_ta(ta_bin, verify_key)
        .map_err(|error| {
            litebox_util_log::error!(error:% = error; "signed TA verification failed");
        })
        .ok()
}

/// The returned ELF image is the rest of `ta_data` after the signed header.
fn parse_and_verify_ta<'a>(
    ta_data: &'a [u8],
    verify_key: &TaVerifyKey,
) -> Result<TaInfo<&'a [u8]>, SignedTaError> {
    let header_size = core::mem::size_of::<Shdr>();
    if ta_data.len() < header_size {
        return Err(SignedTaError::InvalidFile);
    }
    let signed_header =
        Shdr::read_from_bytes(&ta_data[..header_size]).map_err(|_| SignedTaError::InvalidHeader)?;
    if signed_header.magic != SHDR_MAGIC {
        return Err(SignedTaError::InvalidMagic);
    }
    if signed_header.img_type != SHDR_BOOTSTRAP_TA {
        return Err(SignedTaError::UnsupportedImageType);
    }
    let expected_hash_size = <Sha256 as Digest>::output_size();
    if signed_header.hash_size as usize != expected_hash_size {
        return Err(SignedTaError::InvalidHashSize {
            actual: signed_header.hash_size as usize,
            expected: expected_hash_size,
        });
    }

    let sig_offset = header_size
        .checked_add(signed_header.hash_size as usize)
        .ok_or(SignedTaError::InvalidFile)?;
    let uuid_offset = sig_offset
        .checked_add(signed_header.sig_size as usize)
        .ok_or(SignedTaError::InvalidFile)?;
    let version_offset = uuid_offset
        .checked_add(SHDR_UUID_LEN)
        .ok_or(SignedTaError::InvalidFile)?;
    let img_offset = version_offset
        .checked_add(SHDR_VERSION_LEN)
        .ok_or(SignedTaError::InvalidFile)?;
    let end = img_offset
        .checked_add(signed_header.img_size as usize)
        .ok_or(SignedTaError::InvalidFile)?;
    if end != ta_data.len() {
        return Err(SignedTaError::InvalidFile);
    }

    let sig = &ta_data[sig_offset..uuid_offset];
    let hash = &ta_data[header_size..sig_offset];
    let uuid_and_version = &ta_data[uuid_offset..img_offset];
    let img = &ta_data[img_offset..end];
    let mut hasher = Sha256::new();
    hasher.update(&ta_data[..header_size]);
    hasher.update(uuid_and_version);
    hasher.update(img);
    let message_digest = hasher.finalize();
    if hash != message_digest.as_slice() {
        return Err(SignedTaError::HashMismatch);
    }
    verify_shdr_signature(&message_digest, sig, signed_header.algo, &verify_key.0)?;
    let ta_head = litebox_common_optee::parse_ta_head(img).ok_or(SignedTaError::InvalidElf)?;
    let signed_uuid = TeeUuid::from_bytes(
        uuid_and_version[..SHDR_UUID_LEN]
            .try_into()
            .map_err(|_| SignedTaError::InvalidFile)?,
    );
    if signed_uuid != ta_head.uuid {
        return Err(SignedTaError::UuidMismatch {
            signed_uuid,
            elf_uuid: ta_head.uuid,
        });
    }

    let ta_svn = u32::from_le_bytes(
        uuid_and_version[SHDR_UUID_LEN..]
            .try_into()
            .map_err(|_| SignedTaError::InvalidFile)?,
    );

    Ok(TaInfo {
        head: ta_head,
        ta_svn,
        elf: img,
    })
}

fn verify_shdr_signature(
    message_digest: &[u8],
    signature: &[u8],
    algorithm: u32,
    rsa_public_key: &rsa::RsaPublicKey,
) -> Result<(), SignedTaError> {
    use rsa::signature::hazmat::PrehashVerifier;

    match algorithm {
        TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256 => {
            let verifying_key = rsa::pss::VerifyingKey::<Sha256>::new(rsa_public_key.clone());
            let signature = rsa::pss::Signature::try_from(signature)
                .map_err(|_| SignedTaError::InvalidPssSignature)?;
            verifying_key
                .verify_prehash(message_digest, &signature)
                .map_err(|_| SignedTaError::SignatureVerificationFailed)
        }
        _ => Err(SignedTaError::UnsupportedAlgorithm(algorithm)),
    }
}

/// Per-instance TA state which can be shared between sessions if it is
/// a single-instance multi-session TA. The active session id is carried
/// per entry (see [`Task::current_session_id`]).
struct Task<Platform: OpteeShimPlatform> {
    global: Arc<GlobalState<Platform>>,
    thread: ThreadState,
    /// For the waits of the TA's thread, its only one (e.g., a log message's,
    /// for room in the log file).
    wait_state: WaitState<Platform>,
    /// TA UUID
    ta_app_id: TeeUuid,
    /// TA security version number
    ta_svn: u32,
    /// SHA-256 digest of the TA's ELF image, excluding any signed header.
    ta_digest: TaDigest,
    /// Whether the TA is dynamically loaded
    ta_dynamic: bool,
    /// The image `ta_digest`, `ta_svn` and the TA flags were taken from; every load step must read
    /// it. Released once the TA is prepared. Borrows must not outlive a syscall step.
    ta_elf: RefCell<Option<TaImage>>,
    /// TEE cryptography state map
    tee_cryp_state_map: TeeCrypStateMap,
    /// TEE object map
    tee_obj_map: TeeObjMap,
    /// TA handle to image map
    ta_handle_map: TaHandleMap,
    /// PTA sessions opened by this TA task, mapping each session ID to its PTA.
    pta_sessions: spin::mutex::SpinMutex<HashMap<u32, PseudoTa>>,
    /// TA entry point
    ta_entry_point: Cell<usize>,
    /// TA stack base address
    ta_stack_base_addr: Cell<usize>,
    /// Whether the TA has been prepared
    ta_prepared: Cell<bool>,
    /// Pages left mapped for the TA's syscall trampoline, if any
    ta_trampoline_page_range: Cell<Option<(usize, usize)>>,
    /// TLS base address for x86_64 (stored to restore FS before each TA entry)
    #[cfg(target_arch = "x86_64")]
    tls_base_addr: Cell<usize>,
    // TODO: OP-TEE supports global, persistent objects across sessions. Add these maps if needed.
}

struct ThreadState {
    init_state: Cell<ThreadInitState>,
    /// Whether init has been called. This is used to ensure `handle_init_request`
    /// is invoked at most once.
    initialized: Cell<bool>,
}

impl ThreadState {
    pub fn new() -> Self {
        Self {
            init_state: Cell::new(ThreadInitState::None),
            initialized: Cell::new(false),
        }
    }
}

impl<Platform: OpteeShimPlatform> Drop for Task<Platform> {
    fn drop(&mut self) {
        self.close_all_pta_sessions();
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) enum ThreadInitState {
    #[default]
    None,
    Ldelf {
        ldelf_arg_address: usize,
        entry_point: usize,
        stack_top: usize,
    },
    Ta {
        cmd_id: usize,
        session_id: usize,
        func_id: usize,
        entry_point: usize,
        stack_top: usize,
        layout: TaParamLayout,
    },
}

/// Global session ID pool (Linux pidmap style).
///
/// Uses [`IdPool`](litebox::utils::id_pool::IdPool) for recyclable IDs
/// (1..=MAX_RECYCLABLE_SESSION_ID), with fallback to one-time IDs beyond
/// that range.
///
/// With MAX_RECYCLABLE_SESSION_ID = 65536:
/// - Bitmap memory usage: 65536 bits = 8 KB
/// - Recyclable IDs: 1..=65536 (65536 IDs)
/// - Fallback (non-recyclable) IDs: 65537..=MAX_SESSION_ID (~4.3B IDs)
/// - IDs above MAX_SESSION_ID are reserved for client PTAs.
///
/// Design notes:
/// - A single TA instance can serve many concurrent sessions (no per-instance cap),
///   so the bitmap must cover realistic peak concurrency.
/// - Allocation uses wrap-around scanning for O(n/64) amortized cost; worst-case
///   full scan only occurs when the bitmap is nearly full.
/// - ~8 KB is modest for the secure world and avoids falling into the
///   non-recyclable fallback path under normal workloads. Fallback IDs are
///   a one-way leak (never recycled).
pub(crate) struct SessionIdPool {
    /// Recyclable ID pool. Pool ID `p` maps to session ID `p + 1`.
    pool: litebox::utils::id_pool::IdPool,
    /// Next one-time ID when the recyclable pool is exhausted.
    fallback_next: u32,
    /// Whether all fallback IDs have been issued.
    fallback_exhausted: bool,
}

fn session_id_pool() -> &'static spin::mutex::SpinMutex<SessionIdPool> {
    static POOL: spin::once::Once<spin::mutex::SpinMutex<SessionIdPool>> = spin::once::Once::new();
    POOL.call_once(|| {
        spin::mutex::SpinMutex::new(SessionIdPool {
            pool: litebox::utils::id_pool::IdPool::with_capacity(
                SessionIdPool::MAX_RECYCLABLE_SESSION_ID,
            ),
            fallback_next: SessionIdPool::MAX_RECYCLABLE_SESSION_ID + 1,
            fallback_exhausted: false,
        })
    })
}

impl SessionIdPool {
    /// Maximum recyclable session ID tracked by the bitmap.
    const MAX_RECYCLABLE_SESSION_ID: u32 = 65536;
    /// Maximum allocatable session ID.
    pub(crate) const MAX_SESSION_ID: u32 = u32::MAX - 1;
    /// Allocate a new session ID.
    ///
    /// Returns `None` if all recyclable session IDs are currently in use and
    /// the fallback one-time IDs are exhausted.
    pub fn allocate() -> Option<u32> {
        let mut pool = session_id_pool().lock();
        pool.allocate_inner()
    }

    fn allocate_inner(&mut self) -> Option<u32> {
        // Try recyclable pool first (pool ID 0 → session ID 1, etc.)
        if let Some(id) = self.pool.allocate() {
            return Some(id + 1);
        }

        // Bitmap exhausted - use fallback one-time IDs if available
        if self.fallback_exhausted {
            return None;
        }

        let fallback_id = self.fallback_next;
        if fallback_id == Self::MAX_SESSION_ID {
            self.fallback_exhausted = true;
        } else {
            self.fallback_next = fallback_id + 1;
        }
        Some(fallback_id)
    }

    /// Recycle a session ID for reuse. Fallback IDs are not recycled.
    ///
    /// "Recycled" only marks the bit free; [`IdPool`](litebox::utils::id_pool::IdPool)
    /// is hint+wrap, so the ID is not handed out again until every higher ID
    /// has been allocated first.
    pub fn recycle(session_id: u32) {
        if session_id == 0 || session_id > Self::MAX_RECYCLABLE_SESSION_ID {
            return;
        }

        session_id_pool().lock().pool.recycle(session_id - 1);
    }
}

pub type NormalWorldConstPtr<'a, Platform, T, const ALIGN: usize> =
    litebox::mm::physical_pointers::PhysConstPtr<'a, Platform, T, ALIGN>;
pub type NormalWorldMutPtr<'a, Platform, T, const ALIGN: usize> =
    litebox::mm::physical_pointers::PhysMutPtr<'a, Platform, T, ALIGN>;

#[cfg(test)]
mod test_utils {
    use super::*;

    impl<Platform: OpteeShimPlatform> GlobalState<Platform> {
        /// Make a new task with default values for testing.
        pub(crate) fn new_test_task(self: Arc<Self>) -> Task<Platform> {
            Task {
                global: self.clone(),
                thread: ThreadState::new(),
                wait_state: WaitState::new(self.platform),
                ta_app_id: TeeUuid::default(),
                ta_svn: 0,
                ta_digest: [0; TA_DIGEST_LEN],
                ta_dynamic: false,
                ta_elf: RefCell::new(None),
                tee_cryp_state_map: TeeCrypStateMap::new(),
                tee_obj_map: TeeObjMap::new(),
                ta_handle_map: TaHandleMap::new(),
                pta_sessions: spin::mutex::SpinMutex::new(HashMap::new()),
                ta_entry_point: Cell::new(0),
                ta_stack_base_addr: Cell::new(0),
                ta_prepared: Cell::new(false),
                ta_trampoline_page_range: Cell::new(None),
                #[cfg(target_arch = "x86_64")]
                tls_base_addr: Cell::new(0),
            }
        }
    }
}

#[cfg(test)]
mod dynamic_ta_tests {
    use super::*;
    use core::{str::FromStr, time::Duration};
    use rsa::{
        RsaPrivateKey,
        pkcs8::EncodePublicKey,
        pss::SigningKey,
        rand_core::{CryptoRng, RngCore, impls},
        traits::PublicKeyParts,
    };
    use x509_cert::{
        builder::{Builder, CertificateBuilder, Profile},
        der::Encode,
        name::Name,
        serial_number::SerialNumber,
        spki::SubjectPublicKeyInfoOwned,
        time::Validity,
    };
    use zerocopy::IntoBytes;

    fn test_ta() -> Vec<u8> {
        include_bytes!("../../litebox_runner_optee_on_linux_userland/tests/kmpp-ta.elf").to_vec()
    }

    /// SplitMix64: deterministic, as the tests need only well-distributed bits
    /// for a throwaway key, not secrecy (and test platforms have no CRNG).
    struct TestRng(u64);

    impl RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            impls::next_u32_via_fill(self)
        }

        fn next_u64(&mut self) -> u64 {
            impls::next_u64_via_fill(self)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
            }
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rsa::rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for TestRng {}

    #[test]
    fn raw_elf_requires_unsigned_feature_and_matching_uuid() {
        let elf = test_ta();
        let uuid = litebox_common_optee::parse_ta_head(&elf).unwrap().uuid;
        for cert in [&[][..], b"invalid certificate".as_slice()] {
            let shim = crate::syscalls::tests::shim_builder()
                .with_ta_signing_cert(cert)
                .build();
            assert!(
                shim.0
                    .verify_dynamic_ta(&TeeUuid::NIL, elf.clone())
                    .is_none()
            );
            let ta = shim.0.verify_dynamic_ta(&uuid, elf.clone());
            if cfg!(feature = "allow-unsigned-dynamic-ta") {
                let ta = ta.unwrap();
                assert_eq!(&*ta.elf, elf);
                assert_eq!(ta.ta_svn, 0);
            } else {
                assert!(ta.is_none());
            }
        }
    }

    #[test]
    fn rejects_malformed_signed_container() {
        let shim = crate::syscalls::tests::shim_builder().build();
        let elf = test_ta();
        let uuid = litebox_common_optee::parse_ta_head(&elf).unwrap().uuid;
        let mut signed_like = SHDR_MAGIC.to_le_bytes().to_vec();
        signed_like.extend_from_slice(&elf);
        assert!(shim.0.verify_dynamic_ta(&uuid, signed_like).is_none());
    }

    #[test]
    fn signed_ta_requires_valid_signature_certificate_and_matching_uuid() {
        let builder = crate::syscalls::tests::shim_builder();
        let mut rng = TestRng(0x5eed);
        let private_key = RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let public_key_der = private_key.to_public_key().to_public_key_der().unwrap();
        let public_key = SubjectPublicKeyInfoOwned::try_from(public_key_der.as_bytes()).unwrap();
        let certificate = CertificateBuilder::new(
            Profile::Root,
            SerialNumber::from(1u32),
            Validity::from_now(Duration::from_hours(24)).unwrap(),
            Name::from_str("CN=LiteBox TA Test").unwrap(),
            public_key,
            &SigningKey::<Sha256>::new(private_key.clone()),
        )
        .unwrap()
        .build_with_rng(&mut rng)
        .unwrap();
        let cert = Box::leak(certificate.to_der().unwrap().into_boxed_slice());
        let elf = test_ta();
        let uuid = litebox_common_optee::parse_ta_head(&elf).unwrap().uuid;
        let svn = 7u32;
        let header = Shdr {
            magic: SHDR_MAGIC,
            img_type: SHDR_BOOTSTRAP_TA,
            img_size: u32::try_from(elf.len()).unwrap(),
            algo: TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256,
            hash_size: 32,
            sig_size: u16::try_from(private_key.size()).unwrap(),
        };
        let mut hasher = Sha256::new();
        hasher.update(header.as_bytes());
        hasher.update(uuid.to_bytes());
        hasher.update(svn.to_le_bytes());
        hasher.update(&elf);
        let digest = hasher.finalize();
        let signature = private_key
            .sign_with_rng(&mut rng, rsa::Pss::new::<Sha256>(), &digest)
            .unwrap();
        let mut signed_ta = header.as_bytes().to_vec();
        signed_ta.extend_from_slice(&digest);
        signed_ta.extend_from_slice(&signature);
        signed_ta.extend_from_slice(&uuid.to_bytes());
        signed_ta.extend_from_slice(&svn.to_le_bytes());
        signed_ta.extend_from_slice(&elf);

        for missing_or_invalid_cert in [&[][..], b"invalid certificate".as_slice()] {
            let shim = crate::syscalls::tests::shim_builder()
                .with_ta_signing_cert(missing_or_invalid_cert)
                .build();
            assert!(shim.0.verify_dynamic_ta(&uuid, signed_ta.clone()).is_none());
        }

        let shim = builder.with_ta_signing_cert(cert).build();
        assert!(shim.0.ta_signing_key.is_some());
        assert!(
            shim.0
                .verify_dynamic_ta(&TeeUuid::NIL, signed_ta.clone())
                .is_none()
        );
        let sig_offset = core::mem::size_of::<Shdr>() + usize::from(header.hash_size);
        signed_ta[sig_offset] ^= 1;
        assert!(shim.0.verify_dynamic_ta(&uuid, signed_ta.clone()).is_none());
        signed_ta[sig_offset] ^= 1;
        let ta = shim.0.verify_dynamic_ta(&uuid, signed_ta.clone()).unwrap();
        assert_eq!(&*ta.elf, elf);
        assert_eq!(ta.ta_svn, svn);
        // The signed header stays in front of the ELF.
        assert!(matches!(&ta.elf, TaImage::Dynamic { bin, .. } if *bin == signed_ta));
        assert_eq!(
            shim.0.verify_dynamic_ta(&uuid, elf).is_some(),
            cfg!(feature = "allow-unsigned-dynamic-ta")
        );
    }
}
