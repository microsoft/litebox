// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! OP-TEE's SMC ABI, as a normal world's OP-TEE driver calls the secure world
//! (e.g., LVBS's VTL0 calls VTL1): the SMC functions; OP-TEE messages in
//! normal-world memory, with the shared memory it registers; TA requests, as
//! [`Invocation`]s to a [`TaManager`]'s instances; and TAs from the normal
//! world, which it loads for each new instance through its RPCs (`LOAD_TA`,
//! into shared memory it allocates for the image, `SHM_ALLOC`, and frees,
//! `SHM_FREE`). Ported from `litebox_shim_optee::msg_handler` and the legacy
//! LVBS runner (`litebox_runner_lvbs_legacy`).
//!
//! Normal-world memory is only copied, once per use: messages into a private
//! snapshot before they are parsed, memref inputs before the TA runs, and
//! outputs after.
//!
//! The image a [`Service`] spawns an instance with is the normal world's,
//! untrusted: its spawner must have the instance's runner verify it (e.g., its
//! signature), as the instance policy here comes from its unverified header.
//! A memref that is NULL (`OPTEE_SMC_SEC_CAP_MEMREF_NULL`) reaches the TA as
//! an empty buffer; its output size is reported as is.
//!
//! Calls may come on several CPUs at once: each runs its TA on its own (see
//! [`TaManager`]). One that finds its TA's instance busy returns
//! `OPTEE_SMC_RETURN_ETHREAD_LIMIT`, its message untouched, for the driver to
//! retry it once another call returns, as with the legacy LVBS runner.

use super::ta_manager::{Busy, InstancePolicy, InstanceProcess, TaManager};
use super::{Completion, EntryFunc, InParam, Invocation, NUM_PARAMS, OutParam};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;
use litebox::utils::TruncateExt as _;
use litebox_common_optee::{
    OpteeMessageCommand, OpteeMsgArgs, OpteeMsgArgsHeader, OpteeMsgAttrType, OpteeMsgParamRmem,
    OpteeMsgParamTmem, OpteeRpcArgs, OpteeRpcCommand, OpteeRpcShmType,
    OpteeSecureWorldCapabilities, OpteeSmcArgs, OpteeSmcFunction, OpteeSmcResult,
    OpteeSmcReturnCode, PAGE_SIZE, TeeLogin, TeeOrigin, TeeResult, TeeUuid,
    optee_msg_args_total_size,
};
use spin::mutex::SpinMutex;
use zerocopy::{FromBytes, IntoBytes};

/// OP-TEE's message ABI revision, as `msg_handler` reports it.
const OPTEE_MSG_REVISION_MAJOR: usize = 2;
const OPTEE_MSG_REVISION_MINOR: usize = 0;
const OPTEE_MSG_BUILD_ID: usize = 0;

/// OP-TEE OS's, as `msg_handler` reports them.
const OPTEE_MSG_UID: [u32; 4] = [0x384f_b3e0, 0xe7f8_11e3, 0xaf63_0002, 0xa5d5_c51b];
const OPTEE_MSG_OS_OPTEE_UUID: [u32; 4] = [0x4861_78e0, 0xe7f8_11e3, 0xbc5e_0002, 0xa5d5_c51b];

/// Notifications are not supported.
const MAX_NOTIF_VALUE: usize = 0;

/// The largest memref, shared memory registration, or TA image: a resource
/// policy, as in `msg_handler`.
pub const MAX_MEMREF_SIZE: usize = 8 * 1024 * 1024;
/// At most this many registered shared memory regions at once.
const MAX_SHM_REGIONS: usize = 1024;
/// At most this many TA loads at once.
const MAX_RPCS: usize = 1024;

/// The normal world's physical memory, which the service only copies.
pub trait NormalWorld {
    /// Copies the normal-world memory at physical address `address` into
    /// `buffer`.
    ///
    /// # Errors
    ///
    /// The range is not the normal world's memory, or a copy faulted.
    fn read(&self, address: u64, buffer: &mut [u8]) -> Result<(), BadAddress>;

    /// Copies `data` to the normal-world memory at physical address
    /// `address`; on failure, part of it may have been copied.
    ///
    /// # Errors
    ///
    /// As for [`Self::read`].
    fn write(&self, address: u64, data: &[u8]) -> Result<(), BadAddress>;
}

/// A range not of the normal world's memory, or a copy that faulted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadAddress;

impl From<BadAddress> for OpteeSmcReturnCode {
    fn from(BadAddress: BadAddress) -> Self {
        Self::EBadAddr
    }
}

/// Spawns a started instance of the TA with this UUID, from its image, which
/// is untrusted (see the module docs), or logs why not.
pub type Spawn<P> = Box<dyn Fn(&TeeUuid, &[u8]) -> Result<P, ()> + Send + Sync>;

/// The device-enumeration PTA, which the normal world's driver opens as it
/// probes (`PTA_CMD_GET_DEVICES*`): it lists no devices, as no TA is built in.
/// Its sessions share one ID, which the manager never allocates in practice.
struct DevicePta;

impl DevicePta {
    /// 7011a688-ddde-4053-a5a9-7b3c4ddf13b8
    const UUID: TeeUuid = TeeUuid {
        time_low: 0x7011_a688,
        time_mid: 0xddde,
        time_hi_and_version: 0x4053,
        clock_seq_and_node: [0xa5, 0xa9, 0x7b, 0x3c, 0x4d, 0xdf, 0x13, 0xb8],
    };
    const SESSION: u32 = u32::MAX;
    /// `PTA_CMD_GET_DEVICES`, `_SUPP`, and `_RPMB`.
    const COMMANDS: core::ops::RangeInclusive<u32> = 0..=2;

    fn invoke(request: &Request) -> Completion {
        let result = if !Self::COMMANDS.contains(&request.invocation.cmd_id) {
            TeeResult::NotImplemented
        } else if let [
            InParam::MemrefOutput { .. },
            InParam::None,
            InParam::None,
            InParam::None,
        ] = request.invocation.params
        {
            TeeResult::Success
        } else {
            TeeResult::BadParameters
        };
        let mut params: [OutParam; NUM_PARAMS] = Default::default();
        if result == TeeResult::Success {
            // The empty list.
            params[0] = OutParam::Memref {
                data: Vec::new(),
                size: 0,
            };
        }
        Completion {
            result: result as u32,
            origin: *TeeOrigin::TrustedApp.value(),
            session: Self::SESSION,
            params,
        }
    }
}

/// A view of normal-world shared memory: its pages, the view's offset in the
/// first, and its length. A NULL memref is empty, so it rejects any
/// non-empty access.
#[derive(Clone, Debug)]
struct Shm {
    pages: Box<[u64]>,
    offset: usize,
    len: usize,
    null: bool,
}

impl Shm {
    fn null() -> Self {
        Self {
            pages: Box::new([]),
            offset: 0,
            len: 0,
            null: true,
        }
    }

    fn new(pages: Box<[u64]>, offset: usize, len: usize) -> Result<Self, OpteeSmcReturnCode> {
        let capacity = pages
            .len()
            .checked_mul(PAGE_SIZE)
            .and_then(|size| size.checked_sub(offset));
        if offset >= PAGE_SIZE || capacity.is_none_or(|capacity| len > capacity) {
            return Err(OpteeSmcReturnCode::EBadAddr);
        }
        Ok(Self {
            pages,
            offset,
            len,
            null: false,
        })
    }

    /// Physically contiguous memory (a TMEM parameter's), or a NULL memref.
    fn contiguous(tmem: OpteeMsgParamTmem) -> Result<Self, OpteeSmcReturnCode> {
        if tmem.buf_ptr == 0 {
            // The client's size is ignored, as by OP-TEE OS's `set_tmem_param`.
            return Ok(Self::null());
        }
        let len = memref_size(tmem.size)?;
        let offset = page_offset(tmem.buf_ptr);
        let count = offset
            .checked_add(len)
            .ok_or(OpteeSmcReturnCode::EBadAddr)?
            .div_ceil(PAGE_SIZE);
        let first = tmem.buf_ptr - offset as u64;
        let pages = (0..count as u64)
            .map(|page| {
                page.checked_mul(PAGE_SIZE as u64)
                    .and_then(|bytes| first.checked_add(bytes))
                    .ok_or(OpteeSmcReturnCode::EBadAddr)
            })
            .collect::<Result<_, _>>()?;
        Self::new(pages, offset, len)
    }

    /// `size` bytes at `offset` in the view (an RMEM parameter's).
    fn view(&self, offset: u64, size: u64) -> Result<Self, OpteeSmcReturnCode> {
        let len = memref_size(size)?;
        let offset = usize::try_from(offset).map_err(|_| OpteeSmcReturnCode::EBadAddr)?;
        if offset.checked_add(len).is_none_or(|end| end > self.len) {
            return Err(OpteeSmcReturnCode::EBadAddr);
        }
        if len == 0 {
            return Self::new(Box::new([]), 0, 0);
        }
        let start = self.offset + offset;
        let pages = self.pages[start / PAGE_SIZE..(start + len).div_ceil(PAGE_SIZE)].into();
        Self::new(pages, start % PAGE_SIZE, len)
    }

    /// Calls `copy` for each page's part of `len` bytes at `offset` in the
    /// view, with its physical address and its range within `0..len`.
    fn for_each_part(
        &self,
        offset: usize,
        len: usize,
        mut copy: impl FnMut(u64, core::ops::Range<usize>) -> Result<(), BadAddress>,
    ) -> Result<(), OpteeSmcReturnCode> {
        if offset.checked_add(len).is_none_or(|end| end > self.len) {
            return Err(OpteeSmcReturnCode::EBadAddr);
        }
        let mut done = 0;
        while done < len {
            let at = self.offset + offset + done;
            let part = (PAGE_SIZE - at % PAGE_SIZE).min(len - done);
            copy(
                self.pages[at / PAGE_SIZE] + (at % PAGE_SIZE) as u64,
                done..done + part,
            )?;
            done += part;
        }
        Ok(())
    }

    fn read(
        &self,
        normal_world: &impl NormalWorld,
        offset: usize,
        buffer: &mut [u8],
    ) -> Result<(), OpteeSmcReturnCode> {
        self.for_each_part(offset, buffer.len(), |address, part| {
            normal_world.read(address, &mut buffer[part])
        })
    }

    fn write(
        &self,
        normal_world: &impl NormalWorld,
        offset: usize,
        data: &[u8],
    ) -> Result<(), OpteeSmcReturnCode> {
        self.for_each_part(offset, data.len(), |address, part| {
            normal_world.write(address, &data[part])
        })
    }

    /// The physical address of byte `offset` of the view.
    fn address(&self, offset: usize) -> Result<u64, OpteeSmcReturnCode> {
        let at = self
            .offset
            .checked_add(offset)
            .ok_or(OpteeSmcReturnCode::EBadAddr)?;
        let page = self
            .pages
            .get(at / PAGE_SIZE)
            .ok_or(OpteeSmcReturnCode::EBadAddr)?;
        Ok(page + (at % PAGE_SIZE) as u64)
    }
}

fn page_offset(address: u64) -> usize {
    (address % PAGE_SIZE as u64).trunc()
}

fn memref_size(size: u64) -> Result<usize, OpteeSmcReturnCode> {
    usize::try_from(size)
        .ok()
        .filter(|&size| size <= MAX_MEMREF_SIZE)
        .ok_or(OpteeSmcReturnCode::ENomem)
}

/// Where a message is: the normal world's physical address, and, for
/// `CALL_WITH_REGD_ARG`, its registered shared memory and offset there, after
/// which its RPC message goes.
#[derive(Clone, Copy, Debug)]
struct Location {
    address: u64,
    registered: Option<(u64, usize)>,
}

/// A TA request, decoded from a message.
struct Request {
    /// `OpenSession`'s target.
    ta: Option<TeeUuid>,
    invocation: Invocation,
    /// Each memref parameter's shared memory.
    shm: [Option<Shm>; NUM_PARAMS],
}

/// A TA load in progress, between the RPCs of one `OpenSession`.
struct Rpc {
    ta: TeeUuid,
    /// The registered shared memory the message is in, and its offset there.
    shm_ref: u64,
    offset: usize,
    stage: RpcStage,
}

enum RpcStage {
    /// The normal world reports the image's size.
    LoadTaSize,
    /// It allocates shared memory for it.
    ShmAlloc { size: u64 },
    /// It copies the image there.
    LoadTaBinary { size: u64, shm_ref: u64 },
    /// It frees the memory; then the session opens with the image, or fails.
    ShmFree {
        image: Result<Vec<u8>, OpteeSmcReturnCode>,
    },
}

#[derive(Default)]
struct Rpcs {
    live: BTreeMap<u32, Rpc>,
    next: u32,
}

impl Rpcs {
    /// A nonzero ID, as the normal world returns it; below [`MAX_RPCS`] live.
    fn insert(&mut self, rpc: Rpc) -> u32 {
        loop {
            self.next = self.next.wrapping_add(1);
            if self.next != 0 && !self.live.contains_key(&self.next) {
                break;
            }
        }
        self.live.insert(self.next, rpc);
        self.next
    }
}

/// Why a TA request did not complete.
enum Unserved {
    /// Its TA must be loaded first.
    LoadTa(TeeUuid),
    /// Its TA's instance runs another request (see [`Busy`]).
    Busy,
    Failed(OpteeSmcReturnCode),
}

impl From<OpteeSmcReturnCode> for Unserved {
    fn from(code: OpteeSmcReturnCode) -> Self {
        Self::Failed(code)
    }
}

pub struct Service<N, P> {
    normal_world: N,
    shm: SpinMutex<BTreeMap<u64, Shm>>,
    rpcs: SpinMutex<Rpcs>,
    tas: TaManager<P>,
    spawn: Spawn<P>,
}

impl<N: NormalWorld, P: InstanceProcess> Service<N, P> {
    pub fn new(normal_world: N, spawn: Spawn<P>) -> Self {
        Self {
            normal_world,
            shm: SpinMutex::new(BTreeMap::new()),
            rpcs: SpinMutex::new(Rpcs::default()),
            tas: TaManager::new(),
            spawn,
        }
    }

    /// Live TA instances.
    pub fn instance_count(&self) -> usize {
        self.tas.instance_count()
    }

    /// Serves the SMC whose arguments are at `smc_args`, a normal-world
    /// physical address, where the results then are.
    ///
    /// # Errors
    ///
    /// The arguments cannot be read or written.
    pub fn handle(&self, smc_args: u64) -> Result<(), BadAddress> {
        let mut bytes = [0u8; size_of::<OpteeSmcArgs>()];
        self.normal_world.read(smc_args, &mut bytes)?;
        let smc = OpteeSmcArgs::read_from_bytes(&bytes).map_err(|_| BadAddress)?;
        let reply = self.smc(smc);
        self.normal_world.write(smc_args, reply.as_bytes())
    }

    fn smc(&self, mut smc: OpteeSmcArgs) -> OpteeSmcArgs {
        let function = match smc.func_id() {
            Ok(function) => function,
            Err(code) => return failed(smc, code),
        };
        log::debug!("OP-TEE SMC {function:?}");
        let result = match function {
            OpteeSmcFunction::CallWithArg | OpteeSmcFunction::CallWithRpcArg => {
                return self.call(smc, function);
            }
            OpteeSmcFunction::CallWithRegdArg => return self.call(smc, function),
            OpteeSmcFunction::ReturnFromRpc => return self.return_from_rpc(smc),
            OpteeSmcFunction::ExchangeCapabilities => OpteeSmcResult::ExchangeCapabilities {
                status: OpteeSmcReturnCode::Ok,
                capabilities: OpteeSecureWorldCapabilities::DYNAMIC_SHM
                    | OpteeSecureWorldCapabilities::MEMREF_NULL
                    | OpteeSecureWorldCapabilities::RPC_ARG,
                max_notif_value: MAX_NOTIF_VALUE,
                data: OpteeRpcArgs::MAX_RPC_ARG_PARAM_COUNT,
            },
            OpteeSmcFunction::DisableShmCache => OpteeSmcResult::DisableShmCache {
                status: OpteeSmcReturnCode::ENotAvail,
                shm_upper32: 0,
                shm_lower32: 0,
            },
            OpteeSmcFunction::GetOsUuid => OpteeSmcResult::Uuid {
                data: &OPTEE_MSG_OS_OPTEE_UUID,
            },
            OpteeSmcFunction::CallsUid => OpteeSmcResult::Uuid {
                data: &OPTEE_MSG_UID,
            },
            OpteeSmcFunction::GetOsRevision => OpteeSmcResult::OsRevision {
                major: OPTEE_MSG_REVISION_MAJOR,
                minor: OPTEE_MSG_REVISION_MINOR,
                build_id: OPTEE_MSG_BUILD_ID,
            },
            OpteeSmcFunction::CallsRevision => OpteeSmcResult::Revision {
                major: OPTEE_MSG_REVISION_MAJOR,
                minor: OPTEE_MSG_REVISION_MINOR,
            },
            _ => {
                smc.set_return_code(OpteeSmcReturnCode::UnknownFunction);
                return smc;
            }
        };
        result.into()
    }

    /// `CALL_WITH_ARG`, `CALL_WITH_RPC_ARG`, and `CALL_WITH_REGD_ARG`.
    fn call(&self, smc: OpteeSmcArgs, function: OpteeSmcFunction) -> OpteeSmcArgs {
        let read = match function {
            OpteeSmcFunction::CallWithRegdArg => smc
                .optee_regd_shm_ref_and_offset()
                .and_then(|(shm_ref, offset)| self.read_registered(shm_ref, offset)),
            _ => smc.optee_msg_args_phys_addr().and_then(|address| {
                self.read_message(address, function == OpteeSmcFunction::CallWithRpcArg)
            }),
        };
        let Ok((mut message, rpc, location)) = read else {
            return failed(smc, OpteeSmcReturnCode::EBadCmd);
        };
        log::debug!("OP-TEE message {:?}", message.cmd);
        match message.cmd {
            OpteeMessageCommand::OpenSession
            | OpteeMessageCommand::InvokeCommand
            | OpteeMessageCommand::CloseSession => {}
            _ => {
                let result = self.non_ta_message(&message);
                message.ret = if result.is_ok() {
                    TeeResult::Success
                } else {
                    TeeResult::BadParameters
                };
                message.ret_origin = TeeOrigin::Tee;
                return match (result, self.write_message(&message, location.address)) {
                    (Ok(()), Ok(())) => returned(smc, OpteeSmcReturnCode::Ok),
                    (Err(code), _) | (_, Err(code)) => failed(smc, code),
                };
            }
        }
        match self.ta_message(&mut message, location, None) {
            Ok(()) => returned(smc, OpteeSmcReturnCode::Ok),
            Err(Unserved::Failed(code)) => failed(smc, code),
            Err(Unserved::Busy) => failed(smc, OpteeSmcReturnCode::EThreadLimit),
            Err(Unserved::LoadTa(ta)) => {
                // A TA load needs RPCs, whose messages follow this one in
                // registered shared memory.
                let (Some(mut rpc), Some((shm_ref, offset))) = (rpc, location.registered) else {
                    if rpc.is_none() {
                        message.session = 0;
                        message.ret = TeeResult::ItemNotFound;
                        message.ret_origin = TeeOrigin::Tee;
                        return match self.write_message(&message, location.address) {
                            Ok(()) => returned(smc, OpteeSmcReturnCode::Ok),
                            Err(code) => failed(smc, code),
                        };
                    }
                    return failed(smc, OpteeSmcReturnCode::EBadCmd);
                };
                if let Err(code) = rpc.prepare_load_ta_rpc(ta, None) {
                    return failed(smc, code);
                }
                let state = Rpc {
                    ta,
                    shm_ref,
                    offset,
                    stage: RpcStage::LoadTaSize,
                };
                self.start_rpc(smc, None, state, &message, &rpc)
            }
        }
    }

    /// Publishes `rpc` (its request, at `stage`), for the normal world to
    /// return from with its ID: `id`, for a load's later RPCs, or a new one.
    fn start_rpc(
        &self,
        mut smc: OpteeSmcArgs,
        id: Option<u32>,
        state: Rpc,
        message: &OpteeMsgArgs,
        rpc: &OpteeRpcArgs,
    ) -> OpteeSmcArgs {
        if let Err(code) = self.write_rpc(state.shm_ref, state.offset, message, rpc) {
            Self::abandon(&self.shm, &state);
            return failed(smc, code);
        }
        let mut rpcs = self.rpcs.lock();
        let id = match id {
            Some(id) => {
                rpcs.live.insert(id, state);
                id
            }
            None if rpcs.live.len() >= MAX_RPCS => {
                drop(rpcs);
                Self::abandon(&self.shm, &state);
                return failed(smc, OpteeSmcReturnCode::EThreadLimit);
            }
            None => rpcs.insert(state),
        };
        smc.set_rpc_context_id(id);
        returned(smc, OpteeSmcReturnCode::RpcCmd)
    }

    /// Forgets the RPC shared memory of a TA load that ends early.
    fn abandon(shm: &SpinMutex<BTreeMap<u64, Shm>>, rpc: &Rpc) {
        if let RpcStage::LoadTaBinary { shm_ref, .. } = rpc.stage {
            shm.lock().remove(&shm_ref);
        }
    }

    /// `RETURN_FROM_RPC`: the TA load's next RPC, or, after the last, the
    /// `OpenSession` with its image.
    fn return_from_rpc(&self, smc: OpteeSmcArgs) -> OpteeSmcArgs {
        let Ok(id) = smc.get_rpc_context_id() else {
            return failed(smc, OpteeSmcReturnCode::EBadCmd);
        };
        let Some(load) = self.rpcs.lock().live.remove(&id) else {
            return failed(smc, OpteeSmcReturnCode::EBadCmd);
        };
        let Ok((mut message, Some(mut rpc), location)) =
            self.read_registered(load.shm_ref, load.offset)
        else {
            Self::abandon(&self.shm, &load);
            return failed(smc, OpteeSmcReturnCode::EBadCmd);
        };
        let Rpc {
            ta,
            shm_ref,
            offset,
            stage,
        } = load;
        let next = match stage {
            RpcStage::LoadTaSize => Self::loaded_ta_size(&mut rpc),
            RpcStage::ShmAlloc { size } => Ok(self.allocated(ta, size, &mut rpc)),
            RpcStage::LoadTaBinary { size, shm_ref } => {
                Ok(self.loaded_ta_binary(size, shm_ref, &mut rpc))
            }
            RpcStage::ShmFree { image } => {
                if rpc.cmd != OpteeRpcCommand::ShmFree
                    || rpc.ret != TeeResult::Success
                    || rpc.num_params != 1
                {
                    return failed(smc, OpteeSmcReturnCode::EBadCmd);
                }
                let result = match &image {
                    Ok(image) => self.ta_message(&mut message, location, Some(image)),
                    Err(code) => Err(Unserved::Failed(*code)),
                };
                return match result {
                    Ok(()) => returned(smc, OpteeSmcReturnCode::Ok),
                    // The TA was just loaded.
                    Err(Unserved::LoadTa(_)) => failed(smc, OpteeSmcReturnCode::EBadCmd),
                    Err(Unserved::Failed(code)) => failed(smc, code),
                    // The driver returns from the RPC again: the open, with the
                    // image, waits for it.
                    Err(Unserved::Busy) => {
                        self.rpcs.lock().live.insert(
                            id,
                            Rpc {
                                ta,
                                shm_ref,
                                offset,
                                stage: RpcStage::ShmFree { image },
                            },
                        );
                        failed(smc, OpteeSmcReturnCode::EThreadLimit)
                    }
                };
            }
        };
        match next {
            Ok(next) => self.start_rpc(
                smc,
                Some(id),
                Rpc {
                    ta,
                    shm_ref,
                    offset,
                    stage: next,
                },
                &message,
                &rpc,
            ),
            Err(code) => failed(smc, code),
        }
    }

    /// After the first `LOAD_TA`: allocates shared memory for the image.
    fn loaded_ta_size(rpc: &mut OpteeRpcArgs) -> Result<RpcStage, OpteeSmcReturnCode> {
        let size = rpc.load_ta_size_response()?;
        log::debug!("loading a TA of {size} bytes");
        memref_size(size).map_err(|_| OpteeSmcReturnCode::EBadCmd)?;
        rpc.prepare_shm_alloc_rpc(OpteeRpcShmType::Appl, size)?;
        Ok(RpcStage::ShmAlloc { size })
    }

    /// After `SHM_ALLOC`: has the normal world copy the image there, or, if
    /// the memory is unusable, free it.
    fn allocated(&self, ta: TeeUuid, size: u64, rpc: &mut OpteeRpcArgs) -> RpcStage {
        let tmem = match rpc.shm_alloc_response(size) {
            Ok(tmem) => tmem,
            Err(code) => {
                return RpcStage::ShmFree { image: Err(code) };
            }
        };
        let registered = memref_size(tmem.size)
            .map_err(|_| OpteeSmcReturnCode::EBadCmd)
            .and_then(|_| self.register_page_list(tmem));
        let next = registered.and_then(|()| {
            rpc.prepare_load_ta_rpc(
                ta,
                Some(OpteeMsgParamRmem {
                    offs: 0,
                    size,
                    shm_ref: tmem.shm_ref,
                }),
            )
        });
        match next {
            Ok(()) => RpcStage::LoadTaBinary {
                size,
                shm_ref: tmem.shm_ref,
            },
            Err(code) => {
                if registered.is_ok() {
                    self.shm.lock().remove(&tmem.shm_ref);
                }
                Self::free(tmem.shm_ref, Err(code), rpc)
            }
        }
    }

    /// After the second `LOAD_TA`: copies the image, and frees its memory.
    fn loaded_ta_binary(&self, size: u64, shm_ref: u64, rpc: &mut OpteeRpcArgs) -> RpcStage {
        let image = rpc.load_ta_binary_response(shm_ref, size).and_then(|rmem| {
            let len = memref_size(rmem.size)?;
            let shm = self
                .shm
                .lock()
                .get(&shm_ref)
                .cloned()
                .ok_or(OpteeSmcReturnCode::EBadAddr)?;
            // Normal-world controlled: allocated fallibly.
            let mut image = Vec::new();
            image
                .try_reserve_exact(len)
                .map_err(|_| OpteeSmcReturnCode::ENomem)?;
            image.resize(len, 0);
            shm.read(&self.normal_world, 0, &mut image)?;
            Ok(image)
        });
        self.shm.lock().remove(&shm_ref);
        Self::free(shm_ref, image, rpc)
    }

    /// Has the normal world free the image's memory, then completes with
    /// `image` (see [`RpcStage::ShmFree`]).
    fn free(
        shm_ref: u64,
        image: Result<Vec<u8>, OpteeSmcReturnCode>,
        rpc: &mut OpteeRpcArgs,
    ) -> RpcStage {
        match rpc.prepare_shm_free_rpc(OpteeRpcShmType::Appl, shm_ref) {
            Ok(()) => RpcStage::ShmFree { image },
            // As if it was freed.
            Err(code) => RpcStage::ShmFree { image: Err(code) },
        }
    }

    /// Serves a TA request, and writes its results to the normal world.
    fn ta_message(
        &self,
        message: &mut OpteeMsgArgs,
        location: Location,
        image: Option<&[u8]>,
    ) -> Result<(), Unserved> {
        // As OP-TEE OS's `copy_in_params`: parameters it cannot take (e.g., a
        // memref past its shared memory, or too large) are the request's
        // `BAD_PARAMETERS`, from the TEE.
        let request = match self.decode(message) {
            Ok(request) => request,
            Err(code) => {
                log::debug!("OP-TEE request refused: {code:?}");
                message.ret = TeeResult::BadParameters;
                message.ret_origin = TeeOrigin::Tee;
                self.write_message(message, location.address)?;
                return Ok(());
            }
        };
        let completion = match (request.invocation.func, request.ta) {
            (EntryFunc::OpenSession, Some(DevicePta::UUID)) => Completion {
                result: TeeResult::Success as u32,
                origin: *TeeOrigin::TrustedApp.value(),
                session: DevicePta::SESSION,
                params: Default::default(),
            },
            (EntryFunc::InvokeCommand, _) if request.invocation.session == DevicePta::SESSION => {
                DevicePta::invoke(&request)
            }
            (EntryFunc::CloseSession, _) if request.invocation.session == DevicePta::SESSION => {
                Completion {
                    result: TeeResult::Success as u32,
                    origin: *TeeOrigin::Tee.value(),
                    session: DevicePta::SESSION,
                    params: Default::default(),
                }
            }
            (EntryFunc::OpenSession, Some(ta)) => self.open_session(ta, &request, image)?,
            (EntryFunc::OpenSession, None) => unreachable!("an open names its TA"),
            (EntryFunc::InvokeCommand | EntryFunc::CloseSession, _) => self
                .tas
                .call(&TeeUuid::NIL, request.invocation.clone(), no_spawn)
                .map_err(|Busy| Unserved::Busy)?,
        };
        self.write_back(message, &request, &completion)?;
        self.write_message(message, location.address)?;
        Ok(())
    }

    fn open_session(
        &self,
        ta: TeeUuid,
        request: &Request,
        image: Option<&[u8]>,
    ) -> Result<Completion, Unserved> {
        let invocation = request.invocation.clone();
        // Unless the instance ends meanwhile: then the open fails.
        if !self.tas.would_spawn(&ta) {
            return self
                .tas
                .call(&ta, invocation, no_spawn)
                .map_err(|Busy| Unserved::Busy);
        }
        let Some(image) = image else {
            return Err(Unserved::LoadTa(ta));
        };
        let Some(policy) = instance_policy(&ta, image) else {
            log::warn!("TA {ta:?}: its image is not a TA of this UUID");
            return Ok(Completion {
                result: TeeResult::SecurityError as u32,
                origin: *TeeOrigin::Tee.value(),
                session: 0,
                params: Default::default(),
            });
        };
        self.tas.register(ta, policy);
        self.tas
            .call(&ta, invocation, |uuid| (self.spawn)(uuid, image))
            .map_err(|Busy| Unserved::Busy)
    }

    /// Decodes a TA request, with its memref inputs.
    fn decode(&self, message: &OpteeMsgArgs) -> Result<Request, OpteeSmcReturnCode> {
        let func = match message.cmd {
            OpteeMessageCommand::OpenSession => EntryFunc::OpenSession,
            OpteeMessageCommand::InvokeCommand => EntryFunc::InvokeCommand,
            OpteeMessageCommand::CloseSession => EntryFunc::CloseSession,
            _ => return Err(OpteeSmcReturnCode::EBadCmd),
        };
        let count = message.num_params as usize;
        let skip = if func == EntryFunc::OpenSession { 2 } else { 0 };
        if count < skip || count - skip > NUM_PARAMS {
            return Err(OpteeSmcReturnCode::EBadCmd);
        }
        let (ta, login, client_uuid) = if func == EntryFunc::OpenSession {
            // As the Linux driver lays them out: the TA's UUID; then the
            // client's, meaningful only for REE-derived logins, and its login.
            let ta = message.get_meta_param_value(0)?;
            let client = message.get_meta_param_value(1)?;
            let login = u32::try_from(client.c)
                .ok()
                .and_then(|login| TeeLogin::try_from(login).ok())
                .ok_or(OpteeSmcReturnCode::EBadCmd)?;
            let client_uuid = match login {
                TeeLogin::Public | TeeLogin::ReeKernel => TeeUuid::NIL,
                TeeLogin::User
                | TeeLogin::Group
                | TeeLogin::Application
                | TeeLogin::ApplicationUser
                | TeeLogin::ApplicationGroup => TeeUuid::from_u64_array([client.a, client.b]),
                // Only a TA calling a TA, never the normal world.
                TeeLogin::TrustedApp => return Err(OpteeSmcReturnCode::EBadCmd),
            };
            (
                Some(TeeUuid::from_u64_array([ta.a, ta.b])),
                login,
                client_uuid,
            )
        } else {
            (None, TeeLogin::Public, TeeUuid::NIL)
        };
        let mut params: [InParam; NUM_PARAMS] = Default::default();
        let mut shm: [Option<Shm>; NUM_PARAMS] = Default::default();
        for (index, param) in message.params[skip..count].iter().enumerate() {
            // Only `OpenSession`'s first two are meta, as in OP-TEE OS's
            // `copy_in_params`.
            if param.is_meta() {
                return Err(OpteeSmcReturnCode::EBadCmd);
            }
            let value = || param.get_param_value().ok_or(OpteeSmcReturnCode::EBadCmd);
            let memory = || match param.attr_type() {
                OpteeMsgAttrType::TmemInput
                | OpteeMsgAttrType::TmemOutput
                | OpteeMsgAttrType::TmemInout => {
                    Shm::contiguous(param.get_param_tmem().ok_or(OpteeSmcReturnCode::EBadCmd)?)
                }
                _ => {
                    let rmem = param.get_param_rmem().ok_or(OpteeSmcReturnCode::EBadCmd)?;
                    self.shm
                        .lock()
                        .get(&rmem.shm_ref)
                        .ok_or(OpteeSmcReturnCode::ENotAvail)?
                        .view(rmem.offs, rmem.size)
                }
            };
            params[index] = match param.attr_type() {
                OpteeMsgAttrType::None => InParam::None,
                OpteeMsgAttrType::ValueInput => {
                    let value = value()?;
                    InParam::ValueInput {
                        a: value.a,
                        b: value.b,
                    }
                }
                OpteeMsgAttrType::ValueOutput => InParam::ValueOutput,
                OpteeMsgAttrType::ValueInout => {
                    let value = value()?;
                    InParam::ValueInout {
                        a: value.a,
                        b: value.b,
                    }
                }
                OpteeMsgAttrType::TmemInput | OpteeMsgAttrType::RmemInput => {
                    let memory = memory()?;
                    let data = self.copy_in(&memory)?;
                    shm[index] = Some(memory);
                    InParam::MemrefInput(data)
                }
                OpteeMsgAttrType::TmemOutput | OpteeMsgAttrType::RmemOutput => {
                    let memory = memory()?;
                    let capacity = memory.len;
                    shm[index] = Some(memory);
                    InParam::MemrefOutput { capacity }
                }
                OpteeMsgAttrType::TmemInout | OpteeMsgAttrType::RmemInout => {
                    let memory = memory()?;
                    let data = self.copy_in(&memory)?;
                    let capacity = memory.len;
                    shm[index] = Some(memory);
                    InParam::MemrefInout { data, capacity }
                }
                _ => return Err(OpteeSmcReturnCode::EBadCmd),
            };
        }
        Ok(Request {
            ta,
            invocation: Invocation {
                func,
                session: message.session,
                cmd_id: message.func,
                login,
                client_uuid,
                params,
            },
            shm,
        })
    }

    /// A memref's input data, allocated fallibly.
    fn copy_in(&self, shm: &Shm) -> Result<Vec<u8>, OpteeSmcReturnCode> {
        let mut data = Vec::new();
        data.try_reserve_exact(shm.len)
            .map_err(|_| OpteeSmcReturnCode::ENomem)?;
        data.resize(shm.len, 0);
        shm.read(&self.normal_world, 0, &mut data)?;
        Ok(data)
    }

    /// Writes `completion`'s results into `message`, and its memref outputs to
    /// their shared memory: as OP-TEE's `copy_out_param`, by the request's
    /// parameter types, but for `TARGET_DEAD`, which writes back only the
    /// result. `c` of a value is kept.
    ///
    /// # Errors
    ///
    /// A `SUCCESS` memref size exceeds its shared memory (a client may trust
    /// it), or a copy fails. `message` is then unchanged, but memref data
    /// copied before stays.
    fn write_back(
        &self,
        message: &mut OpteeMsgArgs,
        request: &Request,
        completion: &Completion,
    ) -> Result<(), OpteeSmcReturnCode> {
        let mut staged = *message;
        let result = TeeResult::try_from(completion.result).unwrap_or(TeeResult::GenericError);
        staged.ret = result;
        staged.ret_origin = TeeOrigin::read_from_bytes(completion.origin.as_bytes())
            .expect("any value is an origin");
        if request.invocation.func == EntryFunc::OpenSession {
            staged.session = completion.session;
        }
        if result != TeeResult::TargetDead {
            let skip = if request.invocation.func == EntryFunc::OpenSession {
                2
            } else {
                0
            };
            for (index, (sent, output)) in request
                .invocation
                .params
                .iter()
                .zip(&completion.params)
                .enumerate()
            {
                let wire = index + skip;
                match (sent, output) {
                    (
                        InParam::ValueOutput | InParam::ValueInout { .. },
                        &OutParam::Value { a, b },
                    ) => {
                        let mut value = staged.get_param_value(wire)?;
                        value.a = a;
                        value.b = b;
                        staged.set_param_value(wire, value)?;
                    }
                    (
                        InParam::MemrefOutput { .. } | InParam::MemrefInout { .. },
                        OutParam::Memref { data, size },
                    ) => {
                        let shm = request.shm[index]
                            .as_ref()
                            .ok_or(OpteeSmcReturnCode::EBadAddr)?;
                        let fits = usize::try_from(*size).is_ok_and(|size| size <= shm.len);
                        if shm.null {
                            // Nothing to copy, nor a buffer to bound the size.
                        } else if fits {
                            let len = data.len().min((*size).trunc());
                            shm.write(&self.normal_world, 0, &data[..len])?;
                        } else if result == TeeResult::Success {
                            return Err(OpteeSmcReturnCode::EBadAddr);
                        }
                        staged.set_param_memref_size(wire, *size)?;
                    }
                    _ => {}
                }
            }
        }
        *message = staged;
        Ok(())
    }

    /// `REGISTER_SHM` and `UNREGISTER_SHM`; others are unsupported.
    fn non_ta_message(&self, message: &OpteeMsgArgs) -> Result<(), OpteeSmcReturnCode> {
        message.validate()?;
        match message.cmd {
            OpteeMessageCommand::RegisterShm => {
                let tmem = message.get_param_tmem(0)?;
                if tmem.buf_ptr == 0 || tmem.size == 0 || tmem.shm_ref == 0 {
                    return Err(OpteeSmcReturnCode::EBadAddr);
                }
                self.register_page_list(tmem)
            }
            OpteeMessageCommand::UnregisterShm => {
                let rmem = message.get_param_rmem(0)?;
                if rmem.shm_ref == 0 {
                    return Err(OpteeSmcReturnCode::EBadAddr);
                }
                self.shm
                    .lock()
                    .remove(&rmem.shm_ref)
                    .map(drop)
                    .ok_or(OpteeSmcReturnCode::EBadAddr)
            }
            command => {
                log::debug!("unsupported OP-TEE message {command:?}");
                Err(OpteeSmcReturnCode::EBadCmd)
            }
        }
    }

    /// Registers the shared memory of `tmem`, whose `buf_ptr` is the physical
    /// address of its page list, plus the offset of its data in its first page
    /// (as the Linux driver's `optee_fill_pages_list`): pages of 511 page
    /// addresses, then the next such page's, zero ended.
    fn register_page_list(&self, tmem: OpteeMsgParamTmem) -> Result<(), OpteeSmcReturnCode> {
        const ENTRIES: usize = PAGE_SIZE / size_of::<u64>() - 1;
        let len = memref_size(tmem.size)?;
        let offset = page_offset(tmem.buf_ptr);
        let count = offset
            .checked_add(len)
            .ok_or(OpteeSmcReturnCode::ENomem)?
            .div_ceil(PAGE_SIZE);
        let mut pages = Vec::with_capacity(count);
        let mut visited = BTreeSet::new();
        let mut list = tmem.buf_ptr - offset as u64;
        while pages.len() < count {
            if !visited.insert(list) {
                return Err(OpteeSmcReturnCode::EBadAddr);
            }
            let mut entries = [0u64; ENTRIES + 1];
            self.normal_world.read(list, entries.as_mut_bytes())?;
            let before = pages.len();
            for &page in entries[..ENTRIES].iter().take_while(|&&page| page != 0) {
                if pages.len() == count {
                    break;
                }
                if page_offset(page) != 0 {
                    return Err(OpteeSmcReturnCode::EBadAddr);
                }
                pages.push(page);
            }
            let next = entries[ENTRIES];
            if pages.len() < count && (pages.len() == before || next == 0 || page_offset(next) != 0)
            {
                return Err(OpteeSmcReturnCode::EBadAddr);
            }
            list = next;
        }
        let shm = Shm::new(pages.into_boxed_slice(), offset, len)?;
        let mut registered = self.shm.lock();
        if registered.contains_key(&tmem.shm_ref) {
            return Err(OpteeSmcReturnCode::ENotAvail);
        }
        if registered.len() >= MAX_SHM_REGIONS {
            return Err(OpteeSmcReturnCode::ENomem);
        }
        registered.insert(tmem.shm_ref, shm);
        Ok(())
    }

    /// Reads a message at `address`, and, with `rpc`, the RPC message after
    /// it: a snapshot of the most they can take, then parsed, so that the
    /// normal world cannot change what was checked.
    fn read_message(
        &self,
        address: u64,
        rpc: bool,
    ) -> Result<(OpteeMsgArgs, Option<OpteeRpcArgs>, Location), OpteeSmcReturnCode> {
        let mut snapshot = vec![0; snapshot_size(rpc)];
        self.normal_world.read(address, &mut snapshot)?;
        let (message, rpc) = parse_message(&snapshot, rpc)?;
        Ok((
            message,
            rpc,
            Location {
                address,
                registered: None,
            },
        ))
    }

    /// As [`Self::read_message`], always with the RPC message, at `offset` in
    /// registered shared memory.
    fn read_registered(
        &self,
        shm_ref: u64,
        offset: usize,
    ) -> Result<(OpteeMsgArgs, Option<OpteeRpcArgs>, Location), OpteeSmcReturnCode> {
        let shm = self
            .shm
            .lock()
            .get(&shm_ref)
            .cloned()
            .ok_or(OpteeSmcReturnCode::EBadAddr)?;
        let mut snapshot = vec![0; snapshot_size(true)];
        shm.read(&self.normal_world, offset, &mut snapshot)?;
        let (message, rpc) = parse_message(&snapshot, true)?;
        // Written back here, as the Linux driver's messages do not cross a page.
        let address = shm.address(offset)?;
        Ok((
            message,
            rpc,
            Location {
                address,
                registered: Some((shm_ref, offset)),
            },
        ))
    }

    fn write_message(
        &self,
        message: &OpteeMsgArgs,
        address: u64,
    ) -> Result<(), OpteeSmcReturnCode> {
        let mut bytes = vec![0; optee_msg_args_total_size(message.num_params)];
        message.serialize(&mut bytes)?;
        self.normal_world.write(address, &bytes)?;
        Ok(())
    }

    /// Writes `rpc` after `message`, at `offset` in registered shared memory.
    fn write_rpc(
        &self,
        shm_ref: u64,
        offset: usize,
        message: &OpteeMsgArgs,
        rpc: &OpteeRpcArgs,
    ) -> Result<(), OpteeSmcReturnCode> {
        let shm = self
            .shm
            .lock()
            .get(&shm_ref)
            .cloned()
            .ok_or(OpteeSmcReturnCode::EBadAddr)?;
        let at = offset
            .checked_add(optee_msg_args_total_size(message.num_params))
            .ok_or(OpteeSmcReturnCode::EBadAddr)?;
        let mut bytes = vec![0; optee_msg_args_total_size(rpc.num_params)];
        rpc.serialize(&mut bytes)?;
        shm.write(&self.normal_world, at, &bytes)
    }
}

/// The most a message, and its RPC message, take.
fn snapshot_size(rpc: bool) -> usize {
    let message = optee_msg_args_total_size(OpteeMsgArgs::MAX_ARG_PARAM_COUNT.trunc());
    if rpc {
        message + optee_msg_args_total_size(OpteeRpcArgs::MAX_RPC_ARG_PARAM_COUNT.trunc())
    } else {
        message
    }
}

/// Parses a snapshot (see [`snapshot_size`]); the RPC message is after the
/// message's own parameters, as the Linux driver lays them out.
fn parse_message(
    snapshot: &[u8],
    rpc: bool,
) -> Result<(OpteeMsgArgs, Option<OpteeRpcArgs>), OpteeSmcReturnCode> {
    let header = OpteeMsgArgsHeader::read_from_prefix(snapshot)
        .map_err(|_| OpteeSmcReturnCode::EBadAddr)?
        .0;
    if header.num_params as usize > OpteeMsgArgs::MAX_ARG_PARAM_COUNT {
        return Err(OpteeSmcReturnCode::EBadCmd);
    }
    let size = optee_msg_args_total_size(header.num_params);
    let message = OpteeMsgArgs::from_header_and_raw_params(
        &header,
        &snapshot[size_of::<OpteeMsgArgsHeader>()..size],
    )?;
    let rpc = if rpc {
        let rest = &snapshot[size..];
        let header = OpteeMsgArgsHeader::read_from_prefix(rest)
            .map_err(|_| OpteeSmcReturnCode::EBadAddr)?
            .0;
        Some(OpteeRpcArgs::from_header_and_raw_params(
            &header,
            &rest[size_of::<OpteeMsgArgsHeader>()..],
        )?)
    } else {
        None
    };
    Ok((message, rpc))
}

/// A TA's instance policy, from the header of `image`, a signed TA (whose
/// signature its instance checks) or a raw ELF one, if it is a TA of `ta`.
fn instance_policy(ta: &TeeUuid, image: &[u8]) -> Option<InstancePolicy> {
    let elf = signed_ta_elf(image).unwrap_or(image);
    let head = litebox_common_optee::parse_ta_head(elf).filter(|head| head.uuid == *ta)?;
    Some(InstancePolicy {
        single_instance: head.flags.is_single_instance(),
        multi_session: head.flags.is_multi_session(),
        keep_alive: head.flags.is_keep_alive(),
    })
}

/// The ELF of a signed TA (`shdr`, then its hash, signature, UUID, and
/// version), unverified; `None` if `image` is not one.
fn signed_ta_elf(image: &[u8]) -> Option<&[u8]> {
    use litebox_common_optee::{SHDR_MAGIC, SHDR_UUID_LEN, SHDR_VERSION_LEN, Shdr};
    let (header, _) = Shdr::read_from_prefix(image).ok()?;
    if header.magic != SHDR_MAGIC {
        return None;
    }
    let start = size_of::<Shdr>()
        + usize::from(header.hash_size)
        + usize::from(header.sig_size)
        + SHDR_UUID_LEN
        + SHDR_VERSION_LEN;
    image.get(start..start.checked_add(header.img_size as usize)?)
}

/// For calls that spawn no instance: an open that would fails.
fn no_spawn<P>(_ta: &TeeUuid) -> Result<P, ()> {
    Err(())
}

/// `smc` with `code`.
fn failed(mut smc: OpteeSmcArgs, code: OpteeSmcReturnCode) -> OpteeSmcArgs {
    log::debug!("OP-TEE SMC failed: {code:?}");
    smc.set_return_code(code);
    smc
}

fn returned(mut smc: OpteeSmcArgs, code: OpteeSmcReturnCode) -> OpteeSmcArgs {
    smc.set_return_code(code);
    smc
}

#[cfg(test)]
mod tests;
