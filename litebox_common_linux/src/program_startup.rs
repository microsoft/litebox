// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Bounded Linux process startup payloads, which start a child in a fresh runner after
//! constrained `vfork` transfer or `fork`.

use alloc::boxed::Box;
use alloc::ffi::CString;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use litebox_broker_protocol::process::MAX_PROCESS_BOOTSTRAP_SIZE;
use zerocopy::{FromBytes, IntoBytes};

use crate::GuestVectorState;
use crate::signal::{NSIG, SigAction, SigAltStack, SigSet, Siginfo, Signal};
use crate::vmem::VmFlags;
use crate::{PtRegs, ResourceLimitValues, TASK_COMM_LEN};
#[cfg(target_arch = "aarch64")]
use litebox::arch::aarch64::vector::SveVectorLength;

const HEADER_SIZE: usize = size_of::<u8>()
    + size_of::<[u32; 12]>()
    + size_of::<[u64; 2]>()
    + size_of::<ResourceLimitValues>()
    + size_of::<u8>()
    + if cfg!(target_arch = "aarch64") {
        size_of::<u8>()
    } else {
        0
    };
/// Working directory requested by an initial program launcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InheritedCwd {
    /// Absolute startup path.
    Path(String),
}

/// Size of a memory region's start, end, and flags.
const FORK_REGION_SIZE: usize = size_of::<[u64; 2]>() + size_of::<u32>();
const PROGRAM_STARTUP_TAG: u8 = 2;
const FORK_STARTUP_TAG: u8 = 3;

/// Linux startup of a child process in a fresh runner.
pub enum LinuxProcessStartup {
    /// Load a program, as `execve` does.
    Program(Box<LinuxProgramStartup>),
    /// Continue a process duplicated by `fork`.
    Fork(Box<LinuxForkStartup>),
}

impl LinuxProcessStartup {
    /// Decodes and validates a bounded broker payload produced by
    /// [`LinuxProgramStartup::encode`] or [`LinuxForkStartup::encode`].
    pub fn decode(payload: &[u8]) -> Result<Self, LinuxProgramStartupError> {
        match payload.first() {
            Some(&PROGRAM_STARTUP_TAG) => {
                LinuxProgramStartup::decode(payload).map(|startup| Self::Program(Box::new(startup)))
            }
            Some(&FORK_STARTUP_TAG) => {
                LinuxForkStartup::decode(payload).map(|startup| Self::Fork(Box::new(startup)))
            }
            _ => Err(LinuxProgramStartupError::Malformed),
        }
    }
}

/// Linux program state needed to load a child in a fresh runner.
///
/// Platform-managed architectural context is intentionally outside this payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxProgramStartup {
    /// Real user ID.
    pub uid: u32,
    /// Effective user ID.
    pub euid: u32,
    /// Real group ID.
    pub gid: u32,
    /// Effective group ID.
    pub egid: u32,
    /// Supplementary group IDs, strictly ascending.
    pub groups: Vec<u32>,
    /// Signals blocked across `execve`.
    pub blocked_signals: SigSet,
    /// Signals whose ignored disposition survives `execve`.
    pub ignored_signals: SigSet,
    /// Signals pending at `execve`, which survive it.
    pub pending_signals: PendingSignalQueues,
    /// File mode creation mask, with only permission bits set.
    pub umask: u32,
    /// Resource limits, which survive `execve`.
    pub resource_limits: ResourceLimitValues,
    /// Whether the thread calling `execve` has `no_new_privs` set, which the program keeps.
    pub no_new_privs: bool,
    /// Whether the thread calling `execve` has `PR_SVE_VL_INHERIT` set, which the program keeps.
    #[cfg(target_arch = "aarch64")]
    pub sve_vl_inherit: bool,
    /// Executable path, resolved from the inherited working directory if relative.
    pub path: String,
    /// The filename the program was executed with, which Linux exposes as `AT_EXECFN`.
    ///
    /// It is as `execve` received it, possibly naming a script rather than its interpreter.
    pub execfn: String,
    /// Program arguments.
    pub argv: Vec<CString>,
    /// Program environment.
    pub envp: Vec<CString>,
}

/// Queued signals pending for a process that starts a program, with each instance's `siginfo`.
///
/// Each queue keeps the order of real-time instances and contains at most one instance of each
/// standard signal. Signal numbers must be valid Linux signals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PendingSignalQueues {
    /// Signals pending for the process, which any of its threads may take.
    pub process: Vec<Siginfo>,
    /// Signals pending for the thread that starts the program, which becomes its main thread.
    pub thread: Vec<Siginfo>,
}

/// Linux process state needed to continue a child duplicated by `fork` in a fresh runner.
///
/// For copy-based fork, the child's memory contents travel separately, in a process image holding
/// the contents of each region that [has contents](ForkMemoryRegion::has_contents) back to back,
/// in region order. Native fork reuses the inherited memory manager instead.
#[derive(Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the flags are independent parts of the forked thread's state"
)]
pub struct LinuxForkStartup {
    /// Real, effective, saved and filesystem user IDs.
    pub uids: [u32; 4],
    /// Real, effective, saved and filesystem group IDs.
    pub gids: [u32; 4],
    /// Supplementary group IDs, strictly ascending.
    pub groups: Vec<u32>,
    /// Whether the permitted capability set is full rather than empty.
    pub permitted: bool,
    /// Whether the effective capability set holds the filesystem capabilities.
    pub effective_fs: bool,
    /// Whether the effective capability set holds the other capabilities.
    pub effective_other: bool,
    /// File mode creation mask, with only permission bits set.
    pub umask: u32,
    /// Resource limits.
    pub resource_limits: ResourceLimitValues,
    /// Whether the process is dumpable (`PR_SET_DUMPABLE`).
    pub dumpable: bool,
    /// Whether the thread calling `fork` has `no_new_privs` set, which the child copies.
    pub no_new_privs: bool,
    /// Command name.
    pub comm: [u8; TASK_COMM_LEN],
    /// Blocked signals.
    pub blocked_signals: SigSet,
    /// Signal dispositions, indexed by signal number minus one.
    pub signal_actions: [SigAction; NSIG],
    /// Alternate signal stack.
    pub alternate_signal_stack: SigAltStack,
    /// Registers at the `fork` system call, which the child returns from.
    pub registers: PtRegs,
    /// Floating-point and vector state at the `fork` system call.
    pub vector_state: GuestVectorState,
    /// Whether the thread calling `fork` has `PR_SVE_VL_INHERIT` set, which the child copies.
    #[cfg(target_arch = "aarch64")]
    pub sve_vl_inherit: bool,
    /// Thread pointer, such as the FS base on x86-64 or `TPIDR_EL0` on AArch64.
    pub thread_pointer: usize,
    /// The parent's system call entry point, which the child's must match because the
    /// duplicated code calls it.
    pub syscall_entry_point: usize,
    /// Address where the child stores its thread ID, or zero.
    pub set_child_tid: usize,
    /// Address the child clears and wakes when it exits, or zero.
    pub clear_child_tid: usize,
    /// Initial program break for copy-based fork, or zero to retain the inherited state.
    pub initial_program_break: usize,
    /// Current program break for copy-based fork, or zero for native fork.
    pub program_break: usize,
    /// Memory regions for copy-based fork, in strictly ascending address order.
    ///
    /// Native fork leaves this empty because the inherited manager already owns the mappings.
    pub regions: Vec<ForkMemoryRegion>,
}

/// A memory region of a process duplicated by `fork`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkMemoryRegion {
    /// Page-aligned addresses.
    pub range: Range<usize>,
    /// Region flags.
    pub flags: VmFlags,
}

impl ForkMemoryRegion {
    /// Returns whether the region's contents are in the process image, which holds those of
    /// every region with any access permission or [`VmFlags::VM_HAS_CONTENTS`]. Any other
    /// region starts zero-filled.
    pub fn has_contents(&self) -> bool {
        self.flags
            .intersects(VmFlags::VM_ACCESS_FLAGS | VmFlags::VM_HAS_CONTENTS)
    }
}

/// Invalid or unsupported Linux program startup data.
#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum LinuxProgramStartupError {
    /// The startup exceeds the bounded payload size.
    #[error("Linux program startup is too large")]
    TooLarge,
    /// The startup payload is malformed.
    #[error("malformed Linux program startup")]
    Malformed,
    /// The executable path is empty or not a UTF-8 path without NUL.
    #[error("invalid Linux program path")]
    InvalidPath,
    /// The execution filename is not a UTF-8 string without NUL.
    #[error("invalid Linux program execution filename")]
    InvalidExecfn,
    /// The file mode creation mask has bits other than permission bits.
    #[error("invalid Linux program umask")]
    InvalidUmask,
    /// A resource's soft limit exceeds its hard limit.
    #[error("invalid Linux program resource limits")]
    InvalidResourceLimits,
    /// An argument or environment string contains an interior NUL.
    #[error("invalid Linux program string")]
    InvalidString,
}

impl LinuxProgramStartup {
    /// Encodes this startup into the bounded broker payload.
    pub fn encode(&self) -> Result<Vec<u8>, LinuxProgramStartupError> {
        validate(self)?;
        let encoded_len = encoded_len(self)?;
        let mut output = Vec::new();
        output
            .try_reserve_exact(encoded_len)
            .map_err(|_| LinuxProgramStartupError::TooLarge)?;
        output.push(PROGRAM_STARTUP_TAG);
        push_u32(&mut output, self.uid);
        push_u32(&mut output, self.euid);
        push_u32(&mut output, self.gid);
        push_u32(&mut output, self.egid);
        push_groups(&mut output, &self.groups)?;
        push_u64(&mut output, self.blocked_signals.as_u64());
        push_u64(&mut output, self.ignored_signals.as_u64());
        push_u32(&mut output, self.umask);
        output.extend_from_slice(self.resource_limits.as_bytes());
        output.push(u8::from(self.no_new_privs));
        #[cfg(target_arch = "aarch64")]
        output.push(u8::from(self.sve_vl_inherit));
        push_u32(
            &mut output,
            u32::try_from(self.path.len()).map_err(|_| LinuxProgramStartupError::TooLarge)?,
        );
        push_u32(
            &mut output,
            u32::try_from(self.execfn.len()).map_err(|_| LinuxProgramStartupError::TooLarge)?,
        );
        push_u32(
            &mut output,
            u32::try_from(self.argv.len()).map_err(|_| LinuxProgramStartupError::TooLarge)?,
        );
        push_u32(
            &mut output,
            u32::try_from(self.envp.len()).map_err(|_| LinuxProgramStartupError::TooLarge)?,
        );
        for queue in [&self.pending_signals.process, &self.pending_signals.thread] {
            push_u32(
                &mut output,
                u32::try_from(queue.len()).map_err(|_| LinuxProgramStartupError::TooLarge)?,
            );
        }
        output.extend_from_slice(self.path.as_bytes());
        output.extend_from_slice(self.execfn.as_bytes());
        for value in self.argv.iter().chain(&self.envp) {
            let value = value.as_bytes();
            push_u32(
                &mut output,
                u32::try_from(value.len()).map_err(|_| LinuxProgramStartupError::TooLarge)?,
            );
            output.extend_from_slice(value);
        }
        for siginfo in self
            .pending_signals
            .process
            .iter()
            .chain(&self.pending_signals.thread)
        {
            output.extend_from_slice(siginfo.as_bytes());
        }
        debug_assert_eq!(output.len(), encoded_len);
        Ok(output)
    }

    /// Decodes and validates a bounded broker payload.
    fn decode(payload: &[u8]) -> Result<Self, LinuxProgramStartupError> {
        if payload.len() < HEADER_SIZE || payload.len() > MAX_PROCESS_BOOTSTRAP_SIZE as usize {
            return Err(LinuxProgramStartupError::Malformed);
        }
        let mut input = payload;
        if read_u8(&mut input)? != PROGRAM_STARTUP_TAG {
            return Err(LinuxProgramStartupError::Malformed);
        }
        let real_user_id = read_u32(&mut input)?;
        let effective_user_id = read_u32(&mut input)?;
        let real_group_id = read_u32(&mut input)?;
        let effective_group_id = read_u32(&mut input)?;
        let groups = read_groups(&mut input)?;
        let blocked_signals = SigSet::from_u64(read_u64(&mut input)?);
        let ignored_signals = SigSet::from_u64(read_u64(&mut input)?);
        let umask = read_u32(&mut input)?;
        let resource_limits = read_value(&mut input)?;
        let no_new_privs = read_bool(&mut input)?;
        #[cfg(target_arch = "aarch64")]
        let sve_vl_inherit = read_bool(&mut input)?;
        let path_length = usize::try_from(read_u32(&mut input)?)
            .map_err(|_| LinuxProgramStartupError::Malformed)?;
        let execfn_length = usize::try_from(read_u32(&mut input)?)
            .map_err(|_| LinuxProgramStartupError::Malformed)?;
        let argv_count = usize::try_from(read_u32(&mut input)?)
            .map_err(|_| LinuxProgramStartupError::Malformed)?;
        let envp_count = usize::try_from(read_u32(&mut input)?)
            .map_err(|_| LinuxProgramStartupError::Malformed)?;
        let process_signal_count = usize::try_from(read_u32(&mut input)?)
            .map_err(|_| LinuxProgramStartupError::Malformed)?;
        let thread_signal_count = usize::try_from(read_u32(&mut input)?)
            .map_err(|_| LinuxProgramStartupError::Malformed)?;
        let path_bytes = take_bytes(&mut input, path_length)?;
        let path = core::str::from_utf8(path_bytes)
            .map_err(|_| LinuxProgramStartupError::InvalidPath)?
            .into();
        let execfn = core::str::from_utf8(take_bytes(&mut input, execfn_length)?)
            .map_err(|_| LinuxProgramStartupError::InvalidExecfn)?
            .into();
        let value_count = argv_count
            .checked_add(envp_count)
            .ok_or(LinuxProgramStartupError::Malformed)?;
        if value_count > input.len() / size_of::<u32>() {
            return Err(LinuxProgramStartupError::Malformed);
        }
        let mut values = Vec::new();
        values
            .try_reserve_exact(value_count)
            .map_err(|_| LinuxProgramStartupError::TooLarge)?;
        for _ in 0..value_count {
            let length = usize::try_from(read_u32(&mut input)?)
                .map_err(|_| LinuxProgramStartupError::Malformed)?;
            values.push(
                CString::new(take_bytes(&mut input, length)?)
                    .map_err(|_| LinuxProgramStartupError::InvalidString)?,
            );
        }
        let pending_signals = PendingSignalQueues {
            process: read_signals(&mut input, process_signal_count)?,
            thread: read_signals(&mut input, thread_signal_count)?,
        };
        if !input.is_empty() {
            return Err(LinuxProgramStartupError::Malformed);
        }
        let envp = values.split_off(argv_count);
        let startup = Self {
            uid: real_user_id,
            euid: effective_user_id,
            gid: real_group_id,
            egid: effective_group_id,
            groups,
            blocked_signals,
            ignored_signals,
            pending_signals,
            umask,
            resource_limits,
            no_new_privs,
            #[cfg(target_arch = "aarch64")]
            sve_vl_inherit,
            path,
            execfn,
            argv: values,
            envp,
        };
        validate(&startup)?;
        Ok(startup)
    }
}

impl LinuxForkStartup {
    /// Encodes this startup into the bounded broker payload.
    pub fn encode(&self) -> Result<Vec<u8>, LinuxProgramStartupError> {
        validate_fork(self)?;
        let mut output = Vec::new();
        output.push(FORK_STARTUP_TAG);
        for id in self.uids.into_iter().chain(self.gids) {
            push_u32(&mut output, id);
        }
        push_groups(&mut output, &self.groups)?;
        for held in [self.permitted, self.effective_fs, self.effective_other] {
            output.push(u8::from(held));
        }
        push_u32(&mut output, self.umask);
        output.extend_from_slice(&self.comm);
        push_u64(&mut output, self.blocked_signals.as_u64());
        output.extend_from_slice(self.signal_actions.as_bytes());
        output.extend_from_slice(self.alternate_signal_stack.as_bytes());
        output.extend_from_slice(self.registers.as_bytes());
        #[cfg(any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        ))]
        push_vector_state(&mut output, &self.vector_state);
        #[cfg(target_arch = "aarch64")]
        output.push(u8::from(self.sve_vl_inherit));
        for value in [
            self.thread_pointer,
            self.syscall_entry_point,
            self.set_child_tid,
            self.clear_child_tid,
            self.initial_program_break,
            self.program_break,
        ] {
            push_u64(&mut output, value as u64);
        }
        output.extend_from_slice(self.resource_limits.as_bytes());
        output.push(u8::from(self.dumpable));
        output.push(u8::from(self.no_new_privs));
        push_u32(
            &mut output,
            u32::try_from(self.regions.len()).map_err(|_| LinuxProgramStartupError::TooLarge)?,
        );
        for region in &self.regions {
            push_u64(&mut output, region.range.start as u64);
            push_u64(&mut output, region.range.end as u64);
            push_u32(&mut output, region.flags.bits());
        }
        if output.len() > MAX_PROCESS_BOOTSTRAP_SIZE as usize {
            return Err(LinuxProgramStartupError::TooLarge);
        }
        Ok(output)
    }

    /// Decodes and validates a bounded broker payload.
    fn decode(payload: &[u8]) -> Result<Self, LinuxProgramStartupError> {
        if payload.len() > MAX_PROCESS_BOOTSTRAP_SIZE as usize {
            return Err(LinuxProgramStartupError::Malformed);
        }
        let mut input = payload;
        if read_u8(&mut input)? != FORK_STARTUP_TAG {
            return Err(LinuxProgramStartupError::Malformed);
        }
        let mut read_ids = || -> Result<[u32; 4], LinuxProgramStartupError> {
            Ok([
                read_u32(&mut input)?,
                read_u32(&mut input)?,
                read_u32(&mut input)?,
                read_u32(&mut input)?,
            ])
        };
        let uids = read_ids()?;
        let gids = read_ids()?;
        let groups = read_groups(&mut input)?;
        let permitted = read_bool(&mut input)?;
        let effective_fs = read_bool(&mut input)?;
        let effective_other = read_bool(&mut input)?;
        let umask = read_u32(&mut input)?;
        let comm = take_bytes(&mut input, TASK_COMM_LEN)?
            .try_into()
            .map_err(|_| LinuxProgramStartupError::Malformed)?;
        let blocked_signals = SigSet::from_u64(read_u64(&mut input)?);
        let signal_actions = read_value(&mut input)?;
        let alternate_signal_stack = read_value(&mut input)?;
        let registers = read_value(&mut input)?;
        #[cfg(any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        ))]
        let vector_state = read_vector_state(&mut input)?;
        #[cfg(target_arch = "aarch64")]
        let sve_vl_inherit = read_bool(&mut input)?;
        let thread_pointer = read_usize(&mut input)?;
        let syscall_entry_point = read_usize(&mut input)?;
        let set_child_tid = read_usize(&mut input)?;
        let clear_child_tid = read_usize(&mut input)?;
        let initial_program_break = read_usize(&mut input)?;
        let program_break = read_usize(&mut input)?;
        let resource_limits = read_value(&mut input)?;
        let dumpable = read_bool(&mut input)?;
        let no_new_privs = read_bool(&mut input)?;
        let region_count = usize::try_from(read_u32(&mut input)?)
            .map_err(|_| LinuxProgramStartupError::Malformed)?;
        if region_count > input.len() / FORK_REGION_SIZE {
            return Err(LinuxProgramStartupError::Malformed);
        }
        let mut regions = Vec::with_capacity(region_count);
        for _ in 0..region_count {
            let start = read_usize(&mut input)?;
            let end = read_usize(&mut input)?;
            let flags = VmFlags::from_bits(read_u32(&mut input)?)
                .ok_or(LinuxProgramStartupError::Malformed)?;
            regions.push(ForkMemoryRegion {
                range: start..end,
                flags,
            });
        }
        if !input.is_empty() {
            return Err(LinuxProgramStartupError::Malformed);
        }
        let startup = Self {
            uids,
            gids,
            groups,
            permitted,
            effective_fs,
            effective_other,
            umask,
            resource_limits,
            dumpable,
            no_new_privs,
            comm,
            blocked_signals,
            signal_actions,
            alternate_signal_stack,
            registers,
            #[cfg(any(
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "x86_64"
            ))]
            vector_state,
            #[cfg(not(any(
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "x86_64"
            )))]
            vector_state: (),
            #[cfg(target_arch = "aarch64")]
            sve_vl_inherit,
            thread_pointer,
            syscall_entry_point,
            set_child_tid,
            clear_child_tid,
            initial_program_break,
            program_break,
            regions,
        };
        validate_fork(&startup)?;
        Ok(startup)
    }
}

fn validate(startup: &LinuxProgramStartup) -> Result<(), LinuxProgramStartupError> {
    if startup.path.is_empty() || startup.path.as_bytes().contains(&0) {
        return Err(LinuxProgramStartupError::InvalidPath);
    }
    if startup.execfn.as_bytes().contains(&0) {
        return Err(LinuxProgramStartupError::InvalidExecfn);
    }
    if startup.umask & !0o777 != 0 {
        return Err(LinuxProgramStartupError::InvalidUmask);
    }
    validate_groups(&startup.groups)?;
    for queue in [
        &startup.pending_signals.process,
        &startup.pending_signals.thread,
    ] {
        let mut seen = SigSet::empty();
        for info in queue {
            let signal =
                Signal::try_from(info.signo).map_err(|_| LinuxProgramStartupError::Malformed)?;
            if !signal.is_rt_signal() && seen.contains(signal) {
                return Err(LinuxProgramStartupError::Malformed);
            }
            seen.add(signal);
        }
    }
    validate_resource_limits(&startup.resource_limits)
}

fn validate_fork(startup: &LinuxForkStartup) -> Result<(), LinuxProgramStartupError> {
    if startup.umask & !0o777 != 0 {
        return Err(LinuxProgramStartupError::InvalidUmask);
    }
    validate_groups(&startup.groups)?;
    validate_resource_limits(&startup.resource_limits)?;
    let mut previous_end = 0;
    for region in &startup.regions {
        if region.range.start < previous_end || region.range.start >= region.range.end {
            return Err(LinuxProgramStartupError::Malformed);
        }
        previous_end = region.range.end;
    }
    Ok(())
}

fn validate_groups(groups: &[u32]) -> Result<(), LinuxProgramStartupError> {
    if groups.is_sorted_by(|a, b| a < b) {
        Ok(())
    } else {
        Err(LinuxProgramStartupError::Malformed)
    }
}

fn validate_resource_limits(limits: &ResourceLimitValues) -> Result<(), LinuxProgramStartupError> {
    if limits.iter().any(|limit| limit.rlim_cur > limit.rlim_max) {
        return Err(LinuxProgramStartupError::InvalidResourceLimits);
    }
    Ok(())
}

fn encoded_len(startup: &LinuxProgramStartup) -> Result<usize, LinuxProgramStartupError> {
    let mut length = startup
        .groups
        .len()
        .checked_mul(size_of::<u32>())
        .and_then(|length| length.checked_add(HEADER_SIZE))
        .and_then(|length| length.checked_add(startup.path.len()))
        .and_then(|length| length.checked_add(startup.execfn.len()))
        .ok_or(LinuxProgramStartupError::TooLarge)?;
    if length > MAX_PROCESS_BOOTSTRAP_SIZE as usize {
        return Err(LinuxProgramStartupError::TooLarge);
    }
    for queue in [
        &startup.pending_signals.process,
        &startup.pending_signals.thread,
    ] {
        length = queue
            .len()
            .checked_mul(size_of::<Siginfo>())
            .and_then(|queue_length| length.checked_add(queue_length))
            .ok_or(LinuxProgramStartupError::TooLarge)?;
        if length > MAX_PROCESS_BOOTSTRAP_SIZE as usize {
            return Err(LinuxProgramStartupError::TooLarge);
        }
    }
    for value in startup.argv.iter().chain(&startup.envp) {
        length = length
            .checked_add(size_of::<u32>())
            .and_then(|length| length.checked_add(value.as_bytes().len()))
            .ok_or(LinuxProgramStartupError::TooLarge)?;
        if length > MAX_PROCESS_BOOTSTRAP_SIZE as usize {
            return Err(LinuxProgramStartupError::TooLarge);
        }
    }
    Ok(length)
}

fn push_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn push_groups(output: &mut Vec<u8>, groups: &[u32]) -> Result<(), LinuxProgramStartupError> {
    push_u32(
        output,
        u32::try_from(groups.len()).map_err(|_| LinuxProgramStartupError::TooLarge)?,
    );
    for &group in groups {
        push_u32(output, group);
    }
    Ok(())
}

fn read_groups(input: &mut &[u8]) -> Result<Vec<u32>, LinuxProgramStartupError> {
    let count =
        usize::try_from(read_u32(input)?).map_err(|_| LinuxProgramStartupError::Malformed)?;
    if count > input.len() / size_of::<u32>() {
        return Err(LinuxProgramStartupError::Malformed);
    }
    (0..count).map(|_| read_u32(input)).collect()
}

fn read_signals(input: &mut &[u8], count: usize) -> Result<Vec<Siginfo>, LinuxProgramStartupError> {
    let length = count
        .checked_mul(size_of::<Siginfo>())
        .ok_or(LinuxProgramStartupError::Malformed)?;
    let mut bytes = take_bytes(input, length)?;
    let mut signals = Vec::new();
    signals
        .try_reserve_exact(count)
        .map_err(|_| LinuxProgramStartupError::TooLarge)?;
    for _ in 0..count {
        signals.push(read_value(&mut bytes)?);
    }
    Ok(signals)
}

fn push_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn read_u8(input: &mut &[u8]) -> Result<u8, LinuxProgramStartupError> {
    Ok(take_bytes(input, size_of::<u8>())?[0])
}

fn read_bool(input: &mut &[u8]) -> Result<bool, LinuxProgramStartupError> {
    match read_u8(input)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(LinuxProgramStartupError::Malformed),
    }
}

/// Appends `state`'s SVE vector length (0 for none) and its length-delimited area bytes, without
/// the SVE payload unless SVE is live.
#[cfg(target_arch = "aarch64")]
fn push_vector_state(output: &mut Vec<u8>, state: &GuestVectorState) {
    push_u32(output, state.sve_vl().map_or(0, |vl| u32::from(vl.bytes())));
    let bytes = if state.sve_payload().is_some() {
        state.as_bytes()
    } else {
        &state.as_bytes()[..GuestVectorState::SVE_PAYLOAD_OFFSET]
    };
    push_u32(
        output,
        u32::try_from(bytes.len()).expect("vector area length must fit in u32"),
    );
    output.extend_from_slice(bytes);
}

#[cfg(target_arch = "aarch64")]
fn read_vector_state(input: &mut &[u8]) -> Result<GuestVectorState, LinuxProgramStartupError> {
    let vl = match read_u32(input)? {
        0 => None,
        vl => Some(
            u16::try_from(vl)
                .ok()
                .and_then(SveVectorLength::new)
                .ok_or(LinuxProgramStartupError::Malformed)?,
        ),
    };
    let length =
        usize::try_from(read_u32(input)?).map_err(|_| LinuxProgramStartupError::Malformed)?;
    let bytes = take_bytes(input, length)?;
    let state = if length == GuestVectorState::SVE_PAYLOAD_OFFSET {
        GuestVectorState::from_bytes(bytes, None).map(|header| {
            let mut state = GuestVectorState::initial(vl);
            state.copy_from(&header);
            state
        })
    } else {
        GuestVectorState::from_bytes(bytes, vl)
    };
    state.ok_or(LinuxProgramStartupError::Malformed)
}

/// Appends a length-delimited standard-layout XSAVE area.
#[cfg(target_arch = "x86_64")]
fn push_vector_state(output: &mut Vec<u8>, state: &GuestVectorState) {
    push_u32(
        output,
        u32::try_from(state.as_bytes().len()).expect("XSAVE area length must fit in u32"),
    );
    output.extend_from_slice(state.as_bytes());
}

#[cfg(target_arch = "x86_64")]
fn read_vector_state(input: &mut &[u8]) -> Result<GuestVectorState, LinuxProgramStartupError> {
    let length =
        usize::try_from(read_u32(input)?).map_err(|_| LinuxProgramStartupError::Malformed)?;
    let bytes = take_bytes(input, length)?;
    let layout = litebox::arch::x86_64::xstate::XsaveLayout::get();
    GuestVectorState::from_bytes(bytes, layout).ok_or(LinuxProgramStartupError::Malformed)
}

/// Appends the fixed-size F/D state.
#[cfg(target_arch = "riscv64")]
fn push_vector_state(output: &mut Vec<u8>, state: &GuestVectorState) {
    output.extend_from_slice(state.as_bytes());
}

#[cfg(target_arch = "riscv64")]
fn read_vector_state(input: &mut &[u8]) -> Result<GuestVectorState, LinuxProgramStartupError> {
    read_value(input)
}

fn read_u32(input: &mut &[u8]) -> Result<u32, LinuxProgramStartupError> {
    let bytes = take_bytes(input, size_of::<u32>())?;
    Ok(u32::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| LinuxProgramStartupError::Malformed)?,
    ))
}

fn read_u64(input: &mut &[u8]) -> Result<u64, LinuxProgramStartupError> {
    let bytes = take_bytes(input, size_of::<u64>())?;
    Ok(u64::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| LinuxProgramStartupError::Malformed)?,
    ))
}

fn read_usize(input: &mut &[u8]) -> Result<usize, LinuxProgramStartupError> {
    usize::try_from(read_u64(input)?).map_err(|_| LinuxProgramStartupError::Malformed)
}

fn read_value<T: FromBytes>(input: &mut &[u8]) -> Result<T, LinuxProgramStartupError> {
    T::read_from_bytes(take_bytes(input, size_of::<T>())?)
        .map_err(|_| LinuxProgramStartupError::Malformed)
}

fn take_bytes<'a>(
    input: &mut &'a [u8],
    length: usize,
) -> Result<&'a [u8], LinuxProgramStartupError> {
    if length > input.len() {
        return Err(LinuxProgramStartupError::Malformed);
    }
    let (value, remaining) = input.split_at(length);
    *input = remaining;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signal::{SI_USER, SiginfoData};
    use alloc::vec;

    fn resource_limits() -> ResourceLimitValues {
        core::array::from_fn(|index| crate::Rlimit {
            rlim_cur: index,
            rlim_max: if index % 2 == 0 { usize::MAX } else { index },
        })
    }

    fn siginfo(signal: Signal, pid: i32) -> Siginfo {
        Siginfo {
            signo: signal.as_i32(),
            errno: 0,
            code: SI_USER,
            #[cfg(target_pointer_width = "64")]
            __pad: 0,
            data: SiginfoData::new_kill(pid, 1000),
        }
    }

    fn program_startup() -> LinuxProgramStartup {
        LinuxProgramStartup {
            uid: 0,
            euid: 0,
            gid: 0,
            egid: 0,
            groups: Vec::new(),
            blocked_signals: SigSet::empty(),
            ignored_signals: SigSet::empty(),
            pending_signals: PendingSignalQueues::default(),
            umask: 0o022,
            resource_limits: resource_limits(),
            no_new_privs: false,
            #[cfg(target_arch = "aarch64")]
            sve_vl_inherit: false,
            path: "/child".into(),
            execfn: "/child".into(),
            argv: vec![CString::new("child").unwrap()],
            envp: Vec::new(),
        }
    }

    #[test]
    fn program_startup_rejects_invalid_pending_signal_queues() {
        let realtime = Signal::try_from(crate::signal::SIGRTMIN).unwrap();
        let mut startup = program_startup();
        startup.argv.clear();
        startup.pending_signals.process = vec![siginfo(realtime, 7), siginfo(realtime, 8)];
        let encoded = startup.encode().unwrap();
        let first_signal = HEADER_SIZE + startup.path.len() + startup.execfn.len();
        for invalid_signal in [0_i32, 65] {
            let mut invalid = encoded.clone();
            invalid[first_signal..first_signal + size_of::<i32>()]
                .copy_from_slice(&invalid_signal.to_ne_bytes());
            assert_eq!(
                LinuxProgramStartup::decode(&invalid),
                Err(LinuxProgramStartupError::Malformed)
            );
        }
        let mut duplicates = encoded.clone();
        for offset in [first_signal, first_signal + size_of::<Siginfo>()] {
            duplicates[offset..offset + size_of::<i32>()]
                .copy_from_slice(&Signal::SIGUSR1.as_i32().to_ne_bytes());
        }
        assert_eq!(
            LinuxProgramStartup::decode(&duplicates),
            Err(LinuxProgramStartupError::Malformed)
        );
        assert_eq!(
            LinuxProgramStartup::decode(&encoded[..encoded.len() - 1]),
            Err(LinuxProgramStartupError::Malformed)
        );

        startup.pending_signals.process = vec![siginfo(Signal::SIGUSR1, 7); 2];
        assert_eq!(startup.encode(), Err(LinuxProgramStartupError::Malformed));
        startup.pending_signals.process =
            vec![siginfo(realtime, 7); MAX_PROCESS_BOOTSTRAP_SIZE as usize / size_of::<Siginfo>()];
        assert_eq!(startup.encode(), Err(LinuxProgramStartupError::TooLarge));
    }

    #[test]
    fn program_startup_round_trips() {
        let real_time = Signal::try_from(crate::signal::SIGRTMIN).unwrap();
        let startup = LinuxProgramStartup {
            uid: 1000,
            euid: 1001,
            gid: 1002,
            egid: 1003,
            groups: vec![4, 27, 1002],
            blocked_signals: SigSet::empty().with(Signal::SIGUSR1),
            ignored_signals: SigSet::empty().with(Signal::SIGPIPE),
            pending_signals: PendingSignalQueues {
                process: vec![
                    siginfo(Signal::SIGUSR1, 7),
                    siginfo(real_time, 0),
                    siginfo(real_time, 7),
                    siginfo(real_time, 8),
                ],
                thread: vec![siginfo(Signal::SIGPIPE, 7), siginfo(real_time, 9)],
            },
            umask: 0o027,
            resource_limits: resource_limits(),
            no_new_privs: true,
            #[cfg(target_arch = "aarch64")]
            sve_vl_inherit: true,
            path: "/bin/child".into(),
            execfn: "./script".into(),
            argv: vec![
                CString::new("child").unwrap(),
                CString::new("argument").unwrap(),
            ],
            envp: vec![CString::new("KEY=value").unwrap()],
        };

        assert_eq!(
            LinuxProgramStartup::decode(&startup.encode().unwrap()),
            Ok(startup.clone())
        );
        for groups in [vec![27, 4], vec![4, 4]] {
            let startup = LinuxProgramStartup {
                groups,
                ..startup.clone()
            };
            assert_eq!(startup.encode(), Err(LinuxProgramStartupError::Malformed));
        }
    }

    #[test]
    fn program_startup_vector_count_is_payload_bounded() {
        let startup = LinuxProgramStartup {
            uid: 0,
            euid: 0,
            gid: 0,
            egid: 0,
            groups: Vec::new(),
            blocked_signals: SigSet::empty(),
            ignored_signals: SigSet::empty(),
            pending_signals: PendingSignalQueues::default(),
            umask: 0o022,
            resource_limits: resource_limits(),
            no_new_privs: false,
            #[cfg(target_arch = "aarch64")]
            sve_vl_inherit: false,
            path: "/child".into(),
            execfn: "/child".into(),
            argv: vec![CString::new("").unwrap(); 1025],
            envp: Vec::new(),
        };

        assert_eq!(
            LinuxProgramStartup::decode(&startup.encode().unwrap()),
            Ok(startup)
        );
    }

    #[cfg(target_arch = "aarch64")]
    fn fork_vector_state() -> GuestVectorState {
        let vl = SveVectorLength::new(32).unwrap();
        let mut state = GuestVectorState::initial(Some(vl));
        state.set_fpsimd(
            &core::array::from_fn(|index| u128::MAX / 3 - index as u128),
            0x0800_0010,
            0x0300_0000,
        );
        let payload: Vec<u8> = (0..vl.payload_size())
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        assert!(state.set_sve_payload(&payload));
        state
    }

    #[cfg(target_arch = "x86_64")]
    fn fork_vector_state() -> GuestVectorState {
        GuestVectorState::initial(litebox::arch::x86_64::xstate::XsaveLayout::get())
    }

    #[cfg(target_arch = "riscv64")]
    fn fork_vector_state() -> GuestVectorState {
        GuestVectorState::new(
            core::array::from_fn(|index| u64::MAX / 3 - index as u64),
            0xe1,
        )
    }

    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )))]
    fn fork_vector_state() -> GuestVectorState {}

    fn fork_startup() -> LinuxForkStartup {
        let mut signal_actions = [SigAction {
            sigaction: crate::signal::SIG_DFL,
            flags: crate::signal::SaFlags::empty(),
            __pad: 0,
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            restorer: 0,
            mask: SigSet::empty(),
        }; NSIG];
        signal_actions[0] = SigAction {
            sigaction: 0x1234,
            flags: crate::signal::SaFlags::RESTART,
            __pad: 0,
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            restorer: 0x5678,
            mask: SigSet::empty().with(Signal::SIGUSR2),
        };
        LinuxForkStartup {
            uids: [1000, 1001, 1002, 1003],
            gids: [1004, 1005, 1006, 1007],
            groups: vec![4, 27],
            permitted: true,
            effective_fs: false,
            effective_other: true,
            umask: 0o027,
            resource_limits: resource_limits(),
            dumpable: false,
            no_new_privs: true,
            comm: *b"python3\0\0\0\0\0\0\0\0\0",
            blocked_signals: SigSet::empty().with(Signal::SIGUSR1),
            signal_actions,
            alternate_signal_stack: SigAltStack {
                sp: 0x7000_0000,
                flags: crate::signal::SsFlags::empty(),
                __pad: 0,
                size: 0x4000,
            },
            registers: PtRegs::default(),
            vector_state: fork_vector_state(),
            #[cfg(target_arch = "aarch64")]
            sve_vl_inherit: true,
            thread_pointer: 0x7fff_0000,
            syscall_entry_point: 0x5555_0000,
            set_child_tid: 0x7fff_1000,
            clear_child_tid: 0,
            initial_program_break: 0x40_0000,
            program_break: 0x40_2000,
            regions: vec![
                ForkMemoryRegion {
                    range: 0x40_0000..0x40_2000,
                    flags: VmFlags::VM_READ | VmFlags::VM_WRITE,
                },
                ForkMemoryRegion {
                    range: 0x7000_0000..0x7000_4000,
                    flags: VmFlags::empty(),
                },
            ],
        }
    }

    #[test]
    fn fork_startup_round_trips() {
        let startup = fork_startup();
        let encoded = startup.encode().unwrap();
        let Ok(LinuxProcessStartup::Fork(decoded)) = LinuxProcessStartup::decode(&encoded) else {
            panic!("fork startup must decode as a fork");
        };
        assert_eq!(decoded.regions, startup.regions);
        assert_eq!(
            (decoded.uids, decoded.gids, &decoded.groups),
            (startup.uids, startup.gids, &startup.groups)
        );
        assert!(decoded.permitted && !decoded.effective_fs && decoded.effective_other);
        assert_eq!(decoded.comm, startup.comm);
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        assert_eq!(decoded.signal_actions[0].restorer, 0x5678);
        assert!(decoded.signal_actions[0].mask.contains(Signal::SIGUSR2));
        assert_eq!(decoded.resource_limits, startup.resource_limits);
        assert!(!decoded.dumpable && decoded.no_new_privs);
        #[cfg(target_arch = "aarch64")]
        {
            assert_eq!(decoded.vector_state, startup.vector_state);
            assert!(decoded.sve_vl_inherit);
            // SVE that is not live, as at every `fork`, is encoded without its payload.
            let mut not_live = startup.clone();
            not_live.vector_state.discard_sve();
            let not_live_encoded = not_live.encode().unwrap();
            let payload = startup.vector_state.sve_payload().unwrap();
            assert_eq!(not_live_encoded.len() + payload.len(), encoded.len());
            let Ok(LinuxProcessStartup::Fork(decoded)) =
                LinuxProcessStartup::decode(&not_live_encoded)
            else {
                panic!("fork startup must decode as a fork");
            };
            assert_eq!(decoded.vector_state, not_live.vector_state);
            assert_eq!(decoded.encode().unwrap(), not_live_encoded);
        }
        #[cfg(target_arch = "riscv64")]
        assert_eq!(decoded.vector_state, startup.vector_state);
        assert_eq!(decoded.encode().unwrap(), encoded);
    }

    #[test]
    fn fork_startup_rejects_malformed_payloads() {
        let startup = fork_startup();
        let encoded = startup.encode().unwrap();

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(matches!(
            LinuxProcessStartup::decode(&trailing),
            Err(LinuxProgramStartupError::Malformed)
        ));
        assert!(matches!(
            LinuxProcessStartup::decode(&encoded[..encoded.len() - 1]),
            Err(LinuxProgramStartupError::Malformed)
        ));
        let mut unknown = encoded;
        unknown[0] = 1;
        assert!(matches!(
            LinuxProcessStartup::decode(&unknown),
            Err(LinuxProgramStartupError::Malformed)
        ));

        let mut overlapping = startup.clone();
        overlapping.regions[1].range = 0x40_1000..0x40_3000;
        assert!(matches!(
            overlapping.encode(),
            Err(LinuxProgramStartupError::Malformed)
        ));
        let mut soft_above_hard = startup;
        soft_above_hard.resource_limits[1].rlim_cur = 2;
        assert!(matches!(
            soft_above_hard.encode(),
            Err(LinuxProgramStartupError::InvalidResourceLimits)
        ));
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn fork_startup_rejects_invalid_vector_state() {
        let startup = fork_startup();
        let encoded = startup.encode().unwrap();
        // The tag; the IDs, group count, groups and umask; and the three capability flags.
        let words = startup.uids.len() + startup.gids.len() + 1 + startup.groups.len() + 1;
        let vector_state = 1
            + words * size_of::<u32>()
            + 3
            + TASK_COMM_LEN
            + size_of::<u64>()
            + size_of_val(&startup.signal_actions)
            + size_of::<SigAltStack>()
            + size_of::<PtRegs>();
        let area = vector_state + 2 * size_of::<u32>();
        assert_eq!(
            encoded[area..][..startup.vector_state.as_bytes().len()],
            *startup.vector_state.as_bytes()
        );
        let rejects = |offset: usize, value: u8| {
            let mut encoded = encoded.clone();
            encoded[offset] = value;
            matches!(
                LinuxProcessStartup::decode(&encoded),
                Err(LinuxProgramStartupError::Malformed)
            )
        };
        // Not an architectural VL, and a VL that disagrees with the area length.
        assert!(rejects(vector_state, 24));
        assert!(rejects(vector_state, 48));
    }

    #[test]
    fn program_startup_rejects_trailing_and_invalid_strings() {
        let startup = program_startup();
        let mut encoded = startup.encode().unwrap();
        encoded.push(0);
        assert_eq!(
            LinuxProgramStartup::decode(&encoded),
            Err(LinuxProgramStartupError::Malformed)
        );

        let execfn_with_nul = LinuxProgramStartup {
            execfn: "child\0".into(),
            ..startup.clone()
        };
        assert_eq!(
            execfn_with_nul.encode(),
            Err(LinuxProgramStartupError::InvalidExecfn)
        );

        let empty_path = LinuxProgramStartup {
            path: String::new(),
            ..startup.clone()
        };
        assert_eq!(
            empty_path.encode(),
            Err(LinuxProgramStartupError::InvalidPath)
        );
        // The child resolves a relative program path from its inherited cwd.
        let relative_path = LinuxProgramStartup {
            path: "./child".into(),
            ..startup.clone()
        };
        assert_eq!(
            LinuxProgramStartup::decode(&relative_path.encode().unwrap())
                .unwrap()
                .path,
            "./child"
        );

        let mut invalid = startup.encode().unwrap();
        let first_argument =
            HEADER_SIZE + startup.path.len() + startup.execfn.len() + size_of::<u32>();
        invalid[first_argument] = 0;
        assert_eq!(
            LinuxProgramStartup::decode(&invalid),
            Err(LinuxProgramStartupError::InvalidString)
        );

        // A signal count must fit within the remaining payload.
        let mut oversized_signal_count = startup.encode().unwrap();
        oversized_signal_count[HEADER_SIZE - 2 * size_of::<u32>()..HEADER_SIZE - size_of::<u32>()]
            .copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            LinuxProgramStartup::decode(&oversized_signal_count),
            Err(LinuxProgramStartupError::Malformed)
        );

        // Raise the soft limit of resource 1 above its hard limit of 1.
        let mut soft_above_hard = startup.encode().unwrap();
        let limits = 1 + 5 * size_of::<u32>() + 2 * size_of::<u64>() + size_of::<u32>();
        let soft_limit = limits + size_of::<crate::Rlimit>();
        assert_eq!(soft_above_hard[soft_limit], 1);
        soft_above_hard[soft_limit] = 2;
        assert_eq!(
            LinuxProgramStartup::decode(&soft_above_hard),
            Err(LinuxProgramStartupError::InvalidResourceLimits)
        );
    }
}
