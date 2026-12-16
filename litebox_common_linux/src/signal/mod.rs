// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Linux signal handling definitions.

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "riscv64")]
pub mod riscv64;
#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "aarch64")]
use aarch64::Sigcontext;
#[cfg(target_arch = "riscv64")]
use riscv64::Sigcontext;
#[cfg(target_arch = "x86_64")]
use x86_64::Sigcontext;

use int_enum::IntEnum;
use litebox::utils::{ReinterpretSignedExt as _, TruncateExt as _};
use zerocopy::{FromBytes, FromZeros as _, Immutable, IntoBytes};

use crate::errno::Errno;

/// A Linux signal number guaranteed to be in the range 1..=64.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Signal(i32);

impl Signal {
    pub const SIGHUP: Self = Self(1);
    pub const SIGINT: Self = Self(2);
    pub const SIGQUIT: Self = Self(3);
    pub const SIGILL: Self = Self(4);
    pub const SIGTRAP: Self = Self(5);
    pub const SIGABRT: Self = Self(6);
    pub const SIGIOT: Self = Self::SIGABRT;
    pub const SIGBUS: Self = Self(7);
    pub const SIGFPE: Self = Self(8);
    pub const SIGKILL: Self = Self(9);
    pub const SIGUSR1: Self = Self(10);
    pub const SIGSEGV: Self = Self(11);
    pub const SIGUSR2: Self = Self(12);
    pub const SIGPIPE: Self = Self(13);
    pub const SIGALRM: Self = Self(14);
    pub const SIGTERM: Self = Self(15);
    pub const SIGSTKFLT: Self = Self(16);
    pub const SIGCHLD: Self = Self(17);
    pub const SIGCONT: Self = Self(18);
    pub const SIGSTOP: Self = Self(19);
    pub const SIGTSTP: Self = Self(20);
    pub const SIGTTIN: Self = Self(21);
    pub const SIGTTOU: Self = Self(22);
    pub const SIGURG: Self = Self(23);
    pub const SIGXCPU: Self = Self(24);
    pub const SIGXFSZ: Self = Self(25);
    pub const SIGVTALRM: Self = Self(26);
    pub const SIGPROF: Self = Self(27);
    pub const SIGWINCH: Self = Self(28);
    pub const SIGIO: Self = Self(29);
    pub const SIGPOLL: Self = Self::SIGIO;
    pub const SIGPWR: Self = Self(30);
    pub const SIGSYS: Self = Self(31);
    pub const SIGUNUSED: Self = Self::SIGSYS;

    /// Get the signal number as an `i32`, the natural representation.
    pub const fn as_i32(&self) -> i32 {
        self.0
    }

    /// Returns true if this is a real-time signal.
    pub const fn is_rt_signal(&self) -> bool {
        self.0 >= SIGRTMIN
    }

    /// Get the documented default disposition of this signal.
    pub fn default_disposition(&self) -> SignalDisposition {
        match *self {
            Signal::SIGABRT
            | Signal::SIGBUS
            | Signal::SIGFPE
            | Signal::SIGILL
            | Signal::SIGQUIT
            | Signal::SIGSEGV
            | Signal::SIGSYS
            | Signal::SIGTRAP
            | Signal::SIGXCPU
            | Signal::SIGXFSZ => SignalDisposition::Core,
            Signal::SIGCHLD | Signal::SIGURG | Signal::SIGWINCH => SignalDisposition::Ignore,
            Signal::SIGCONT => SignalDisposition::Continue,
            Signal::SIGSTOP | Signal::SIGTSTP | Signal::SIGTTIN | Signal::SIGTTOU => {
                SignalDisposition::Stop
            }
            _ => SignalDisposition::Terminate,
        }
    }
}

impl TryFrom<i32> for Signal {
    type Error = Errno;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        if (1..=64).contains(&value) {
            Ok(Self(value))
        } else {
            Err(Errno::EINVAL)
        }
    }
}

/// The default disposition of a signal.
pub enum SignalDisposition {
    /// Terminate the process.
    Terminate,
    /// Ignore the signal.
    Ignore,
    /// Dump core and terminate the process.
    Core,
    /// Stop the process.
    Stop,
    /// Continue the process if it is stopped.
    Continue,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable)]
#[repr(transparent)]
pub struct SigSet(u64);

impl SigSet {
    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn is_empty(&self) -> bool {
        self.0 == 0
    }

    pub const fn add(&mut self, signum: Signal) {
        self.0 |= 1 << (signum.as_i32() - 1);
    }

    #[must_use]
    pub const fn with(self, signum: Signal) -> Self {
        let mut new_set = self;
        new_set.add(signum);
        new_set
    }

    pub const fn remove(&mut self, signum: Signal) {
        self.0 &= !(1 << (signum.as_i32() - 1));
    }

    pub const fn contains(&self, signum: Signal) -> bool {
        (self.0 & (1 << (signum.as_i32() - 1))) != 0
    }

    /// Returns the lowest-numbered signal that is set in this set, or `None` if
    /// the set is empty.
    pub fn lowest_set(&self) -> Option<Signal> {
        if self.0 == 0 {
            None
        } else {
            let lsb_index = self.0.trailing_zeros().reinterpret_as_signed();
            Some(Signal(lsb_index + 1))
        }
    }

    /// Removes and returns the lowest-numbered signal in the set, or `None`
    /// if empty.
    pub fn pop_lowest(&mut self) -> Option<Signal> {
        if self.0 == 0 {
            return None;
        }
        let bit = self.0.trailing_zeros();
        self.0 &= !(1u64 << bit);
        // bit is 0–63
        Some(Signal((bit + 1).cast_signed()))
    }

    pub fn as_u64(&self) -> u64 {
        self.0
    }

    pub fn from_u64(bits: u64) -> Self {
        Self(bits)
    }
}

impl IntoIterator for SigSet {
    type Item = Signal;
    type IntoIter = SigSetIter;

    fn into_iter(self) -> Self::IntoIter {
        SigSetIter(self)
    }
}

/// An iterator over the signals in a [`SigSet`], yielded in ascending order.
pub struct SigSetIter(SigSet);

impl Iterator for SigSetIter {
    type Item = Signal;

    fn next(&mut self) -> Option<Signal> {
        self.0.pop_lowest()
    }
}

impl core::ops::BitAnd for SigSet {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl core::ops::BitOr for SigSet {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl core::ops::Not for SigSet {
    type Output = Self;

    fn not(self) -> Self::Output {
        Self(!self.0)
    }
}

/// Signal action flags for `rt_sigaction` syscall.
#[derive(Copy, Clone, FromBytes, IntoBytes, Immutable)]
#[repr(transparent)]
pub struct SaFlags(u32);

bitflags::bitflags! {
    impl SaFlags: u32 {
        const NOCLDSTOP = 1;
        const NOCLDWAIT = 2;
        const SIGINFO = 4;
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        const RESTORER  = 0x04000000;
        const ONSTACK   = 0x08000000;
        const RESTART   = 0x10000000;
        const NODEFER   = 0x40000000;
        const RESETHAND = 0x80000000;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

/// Linux's `sigaction` struct used by the `rt_sigaction` syscall.
#[repr(C)]
#[derive(Copy, Clone, FromBytes, IntoBytes, Immutable)]
pub struct SigAction {
    pub sigaction: usize,
    pub flags: SaFlags,
    #[cfg(target_pointer_width = "64")]
    #[doc(hidden)]
    pub __pad: u32, // NOTE: Maybe `SaFlags` and `SigSet` need to be `usize`-backed too?
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub restorer: usize,
    pub mask: SigSet,
}

pub const SIG_DFL: usize = 0;
pub const SIG_IGN: usize = 1;

#[repr(i32)]
#[derive(Debug, IntEnum)]
pub enum SigmaskHow {
    SIG_BLOCK = 0,
    SIG_UNBLOCK = 1,
    SIG_SETMASK = 2,
}

#[repr(C)]
#[derive(Copy, Clone, FromBytes, IntoBytes, Immutable)]
pub struct SigAltStack {
    pub sp: usize,
    pub flags: SsFlags,
    #[cfg(target_pointer_width = "64")]
    #[doc(hidden)]
    pub __pad: u32,
    pub size: usize,
}

/// Signal stack flags.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(transparent)]
pub struct SsFlags(u32);

bitflags::bitflags! {
    impl SsFlags: u32 {
        /// Stack on signal stack
        const ONSTACK = 1;
        /// Stack disabled
        const DISABLE = 2;
        /// Automatically disarm the stack
        const AUTODISARM = 0x8000_0000;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
pub const MINSIGSTKSZ: usize = 2048;
#[cfg(target_arch = "aarch64")]
pub const MINSIGSTKSZ: usize = 5120;

pub const SIGRTMIN: i32 = 32;
pub const NSIG: usize = 64;

pub const SI_USER: i32 = 0;
pub const SI_KERNEL: i32 = 0x80;
pub const SI_QUEUE: i32 = -1;
pub const SI_TIMER: i32 = -2;
pub const SI_MESGQ: i32 = -3;
pub const SI_ASYNCIO: i32 = -4;
pub const SI_SIGIO: i32 = -5;
pub const SI_TKILL: i32 = -6;
pub const SI_DETHREAD: i32 = -7;
pub const SI_ASYNCNL: i32 = -60;

pub const ILL_ILLOPN: i32 = 2;

pub const FPE_INTDIV: i32 = 1;

pub const BUS_ADRERR: i32 = 2;

pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, FromBytes, IntoBytes)]
pub struct Ucontext {
    pub flags: usize,
    pub link: usize, // *mut Ucontext,
    pub stack: SigAltStack,
    pub mcontext: Sigcontext,
    pub sigmask: SigSet,
}

/// On aarch64 and riscv64, the `uc_sigmask` field comes before `uc_mcontext`.
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
#[repr(C)]
#[derive(Clone, FromBytes, IntoBytes)]
#[allow(clippy::pub_underscore_fields)]
pub struct Ucontext {
    pub flags: usize,
    pub link: usize, // *mut Ucontext,
    pub stack: SigAltStack,
    pub sigmask: SigSet,
    /// Padding: glibc uses a 1024-bit sigset_t (128 bytes), kernel uses 64-bit (8 bytes).
    pub __unused: [u8; 1024 / 8 - core::mem::size_of::<SigSet>()],
    /// Alignment padding: mcontext (Sigcontext) requires 16-byte alignment.
    pub __align_pad: [u8; 8],
    pub mcontext: Sigcontext,
}

#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable)]
pub struct Siginfo {
    pub signo: i32,
    pub errno: i32,
    pub code: i32,
    #[cfg(target_pointer_width = "64")]
    #[doc(hidden)]
    pub __pad: u32,
    pub data: SiginfoData,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable)]
pub struct SiginfoData {
    pub pad: [u32; 28],
}

#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable)]
struct SiginfoSender {
    pid: i32,
    uid: u32,
    value: u64,
}

#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable)]
struct SiginfoFault {
    addr: usize,
}

#[repr(C)]
#[derive(FromBytes)]
struct SiginfoPoll {
    band: i64,
    fd: i32,
}

#[repr(C)]
#[derive(FromBytes)]
struct SiginfoSys {
    call_addr: u64,
    syscall: i32,
    arch: u32,
}

#[repr(C)]
#[derive(FromBytes)]
struct SiginfoTimer {
    tid: u32,
    overrun: u32,
    value: u64,
}

/// The `SIGCHLD` payload of Linux's `siginfo_t`.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable)]
pub struct SiginfoChild {
    pub pid: i32,
    pub uid: u32,
    pub status: i32,
    #[doc(hidden)]
    pub __pad: u32,
    /// User CPU time in clock ticks.
    pub utime: i64,
    /// System CPU time in clock ticks.
    pub stime: i64,
}

/// Linux's `struct signalfd_siginfo`, one record of a `signalfd` read.
#[repr(C)]
#[derive(Clone, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable)]
#[allow(missing_docs)]
pub struct SignalfdSiginfo {
    pub ssi_signo: u32,
    pub ssi_errno: i32,
    pub ssi_code: i32,
    pub ssi_pid: u32,
    pub ssi_uid: u32,
    pub ssi_fd: i32,
    pub ssi_tid: u32,
    pub ssi_band: u32,
    pub ssi_overrun: u32,
    pub ssi_trapno: u32,
    pub ssi_status: i32,
    pub ssi_int: i32,
    pub ssi_ptr: u64,
    pub ssi_utime: u64,
    pub ssi_stime: u64,
    pub ssi_addr: u64,
    pub ssi_addr_lsb: u16,
    #[doc(hidden)]
    pub __pad2: u16,
    pub ssi_syscall: i32,
    pub ssi_call_addr: u64,
    pub ssi_arch: u32,
    #[doc(hidden)]
    pub __pad: [u8; 28],
}

impl SignalfdSiginfo {
    fn set_value(&mut self, value: u64) {
        self.ssi_int = i32::read_from_prefix(value.as_bytes())
            .expect("sigval contains an int")
            .0;
        self.ssi_ptr = value;
    }
}

impl From<&Siginfo> for SignalfdSiginfo {
    /// Copies the fields of `info` that its layout defines, like Linux's `signalfd_copyinfo`.
    fn from(info: &Siginfo) -> Self {
        let mut record = Self {
            ssi_signo: info.signo.cast_unsigned(),
            ssi_errno: info.errno,
            ssi_code: info.code,
            ..Self::default()
        };
        let signal = Signal::try_from(info.signo).ok();
        // Like Linux's `siginfo_layout`: a positive code below `SI_KERNEL` selects the signal's
        // own layout, and others, the layout of their sender.
        let own_layout = info.code > 0 && info.code < SI_KERNEL;
        match signal {
            Some(Signal::SIGCHLD) if own_layout => {
                let child = info.data.payload::<SiginfoChild>();
                record.ssi_pid = child.pid.cast_unsigned();
                record.ssi_uid = child.uid;
                record.ssi_status = child.status;
                record.ssi_utime = child.utime.cast_unsigned();
                record.ssi_stime = child.stime.cast_unsigned();
            }
            Some(
                Signal::SIGSEGV
                | Signal::SIGBUS
                | Signal::SIGILL
                | Signal::SIGFPE
                | Signal::SIGTRAP,
            ) if own_layout => record.ssi_addr = info.data.payload::<SiginfoFault>().addr as u64,
            _ if (signal == Some(Signal::SIGIO) && own_layout) || info.code == SI_SIGIO => {
                let poll = info.data.payload::<SiginfoPoll>();
                record.ssi_band = poll.band.cast_unsigned().trunc();
                record.ssi_fd = poll.fd;
            }
            Some(Signal::SIGSYS) if own_layout => {
                let sys = info.data.payload::<SiginfoSys>();
                record.ssi_call_addr = sys.call_addr;
                record.ssi_syscall = sys.syscall;
                record.ssi_arch = sys.arch;
            }
            _ if info.code == SI_TIMER => {
                let timer = info.data.payload::<SiginfoTimer>();
                record.ssi_tid = timer.tid;
                record.ssi_overrun = timer.overrun;
                record.set_value(timer.value);
            }
            _ => {
                let sender = info.data.payload::<SiginfoSender>();
                record.ssi_pid = sender.pid.cast_unsigned();
                record.ssi_uid = sender.uid;
                // Like Linux, real-time layouts also report their value.
                if info.code < 0 {
                    record.set_value(sender.value);
                }
            }
        }
        record
    }
}

impl SiginfoData {
    fn payload<T: FromBytes>(&self) -> T {
        const { assert!(size_of::<T>() <= size_of::<Self>()) };
        T::read_from_prefix(self.as_bytes())
            .expect("payload fits in siginfo_t")
            .0
    }

    fn from_payload<T: IntoBytes + Immutable>(payload: T) -> Self {
        const { assert!(size_of::<T>() <= size_of::<Self>()) };
        let mut data = Self::new_zeroed();
        data.as_mut_bytes()[..size_of::<T>()].copy_from_slice(payload.as_bytes());
        data
    }

    pub fn new_addr(addr: usize) -> Self {
        Self::from_payload(SiginfoFault { addr })
    }

    /// Returns the fields of a signal sent by process `pid` of user `uid`.
    pub fn new_kill(pid: i32, uid: u32) -> Self {
        Self::from_payload(SiginfoSender { pid, uid, value: 0 })
    }

    /// Returns the `SIGCHLD` fields for child `pid` of user `uid` that terminated with `status`
    /// after using `utime` and `stime` clock ticks of user and system CPU time.
    pub fn new_child(pid: i32, uid: u32, status: i32, utime: i64, stime: i64) -> Self {
        Self::from_payload(SiginfoChild {
            pid,
            uid,
            status,
            __pad: 0,
            utime,
            stime,
        })
    }

    /// Returns `si_pid`: the sender of a signal from [`Self::new_kill`], or the child of a
    /// `SIGCHLD` from [`Self::new_child`].
    pub fn pid(&self) -> i32 {
        self.payload::<SiginfoSender>().pid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signalfd_records_report_a_childs_status_and_cpu_times() {
        let info = Siginfo {
            signo: Signal::SIGCHLD.as_i32(),
            errno: 0,
            code: CLD_EXITED,
            #[cfg(target_pointer_width = "64")]
            __pad: 0,
            data: SiginfoData::new_child(7, 8, 9, 10, 11),
        };
        let record = SignalfdSiginfo::from(&info);
        assert_eq!(
            (
                record.ssi_pid,
                record.ssi_uid,
                record.ssi_status,
                record.ssi_utime,
                record.ssi_stime
            ),
            (7, 8, 9, 10, 11)
        );
    }
}
