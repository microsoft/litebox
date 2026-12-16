// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Signal handling syscalls and support.

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "riscv64")]
mod riscv64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

mod signalfd;

pub(super) use signalfd::SignalFileReadiness;

#[cfg(target_arch = "aarch64")]
use aarch64 as arch;
pub(crate) use arch::max_signal_frame_size;
#[cfg(target_arch = "riscv64")]
use riscv64 as arch;
#[cfg(target_arch = "x86_64")]
use x86_64 as arch;

use litebox_common_linux::signal::SignalDisposition;
use zerocopy::{FromZeros, IntoBytes as _};

use crate::syscalls::process::ExitStatus;
use crate::{ShimPlatform, Task, UserPtr, UserPtrMut};
use alloc::collections::vec_deque::VecDeque;
use alloc::sync::Arc;
use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicU64, Ordering};
use litebox::event::wait::WaitError;
use litebox::process::ProcessError;
use litebox::{shim::Exception, sync::Mutex, utils::ReinterpretUnsignedExt as _};
use litebox_broker_protocol::fd::{FdOperation, FdResponse, GuestFd};
use litebox_broker_protocol::process::{CpuTime, ProcessExitStatus};
use litebox_broker_protocol::signal::SignalTarget;
use litebox_broker_protocol::{ProcessGroupId, ProcessId};
use litebox_common_linux::program_startup::PendingSignalQueues;
use litebox_common_linux::signal::{
    BUS_ADRERR, CLD_EXITED, CLD_KILLED, FPE_INTDIV, ILL_ILLOPN, MINSIGSTKSZ, NSIG, SI_KERNEL,
    SI_TKILL, SI_USER, SIG_DFL, SIG_IGN, SaFlags, SigAction, SigAltStack, SigSet, Siginfo,
    SiginfoData, SigmaskHow, Signal, SsFlags, Ucontext,
};
use litebox_common_linux::{PtRegs, RlimitResource, SendFlags, errno::Errno};

pub(crate) struct SignalState<Platform: ShimPlatform> {
    /// Active private queue, which also holds the blocked mask; ThreadRemote retains the parent's
    /// queue during vfork.
    pending: RefCell<Arc<Mutex<Platform, PendingSignals>>>,
    /// Pending process signals (shared across all threads).
    shared_pending: Arc<Mutex<Platform, PendingSignals>>,
    /// The `vfork` child's own pending process signals, during the window, while `shared_pending`
    /// keeps the suspended parent's.
    vfork_child_shared_pending: RefCell<Option<PendingSignals>>,
    /// Signal handlers.
    handlers: RefCell<Arc<SignalHandlers<Platform>>>,
    /// Alternate signal stack.
    altstack: Cell<SigAltStack>,
    /// The last exception info recorded for signal delivery.
    last_exception: Cell<litebox::shim::ExceptionInfo>,
    /// The mask a syscall's temporary mask replaced, until signal processing restores it or a
    /// handler's frame saves it.
    saved_sigmask: Cell<Option<SigSet>>,
}

impl<Platform: ShimPlatform> SignalState<Platform> {
    pub fn new_process() -> Self {
        let signalfd_edge = Arc::new(AtomicU64::new(0));
        Self {
            pending: RefCell::new(PendingSignals::new_queue(
                SigSet::empty(),
                signalfd_edge.clone(),
            )),
            shared_pending: PendingSignals::new_queue(SigSet::empty(), signalfd_edge),
            vfork_child_shared_pending: RefCell::new(None),
            handlers: RefCell::new(Arc::new(SignalHandlers::new())),
            altstack: Cell::new(SigAltStack {
                sp: 0,
                flags: SsFlags::DISABLE,
                size: 0,
                __pad: 0,
            }),
            last_exception: Cell::new(litebox::shim::ExceptionInfo {
                exception: litebox::shim::Exception(0),
                #[cfg(target_arch = "x86_64")]
                error_code: 0,
                #[cfg(target_arch = "x86_64")]
                cr2: 0,
                #[cfg(target_arch = "aarch64")]
                fault_address: 0,
                #[cfg(target_arch = "aarch64")]
                esr: 0,
                #[cfg(target_arch = "riscv64")]
                fault_address: 0,
                kernel_mode: false,
                bus_error: false,
            }),
            saved_sigmask: Cell::new(None),
        }
    }

    pub fn clone_for_new_task(&self) -> Self {
        Self {
            // Preserve blocked, and share the signal file edge with the process's other queues
            pending: RefCell::new(PendingSignals::new_queue(
                self.blocked(),
                self.shared_pending.lock().signalfd_edge.clone(),
            )),
            // Share process-wide pending signals
            shared_pending: self.shared_pending.clone(),
            vfork_child_shared_pending: RefCell::new(None),
            // Share handlers across tasks
            handlers: self.handlers.clone(),
            // Clear altstack
            altstack: SigAltStack {
                flags: SsFlags::DISABLE,
                sp: 0,
                size: 0,
                __pad: 0,
            }
            .into(),
            // Preserve last exception
            last_exception: self.last_exception.clone(),
            saved_sigmask: Cell::new(None),
        }
    }

    /// Returns the active private queue.
    pub(super) fn active_pending_queue(&self) -> Arc<Mutex<Platform, PendingSignals>> {
        self.pending.borrow().clone()
    }

    /// Resets signal state for an `execve` call.
    pub(crate) fn reset_for_exec(&self) {
        let mut handlers = self.handlers.borrow_mut();
        // Ensure that the signal handlers are no longer shared.
        Arc::make_mut(&mut handlers)
            .inner
            .get_mut()
            .reset_handlers();
        self.clear_sigaltstack();
    }

    /// Returns the initial signal state of a process that inherits the `blocked` mask, `ignored`
    /// dispositions, and `pending` signals, as a program started by `execve` in a fresh runner
    /// keeps them like [`Self::reset_for_exec`].
    pub fn inherited(blocked: SigSet, ignored: SigSet, pending: PendingSignalQueues) -> Self {
        let mut state = Self::new_process();
        state.set_signal_mask(blocked);
        let handlers = Arc::get_mut(state.handlers.get_mut())
            .expect("new signal handlers must not be shared")
            .inner
            .get_mut();
        for signal in ignored {
            let handler = &mut handlers[signal];
            // SIGKILL and SIGSTOP cannot be ignored.
            if !handler.immutable {
                handler.action.sigaction = SIG_IGN;
            }
        }
        let restore = |queue: &Mutex<Platform, PendingSignals>,
                       signals: alloc::vec::Vec<Siginfo>| {
            let mut queue = queue.lock();
            for siginfo in signals {
                let signal = Signal::try_from(siginfo.signo)
                    .expect("startup pending signal numbers are validated");
                // The signals were already pending, so no limit applies.
                queue
                    .push(usize::MAX, signal, siginfo)
                    .expect("restoring pending signals has no queue limit");
            }
        };
        restore(&state.shared_pending, pending.process);
        restore(&state.pending.borrow(), pending.thread);
        state
    }

    /// Returns the initial signal state of a process duplicated by `fork`, which inherits the
    /// `blocked` mask, the dispositions in `actions`, indexed by signal number minus one, and
    /// the alternate signal stack, but none of the pending signals.
    pub fn forked(blocked: SigSet, actions: &[SigAction; NSIG], altstack: SigAltStack) -> Self {
        let mut state = Self::new_process();
        state.set_signal_mask(blocked);
        let handlers = Arc::get_mut(state.handlers.get_mut())
            .expect("new signal handlers must not be shared")
            .inner
            .get_mut();
        for (handler, action) in handlers.handlers.iter_mut().zip(actions) {
            // The actions of SIGKILL and SIGSTOP cannot change.
            if !handler.immutable {
                handler.action = *action;
            }
        }
        state.altstack.set(altstack);
        state
    }

    /// Returns the blocked mask, the dispositions indexed by signal number minus one, and the
    /// alternate signal stack, which a child duplicated by `fork` inherits.
    pub(crate) fn fork_state(&self) -> (SigSet, [SigAction; NSIG], SigAltStack) {
        let handlers = self.handlers.borrow();
        let handlers = handlers.inner.lock();
        (
            self.blocked(),
            core::array::from_fn(|index| handlers.handlers[index].action),
            self.altstack.get(),
        )
    }

    /// Returns the currently blocked signals.
    pub(crate) fn blocked(&self) -> SigSet {
        self.with_pending_signals(|queue| queue.blocked)
    }

    /// Returns the signals whose disposition is `SIG_IGN`.
    pub(crate) fn ignored(&self) -> SigSet {
        let handlers = self.handlers.borrow();
        let handlers = handlers.inner.lock();
        let mut ignored = SigSet::empty();
        for signal in !SigSet::empty() {
            if handlers[signal].action.sigaction == SIG_IGN {
                ignored.add(signal);
            }
        }
        ignored
    }

    /// Returns whether terminated children are reaped instead of becoming zombies, because
    /// `SIGCHLD` is ignored or has `SA_NOCLDWAIT`.
    pub(crate) fn reaps_children(&self) -> bool {
        action_reaps_children(&self.handlers.borrow().inner.lock()[Signal::SIGCHLD].action)
    }

    /// Gives the `vfork` child a copy of the current dispositions, blocked mask, and alternate
    /// stack, and its own queues with no pending signals, returning the suspended parent's state.
    ///
    /// If `reset_handlers` is set, like `CLONE_CLEAR_SIGHAND`, the child's handled signals take
    /// their default action. The parent's process-directed pending signals stay queued for it.
    pub(crate) fn begin_vfork_child(&self, reset_handlers: bool) -> VforkParentSignals<Platform> {
        let mut child_handlers = SignalHandlers::clone(&self.handlers.borrow());
        if reset_handlers {
            child_handlers.inner.get_mut().reset_handlers();
        }
        let child_handlers = Arc::new(child_handlers);
        // The child is another process, which has its own signal file edge.
        let signalfd_edge = Arc::new(AtomicU64::new(0));
        let child_pending = PendingSignals::new_queue(self.blocked(), signalfd_edge.clone());
        self.vfork_child_shared_pending
            .replace(Some(PendingSignals::new(SigSet::empty(), signalfd_edge)));
        VforkParentSignals {
            pending: self.pending.replace(child_pending),
            handlers: self.handlers.replace(child_handlers),
            altstack: self.altstack.get(),
            last_exception: self.last_exception.get(),
        }
    }

    /// Restores the `vfork` parent's state when the child leaves the shared window.
    pub(crate) fn restore_vfork_parent(&self, parent: VforkParentSignals<Platform>) {
        let VforkParentSignals {
            pending,
            handlers,
            altstack,
            last_exception,
        } = parent;
        // The parent's queue restores its mask.
        self.pending.replace(pending);
        self.vfork_child_shared_pending.replace(None);
        // The child cannot make the syscalls that set a temporary mask, but in case, none of its
        // state outlives the window. The suspended parent has no temporary mask of its own.
        self.saved_sigmask.set(None);
        self.handlers.replace(handlers);
        self.altstack.set(altstack);
        self.last_exception.set(last_exception);
    }

    /// Returns the `vfork` child's pending signals to preserve across `execve`.
    pub(crate) fn vfork_child_pending_signals(&self) -> PendingSignalQueues {
        let thread_pending = self.pending.borrow();
        let thread_pending = thread_pending.lock();
        let shared_pending = self.vfork_child_shared_pending.borrow();
        let shared_pending = shared_pending
            .as_ref()
            .expect("only a vfork child has its own process signals");
        PendingSignalQueues {
            process: shared_pending.queue.iter().cloned().collect(),
            thread: thread_pending.queue.iter().cloned().collect(),
        }
    }
}

/// The signal state of a suspended `vfork` parent.
pub(crate) struct VforkParentSignals<Platform: ShimPlatform> {
    pending: Arc<Mutex<Platform, PendingSignals>>,
    handlers: Arc<SignalHandlers<Platform>>,
    altstack: SigAltStack,
    last_exception: litebox::shim::ExceptionInfo,
}

struct SignalHandlers<Platform: ShimPlatform> {
    inner: Mutex<Platform, SignalHandlersInner>,
}

#[derive(Clone)]
pub(super) struct SignalHandlersInner {
    handlers: [Handler; NSIG],
}

impl SignalHandlersInner {
    /// Returns the array index for the given signal.
    fn sig_index(signal: Signal) -> usize {
        (signal.as_i32().reinterpret_as_unsigned() - 1) as usize
    }

    /// Resets every signal that is not ignored to its default action, as `execve` does.
    fn reset_handlers(&mut self) {
        for handler in &mut self.handlers {
            handler.action = SigAction {
                sigaction: if handler.action.sigaction == SIG_IGN {
                    SIG_IGN
                } else {
                    SIG_DFL
                },
                ..SigAction::new_zeroed()
            };
        }
    }
}

impl core::ops::Index<Signal> for SignalHandlersInner {
    type Output = Handler;

    fn index(&self, signal: Signal) -> &Self::Output {
        &self.handlers[Self::sig_index(signal)]
    }
}

impl core::ops::IndexMut<Signal> for SignalHandlersInner {
    fn index_mut(&mut self, signal: Signal) -> &mut Self::Output {
        &mut self.handlers[Self::sig_index(signal)]
    }
}

#[derive(Clone)]
pub(super) struct Handler {
    action: SigAction,
    /// The user cannot change this action.
    immutable: bool,
}

impl<Platform: ShimPlatform> SignalHandlers<Platform> {
    fn new() -> Self {
        Self {
            inner: Mutex::new(SignalHandlersInner {
                handlers: core::array::from_fn(|i| Handler {
                    action: SigAction {
                        sigaction: SIG_DFL,
                        ..SigAction::new_zeroed()
                    },
                    immutable: i == SignalHandlersInner::sig_index(Signal::SIGKILL)
                        || i == SignalHandlersInner::sig_index(Signal::SIGSTOP),
                }),
            }),
        }
    }
}

impl<Platform: ShimPlatform> Clone for SignalHandlers<Platform> {
    fn clone(&self) -> Self {
        Self {
            inner: Mutex::new(self.inner.lock().clone()),
        }
    }
}

/// Pending signals and their queued siginfo, used by private and process-directed queues.
pub(super) struct PendingSignals {
    /// The set of pending signals.
    pending: SigSet,
    /// The queue of pending siginfo structures.
    queue: VecDeque<Siginfo>,
    /// The signals its thread blocks; unused on the process-directed queue.
    blocked: SigSet,
    /// The mask `rt_sigtimedwait` replaced while it waits, which, like Linux's
    /// `real_blocked`, still counts as blocked when deciding whether a signal is ignored.
    real_blocked: SigSet,
    /// The edge of this queue's process's edge-triggered signal file entries, which every queue
    /// of the process shares: it changes once a signal is queued for the process or one of its
    /// signal files' masks is replaced.
    signalfd_edge: Arc<AtomicU64>,
    #[cfg(test)]
    before_discard: Option<alloc::boxed::Box<dyn FnOnce() + Send>>,
}

impl PendingSignals {
    fn new(blocked: SigSet, signalfd_edge: Arc<AtomicU64>) -> Self {
        Self {
            pending: SigSet::empty(),
            queue: VecDeque::new(),
            blocked,
            real_blocked: SigSet::empty(),
            signalfd_edge,
            #[cfg(test)]
            before_discard: None,
        }
    }

    fn new_queue<Platform: ShimPlatform>(
        blocked: SigSet,
        signalfd_edge: Arc<AtomicU64>,
    ) -> Arc<Mutex<Platform, Self>> {
        Arc::new(Mutex::new(Self::new(blocked, signalfd_edge)))
    }

    /// Returns the signals its thread blocks, or unblocked only to wait for them in
    /// `rt_sigtimedwait`, which count as blocked when deciding whether one is ignored.
    fn blocked_or_waited(&self) -> SigSet {
        self.blocked | self.real_blocked
    }

    fn next(&self, blocked: SigSet) -> Option<Signal> {
        const EXCEPTION_SIGNALS: SigSet = SigSet::empty()
            .with(Signal::SIGSEGV)
            .with(Signal::SIGBUS)
            .with(Signal::SIGFPE)
            .with(Signal::SIGILL)
            .with(Signal::SIGTRAP);

        let pending = self.pending & !blocked;

        // Look for exception signals first since these must be delivered with
        // the user context at the time of the exception.
        let next = (pending & EXCEPTION_SIGNALS)
            .lowest_set()
            .or_else(|| pending.lowest_set())?;

        Some(next)
    }

    fn remove(&mut self, signal: Signal) -> Siginfo {
        // Find the entry.
        let pos = self
            .queue
            .iter()
            .position(|info| info.signo == signal.as_i32())
            .expect("removing non-pending signal");

        // If there are no more entries with this signal number, remove it from
        // the pending mask.
        let more = self
            .queue
            .iter()
            .skip(pos + 1)
            .any(|info| info.signo == signal.as_i32());
        if !more {
            self.pending.remove(signal);
        }

        self.queue.remove(pos).unwrap()
    }

    /// Removes and returns the next signal not in `blocked`, with its siginfo.
    fn take_next(&mut self, blocked: SigSet) -> Option<(Signal, Siginfo)> {
        let signal = self.next(blocked)?;
        Some((signal, self.remove(signal)))
    }

    /// Discards every queued instance of `signal`.
    pub(super) fn discard(&mut self, signal: Signal) {
        #[cfg(test)]
        if let Some(check) = self.before_discard.take() {
            check();
        }
        if !self.pending.contains(signal) {
            return;
        }
        self.queue.retain(|info| info.signo != signal.as_i32());
        self.pending.remove(signal);
    }

    /// Queues `signal` with `siginfo`.
    ///
    /// Like Linux, once `max_queued` signals are queued, `RLIMIT_SIGPENDING` applies to real-time
    /// signals and to signals with a negative code: a real-time signal not sent with `SI_USER`
    /// fails with `EAGAIN`, while any other signal is still made pending, but without its
    /// `siginfo`.
    fn push(
        &mut self,
        max_queued: usize,
        signal: Signal,
        mut siginfo: Siginfo,
    ) -> Result<(), Errno> {
        assert_eq!(signal.as_i32(), siginfo.signo);

        // Don't queue duplicates for standard signals.
        if !signal.is_rt_signal() && self.pending.contains(signal) {
            return Ok(());
        }

        if (signal.is_rt_signal() || siginfo.code < 0) && self.queue.len() >= max_queued {
            if signal.is_rt_signal() && siginfo.code != SI_USER {
                return Err(Errno::EAGAIN);
            }
            if self.pending.contains(signal) {
                return Ok(());
            }
            // Like Linux, a signal whose `siginfo` is lost reports `SI_USER` and no sender.
            siginfo = siginfo_kill(signal);
        }
        self.queue.push_back(siginfo);
        self.pending.add(signal);
        self.signalfd_edge.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// Like [`Self::push`], but drops `signal` if `handlers` ignore it and the
    /// queue's thread does not block it, as Linux does when the signal is sent,
    /// applying init's signal rules if `init` (see `ProcessState::init_process`).
    /// Returns whether `signal` was not dropped.
    ///
    /// Only for a thread's private queue: the process-directed queue holds no mask, so it would
    /// drop blocked signals.
    pub(super) fn push_unless_ignored(
        &mut self,
        max_queued: usize,
        signal: Signal,
        siginfo: Siginfo,
        handlers: &SignalHandlersInner,
        init: bool,
    ) -> Result<bool, Errno> {
        if is_signal_ignored(signal, &siginfo, self.blocked_or_waited(), handlers, init) {
            return Ok(false);
        }
        self.push(max_queued, signal, siginfo)?;
        Ok(true)
    }
}

/// Returns whether `handlers` ignore `signal`, which `siginfo` describes, for a thread that blocks
/// `blocked`, applying init's signal rules if `init` (see `ProcessState::init_process`).
///
/// Like Linux, a blocked signal is never ignored, since its action may change before it is
/// unblocked, and neither are `SIGKILL` and `SIGSTOP`, except by an init process.
fn is_signal_ignored(
    signal: Signal,
    siginfo: &Siginfo,
    blocked: SigSet,
    handlers: &SignalHandlersInner,
    init: bool,
) -> bool {
    // SIGKILL and SIGSTOP can never be ignored, except by an init process when sent from inside
    // its namespace.
    if signal == Signal::SIGKILL || signal == Signal::SIGSTOP {
        return init && !sent_from_outside_namespace(siginfo);
    }
    if blocked.contains(signal) {
        return false;
    }
    let action = &handlers[signal].action;
    // Like Linux, an init process takes no signal it has no handler for.
    action_ignores(signal, action) || (init && action.sigaction == SIG_DFL)
}

/// Returns whether the signal that `siginfo` describes was sent from outside this process's PID
/// namespace: by the kernel, or by a process in an ancestor namespace, which this process can't
/// see, so the sender's ID shows as 0. Like Linux, only such a `SIGKILL` or `SIGSTOP` overrides
/// an init process's exemption from default actions (see `ProcessState::init_process`).
fn sent_from_outside_namespace(siginfo: &Siginfo) -> bool {
    siginfo.code == SI_KERNEL
        || ((siginfo.code == SI_USER || siginfo.code == SI_TKILL) && siginfo.data.pid() == 0)
}

/// Returns whether `action` ignores `signal`, explicitly or by default.
///
/// Like Linux, the default action of `SIGCONT`, which only continues a stopped process, counts as
/// ignoring it.
fn action_ignores(signal: Signal, action: &SigAction) -> bool {
    match action.sigaction {
        SIG_IGN => true,
        SIG_DFL => matches!(
            signal.default_disposition(),
            SignalDisposition::Ignore | SignalDisposition::Continue
        ),
        _ => false,
    }
}

/// Returns whether a `SIGCHLD` action reaps terminated children, because it ignores the signal or
/// has `SA_NOCLDWAIT`.
fn action_reaps_children(action: &SigAction) -> bool {
    action.sigaction == SIG_IGN || action.flags.contains(SaFlags::NOCLDWAIT)
}

/// Returns whether `sp` is within the given signal stack.
fn is_on_stack(stack: &SigAltStack, sp: usize) -> bool {
    if stack.flags.contains(SsFlags::DISABLE) {
        return false;
    }
    sp > stack.sp && sp.wrapping_sub(stack.sp) <= stack.size
}

/// Creates a `Siginfo` for an exception signal.
fn siginfo_exception(signal: Signal, fault_address: usize) -> Siginfo {
    // TODO: Extend ExceptionInfo with architecture-specific cause details,
    // then use them in handle_exception_request to select the precise si_code.
    let code = match signal {
        Signal::SIGFPE => FPE_INTDIV,
        Signal::SIGILL => ILL_ILLOPN,
        Signal::SIGBUS => BUS_ADRERR,
        _ => SI_KERNEL,
    };
    Siginfo {
        signo: signal.as_i32(),
        errno: 0,
        code,
        __pad: 0,
        data: SiginfoData::new_addr(fault_address),
    }
}

/// Returns the `SIGCHLD` code and status reporting a child that terminated with `exit_status`.
///
/// A child without an observable status failed after its parent resumed, like a Linux exec
/// failure past the point of no return, which the kernel reports as killed by `SIGSEGV`.
pub(crate) fn child_termination(exit_status: ProcessExitStatus) -> (i32, i32) {
    match exit_status {
        ProcessExitStatus::Exited { code } => (CLD_EXITED, (code & 0xff).cast_signed()),
        ProcessExitStatus::Signaled { signal } => (CLD_KILLED, (signal & 0x7f).cast_signed()),
        _ => (CLD_KILLED, Signal::SIGSEGV.as_i32()),
    }
}

/// Creates the `Siginfo` for the `SIGCHLD` reporting that child `pid` of user `uid` terminated
/// with `exit_status` after using `cpu_time` itself, which, like Linux, excludes the time of the
/// children it waited for.
pub(crate) fn siginfo_child(
    pid: i32,
    uid: u32,
    exit_status: ProcessExitStatus,
    cpu_time: CpuTime,
) -> Siginfo {
    let (code, status) = child_termination(exit_status);
    Siginfo {
        signo: Signal::SIGCHLD.as_i32(),
        errno: 0,
        code,
        __pad: 0,
        data: SiginfoData::new_child(
            pid,
            uid,
            status,
            litebox_common_linux::clock_ticks(cpu_time.user),
            litebox_common_linux::clock_ticks(cpu_time.system),
        ),
    }
}

/// Creates a `Siginfo` for `signal` with `SI_USER` and no sender.
pub(crate) fn siginfo_kill(signal: Signal) -> Siginfo {
    Siginfo {
        signo: signal.as_i32(),
        errno: 0,
        code: SI_USER,
        __pad: 0,
        data: SiginfoData::new_zeroed(),
    }
}

/// Returns the signal numbered `signal`, or `None` for zero, which only checks that a target
/// exists.
fn signal_or_probe(signal: i32) -> Result<Option<Signal>, Errno> {
    if signal == 0 {
        Ok(None)
    } else {
        Signal::try_from(signal).map(Some)
    }
}

/// Creates the `Siginfo` for `signal` sent by process `pid` of user `uid` with `tkill` or `tgkill`.
pub(super) fn siginfo_tkill_from(signal: Signal, pid: i32, uid: u32) -> Siginfo {
    Siginfo {
        code: SI_TKILL,
        ..siginfo_kill_from(signal, pid, uid)
    }
}

/// Creates the `Siginfo` for `signal` sent by process `pid` of user `uid`.
pub(crate) fn siginfo_kill_from(signal: Signal, pid: i32, uid: u32) -> Siginfo {
    Siginfo {
        signo: signal.as_i32(),
        errno: 0,
        code: SI_USER,
        __pad: 0,
        data: SiginfoData::new_kill(pid, uid),
    }
}

impl<Platform: ShimPlatform> SignalState<Platform> {
    /// Returns the mask a handler's frame saves for its return to restore: the mask a syscall
    /// replaced while it waited, if any, or else the current one.
    fn mask_to_save(&self) -> SigSet {
        self.saved_sigmask.get().unwrap_or_else(|| self.blocked())
    }

    /// Updates the blocked signal mask. Like Linux, SIGKILL and SIGSTOP are never blocked.
    fn set_signal_mask(&self, mut mask: SigSet) {
        mask.remove(Signal::SIGKILL);
        mask.remove(Signal::SIGSTOP);
        self.with_pending_signals(|queue| queue.blocked = mask);
    }

    /// Like [`PendingSignals::blocked_or_waited`], for this thread.
    fn blocked_or_waited(&self) -> SigSet {
        self.with_pending_signals(|queue| queue.blocked_or_waited())
    }

    /// Runs `wait` with the signals in `set` unblocked, keeping the replaced mask as
    /// `real_blocked` until it returns, like Linux's `do_sigtimedwait`.
    fn with_signals_unblocked<R>(&self, set: SigSet, wait: impl FnOnce() -> R) -> R {
        let blocked = self.with_pending_signals(|queue| {
            queue.real_blocked = queue.blocked;
            queue.blocked = queue.blocked & !set;
            queue.real_blocked
        });
        let result = wait();
        self.with_pending_signals(|queue| {
            queue.blocked = blocked;
            queue.real_blocked = SigSet::empty();
        });
        result
    }

    /// Runs `f` on this thread's private pending signals, which hold its mask: during a vfork
    /// window, the child's.
    fn with_pending_signals<R>(&self, f: impl FnOnce(&mut PendingSignals) -> R) -> R {
        f(&mut self.pending.borrow().lock())
    }

    /// Sets the alternate signal stack.
    fn set_sigaltstack(&self, ss: SigAltStack) -> Result<(), Errno> {
        if !ss
            .flags
            .difference(SsFlags::DISABLE | SsFlags::ONSTACK | SsFlags::AUTODISARM)
            .is_empty()
        {
            Err(Errno::EINVAL)
        } else if ss.flags.contains(SsFlags::DISABLE) {
            self.clear_sigaltstack();
            Ok(())
        } else if ss.size < MINSIGSTKSZ {
            Err(Errno::ENOMEM)
        } else {
            self.altstack.set(SigAltStack {
                sp: ss.sp,
                flags: ss.flags & SsFlags::AUTODISARM,
                size: ss.size,
                __pad: 0,
            });
            Ok(())
        }
    }

    /// Clears the alternate signal stack.
    fn clear_sigaltstack(&self) {
        self.altstack.set(SigAltStack {
            sp: 0,
            flags: SsFlags::DISABLE,
            size: 0,
            __pad: 0,
        });
    }

    fn deliver_signal(
        &self,
        platform: &Platform,
        signal: Signal,
        siginfo: &Siginfo,
        action: &SigAction,
        ctx: &mut PtRegs,
        sigreturn_trampoline: usize,
    ) -> Result<(), DeliverFault> {
        let sp = arch::sp(ctx);
        let altstack = self.altstack.get();
        // Like Linux, overflow checks use the interrupted SP, while switching
        // is judged below the red zone: a red zone reaching into the
        // alternate stack counts as already being on it.
        let nested_alt_stack = is_on_stack(&altstack, sp);
        let switch_stacks = action.flags.contains(SaFlags::ONSTACK)
            && !is_on_stack(&altstack, sp.wrapping_sub(arch::RED_ZONE_SIZE))
            && !altstack.flags.contains(SsFlags::DISABLE);
        // Only the interrupted stack's red zone is skipped.
        let sp = if switch_stacks {
            altstack.sp.wrapping_add(altstack.size)
        } else {
            sp.checked_sub(arch::RED_ZONE_SIZE).ok_or(DeliverFault)?
        };

        let frame_addr = arch::get_signal_frame(sp, action).ok_or(DeliverFault)?;
        #[cfg(target_arch = "aarch64")]
        let frame_prefix = if action.flags.contains(SaFlags::RESTORER) {
            0
        } else {
            litebox_trampoline::aarch64::SVC_FRAME_BYTES as usize
        };
        #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
        let frame_prefix = 0;
        let frame_start = frame_addr.checked_sub(frame_prefix).ok_or(DeliverFault)?;

        if (switch_stacks || nested_alt_stack) && !is_on_stack(&altstack, frame_start) {
            return Err(DeliverFault);
        }

        self.write_signal_frame(
            platform,
            frame_addr,
            siginfo,
            action,
            ctx,
            sigreturn_trampoline,
        )?;
        // The frame saved the mask a syscall replaced, which the handler's return restores, while
        // the handler, like Linux, runs with the syscall's mask.
        self.saved_sigmask.set(None);

        let mut mask = self.blocked() | action.mask;
        if !action.flags.contains(SaFlags::NODEFER) {
            mask.add(signal);
        }
        self.set_signal_mask(mask);

        if altstack.flags.contains(SsFlags::AUTODISARM) {
            self.clear_sigaltstack();
        }
        Ok(())
    }
}

/// A fault when delivering a signal.
struct DeliverFault;

/// How a syscall interrupted by a signal resumes once pending signals are processed.
///
/// Like Linux, the syscall restarts by moving the guest back to its syscall instruction, which
/// issues `restart_syscall` instead for [`Self::RestartBlock`], unless a signal handler interrupts
/// it with `EINTR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SyscallRestart {
    /// From [`Errno::ERESTARTSYS`]: only a handler without `SA_RESTART` interrupts the syscall.
    Sys,
    /// From [`Errno::ERESTARTNOINTR`]: no handler interrupts the syscall.
    NoIntr,
    /// From [`Errno::ERESTARTNOHAND`]: any handler interrupts the syscall.
    NoHandler,
    /// From [`Errno::ERESTART_RESTARTBLOCK`]: any handler interrupts the syscall, which otherwise
    /// resumes through `restart_syscall` instead of being reissued.
    RestartBlock,
}

impl SyscallRestart {
    /// Returns how a syscall that failed with `errno` restarts, if it does.
    pub(crate) fn from_errno(errno: Errno) -> Option<Self> {
        match errno {
            Errno::ERESTARTSYS => Some(Self::Sys),
            Errno::ERESTARTNOINTR => Some(Self::NoIntr),
            Errno::ERESTARTNOHAND => Some(Self::NoHandler),
            Errno::ERESTART_RESTARTBLOCK => Some(Self::RestartBlock),
            _ => None,
        }
    }

    /// Returns whether running `action`'s handler interrupts the syscall instead of restarting it.
    fn is_interrupted_by(self, action: &SigAction) -> bool {
        match self {
            Self::Sys => !action.flags.contains(SaFlags::RESTART),
            Self::NoIntr => false,
            Self::NoHandler | Self::RestartBlock => true,
        }
    }
}

/// Reads the guest's `SigSet` at `set`, failing with `EINVAL` unless `sigsetsize` is its size.
fn read_user_sigset<Platform: ShimPlatform>(
    set: UserPtr<SigSet>,
    sigsetsize: usize,
) -> Result<SigSet, Errno> {
    if sigsetsize != core::mem::size_of::<SigSet>() {
        return Err(Errno::EINVAL);
    }
    set.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)
}

impl<Platform: ShimPlatform> Task<Platform> {
    /// Blocks the mask at `mask`, if any, for the rest of a syscall, like Linux's
    /// `set_user_sigmask`. The syscall must end with [`Self::restore_signal_mask_unless`].
    pub(super) fn set_user_signal_mask(
        &self,
        mask: Option<UserPtr<SigSet>>,
        size: usize,
    ) -> Result<(), Errno> {
        let Some(mask) = mask else {
            return Ok(());
        };
        let mask = read_user_sigset::<Platform>(mask, size)?;
        self.take_signals_if_unblocking(mask);
        self.signals.saved_sigmask.set(Some(self.signals.blocked()));
        self.signals.set_signal_mask(mask);
        Ok(())
    }

    /// If blocking `blocked` unblocks any signal, takes every signal sent to this process,
    /// including those it has not been notified of yet, since, like Linux, a signal pending once
    /// `kill` returns is delivered as soon as it is unblocked. Call it before blocking `blocked`.
    fn take_signals_if_unblocking(&self, blocked: SigSet) {
        if !(self.signals.blocked() & !blocked).is_empty() {
            self.take_signals(true);
        }
    }

    /// Ends a syscall that may have set a temporary mask, restoring the mask it replaced unless
    /// `interrupted`, like Linux's `restore_saved_sigmask_unless`.
    ///
    /// An interrupted syscall keeps its mask until the signals that interrupted it are processed,
    /// so that a signal the mask unblocked is delivered, saving the replaced mask in its handler's
    /// frame; otherwise the replaced mask is restored then. Restoring it now would block the
    /// signal again, so a reissued syscall would be interrupted again forever.
    pub(super) fn restore_signal_mask_unless(&self, interrupted: bool) {
        if !interrupted && let Some(mask) = self.signals.saved_sigmask.take() {
            self.take_signals_if_unblocking(mask);
            self.signals.set_signal_mask(mask);
        }
    }

    pub(crate) fn sys_rt_sigprocmask(
        &self,
        how: SigmaskHow,
        set_ptr: Option<UserPtr<SigSet>>,
        oldset_ptr: Option<UserPtrMut<SigSet>>,
        sigsetsize: usize,
    ) -> Result<usize, Errno> {
        // Like Linux, the size is checked even without a new mask.
        if sigsetsize != core::mem::size_of::<SigSet>() {
            return Err(Errno::EINVAL);
        }
        let set = set_ptr
            .map(|set| read_user_sigset::<Platform>(set, sigsetsize))
            .transpose()?;

        if let Some(oldset_ptr) = oldset_ptr {
            let oldset = self.signals.blocked();
            oldset_ptr
                .write_at_offset::<Platform>(0, oldset)
                .ok_or(Errno::EFAULT)?;
        }

        if let Some(set) = set {
            let mut blocked = self.signals.blocked();
            match how {
                SigmaskHow::SIG_BLOCK => {
                    blocked = blocked | set;
                }
                SigmaskHow::SIG_UNBLOCK => {
                    blocked = blocked & !set;
                }
                SigmaskHow::SIG_SETMASK => {
                    blocked = set;
                }
            }
            self.take_signals_if_unblocking(blocked);
            self.signals.set_signal_mask(blocked);
        }

        Ok(0)
    }

    /// Handle syscall `rt_sigpending`.
    ///
    /// Like Linux, the signals pending for this thread or its process that it blocks are written
    /// to the first `sigsetsize` bytes at `set`.
    pub(crate) fn sys_rt_sigpending(
        &self,
        set: UserPtrMut<SigSet>,
        sigsetsize: usize,
    ) -> Result<usize, Errno> {
        if sigsetsize > core::mem::size_of::<SigSet>() {
            return Err(Errno::EINVAL);
        }
        // Report the signals other processes sent before this process was notified of them.
        self.take_signals(true);
        let (thread_pending, blocked) = self
            .signals
            .with_pending_signals(|queue| (queue.pending, queue.blocked));
        let pending = (thread_pending | self.signals.shared_pending.lock().pending) & blocked;
        UserPtrMut::<u8>::from_usize(set.as_usize())
            .write_slice_at_offset::<Platform>(0, &pending.as_bytes()[..sigsetsize])
            .ok_or(Errno::EFAULT)?;
        Ok(0)
    }

    /// Handle syscall `rt_sigtimedwait`, which `sigwaitinfo`, `sigtimedwait`, and `sigwait` use.
    ///
    /// Like Linux, this takes a signal in `set` that is pending for this thread or its process,
    /// without running its handler, waiting for one with `set` unblocked until `timeout`,
    /// if given, has passed.
    pub(crate) fn sys_rt_sigtimedwait(
        &self,
        set: UserPtr<SigSet>,
        info: Option<UserPtrMut<Siginfo>>,
        timeout: litebox_common_linux::TimeParam,
        sigsetsize: usize,
    ) -> Result<usize, Errno> {
        let mut set = read_user_sigset::<Platform>(set, sigsetsize)?;
        set.remove(Signal::SIGKILL);
        set.remove(Signal::SIGSTOP);
        let timeout = timeout.read::<Platform>()?;
        let (signal, siginfo) = if let Some(next) = self.take_next_pending_signal(!set, true) {
            next
        } else if timeout == Some(core::time::Duration::ZERO) {
            // Like Linux, a zero timeout fails without waiting.
            return Err(Errno::EAGAIN);
        } else {
            let wait = self.wait_cx().with_timeout(timeout);
            let woken = self.signals.with_signals_unblocked(set, || wait.sleep());
            // Like Linux, a wait that ends without a signal in `set` to take fails.
            self.take_next_pending_signal(!set, false)
                .or_else(|| self.take_next_pending_signal(!set, true))
                .ok_or(match woken {
                    WaitError::Interrupted => Errno::EINTR,
                    WaitError::TimedOut => Errno::EAGAIN,
                })?
        };
        if let Some(info) = info {
            info.write_at_offset::<Platform>(0, siginfo)
                .ok_or(Errno::EFAULT)?;
        }
        Ok(signal.as_i32().reinterpret_as_unsigned() as usize)
    }

    /// Takes the next signal not in `blocked` that is pending for this thread or its process.
    ///
    /// Like Linux, a thread-directed signal is taken before a process-directed one. If none is
    /// pending and `force` is set, this first does a forced [`Self::take_signals`], so it also
    /// sees the signals other processes sent before this process was notified of them, since on
    /// Linux a signal is pending once `kill` returns.
    fn take_next_pending_signal(&self, blocked: SigSet, force: bool) -> Option<(Signal, Siginfo)> {
        self.take_next_thread_signal(blocked).or_else(|| {
            if force {
                self.take_signals(true);
                // Check again for any thread-directed signals that became pending after taking signals.
                if let Some(next) = self.take_next_thread_signal(blocked) {
                    return Some(next);
                }
            }
            self.take_next_process_signal(blocked)
        })
    }

    /// Takes the next signal not in `blocked` that is pending for this thread alone.
    fn take_next_thread_signal(&self, blocked: SigSet) -> Option<(Signal, Siginfo)> {
        self.signals.pending.borrow().lock().take_next(blocked)
    }

    /// Takes the next signal not in `blocked` that is pending for this process: in a `vfork`
    /// window, for the child.
    fn take_next_process_signal(&self, blocked: SigSet) -> Option<(Signal, Siginfo)> {
        // The parent's process-directed signals wait for the suspended parent.
        if let Some(child_pending) = &mut *self.signals.vfork_child_shared_pending.borrow_mut() {
            return child_pending.take_next(blocked);
        }
        self.signals.shared_pending.lock().take_next(blocked)
    }

    /// Handle syscall `rt_sigsuspend`.
    ///
    /// The temporary mask outlives this call: `process_signals` delivers handlers under it or
    /// reissues the syscall when no handler runs, before restoring the saved mask.
    pub(crate) fn sys_rt_sigsuspend(
        &self,
        mask: UserPtr<SigSet>,
        sigsetsize: usize,
    ) -> Result<usize, Errno> {
        self.set_user_signal_mask(Some(mask), sigsetsize)?;
        self.sys_pause().map(|()| 0)
    }

    pub(crate) fn sys_sigaltstack(
        &self,
        ss_ptr: Option<UserPtr<SigAltStack>>,
        old_ss_ptr: Option<UserPtrMut<SigAltStack>>,
        ctx: &PtRegs,
    ) -> Result<usize, Errno> {
        let mut old_ss = self.signals.altstack.get();
        let is_on_stack = is_on_stack(&old_ss, arch::sp(ctx));
        if let Some(old_ss_ptr) = old_ss_ptr {
            if is_on_stack {
                old_ss.flags |= SsFlags::ONSTACK;
            }
            old_ss_ptr
                .write_at_offset::<Platform>(0, old_ss)
                .ok_or(Errno::EFAULT)?;
        }
        if let Some(ss_ptr) = ss_ptr {
            if is_on_stack {
                return Err(Errno::EPERM);
            }
            let ss = ss_ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
            self.signals.set_sigaltstack(ss)?;
        }
        Ok(0)
    }

    /// Returns the restored return register, or 0 after forcing `SIGSEGV` for a bad frame.
    pub(crate) fn sys_rt_sigreturn(&self, ctx: &mut PtRegs) -> usize {
        // Like Linux, the syscall a handler interrupted can no longer be resumed. The `vfork`
        // child shares the parent's thread state but cannot resume a syscall, so it leaves the
        // parent's alone.
        if self.vfork.borrow().is_none() {
            self.thread.discard_restart_block();
        }
        let uctx_addr = arch::uctx_addr(ctx);
        let uctx_ptr = UserPtr::<Ucontext>::from_usize(uctx_addr);
        let Some(uctx) = uctx_ptr.read_at_offset::<Platform>(0) else {
            return self.sigreturn_bad_frame();
        };

        // Linux installs the signal mask before validating and restoring the
        // machine context. A malformed context therefore still changes it.
        self.signals.set_signal_mask(uctx.sigmask);

        let Some(result) = arch::restore_sigcontext(self.global.platform, ctx, &uctx.mcontext)
        else {
            return self.sigreturn_bad_frame();
        };
        // Restore the alternate signal stack, ignoring errors.
        self.signals.set_sigaltstack(uctx.stack).ok();
        result
    }

    /// Fails `rt_sigreturn` like Linux: `SIGSEGV` is forced and the syscall
    /// returns 0 into whatever context was restored.
    fn sigreturn_bad_frame(&self) -> usize {
        self.force_signal(Signal::SIGSEGV, false);
        0
    }

    pub(crate) fn sys_rt_sigaction(
        &self,
        signal: Signal,
        act_ptr: Option<UserPtr<SigAction>>,
        oldact_ptr: Option<UserPtrMut<SigAction>>,
        sigsetsize: usize,
    ) -> Result<usize, Errno> {
        if sigsetsize != core::mem::size_of::<SigSet>() {
            return Err(Errno::EINVAL);
        }
        let act = if let Some(act_ptr) = act_ptr {
            Some(act_ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?)
        } else {
            None
        };
        // Like Linux, the actions of SIGKILL and SIGSTOP cannot change, but can be queried.
        let kernel_only = signal == Signal::SIGKILL || signal == Signal::SIGSTOP;
        if kernel_only && act.is_some() {
            return Err(Errno::EINVAL);
        }
        if signal == Signal::SIGCHLD && act.is_some() {
            // Linux decides whether to send `SIGCHLD` as the child terminates, so terminations
            // already notified to this process are taken under the old action. A termination
            // concurrent with this call, or not yet notified, which the guest cannot tell apart,
            // may still be reaped under the old action and signaled under the new one.
            self.take_signals(false);
        }

        let handlers = self.signals.handlers.borrow();
        let old_act = {
            let mut inner = handlers.inner.lock();
            let handler = &mut inner[signal];
            // Otherwise, like Linux's `SA_IMMUTABLE`, a forced fatal signal's action cannot even
            // be queried.
            if handler.immutable && !kernel_only {
                return Err(Errno::EINVAL);
            }
            let old_act = handler.action;
            if let Some(act) = act {
                handler.action = act;
                // The `vfork` child changes only its own copy of the dispositions and has no
                // children. Updating the broker under the handlers lock applies concurrent
                // changes in order.
                if signal == Signal::SIGCHLD
                    && self.vfork.borrow().is_none()
                    && action_reaps_children(&act) != action_reaps_children(&old_act)
                {
                    self.set_child_reaping(action_reaps_children(&act));
                }
                if action_ignores(signal, &act) {
                    // Keep the flush ordered with disposition changes: a newer handler may
                    // already have queued a signal once this lock is released.
                    let pending = self.signals.pending.borrow();
                    // Differs only in a `vfork` child, which owns neither the parent's thread
                    // queues nor its process-directed signals, but has its own of each.
                    if Arc::ptr_eq(&pending, self.thread.thread_pending_queue()) {
                        self.process().discard_thread_signals(signal);
                        self.signals.shared_pending.lock().discard(signal);
                    } else {
                        pending.lock().discard(signal);
                        if let Some(child_pending) =
                            &mut *self.signals.vfork_child_shared_pending.borrow_mut()
                        {
                            child_pending.discard(signal);
                        }
                    }
                }
            }
            old_act
        };
        drop(handlers);

        if let Some(oldact_ptr) = oldact_ptr {
            oldact_ptr
                .write_at_offset::<Platform>(0, old_act)
                .ok_or(Errno::EFAULT)?;
        }

        Ok(0)
    }

    /// Sets whether this process's children are reaped as they terminate, by having the broker
    /// discard their exits rather than retain them.
    pub(crate) fn set_child_reaping(&self, enabled: bool) {
        // Failure means the process service is unavailable or has failed, so no child can be
        // created or observed.
        let _ = self.global.litebox.set_child_exit_retention(!enabled);
    }

    pub(crate) fn sys_kill(&self, pid: i32, signal: i32) -> Result<usize, Errno> {
        let signal = signal_or_probe(signal)?;
        // The shared LiteBox instance retains the parent's process identity during `vfork`, so
        // the child can only signal itself locally. Check the child first: its ID can equal the
        // parent's in a new PID namespace.
        if self.vfork.borrow().is_some() {
            if pid != self.sys_getpid() {
                log_unsupported!("kill({pid}) in a vfork child");
                return Err(Errno::EINVAL);
            }
            if let Some(signal) = signal {
                self.send_vfork_child_shared_signal(signal, self.siginfo_from_self(signal));
            }
            return Ok(0);
        }
        // Like Linux, `kill` given the ID of any of this process's threads signals this process.
        if pid == self.pid || self.process().has_thread(pid) {
            if let Some(signal) = signal {
                // `kill` directs the signal to the process, so any of its threads not blocking
                // the signal may take it.
                self.send_shared_signal(signal, self.siginfo_from_self(signal));
            }
            Ok(0)
        } else {
            self.kill_processes(pid, signal)
        }
    }

    /// Handle syscall `pidfd_send_signal`.
    ///
    /// Like Linux, this sends `signal` as `kill` does, so its target sees an `SI_USER` signal from
    /// this process. A broker signal carries only its number, so caller-supplied `info`, which
    /// would set its `siginfo` as `rt_sigqueueinfo` does, is unsupported and fails with `ENOSYS`.
    /// `PIDFD_SIGNAL_*` flags, which Linux 6.9+ accepts, fail with `EINVAL` as on earlier kernels.
    pub(crate) fn sys_pidfd_send_signal(
        &self,
        pidfd: i32,
        signal: i32,
        info: Option<UserPtr<Siginfo>>,
        flags: u32,
    ) -> Result<usize, Errno> {
        if flags != 0 {
            return Err(Errno::EINVAL);
        }
        // The shared LiteBox instance retains the parent's process identity during `vfork`.
        if self.vfork.borrow().is_some() {
            log_unsupported!("pidfd_send_signal in a vfork child");
            return Err(Errno::EINVAL);
        }
        let fd = GuestFd::try_from(pidfd).map_err(|_| Errno::EBADF)?;
        if info.is_some() {
            log_unsupported!("pidfd_send_signal with siginfo");
            return Err(Errno::ENOSYS);
        }
        match self.fd_request(FdOperation::PidfdSignal {
            fd,
            signal: signal.cast_unsigned(),
        }) {
            Ok(FdResponse::Done) => {}
            Ok(FdResponse::PidfdMissing { .. }) => return Err(Errno::ESRCH),
            // Like Linux, a signal that cannot be queued fails with `EAGAIN`.
            Err(Errno::ENOMEM) => return Err(Errno::EAGAIN),
            Err(error) => return Err(error),
            Ok(_) => return Err(Errno::EIO),
        }
        // The pidfd may refer to this process.
        if signal != 0 {
            self.take_signals(true);
        }
        Ok(0)
    }

    pub(crate) fn sys_tkill(&self, tid: i32, signal: i32) -> Result<usize, Errno> {
        // Like Linux, `tkill` and `tgkill` reject nonpositive IDs before anything else, and check
        // the signal only once the thread is found.
        if tid <= 0 {
            return Err(Errno::EINVAL);
        }
        self.kill_thread(None, tid, signal)
    }

    pub(crate) fn sys_tgkill(&self, pid: i32, tid: i32, signal: i32) -> Result<usize, Errno> {
        if pid <= 0 || tid <= 0 {
            return Err(Errno::EINVAL);
        }
        self.kill_thread(Some(pid), tid, signal)
    }

    /// Sends signal number `signal` to thread `tid`, which, for `tgkill`, must belong to process
    /// `pid`.
    ///
    /// Never runs in a `vfork` child, which these syscalls end, so this thread's IDs are its own.
    fn kill_thread(&self, pid: Option<i32>, tid: i32, signal: i32) -> Result<usize, Errno> {
        let is_self = tid == self.tid();
        // Like Linux, the main thread's ID names this process's thread until the process ends,
        // even after that thread has ended.
        let is_main = tid == self.pid;
        if !is_self && !is_main && !self.process().has_thread(tid) {
            if pid == Some(self.pid) {
                return Err(Errno::ESRCH);
            }
            return self.kill_remote_thread(pid, tid, signal);
        }
        if pid.is_some_and(|pid| pid != self.pid) {
            return Err(Errno::ESRCH);
        }
        let Some(signal) = signal_or_probe(signal)? else {
            return Ok(0);
        };
        let siginfo = self.siginfo_tkill_from_self(signal);
        if is_self {
            self.try_send_signal(signal, siginfo)?;
            return Ok(0);
        }
        match self.send_thread_signal(tid, signal, siginfo) {
            // Like Linux, an ended main thread takes signals, dropping them.
            Err(Errno::ESRCH) if is_main => Ok(0),
            result => result.map(|()| 0),
        }
    }

    /// Sends signal number `signal` to thread `tid` of another process, which, for `tgkill`, must
    /// be `pid`.
    fn kill_remote_thread(&self, pid: Option<i32>, tid: i32, signal: i32) -> Result<usize, Errno> {
        let thread = match self.remote_thread(pid, tid) {
            Ok(found) => found,
            // Without a process service, no other process exists.
            Err(ProcessError::Unavailable) => return Err(Errno::ESRCH),
            Err(error) => return Err(error.into()),
        };
        let send = |number: u32| {
            // Like Linux, a main thread whose process still exists takes signals even when it has
            // yet to start or has ended, dropping them.
            let Some(target) = thread.target else {
                return Ok(0);
            };
            match self.global.litebox.send_signal(target, number) {
                Ok(()) => Ok(0),
                Err(ProcessError::NoSuchProcess) if thread.is_main => Ok(0),
                Err(ProcessError::Unavailable) => Err(Errno::ESRCH),
                // Like Linux, a signal that cannot be queued fails with `EAGAIN`.
                Err(ProcessError::OutOfMemory) => Err(Errno::EAGAIN),
                Err(error) => Err(error.into()),
            }
        };
        match signal_or_probe(signal) {
            Ok(_) => send(signal.cast_unsigned()),
            Err(error) => {
                send(0)?;
                Err(error)
            }
        }
    }

    /// Sends `signal` to the processes `kill` selects with `pid`, other than this process alone.
    fn kill_processes(&self, pid: i32, signal: Option<Signal>) -> Result<usize, Errno> {
        let target = match pid {
            1.. => SignalTarget::Process(ProcessId(pid.cast_unsigned())),
            0 => SignalTarget::ProcessGroup(
                self.global
                    .litebox
                    .process_info(ProcessId(self.pid.cast_unsigned()))?
                    .membership
                    .process_group,
            ),
            -1 => SignalTarget::All,
            i32::MIN => return Err(Errno::ESRCH),
            _ => SignalTarget::ProcessGroup(ProcessGroupId(pid.unsigned_abs())),
        };
        let number = signal.map_or(0, |signal| signal.as_i32().cast_unsigned());
        let litebox = &self.global.litebox;
        let result = match litebox.send_signal(target, number) {
            // Like Linux, the ID of any of a process's threads selects the process.
            Err(ProcessError::NoSuchProcess) if matches!(target, SignalTarget::Process(_)) => self
                .thread_owner(pid)
                .and_then(|owner| litebox.send_signal(SignalTarget::Process(owner), number)),
            result => result,
        };
        match result {
            Ok(()) => {}
            // Without a process service, no other process exists.
            Err(ProcessError::Unavailable) if matches!(target, SignalTarget::Process(_)) => {
                return Err(Errno::ESRCH);
            }
            Err(error) => return Err(error.into()),
        }
        // The group may include this process.
        if signal.is_some() && matches!(target, SignalTarget::ProcessGroup(_)) {
            self.take_signals(true);
        }
        Ok(0)
    }

    /// Returns whether there are any pending signals that can be delivered.
    pub(crate) fn has_pending_signals(&self) -> bool {
        let (thread_pending, blocked) = self
            .signals
            .with_pending_signals(|queue| (queue.pending, queue.blocked));
        if !(thread_pending & !blocked).is_empty() {
            return true;
        }
        // The parent's process-directed signals wait for the suspended parent, so they must not
        // interrupt the child: its restarted syscalls would be interrupted again forever.
        if let Some(child_pending) = &*self.signals.vfork_child_shared_pending.borrow() {
            return !(child_pending.pending & !blocked).is_empty();
        }
        let shared_pending = self.signals.shared_pending.lock().pending & !blocked;
        !shared_pending.is_empty()
    }

    /// Returns the set of all pending (deliverable) signals.
    #[cfg(test)]
    pub(crate) fn pending_signal_set(&self) -> SigSet {
        let blocked = self.signals.blocked();
        let thread = self.signals.pending.borrow().lock().pending & !blocked;
        let shared = self.signals.shared_pending.lock().pending & !blocked;
        thread | shared
    }

    /// Installs `sigaction` for `signal` with no flags or mask.
    #[cfg(test)]
    pub(crate) fn set_test_signal_action(&self, signal: Signal, sigaction: usize) {
        let action = SigAction {
            sigaction,
            ..SigAction::new_zeroed()
        };
        self.sys_rt_sigaction(
            signal,
            Some(UserPtr::from_ptr(&raw const action)),
            None,
            core::mem::size_of::<SigSet>(),
        )
        .unwrap();
    }

    #[cfg(test)]
    pub(crate) fn take_pending_siginfo(&self, signal: Signal) -> Siginfo {
        self.signals.pending.borrow().lock().remove(signal)
    }

    /// Deliver any pending signals.
    ///
    /// If `restart` is set, `ctx` is the return from a syscall interrupted by a signal, which
    /// restarts unless the first handler delivered interrupts it.
    pub(crate) fn process_signals(&self, ctx: &mut PtRegs, mut restart: Option<SyscallRestart>) {
        loop {
            let blocked = self.signals.blocked();
            let next = self.take_next_pending_signal(blocked, false);
            let Some((signal, siginfo)) = next else {
                // Like Linux, once no handler takes the mask an interrupted syscall replaced,
                // resolve the syscall and restore the mask, then take the signals it unblocks
                // before the guest runs, and so before a reissued syscall waits again.
                let Some(mask) = self.signals.saved_sigmask.take() else {
                    break;
                };
                if let Some(restart) = restart.take() {
                    self.reissue_syscall(ctx, restart);
                }
                self.take_signals_if_unblocking(mask);
                self.signals.set_signal_mask(mask);
                continue;
            };
            if self.is_exiting() {
                // Don't deliver any more signals if exiting.
                return;
            }

            let action = self.signals.handlers.borrow().inner.lock()[signal].action;
            // Like Linux, an init process takes no default action but `SIGKILL`'s and
            // `SIGSTOP`'s, which reach it only from an ancestor namespace or the kernel.
            let init_ignores_default =
                self.is_init_process() && !matches!(signal, Signal::SIGKILL | Signal::SIGSTOP);
            #[expect(clippy::match_same_arms)]
            match action.sigaction {
                SIG_DFL if init_ignores_default => {}
                SIG_DFL => {
                    match signal.default_disposition() {
                        SignalDisposition::Terminate
                        | SignalDisposition::Core
                        | SignalDisposition::Stop => {
                            if self.vfork.borrow().is_some() {
                                // The signal kills only the vfork child. The parent resumes
                                // with its own signal state, whose pending signals this loop
                                // then delivers.
                                let signal = signal.as_i32().cast_unsigned();
                                self.exit_vfork_child(ProcessExitStatus::Signaled { signal }, ctx);
                                // `ctx` is now the parent's return from vfork.
                                restart = None;
                                continue;
                            }
                            // STOP is not currently supported, so treat as
                            // terminate. Core dumps are also not currently
                            // supported.
                            litebox_util_log::error!(
                                signal:? = signal,
                                pid:% = self.pid,
                                tid:% = self.tid();
                                "fatal signal: terminating task"
                            );
                            self.exit_group(ExitStatus::Signal(signal));
                        }
                        SignalDisposition::Ignore => {}
                        SignalDisposition::Continue => {
                            // Stop is not supported, so continue does nothing.
                        }
                    }
                }
                SIG_IGN => {}
                _ => {
                    // Resolve the syscall before the frame saves `ctx`, so a restarting syscall
                    // is reissued when the handler returns.
                    if let Some(restart) = restart.take()
                        && !restart.is_interrupted_by(&action)
                    {
                        self.reissue_syscall(ctx, restart);
                    }
                    let delivered =
                        arch::sigreturn_trampoline(self, &action).and_then(|trampoline| {
                            self.signals.deliver_signal(
                                self.global.platform,
                                signal,
                                &siginfo,
                                &action,
                                ctx,
                                trampoline,
                            )
                        });
                    if let Err(DeliverFault) = delivered {
                        // Failed to deliver signal. Inject a SIGSEGV
                        // (terminating the process if we were trying to deliver
                        // a SIGSEGV).
                        self.force_signal(Signal::SIGSEGV, signal == Signal::SIGSEGV);
                    }
                }
            }
        }
        // No handler ran, so the interrupted syscall is invisible to the guest.
        if let Some(restart) = restart {
            self.reissue_syscall(ctx, restart);
        }
    }

    /// Moves `ctx` back to reissue its interrupted syscall, or, like Linux, to issue
    /// `restart_syscall` in its place if it saved its state to resume from.
    fn reissue_syscall(&self, ctx: &mut PtRegs, restart: SyscallRestart) {
        arch::restore_syscall_registers(ctx);
        self.global.platform.rewind_syscall(ctx);
        if restart == SyscallRestart::RestartBlock {
            arch::set_syscall_number(ctx, ::syscalls::Sysno::restart_syscall);
        }
    }

    /// Check whether the process-wide alarm deadline has passed and, if so,
    /// enqueue `SIGALRM`.
    ///
    /// Note this is a fallback in case the platform does not support timers.
    #[cfg(feature = "alarm_fallback")]
    #[inline]
    pub(crate) fn check_alarm_deadline(&self) {
        let mut alarm = self.process().alarm_timer.lock();
        if alarm.handle.is_some() {
            // If the platform supports timers, we rely on those to trigger SIGALRM, so we don't need
            // to check the deadline here.
            return;
        }
        if alarm
            .deadline
            .is_some_and(|deadline| self.global.platform.now() >= deadline)
        {
            alarm.deadline = None;
            self.send_shared_signal(
                litebox_common_linux::signal::Signal::SIGALRM,
                siginfo_kill(litebox_common_linux::signal::Signal::SIGALRM),
            );
        }
    }

    pub(crate) fn queue_signals(&self, signal: litebox_common_linux::signal::Signal) {
        if signal == litebox_common_linux::signal::Signal::SIGALRM {
            // The platform timer fired; clear the stored deadline so that a
            // subsequent `alarm()` call does not see a stale positive remaining
            // time due to timer imprecision (the timer can fire slightly before
            // the exact deadline).
            self.process().alarm_timer.lock().deadline = None;
        }
        self.send_shared_signal(signal, siginfo_kill(signal));
    }

    /// Like [`ProcessState::signal_thread`](crate::syscalls::process::ProcessState::signal_thread),
    /// using this thread's dispositions, which the process's threads share.
    pub(super) fn send_thread_signal(
        &self,
        tid: i32,
        signal: Signal,
        siginfo: Siginfo,
    ) -> Result<(), Errno> {
        let handlers = self.signals.handlers.borrow();
        let inner = handlers.inner.lock();
        self.process().signal_thread(tid, signal, siginfo, &inner)
    }

    /// Returns whether the process this task currently runs as is an init process: in a `vfork`
    /// window, the child, and otherwise this process.
    fn is_init_process(&self) -> bool {
        match &*self.vfork.borrow() {
            Some(vfork) => vfork.child_init_process,
            None => self.process().init_process.load(Ordering::Relaxed),
        }
    }

    /// Like [`Self::try_send_signal`], but ignores the failure.
    pub(crate) fn send_signal(&self, signal: Signal, siginfo: Siginfo) {
        let _ = self.try_send_signal(signal, siginfo);
    }

    /// Sends `signal` to this thread, unless it ignores it, failing like [`PendingSignals::push`].
    fn try_send_signal(&self, signal: Signal, siginfo: Siginfo) -> Result<(), Errno> {
        let max_queued = self.rlimit(RlimitResource::SIGPENDING).rlim_cur;
        let init = self.is_init_process();
        let handlers = self.signals.handlers.borrow();
        let inner = handlers.inner.lock();
        let queued = self.signals.with_pending_signals(|queue| {
            queue.push_unless_ignored(max_queued, signal, siginfo, &inner, init)
        })?;
        drop(inner);
        if queued && self.process().signalfd_waiters.load(Ordering::SeqCst) != 0 {
            self.interrupt_siblings();
        }
        Ok(())
    }

    /// Creates the `Siginfo` for `signal` sent by this process and its user, naming the process by
    /// its guest-visible ID, which during a vfork window is the child's.
    fn siginfo_from_self(&self, signal: Signal) -> Siginfo {
        siginfo_kill_from(signal, self.sys_getpid(), self.credentials.uid)
    }

    /// Like [`Self::siginfo_from_self`], but with the `SI_TKILL` code of `tkill` and `tgkill`.
    fn siginfo_tkill_from_self(&self, signal: Signal) -> Siginfo {
        siginfo_tkill_from(signal, self.sys_getpid(), self.credentials.uid)
    }

    /// Sends `SIGPIPE` to this thread, from itself, if `result` is the `EPIPE` of a write to a
    /// broken pipe or a send without `MSG_NOSIGNAL`.
    ///
    /// Like Linux, message-oriented (datagram and sequenced-packet) sockets report `EPIPE` without
    /// raising `SIGPIPE`.
    pub(crate) fn send_sigpipe_on_epipe<T>(
        &self,
        result: &Result<T, Errno>,
        is_message_oriented: bool,
        flags: SendFlags,
    ) {
        if let Err(Errno::EPIPE) = result
            && !is_message_oriented
            && !flags.contains(SendFlags::NOSIGNAL)
        {
            self.send_signal(Signal::SIGPIPE, self.siginfo_from_self(Signal::SIGPIPE));
        }
    }

    /// Sends a process-directed signal (stored in shared_pending).
    pub(crate) fn send_shared_signal(&self, signal: Signal, siginfo: Siginfo) {
        // The parent's flag even in a `vfork` window, unlike [`Self::is_init_process`], since
        // process-directed signals are queued for the parent.
        let init = self.process().init_process.load(Ordering::Relaxed);
        let handlers = self.signals.handlers.borrow();
        let inner = handlers.inner.lock();
        // During a vfork window the dispositions are the child's, but process-directed signals
        // stay queued for the suspended parent, whose restored dispositions apply on delivery.
        // Only the parent's init rules for `SIGKILL` and `SIGSTOP`, which no disposition affects,
        // apply now.
        let ignored = if self.vfork.borrow().is_none() {
            is_signal_ignored(
                signal,
                &siginfo,
                self.signals.blocked_or_waited(),
                &inner,
                init,
            )
        } else {
            matches!(signal, Signal::SIGKILL | Signal::SIGSTOP)
                && init
                && !sent_from_outside_namespace(&siginfo)
        };
        if ignored {
            return;
        }
        // The queue is the parent's even during a vfork window, so the parent's limit applies.
        // Every real-time caller uses `SI_USER`, so these signals never fail to be made pending.
        debug_assert!(!signal.is_rt_signal() || siginfo.code == SI_USER);
        let _ = self.signals.shared_pending.lock().push(
            self.process().max_queued_signals(),
            signal,
            siginfo,
        );
        drop(inner);
        drop(handlers);
        // Publish before waking: the receiving thread may block this signal,
        // while an eligible sibling is asleep or executing guest code. Waking
        // only at platform receipt lets siblings check too early and miss it.
        self.interrupt_siblings();
    }

    /// Queues `signal` as a process-directed signal of the `vfork` child, unless the child ignores
    /// it. Only the child's own `kill` sends one.
    fn send_vfork_child_shared_signal(&self, signal: Signal, siginfo: Siginfo) {
        let max_queued = self.rlimit(RlimitResource::SIGPENDING).rlim_cur;
        let init = self.is_init_process();
        let handlers = self.signals.handlers.borrow();
        let inner = handlers.inner.lock();
        let blocked = self.signals.blocked_or_waited();
        if is_signal_ignored(signal, &siginfo, blocked, &inner, init) {
            return;
        }
        // `kill` uses `SI_USER`, so its signals never fail to be made pending.
        debug_assert_eq!(siginfo.code, SI_USER);
        if let Some(child_pending) = &mut *self.signals.vfork_child_shared_pending.borrow_mut() {
            let _ = child_pending.push(max_queued, signal, siginfo);
        }
    }

    /// Forces a signal to be delivered on next call to `check_for_signals`.
    fn force_signal(&self, signal: Signal, force_exit: bool) {
        let siginfo = Siginfo {
            signo: signal.as_i32(),
            errno: 0,
            code: SI_KERNEL,
            __pad: 0,
            data: SiginfoData::new_zeroed(),
        };
        self.force_signal_with_info(signal, force_exit, siginfo);
    }

    fn force_signal_with_info(&self, signal: Signal, force_exit: bool, siginfo: Siginfo) {
        assert!(matches!(
            signal,
            Signal::SIGKILL
                | Signal::SIGSEGV
                | Signal::SIGBUS
                | Signal::SIGFPE
                | Signal::SIGTRAP
                | Signal::SIGILL
        ));

        let max_queued = self.rlimit(RlimitResource::SIGPENDING).rlim_cur;
        let handlers = self.signals.handlers.borrow();
        let mut inner = handlers.inner.lock();
        // Only standard signals are forced, so they are always made pending.
        let _ = self
            .signals
            .pending
            .borrow()
            .lock()
            .push(max_queued, signal, siginfo);

        // Update the handler if necessary to ensure the signal is handled.
        let handler = &mut inner[signal];
        if force_exit
            || self.signals.blocked().contains(signal)
            || handler.action.sigaction == SIG_IGN
        {
            let mut blocked = self.signals.blocked();
            blocked.remove(signal);
            self.signals.set_signal_mask(blocked);
            handler.action = SigAction {
                sigaction: SIG_DFL,
                ..SigAction::new_zeroed()
            };
            // Don't allow further changes to this action.
            handler.immutable = true;
        }
        // Like Linux, an init process that faults without a handler loses its exemption from
        // default actions, so the fault's default action applies instead of the fault repeating
        // forever. In a vfork window the fault is the child's.
        if handler.action.sigaction == SIG_DFL {
            match &mut *self.vfork.borrow_mut() {
                Some(vfork) => vfork.child_init_process = false,
                None => self.process().init_process.store(false, Ordering::Relaxed),
            }
        }
    }

    pub(crate) fn handle_exception_request(
        &self,
        info: &litebox::shim::ExceptionInfo,
        ctx: &mut PtRegs,
    ) {
        #[cfg(target_arch = "x86_64")]
        let (signal, fault_address) = match info.exception {
            Exception::DIVIDE_ERROR => (Signal::SIGFPE, arch::pc(ctx)),
            Exception::BREAKPOINT => (Signal::SIGTRAP, 0),
            Exception::INVALID_OPCODE => (Signal::SIGILL, arch::pc(ctx)),
            Exception::PAGE_FAULT => (Signal::SIGSEGV, info.cr2),
            // Unknown exceptions map to SIGSEGV, though another signal may fit some of them
            // better.
            _ => (Signal::SIGSEGV, 0),
        };
        // Inverts the mapping `litebox_platform_linux_userland`'s
        // `exception_signal_handler` performs. That mapping is lossy: SIGSEGV,
        // SIGBUS and SIGFPE all fold into `DATA_ABORT_LOWER_EL`, so a guest
        // SIGFPE arrives here as SIGSEGV, and SIGBUS only as `bus_error`.
        //
        #[cfg(target_arch = "aarch64")]
        let (signal, fault_address) = match info.exception {
            Exception::BRK64
            | Exception::BREAKPOINT_LOWER_EL
            | Exception::BREAKPOINT_CURRENT_EL => (Signal::SIGTRAP, 0),
            Exception::INSTRUCTION_ABORT_LOWER_EL | Exception::INSTRUCTION_ABORT_CURRENT_EL => {
                (Signal::SIGILL, arch::pc(ctx))
            }
            // Data aborts and unknown exception classes map to SIGSEGV.
            _ => (Signal::SIGSEGV, info.fault_address),
        };
        // Like Linux, only page faults report the faulting address; other
        // exceptions report the faulting instruction's.
        #[cfg(target_arch = "riscv64")]
        let (signal, fault_address) = match info.exception {
            Exception::INSTRUCTION_PAGE_FAULT
            | Exception::LOAD_PAGE_FAULT
            | Exception::STORE_PAGE_FAULT => (Signal::SIGSEGV, info.fault_address),
            Exception::ILLEGAL_INSTRUCTION => (Signal::SIGILL, arch::pc(ctx)),
            Exception::BREAKPOINT => (Signal::SIGTRAP, arch::pc(ctx)),
            Exception::INSTRUCTION_ADDRESS_MISALIGNED
            | Exception::LOAD_ADDRESS_MISALIGNED
            | Exception::STORE_ADDRESS_MISALIGNED => (Signal::SIGBUS, arch::pc(ctx)),
            // Access faults and unknown exceptions map to SIGSEGV.
            _ => (Signal::SIGSEGV, arch::pc(ctx)),
        };
        // See `ExceptionInfo::bus_error`.
        let signal = if signal == Signal::SIGSEGV && info.bus_error {
            Signal::SIGBUS
        } else {
            signal
        };
        self.signals.last_exception.set(*info);
        self.force_signal_with_info(signal, false, siginfo_exception(signal, fault_address));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn sigaction_holds_disposition_lock_while_discarding() {
        let task = crate::syscalls::tests::init_platform();
        let signal = Signal::SIGUSR1;
        task.signals.set_signal_mask(SigSet::empty().with(signal));
        let sibling = task.clone_for_test().unwrap();
        task.send_signal(signal, siginfo_kill(signal));
        sibling.send_signal(signal, siginfo_kill(signal));
        task.send_shared_signal(signal, siginfo_kill(signal));

        let handlers = task.signals.handlers.borrow().clone();
        let checks = Arc::new(AtomicUsize::new(0));
        let check = || {
            let handlers = handlers.clone();
            let checks = checks.clone();
            alloc::boxed::Box::new(move || {
                assert!(handlers.inner.try_lock().is_none());
                checks.fetch_add(1, Ordering::Relaxed);
            })
        };
        task.signals.pending.borrow().lock().before_discard = Some(check());
        sibling.signals.pending.borrow().lock().before_discard = Some(check());
        task.signals.shared_pending.lock().before_discard = Some(check());

        task.set_test_signal_action(signal, SIG_IGN);
        assert_eq!(checks.load(Ordering::Relaxed), 3);
        assert!(task.signals.pending.borrow().lock().pending.is_empty());
        assert!(sibling.signals.pending.borrow().lock().pending.is_empty());
        assert!(task.signals.shared_pending.lock().pending.is_empty());

        task.set_test_signal_action(signal, 0x1000);
        task.send_shared_signal(signal, siginfo_kill(signal));
        assert_eq!(rt_sigpending(&task), SigSet::empty().with(signal));
    }

    fn rt_sigpending(task: &Task<crate::syscalls::tests::TestPlatform>) -> SigSet {
        let mut pending = SigSet::empty();
        task.sys_rt_sigpending(
            UserPtrMut::from_ptr(&raw mut pending),
            core::mem::size_of::<SigSet>(),
        )
        .unwrap();
        pending
    }

    #[test]
    fn realtime_signals_queue_up_to_the_sigpending_limit() {
        use litebox_common_linux::Rlimit;

        let task = crate::syscalls::tests::init_platform();
        let signal = Signal::try_from(litebox_common_linux::signal::SIGRTMIN).unwrap();
        task.signals.set_signal_mask(SigSet::empty().with(signal));
        let queued = || task.signals.pending.borrow().lock().queue.len();
        task.send_signal(signal, siginfo_kill(signal));
        task.send_signal(signal, siginfo_kill(signal));
        assert_eq!(queued(), 2);

        task.do_prlimit(
            RlimitResource::SIGPENDING,
            Some(Rlimit {
                rlim_cur: 3,
                rlim_max: 3,
            }),
        )
        .unwrap();
        for _ in 0..2 {
            task.send_signal(signal, siginfo_kill(signal));
        }
        assert_eq!(queued(), 3);
    }

    #[test]
    fn vfork_pending_signal_queues_survive_exec() {
        let task = crate::syscalls::tests::init_platform();
        let realtime = Signal::try_from(litebox_common_linux::signal::SIGRTMIN).unwrap();
        let blocked = SigSet::empty().with(realtime).with(Signal::SIGUSR1);
        task.signals.set_signal_mask(blocked);
        let parent_info = siginfo_kill_from(Signal::SIGUSR1, 5, 1000);
        task.send_signal(Signal::SIGUSR1, parent_info.clone());
        let parent = task.signals.begin_vfork_child(false);

        let child_info = siginfo_kill_from(realtime, 7, 1000);
        {
            let mut shared = task.signals.vfork_child_shared_pending.borrow_mut();
            let shared = shared.as_mut().unwrap();
            shared.push(0, realtime, child_info.clone()).unwrap();
            shared
                .push(usize::MAX, realtime, child_info.clone())
                .unwrap();
            shared
                .push(usize::MAX, realtime, child_info.clone())
                .unwrap();
        }
        let mut thread_info = child_info;
        thread_info.code = SI_TKILL;
        task.signals
            .pending
            .borrow()
            .lock()
            .push(usize::MAX, realtime, thread_info)
            .unwrap();

        let pending = task.signals.vfork_child_pending_signals();
        assert_eq!(pending.process.len(), 3);
        assert_eq!(pending.thread.len(), 1);
        assert_eq!(pending.process[0].data.pid(), 0);
        assert_eq!(pending.thread[0].data.pid(), 7);
        let restored = SignalState::<crate::syscalls::tests::TestPlatform>::inherited(
            blocked,
            SigSet::empty(),
            pending.clone(),
        );
        assert_eq!(restored.blocked(), blocked);
        for (queue, expected) in [
            (restored.shared_pending.clone(), pending.process),
            (restored.active_pending_queue(), pending.thread),
        ] {
            let mut queue = queue.lock();
            for info in expected {
                assert_eq!(queue.take_next(SigSet::empty()), Some((realtime, info)));
            }
            assert!(queue.take_next(SigSet::empty()).is_none());
        }
        task.signals.restore_vfork_parent(parent);
        assert_eq!(
            task.signals
                .pending
                .borrow()
                .lock()
                .take_next(SigSet::empty()),
            Some((Signal::SIGUSR1, parent_info))
        );
    }

    #[test]
    fn vfork_and_parent_disposition_changes_discard_separate_private_queues() {
        let task = crate::syscalls::tests::init_platform();
        let signal = Signal::SIGUSR1;
        task.signals.set_signal_mask(SigSet::empty().with(signal));
        let sibling = task.clone_for_test().unwrap();
        task.send_signal(signal, siginfo_kill(signal));
        sibling.send_signal(signal, siginfo_kill(signal));
        let parent = task.signals.begin_vfork_child(false);
        task.send_signal(signal, siginfo_kill(signal));
        task.set_test_signal_action(signal, SIG_IGN);
        assert!(task.signals.pending.borrow().lock().pending.is_empty());
        assert!(
            sibling
                .signals
                .pending
                .borrow()
                .lock()
                .pending
                .contains(signal)
        );
        assert!(
            task.thread
                .thread_pending_queue()
                .lock()
                .pending
                .contains(signal)
        );
        task.send_signal(signal, siginfo_kill(signal));
        sibling.set_test_signal_action(signal, SIG_IGN);
        assert!(
            task.signals
                .pending
                .borrow()
                .lock()
                .pending
                .contains(signal)
        );
        assert!(task.thread.thread_pending_queue().lock().pending.is_empty());
        assert!(sibling.signals.pending.borrow().lock().pending.is_empty());
        task.signals.restore_vfork_parent(parent);
        assert!(Arc::ptr_eq(
            &task.signals.pending.borrow(),
            task.thread.thread_pending_queue()
        ));
        assert!(task.signals.pending.borrow().lock().pending.is_empty());
    }

    #[test]
    fn signals_for_another_thread_that_ignores_them_unblocked_are_dropped() {
        use litebox::event::wait::CheckForInterrupt as _;

        let task = crate::syscalls::tests::init_platform();
        let sibling = task.clone_for_test().unwrap();
        let realtime = Signal::try_from(litebox_common_linux::signal::SIGRTMIN).unwrap();
        for signal in [Signal::SIGUSR1, Signal::SIGUSR2, realtime] {
            task.set_test_signal_action(signal, SIG_IGN);
        }
        sibling
            .signals
            .set_signal_mask(SigSet::empty().with(Signal::SIGUSR2));
        let send = |signal| {
            task.send_thread_signal(sibling.tid(), signal, siginfo_kill(signal))
                .unwrap();
        };
        // `SIGURG` is ignored by default.
        for signal in [Signal::SIGUSR1, Signal::SIGUSR2, Signal::SIGURG, realtime] {
            send(signal);
        }
        // Like Linux, only the blocked signal is queued, and it does not interrupt the sibling.
        let queued = || sibling.signals.pending.borrow().lock().pending;
        assert_eq!(queued(), SigSet::empty().with(Signal::SIGUSR2));
        assert!(!sibling.check_for_interrupt());

        // `rt_sigtimedwait` still counts the signals it waits for as blocked.
        sibling
            .signals
            .set_signal_mask(SigSet::empty().with(realtime));
        sibling
            .signals
            .with_signals_unblocked(SigSet::empty().with(realtime), || {
                send(realtime);
            });
        assert!(queued().contains(realtime));
    }

    #[test]
    fn discard_removes_all_realtime_instances_and_preserves_other_signals() {
        let signal = Signal::try_from(litebox_common_linux::signal::SIGRTMIN).unwrap();
        let other = Signal::try_from(signal.as_i32() + 1).unwrap();
        let mut pending = PendingSignals::new(SigSet::empty(), Arc::default());
        for queued in [signal, other, signal, Signal::SIGUSR1, other] {
            pending.queue.push_back(siginfo_kill(queued));
            pending.pending.add(queued);
        }

        pending.discard(signal);
        let expected = SigSet::empty().with(other).with(Signal::SIGUSR1);
        assert_eq!(pending.pending, expected);
        assert_eq!(
            pending
                .queue
                .iter()
                .map(|info| info.signo)
                .collect::<alloc::vec::Vec<_>>(),
            [other.as_i32(), Signal::SIGUSR1.as_i32(), other.as_i32()]
        );

        pending.discard(signal);
        assert_eq!(pending.pending, expected);
        assert_eq!(pending.queue.len(), 3);
        pending.remove(other);
        assert!(pending.pending.contains(other));
        pending.remove(other);
        assert!(!pending.pending.contains(other));
        assert!(pending.pending.contains(Signal::SIGUSR1));
    }
}
