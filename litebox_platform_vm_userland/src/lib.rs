// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! LiteBox platform for a ring-3 runner on the LiteBox VM kernel.
//!
//! Assumptions:
//! - The runner, its shim, and the guest share one address space and its
//!   threads (the guest's are the runner's, see [`thread`]); the guest can
//!   tamper with all of it. The kernel does not trust the runner.
//! - The kernel reaches this platform only through [`kcall`] and upcalls
//!   ([`VmUserland::upcall_entry_address`]); it does demand paging itself.
//! - The shim's VMAs decide the layout of the runner-managed area; the kernel
//!   keeps the authoritative record (see `litebox_common_vm_abi`, Memory).
//! - The guest owns the FS base, and the runner the GS base, its thread
//!   pointer (see [`thread`]); transitions between the guest and the runner
//!   leave them alone. The runner assumes that the guest never changes the
//!   GS base: nothing stops it (FSGSBASE is enabled, and `wrgsbase` is not
//!   rewritten), but doing so breaks only the runner, which is not trusted.
//!   Runner code uses no other thread-local storage.

#![cfg(target_arch = "x86_64")]
#![no_std]
#![warn(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

pub mod kcall;
pub mod process;
/// Only for runners, which are bare-metal programs; host builds (e.g., tests)
/// keep `std`'s entry, allocator, and panic handler.
#[cfg(target_os = "none")]
pub mod start;
pub mod thread;
mod timer;

pub use timer::Timer;

use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};
use litebox::mm::vmap::{
    NoopPhysPageMapInfo, PhysPageAddrArray, PhysPageMapPermissions, PhysPointerError, VmapManager,
};
use litebox::platform::page_mgmt::{
    AllocationError, AllocationOptions, DeallocationError, FixedAddressBehavior,
    HintPlacementBehavior, MemoryRegionPermissions, PermissionUpdateError,
};
use litebox::platform::{
    ArchSpecificError, ArchSpecificProvider, ArchSpecificRegister, PageManagementProvider,
    RawPointerProvider, common_providers::reservations::NoTrackedReservations,
};
use litebox::utils::TruncateExt as _;
use litebox_common_linux::{
    PAGE_SIZE,
    vmem::{PageFaultError, VmFlags, VmemPageFaultHandler},
};
use litebox_common_vm_abi::{
    LogLevel, Placement, Populate, Prot, RUNNER_MANAGED_MAX, RUNNER_MANAGED_MIN, Resource, Sharing,
    StartupInfo, Status, UsageTarget, WallClock,
};
use litebox_platform::sync::{
    ImmediatelyWokenUp, RawMutex as RawMutexTrait, RawMutexProvider, UnblockedOrTimedOut,
    WaitWakerProvider,
};
use litebox_platform::time::{
    CpuTime, Instant as InstantTrait, SystemTime as SystemTimeTrait, TimeProvider,
};
use zerocopy::{FromBytes, IntoBytes};

#[expect(clippy::cast_possible_truncation, reason = "x86-64 only")]
const MANAGED_MIN: usize = RUNNER_MANAGED_MIN as usize;
#[expect(clippy::cast_possible_truncation, reason = "x86-64 only")]
const MANAGED_MAX: usize = RUNNER_MANAGED_MAX as usize;

/// Exclusive access to a single-threaded driver's message window.
///
/// Only the platform entry point can issue this handle, from the kernel's
/// startup page. A driver cannot create one from an arbitrary `StartupInfo`,
/// clone it or send it to another thread. See [`DriverMailbox::serve`].
pub struct DriverMailbox(core::ptr::NonNull<[u8]>);

/// Guest pointers are confined to the runner-managed area, so the shim never
/// accesses runner memory on the guest's behalf.
pub struct VmUserland {
    wall_clock: WallClock,
}

impl VmUserland {
    /// Before the runner runs a guest. At most once.
    ///
    /// # Panics
    ///
    /// Panics if the clock frequency is zero.
    pub fn new(info: &StartupInfo) -> Self {
        assert!(info.clock_khz != 0, "clock frequency must not be zero");
        TIMED_WAIT
            .clock_khz
            .store(info.clock_khz, Ordering::Relaxed);
        // The main thread's thread pointer.
        thread::current();
        Self {
            wall_clock: info.wall_clock,
        }
    }

    /// For [`kcall::ready`].
    pub fn upcall_entry_address() -> usize {
        thread::upcall_entry as *const () as usize
    }
}

pub struct GuestValidateAccess;

impl litebox::platform::common_providers::userspace_pointers::ValidateAccess
    for GuestValidateAccess
{
    fn validate<T>(ptr: *mut T) -> Option<*mut T> {
        let addr = ptr as usize;
        let end = addr.checked_add(size_of::<T>())?;
        (addr >= MANAGED_MIN && end <= MANAGED_MAX).then_some(ptr)
    }

    fn validate_slice<T>(ptr: *mut [T]) -> Option<*mut T> {
        let base = ptr.cast::<T>();
        let addr = base as usize;
        let end = addr.checked_add(ptr.len().checked_mul(size_of::<T>())?)?;
        (addr >= MANAGED_MIN && end <= MANAGED_MAX).then_some(base)
    }
}

type UserConstPtr<T> =
    litebox::platform::common_providers::userspace_pointers::UserConstPtr<GuestValidateAccess, T>;
type UserMutPtr<T> =
    litebox::platform::common_providers::userspace_pointers::UserMutPtr<GuestValidateAccess, T>;

impl RawPointerProvider for VmUserland {
    type RawConstPointer<T: FromBytes> = UserConstPtr<T>;
    type RawMutPointer<T: FromBytes + IntoBytes> = UserMutPtr<T>;
}

impl ArchSpecificProvider for VmUserland {
    fn set_arch_specific_register(
        &self,
        reg: &ArchSpecificRegister,
        val: usize,
    ) -> Result<(), ArchSpecificError> {
        match reg {
            ArchSpecificRegister::FsBase => {
                if litebox::arch::x86_64::is_valid_user_fs_base(val) {
                    // Safety: the kernel enables FSGSBASE, and FS belongs to the
                    // guest.
                    unsafe { litebox::arch::x86_64::wrfsbase(val) };
                    Ok(())
                } else {
                    Err(ArchSpecificError::RegisterUnpermittedValue)
                }
            }
            _ => Err(ArchSpecificError::RegisterUnsupported),
        }
    }

    fn get_arch_specific_register(
        &self,
        reg: &ArchSpecificRegister,
    ) -> Result<usize, ArchSpecificError> {
        match reg {
            // Safety: the kernel enables FSGSBASE.
            ArchSpecificRegister::FsBase => Ok(unsafe { litebox::arch::x86_64::rdfsbase() }),
            _ => Err(ArchSpecificError::RegisterUnsupported),
        }
    }
}

impl RawMutexProvider for VmUserland {
    type RawMutex = RawMutex;
}

/// Tracks the interruptible waits (e.g., a guest's `pause`), which a platform
/// timer's deadline ends (see [`RawMutex`]); the waker is not needed, as the
/// kernel's futex wakes the waiter.
impl WaitWakerProvider for VmUserland {
    fn update_waker(&self, waker: Option<core::task::Waker>) {
        thread::set_interruptible(waker.is_some());
    }
}

/// The kernel's futex ([`kcall::futex_wait`]). A wait also ends where the
/// thread would take an interrupt: a broker notification, which it then
/// dispatches (possibly waking the waiter), a platform timer's deadline
/// (whose signal is then pending), or [`ThreadProvider::interrupt_thread`].
/// One that nothing could end panics.
///
/// [`ThreadProvider::interrupt_thread`]: litebox::platform::ThreadProvider::interrupt_thread
pub struct RawMutex {
    inner: AtomicU32,
    /// Threads in [`Self::wait`], so wakes call the kernel only for them.
    waiters: AtomicU32,
}

impl RawMutex {
    /// Waits while the word is `val`, until a wake, an interrupt, or
    /// `deadline`; whether `deadline` passed.
    ///
    /// In an interruptible wait (the shim's, e.g., for a guest's `pause`),
    /// the calling thread's waits also end at a platform timer's deadline
    /// (whose signal is then pending), by the timer's state, not by the
    /// kernel's interrupt for it, which may have come while the runner ran
    /// its own code (leaving it to the guest's next entry); but once for
    /// each expiry. So one on the runner's locks, taken while the shim
    /// checks the wait's condition, does not spin on an expiry until a
    /// thread takes it: the shim takes it once that wait is over. Other waits
    /// (e.g., for the runner's own locks) do not take signals.
    fn wait(&self, val: u32, deadline: Option<Instant>) -> bool {
        let timer = thread::interruptible()
            .then(timer::next_deadline)
            .flatten()
            .filter(|&timer| deadline.is_none_or(|d| timer < d))
            .filter(|&timer| timer > now() || thread::noticed_timer() != Some(timer));
        self.waiters.fetch_add(1, Ordering::SeqCst);
        let result = kcall::futex_wait(&self.inner, val, timer.or(deadline));
        self.waiters.fetch_sub(1, Ordering::SeqCst);
        match result {
            Ok(()) => false,
            Err(Status::Interrupted) => {
                drain_notifications();
                false
            }
            Err(Status::TimedOut) => match timer {
                Some(timer) => {
                    thread::notice_timer(timer);
                    false
                }
                None => true,
            },
            Err(Status::Stalled) => {
                panic!("a wait that nothing could end in the VM userland runner would deadlock")
            }
            Err(status) => panic!("futex wait: {status:?}"),
        }
    }
}

impl RawMutexTrait for RawMutex {
    const INIT: Self = Self {
        inner: AtomicU32::new(0),
        waiters: AtomicU32::new(0),
    };

    fn underlying_atomic(&self) -> &AtomicU32 {
        &self.inner
    }

    fn wake_many(&self, n: usize) -> usize {
        // Orders the caller's change of the word before the check, against
        // a waiter's increment before the kernel checks the word.
        core::sync::atomic::fence(Ordering::SeqCst);
        if self.waiters.load(Ordering::SeqCst) == 0 {
            return 0;
        }
        let woken = kcall::futex_wake(&self.inner, n as u64)
            .unwrap_or_else(|status| panic!("futex wake: {status:?}"));
        usize::try_from(woken).unwrap_or(usize::MAX)
    }

    /// Without a timeout, a wait that a platform timer's signal does not
    /// end (e.g., `pause` with `SIGALRM` ignored) panics once nothing else
    /// could end it, where Linux would block forever.
    fn block(&self, val: u32) -> Result<(), ImmediatelyWokenUp> {
        if self.inner.load(Ordering::Relaxed) != val {
            return Err(ImmediatelyWokenUp);
        }
        self.wait(val, None);
        Ok(())
    }

    fn block_or_timeout(
        &self,
        val: u32,
        time: core::time::Duration,
    ) -> Result<UnblockedOrTimedOut, ImmediatelyWokenUp> {
        if self.inner.load(Ordering::Relaxed) != val {
            return Err(ImmediatelyWokenUp);
        }
        // Too far off to represent: as a wait without a timeout.
        let deadline = now().checked_add(time);
        Ok(if self.wait(val, deadline) {
            UnblockedOrTimedOut::TimedOut
        } else {
            UnblockedOrTimedOut::Unblocked
        })
    }
}

/// Receives broker notifications (e.g., a timer file's expiry, or standard
/// input arriving) for the runner, dispatching them (e.g., with
/// `LiteBox::broker_notification_dispatcher`). The kernel interrupts the
/// process once it publishes one, i.e., when a broker timer comes due, when
/// a device's interrupt brings input (e.g., standard input), or as the
/// broker serves the process's requests: a running thread, or a waiting one
/// (see [`RawMutex`]), then drains them.
pub trait NotificationReceiver: Sync {
    /// Consumes the published notifications and dispatches them, without
    /// waiting; enters the kernel only after reading a full ring, for it to
    /// publish the rest. While another thread dispatches, this still consumes
    /// them, so that the kernel sees the ring consumed (and stops ending
    /// waits for them), but leaves them to that thread to dispatch, in order.
    fn drain(&self);
}

impl VmUserland {
    /// Dispatches the broker notifications that interrupt the process. Once,
    /// and again in a process clone, which forgets its parent's (see
    /// [`process`]).
    ///
    /// # Panics
    ///
    /// If one is set.
    pub fn set_notification_receiver(&self, receiver: &'static dyn NotificationReceiver) {
        // A thin pointer, for the atomic.
        let receiver = alloc::boxed::Box::leak(alloc::boxed::Box::new(receiver));
        let set = TIMED_WAIT
            .receiver
            .compare_exchange(
                core::ptr::null_mut(),
                receiver,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok();
        assert!(set, "the notification receiver is already set");
    }
}

/// See [`VmUserland::set_notification_receiver`].
fn notification_receiver() -> Option<&'static dyn NotificationReceiver> {
    // Safety: null, or leaked by `set_notification_receiver`.
    unsafe { TIMED_WAIT.receiver.load(Ordering::Acquire).as_ref() }.copied()
}

/// Dispatches the notifications an interrupt may be for.
pub(crate) fn drain_notifications() {
    if let Some(receiver) = notification_receiver() {
        receiver.drain();
    }
}

/// Whether an interrupt may be for the shim: there is a notification
/// receiver, or a platform timer. Else the kernel interrupted for something
/// this runner does not take interrupts for (e.g., notifications it receives
/// only by waiting).
pub(crate) fn interrupts_for_shim() -> bool {
    notification_receiver().is_some() || timer::any()
}

/// What [`RawMutex`] needs for waits, which get no platform reference; set
/// by [`VmUserland::new`] and [`VmUserland::set_notification_receiver`].
struct TimedWait {
    /// [`StartupInfo::clock_khz`], for [`now`].
    clock_khz: AtomicU64,
    /// A leaked receiver, or null. No lock, which a thread could hold as the
    /// process is cloned (see [`process`]).
    receiver: AtomicPtr<&'static dyn NotificationReceiver>,
}

static TIMED_WAIT: TimedWait = TimedWait {
    clock_khz: AtomicU64::new(0),
    receiver: AtomicPtr::new(core::ptr::null_mut()),
};

/// An instant on the kernel clock (see `litebox_common_vm_abi`); `from_nanos`
/// and `as_nanos` convert to and from ABI times.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(u64);

impl Instant {
    pub const fn from_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    pub const fn as_nanos(self) -> u64 {
        self.0
    }
}

/// The counter the kernel clock is read from.
fn read_counter() -> u64 {
    // Safety: RDTSC has no side effects; the kernel allows it in ring 3.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// The kernel clock, once [`VmUserland::new`] has run.
pub(crate) fn now() -> Instant {
    let khz = u128::from(TIMED_WAIT.clock_khz.load(Ordering::Relaxed));
    debug_assert!(khz != 0, "the clock is read before `VmUserland::new`");
    Instant(u64::try_from(u128::from(read_counter()) * 1_000_000 / khz).unwrap_or(u64::MAX))
}

/// Nanoseconds since the Unix epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SystemTime(u64);

impl TimeProvider for VmUserland {
    type Instant = Instant;
    type SystemTime = SystemTime;

    fn now(&self) -> Instant {
        now()
    }

    /// The kernel's wall clock ([`StartupInfo::wall_clock`]), advanced by the
    /// kernel clock: `time`, `gettimeofday`, and `CLOCK_REALTIME`.
    fn current_time(&self) -> SystemTime {
        let WallClock { unix_ns, at } = self.wall_clock;
        SystemTime(unix_ns.saturating_add(now().0.saturating_sub(at)))
    }

    /// A runner whose lockdown does not allow the call must not ask: the
    /// kernel kills it.
    fn thread_cpu_time(&self) -> Option<CpuTime> {
        cpu_time(UsageTarget::Thread)
    }

    fn process_cpu_time(&self) -> Option<CpuTime> {
        cpu_time(UsageTarget::Process)
    }
}

fn cpu_time(target: UsageTarget) -> Option<CpuTime> {
    let [user, system, ..] = kcall::resource_usage(Resource::CpuTime, target)
        .ok()?
        .values;
    Some(CpuTime {
        user: core::time::Duration::from_nanos(user),
        system: core::time::Duration::from_nanos(system),
    })
}

impl InstantTrait for Instant {
    fn checked_duration_since(&self, earlier: &Self) -> Option<core::time::Duration> {
        Some(core::time::Duration::from_nanos(
            self.0.checked_sub(earlier.0)?,
        ))
    }

    fn checked_add(&self, duration: core::time::Duration) -> Option<Self> {
        let nanos: u64 = duration.as_nanos().try_into().ok()?;
        Some(Instant(self.0.checked_add(nanos)?))
    }

    fn saturating_add(&self, duration: core::time::Duration) -> Self {
        let nanos = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        Instant(self.0.saturating_add(nanos))
    }
}

impl SystemTimeTrait for SystemTime {
    const UNIX_EPOCH: Self = SystemTime(0);

    fn duration_since(&self, earlier: &Self) -> Result<core::time::Duration, core::time::Duration> {
        let nanos = core::time::Duration::from_nanos;
        match self.0.checked_sub(earlier.0) {
            Some(since) => Ok(nanos(since)),
            None => Err(nanos(earlier.0 - self.0)),
        }
    }
}

fn prot(permissions: MemoryRegionPermissions) -> Prot {
    Prot::from_rwx(
        permissions.contains(MemoryRegionPermissions::READ),
        permissions.contains(MemoryRegionPermissions::WRITE),
        permissions.contains(MemoryRegionPermissions::EXEC),
    )
}

litebox::define_page_reservation!(VmUserlandReservation);

impl<const ALIGN: usize> PageManagementProvider<ALIGN> for VmUserland {
    type Reservations = NoTrackedReservations<ALIGN, VmUserlandReservation<ALIGN>>;

    const TASK_ADDR_MIN: usize = MANAGED_MIN;
    const TASK_ADDR_MAX: usize = MANAGED_MAX;
    const HINT_PLACEMENT_BEHAVIOR: HintPlacementBehavior = HintPlacementBehavior::Exact;

    unsafe fn commit_pages<'reservation, Reservations>(
        &self,
        _covering_reservations: impl FnOnce() -> Reservations,
        range: core::ops::Range<usize>,
        permissions: MemoryRegionPermissions,
        options: AllocationOptions,
    ) -> Result<UserMutPtr<u8>, AllocationError>
    where
        Reservations: Iterator<Item = &'reservation VmUserlandReservation<ALIGN>>,
        VmUserlandReservation<ALIGN>: 'reservation,
    {
        // Committing only changes the protection of the existing private mapping.
        if options.contains(AllocationOptions::SHARED) {
            return Err(AllocationError::UnsupportedByPlatform);
        }
        kcall::protect(range.start, range.len(), prot(permissions)).map_err(
            |status| match status {
                Status::NoMemory => AllocationError::OutOfMemory,
                Status::Denied => AllocationError::PermissionDenied,
                Status::InvalidArgument => AllocationError::Unaligned,
                status => panic!("Protect while committing: unexpected {status:?}"),
            },
        )?;
        // TODO: The VM ABI cannot eagerly populate an existing mapping without replacing its
        // contents, so `POPULATE` is ignored.
        Ok(UserMutPtr::from_ptr(range.start as *mut u8))
    }

    unsafe fn reserve_and_commit_pages<Reservations>(
        &self,
        replaced_reservations: impl FnOnce() -> Reservations,
        suggested_range: core::ops::Range<usize>,
        initial_permissions: MemoryRegionPermissions,
        options: AllocationOptions,
        fixed_address_behavior: FixedAddressBehavior,
    ) -> Result<VmUserlandReservation<ALIGN>, AllocationError>
    where
        Reservations: Iterator<Item = VmUserlandReservation<ALIGN>>,
    {
        if suggested_range.start == 0
            && matches!(fixed_address_behavior, FixedAddressBehavior::Hint(_))
        {
            return Err(AllocationError::UnsupportedByPlatform);
        }
        // The kernel never grows mappings, so `GROWS_DOWN` is the shim's bookkeeping.
        let placement = match fixed_address_behavior {
            FixedAddressBehavior::Replace => Placement::Replace,
            FixedAddressBehavior::Hint(_) | FixedAddressBehavior::NoReplace => Placement::NoReplace,
        };
        let populate = if options.contains(AllocationOptions::POPULATE) {
            Populate::Now
        } else {
            Populate::Lazy
        };
        if suggested_range.start < MANAGED_MIN {
            return Err(AllocationError::BelowMinAddress);
        }
        if suggested_range.end > MANAGED_MAX {
            return Err(AllocationError::AboveMaxAddress);
        }
        let len = suggested_range.end.saturating_sub(suggested_range.start);
        // A process clone shares, rather than copies, the pages of a shared mapping.
        let sharing = if options.contains(AllocationOptions::SHARED) {
            Sharing::Shared
        } else {
            Sharing::Private
        };
        let address = kcall::map(
            suggested_range.start,
            len,
            prot(initial_permissions),
            placement,
            populate,
            sharing,
        )
        .map_err(|status| match status {
            Status::NoMemory => AllocationError::OutOfMemory,
            Status::Exists => AllocationError::AddressInUse,
            Status::Denied => AllocationError::PermissionDenied,
            // Misaligned or a bad protection: the range was checked above.
            Status::InvalidArgument => AllocationError::Unaligned,
            status => panic!("Map: unexpected {status:?}"),
        })?;
        if fixed_address_behavior == FixedAddressBehavior::Replace {
            replaced_reservations().for_each(drop);
        }
        // Safety: Map returned exclusive ownership of this exact extent.
        Ok(unsafe { VmUserlandReservation::new(address..address + len) })
    }

    unsafe fn decommit_pages<'reservation, Reservations>(
        &self,
        _covering_reservations: impl FnOnce() -> Reservations,
        range: core::ops::Range<usize>,
    ) -> Result<(), DeallocationError>
    where
        Reservations: Iterator<Item = &'reservation VmUserlandReservation<ALIGN>>,
        VmUserlandReservation<ALIGN>: 'reservation,
    {
        kcall::map(
            range.start,
            range.len(),
            Prot::None,
            Placement::Replace,
            Populate::Lazy,
            Sharing::Private,
        )
        .map(|_| ())
        .map_err(|status| match status {
            Status::InvalidArgument | Status::Denied => DeallocationError::Unaligned,
            status => panic!("Map while decommitting: unexpected {status:?}"),
        })
    }

    unsafe fn release_pages(
        &self,
        range: core::ops::Range<usize>,
    ) -> Result<(), DeallocationError> {
        kcall::unmap(range.start, range.end.saturating_sub(range.start)).map_err(|status| {
            match status {
                // Misaligned, or (`Denied`) outside the runner-managed range.
                Status::InvalidArgument | Status::Denied => DeallocationError::Unaligned,
                status => panic!("Unmap: unexpected {status:?}"),
            }
        })
    }

    unsafe fn protect_pages<'reservation, Reservations>(
        &self,
        _covering_reservations: impl FnOnce() -> Reservations,
        range: core::ops::Range<usize>,
        new_permissions: MemoryRegionPermissions,
    ) -> Result<(), PermissionUpdateError>
    where
        Reservations: Iterator<Item = &'reservation VmUserlandReservation<ALIGN>>,
        VmUserlandReservation<ALIGN>: 'reservation,
    {
        kcall::protect(
            range.start,
            range.end.saturating_sub(range.start),
            prot(new_permissions),
        )
        .map_err(|status| match status {
            Status::NoMemory => PermissionUpdateError::OutOfMemory,
            Status::Denied => PermissionUpdateError::PermissionDenied,
            Status::InvalidArgument => PermissionUpdateError::Unaligned,
            _ => PermissionUpdateError::PlatformFailure,
        })
    }
}

/// Shared memory the broker delivered (see `litebox_common_vm_abi`, Objects),
/// as a hosted runner's descriptor: released when dropped.
pub struct VmSharedMemory {
    handle: u64,
}

impl Drop for VmSharedMemory {
    fn drop(&mut self) {
        // Fails only for a handle the process does not hold, as a clone's
        // copy of its parent's.
        let _ = kcall::release(self.handle);
    }
}

impl<const ALIGN: usize> litebox::platform::SharedObjectProvider<ALIGN> for VmUserland {
    type SharedObject = VmSharedMemory;

    unsafe fn take_shared_object(
        &self,
        token: u64,
    ) -> Result<VmSharedMemory, litebox::platform::page_mgmt::SharedObjectReceiveError> {
        Ok(VmSharedMemory { handle: token })
    }

    fn map_shared_object(
        &self,
        range: core::ops::Range<usize>,
        object: &VmSharedMemory,
        offset: u64,
        permissions: MemoryRegionPermissions,
    ) -> Result<VmUserlandReservation<ALIGN>, AllocationError> {
        if range.is_empty()
            || !range.start.is_multiple_of(ALIGN)
            || !range.end.is_multiple_of(ALIGN)
            || !offset.is_multiple_of(ALIGN as u64)
        {
            return Err(AllocationError::Unaligned);
        }
        if range.start < MANAGED_MIN {
            return Err(AllocationError::BelowMinAddress);
        }
        if range.end > MANAGED_MAX {
            return Err(AllocationError::AboveMaxAddress);
        }
        let address = kcall::map_shared_memory(
            range.start,
            range.len(),
            prot(permissions),
            object.handle,
            offset,
        )
        .map_err(|status| match status {
            Status::NoMemory => AllocationError::OutOfMemory,
            Status::Exists => AllocationError::AddressInUse,
            Status::Denied => AllocationError::PermissionDenied,
            // A handle the process does not hold, or a bad offset.
            Status::InvalidArgument => AllocationError::Unaligned,
            status => panic!("Map of shared memory: unexpected {status:?}"),
        })?;
        // Safety: Map returned exclusive ownership of this exact extent.
        Ok(unsafe { VmUserlandReservation::new(address..address + range.len()) })
    }
}

/// The kernel resolves faults on pages it has mapped. One that reaches the shim
/// is an access violation, or on a page whose mapping or protection the shim
/// changed only after the fault (stack growth, or a racing `mprotect`): the
/// kernel's record then allows the access, so the retry succeeds.
impl VmemPageFaultHandler for VmUserland {
    unsafe fn handle_page_fault(
        &self,
        fault_addr: usize,
        flags: VmFlags,
        error_code: u64,
    ) -> Result<(), PageFaultError> {
        if error_code & PF_PRESENT != 0 {
            return Err(PageFaultError::AccessError("not resolvable by the kernel"));
        }
        // A not-present page may still hold data, such as an inaccessible one, so map only where
        // the kernel maps nothing, and otherwise retry under its now current record.
        match kcall::map(
            fault_addr,
            PAGE_SIZE,
            prot(flags.into()),
            Placement::NoReplace,
            Populate::Now,
            Sharing::Private,
        ) {
            Ok(_) | Err(Status::Exists) => Ok(()),
            Err(_) => Err(PageFaultError::AllocationFailed),
        }
    }

    fn access_error(error_code: u64, flags: VmFlags) -> bool {
        if error_code & PF_WRITE != 0 {
            return !flags.contains(VmFlags::VM_WRITE);
        }
        if error_code & PF_INSTRUCTION != 0 {
            return !flags.contains(VmFlags::VM_EXEC);
        }
        (flags & VmFlags::VM_ACCESS_FLAGS).is_empty()
    }
}

/// x86 page-fault error code bits.
const PF_PRESENT: u64 = 1 << 0;
const PF_WRITE: u64 = 1 << 1;
const PF_INSTRUCTION: u64 = 1 << 4;

impl litebox::platform::SystemInfoProvider for VmUserland {
    fn get_syscall_entry_point(&self) -> usize {
        thread::syscall_callback_address()
    }

    /// Never: the kernel reflects the syscalls of code not rewritten ahead of
    /// time.
    fn patches_syscalls_at_load() -> bool {
        false
    }

    fn get_vdso_address(&self) -> Option<usize> {
        None
    }
}

/// Guest threads are runner threads (see [`thread`]), which the kernel
/// schedules.
impl litebox::platform::ThreadProvider for VmUserland {
    type ExecutionContext = litebox_common_linux::PtRegs;
    type ThreadSpawnError = litebox_common_linux::errno::Errno;
    type ThreadHandle = ThreadHandle;

    unsafe fn spawn_thread(
        &self,
        ctx: &Self::ExecutionContext,
        init_thread: alloc::boxed::Box<
            dyn litebox::shim::InitThread<ExecutionContext = Self::ExecutionContext>,
        >,
    ) -> Result<(), Self::ThreadSpawnError> {
        use litebox_common_linux::errno::Errno;
        thread::spawn(ctx, init_thread).map_err(|status| match status {
            Status::NoMemory => Errno::ENOMEM,
            Status::Denied => Errno::EPERM,
            _ => Errno::EAGAIN,
        })
    }

    fn current_thread(&self) -> Self::ThreadHandle {
        ThreadHandle(thread::current_id())
    }

    /// Delivers an interrupt to the thread, which enters the shim's
    /// `interrupt` at its next guest entry, or ends its wait (see
    /// [`RawMutex`]). Nothing for a thread that exited.
    fn interrupt_thread(&self, thread: &Self::ThreadHandle) {
        match kcall::interrupt_thread(thread.0) {
            Ok(()) | Err(Status::InvalidArgument) => {}
            Err(status) => panic!("interrupting a thread: {status:?}"),
        }
    }

    /// Moves `ctx` back over the rewriter trampoline's jump into the syscall
    /// callback, or over the `syscall` the kernel reflected, whichever the
    /// syscall being handled came through.
    fn rewind_syscall(&self, ctx: &mut Self::ExecutionContext) {
        thread::rewind_syscall(ctx);
    }
}

/// A runner thread, by its kernel ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadHandle(u64);

/// The guest's vector state stays in the registers: the runner never touches
/// them (soft-float), and the kernel preserves them across its calls, and
/// keeps them per thread. So a snapshot saves the registers, and a
/// replacement loads them at once.
impl litebox::platform::GuestVectorStateProvider for VmUserland {
    type GuestVectorState = litebox_common_linux::GuestVectorState;

    fn get_guest_vector_state(&self) -> Self::GuestVectorState {
        let layout = litebox::arch::x86_64::xstate::XsaveLayout::get();
        let mut state = litebox_common_linux::GuestVectorState::initial(layout);
        let (low, high): (u32, u32) = (layout.mask.trunc(), (layout.mask >> 32).trunc());
        // Safety: `state` is an aligned standard-layout area of the size
        // `layout` requires for its mask, which the kernel enables.
        unsafe {
            core::arch::asm!(
                "xsave64 [{state}]",
                state = in(reg) state.as_mut_ptr(),
                in("eax") low,
                in("edx") high,
                options(nostack, preserves_flags),
            );
        }
        state
    }

    fn set_guest_vector_state(&self, state: &Self::GuestVectorState) {
        let layout = litebox::arch::x86_64::xstate::XsaveLayout::get();
        let (low, high): (u32, u32) = (layout.mask.trunc(), (layout.mask >> 32).trunc());
        // Safety: `state` is a valid standard-layout area for `layout` (as
        // `GuestVectorState` guarantees), and the runner keeps no state of its
        // own in the registers it replaces.
        unsafe {
            core::arch::asm!(
                "xrstor64 [{state}]",
                state = in(reg) state.as_ptr(),
                in("eax") low,
                in("edx") high,
                // It loads the x87 stack, and the x87 status word and MXCSR
                // flags, which `preserves_flags` covers.
                out("st(0)") _,
                out("st(1)") _,
                out("st(2)") _,
                out("st(3)") _,
                out("st(4)") _,
                out("st(5)") _,
                out("st(6)") _,
                out("st(7)") _,
                options(nostack, readonly),
            );
        }
    }
}

/// Requires a shim KDF, which runs on a kernel-derived key bound to the
/// process's identity; the platform root key never leaves the kernel. The
/// shim KDF binds `params.context`, so the kernel key needs none (and the
/// kernel's context limit does not apply).
impl litebox::platform::DerivedKeyProvider for VmUserland {
    fn derive_key<E>(
        &self,
        shim_kdf: Option<fn(&[u8], litebox::platform::KDFParams) -> Result<(), E>>,
        params: litebox::platform::KDFParams,
    ) -> Result<(), litebox::platform::DerivedKeyError<E>> {
        let Some(shim_kdf) = shim_kdf else {
            return Err(litebox::platform::DerivedKeyError::ShimKDFRequired);
        };
        let reply = kcall::derive_key(&[]).map_err(|status| match status {
            // The kernel has no root key.
            Status::Unsupported => {
                litebox::platform::DerivedKeyError::UnsupportedRebootPersistentKey
            }
            status => panic!("DeriveKey: unexpected {status:?}"),
        })?;
        let mut key = reply.key;
        let result = shim_kdf(&key, params);
        zeroize::Zeroize::zeroize(&mut key);
        Ok(result?)
    }

    fn compute_with_derived_key<E, const KEY_LEN: usize>(
        &self,
        root: litebox::platform::RootKey,
        _shim_kdf: fn(&[u8], litebox::platform::KDFParams) -> Result<(), E>,
        _key_context: &[u8],
        _op: fn(&[u8], litebox::platform::ComputeParams) -> Result<(), E>,
        _params: litebox::platform::ComputeParams,
    ) -> Result<(), litebox::platform::DerivedKeyError<E>> {
        // No per-boot root key, and reboot-persistent keys are only exposed via `derive_key`.
        Err(match root {
            litebox::platform::RootKey::Persistent => {
                litebox::platform::DerivedKeyError::UnsupportedRebootPersistentKey
            }
            litebox::platform::RootKey::PerBoot => {
                litebox::platform::DerivedKeyError::UnsupportedPerBootKey
            }
        })
    }
}

/// Unsupported: physical memory is not accessible from ring 3.
// Safety: every operation fails, so no foreign memory is ever mapped.
unsafe impl<const ALIGN: usize> VmapManager<ALIGN> for VmUserland {
    type MapInfo = NoopPhysPageMapInfo;

    fn validate_unowned(&self, _pages: &PhysPageAddrArray<ALIGN>) -> Result<(), PhysPointerError> {
        Err(PhysPointerError::UnsupportedOperation)
    }

    unsafe fn protect(
        &self,
        _pages: &PhysPageAddrArray<ALIGN>,
        _perms: PhysPageMapPermissions,
    ) -> Result<(), PhysPointerError> {
        Err(PhysPointerError::UnsupportedOperation)
    }
}

/// Forwards `log` records to the kernel log, truncated to 1 KiB.
pub struct KernelLogger;

impl log::Log for KernelLogger {
    fn enabled(&self, _metadata: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        let level = match record.level() {
            log::Level::Error => LogLevel::Error,
            log::Level::Warn => LogLevel::Warn,
            log::Level::Info => LogLevel::Info,
            log::Level::Debug => LogLevel::Debug,
            log::Level::Trace => LogLevel::Trace,
        };
        let mut buf = arrayvec::ArrayString::<1024>::new();
        let _ = litebox_util_log::format_record(&mut buf, record);
        // The kernel adds its own level prefix.
        let message = buf.split_once("] ").map_or(buf.as_str(), |(_, rest)| rest);
        kcall::log(level, message.trim_end());
    }

    fn flush(&self) {}
}
