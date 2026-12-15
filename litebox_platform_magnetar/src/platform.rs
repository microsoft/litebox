// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The platform's implementation of the LiteBox provider traits.

use alloc::vec::Vec;
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::time::Duration;

use litebox::platform::common_providers::reservations::NoTrackedReservations;
use litebox::platform::common_providers::userspace_pointers::{
    UserConstPtr, UserMutPtr, ValidateAccess,
};
use litebox::platform::page_mgmt::{
    AllocationError, AllocationOptions, DeallocationError, FixedAddressBehavior,
    HintPlacementBehavior, MemoryRegionPermissions, PermissionUpdateError, ReservationOf,
};
use litebox::platform::{
    ArchSpecificError, ArchSpecificProvider, ArchSpecificRegister, GuestVectorStateProvider,
    PageManagementProvider, RawConstPointer as _, RawPointerProvider, SharedObjectProvider,
    SignalProvider, SystemInfoProvider, ThreadProvider, TimerCreationError, TimerHandle,
    TimerProvider,
};
use litebox::shim::{EnterShim, InitThread};
use litebox_common_linux::signal::Signal;
use litebox_common_linux::vmem::{PageFaultError, VmFlags, VmemPageFaultHandler};
use litebox_common_linux::{GuestVectorState, PtRegs};
use litebox_platform::sync::{
    ImmediatelyWokenUp, RawMutex, RawMutexProvider, UnblockedOrTimedOut, WaitWakerProvider,
};
use litebox_platform::time::{Instant, SystemTime, TimeProvider};

use crate::clock::{Clock, Wakeup};
use crate::frame::{self, FRAME_BYTES};
use crate::layout::{
    OUTPUT_START, PAGE_BYTES, TASK_RAM_END, TASK_RAM_START, TEXT_START, XIP_WINDOW_BYTES,
};
use crate::mm::{PageTracker, is_task_ram};
use crate::rt::{HartCell, halt, symbol_address};
use crate::xip::{self, XipRegion};
use crate::{console, gate};

/// The LiteBox platform of a Magnetar guest.
///
/// Magnetar runs one hart over flat memory, without privilege levels, traps
/// or interrupts, and fixes all code before the run. The platform therefore
/// runs one guest thread, maps guest memory without isolating it, runs guest
/// code only where the image placed it (the regions given to [`Self::new`]),
/// and keeps a virtual clock that only the guest's own progress advances.
/// Waits follow [`MagnetarRawMutex`].
pub struct MagnetarPlatform {
    xip: &'static [XipRegion],
    interrupt: AtomicBool,
    epoch_nanos: u64,
}

/// Machine state for code that has no `&MagnetarPlatform`: the virtual clock
/// and its timers, which [`MagnetarRawMutex`] and [`MagnetarTimer`] use, and
/// the committed pages of task RAM, which [`MagnetarValidation`] checks.
struct Machine {
    clock: HartCell<Clock<Signal>>,
    pages: HartCell<PageTracker>,
}

static MACHINE: Machine = Machine {
    clock: HartCell::new(Clock::new()),
    pages: HartCell::new(PageTracker::new()),
};

impl MagnetarPlatform {
    /// Creates the platform, with guest code placed at `xip`, and wall-clock
    /// time starting at `epoch` after the Unix epoch.
    ///
    /// # Panics
    ///
    /// Panics if a region of `xip` ends past the address space, is not
    /// page-aligned, or lies outside the image's code window for guest code.
    pub fn new(xip: &'static [XipRegion], epoch: Duration) -> &'static Self {
        let window = symbol_address!("__magnetar_xip_start")..symbol_address!("__magnetar_xip_end");
        assert_eq!(window.start, TEXT_START);
        for region in xip {
            let range = region.range().unwrap_or_else(|| {
                panic!(
                    "guest code at {:#x} of {:#x} bytes ends past the address space",
                    region.start,
                    region.mirror.len()
                )
            });
            assert!(
                range.start.is_multiple_of(PAGE_BYTES)
                    && range.end.is_multiple_of(PAGE_BYTES)
                    && window.start <= range.start
                    && range.end <= window.end,
                "guest code at {range:#x?} is not page-aligned within {window:#x?}",
            );
        }
        alloc::boxed::Box::leak(alloc::boxed::Box::new(Self {
            xip,
            interrupt: AtomicBool::new(false),
            epoch_nanos: u64::try_from(epoch.as_nanos()).unwrap_or(u64::MAX),
        }))
    }

    /// Runs the guest thread of `shim` from `ctx` until the shim terminates
    /// it, then drops `shim`, which detaches the thread from its process.
    ///
    /// # Safety
    ///
    /// The guest runs unisolated, with access to all of memory, so it must be
    /// trusted not to corrupt the runtime, and must enter it only through the
    /// gates of `litebox_syscall_rewriter`'s trampoline: `shim` must run a
    /// program loaded by the shim from a rewritten file, whose code the image
    /// placed.
    pub unsafe fn run_thread(
        &self,
        shim: impl EnterShim<ExecutionContext = PtRegs>,
        ctx: &mut PtRegs,
    ) {
        // SAFETY: The caller upholds the contract, which is the same.
        unsafe { gate::run_thread(self, &shim, ctx) };
    }

    /// Appends `data` to the console, which the host can read from the final
    /// memory. The console keeps the first 64 KiB written and drops the rest.
    pub fn write_console(&self, data: &[u8]) {
        console::write(data);
    }

    /// Writes `output` as the payload of the output frame, which a proof of
    /// the run attests, and halts.
    ///
    /// # Panics
    ///
    /// Panics if `output` is longer than
    /// [`MAX_FRAME_PAYLOAD`](crate::layout::MAX_FRAME_PAYLOAD) bytes.
    pub fn halt_with_output(&self, output: &[u8]) -> ! {
        const _: () = assert!(FRAME_BYTES.is_multiple_of(8));
        let frame = frame::encode(output)
            .unwrap_or_else(|| panic!("{} bytes of output do not fit in the frame", output.len()));
        let region = core::ptr::with_exposed_provenance_mut::<u64>(OUTPUT_START);
        for (index, word) in frame.as_chunks::<8>().0.iter().enumerate() {
            // SAFETY: The output region is 8-byte-aligned RAM that the image
            // reserves for the frame, and `FRAME_BYTES` fits in it.
            unsafe { region.add(index).write_volatile(u64::from_le_bytes(*word)) };
        }
        halt()
    }

    pub(crate) fn take_interrupt(&self) -> bool {
        self.interrupt.swap(false, Ordering::Relaxed)
    }

    /// Reads guest code at `address` from its mirror, as the gate decoder
    /// needs; returns false if it is not placed code.
    pub(crate) fn read_code(&self, address: usize, output: &mut [u8]) -> bool {
        let Some(end) = address.checked_add(output.len()) else {
            return false;
        };
        let Some(region) = self.xip.iter().find(|region| {
            region
                .range()
                .is_some_and(|range| range.start <= address && end <= range.end)
        }) else {
            return false;
        };
        output.copy_from_slice(&region.mirror[address - region.start..end - region.start]);
        true
    }
}

impl litebox::platform::Provider for MagnetarPlatform {}

impl SystemInfoProvider for MagnetarPlatform {
    fn get_syscall_entry_point(&self) -> usize {
        gate::syscall_entry()
    }

    fn get_vdso_address(&self) -> Option<usize> {
        None
    }
}

// Time.

/// Reads the virtual clock (see [`crate::clock`]), advancing it.
fn tick() -> u64 {
    MACHINE.clock.borrow_mut().tick()
}

/// A point on the virtual clock, in nanoseconds since boot.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct MagnetarInstant(u64);

impl Instant for MagnetarInstant {
    fn checked_duration_since(&self, earlier: &Self) -> Option<Duration> {
        self.0.checked_sub(earlier.0).map(Duration::from_nanos)
    }

    fn checked_add(&self, duration: Duration) -> Option<Self> {
        let nanos = u64::try_from(duration.as_nanos()).ok()?;
        self.0.checked_add(nanos).map(Self)
    }

    fn saturating_add(&self, duration: Duration) -> Self {
        let nanos = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        Self(self.0.saturating_add(nanos))
    }
}

/// Wall-clock time in nanoseconds since the Unix epoch: the configured epoch
/// plus the virtual clock.
pub struct MagnetarSystemTime(u64);

impl SystemTime for MagnetarSystemTime {
    const UNIX_EPOCH: Self = Self(0);

    fn duration_since(&self, earlier: &Self) -> Result<Duration, Duration> {
        if self.0 >= earlier.0 {
            Ok(Duration::from_nanos(self.0 - earlier.0))
        } else {
            Err(Duration::from_nanos(earlier.0 - self.0))
        }
    }
}

impl TimeProvider for MagnetarPlatform {
    type Instant = MagnetarInstant;
    type SystemTime = MagnetarSystemTime;

    fn now(&self) -> MagnetarInstant {
        MagnetarInstant(tick())
    }

    fn current_time(&self) -> MagnetarSystemTime {
        MagnetarSystemTime(self.epoch_nanos.saturating_add(tick()))
    }
}

// Synchronization.

/// A raw mutex of the single guest thread, which nothing else can wake.
///
/// Blocking advances the virtual clock to when the thread would wake: the
/// next timer deadline, whose signal may end the wait, or the timeout,
/// whichever is earlier. Each arming of a timer wakes the thread at most once
/// (see [`Clock::block`](crate::clock::Clock::block)). Blocking with neither
/// panics, as a deadlock.
pub struct MagnetarRawMutex(AtomicU32);

impl RawMutex for MagnetarRawMutex {
    const INIT: Self = Self(AtomicU32::new(0));

    fn underlying_atomic(&self) -> &AtomicU32 {
        &self.0
    }

    fn wake_many(&self, _count: usize) -> usize {
        0
    }

    fn block(&self, expected: u32) -> Result<(), ImmediatelyWokenUp> {
        if self.0.load(Ordering::Acquire) != expected {
            return Err(ImmediatelyWokenUp);
        }
        match MACHINE.clock.borrow_mut().block(None) {
            Some(_) => Ok(()),
            None => panic!("deadlock: the only thread blocked with no timeout or timer armed"),
        }
    }

    fn block_or_timeout(
        &self,
        expected: u32,
        timeout: Duration,
    ) -> Result<UnblockedOrTimedOut, ImmediatelyWokenUp> {
        if self.0.load(Ordering::Acquire) != expected {
            return Err(ImmediatelyWokenUp);
        }
        match MACHINE.clock.borrow_mut().block(Some(timeout)) {
            Some(Wakeup::Timer) => Ok(UnblockedOrTimedOut::Unblocked),
            Some(Wakeup::TimedOut) | None => Ok(UnblockedOrTimedOut::TimedOut),
        }
    }
}

impl RawMutexProvider for MagnetarPlatform {
    type RawMutex = MagnetarRawMutex;
}

impl WaitWakerProvider for MagnetarPlatform {}

// Guest memory.

/// Accepts pointers to committed pages of task RAM only.
///
/// Memory is always accessible on Magnetar, so without this check an access
/// through an unmapped pointer would neither fault nor fail, and its writes
/// would survive into a later mapping of the page, which must read as zeros.
///
/// Page protections are not enforced, by this check or otherwise: there is no
/// MMU, so the program reads and writes committed task RAM whatever its
/// protection, `PROT_NONE` included, and [`ValidateAccess`] is not told
/// whether an access reads or writes, so syscalls copy to and from such pages
/// too. For example, `clock_gettime` into a `PROT_READ` page writes it rather
/// than failing with `EFAULT`.
pub struct MagnetarValidation;

fn is_accessible(address: usize, length: usize) -> bool {
    MACHINE.pages.borrow().is_accessible(address, length)
}

impl ValidateAccess for MagnetarValidation {
    fn validate<T>(ptr: *mut T) -> Option<*mut T> {
        is_accessible(ptr.addr(), size_of::<T>()).then_some(ptr)
    }

    fn validate_slice<T>(ptr: *mut [T]) -> Option<*mut T> {
        let length = ptr.len().checked_mul(size_of::<T>())?;
        is_accessible(ptr.addr(), length).then_some(ptr.cast())
    }
}

impl RawPointerProvider for MagnetarPlatform {
    type RawConstPointer<T: zerocopy::FromBytes> = UserConstPtr<MagnetarValidation, T>;
    type RawMutPointer<T: zerocopy::FromBytes + zerocopy::IntoBytes> =
        UserMutPtr<MagnetarValidation, T>;
}

litebox::define_page_reservation!(MagnetarReservation);

/// The memory that holds a range of guest pages.
enum MemoryKind {
    /// Task RAM, which holds data and cannot hold code.
    TaskRam,
    /// Guest code placed in the code window, which cannot be written.
    PlacedCode,
}

impl MagnetarPlatform {
    fn memory_kind(&self, range: &Range<usize>) -> Option<MemoryKind> {
        if is_task_ram(range) {
            Some(MemoryKind::TaskRam)
        } else if xip::find(self.xip, range).is_some() {
            Some(MemoryKind::PlacedCode)
        } else {
            None
        }
    }

    fn allocation_target(
        &self,
        range: &Range<usize>,
        permissions: MemoryRegionPermissions,
    ) -> Result<MemoryKind, AllocationError> {
        if !is_page_range(range) {
            return Err(AllocationError::Unaligned);
        }
        match self.memory_kind(range) {
            Some(MemoryKind::TaskRam) if permissions.contains(MemoryRegionPermissions::EXEC) => {
                Err(AllocationError::PermissionDenied)
            }
            Some(MemoryKind::PlacedCode)
                if permissions.contains(MemoryRegionPermissions::WRITE) =>
            {
                Err(AllocationError::PermissionDenied)
            }
            Some(kind) => Ok(kind),
            None if range.start < TASK_RAM_START => Err(AllocationError::BelowMinAddress),
            None => Err(AllocationError::AboveMaxAddress),
        }
    }

    fn commit(range: &Range<usize>, keep_committed: bool) {
        MACHINE
            .pages
            .borrow_mut()
            .commit(range, keep_committed, |stale| {
                // SAFETY: The tracker reports only task RAM in `range`: pages
                // that were uncommitted, which had no users (callers of
                // `decommit_pages` and `release_pages` exclude them, and
                // `MagnetarValidation` rejected them), and, when
                // `reserve_and_commit_pages` replaces mappings, their
                // committed pages, which its caller keeps out of use.
                unsafe {
                    core::ptr::with_exposed_provenance_mut::<u8>(stale.start)
                        .write_bytes(0, stale.len());
                }
            });
    }

    /// Decommits `range` like Linux's `munmap`, which unmaps whatever part of
    /// a range is mapped: its task RAM is decommitted, placed code in it stays
    /// in place, to be mapped again, and any other part of it is ignored.
    fn decommit(range: &Range<usize>) -> Result<(), DeallocationError> {
        if !is_page_range(range) {
            return Err(DeallocationError::Unaligned);
        }
        MACHINE.pages.borrow_mut().decommit(range);
        Ok(())
    }
}

fn is_page_range(range: &Range<usize>) -> bool {
    range.start < range.end
        && range.start.is_multiple_of(PAGE_BYTES)
        && range.end.is_multiple_of(PAGE_BYTES)
}

impl PageManagementProvider<PAGE_BYTES> for MagnetarPlatform {
    type Reservations = NoTrackedReservations<PAGE_BYTES, MagnetarReservation<PAGE_BYTES>>;

    const TASK_ADDR_MIN: usize = TASK_RAM_START;
    const TASK_ADDR_MAX: usize = TEXT_START + XIP_WINDOW_BYTES;
    // Only fixed mappings, such as of placed code, go above task RAM.
    const PLACEMENT_ADDR_MAX: usize = TASK_RAM_END;
    const HINT_PLACEMENT_BEHAVIOR: HintPlacementBehavior = HintPlacementBehavior::Exact;

    unsafe fn commit_pages<'reservation, Reservations>(
        &self,
        _covering_reservations: impl FnOnce() -> Reservations,
        range: Range<usize>,
        permissions: MemoryRegionPermissions,
        _options: AllocationOptions,
    ) -> Result<UserMutPtr<MagnetarValidation, u8>, AllocationError>
    where
        Reservations: Iterator<Item = &'reservation MagnetarReservation<PAGE_BYTES>>,
        MagnetarReservation<PAGE_BYTES>: 'reservation,
    {
        if let MemoryKind::TaskRam = self.allocation_target(&range, permissions)? {
            Self::commit(&range, true);
        }
        Ok(UserMutPtr::from_usize(range.start))
    }

    unsafe fn reserve_and_commit_pages<Reservations>(
        &self,
        replaced_reservations: impl FnOnce() -> Reservations,
        suggested_range: Range<usize>,
        initial_permissions: MemoryRegionPermissions,
        _options: AllocationOptions,
        fixed_address_behavior: FixedAddressBehavior,
    ) -> Result<ReservationOf<Self, PAGE_BYTES>, AllocationError>
    where
        Reservations: Iterator<Item = ReservationOf<Self, PAGE_BYTES>>,
    {
        if suggested_range.start == 0
            && matches!(fixed_address_behavior, FixedAddressBehavior::Hint(_))
        {
            // Exact placement cannot choose an address.
            return Err(AllocationError::UnsupportedByPlatform);
        }
        let kind = self.allocation_target(&suggested_range, initial_permissions)?;
        match fixed_address_behavior {
            FixedAddressBehavior::Replace => replaced_reservations().for_each(drop),
            FixedAddressBehavior::NoReplace | FixedAddressBehavior::Hint(_) => {
                if let MemoryKind::TaskRam = kind
                    && MACHINE.pages.borrow().any_committed(&suggested_range)
                {
                    return Err(AllocationError::AddressInUse);
                }
            }
        }
        if let MemoryKind::TaskRam = kind {
            Self::commit(&suggested_range, false);
        }
        // SAFETY: The range is page-aligned and nonempty, and its pages are
        // now owned by this reservation alone.
        Ok(unsafe { MagnetarReservation::new(suggested_range) })
    }

    unsafe fn decommit_pages<'reservation, Reservations>(
        &self,
        _covering_reservations: impl FnOnce() -> Reservations,
        range: Range<usize>,
    ) -> Result<(), DeallocationError>
    where
        Reservations: Iterator<Item = &'reservation MagnetarReservation<PAGE_BYTES>>,
        MagnetarReservation<PAGE_BYTES>: 'reservation,
    {
        Self::decommit(&range)
    }

    unsafe fn protect_pages<'reservation, Reservations>(
        &self,
        _covering_reservations: impl FnOnce() -> Reservations,
        range: Range<usize>,
        permissions: MemoryRegionPermissions,
    ) -> Result<(), PermissionUpdateError>
    where
        Reservations: Iterator<Item = &'reservation MagnetarReservation<PAGE_BYTES>>,
        MagnetarReservation<PAGE_BYTES>: 'reservation,
    {
        match self.allocation_target(&range, permissions) {
            Ok(_) => Ok(()),
            Err(AllocationError::Unaligned) => Err(PermissionUpdateError::Unaligned),
            Err(AllocationError::PermissionDenied) => Err(PermissionUpdateError::PermissionDenied),
            Err(_) => Err(PermissionUpdateError::Unallocated),
        }
    }

    unsafe fn release_pages(&self, range: Range<usize>) -> Result<(), DeallocationError> {
        Self::decommit(&range)
    }

    fn preplaced_code(&self, range: Range<usize>) -> Option<&[u8]> {
        xip::find(self.xip, &range)
    }
}

impl SharedObjectProvider<PAGE_BYTES> for MagnetarPlatform {
    type SharedObject = core::convert::Infallible;
}

impl VmemPageFaultHandler for MagnetarPlatform {
    unsafe fn handle_page_fault(
        &self,
        _fault_addr: usize,
        _flags: VmFlags,
        _error_code: u64,
    ) -> Result<(), PageFaultError> {
        Err(PageFaultError::AccessError("Magnetar has no page faults"))
    }

    fn access_error(_error_code: u64, _flags: VmFlags) -> bool {
        true
    }
}

// Registers.

impl ArchSpecificProvider for MagnetarPlatform {
    // As on the Linux userland platform, `tp` is an ordinary register of the
    // guest context, and rewritten guests never use `gp`.
    fn get_arch_specific_register(
        &self,
        _reg: &ArchSpecificRegister,
    ) -> Result<usize, ArchSpecificError> {
        Err(ArchSpecificError::RegisterUnsupported)
    }

    fn set_arch_specific_register(
        &self,
        _reg: &ArchSpecificRegister,
        _val: usize,
    ) -> Result<(), ArchSpecificError> {
        Err(ArchSpecificError::RegisterUnsupported)
    }

    fn get_guest_cpu_features(&self) -> litebox::arch::riscv64::CpuFeatures {
        litebox::arch::riscv64::CpuFeatures::M
    }
}

impl GuestVectorStateProvider for MagnetarPlatform {
    type GuestVectorState = GuestVectorState;

    /// Magnetar has no F or D registers, so the state is always the all-zero
    /// state of a fresh thread.
    fn get_guest_vector_state(&self) -> GuestVectorState {
        GuestVectorState::default()
    }

    fn set_guest_vector_state(&self, _state: &GuestVectorState) {}
}

// Threads.

/// Magnetar runs a single guest thread.
#[derive(Debug, thiserror::Error)]
#[error("Magnetar runs a single guest thread")]
pub struct SingleThreadOnly;

/// The handle of the only guest thread.
pub struct MagnetarThread;

impl ThreadProvider for MagnetarPlatform {
    type ExecutionContext = PtRegs;
    type ThreadSpawnError = SingleThreadOnly;
    type ThreadHandle = MagnetarThread;

    unsafe fn spawn_thread(
        &self,
        _ctx: &PtRegs,
        _init_thread: alloc::boxed::Box<dyn InitThread<ExecutionContext = PtRegs>>,
    ) -> Result<(), SingleThreadOnly> {
        Err(SingleThreadOnly)
    }

    fn current_thread(&self) -> MagnetarThread {
        MagnetarThread
    }

    fn interrupt_thread(&self, _thread: &MagnetarThread) {
        self.interrupt.store(true, Ordering::Relaxed);
    }

    fn rewind_syscall(&self, ctx: &mut PtRegs) {
        ctx.pc -= litebox_trampoline::SYSCALL_ENTRY_INSTRUCTION_LEN;
    }
}

// Timers and signals.

/// A one-shot timer on the virtual clock, deleted when dropped.
pub struct MagnetarTimer(usize);

impl TimerHandle for MagnetarTimer {
    fn set_timer(&self, duration: Duration) {
        MACHINE.clock.borrow_mut().set_timer(self.0, duration);
    }
}

impl Drop for MagnetarTimer {
    fn drop(&mut self) {
        MACHINE.clock.borrow_mut().delete_timer(self.0);
    }
}

impl TimerProvider for MagnetarPlatform {
    type TimerHandle = MagnetarTimer;
    type Signal = Signal;

    fn create_timer(&self, signal: Signal) -> Result<MagnetarTimer, TimerCreationError> {
        Ok(MagnetarTimer(
            MACHINE.clock.borrow_mut().create_timer(signal),
        ))
    }
}

impl SignalProvider for MagnetarPlatform {
    type Signal = Signal;

    fn take_pending_signals(&self, f: impl FnMut(Signal)) {
        let mut fired = Vec::new();
        MACHINE
            .clock
            .borrow_mut()
            .take_expired(|signal| fired.push(signal));
        // `f` may read the clock or arm timers.
        fired.into_iter().for_each(f);
    }
}
