// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Kernel side of `litebox_common_vm_abi`: ring-3 runner processes on
//! [`VmKernel`].
//!
//! Assumptions:
//! - Processes run only inside a [`sched::Scheduler`]'s calls: on the boot
//!   CPU, a service's (e.g., from [`Process::start`] or [`Process::call`]);
//!   on the others, [`sched::Scheduler::run`]. A process's threads run in
//!   parallel, on different CPUs, in ring 3 without its claim, which each of
//!   their kernel entries takes (see `claim`).
//! - A process's address space is made current on a CPU to run one of its
//!   threads, or briefly as the kernel creates the process or a clone of it
//!   (see `fork`). It stays current after the run, for kernel threads to run
//!   on, until the CPU switches (see `sched`).
//! - The kernel does not use FS; user state across switches is the address
//!   space, and, per thread (see `thread`), the FS base and
//!   [`UserThreadState`].
//!
//! Contract: runners are untrusted. Every call is validated and scoped to its
//! process; identity-bound results use the identity fixed at
//! [`Process::spawn`].
//!
//! Generic over the service a runner provides: e.g., a program
//! (`litebox_common_vm_abi::program`), and `optee` (feature `optee`, on by
//! default). A restricted device service ([`driver`]) uses the same runner
//! message ABI, but the scheduler drives its mailbox on any CPU. It has no
//! broker association, control ring, shared buffer pool or broker thread.
//!
//! When a process starts a child process (`StartChild`), the scheduler
//! creates a launched process for it (see `litebox_common_vm_abi`, Messages)
//! with [`ProcessConfig::started_runner`], and runs it with the others (see
//! [`sched::Scheduler`]). A process that may start children can also clone
//! itself, as Linux's `fork` (see `fork`); the clone runs only once the
//! process starts a child with it (`StartChildWithExistingRunner`).

#![cfg(target_arch = "x86_64")]
#![no_std]
#![warn(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

/// The longest request [`Process::call`] accepts, and the longest reply.
pub const MAX_MESSAGE_LEN: u64 = layout::MESSAGE_WINDOW.len;

mod claim;
pub mod driver;
mod fork;
mod layout;
pub mod loader;
mod lockdown;
mod memory;
#[cfg(feature = "optee")]
pub mod optee;
pub mod sched;
mod thread;
mod usage;

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicU64};
use core::time::Duration;
use litebox::shim::{ContinueOperation, EnterShim, Exception, ExceptionInfo};
use litebox::utils::TruncateExt as _;
use litebox_broker_core::BrokerError;
use litebox_broker_protocol::process::ProcessExitStatus;
use litebox_broker_vm_kernel::objects::Object;
use litebox_broker_vm_kernel::{Association, BrokerHandle, PendingRunnerAssociation, Ticket, Wait};
use litebox_common_linux::PtRegs;
use litebox_common_vm_abi::envelope::Envelope;
use litebox_common_vm_abi::{
    ABI_VERSION, CallId, CloneKind, DERIVED_KEY_LEN, DeriveKeyReply, DeriveKeyRequest,
    IDENTITY_LEN, Image, KernelCall, LogLevel, LogRequest, MAX_IMAGES, MAX_KDF_CONTEXT_LEN,
    MAX_LOG_LEN, MAX_REQUEST_SIZE, MapReply, MapRequest, Message, PAGE_SIZE, Placement, Populate,
    Prot, ProtectRequest, RUNNER_MANAGED_MAX, RUNNER_MANAGED_MIN, Registers, ReleaseRequest,
    Request, RestrictRequest, SetTimerRequest, Sharing, StartupInfo, Status, UnmapRequest,
    UpcallFlags, UpcallFrame, UpcallKind, UserRange, WallClock,
};
use litebox_platform::time::{Instant as _, TimeProvider as _};
#[cfg(doc)]
use litebox_platform_vm_kernel::UserThreadState;
use litebox_platform_vm_kernel::cpu;
use litebox_platform_vm_kernel::{AddressSpaceId, Instant, PinnedUserPages, RunEnd, VmKernel};
use zerocopy::IntoBytes;

use claim::{Claim, Owned};
use memory::{
    Mappings, MemoryRef, Paged, SharedRegion, checked_range, copy_from_user, copy_from_user_into,
    copy_to_user,
};
use sched::Scheduler;
use thread::{FutexWait, Thread};

#[derive(Clone)]
pub struct ProcessConfig<'a> {
    /// Static-PIE ELF (see `loader`).
    pub runner: &'a [u8],
    /// At most [`MAX_IMAGES`]; see [`StartupInfo::images`].
    pub images: &'a [&'a [u8]],
    /// Binds derived keys; the caller is responsible for what it names.
    pub identity: [u8; IDENTITY_LEN],
    /// [`StartupInfo::clock_khz`]: the frequency of the counter behind the
    /// platform's installed clock source, which must be the same clock.
    pub clock_khz: u64,
    pub wall_clock: WallClock,
    /// For the process's [`CallId::SetTimer`] deadline.
    pub timer: &'static dyn ProcessTimer,
    /// The runner for the process's children and their descendants, which get
    /// no images and otherwise this configuration. Without one, the process
    /// cannot start children.
    pub started_runner: Option<&'static [u8]>,
    /// Debug builds, for tests of replays: the process's first kernel entry of
    /// each kind (a kernel call, a guest's syscall, a page fault, another
    /// exception, and an interrupt) gives up on its claim, as if another CPU
    /// held it (see `Running::entry`), so that its thread replays it once it
    /// runs again; its end then logs how often each was handled. Passed on to
    /// its children.
    #[cfg(debug_assertions)]
    pub give_up_once: bool,
}

/// Each CPU's one-shot hardware timer, which processes' [`CallId::SetTimer`]
/// deadlines and the [scheduler](sched)'s time slices share, one at a time:
/// the runner owns it (e.g., a local APIC's).
pub trait ProcessTimer: Sync {
    /// Arms the calling CPU's timer, or with `None` disarms it, for a one-shot
    /// interrupt at `deadline`, which interrupts a process running then there
    /// (see [`EnterShim::interrupt`]). Arming replaces an earlier deadline.
    /// A runner may instead keep an earlier deadline armed: it fires early,
    /// and what it interrupts arms its own again.
    fn arm(&self, deadline: Option<Instant>);

    fn arm_if_earlier(&self, deadline: Instant);

    /// Whether a deadline that has passed may be left to software, unarmed:
    /// the shim then takes its interrupt itself, and rechecks a retried
    /// upcall's deadlines at once. Otherwise every deadline is armed, for the
    /// timer to interrupt, and a retry waits for its own interrupt.
    fn may_leave_passed_to_software(&self) -> bool;
}

#[derive(Debug, thiserror::Error)]
pub enum SpawnError {
    #[error("loading the runner: {0}")]
    Load(loader::LoadError),
    #[error("too many images")]
    TooManyImages,
    #[error("images too large")]
    ImagesTooLarge,
    #[error("mapping failed: {0:?}")]
    Map(Status),
    #[error("pinning the broker's memory failed: {0:?}")]
    Pin(litebox_common_linux::errno::Errno),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dead {
    Exited(u32),
    Killed(&'static str),
    /// See [`Process::finish`].
    Finished,
}

/// Fixed by [`CallId::Ready`], except for the reply slot, which each
/// `ReplyAndWait` names anew.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Waiter {
    /// Where the next request's [`Message`] goes.
    reply_slot: u64,
    upcall_entry: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
enum State {
    New,
    /// A process clone not adopted yet (see `fork`), which runs nothing until
    /// then: it then serves, with its parent's `upcall_entry`.
    Cloned {
        upcall_entry: Option<u64>,
    },
    /// Before [`CallId::Ready`].
    Starting,
    /// In `Ready` or `ReplyAndWait`; `reply` is the last request's.
    Waiting {
        waiter: Waiter,
        reply: Option<Vec<u8>>,
    },
    /// `request` is delivered when the process next runs.
    Delivering {
        waiter: Waiter,
        request: Vec<u8>,
    },
    Serving {
        upcall_entry: Option<u64>,
    },
    Dead(Dead),
}

/// Only a runner can be launched by another broker process.
enum Start {
    Runner(Option<PendingRunnerAssociation>),
    Driver(&'static dyn driver::Endpoint),
}

/// Immutable once published. A driver needs device events and source wakeups
/// from the shared broker, but never a per-process association.
enum Profile {
    Runner {
        association: Association,
        /// Its broker thread's runs, charged without the claim (see `usage`).
        usage: Arc<AtomicU64>,
    },
    Driver {
        endpoint: &'static dyn driver::Endpoint,
        broker: BrokerHandle,
        /// A parked or shared run still needs polling. Runners keep this
        /// bit in their inbox so their broker thread can also publish it.
        unpolled: AtomicBool,
        message_limit: u64,
    },
}

impl Profile {
    fn runner(association: Association) -> Self {
        Self::Runner {
            association,
            usage: Arc::default(),
        }
    }

    fn message_limit(&self) -> u64 {
        match self {
            Self::Runner { .. } => MAX_MESSAGE_LEN,
            Self::Driver { message_limit, .. } => *message_limit,
        }
    }
}

struct Inner {
    profile: Profile,
    platform: &'static VmKernel,
    address_space: AddressSpaceId,
    identity: [u8; IDENTITY_LEN],
    entry: u64,
    gate: Range<u64>,
    /// See [`loader::LoadedRunner::executable`].
    executable: Vec<Range<u64>>,
    mappings: Mappings,
    timer: &'static dyn ProcessTimer,
    /// The configuration of its children's runner processes (see
    /// [`ProcessConfig::started_runner`]).
    started_runner_config: Option<ProcessConfig<'static>>,
    /// Borrowed briefly: killing the process replaces it.
    state: RefCell<State>,
    lockdown: Cell<lockdown::Lockdown>,
    /// Statistics for the current request, or since the start without one.
    entries: Cell<u64>,
    reflected: Cell<u64>,
    /// [`CallId::SetTimer`]'s deadline. Armed to the platform's timer just
    /// before every resume to ring 3, and cleared once delivered.
    armed_deadline: Cell<Option<Instant>>,
    /// The broker published notifications (e.g., as it served a request)
    /// that the process has not been interrupted for yet.
    notified: Cell<bool>,
    /// See [`Self::share`].
    shared: Cell<bool>,
    /// The main thread first; exited threads until `sched` reaps them.
    threads: RefCell<Vec<Arc<Thread>>>,
    reaped_usage: Cell<usage::CpuUsage>,
    /// The next [`Thread::id`].
    next_thread: Cell<u64>,
    /// The process clone the process made that is not adopted yet, if any, with
    /// its ID (see `fork`), reached only through the clone's claim. Weak: the
    /// scheduler owns it, and forgets it once dead (see `sched`).
    pending_clone: RefCell<Option<(u64, Weak<Owned>)>>,
    /// The next process clone's ID: the process never reuses one.
    next_clone: Cell<u64>,
    /// Debug builds: by [`EntryKind`], see [`ProcessConfig::give_up_once`].
    #[cfg(debug_assertions)]
    give_ups: [Cell<GiveUp>; EntryKind::COUNT],
}

/// Why a thread stopped mid-run, to resume where it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Suspended {
    No,
    /// Its slice ended, anywhere in ring 3; or, new, it has yet to run.
    Preempted,
    InBroker(BrokerCall),
    Handshaken {
        slot: u64,
    },
    /// In `Futex`'s Wait on the broker's control ring: the scheduler polls
    /// the wait.
    Waiting(Wait),
    /// In `Futex`'s Wait elsewhere: the scheduler polls the wait.
    Futex(FutexWait),
    /// `Futex`, or a failed `Clone` of a process clone, returns this once
    /// the thread resumes.
    Woken(Result<(), Status>),
    /// In `Clone` of a process clone, which the scheduler makes once its run
    /// ends (see `fork`); `slot` is the call's reply.
    Forking {
        slot: u64,
    },
    /// Back from `Clone` of a process clone, in the process and in the clone:
    /// once it resumes, the call returns its reply, `thread`, at `slot`.
    Cloned {
        slot: u64,
        thread: u64,
    },
    /// An entry that gave up on the process's claim (see `Running::entry`),
    /// handled once the thread resumes.
    Replay(Entry),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrokerCall {
    Wake(Ticket),
    Handshake { slot: u64 },
}

/// A kernel entry of a running thread, from the context the thread saved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entry {
    Syscall,
    /// In user mode, as [`ExceptionInfo`] says; a trap (e.g., a single step's
    /// debug exception) would not recur if the thread just resumed.
    Exception {
        exception: Exception,
        error_code: u32,
        cr2: usize,
    },
    Interrupt,
}

/// Debug builds: a kind of [`Entry`], for tests that have the first entry of
/// each kind give up on the claim (see [`ProcessConfig::give_up_once`]).
#[cfg(debug_assertions)]
#[derive(Clone, Copy)]
enum EntryKind {
    /// A `syscall` of the runner's gate.
    KernelCall,
    /// Another `syscall`, a guest's, which the kernel reflects.
    Reflected,
    PageFault,
    /// Another exception.
    Exception,
    Interrupt,
}

#[cfg(debug_assertions)]
impl EntryKind {
    const COUNT: usize = 5;
}

/// Debug builds: whether the next entry of a kind gives up on the claim, and
/// then how often it is handled (see [`ProcessConfig::give_up_once`]).
#[cfg(debug_assertions)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum GiveUp {
    #[default]
    Off,
    /// It does.
    Armed,
    /// That of the thread with this ID did, which has handled it this many
    /// times since (see `Running::handle`), until it replays it.
    GaveUp(u64, u32),
    /// The thread replayed it, having handled it this many times in all.
    Replayed(u32),
}

#[cfg(debug_assertions)]
impl GiveUp {
    /// Each kind's, armed if `give_up_once` (see [`ProcessConfig::give_up_once`]).
    fn each_kind(give_up_once: bool) -> [Cell<Self>; EntryKind::COUNT] {
        let give_up = if give_up_once { Self::Armed } else { Self::Off };
        [give_up; EntryKind::COUNT].map(Cell::new)
    }
}

/// A service's runner process, which runs in its scheduler until it dies.
/// Dropping it [finishes](Self::finish) it.
///
/// Its methods, but [`Self::is_stopped`] and [`Self::identity`], take the
/// process's claim: call them between the scheduler's steps, holding no claim.
pub struct Process {
    owned: Arc<Owned>,
    scheduler: Scheduler,
    identity: [u8; IDENTITY_LEN],
    /// [`Self::start`] was called (another CPU may have started it before).
    started: bool,
}

impl Process {
    /// Adds the process to `scheduler`. Runs nothing, but the other CPUs may
    /// start it at once.
    ///
    /// # Errors
    ///
    /// An invalid runner image, oversized images, or memory exhaustion.
    ///
    /// # Panics
    ///
    /// If the new address space cannot be activated.
    pub fn spawn(
        scheduler: &Scheduler,
        platform: &'static VmKernel,
        broker: &BrokerHandle,
        config: &ProcessConfig<'_>,
    ) -> Result<Self, SpawnError> {
        Self::spawn_with(scheduler, platform, broker, config, Start::Runner(None))
    }

    /// A single-threaded message service, confined before any CPU may run it.
    /// Only `Ready`, `ReplyAndWait` (bounded metadata), and exit are
    /// allowed. No broker memory is mapped and no broker thread or guest PID
    /// is created. `broker` supplies only global device events and wakeups.
    ///
    /// The scheduler drives the endpoint as soon as the process calls `Ready`.
    /// Dropping the handle ends the process.
    ///
    /// # Errors
    ///
    /// As for [`Self::spawn`].
    pub fn spawn_driver(
        scheduler: &Scheduler,
        platform: &'static VmKernel,
        broker: &BrokerHandle,
        config: &ProcessConfig<'_>,
        endpoint: &'static dyn driver::Endpoint,
    ) -> Result<driver::DriverProcess, SpawnError> {
        let process =
            Self::spawn_with(scheduler, platform, broker, config, Start::Driver(endpoint))?;
        Ok(driver::DriverProcess { _process: process })
    }

    fn spawn_with(
        scheduler: &Scheduler,
        platform: &'static VmKernel,
        broker: &BrokerHandle,
        config: &ProcessConfig<'_>,
        start: Start,
    ) -> Result<Self, SpawnError> {
        // Frees the memory of those that died (e.g., dropped ones) first.
        scheduler.reap_ended();
        let inner = Inner::spawn(platform, broker, config, start)?;
        let identity = inner.identity;
        Ok(Self {
            owned: scheduler.add(inner),
            scheduler: scheduler.clone(),
            identity,
            started: false,
        })
    }

    /// Runs the scheduler until the runner waits for its first request.
    ///
    /// # Errors
    ///
    /// The process died.
    ///
    /// # Panics
    ///
    /// If called twice.
    pub fn start(&mut self) -> Result<(), Dead> {
        self.start_with(|| {})
    }

    /// Like [`Self::start`], but service pending work on the boot CPU between
    /// scheduler steps. A runner's handshake can itself require a driver.
    ///
    /// # Errors
    ///
    /// The process died.
    ///
    /// # Panics
    ///
    /// If called twice.
    pub fn start_with(&mut self, mut poll: impl FnMut()) -> Result<(), Dead> {
        assert!(!self.started, "process already started");
        self.started = true;
        self.scheduler.run_until(|| {
            poll();
            self.owned.is_stopped()
        });
        self.claim().settle()?;
        Ok(())
    }

    /// Delivers `request` and returns the reply, both envelopes; the reply's
    /// framing is checked. Runs the scheduler until the process replies, so
    /// the other processes run meanwhile too.
    ///
    /// # Errors
    ///
    /// The process is dead or died serving the request.
    ///
    /// # Panics
    ///
    /// As for [`Self::submit`].
    pub fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, Dead> {
        self.submit(request)?;
        self.scheduler.run_until(|| self.owned.is_stopped());
        self.reply()
    }

    /// Gives `request` to the process, to serve when it next runs;
    /// [`Self::reply`] then takes the reply.
    ///
    /// # Errors
    ///
    /// The process is dead.
    ///
    /// # Panics
    ///
    /// If the process is not waiting for a request (e.g., not started), or
    /// `request` is longer than [`MAX_MESSAGE_LEN`].
    pub fn submit(&mut self, request: &[u8]) -> Result<(), Dead> {
        let process = self.claim();
        if let Some(dead) = process.dead() {
            return Err(dead);
        }
        let State::Waiting { waiter, .. } = *process.state.borrow() else {
            panic!("process is not waiting for a request");
        };
        assert!(
            request.len() as u64 <= MAX_MESSAGE_LEN,
            "request exceeds the message window"
        );
        *process.state.borrow_mut() = State::Delivering {
            waiter,
            request: request.into(),
        };
        process.entries.set(0);
        process.reflected.set(0);
        // For any CPU to run.
        process.share();
        Ok(())
    }

    /// The reply to the request from [`Self::submit`], once the process
    /// stopped (see [`Self::is_stopped`]).
    ///
    /// # Errors
    ///
    /// The process died serving the request.
    ///
    /// # Panics
    ///
    /// If there is no reply: no request was submitted, or it was not run.
    pub fn reply(&mut self) -> Result<Vec<u8>, Dead> {
        let process = self.claim();
        let reply = process.settle()?;
        log::debug!(
            "request served with {} kernel entries ({} reflected syscalls)",
            process.entries.get(),
            process.reflected.get()
        );
        Ok(reply.expect("a waiting process has completed its request"))
    }

    /// Whether the process waits for a request (e.g., with its reply), or is
    /// dead. Lock-free, as of the last release of its claim.
    pub fn is_stopped(&self) -> bool {
        self.owned.is_stopped()
    }

    pub fn identity(&self) -> &[u8; IDENTITY_LEN] {
        &self.identity
    }

    /// For services: ends a process that has served all it will (e.g., its one
    /// program) at once, as its runner's exit would. Its broker process exits,
    /// releasing what it holds (e.g., pipe ends its children may wait on). A
    /// dead process keeps its cause of death.
    pub fn finish(&mut self) {
        let process = self.claim();
        if process.dead().is_none() {
            process.die(Dead::Finished);
        }
        process.share();
    }

    /// For services: ends a process that broke their protocol. A dead process
    /// keeps its cause of death.
    pub fn kill(&mut self, reason: &'static str) -> Dead {
        let process = self.claim();
        if let Some(dead) = process.dead() {
            return dead;
        }
        process.kill(reason);
        process.share();
        Dead::Killed(reason)
    }

    fn claim(&self) -> Claim<'_> {
        self.owned.claim()
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.finish();
    }
}

impl Inner {
    fn association(&self) -> Option<&Association> {
        match &self.profile {
            Profile::Runner { association, .. } => Some(association),
            Profile::Driver { .. } => None,
        }
    }

    fn broker_handle(&self) -> &BrokerHandle {
        match &self.profile {
            Profile::Runner { association, .. } => association.broker(),
            Profile::Driver { broker, .. } => broker,
        }
    }

    fn poll_events(&self) {
        match &self.profile {
            Profile::Runner { association, .. } => association.poll_events(),
            Profile::Driver { broker, .. } => {
                broker.poll_devices();
            }
        }
    }

    fn spawn(
        platform: &'static VmKernel,
        broker: &BrokerHandle,
        config: &ProcessConfig<'_>,
        start: Start,
    ) -> Result<Self, SpawnError> {
        let address_space = platform.create_address_space();
        // Safety: the kernel holds no references into user memory.
        unsafe { platform.switch_address_space(address_space) }
            .expect("a freshly created address space is registered");
        let inner =
            Self::populate(platform, address_space, broker, config, start).inspect_err(|_| {
                // Safety: nothing references the half-built process's memory,
                // and it never ran, so its frames are exclusively owned.
                unsafe { release_address_space(platform, address_space) };
            })?;
        // Safety: as above.
        unsafe { platform.switch_address_space(AddressSpaceId::KERNEL) }
            .expect("the kernel address space always exists");
        Ok(inner)
    }

    fn populate(
        platform: &'static VmKernel,
        address_space: AddressSpaceId,
        broker: &BrokerHandle,
        config: &ProcessConfig<'_>,
        start: Start,
    ) -> Result<Self, SpawnError> {
        let mappings = Mappings::new(platform);
        let runner = loader::load(config.runner, &mappings).map_err(SpawnError::Load)?;

        let lazy = |region: UserRange| {
            mappings
                .map(
                    region_range(region),
                    Prot::ReadWrite,
                    Placement::NoReplace,
                    Populate::Lazy,
                    Sharing::Private,
                )
                .map_err(SpawnError::Map)
        };
        lazy(layout::UPCALL_STACK)?;
        lazy(layout::STACK)?;
        let mut message_window = layout::MESSAGE_WINDOW;
        let mut heap = layout::HEAP;
        let (lockdown, broker_shared_memory, broker_control_ring) = match &start {
            Start::Runner(_) => (
                lockdown::Lockdown::OPEN,
                layout::BROKER_SHARED_MEMORY,
                layout::BROKER_CONTROL_RING,
            ),
            Start::Driver(endpoint) => {
                message_window.len = u64::from(endpoint.message_pages().clamp(1, 17)) * PAGE_SIZE;
                heap.len = u64::from(endpoint.heap_mib().clamp(1, 128)) * 1024 * 1024;
                (
                    lockdown::Lockdown::DRIVER,
                    UserRange::default(),
                    UserRange::default(),
                )
            }
        };
        lazy(message_window)?;
        lazy(heap)?;
        let images = map_images(&mappings, config.images)?;

        let info = StartupInfo {
            abi_version: ABI_VERSION,
            max_log_level: if lockdown.permits_call(CallId::Log) {
                log::max_level() as u32
            } else {
                log::LevelFilter::Off as u32
            },
            clock_khz: config.clock_khz,
            wall_clock: config.wall_clock,
            identity: config.identity,
            images,
            heap,
            stack: layout::STACK,
            upcall_stack: layout::UPCALL_STACK,
            message_window,
            broker_shared_memory,
            broker_control_ring,
        };
        map_read_only(&mappings, layout::STARTUP_INFO, info.as_bytes())?;
        // Last: an association dropped after a later failure would leave its end
        // to a broker thread.
        let profile = match start {
            Start::Runner(launch) => {
                let (shared_memory, control_ring) =
                    pin_broker_memory(platform, address_space, &mappings, Placement::NoReplace)?;
                Profile::runner(
                    broker
                        .associate(shared_memory, control_ring, launch)
                        .map_err(SpawnError::Map)?,
                )
            }
            Start::Driver(endpoint) => {
                debug_assert!(!mappings.overlaps(&region_range(layout::BROKER_SHARED_MEMORY)));
                debug_assert!(!mappings.overlaps(&region_range(layout::BROKER_CONTROL_RING)));
                Profile::Driver {
                    endpoint,
                    broker: broker.clone(),
                    unpolled: AtomicBool::new(false),
                    message_limit: message_window.len,
                }
            }
        };

        Ok(Self {
            profile,
            platform,
            address_space,
            identity: config.identity,
            entry: runner.entry,
            gate: runner.gate,
            executable: runner.executable,
            mappings,
            timer: config.timer,
            started_runner_config: config.started_runner.map(|runner| ProcessConfig {
                runner,
                images: &[],
                identity: config.identity,
                clock_khz: config.clock_khz,
                wall_clock: config.wall_clock,
                timer: config.timer,
                started_runner: Some(runner),
                #[cfg(debug_assertions)]
                give_up_once: config.give_up_once,
            }),
            state: RefCell::new(State::New),
            lockdown: Cell::new(lockdown),
            entries: Cell::new(0),
            reflected: Cell::new(0),
            armed_deadline: Cell::new(None),
            notified: Cell::new(false),
            shared: Cell::new(false),
            threads: RefCell::new(alloc::vec![new_thread(Thread::main(layout::UPCALL_STACK))]),
            reaped_usage: Cell::new(usage::CpuUsage::default()),
            next_thread: Cell::new(thread::MAIN + 1),
            pending_clone: RefCell::new(None),
            next_clone: Cell::new(1),
            // Armed so before any CPU may run the process.
            #[cfg(debug_assertions)]
            give_ups: GiveUp::each_kind(config.give_up_once),
        })
    }

    /// Makes the process's address space current, and `thread`'s FS base, to
    /// run the thread.
    fn activate_thread(&self, thread: &Thread) -> Activated {
        use litebox::platform::{ArchSpecificProvider as _, ArchSpecificRegister};
        // Safety: the kernel holds no references into user memory.
        unsafe { self.platform.switch_address_space(self.address_space) }
            .expect("the process's address space stays registered");
        self.platform
            .set_arch_specific_register(&ArchSpecificRegister::FsBase, thread.fs_base.get())
            .expect("a saved FS base is valid");
        Activated {
            platform: self.platform,
            timer: self.timer,
            _cpu: core::marker::PhantomData,
        }
    }

    /// Ring 3 can set any FS base (FSGSBASE is enabled); one that
    /// `activate_thread` could not restore kills a live process.
    fn save_fs_base(&self, thread: &Thread, fs_base: usize) {
        if litebox::arch::x86_64::is_valid_user_fs_base(fs_base) {
            thread.fs_base.set(fs_base);
        } else {
            thread.fs_base.set(0);
            self.kill("invalid FS base");
        }
    }

    fn dead(&self) -> Option<Dead> {
        match *self.state.borrow() {
            State::Dead(dead) => Some(dead),
            _ => None,
        }
    }

    pub(crate) fn spawn_launched(&self, spawned: &mut Vec<Self>) {
        let Some(association) = self.association() else {
            return;
        };
        let broker = association.broker();
        for launch in association.take_pending_associations() {
            if let Some(clone) = launch.clone_to_adopt() {
                self.adopt(clone, launch);
                continue;
            }
            let Some(config) = &self.started_runner_config else {
                log::warn!("a process without a child runner started a child process");
                launch.fail(BrokerError::UnsupportedOperation);
                continue;
            };
            // `spawn` fails it if it cannot create the process.
            match Self::spawn(self.platform, broker, config, Start::Runner(Some(launch))) {
                Ok(process) => spawned.push(process),
                Err(error) => log::warn!("failed to spawn a launched process: {error}"),
            }
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        debug_assert!(
            !litebox_platform_vm_kernel::kthread::in_kthread(),
            "a broker thread drops a process"
        );
        // What they hold is released (or left to the reaper) before the
        // address space goes, which the debug leak check waits for.
        drop(core::mem::replace(
            &mut self.mappings,
            Mappings::new(self.platform),
        ));
        if let Some(association) = self.association() {
            association.release_objects();
        }
        // Safety: the kernel holds no references into user memory, and the
        // process never runs again.
        unsafe { release_address_space(self.platform, self.address_space) };
    }
}

/// A run of a thread on the calling CPU, until [`Self::end`].
#[must_use = "a run ends with `end`"]
struct Activated {
    platform: &'static VmKernel,
    timer: &'static dyn ProcessTimer,
    /// Not `Send`: the calling CPU's.
    _cpu: core::marker::PhantomData<*const ()>,
}

impl Activated {
    fn end(self, handoff: bool) -> usize {
        use litebox::platform::{ArchSpecificProvider as _, ArchSpecificRegister};
        if !handoff {
            self.timer.arm(None);
        }
        self.platform
            .get_arch_specific_register(&ArchSpecificRegister::FsBase)
            .expect("the platform supports FS")
    }
}

/// Releases `address_space`; other processes keep the frames they share with
/// it copy-on-write (see `fork`).
///
/// # Safety
///
/// Nothing may reference the address space's user memory, and it must never
/// run again.
unsafe fn release_address_space(platform: &VmKernel, address_space: AddressSpaceId) {
    // Safety: forwarded to the caller.
    unsafe {
        platform
            .switch_address_space(AddressSpaceId::KERNEL)
            .expect("the kernel address space always exists");
        let _ = platform.unregister_address_space(address_space);
    }
}

/// Shared across CPUs only inside its process (see `claim`), whose claim
/// serializes what it touches, but, as it runs, its context, which only its
/// CPU touches (see [`Thread::running`]); `Arc` for references held past a
/// claim (e.g., by `sched`).
#[expect(
    clippy::arc_with_non_send_sync,
    reason = "a thread is touched only under its process's claim, or by the CPU it runs on"
)]
fn new_thread(thread: Thread) -> Arc<Thread> {
    Arc::new(thread)
}

fn region_range(region: UserRange) -> Range<usize> {
    usize::try_from(region.start).unwrap()..usize::try_from(region.end()).unwrap()
}

/// The broker's memory, pinned at creation, a process clone's too, as the
/// clone does not map its parent's: the shared buffers, populated as the
/// broker accesses them, and the control ring, populated now. Nothing unmaps,
/// remaps, or protects either: the runner's calls are confined to the
/// runner-managed area, the kernel maps both only here, and a fork leaves
/// pinned leaves as they are.
fn pin_broker_memory(
    platform: &VmKernel,
    address_space: AddressSpaceId,
    mappings: &Mappings,
    placement: Placement,
) -> Result<(PinnedUserPages, PinnedUserPages), SpawnError> {
    let shared_memory = region_range(layout::BROKER_SHARED_MEMORY);
    let control_ring = region_range(layout::BROKER_CONTROL_RING);
    mappings
        .map(
            shared_memory.clone(),
            Prot::ReadWrite,
            placement,
            Populate::Lazy,
            Sharing::Private,
        )
        .map_err(SpawnError::Map)?;
    mappings
        .map(
            control_ring.clone(),
            Prot::ReadWrite,
            placement,
            Populate::Now,
            Sharing::Private,
        )
        .map_err(SpawnError::Map)?;
    // Safety: see above, and it is mapped read-write; unregistering the
    // address space frees nothing while pinned.
    let shared_memory = unsafe { platform.pin_user_pages_lazily(address_space, shared_memory) }
        .map_err(SpawnError::Pin)?;
    // Safety: as for the shared buffers.
    let control_ring =
        unsafe { platform.pin_user_pages(address_space, control_ring) }.map_err(SpawnError::Pin)?;
    Ok((shared_memory, control_ring))
}

/// Read-only, packed in [`layout::IMAGES`] with a guard page after each.
fn map_images(mappings: &Mappings, images: &[&[u8]]) -> Result<[Image; MAX_IMAGES], SpawnError> {
    if images.len() > MAX_IMAGES {
        return Err(SpawnError::TooManyImages);
    }
    let mut mapped = [Image::default(); MAX_IMAGES];
    let mut next = layout::IMAGES.start;
    for (image, bytes) in mapped.iter_mut().zip(images) {
        let region = UserRange {
            start: next,
            len: (bytes.len() as u64).max(1).next_multiple_of(PAGE_SIZE),
        };
        if region.end() > layout::IMAGES.end() {
            return Err(SpawnError::ImagesTooLarge);
        }
        map_read_only(mappings, region, bytes)?;
        *image = Image {
            region,
            len: bytes.len() as u64,
        };
        next = region.end() + PAGE_SIZE;
    }
    Ok(mapped)
}

fn map_read_only(mappings: &Mappings, region: UserRange, bytes: &[u8]) -> Result<(), SpawnError> {
    let range = region_range(region);
    mappings
        .map(
            range.clone(),
            Prot::ReadWrite,
            Placement::NoReplace,
            Populate::Now,
            Sharing::Private,
        )
        .map_err(SpawnError::Map)?;
    copy_to_user(region.start, bytes).map_err(SpawnError::Map)?;
    mappings.protect(range, Prot::Read).map_err(SpawnError::Map)
}

fn registers(ctx: &PtRegs) -> Registers {
    Registers {
        r15: ctx.r15 as u64,
        r14: ctx.r14 as u64,
        r13: ctx.r13 as u64,
        r12: ctx.r12 as u64,
        rbp: ctx.rbp as u64,
        rbx: ctx.rbx as u64,
        r11: ctx.r11 as u64,
        r10: ctx.r10 as u64,
        r9: ctx.r9 as u64,
        r8: ctx.r8 as u64,
        rax: ctx.rax as u64,
        rcx: ctx.rcx as u64,
        rdx: ctx.rdx as u64,
        rsi: ctx.rsi as u64,
        rdi: ctx.rdi as u64,
        orig_rax: ctx.orig_rax as u64,
        rip: ctx.rip as u64,
        cs: ctx.cs as u64,
        rflags: ctx.eflags as u64,
        rsp: ctx.rsp as u64,
        ss: ctx.ss as u64,
    }
}

enum Flow {
    /// Resume with this result in `rax`.
    Return(Result<(), Status>),
    /// The process now waits or is dead.
    Stop,
}

/// HMAC-SHA256 keyed with the platform root key; at most 32 bytes.
fn hmac_kdf(prk: &[u8], params: litebox::platform::KDFParams) -> Result<(), Status> {
    use hmac::Mac as _;
    let mut mac =
        hmac::Hmac::<sha2::Sha256>::new_from_slice(prk).map_err(|_| Status::Unsupported)?;
    mac.update(params.context);
    let tag = mac.finalize().into_bytes();
    let output = params.output;
    if output.len() > tag.len() {
        return Err(Status::Unsupported);
    }
    output.copy_from_slice(&tag[..output.len()]);
    Ok(())
}

/// Domain separation for [`CallId::DeriveKey`]; changing it changes every
/// derived key.
const KDF_LABEL: &[u8] = b"litebox-vm-userland-key-v1\0";

// The stack budget of `Inner::dispatch`'s request buffer.
const _: () = assert!(MAX_REQUEST_SIZE <= 256);

impl Inner {
    /// A dead process keeps its cause of death.
    fn kill(&self, reason: &'static str) {
        if self.is_dead() {
            return;
        }
        log::warn!("killing runner process: {reason}");
        self.die(Dead::Killed(reason));
    }

    /// Ends every thread, wherever it stopped (e.g., in a wait), so none is
    /// left for the scheduler, interrupting those that run on other CPUs,
    /// whose entries then end their runs (see `Running`); and the process
    /// clone it has not started a child with, if any, which may leave the
    /// kernel's address space current (see [`fork::end_pending`]): the caller
    /// must not resume a thread afterward.
    fn die(&self, dead: Dead) {
        // Before the parent can learn of the death, for the test scripts. A
        // clone never adopted never ran.
        if !self.is_cloned() {
            self.log_end(dead);
        }
        *self.state.borrow_mut() = State::Dead(dead);
        match &self.profile {
            Profile::Driver {
                endpoint, broker, ..
            } => {
                endpoint.stopped();
                broker.wake_source();
            }
            Profile::Runner { association, .. } => association.exited(match dead {
                Dead::Exited(code) => ProcessExitStatus::Exited { code },
                // As a host kills a runner process.
                Dead::Killed(_) => ProcessExitStatus::Signaled {
                    signal: litebox_common_linux::signal::Signal::SIGKILL
                        .as_i32()
                        .cast_unsigned(),
                },
                // Its runner reported the guest's (see `Process::finish`).
                Dead::Finished => ProcessExitStatus::Unknown,
            }),
        }
        for thread in self.threads.borrow().iter() {
            thread.suspended.set(Suspended::No);
        }
        self.interrupt_running();
        if let Some(association) = self.association() {
            association.abandon_wait();
            fork::end_pending(self.pending_clone.take());
        }
    }

    fn is_dead(&self) -> bool {
        matches!(*self.state.borrow(), State::Dead(_))
    }

    /// Kills the process if the broker asked to shut it down: see [`Self::die`]
    /// for what the caller must not do afterward.
    pub(crate) fn shut_down_if_requested(&self) {
        if !self.is_dead()
            && self
                .association()
                .is_some_and(Association::shutdown_requested)
        {
            self.die(Dead::Killed("shut down by the broker"));
        }
    }

    /// Logs how the process ended, with its counts, at debug level.
    fn log_end(&self, dead: Dead) {
        let reflected = self.reflected.get();
        #[cfg(debug_assertions)]
        log::debug!(
            "process ended: {dead:?}, reflected syscalls {reflected}, replays {:?}",
            self.replay_counts()
        );
        #[cfg(not(debug_assertions))]
        log::debug!("process ended: {dead:?}, reflected syscalls {reflected}");
    }

    /// Per kind, how many times the entry that gave up was handled through its
    /// replay, or 0 if it was not replayed.
    #[cfg(debug_assertions)]
    fn replay_counts(&self) -> [u32; EntryKind::COUNT] {
        self.give_ups.each_ref().map(|give_up| match give_up.get() {
            GiveUp::Replayed(handled) => handled,
            GiveUp::Off | GiveUp::Armed | GiveUp::GaveUp(..) => 0,
        })
    }

    fn is_new(&self) -> bool {
        *self.state.borrow() == State::New
    }

    /// Interrupts the CPUs that run the process's threads, but the calling
    /// one (whose thread, if any, is the caller): their entries look at the
    /// process again (see `Running`).
    fn interrupt_running(&self) {
        let current = cpu::current();
        cpu::interrupt(
            self.threads
                .borrow()
                .iter()
                .filter_map(|thread| thread.cpu_to_interrupt())
                .filter(|&cpu| cpu != current),
        );
    }

    /// The process has work another CPU may take (e.g., a runnable thread):
    /// the claim's release wakes the other idle CPUs.
    pub(crate) fn share(&self) {
        self.shared.set(true);
    }

    /// The waiting process's reply, if it has one.
    ///
    /// # Panics
    ///
    /// If the process still has to run.
    fn settle(&self) -> Result<Option<Vec<u8>>, Dead> {
        match &mut *self.state.borrow_mut() {
            State::Waiting { reply, .. } => Ok(reply.take()),
            State::Dead(dead) => Err(*dead),
            _ => panic!("the process has not run to a wait"),
        }
    }

    /// Waiting for a request, or dead.
    fn is_stopped(&self) -> bool {
        matches!(*self.state.borrow(), State::Waiting { .. } | State::Dead(_))
    }

    fn kill_and_stop(&self, reason: &'static str) -> ContinueOperation {
        self.kill(reason);
        ContinueOperation::Terminate
    }

    /// Resumes where `thread` was suspended.
    fn resume(&self, thread: &Thread) -> ContinueOperation {
        self.poll_events();
        // The publication may find the notification ring corrupt.
        if self.association().is_some_and(Association::has_failed) {
            return self.kill_and_stop("broker association failed");
        }
        self.take_notified(thread);
        self.rearm_timer(thread);
        ContinueOperation::Resume
    }

    /// Resumes a thread suspended in a call, which returns `result`.
    fn resume_call(
        &self,
        thread: &Thread,
        ctx: &mut PtRegs,
        result: Result<(), Status>,
    ) -> ContinueOperation {
        ctx.rax = Status::to_raw(result).trunc();
        self.resume(thread)
    }

    fn resume_handshaken(&self, thread: &Thread, ctx: &mut PtRegs, slot: u64) -> ContinueOperation {
        let reply = self
            .association()
            .and_then(Association::take_handshake_reply)
            .expect("a handshake's response is made");
        let result = reply.and_then(|reply| copy_to_user(slot, reply.as_bytes()));
        self.resume_call(thread, ctx, result)
    }

    fn dispatch(&self, thread: &Thread, ctx: &mut PtRegs) -> Flow {
        let Some(id) = CallId::from_raw(ctx.orig_rax as u64) else {
            return Flow::Return(Err(Status::UnknownCall));
        };
        // A process clone's own handshake is exempt from its inherited lockdown while
        // its adoption's response is pending.
        let exempt = id == CallId::BrokerHandshake
            && self
                .association()
                .is_some_and(Association::adoption_pending);
        if !self.lockdown.get().permits_call(id) && !exempt {
            return self.violation("call not allowed by the lockdown", id);
        }
        if ctx.rsi != id.request_size() || ctx.r10 != id.reply_size() {
            return Flow::Return(Err(Status::BadSize));
        }
        // No `request_size` exceeds `MAX_REQUEST_SIZE` (asserted in the ABI).
        let mut bytes = [0; MAX_REQUEST_SIZE];
        let bytes = &mut bytes[..id.request_size()];
        let request = match copy_from_user_into(ctx.rdi as u64, bytes)
            .and_then(|()| Request::decode(id, bytes))
        {
            Ok(request) => request,
            Err(status) => return Flow::Return(Err(status)),
        };
        let slot = ctx.rdx as u64;
        match request {
            Request::Ready(_) | Request::ReplyAndWait(_)
                if !thread.is_main() || self.live_threads() > 1 =>
            {
                Flow::Return(Err(Status::Denied))
            }
            Request::Ready(ready) => {
                if *self.state.borrow() != State::Starting {
                    return Flow::Return(Err(Status::Denied));
                }
                if ready.abi_version != ABI_VERSION {
                    return Flow::Return(Err(Status::Unsupported));
                }
                let entry = ready.upcall_entry;
                if entry != 0 && !self.executable.iter().any(|seg| seg.contains(&entry)) {
                    return Flow::Return(Err(Status::InvalidArgument));
                }
                let upcall_entry = (entry != 0).then_some(entry);
                if self.association().is_some_and(Association::is_launched) {
                    // It has no request: it serves until it exits.
                    *self.state.borrow_mut() = State::Serving { upcall_entry };
                    return respond(&ready, slot, Ok(Message { len: 0 }));
                }
                *self.state.borrow_mut() = State::Waiting {
                    waiter: Waiter {
                        reply_slot: slot,
                        upcall_entry,
                    },
                    reply: None,
                };
                Flow::Stop
            }
            Request::ReplyAndWait(reply) => {
                let State::Serving { upcall_entry } = *self.state.borrow() else {
                    return Flow::Return(Err(Status::Denied));
                };
                if self.association().is_some_and(Association::is_launched) {
                    // It has no request to reply to.
                    return Flow::Return(Err(Status::Denied));
                }
                match self.complete(reply) {
                    Ok(reply) => {
                        *self.state.borrow_mut() = State::Waiting {
                            waiter: Waiter {
                                reply_slot: slot,
                                upcall_entry,
                            },
                            reply: Some(reply),
                        };
                        Flow::Stop
                    }
                    Err(status) => Flow::Return(Err(status)),
                }
            }
            Request::Map(MapRequest { prot, .. })
            | Request::Protect(ProtectRequest { prot, .. })
                if !self.lockdown.get().permits_prot(prot) =>
            {
                self.violation("page permissions not allowed by the lockdown", prot)
            }
            Request::Map(r) => respond(&r, slot, self.map(&r)),
            Request::Unmap(r) => respond(&r, slot, self.unmap(&r)),
            Request::Protect(r) => respond(&r, slot, self.protect(&r)),
            Request::BrokerHandshake(r) => match self
                .association()
                .ok_or(Status::Denied)
                .and_then(|broker| broker.handshake(&r.0))
            {
                Ok(()) => {
                    thread
                        .suspended
                        .set(Suspended::InBroker(BrokerCall::Handshake { slot }));
                    Flow::Stop
                }
                Err(status) => Flow::Return(Err(status)),
            },
            Request::DeriveKey(r) => respond(&r, slot, self.derive_key(&r)),
            Request::Log(r) => respond(&r, slot, Self::log(&r)),
            Request::Exit(r) => {
                self.die(Dead::Exited(r.code));
                Flow::Stop
            }
            Request::Restrict(r) => respond(&r, slot, self.restrict(&r)),
            Request::SetTimer(r) => respond(&r, slot, self.set_timer(r)),
            Request::Clone(r) => match r.kind {
                CloneKind::Thread => respond(&r, slot, self.clone_thread(&r)),
                // The scheduler makes it once the run ends.
                CloneKind::Process => match self.check_fork(&r) {
                    Ok(()) => {
                        thread.suspended.set(Suspended::Forking { slot });
                        Flow::Stop
                    }
                    Err(status) => Flow::Return(Err(status)),
                },
            },
            Request::ExitThread(_) if thread.is_main() => Flow::Return(Err(Status::Denied)),
            Request::ExitThread(r) => {
                self.exit_thread(thread, r.clear);
                Flow::Stop
            }
            Request::Futex(r) => self.futex(thread, &r, slot),
            Request::InterruptThread(r) => respond(&r, slot, self.interrupt_thread(r)),
            Request::ResourceUsage(r) => respond(&r, slot, self.resource_usage(thread, r)),
            Request::Release(r) => respond(&r, slot, self.release(r)),
        }
    }

    /// Kills the process for a lockdown violation; `what` was refused.
    fn violation(&self, reason: &'static str, what: impl core::fmt::Debug) -> Flow {
        log::warn!("killing runner process: {reason}: {what:?}");
        self.die(Dead::Killed(reason));
        Flow::Stop
    }

    fn restrict(&self, r: &RestrictRequest) -> Result<(), Status> {
        self.lockdown.set(self.lockdown.get().narrowed(r)?);
        log::debug!("lockdown: {}", self.lockdown.get());
        Ok(())
    }

    /// [`CallId::SetTimer`]: stores the deadline; [`Self::rearm_timer`]
    /// gives it to the platform just before the process next resumes, on the
    /// calling CPU and on those that run its other threads, which an earlier
    /// deadline interrupts for it (a later one fires their timers early, and
    /// they re-arm then).
    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches `respond`'s signature, which fallible handlers need"
    )]
    fn set_timer(&self, r: SetTimerRequest) -> Result<(), Status> {
        let deadline = (r.deadline != 0).then(|| Instant::from_nanos(r.deadline));
        let earlier = deadline.is_some_and(|deadline| {
            self.armed_deadline
                .get()
                .is_none_or(|armed| deadline < armed)
        });
        self.armed_deadline.set(deadline);
        if earlier {
            self.interrupt_running();
        }
        Ok(())
    }

    /// Gives the platform's one-shot timer the process's armed deadline (or
    /// disarms it), so a running process sees it even without a kernel call
    /// of its own. Call before every resume to ring 3.
    ///
    /// Not before the process registers an upcall entry, as nothing could be
    /// delivered: the deadline is kept, and armed once there is one.
    ///
    /// Shares the timer with the broker's bounded waits (see
    /// [`ProcessTimer::arm`]), which disarm it afterward or leave a deadline
    /// that fires early, so nothing is lost by calling this unconditionally.
    /// Also arms the end of the time slice, if earlier.
    ///
    /// Also at once for `thread` if it was kicked
    /// ([`CallId::InterruptThread`]).
    fn rearm_timer(&self, thread: &Thread) {
        if self.association().is_some_and(Association::take_published) {
            self.notified.set(true);
        }
        self.arm_timer(
            thread,
            self.upcall_entry().and(timer_deadline(
                self.notified.get() || thread.kicked.get(),
                self.armed_deadline.get(),
                self.broker_deadline(thread),
            )),
        );
    }

    /// Unless it passed before `thread` was picked: preempting for it would only
    /// pick `thread` again.
    fn broker_deadline(&self, thread: &Thread) -> Option<Instant> {
        self.broker_handle()
            .next_deadline()
            .filter(|&deadline| deadline > thread.slice_start.get())
    }

    /// Arms the platform's timer for `deadline` or the end of `thread`'s time
    /// slice, whichever is first. Only as ring 3 resumes, in the process's
    /// address space (e.g., not after [`Self::die`]). One that has passed would
    /// fire as ring 3 resumes: if the timer allows
    /// ([`ProcessTimer::may_leave_passed_to_software`]), the thread takes that
    /// interrupt at once instead ([`Thread::timer_due`]).
    fn arm_timer(&self, thread: &Thread, deadline: Option<Instant>) {
        debug_assert_eq!(
            self.platform.current_address_space(),
            self.address_space,
            "ring 3 resumes in its process's address space"
        );
        let first = match (deadline, thread.slice_end.get()) {
            (Some(deadline), Some(slice_end)) => Some(deadline.min(slice_end)),
            (deadline, slice_end) => deadline.or(slice_end),
        };
        if self.timer.may_leave_passed_to_software()
            && first.is_some_and(|first| first <= self.platform.now())
        {
            thread.timer_due.set(true);
            return;
        }
        self.timer.arm(first);
    }

    /// The registered upcall entry, once the process is serving.
    fn upcall_entry(&self) -> Option<u64> {
        match *self.state.borrow() {
            State::Serving { upcall_entry } => upcall_entry,
            _ => None,
        }
    }

    fn managed(addr: u64, len: u64) -> Result<Range<usize>, Status> {
        checked_range(addr, len, RUNNER_MANAGED_MIN..RUNNER_MANAGED_MAX)
    }

    /// W^X, regardless of lockdown. Defense in depth only: the guest can reach
    /// the gate anyway.
    fn check_wx(prot: Prot) -> Result<(), Status> {
        if prot.write() && prot.exec() {
            Err(Status::Denied)
        } else {
            Ok(())
        }
    }

    // No per-process quota: a process can exhaust the kernel heap, which also
    // backs page tables.
    fn map(&self, r: &MapRequest) -> Result<MapReply, Status> {
        Self::check_wx(r.prot)?;
        let range = Self::managed(r.range.start, r.range.len)?;
        match r.sharing {
            Sharing::Private | Sharing::Shared => {
                if r.object != 0 || r.offset != 0 {
                    return Err(Status::InvalidArgument);
                }
                self.mappings
                    .map(range, r.prot, r.placement, r.populate, r.sharing)?;
            }
            Sharing::Memory => {
                // The range's last page must have an offset, as Linux's
                // `EOVERFLOW`.
                r.offset
                    .checked_add(r.range.len)
                    .ok_or(Status::InvalidArgument)?;
                let Some(Object::Memory { memory, ceiling }) =
                    self.association().and_then(|a| a.object(r.object))
                else {
                    return Err(Status::InvalidArgument);
                };
                // Lazy whatever `r.populate` says (see `Sharing::Memory`).
                self.mappings.map_shared(
                    range,
                    r.prot,
                    r.placement,
                    SharedRegion {
                        memory: MemoryRef(memory),
                        offset: r.offset,
                        ceiling,
                    },
                )?;
            }
        }
        Ok(MapReply {
            addr: r.range.start,
        })
    }

    fn release(&self, r: ReleaseRequest) -> Result<(), Status> {
        let object = self.association().and_then(|a| a.release_object(r.handle));
        object.map(drop).ok_or(Status::InvalidArgument)
    }

    fn unmap(&self, r: &UnmapRequest) -> Result<(), Status> {
        self.mappings
            .unmap(Self::managed(r.range.start, r.range.len)?)
    }

    fn protect(&self, r: &ProtectRequest) -> Result<(), Status> {
        Self::check_wx(r.prot)?;
        self.mappings
            .protect(Self::managed(r.range.start, r.range.len)?, r.prot)
    }

    fn derive_key(&self, r: &DeriveKeyRequest) -> Result<DeriveKeyReply, Status> {
        use litebox::platform::DerivedKeyProvider as _;
        if r.context.len > MAX_KDF_CONTEXT_LEN {
            return Err(Status::InvalidArgument);
        }
        let context = copy_from_user(r.context.start, r.context.len.trunc())?;
        let mut input = Vec::with_capacity(KDF_LABEL.len() + IDENTITY_LEN + context.len());
        input.extend_from_slice(KDF_LABEL);
        input.extend_from_slice(&self.identity);
        input.extend_from_slice(&context);
        let mut key = [0u8; DERIVED_KEY_LEN];
        self.platform
            .derive_key(
                Some(hmac_kdf),
                litebox::platform::KDFParams {
                    context: &input,
                    output: &mut key,
                },
            )
            .map_err(|_| Status::Unsupported)?;
        log::debug!("derived a key for a {}-byte context", context.len());
        Ok(DeriveKeyReply { key })
    }

    fn log(r: &LogRequest) -> Result<(), Status> {
        if r.message.len > MAX_LOG_LEN {
            return Err(Status::InvalidArgument);
        }
        let message = copy_from_user(r.message.start, r.message.len.trunc())?;
        let message = Untrusted(&String::from_utf8_lossy(&message));
        let level = match r.level {
            LogLevel::Error => log::Level::Error,
            LogLevel::Warn => log::Level::Warn,
            LogLevel::Info => log::Level::Info,
            LogLevel::Debug => log::Level::Debug,
            LogLevel::Trace => log::Level::Trace,
        };
        log::log!(target: "runner", level, "runner: {message}");
        Ok(())
    }

    fn deliver(reply_slot: u64, request: &[u8]) -> Result<(), Status> {
        copy_to_user(layout::MESSAGE_WINDOW.start, request)?;
        let message = Message {
            len: request.len() as u64,
        };
        copy_to_user(reply_slot, message.as_bytes())
    }

    /// The reply, once its framing is checked.
    fn complete(&self, reply: Message) -> Result<Vec<u8>, Status> {
        if reply.len > self.profile.message_limit() {
            return Err(Status::InvalidArgument);
        }
        let bytes = copy_from_user(layout::MESSAGE_WINDOW.start, reply.len.trunc())?;
        Envelope::parse(&bytes).map_err(|_| Status::InvalidArgument)?;
        Ok(bytes.into_vec())
    }

    fn deliver_exception(
        &self,
        thread: &Thread,
        ctx: &mut PtRegs,
        info: &ExceptionInfo,
        flags: UpcallFlags,
    ) -> ContinueOperation {
        log::debug!(
            "user exception {} error {:#x} at {:#x} address {:#x}",
            info.exception.0,
            info.error_code,
            ctx.rip,
            info.cr2
        );
        let fault_address = if info.exception == Exception::PAGE_FAULT {
            info.cr2 as u64
        } else {
            0
        };
        self.upcall(
            thread,
            ctx,
            UpcallKind::Exception,
            flags,
            u64::from(info.exception.0),
            u64::from(info.error_code),
            fault_address,
        )
    }

    /// Kills the process without an upcall entry, on a nested upcall, or if
    /// the frame cannot be written. On `thread`'s upcall stack.
    #[expect(
        clippy::too_many_arguments,
        reason = "an upcall frame's fields, and where it goes"
    )]
    fn upcall(
        &self,
        thread: &Thread,
        ctx: &mut PtRegs,
        kind: UpcallKind,
        flags: UpcallFlags,
        vector: u64,
        error_code: u64,
        fault_address: u64,
    ) -> ContinueOperation {
        let Some(entry) = self.upcall_entry() else {
            // An interrupt before the process registered an entry (or with
            // none registered at all) is not a protocol violation.
            return if kind == UpcallKind::Interrupt {
                self.rearm_timer(thread);
                ContinueOperation::Resume
            } else {
                self.kill_and_stop(match kind {
                    UpcallKind::Exception => "unhandled exception",
                    UpcallKind::Syscall => "syscall outside the gate without an upcall entry",
                    UpcallKind::Interrupt => unreachable!("handled above"),
                })
            };
        };
        let stack = thread.upcall_stack;
        if stack.contains(ctx.rsp as u64) {
            return self.kill_and_stop("upcall during upcall delivery");
        }
        let frame = UpcallFrame::new(
            kind,
            flags,
            registers(ctx),
            vector,
            error_code,
            fault_address,
        );
        let frame_addr = (stack.end() - size_of::<UpcallFrame>() as u64) & !0xf;
        if copy_to_user(frame_addr, frame.as_bytes()).is_err() {
            return self.kill_and_stop("cannot write the upcall frame");
        }
        ctx.rip = entry.trunc();
        ctx.rsp = frame_addr.trunc();
        ctx.rdi = frame_addr.trunc();
        self.rearm_timer(thread);
        ContinueOperation::Resume
    }
}

/// When to interrupt the process: at once if the broker published
/// notifications it has not been interrupted for (`notified`), else at its
/// own `armed` deadline, or the broker's next timer's, whose readiness it
/// should see without a kernel call.
fn timer_deadline(
    notified: bool,
    armed: Option<Instant>,
    broker_timer: Option<Instant>,
) -> Option<Instant> {
    /// Already passed.
    const NOW: Instant = Instant::from_nanos(0);
    if notified {
        return Some(NOW);
    }
    match (armed, broker_timer) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// What [`Inner::on_interrupt`] does, given the deadline it would deliver at.
#[derive(Debug, PartialEq, Eq)]
enum InterruptAction {
    /// No deadline is armed: another interrupt (e.g., a device's, with
    /// nothing published), or a spurious or left-over timer fire.
    Ignore,
    /// Before the deadline: another interrupt, or the timer fired early
    /// (e.g., a one-shot count capped short of it). Arm it again.
    Rearm,
    /// Due, but the runner is still taking an earlier upcall, which a nested
    /// one would overwrite: fire again shortly. The deadline stays (past), so
    /// a re-arm in the meantime (a kernel call from the upcall stack) is taken
    /// at once and retries again; runners rarely make one there.
    Retry,
    /// Due: deliver [`UpcallKind::Interrupt`].
    Deliver,
}

impl InterruptAction {
    /// Ample for the runner to leave the upcall stack, without spinning on
    /// retries.
    const UPCALL_STACK_RETRY: Duration = Duration::from_micros(100);

    /// `deadline` is the armed one, if any.
    fn decide(deadline: Option<Instant>, now: Instant, on_upcall_stack: bool) -> Self {
        match deadline {
            None => Self::Ignore,
            Some(deadline) if now < deadline => Self::Rearm,
            Some(_) if on_upcall_stack => Self::Retry,
            Some(_) => Self::Deliver,
        }
    }

    /// When [`Self::Retry`] fires again: shortly, or at the slice end if
    /// earlier, and with `every_deadline`, at the broker's or the process's
    /// deadline (one still to come) if earlier still; `None` to preempt, once
    /// the slice end or the broker's deadline is due.
    fn retry_at(
        slice_end: Option<Instant>,
        broker: Option<Instant>,
        process: Option<Instant>,
        now: Instant,
        every_deadline: bool,
    ) -> Option<Instant> {
        let due = |deadline: Option<Instant>| deadline.is_some_and(|deadline| now >= deadline);
        if due(slice_end) || due(broker) {
            return None;
        }
        let retry = now.saturating_add(Self::UPCALL_STACK_RETRY);
        let mut at = slice_end.map_or(retry, |slice_end| slice_end.min(retry));
        if every_deadline {
            let process = process.filter(|&deadline| deadline > now);
            at = [broker, process]
                .into_iter()
                .flatten()
                .fold(at, Instant::min);
        }
        Some(at)
    }
}

/// Escapes control characters so a process cannot forge or garble log lines.
struct Untrusted<'a>(&'a str);

impl core::fmt::Display for Untrusted<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use core::fmt::Write as _;
        for c in self.0.chars() {
            if c.is_control() {
                write!(f, "{}", c.escape_default())?;
            } else {
                f.write_char(c)?;
            }
        }
        Ok(())
    }
}

/// `request` fixes the reply type.
fn respond<C: KernelCall>(_request: &C, slot: u64, result: Result<C::Reply, Status>) -> Flow {
    Flow::Return(result.and_then(|value| copy_to_user(slot, value.as_bytes())))
}

impl Inner {
    /// Whether the `syscall` that left the thread at `ctx` is a kernel call:
    /// the runner's gate's.
    fn is_kernel_call(&self, ctx: &PtRegs) -> bool {
        let syscall_at = (ctx.rip as u64).wrapping_sub(2);
        self.gate.start <= syscall_at && ctx.rip as u64 <= self.gate.end
    }

    /// A `syscall` of `thread`: a kernel call from the runner's gate, or a
    /// guest's, which is reflected.
    fn on_syscall(&self, thread: &Thread, ctx: &mut PtRegs) -> ContinueOperation {
        self.entries.set(self.entries.get() + 1);
        if !self.is_kernel_call(ctx) {
            // A guest syscall: reflect it.
            self.reflected.set(self.reflected.get() + 1);
            return self.upcall(thread, ctx, UpcallKind::Syscall, UpcallFlags::NONE, 0, 0, 0);
        }
        match self.dispatch(thread, ctx) {
            Flow::Return(result) => {
                if let Err(status) = result {
                    log::debug!("kernel call {:#x} failed: {status:?}", ctx.orig_rax);
                }
                ctx.rax = Status::to_raw(result).trunc();
                // A wake the call made may have marked this CPU to reschedule.
                self.take_notified(thread);
                self.rearm_timer(thread);
                ContinueOperation::Resume
            }
            Flow::Stop => ContinueOperation::Terminate,
        }
    }

    /// A user-mode exception of `thread`: demand paging, or an upcall.
    fn on_exception(
        &self,
        thread: &Thread,
        ctx: &mut PtRegs,
        info: &ExceptionInfo,
    ) -> ContinueOperation {
        self.entries.set(self.entries.get() + 1);
        let mut flags = UpcallFlags::NONE;
        if info.exception == Exception::PAGE_FAULT {
            match self
                .mappings
                .demand_page(info.cr2, u64::from(info.error_code))
            {
                Paged::Resolved => {
                    self.rearm_timer(thread);
                    return ContinueOperation::Resume;
                }
                Paged::BusError => flags = UpcallFlags::BUS_ERROR,
                Paged::Unresolved => {}
            }
        }
        self.deliver_exception(thread, ctx, info, flags)
    }

    /// An interrupt (e.g., the timer's, or a device's) stopped `thread`. Past its
    /// slice end or the broker's deadline, or once another may be due to run (see
    /// `sched`), preempts it; what is due is delivered
    /// once it resumes. Otherwise delivers
    /// [`UpcallKind::Interrupt`] (quietly ignored before [`CallId::Ready`],
    /// like any upcall with no entry registered yet) if that published a
    /// notification, the thread was kicked ([`CallId::InterruptThread`]), or
    /// once the armed deadline has passed. Otherwise resumes:
    /// - with no deadline armed, there is nothing to deliver;
    /// - before the deadline, this re-arms it (e.g., the timer fired early,
    ///   as a one-shot count capped short of it);
    /// - on the upcall stack, the runner is still taking an earlier upcall
    ///   (which a nested one would overwrite), so this retries shortly.
    fn on_interrupt(&self, thread: &Thread, ctx: &mut PtRegs) -> ContinueOperation {
        self.poll_events();
        if self.association().is_some_and(Association::take_published) {
            self.notified.set(true);
        }
        // Another may be due to run (see `sched`).
        self.take_notified(thread);
        // One sample, before the time it is compared with.
        let broker = self.broker_deadline(thread);
        let now = self.platform.now();
        let due = |deadline: Option<Instant>| deadline.is_some_and(|deadline| now >= deadline);
        if due(thread.slice_end.get()) || due(broker) {
            thread.suspended.set(Suspended::Preempted);
            return ContinueOperation::Terminate;
        }
        let on_upcall_stack = thread.upcall_stack.contains(ctx.rsp as u64);
        let deadline = timer_deadline(
            self.notified.get() || thread.kicked.get(),
            self.armed_deadline.get(),
            broker,
        );
        match InterruptAction::decide(deadline, now, on_upcall_stack) {
            // The slice end, if any, may still be armed.
            InterruptAction::Ignore | InterruptAction::Rearm => {
                self.rearm_timer(thread);
                ContinueOperation::Resume
            }
            InterruptAction::Retry => {
                // Takes the pending interrupts (e.g., the last retry's
                // timer). Otherwise, if handling outlasts a retry,
                // the thread never runs. The retry polls for them.
                cpu::relax();
                self.retry_upcall(thread, broker, now)
            }
            // Kept until there is an upcall entry to deliver it to.
            InterruptAction::Deliver if self.upcall_entry().is_none() => {
                self.arm_timer(thread, None);
                ContinueOperation::Resume
            }
            InterruptAction::Deliver => {
                // For the other threads too.
                self.expire_deadline();
                // The upcall is for everything published so far.
                self.notified.set(false);
                thread.kicked.set(false);
                self.upcall(
                    thread,
                    ctx,
                    UpcallKind::Interrupt,
                    UpcallFlags::NONE,
                    0,
                    0,
                    0,
                )
            }
        }
    }

    /// Retries [`UpcallKind::Interrupt`] shortly, the runner being on its
    /// upcall stack: only the upcall waits ([`InterruptAction::retry_at`]).
    /// `broker` and `now` are the interrupt's samples, taken again after a
    /// poll if passed deadlines are left to software.
    fn retry_upcall(
        &self,
        thread: &Thread,
        mut broker: Option<Instant>,
        mut now: Instant,
    ) -> ContinueOperation {
        let every = self.timer.may_leave_passed_to_software();
        if every {
            // What the relax took (e.g., a device's interrupt), at once.
            self.poll_events();
            self.take_notified(thread);
            broker = self.broker_deadline(thread);
            now = self.platform.now();
            // The other threads' wakes do not wait for this one's upcall.
            self.expire_deadline();
        }
        let slice_end = thread.slice_end.get();
        let process = self.armed_deadline.get();
        let Some(at) = InterruptAction::retry_at(slice_end, broker, process, now, every) else {
            thread.suspended.set(Suspended::Preempted);
            return ContinueOperation::Terminate;
        };
        self.arm_timer(thread, Some(at));
        ContinueOperation::Resume
    }
}

#[cfg(debug_assertions)]
impl Inner {
    /// The kind of `entry`, which left the thread at `ctx`.
    fn entry_kind(&self, ctx: &PtRegs, entry: Entry) -> EntryKind {
        match entry {
            Entry::Syscall if self.is_kernel_call(ctx) => EntryKind::KernelCall,
            Entry::Syscall => EntryKind::Reflected,
            Entry::Exception { exception, .. } if exception == Exception::PAGE_FAULT => {
                EntryKind::PageFault
            }
            Entry::Exception { .. } => EntryKind::Exception,
            Entry::Interrupt => EntryKind::Interrupt,
        }
    }

    /// Whether `thread`'s `entry`, which left it at `ctx`, gives up on the
    /// claim (see [`ProcessConfig::give_up_once`]).
    fn gives_up(&self, thread: &Thread, ctx: &PtRegs, entry: Entry) -> bool {
        let give_up = &self.give_ups[self.entry_kind(ctx, entry) as usize];
        let armed = give_up.get() == GiveUp::Armed;
        if armed {
            give_up.set(GiveUp::GaveUp(thread.id, 0));
        }
        armed
    }

    /// `thread` handles an entry (see `Running::handle`): if one of its gave
    /// up, that one, as the thread stays parked until it replays it.
    fn handling(&self, thread: &Thread) {
        for give_up in &self.give_ups {
            if let GiveUp::GaveUp(id, handled) = give_up.get()
                && id == thread.id
            {
                give_up.set(GiveUp::GaveUp(id, handled + 1));
            }
        }
    }

    /// `thread` replayed an entry of `kind` (see `Running::resume_suspended`):
    /// if its entry of that kind gave up, that one, whose handling then stops
    /// counting.
    fn replayed(&self, thread: &Thread, kind: EntryKind) {
        let give_up = &self.give_ups[kind as usize];
        if let GiveUp::GaveUp(id, handled) = give_up.get()
            && id == thread.id
        {
            give_up.set(GiveUp::Replayed(handled));
        }
    }
}

/// A thread of a process, as the platform runs it on a CPU (see `sched`): in
/// ring 3 without the process's claim, which each kernel entry takes
/// ([`Self::entry`]) and releases as the thread resumes. A run that ends
/// without the claim ([`Unclaimed`]) has its CPU park the thread rather than
/// wait for the claim.
pub(crate) struct Running<'a, 't> {
    process: &'a Arc<Owned>,
    thread: &'t Thread,
    /// How the run ends, if it ends now: under the scheduler's claim until the
    /// first entry takes it; else as the entry that ended it recorded, or
    /// `None` between entries, when only the platform can end it (see
    /// [`Self::end`]).
    ending: Cell<Option<Ended<'a>>>,
}

/// How a thread's run ended (see [`Running::end`]).
pub(crate) enum Ended<'a> {
    /// Under the process's claim, which its last entry kept.
    Claimed(Claim<'a>),
    /// Without it: the CPU parks the thread.
    Unclaimed(Unclaimed),
}

/// Why a thread's run ended without its process's claim, for the claim's next
/// holder to act on (see `sched`).
#[derive(Clone, Copy, Debug)]
pub(crate) enum Unclaimed {
    /// This entry gave up on the claim (see [`Running::entry`]), to replay
    /// once the thread resumes.
    GaveUp(Entry),
    /// The platform cannot return to the thread's context (see
    /// [`RunEnd::InvalidContext`]): at a `syscall`, which it then does not
    /// pass to the shim, or as an entry resumed the thread. That ends the
    /// process.
    InvalidContext,
}

impl<'a, 't> Running<'a, 't> {
    /// A run of `thread`, which starts under `claim`.
    pub(crate) fn new(claim: Claim<'a>, thread: &'t Thread) -> Self {
        Self {
            process: claim.process(),
            thread,
            ending: Cell::new(Some(Ended::Claimed(claim))),
        }
    }

    /// How the run ended, given how the platform ended it (`run_end`): an
    /// entry that ends the run records how, and otherwise releases the claim
    /// as it resumes the thread, which the platform may then fail to do.
    pub(crate) fn end(self, run_end: RunEnd) -> Ended<'a> {
        match (self.ending.into_inner(), run_end) {
            (Some(ended), RunEnd::Terminated) => ended,
            (None, RunEnd::InvalidContext) => Ended::Unclaimed(Unclaimed::InvalidContext),
            (Some(_), RunEnd::InvalidContext) | (None, RunEnd::Terminated) => {
                unreachable!("an entry records how it ends the run, and resumes otherwise")
            }
        }
    }

    /// The claim the run starts under.
    fn start(&self) -> Claim<'a> {
        match self.ending.take() {
            Some(Ended::Claimed(claim)) => claim,
            _ => unreachable!("the scheduler hands its claim to the run"),
        }
    }

    /// Ends an entry: the thread resumes ring 3 without the claim, or the run
    /// ends, keeping it for the scheduler.
    fn leave(&self, claim: Claim<'a>, op: ContinueOperation) -> ContinueOperation {
        // For other CPUs' readings (see `usage`).
        self.thread
            .usage
            .confirm(usage::Sample::now(claim.platform));
        if op == ContinueOperation::Terminate {
            self.ending.set(Some(Ended::Claimed(claim)));
        }
        op
    }

    /// Once an entry ended with `op`: if the thread's timer would fire as it
    /// resumes ring 3 ([`Thread::timer_due`]), takes that interrupt's entry at
    /// once, with `ctx` as the platform would save it.
    fn take_due_timer(&self, ctx: &mut PtRegs, mut op: ContinueOperation) -> ContinueOperation {
        while self.thread.timer_due.take()
            && op == ContinueOperation::Resume
            && ctx.sanitize_for_user_return()
        {
            // An interrupt's entry saves no error code.
            ctx.orig_rax = 0;
            // Takes the interrupts already pending, as ring 3's resume would
            // first (e.g., a device's, which the entry's poll must see).
            cpu::relax();
            op = self.entry(ctx, Entry::Interrupt);
        }
        op
    }

    /// An entry from ring 3, under the claim, unless another CPU holds it past
    /// a brief spin ([`Owned::claim_briefly`]): then the run ends without it,
    /// to replay the entry once the thread resumes. The run also ends if the
    /// process stopped meanwhile (e.g., another thread ended it).
    fn entry(&self, ctx: &mut PtRegs, entry: Entry) -> ContinueOperation {
        let give_up = || {
            self.ending
                .set(Some(Ended::Unclaimed(Unclaimed::GaveUp(entry))));
            ContinueOperation::Terminate
        };
        let Some(claim) = self.process.claim_briefly() else {
            return give_up();
        };
        if claim.is_stopped() {
            return self.leave(claim, ContinueOperation::Terminate);
        }
        // Debug builds: also, as if the spin failed, if a test has it give up
        // (see `ProcessConfig::give_up_once`).
        #[cfg(debug_assertions)]
        if claim.gives_up(self.thread, ctx, entry) {
            drop(claim);
            return give_up();
        }
        let op = self.handle(&claim, ctx, entry);
        self.leave(claim, op)
    }

    /// Handles `entry`, which the thread made at `ctx`.
    fn handle(&self, inner: &Inner, ctx: &mut PtRegs, entry: Entry) -> ContinueOperation {
        #[cfg(debug_assertions)]
        inner.handling(self.thread);
        let thread = self.thread;
        match entry {
            Entry::Syscall => inner.on_syscall(thread, ctx),
            Entry::Exception {
                exception,
                error_code,
                cr2,
            } => {
                let info = ExceptionInfo {
                    exception,
                    error_code,
                    cr2,
                    kernel_mode: false,
                    bus_error: false,
                };
                inner.on_exception(thread, ctx, &info)
            }
            Entry::Interrupt => inner.on_interrupt(thread, ctx),
        }
    }

    /// Resumes the thread where it was suspended, or delivers its request.
    fn resume_suspended(&self, inner: &Inner, ctx: &mut PtRegs) -> ContinueOperation {
        let thread = self.thread;
        // Debug builds: a thread whose entry gave up (see
        // `ProcessConfig::give_up_once`) resumes by replaying it, or else a
        // later replay of that kind would take its place. Not if the process
        // stopped, which drops replays: e.g., killed as a step polled the
        // threads, after it found this one runnable.
        #[cfg(debug_assertions)]
        assert!(
            inner.is_stopped()
                || matches!(thread.suspended.get(), Suspended::Replay(_))
                || !inner.give_ups.iter().any(|give_up| {
                    matches!(give_up.get(), GiveUp::GaveUp(id, _) if id == thread.id)
                }),
            "thread {} resumed without replaying its entry that gave up",
            thread.id
        );
        match thread.suspended.replace(Suspended::No) {
            Suspended::No => {}
            Suspended::Waiting(_) | Suspended::Futex(_) | Suspended::InBroker(_) => {
                return inner.kill_and_stop("resumed while waiting");
            }
            Suspended::Forking { .. } => return inner.kill_and_stop("resumed while forking"),
            Suspended::Preempted => return inner.resume(thread),
            Suspended::Handshaken { slot } => return inner.resume_handshaken(thread, ctx, slot),
            Suspended::Woken(result) => return inner.resume_call(thread, ctx, result),
            Suspended::Cloned { slot, thread: id } => {
                return inner.resume_cloned(thread, ctx, slot, id);
            }
            Suspended::Replay(entry) => {
                // As the entry left the thread: `handle` may move `rip`.
                #[cfg(debug_assertions)]
                let kind = inner.entry_kind(ctx, entry);
                let op = self.handle(inner, ctx, entry);
                #[cfg(debug_assertions)]
                inner.replayed(thread, kind);
                return op;
            }
        }
        let (waiter, request) = match &mut *inner.state.borrow_mut() {
            State::Delivering { waiter, request } => (*waiter, core::mem::take(request)),
            _ => return ContinueOperation::Terminate,
        };
        if Inner::deliver(waiter.reply_slot, &request).is_err() {
            return inner.kill_and_stop("cannot deliver the request");
        }
        *inner.state.borrow_mut() = State::Serving {
            upcall_entry: waiter.upcall_entry,
        };
        ctx.rax = Status::to_raw(Ok(())).trunc();
        inner.rearm_timer(thread);
        ContinueOperation::Resume
    }
}

impl EnterShim for Running<'_, '_> {
    type ExecutionContext = PtRegs;

    /// The main thread's start.
    fn init(&self, ctx: &mut PtRegs) -> ContinueOperation {
        let claim = self.start();
        *ctx = PtRegs {
            rip: claim.entry.trunc(),
            rsp: layout::STACK.end().trunc(),
            rdi: layout::STARTUP_INFO.start.trunc(),
            ..PtRegs::default()
        };
        *claim.state.borrow_mut() = State::Starting;
        claim.rearm_timer(self.thread);
        let op = self.leave(claim, ContinueOperation::Resume);
        self.take_due_timer(ctx, op)
    }

    /// Resumes a suspended thread where it was, or delivers its request.
    fn reenter(&self, ctx: &mut PtRegs) -> ContinueOperation {
        let claim = self.start();
        let op = self.resume_suspended(&claim, ctx);
        let op = self.leave(claim, op);
        self.take_due_timer(ctx, op)
    }

    fn syscall(&self, ctx: &mut PtRegs) -> ContinueOperation {
        let op = self.entry(ctx, Entry::Syscall);
        self.take_due_timer(ctx, op)
    }

    fn exception(&self, ctx: &mut PtRegs, info: &ExceptionInfo) -> ContinueOperation {
        if info.kernel_mode {
            // Safety: the fault interrupted this CPU, which, if it holds the
            // claim (e.g., in a thread's entry, where alone the kernel
            // touches user memory: the broker's threads reach it through
            // pinned pages), holds it until the fault returns.
            let inner = unsafe { self.process.claimed() };
            return if let Some(inner) = inner
                && info.exception == Exception::PAGE_FAULT
                && inner
                    .mappings
                    .demand_page(info.cr2, u64::from(info.error_code))
                    == Paged::Resolved
            {
                ContinueOperation::Resume
            } else {
                // Recovered by the faulting access's exception-table fixup,
                // else a panic.
                ContinueOperation::Terminate
            };
        }
        let op = self.entry(
            ctx,
            Entry::Exception {
                exception: info.exception,
                error_code: info.error_code,
                cr2: info.cr2,
            },
        );
        self.take_due_timer(ctx, op)
    }

    /// See [`Inner::on_interrupt`].
    fn interrupt(&self, ctx: &mut PtRegs) -> ContinueOperation {
        let op = self.entry(ctx, Entry::Interrupt);
        self.take_due_timer(ctx, op)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupts_wait_out_early_fires_and_upcall_delivery() {
        let at = Instant::from_nanos;
        assert_eq!(
            InterruptAction::decide(None, at(100), false),
            InterruptAction::Ignore
        );
        // Early (e.g., a capped one-shot count): keep the deadline.
        assert_eq!(
            InterruptAction::decide(Some(at(200)), at(100), false),
            InterruptAction::Rearm
        );
        assert_eq!(
            InterruptAction::decide(Some(at(200)), at(100), true),
            InterruptAction::Rearm
        );
        // Due while the runner takes another upcall: retry, not kill.
        assert_eq!(
            InterruptAction::decide(Some(at(100)), at(150), true),
            InterruptAction::Retry
        );
        assert_eq!(
            InterruptAction::decide(Some(at(100)), at(100), false),
            InterruptAction::Deliver
        );
        // A retry comes shortly, capped by the slice end and, with every
        // deadline, by the broker's and the process's still to come; a due
        // slice end or broker deadline preempts.
        let retry_at = InterruptAction::retry_at;
        let retry = Some(at(150 + 100_000));
        let (slice_end, broker, process) = (Some(at(300)), Some(at(250)), Some(at(200)));
        assert_eq!(retry_at(None, broker, process, at(150), false), retry);
        assert_eq!(
            retry_at(slice_end, broker, process, at(150), false),
            slice_end
        );
        assert_eq!(retry_at(None, None, Some(at(100)), at(150), true), retry);
        assert_eq!(retry_at(slice_end, broker, process, at(150), true), process);
        for every in [false, true] {
            assert_eq!(retry_at(Some(at(150)), None, None, at(150), every), None);
            assert_eq!(retry_at(None, Some(at(100)), None, at(150), every), None);
        }
    }

    #[test]
    fn timer_deadline_is_the_earliest_and_at_once_for_notifications() {
        let at = |nanos| Some(Instant::from_nanos(nanos));
        assert_eq!(timer_deadline(false, None, None), None);
        assert_eq!(timer_deadline(false, at(300), None), at(300));
        assert_eq!(timer_deadline(false, None, at(200)), at(200));
        assert_eq!(timer_deadline(false, at(300), at(200)), at(200));
        // Published while serving a request (e.g., a timer fired as the
        // broker was entered): interrupt as soon as the process resumes.
        assert_eq!(timer_deadline(true, None, None), at(0));
        assert_eq!(timer_deadline(true, at(300), at(200)), at(0));
        assert!(matches!(
            InterruptAction::decide(
                timer_deadline(true, None, None),
                Instant::from_nanos(100),
                false
            ),
            InterruptAction::Deliver
        ));
    }

    #[test]
    fn untrusted_text_is_escaped() {
        assert_eq!(
            alloc::format!("{}", Untrusted("a\nb\x1b[31mc\u{7f}é")),
            "a\\nb\\u{1b}[31mc\\u{7f}é"
        );
    }

    #[test]
    fn managed_ranges_are_checked() {
        let page = PAGE_SIZE;
        assert!(Inner::managed(RUNNER_MANAGED_MIN, page).is_ok());
        assert_eq!(
            Inner::managed(RUNNER_MANAGED_MIN - page, page),
            Err(Status::Denied)
        );
        assert_eq!(
            Inner::managed(RUNNER_MANAGED_MAX - page, 2 * page),
            Err(Status::Denied)
        );
        assert_eq!(
            Inner::managed(RUNNER_MANAGED_MIN + 1, page),
            Err(Status::InvalidArgument)
        );
        assert_eq!(
            Inner::managed(RUNNER_MANAGED_MIN, 0),
            Err(Status::InvalidArgument)
        );
        assert_eq!(
            Inner::managed(!(page - 1), page),
            Err(Status::InvalidArgument)
        );
        assert_eq!(Inner::check_wx(Prot::ReadWriteExec), Err(Status::Denied));
        assert_eq!(Inner::check_wx(Prot::ReadExec), Ok(()));
    }
}
