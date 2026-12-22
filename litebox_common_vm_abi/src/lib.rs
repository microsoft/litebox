// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! ABI between a ring-3 LiteBox runner and the LiteBox VM kernel shim.
//! Independent of the runner's shim: the service a runner provides (e.g.
//! OP-TEE) defines only its messages, process identity, and images.
//!
//! # Calls
//!
//! `kernel_calls!` binds each [`CallId`] to one request and one reply type:
//! `#[repr(C)]`, fixed-size, no padding. Both sides decode with
//! [`zerocopy::TryFromBytes`], so invalid discriminants never reach a handler.
//!
//! x86-64 `syscall` convention:
//!
//! | register | input           | output             |
//! |----------|-----------------|--------------------|
//! | `rax`    | [`CallId`]      | 0, or a [`Status`] |
//! | `rdi`    | request address | preserved          |
//! | `rsi`    | request size    | preserved          |
//! | `rdx`    | reply address   | preserved          |
//! | `r10`    | reply size      | preserved          |
//!
//! - `rcx` and `r11` are clobbered; [`CallId::Ready`] and
//!   [`CallId::ReplyAndWait`] also reset extended state and the GS base
//!   (but for a launched process's `Ready`; see [Messages](crate#messages)).
//! - The reply is meaningful only on success; a failed call may have
//!   written part of it. [`CallId::Ready`] and [`CallId::ReplyAndWait`]
//!   write their reply when the next message is delivered, and an
//!   inaccessible reply buffer then kills the process (but a launched
//!   process's `Ready` writes it at once).
//! - Reserved fields must be zero ([`Status::InvalidArgument`]), so that they
//!   can gain a meaning later. Their type, `Reserved`, decodes only zero.
//! - Only a `syscall` in the runner's [`GATE_SECTION`] is a call; any other,
//!   the guest's or a stray one in the runner, becomes an upcall.
//! - A thread the kernel cannot return to, with `rip` or `rsp` outside
//!   [`RUNNER_MANAGED_MIN`]..[`USER_END`] (e.g., at a `syscall`), kills the
//!   process.
//!
//! # Clock
//!
//! Times in this ABI (e.g., deadlines) are instants on the kernel clock:
//! monotonic nanoseconds since an origin fixed at boot. Ring 3 reads it
//! without a call, from a counter it may read directly (on x86-64, the TSC)
//! at [`StartupInfo::clock_khz`]: `counter * 1_000_000 / clock_khz`.
//! [`Resource::CpuTime`]'s CPU times are on this clock less the time the
//! hypervisor did not run the vCPU (steal time), where the hypervisor tells
//! (e.g., KVM).
//!
//! # Upcalls
//!
//! The kernel enters [`ReadyRequest::upcall_entry`] with an [`UpcallFrame`]:
//!
//! - [`UpcallKind::Syscall`]: registers as `syscall` leaves them (`rcx` =
//!   return address, `r11` = flags), number in `orig_rax`, `rax` = `-ENOSYS`.
//! - [`UpcallKind::Exception`]: an exception the kernel could not resolve;
//!   `rip` is the faulting instruction.
//! - [`UpcallKind::Interrupt`]: `vector`, `error_code`, and `fault_address`
//!   are zero; `regs` are whatever the thread was running at the time (its
//!   own code or a further-embedded guest's), unrelated to the cause. It
//!   comes:
//!   - once the process's [`CallId::SetTimer`] deadline passes, to every
//!     thread, as each next runs;
//!   - once broker notifications are published to the process, to one
//!     thread: the running one, or the next to run;
//!   - for [`CallId::InterruptThread`], to that thread, as it next runs.
//!
//!   A thread in a [`FutexOp::Wait`] also ends it, which for notifications
//!   replaces the upcall (see [Threads](crate#threads)).
//!
//! An upcall goes to the thread it is for, on that thread's upcall stack (see
//! [Threads](crate#threads)). The runner resumes the guest itself. Without an
//! upcall entry, an upcall kills the process.
//!
//! While the thread is still on its upcall stack, another upcall would
//! overwrite the frame. An [`UpcallKind::Interrupt`] due then comes as a flag
//! instead: the kernel sets the thread's pending-interrupt byte
//! ([`ReadyRequest::pending_interrupt_addr`], [`NewThread::pending_interrupt_addr`]) to
//! 1, for the runner to check, and clear, before it next enters the guest.
//!
//! # Messages
//!
//! The runner serves requests: [`CallId::Ready`] and [`CallId::ReplyAndWait`]
//! return the next request, and `ReplyAndWait` sends the reply to the current
//! one. Both are a [`Message`]: an [`envelope`] at the start of
//! [`StartupInfo::message_window`] that wraps the service's own ABI. The
//! kernel checks a reply's framing, not its parts.
//!
//! A *launched process* is a child process, which the kernel creates when
//! another process starts one (`StartChild`, e.g., for a Linux `execve` after
//! `vfork`). It serves no requests: its broker handshake returns its startup
//! data, which says what to run (see [Broker](crate#broker)). Its
//! [`CallId::Ready`], with the same checks, registers the upcall entry and
//! returns at once with an empty message, resetting neither extended state
//! nor the GS base. From then on, the process is as if serving a request,
//! until [`CallId::Exit`]; its [`CallId::ReplyAndWait`] is
//! [`Status::Denied`]. A process clone ([`CloneKind::Process`]) is a launched
//! process that is created as if after `Ready`, with its parent's upcall
//! entry: its `Ready` is [`Status::Denied`] too.
//!
//! # Memory
//!
//! - [`RUNNER_MANAGED_MIN`]..[`RUNNER_MANAGED_MAX`]: the low user space, as
//!   for a guest on other LiteBox kernels; laid out by the runner, with exact
//!   ranges. The kernel's own record of these mappings is authoritative; the
//!   kernel never relies on the runner's. Disagreement only makes the
//!   runner's calls fail ([`Status::Exists`]) or no-op.
//! - [`RUNNER_MANAGED_MAX`]..[`USER_END`]: laid out by the kernel only
//!   ([`StartupInfo`]), including the runner image; kernel-placed objects go
//!   only here.
//!
//! Shared memory is memory whose pages every mapping shares, as Linux's
//! shmem; a process gets it as an [object](crate#objects). Pages fault in
//! lazily. A fault at or past the end is an exception with
//! [`UpcallFlags::BUS_ERROR`] (`SIGBUS`), also on pages mapped before a
//! shrink. W^X holds per mapping only, as on Linux: shared memory may be
//! mapped writable at one address and executable at another (e.g., by .NET's
//! JIT or libffi's closures). W^X mitigates exploits of the guest's programs;
//! it is no boundary (see [Trust](crate#trust)).
//!
//! # Objects
//!
//! The kernel delivers objects to a process under handles, as a host delivers
//! descriptors to a hosted runner: the broker, as it answers a request (e.g.,
//! with the shared memory of a file to map). The process holds each until
//! [`CallId::Release`], or its end; a process clone holds none. Handles are
//! never zero, nor reused. Calls name objects by handle: [`CallId::Map`] with
//! [`Sharing::Memory`] maps shared memory ([`MapRequest::object`]), with at
//! most the access it was delivered with, a ceiling for `Map` and
//! [`CallId::Protect`] ([`Status::Denied`]). A mapping holds what it maps.
//!
//! # Threads
//!
//! A process starts with one thread, its main thread, which alone serves
//! [Messages](crate#messages). While it serves a request (in a launched
//! process, after [`CallId::Ready`]), any thread can
//! [`CallId::Clone`] another, as Linux's `clone` does (`copy_thread`):
//!
//! - [`CloneKind::Thread`]: in the same process, sharing everything but its
//!   registers, FS and GS bases, extended state (a copy of the calling
//!   thread's), and upcall stack (its own, given by the runner, unlike the
//!   main thread's [`StartupInfo::upcall_stack`]).
//! - [`CloneKind::Process`]: a *process clone*, as Linux's `fork`: a process
//!   with a copy-on-write copy of the calling process's whole address space
//!   (but see [Broker](crate#broker)), sharing the pages of
//!   [`Sharing::Shared`] and [`Sharing::Memory`] mappings instead, and with its mappings, identity, upcall entry,
//!   lockdown, and ability to start child processes, and one thread, a copy
//!   of the calling one (registers, FS and GS bases, and extended state),
//!   which, as its main thread, has the main thread's upcall stack and
//!   returns from the call too. It runs nothing until the kernel adopts it
//!   (see [Broker](crate#broker)), and has no deadline, pending interrupt, or
//!   other thread; but its copy of the pending-interrupt byte may be set, for
//!   the runner to clear (see [Upcalls](crate#upcalls)).
//! - A thread runs until [`CallId::ExitThread`]; [`CallId::Exit`] ends every
//!   thread. The main thread cannot exit alone, and replies (or waits for its
//!   first request) only once it is the only thread: like `exec`, a request
//!   starts with one thread.
//! - The kernel schedules threads, preempting them as processes, and keeps
//!   the FS and GS bases per thread. A process's threads may run at once, on
//!   different CPUs.
//! - [`CallId::Futex`] is a private futex on `u32` words of the process. A
//!   wait also ends, with [`Status::Interrupted`], for what interrupts the
//!   thread (see [Upcalls](crate#upcalls)), for the runner to handle it: the
//!   process's deadline or [`CallId::InterruptThread`], whose
//!   [`UpcallKind::Interrupt`] the thread still takes once it resumes; or
//!   broker notifications it has not consumed (even if an interrupt already
//!   came for them), which the runner then receives, with no upcall for
//!   them. Besides the broker's waits, they are the runner's only way to
//!   block.
//!
//! # Lockdown
//!
//! [`CallId::Restrict`] irrevocably narrows the allowed calls and page
//! permissions. A violation kills the process. [`CallId::Exit`] and
//! [`CallId::ExitThread`] are always allowed. A process clone inherits its
//! parent's lockdown, but may make its one [`CallId::BrokerHandshake`]
//! regardless (see [Broker](crate#broker)).
//!
//! # Trust
//!
//! The runner is untrusted: the guest shares its address space and can make
//! any call. Every call is scoped to the calling process, whose
//! [`StartupInfo::identity`] is fixed at process creation; a process clone has
//! its parent's. Key derivation uses the broker's program scope, not this
//! identity. An object grants only the access it was delivered with, and only
//! to the process it was delivered to.
//!
//! # Broker
//!
//! Active traffic uses the userland broker's shared-memory transport:
//!
//! - [`CallId::BrokerHandshake`] negotiates the association and activates the
//!   control ring (`litebox_broker_transport::control_ring`) at the start of
//!   [`StartupInfo::broker_control_ring`] and the shared buffers in
//!   [`StartupInfo::broker_shared_memory`]. A launched process's handshake
//!   also writes its startup data into the shared buffers, which its reply
//!   locates.
//! - A process clone ([`CloneKind::Process`]) starts with its control ring
//!   zeroed and fresh shared buffers. The kernel adopts it as the runner of a
//!   child that its parent starts with an existing runner
//!   (`StartChildWithExistingRunner`), which [`encode_clone_descriptor`]
//!   describes. The kernel then makes the clone's handshake, as a launched
//!   process's, with the request runners make (for the current
//!   `litebox_broker_protocol` version), as the clone runs. The clone's
//!   [`CallId::BrokerHandshake`] returns its response, with the startup data
//!   passed along, if its request is that one, else
//!   [`Status::InvalidArgument`]; either way, it is the clone's one attempt.
//! - The runner publishes requests and consumes responses as the userland
//!   transport does, with [`CallId::Futex`] in place of the host's futex, on
//!   the waitable words of `litebox_broker_transport`'s multi-lane
//!   `ControlRingLayout`. Lane zero is always served. The runner publishes
//!   increased demand and wakes the demand counter before using a new lane.
//!   On the ring words:
//!   - [`FutexOp::Wake`] wakes the lane's worker first if it waits there, then up to
//!     the rest of `count` of the process's threads; `woken` counts both. On
//!     the notifications' consumer wake counter, it publishes what a full ring
//!     held back and wakes nobody. A nonzero Wake on the demand counter also
//!     starts workers for newly demanded lanes, not counted as woken; it is
//!     [`Status::NoMemory`] if the kernel lacks memory for one, whose lane is
//!     then never served: the runner keeps to the lanes it demanded before.
//!   - [`FutexOp::Wait`] returns at a Wake, once the word differs from
//!     `expected`, or at its deadline; it is not interrupted
//!     ([`Status::Interrupted`]). Without a deadline, on a word other than the
//!     notifications' producer wake counter, the Wait of a process's only live
//!     thread is [`Status::Stalled`] once all workers wait on the ring.
//!   - A wake counter that moves four times in a row without a new request or
//!     room for a response fails the association.
//! - The ring's notification direction carries readiness of broker objects
//!   (e.g., standard input) from the kernel, published as it changes; the
//!   runner consumes them and waits for them on the direction's producer
//!   wake counter.
//! - The kernel pins the control ring and the shared buffers, and accesses
//!   them through its own mapping. The shared buffers stay lazily populated
//!   and are touched only while executing a request that names them, or by a
//!   launched process's handshake.
//! - If a response ring is full, the kernel holds one response and consumes
//!   no further request on that lane.
//! - A malformed ring or request kills the process. Before the handshake, a
//!   futex operation on the control ring is [`Status::Denied`]; one on a word
//!   that is not waitable, [`Status::InvalidArgument`].

#![no_std]

extern crate alloc;

pub mod envelope;
pub mod program;

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, TryFromBytes};

/// Current kernel ABI version.
///
/// The ABI is currently unstable, so this stays at 0 and is not bumped on
/// breaking changes (to this crate or to the broker's control-ring layout);
/// the kernel and runner must be built from the same source revision. Bumping
/// starts at 1 once the ABI is stabilized.
pub const ABI_VERSION: u32 = 0;

/// The section holding the runner's only `syscall` instruction.
pub const GATE_SECTION: &str = ".kabi_gate";

/// Start of the runner-managed area (see [Memory](crate#memory)); lower
/// pages are guards.
pub const RUNNER_MANAGED_MIN: u64 = 0x1_0000;

/// Exclusive end of the runner-managed area.
pub const RUNNER_MANAGED_MAX: u64 = 0x7F00_0000_0000;

/// Exclusive end of the user address space; the last user page is a guard.
pub const USER_END: u64 = 0x7FFF_FFFF_F000;

/// The ranges of [`MapRequest`], [`UnmapRequest`], [`ProtectRequest`], and
/// [`StartupInfo`] are multiples of this.
pub const PAGE_SIZE: u64 = 4096;

/// Largest [`LogRequest::message`].
pub const MAX_LOG_LEN: u64 = 4096;

/// Length of [`StartupInfo::identity`].
pub const IDENTITY_LEN: usize = 32;

/// Length of [`StartupInfo::images`].
pub const MAX_IMAGES: usize = 4;

/// The main thread's [`CloneReply::thread`].
pub const MAIN_THREAD: u64 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(u32)]
/// Why a call failed; a successful call returns 0.
pub enum Status {
    UnknownCall = 1,
    /// The request or reply size does not match the [`CallId`].
    BadSize = 2,
    /// Undecodable, or violates a documented constraint.
    InvalidArgument = 3,
    /// A request, reply, or referenced buffer is inaccessible.
    Fault = 4,
    NoMemory = 5,
    /// Overlaps a mapping under [`Placement::NoReplace`].
    Exists = 6,
    /// Not permitted in the process's current state.
    Denied = 7,
    Unsupported = 8,
    /// A deadline passed.
    TimedOut = 9,
    /// A wait that nothing could end.
    Stalled = 10,
    /// A wait ended for what an [`UpcallKind::Interrupt`] would deliver.
    Interrupted = 11,
}

impl Status {
    /// `rax` after a call.
    pub const fn to_raw(result: Result<(), Self>) -> u64 {
        match result {
            Ok(()) => 0,
            Err(status) => status as u64,
        }
    }

    /// `None` for a value the ABI does not define.
    pub fn from_raw(raw: u64) -> Option<Result<(), Self>> {
        if raw == 0 {
            return Some(Ok(()));
        }
        let raw = u32::try_from(raw).ok()?;
        Self::try_read_from_bytes(raw.as_bytes()).ok().map(Err)
    }
}

/// The variant's name.
impl core::fmt::Display for Status {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl core::error::Error for Status {}

/// The runner descriptor of the process clone `clone` (see
/// [`CloneKind::Process`]), with which its parent starts a child with an
/// existing runner (`StartChildWithExistingRunner`): its ID, 8 bytes
/// little-endian.
pub const fn encode_clone_descriptor(clone: u64) -> [u8; 8] {
    clone.to_le_bytes()
}

/// The clone ID of an [`encode_clone_descriptor`]; `None` for any other
/// length, or zero, which no clone has.
pub fn decode_clone_descriptor(descriptor: &[u8]) -> Option<u64> {
    let clone = u64::from_le_bytes(descriptor.try_into().ok()?);
    (clone != 0).then_some(clone)
}

/// A reserved field: zero on the wire, and decoding rejects anything else.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout,
)]
#[repr(u32)]
pub enum Reserved {
    #[default]
    Zero = 0,
}

mod sealed {
    pub trait Sealed {}
}

/// A request type and its reply, as bound by `kernel_calls!`. Sealed.
pub trait KernelCall:
    sealed::Sealed + IntoBytes + TryFromBytes + KnownLayout + Immutable + Sized
{
    const ID: CallId;
    type Reply: IntoBytes + FromBytes + KnownLayout + Immutable + Sized;
}

macro_rules! kernel_calls {
    ($( $(#[$meta:meta])* $id:literal => $name:ident($request:ty) -> $reply:ty; )*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u32)]
        pub enum CallId {
            $( $(#[$meta])* $name = $id, )*
        }

        impl CallSet {
            pub const ALL: Self = Self(0 $( | 1 << $id )*);
        }

        impl CallId {
            pub fn from_raw(raw: u64) -> Option<Self> {
                match raw {
                    $( $id => Some(Self::$name), )*
                    _ => None,
                }
            }

            pub const fn request_size(self) -> usize {
                match self {
                    $( Self::$name => size_of::<$request>(), )*
                }
            }

            pub const fn reply_size(self) -> usize {
                match self {
                    $( Self::$name => size_of::<$reply>(), )*
                }
            }
        }

        /// Largest [`CallId::request_size`].
        pub const MAX_REQUEST_SIZE: usize = {
            let mut max = 0;
            $( if size_of::<$request>() > max { max = size_of::<$request>(); } )*
            max
        };

        const _: () = {
            $( assert!(CallId::$name.request_size() <= MAX_REQUEST_SIZE); )*
        };

        #[derive(Debug)]
        pub enum Request {
            $( $(#[$meta])* $name($request), )*
        }

        impl Request {
            /// # Errors
            ///
            /// [`Status::BadSize`] if the length is wrong and
            /// [`Status::InvalidArgument`] if the bytes are not a valid value,
            /// including a nonzero reserved field.
            pub fn decode(id: CallId, bytes: &[u8]) -> Result<Self, Status> {
                if bytes.len() != id.request_size() {
                    return Err(Status::BadSize);
                }
                match id {
                    $( CallId::$name => <$request>::try_read_from_bytes(bytes)
                        .map(Self::$name)
                        .map_err(|_| Status::InvalidArgument), )*
                }
            }
        }

        $(
            impl sealed::Sealed for $request {}
            impl KernelCall for $request {
                const ID: CallId = CallId::$name;
                type Reply = $reply;
            }
        )*
    };
}

kernel_calls! {
    /// Waits for the first request. Allowed once, at startup; `abi_version`
    /// must equal [`ABI_VERSION`]. In a launched process, returns at once
    /// with an empty message (see [Messages](crate#messages)).
    1 => Ready(ReadyRequest) -> Message;
    /// Replies to the request being served and waits for the next. Allowed
    /// only while serving a request, and never in a launched process (see
    /// [Messages](crate#messages)).
    2 => ReplyAndWait(Message) -> Message;
    /// Zeroed anonymous pages, or shared memory ([`Sharing::Memory`]).
    /// Writable and executable together is [`Status::Denied`].
    3 => Map(MapRequest) -> MapReply;
    /// Unmapped pages in the range are ignored.
    4 => Unmap(UnmapRequest) -> ();
    /// Unmapped pages in the range are ignored. Writable and executable
    /// together is [`Status::Denied`], as is access beyond shared memory's
    /// grant.
    5 => Protect(ProtectRequest) -> ();
    /// `litebox_broker_protocol` wire frames. One attempt, successful or not;
    /// later ones are [`Status::Denied`]. See [Broker](crate#broker).
    6 => BrokerHandshake(BrokerHandshakeFrame) -> WireFrame;
    /// A private futex (see [`FutexOp`]), as Linux's `futex`: for
    /// [Threads](crate#threads), and, on the control ring, the
    /// [Broker](crate#broker)'s.
    7 => Futex(FutexRequest) -> FutexReply;
    9 => Log(LogRequest) -> ();
    /// Does not return.
    10 => Exit(ExitRequest) -> ();
    /// See [Lockdown](crate#lockdown).
    11 => Restrict(RestrictRequest) -> ();
    /// Sets the process's one-shot timer: once `deadline` (an instant)
    /// passes, every thread of the process takes [`UpcallKind::Interrupt`]
    /// as it next runs, a thread in a [`FutexOp::Wait`] ending it first (see
    /// [Upcalls](crate#upcalls)); zero cancels. One timer per process; a
    /// later call replaces the earlier one. The kernel may deliver it late,
    /// e.g. while running kernel code on the process's behalf, but not
    /// early.
    12 => SetTimer(SetTimerRequest) -> ();
    /// Creates a thread, or a process clone (see [`CloneKind`]). Allowed only
    /// while serving a request (in a launched process, after `Ready`; see
    /// [Threads](crate#threads)); [`Status::NoMemory`] at the kernel's thread
    /// limit.
    13 => Clone(CloneRequest) -> CloneReply;
    /// Ends the calling thread; does not return. [`Status::Denied`] for the
    /// main thread.
    14 => ExitThread(ExitThreadRequest) -> ();
    /// Has `thread` (possibly the caller) take an [`UpcallKind::Interrupt`]
    /// once it next runs, also if this ends its [`FutexOp::Wait`] (with
    /// [`Status::Interrupted`]); as `tgkill` does. [`Status::InvalidArgument`]
    /// for a thread that does not exist (e.g., exited).
    15 => InterruptThread(InterruptThreadRequest) -> ();
    /// As Linux's `getrusage`, one [`Resource`] at a time.
    16 => ResourceUsage(ResourceUsageRequest) -> ResourceUsage;
    /// Releases a handle to an [object](crate#objects), as `close` does a
    /// descriptor; mappings of the object keep it. [`Status::InvalidArgument`]
    /// for a handle the process does not hold.
    17 => Release(ReleaseRequest) -> ();
}

/// One bit per [`CallId`] value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(transparent)]
pub struct CallSet(u64);

impl CallSet {
    pub const EMPTY: Self = Self(0);

    /// `None` for unknown bits.
    pub const fn from_bits(bits: u64) -> Option<Self> {
        if bits & !Self::ALL.0 == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    pub const fn bits(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn with(self, id: CallId) -> Self {
        Self(self.0 | 1 << id as u32)
    }

    #[must_use]
    pub const fn without(self, id: CallId) -> Self {
        Self(self.0 & !(1 << id as u32))
    }

    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn contains(self, id: CallId) -> bool {
        self.0 & 1 << id as u32 != 0
    }
}

/// One bit per [`Prot`] value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(transparent)]
pub struct ProtSet(u32);

impl ProtSet {
    pub const EMPTY: Self = Self(0);
    pub const NO_EXEC: Self = Self::EMPTY
        .with(Prot::None)
        .with(Prot::Read)
        .with(Prot::Write)
        .with(Prot::ReadWrite);
    pub const ALL: Self = Self::NO_EXEC
        .with(Prot::Exec)
        .with(Prot::ReadExec)
        .with(Prot::WriteExec)
        .with(Prot::ReadWriteExec);

    /// `None` for unknown bits.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits & !Self::ALL.0 == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn with(self, prot: Prot) -> Self {
        Self(self.0 | 1 << prot as u32)
    }

    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn contains(self, prot: Prot) -> bool {
        self.0 & 1 << prot as u32 != 0
    }
}

/// Each set is intersected with the process's current one. Unknown bits are
/// [`Status::InvalidArgument`]. Dropping [`CallId::Restrict`] from `calls`
/// makes the lockdown final.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct RestrictRequest {
    pub calls: CallSet,
    /// For [`CallId::Map`] and [`CallId::Protect`].
    pub prots: ProtSet,
    reserved: Reserved,
}

impl RestrictRequest {
    pub const fn new(calls: CallSet, prots: ProtSet) -> Self {
        Self {
            calls,
            prots,
            reserved: Reserved::Zero,
        }
    }
}

/// Addresses `start..start + len` in the runner process. Page-aligned where
/// [`PAGE_SIZE`] says so.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout,
)]
#[repr(C)]
pub struct UserRange {
    pub start: u64,
    pub len: u64,
}

impl UserRange {
    /// Saturates on overflow.
    pub const fn end(&self) -> u64 {
        self.start.saturating_add(self.len)
    }

    pub const fn contains(&self, addr: u64) -> bool {
        self.start <= addr && addr < self.end()
    }
}

/// Every combination is a variant so that decoding validates it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(u32)]
pub enum Prot {
    None = 0,
    Read = 1,
    Write = 2,
    ReadWrite = 3,
    Exec = 4,
    ReadExec = 5,
    WriteExec = 6,
    ReadWriteExec = 7,
}

impl Prot {
    pub const fn from_rwx(read: bool, write: bool, exec: bool) -> Self {
        match (read, write, exec) {
            (false, false, false) => Self::None,
            (true, false, false) => Self::Read,
            (false, true, false) => Self::Write,
            (true, true, false) => Self::ReadWrite,
            (false, false, true) => Self::Exec,
            (true, false, true) => Self::ReadExec,
            (false, true, true) => Self::WriteExec,
            (true, true, true) => Self::ReadWriteExec,
        }
    }

    pub const fn read(self) -> bool {
        (self as u32) & (Self::Read as u32) != 0
    }

    pub const fn write(self) -> bool {
        (self as u32) & (Self::Write as u32) != 0
    }

    pub const fn exec(self) -> bool {
        (self as u32) & (Self::Exec as u32) != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(u32)]
pub enum Placement {
    /// Overlap is [`Status::Exists`].
    NoReplace = 0,
    /// Overlap is unmapped first.
    Replace = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(u32)]
pub enum Populate {
    /// On first access.
    Lazy = 0,
    /// Before the call returns, except for [`Sharing::Memory`], whose pages
    /// fault in on first access whatever this says.
    Now = 1,
}

/// Whether a process clone ([`CloneKind::Process`]) shares a mapping's pages or copies them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(u32)]
pub enum Sharing {
    /// Copied, copy-on-write.
    Private = 0,
    /// Shared, as Linux `MAP_SHARED | MAP_ANONYMOUS` memory. The kernel populates the pages
    /// before the call returns, whatever [`Populate`] says, so that clones share every page.
    Shared = 1,
    /// The shared memory [`MapRequest::object`] names, from [`MapRequest::offset`] (see
    /// [Objects](crate#objects)). Its pages fault in on first access, whatever [`Populate`]
    /// says.
    Memory = 2,
}

/// Maps exactly `range`: nonempty, page-aligned, within the runner-managed
/// area.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct MapRequest {
    pub range: UserRange,
    pub prot: Prot,
    pub placement: Placement,
    pub populate: Populate,
    pub sharing: Sharing,
    /// [`Sharing::Memory`]'s object handle; else zero.
    pub object: u64,
    /// [`Sharing::Memory`]'s page-aligned byte offset; else zero.
    pub offset: u64,
}

impl MapRequest {
    /// Anonymous memory: [`Sharing::Private`] or [`Sharing::Shared`].
    pub const fn new(
        range: UserRange,
        prot: Prot,
        placement: Placement,
        populate: Populate,
        sharing: Sharing,
    ) -> Self {
        Self {
            range,
            prot,
            placement,
            populate,
            sharing,
            object: 0,
            offset: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct MapReply {
    pub addr: u64,
}

/// Same range constraints as [`MapRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct UnmapRequest {
    pub range: UserRange,
}

/// Same range constraints as [`MapRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct ProtectRequest {
    pub range: UserRange,
    pub prot: Prot,
    reserved: Reserved,
}

impl ProtectRequest {
    pub const fn new(range: UserRange, prot: Prot) -> Self {
        Self {
            range,
            prot,
            reserved: Reserved::Zero,
        }
    }
}

/// Inline wire frame; holds any broker handshake message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct WireFrame {
    pub len: u32,
    pub bytes: [u8; WireFrame::CAPACITY],
}

impl WireFrame {
    pub const CAPACITY: usize = 124;

    pub fn new(bytes: &[u8]) -> Option<Self> {
        let mut frame = Self {
            len: u32::try_from(bytes.len()).ok()?,
            bytes: [0; Self::CAPACITY],
        };
        frame.bytes.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(frame)
    }

    /// `None` if `len` exceeds [`Self::CAPACITY`].
    pub fn as_slice(&self) -> Option<&[u8]> {
        self.bytes.get(..usize::try_from(self.len).ok()?)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(transparent)]
pub struct BrokerHandshakeFrame(pub WireFrame);

#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(u32)]
pub enum LogLevel {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

/// `message.len` ≤ [`MAX_LOG_LEN`]; UTF-8 expected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct LogRequest {
    pub level: LogLevel,
    reserved: Reserved,
    pub message: UserRange,
}

impl LogRequest {
    pub const fn new(level: LogLevel, message: UserRange) -> Self {
        Self {
            level,
            reserved: Reserved::Zero,
            message,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct ExitRequest {
    pub code: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct ReadyRequest {
    pub abi_version: u32,
    reserved: Reserved,
    /// Entered with `rdi` = the [`UpcallFrame`] on the thread's upcall stack
    /// (the main thread's is [`StartupInfo::upcall_stack`]). Zero: upcalls
    /// kill the process.
    /// Otherwise in the runner's executable segments, or
    /// [`Status::InvalidArgument`].
    pub upcall_entry: u64,
    /// Address of the main thread's pending-interrupt byte, also in a process
    /// clone (see [Upcalls](crate#upcalls)); one the kernel cannot write kills
    /// the process.
    pub pending_interrupt_addr: u64,
}

impl ReadyRequest {
    /// For this [`ABI_VERSION`].
    pub const fn new(upcall_entry: u64, pending_interrupt_addr: u64) -> Self {
        Self {
            abi_version: ABI_VERSION,
            reserved: Reserved::Zero,
            upcall_entry,
            pending_interrupt_addr,
        }
    }
}

/// An [`envelope`] of `len` bytes at the start of
/// [`StartupInfo::message_window`], at most its length. A reply must parse
/// ([`Status::InvalidArgument`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct Message {
    pub len: u64,
}

/// `len` bytes at the start of `region`; both empty if unused.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout,
)]
#[repr(C)]
pub struct Image {
    pub region: UserRange,
    pub len: u64,
}

/// Same layout as Linux's x86-64 `pt_regs`.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout,
)]
#[repr(C)]
pub struct Registers {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(u32)]
pub enum UpcallKind {
    Exception = 0,
    Syscall = 1,
    Interrupt = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct SetTimerRequest {
    pub deadline: u64,
}

/// What [`CloneRequest`] creates; see [Threads](crate#threads).
#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(u32)]
pub enum CloneKind {
    /// A thread of the calling process.
    Thread = 0,
    /// A process clone (see [Threads](crate#threads)), whose thread continues
    /// from the call, as the caller does: its [`CloneRequest`]'s thread is
    /// [`NewThread::default`], and its reply is the clone's ID in the caller
    /// (nonzero; a process never reuses one), and [`MAIN_THREAD`] in the
    /// clone. A clone not adopted yet ends once the process makes another, or
    /// exits. [`Status::Unsupported`] for a process that cannot start child
    /// processes; [`Status::NoMemory`] if the kernel runs out of frames for
    /// the clone.
    Process = 1,
}

/// For [`CloneKind::Thread`], the new thread starts at `regs` (`rip` and
/// `rsp` in user space; `cs`, `ss`, and privileged flags are the kernel's;
/// `rax` is replaced with its [`CloneReply::thread`], for it to know itself),
/// with the given FS and GS bases (valid user addresses, or zero), and a
/// copy of the calling thread's extended state. Its upcalls go on
/// `upcall_stack`: page-aligned, nonempty, in
/// [`RUNNER_MANAGED_MIN`]..[`USER_END`]; `pending_interrupt_addr` is as
/// [`ReadyRequest::pending_interrupt_addr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct CloneRequest {
    pub kind: CloneKind,
    reserved: Reserved,
    pub regs: Registers,
    pub fs_base: u64,
    pub gs_base: u64,
    pub upcall_stack: UserRange,
    pub pending_interrupt_addr: u64,
}

/// A [`CloneRequest`]'s thread: where it starts, and what it starts with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NewThread {
    pub regs: Registers,
    pub fs_base: u64,
    pub gs_base: u64,
    pub upcall_stack: UserRange,
    pub pending_interrupt_addr: u64,
}

impl CloneRequest {
    pub const fn new(kind: CloneKind, thread: NewThread) -> Self {
        let NewThread {
            regs,
            fs_base,
            gs_base,
            upcall_stack,
            pending_interrupt_addr,
        } = thread;
        Self {
            kind,
            reserved: Reserved::Zero,
            regs,
            fs_base,
            gs_base,
            upcall_stack,
            pending_interrupt_addr,
        }
    }
}

/// For [`CallId::InterruptThread`]. The main thread is [`MAIN_THREAD`]; a
/// process never reuses an ID. For a process clone, see
/// [`CloneKind::Process`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct CloneReply {
    pub thread: u64,
}

/// `clear`: zero, or a `u32` word of the process that the kernel sets to
/// zero, waking its futex waiters, once the thread is gone (as Linux's
/// `CLONE_CHILD_CLEARTID`); failing to is ignored, as is a word of the
/// broker's control ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct ExitThreadRequest {
    pub clear: u64,
}

/// The operations of [`CallId::Futex`], on the `u32` at its `addr`, in the
/// order of Linux's. On the broker's control ring, see [Broker](crate#broker).
#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(u32)]
pub enum FutexOp {
    /// Blocks while the word equals `expected`, until a [`FutexOp::Wake`] on
    /// it (success), the deadline ([`Status::TimedOut`]), or an interrupt
    /// ([`Status::Interrupted`]). Returns at once, successfully, if the word
    /// differs. [`Status::Stalled`] if nothing could end it. Other threads
    /// and processes run meanwhile.
    Wait = 0,
    /// Wakes up to `count` threads waiting on the word.
    Wake = 1,
}

/// `addr` is 4-byte aligned. `expected` and `deadline` (an instant, see
/// [Clock](crate#clock), or zero for none) are [`FutexOp::Wait`]'s, and
/// `count` is [`FutexOp::Wake`]'s; the other op's are zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FutexRequest {
    pub op: FutexOp,
    pub expected: u32,
    pub addr: u64,
    pub deadline: u64,
    pub count: u64,
}

impl FutexRequest {
    pub const fn wait(addr: u64, expected: u32, deadline: u64) -> Self {
        Self {
            op: FutexOp::Wait,
            expected,
            addr,
            deadline,
            count: 0,
        }
    }

    pub const fn wake(addr: u64, count: u64) -> Self {
        Self {
            op: FutexOp::Wake,
            expected: 0,
            addr,
            deadline: 0,
            count,
        }
    }
}

/// `woken`: how many threads [`FutexOp::Wake`] woke; zero for
/// [`FutexOp::Wait`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FutexReply {
    pub woken: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct InterruptThreadRequest {
    pub thread: u64,
}

/// How [`ResourceUsage::values`] read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(u32)]
pub enum Resource {
    /// Nanoseconds: user (ring 3), then system (the kernel's; the broker's
    /// work counts for a [`UsageTarget::Process`] alone, as no thread's).
    /// Other threads' runs in progress count up to their last kernel entry.
    CpuTime = 0,
}

/// Only the caller's own: a process cannot measure another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(u32)]
pub enum UsageTarget {
    /// `RUSAGE_THREAD`.
    Thread = 0,
    /// `RUSAGE_SELF`.
    Process = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct ResourceUsageRequest {
    pub resource: Resource,
    pub target: UsageTarget,
}

/// Read per [`Resource`]; unused values are zero.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout,
)]
#[repr(C)]
pub struct ResourceUsage {
    pub values: [u64; 4],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct ReleaseRequest {
    pub handle: u64,
}

/// [`UpcallFrame::flags`] of an exception.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout,
)]
#[repr(transparent)]
pub struct UpcallFlags(u32);

impl UpcallFlags {
    pub const NONE: Self = Self(0);
    /// A fault at or past the end of shared memory: `SIGBUS` (`BUS_ADRERR`).
    pub const BUS_ERROR: Self = Self(1);

    /// Keeps unknown bits, unlike the sets' `from_bits`: a runner ignores
    /// flags it does not know.
    pub const fn from_bits_retain(bits: u32) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

/// See [Upcalls](crate#upcalls). A syscall or exception upcall while `rsp` is
/// on the thread's upcall stack kills the process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct UpcallFrame {
    pub kind: UpcallKind,
    /// Exceptions only.
    pub flags: UpcallFlags,
    pub regs: Registers,
    /// Exceptions only.
    pub vector: u64,
    /// Exceptions only.
    pub error_code: u64,
    /// Page faults only (CR2).
    pub fault_address: u64,
}

impl UpcallFrame {
    pub const fn new(
        kind: UpcallKind,
        flags: UpcallFlags,
        regs: Registers,
        vector: u64,
        error_code: u64,
        fault_address: u64,
    ) -> Self {
        Self {
            kind,
            flags,
            regs,
            vector,
            error_code,
            fault_address,
        }
    }
}

/// The wall clock, as the Unix time at an instant (see [Clock](crate#clock)):
/// at instant `at`, it was `unix_ns` nanoseconds since the Unix epoch.
/// Without a source of the time, [`Self::EPOCH_AT_BOOT`].
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout,
)]
#[repr(C)]
pub struct WallClock {
    pub unix_ns: u64,
    pub at: u64,
}

impl WallClock {
    /// The Unix epoch at the kernel clock's origin, about when the machine
    /// started: dates are fake, but intervals are right.
    pub const EPOCH_AT_BOOT: Self = Self { unix_ns: 0, at: 0 };
}

/// Read-only; its address is the entry point's `rdi`. Regions are in
/// [`RUNNER_MANAGED_MAX`]..[`USER_END`] and fixed for the process's
/// lifetime.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout,
)]
#[repr(C)]
pub struct StartupInfo {
    pub abi_version: u32,
    /// Most verbose [`LogLevel`] the kernel keeps; zero: none.
    pub max_log_level: u32,
    /// Ticks per millisecond of the counter ring 3 reads the kernel clock
    /// from; see [Clock](crate#clock).
    pub clock_khz: u64,
    pub wall_clock: WallClock,
    /// Fixed at creation; its meaning is the protocol's (e.g.
    /// [`envelope::Protocol::OPTEE_MSG`]).
    pub identity: [u8; IDENTITY_LEN],
    /// Read-only, in the order given at creation; their meaning is the
    /// protocol's.
    pub images: [Image; MAX_IMAGES],
    pub heap: UserRange,
    /// The entry `rsp` is its end.
    pub stack: UserRange,
    /// The main thread's; see [Threads](crate#threads).
    pub upcall_stack: UserRange,
    /// See [Messages](crate#messages).
    pub message_window: UserRange,
    /// Broker payloads. See [Broker](crate#broker).
    pub broker_shared_memory: UserRange,
    /// Broker control ring, at its start. See [Broker](crate#broker).
    pub broker_control_ring: UserRange,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_ids() {
        assert_eq!(CallId::Map.request_size(), size_of::<MapRequest>());
        assert_eq!(CallId::Map.reply_size(), size_of::<MapReply>());
        assert_eq!(CallId::Exit.reply_size(), 0);
        assert_eq!(size_of::<Registers>(), 21 * 8);
        assert_eq!(size_of::<WireFrame>(), 128);
    }

    #[test]
    fn decode_rejects_invalid_discriminants() {
        let request = MapRequest {
            range: UserRange {
                start: RUNNER_MANAGED_MIN,
                len: PAGE_SIZE,
            },
            prot: Prot::ReadWrite,
            placement: Placement::NoReplace,
            populate: Populate::Lazy,
            sharing: Sharing::Private,
            object: 0,
            offset: 0,
        };
        assert!(matches!(
            Request::decode(CallId::Map, request.as_bytes()),
            Ok(Request::Map(r)) if r == request
        ));
        let mut bytes = [0u8; size_of::<MapRequest>()];
        bytes.copy_from_slice(request.as_bytes());
        bytes[16] = 8; // `prot` out of range
        assert_eq!(
            Request::decode(CallId::Map, &bytes).unwrap_err(),
            Status::InvalidArgument
        );
        bytes.copy_from_slice(request.as_bytes());
        bytes[28] = 3; // `sharing` out of range
        assert_eq!(
            Request::decode(CallId::Map, &bytes).unwrap_err(),
            Status::InvalidArgument
        );
        assert_eq!(
            Request::decode(CallId::Map, &bytes[1..]).unwrap_err(),
            Status::BadSize
        );
    }

    #[test]
    fn decode_survives_any_bytes() {
        let ids = (0..64).filter_map(CallId::from_raw);
        for id in ids {
            let size = id.request_size();
            assert_eq!(Request::decode(id, &[]).err(), Some(Status::BadSize));
            let (zeros, ones) = ([0u8; 512], [0xffu8; 512]);
            assert_eq!(
                Request::decode(id, &zeros[..=size]).err(),
                Some(Status::BadSize)
            );
            if let Err(status) = Request::decode(id, &ones[..size]) {
                assert_eq!(status, Status::InvalidArgument, "{id:?}");
            }
        }
    }

    #[test]
    fn reserved_fields_must_be_zero() {
        let range = UserRange {
            start: RUNNER_MANAGED_MIN,
            len: PAGE_SIZE,
        };
        let check = |id: CallId, valid: &[u8], reserved_at: usize| {
            assert!(Request::decode(id, valid).is_ok(), "{id:?}");
            let mut bytes = [0u8; 512];
            bytes[..valid.len()].copy_from_slice(valid);
            bytes[reserved_at] = 1;
            assert_eq!(
                Request::decode(id, &bytes[..valid.len()]).err(),
                Some(Status::InvalidArgument),
                "{id:?}"
            );
        };
        check(CallId::Ready, ReadyRequest::new(0, 0).as_bytes(), 4);
        check(
            CallId::Protect,
            ProtectRequest::new(range, Prot::Read).as_bytes(),
            20,
        );
        check(
            CallId::Log,
            LogRequest::new(LogLevel::Info, range).as_bytes(),
            4,
        );
        check(
            CallId::Restrict,
            RestrictRequest::new(CallSet::ALL, ProtSet::ALL).as_bytes(),
            12,
        );
        check(
            CallId::Clone,
            CloneRequest::new(
                CloneKind::Thread,
                NewThread {
                    upcall_stack: range,
                    ..NewThread::default()
                },
            )
            .as_bytes(),
            4,
        );
        check(
            CallId::Clone,
            CloneRequest::new(CloneKind::Process, NewThread::default()).as_bytes(),
            4,
        );
    }

    #[test]
    fn futex_ops_are_validated() {
        let wait = FutexRequest::wait(0x1000, 1, 42);
        assert!(matches!(
            Request::decode(CallId::Futex, wait.as_bytes()),
            Ok(Request::Futex(r)) if r == wait
        ));
        let mut bytes = [0u8; size_of::<FutexRequest>()];
        bytes.copy_from_slice(wait.as_bytes());
        bytes[0] = 2;
        assert_eq!(
            Request::decode(CallId::Futex, &bytes).unwrap_err(),
            Status::InvalidArgument
        );
    }

    #[test]
    fn clone_kinds_are_validated() {
        let request = CloneRequest::new(CloneKind::Process, NewThread::default());
        assert!(matches!(
            Request::decode(CallId::Clone, request.as_bytes()),
            Ok(Request::Clone(r)) if r == request
        ));
        let mut bytes = [0u8; size_of::<CloneRequest>()];
        bytes.copy_from_slice(request.as_bytes());
        bytes[0] = 2;
        assert_eq!(
            Request::decode(CallId::Clone, &bytes).unwrap_err(),
            Status::InvalidArgument
        );
    }

    #[test]
    fn statuses_round_trip() {
        assert_eq!(Status::from_raw(Status::to_raw(Ok(()))), Some(Ok(())));
        for raw in 1..=u64::from(u8::MAX) {
            if let Some(result) = Status::from_raw(raw) {
                assert_eq!(Status::to_raw(result), raw);
                assert!(result.is_err());
            }
        }
    }

    #[test]
    fn upcall_frames_validate_their_kind() {
        let frame = UpcallFrame {
            kind: UpcallKind::Syscall,
            flags: UpcallFlags::NONE,
            regs: Registers::default(),
            vector: 0,
            error_code: 0,
            fault_address: 0,
        };
        let mut bytes = [0u8; size_of::<UpcallFrame>()];
        bytes.copy_from_slice(frame.as_bytes());
        assert_eq!(UpcallFrame::try_read_from_bytes(&bytes).unwrap(), frame);
        bytes[0] = 3;
        assert!(UpcallFrame::try_read_from_bytes(&bytes).is_err());
    }

    #[test]
    fn call_sets() {
        assert!(CallSet::ALL.contains(CallId::Ready) && CallSet::ALL.contains(CallId::Restrict));
        assert_eq!(CallSet::ALL.bits() & 1, 0);
        let set = CallSet::EMPTY.with(CallId::Map).with(CallId::Log);
        assert!(set.contains(CallId::Map) && !set.contains(CallId::Unmap));
        assert_eq!(
            set.intersection(CallSet::ALL.without(CallId::Log)),
            CallSet::EMPTY.with(CallId::Map)
        );
        assert_eq!(CallSet::from_bits(CallSet::ALL.bits()), Some(CallSet::ALL));
        assert_eq!(CallSet::from_bits(1), None);
        let next_free_id = (CallSet::ALL.bits() + 1).next_power_of_two();
        assert_eq!(CallSet::from_bits(next_free_id), None);
        assert!(ProtSet::NO_EXEC.contains(Prot::ReadWrite));
        assert!(!ProtSet::NO_EXEC.contains(Prot::ReadExec));
        assert_eq!(ProtSet::from_bits(0x100), None);
    }

    #[test]
    fn unknown_ids_and_statuses() {
        assert_eq!(CallId::from_raw(0), None);
        assert_eq!(CallId::from_raw(1 << 32 | 1), None);
        assert_eq!(Status::from_raw(0), Some(Ok(())));
        assert_eq!(Status::from_raw(7), Some(Err(Status::Denied)));
        assert_eq!(Status::from_raw(1 << 32), None);
        assert_eq!(Status::from_raw(99), None);
    }

    #[test]
    fn wire_frame_bounds() {
        let frame = WireFrame::new(&[1, 2, 3]).unwrap();
        assert_eq!(frame.as_slice(), Some(&[1, 2, 3][..]));
        assert!(WireFrame::new(&[0; WireFrame::CAPACITY + 1]).is_none());
        let bad = WireFrame {
            len: 200,
            bytes: [0; WireFrame::CAPACITY],
        };
        assert!(bad.as_slice().is_none());
    }
}
