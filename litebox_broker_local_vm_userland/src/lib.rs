// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The broker's local endpoint for a runner on the LiteBox VM kernel, like
//! `litebox_broker_local_userland` for hosted runners: handshake in a kernel
//! call, then requests and responses in the control ring and payloads in the
//! shared buffers (see `litebox_common_vm_abi`, Broker).
//!
//! Where the userland transport uses the host's futex, this one uses the
//! kernel's (`Futex`), on the same ring words. Shared memory is accessed only
//! through `peer_memory`.
//!
//! Notifications (readiness of broker objects, e.g., standard input) have no
//! receiver thread: the runner receives them with [`Notifications::receive`],
//! which also waits for them, or, as the platform's waits and interrupts
//! need, with a [`Receiver`] (in place of the userland receiver thread).
//!
//! Calls from several threads take turns: one call is in flight at a time.
//!
//! Or, where the kernel serves calls instead (an empty control ring), each
//! request goes in a `BrokerCall`, which returns its response; there are no
//! notifications: [`Notifications`] receives none, and only waits.

#![cfg(target_arch = "x86_64")]
#![no_std]
#![warn(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, Ordering};
use litebox::utils::TruncateExt as _;
use litebox_broker_local::BrokerLocal;
use litebox_broker_protocol::message::{
    BrokerHandshakeRequest, BrokerHandshakeResponse, BrokerNotification, BrokerRequest,
    BrokerResponse,
};
use litebox_broker_protocol::process::ProcessStartupData;
use litebox_broker_protocol::wire::{self, WireError};
use litebox_broker_transport::channel::{LocalCallChannel, LocalSetupChannel};
use litebox_broker_transport::control_ring::{
    CONTROL_RING_NOTIFICATION_SLOT_COUNT, ControlRing, ControlRingConsumer, ControlRingError,
    ControlRingLayout, ControlRingProducer, ControlRingReadError, ControlRingReadStatus,
    ControlRingWriteStatus, LocalControlRingEndpoints, WaitableSharedMemory,
};
use litebox_broker_transport::shared_memory::{ControlRingMemory, SharedMemory, SharedMemoryError};
use litebox_common_vm_abi::{
    BrokerCallFrame, BrokerHandshakeFrame, FutexRequest, StartupInfo, Status, UserRange, WireFrame,
};
use litebox_platform::buffer::RawBytes;
use litebox_platform::peer_memory;
#[cfg(debug_assertions)]
use litebox_platform::time::{Instant as _, TimeProvider as _};
use litebox_platform_vm_userland::{Instant, NotificationReceiver, VmUserland, kcall};

#[derive(Debug)]
pub enum ChannelError {
    Kernel(Status),
    Wire(WireError),
    Ring(ControlRingError),
    Memory(SharedMemoryError),
    Oversized,
    NoRequest,
    /// A response for another request.
    UnexpectedResponse,
    /// An earlier call failed the association.
    Failed,
}

impl core::fmt::Display for ChannelError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Kernel(status) => write!(f, "kernel rejected the broker call: {status:?}"),
            Self::Wire(error) => write!(f, "malformed broker frame: {error}"),
            Self::Ring(error) => write!(f, "broker control ring: {error:?}"),
            Self::Memory(error) => write!(f, "broker shared memory: {error}"),
            Self::Oversized => f.write_str("broker frame too large"),
            Self::NoRequest => f.write_str("no handshake request was sent"),
            Self::UnexpectedResponse => f.write_str("broker response for another request"),
            Self::Failed => f.write_str("the broker association failed"),
        }
    }
}

impl core::error::Error for ChannelError {}

#[derive(Default)]
pub struct KernelBrokerSetup {
    request: Option<WireFrame>,
}

impl LocalSetupChannel for KernelBrokerSetup {
    type Error = ChannelError;

    fn send_handshake_request(
        &mut self,
        request: &BrokerHandshakeRequest,
    ) -> Result<(), ChannelError> {
        let frame = wire::encode_handshake_request(request);
        self.request = Some(WireFrame::new(&frame).ok_or(ChannelError::Oversized)?);
        Ok(())
    }

    fn recv_handshake_response(&mut self) -> Result<Option<BrokerHandshakeResponse>, ChannelError> {
        let request = self.request.take().ok_or(ChannelError::NoRequest)?;
        let response = kcall::call(&BrokerHandshakeFrame(request)).map_err(ChannelError::Kernel)?;
        let response = response.as_slice().ok_or(ChannelError::Oversized)?;
        wire::decode_handshake_response(response)
            .map(Some)
            .map_err(ChannelError::Wire)
    }
}

/// The local ends of the request and response rings.
struct Rings {
    requests: ControlRingProducer<KernelControlRing>,
    responses: ControlRingConsumer<KernelControlRing>,
}

impl Rings {
    /// One call in flight, so responses arrive in order.
    fn call(&mut self, request: BrokerRequest) -> Result<BrokerResponse, ChannelError> {
        let request_id = request.request_id;
        let frame = wire::encode_request(&request);
        loop {
            match self
                .requests
                .try_write(&frame)
                .map_err(ChannelError::Ring)?
            {
                ControlRingWriteStatus::Written => break,
                ControlRingWriteStatus::Full { wake_count } => {
                    self.requests.wait_for_capacity(wake_count)?;
                }
            }
        }
        self.requests.wake_consumer()?;
        let response = loop {
            match self.responses.try_read(wire::decode_response) {
                Ok(ControlRingReadStatus::Message(response)) => break response,
                Ok(ControlRingReadStatus::Empty { wake_count }) => {
                    self.responses.wait_for_message(wake_count)?;
                }
                Err(ControlRingReadError::Ring(error)) => return Err(ChannelError::Ring(error)),
                Err(ControlRingReadError::Decode(error)) => return Err(ChannelError::Wire(error)),
            }
        };
        self.responses.publish_head().map_err(ChannelError::Ring)?;
        self.responses.wake_producer()?;
        if response.request_id != request_id {
            return Err(ChannelError::UnexpectedResponse);
        }
        Ok(response)
    }
}

/// The control ring's rings: `None` once a call has failed the association.
/// A thread may be preempted, or wait in the kernel, holding them.
#[cfg(not(debug_assertions))]
type SharedRings = litebox_platform::sync::Mutex<VmUserland, Option<Rings>>;
#[cfg(debug_assertions)]
type SharedRings = Arc<litebox_platform::sync::Mutex<VmUserland, Option<Rings>>>;

/// The control ring's, or, without one, the kernel's `BrokerCall`s (see the
/// crate's docs).
pub struct KernelBrokerChannel {
    rings: Option<SharedRings>,
}

impl LocalCallChannel for KernelBrokerChannel {
    type Error = ChannelError;

    fn call(&self, request: BrokerRequest) -> Result<BrokerResponse, ChannelError> {
        let Some(rings) = &self.rings else {
            return broker_call(&request);
        };
        let mut rings = rings.lock();
        let result = rings.as_mut().ok_or(ChannelError::Failed)?.call(request);
        if result.is_err() {
            *rings = None;
        }
        result
    }
}

/// `request` in a `BrokerCall`: its response.
fn broker_call(request: &BrokerRequest) -> Result<BrokerResponse, ChannelError> {
    let frame = WireFrame::new(&wire::encode_request(request)).ok_or(ChannelError::Oversized)?;
    let response = kcall::call(&BrokerCallFrame(frame)).map_err(ChannelError::Kernel)?;
    let response = wire::decode_response(response.as_slice().ok_or(ChannelError::Oversized)?)
        .map_err(ChannelError::Wire)?;
    if response.request_id != request.request_id {
        return Err(ChannelError::UnexpectedResponse);
    }
    Ok(response)
}

/// Bounds-checks `offset..offset + len` against `size`; returns the address.
fn checked(
    start: usize,
    size: usize,
    offset: usize,
    len: usize,
) -> Result<usize, SharedMemoryError> {
    let end = offset
        .checked_add(len)
        .ok_or(SharedMemoryError::InvalidRange)?;
    if end > size {
        return Err(SharedMemoryError::InvalidRange);
    }
    Ok(start + offset)
}

/// The broker's shared buffers.
struct KernelSharedMemory {
    region: UserRange,
}

impl SharedMemory for KernelSharedMemory {
    fn len(&self) -> usize {
        self.region.len.trunc()
    }

    fn read(&self, offset: usize, destination: &mut [u8]) -> Result<(), SharedMemoryError> {
        let source = checked(
            self.region.start.trunc(),
            self.len(),
            offset,
            destination.len(),
        )?;
        // Safety: in bounds of a region mapped for the process's lifetime,
        // disjoint from private memory.
        unsafe { peer_memory::copy_from_peer(source as *const u8, destination) };
        Ok(())
    }

    fn write(&self, offset: usize, source: &[u8]) -> Result<(), SharedMemoryError> {
        let destination = checked(self.region.start.trunc(), self.len(), offset, source.len())?;
        // Safety: as in `read`.
        unsafe { peer_memory::copy_to_peer(source, destination as *mut u8) };
        Ok(())
    }

    fn raw_bytes(&self) -> Option<RawBytes<'_>> {
        let start: usize = self.region.start.trunc();
        let start = NonNull::new(start as *mut u8).expect("the region is never at address zero");
        // Safety: the region is mapped for the process's lifetime, disjoint
        // from private memory, and never referenced.
        Some(unsafe { RawBytes::from_raw_parts(start, self.len()) })
    }
}

/// The layout of the control ring the kernel serves.
const LAYOUT: ControlRingLayout = ControlRingLayout::SINGLE_LANE;

/// The control ring at the start of its region. Accesses keep to [`LAYOUT`].
struct KernelControlRing {
    start: usize,
}

impl KernelControlRing {
    /// `None` if `region` cannot hold the ring.
    fn new(region: UserRange) -> Option<Self> {
        let start: usize = region.start.trunc();
        (region.len >= LAYOUT.memory_size() as u64 && start.is_multiple_of(size_of::<u64>()))
            .then_some(Self { start })
    }

    fn word<T>(&self, offset: usize, permitted: bool) -> Result<*mut T, SharedMemoryError> {
        if !permitted {
            return Err(SharedMemoryError::InvalidRange);
        }
        if !offset.is_multiple_of(size_of::<T>()) {
            return Err(SharedMemoryError::UnalignedWord);
        }
        Ok((self.start + offset) as *mut T)
    }

    fn u32_at(&self, offset: usize) -> Result<*mut u32, SharedMemoryError> {
        self.word(offset, LAYOUT.permits_u32(offset))
    }

    fn u64_at(&self, offset: usize) -> Result<*mut u64, SharedMemoryError> {
        self.word(offset, LAYOUT.permits_u64(offset))
    }

    fn bytes_at(&self, offset: usize, len: usize) -> Result<usize, SharedMemoryError> {
        if !LAYOUT.permits_byte_range(offset, len) {
            return Err(SharedMemoryError::InvalidRange);
        }
        checked(self.start, LAYOUT.memory_size(), offset, len)
    }
}

// Safety (below): in bounds and aligned (checked), in a region mapped for the
// process's lifetime and disjoint from private memory.
impl SharedMemory for KernelControlRing {
    fn len(&self) -> usize {
        LAYOUT.memory_size()
    }

    fn read(&self, offset: usize, destination: &mut [u8]) -> Result<(), SharedMemoryError> {
        let source = self.bytes_at(offset, destination.len())?;
        // Safety: see above.
        unsafe { peer_memory::copy_from_peer(source as *const u8, destination) };
        Ok(())
    }

    fn write(&self, offset: usize, source: &[u8]) -> Result<(), SharedMemoryError> {
        let destination = self.bytes_at(offset, source.len())?;
        // Safety: see above.
        unsafe { peer_memory::copy_to_peer(source, destination as *mut u8) };
        Ok(())
    }
}

impl ControlRingMemory for KernelControlRing {
    fn load_u32_acquire(&self, offset: usize) -> Result<u32, SharedMemoryError> {
        let address = self.u32_at(offset)?;
        // Safety: see above.
        Ok(unsafe { peer_memory::load_u32_acquire(address) })
    }

    fn increment_u32_release(&self, offset: usize) -> Result<(), SharedMemoryError> {
        let address = self.u32_at(offset)?;
        // Safety: see above.
        unsafe { peer_memory::increment_u32_release(address) };
        Ok(())
    }

    fn store_u32_release(&self, offset: usize, value: u32) -> Result<(), SharedMemoryError> {
        let address = self.u32_at(offset)?;
        // Safety: see above.
        unsafe { peer_memory::store_u32_release(address, value) };
        Ok(())
    }

    fn load_u64_acquire(&self, offset: usize) -> Result<u64, SharedMemoryError> {
        let address = self.u64_at(offset)?;
        // Safety: see above.
        Ok(unsafe { peer_memory::load_u64_acquire(address) })
    }

    fn store_u64_release(&self, offset: usize, value: u64) -> Result<(), SharedMemoryError> {
        let address = self.u64_at(offset)?;
        // Safety: see above.
        unsafe { peer_memory::store_u64_release(address, value) };
        Ok(())
    }

    fn store_u64_and_increment_u32_release(
        &self,
        store_offset: usize,
        value: u64,
        increment_offset: usize,
    ) -> Result<(), SharedMemoryError> {
        let store = self.u64_at(store_offset)?;
        let increment = self.u32_at(increment_offset)?;
        // Safety: see above.
        unsafe {
            peer_memory::store_u64_release(store, value);
            peer_memory::increment_u32_release(increment);
        }
        Ok(())
    }
}

/// The kernel's futex operations on ring words.
impl WaitableSharedMemory for KernelControlRing {
    type Error = ChannelError;

    fn wait_access_error(error: SharedMemoryError) -> ChannelError {
        ChannelError::Memory(error)
    }

    fn wait_while_equal(&self, offset: usize, expected: u32) -> Result<(), ChannelError> {
        broker_wait(self.start, offset, expected, None).map_err(ChannelError::Kernel)
    }

    fn wake_one(&self, offset: usize) -> Result<(), ChannelError> {
        broker_wake(self.start, offset, 1)
            .map(|_| ())
            .map_err(ChannelError::Kernel)
    }
}

/// The notification ring's local end; without a control ring (see the
/// crate's docs), none.
pub struct Notifications {
    ring: Option<NotificationRing>,
}

struct NotificationRing {
    consumer: ControlRingConsumer<KernelControlRing>,
    /// For [`self_check`].
    words: KernelControlRing,
    #[cfg(debug_assertions)]
    rings: SharedRings,
}

/// Returns the broker's local endpoint, the startup data of a launched
/// process (see `litebox_common_vm_abi`, Messages), and the notifications.
/// Call at most once per process.
///
/// # Errors
///
/// The kernel rejects the association or negotiation fails.
pub fn connect(
    info: &StartupInfo,
) -> litebox_broker_local::Result<
    (
        BrokerLocal<KernelBrokerChannel>,
        Option<ProcessStartupData>,
        Notifications,
    ),
    ChannelError,
> {
    let (local, startup, notifications) =
        BrokerLocal::negotiate(KernelBrokerSetup::default(), |_setup| {
            let shared_memory: Arc<dyn SharedMemory> = Arc::new(KernelSharedMemory {
                region: info.broker_shared_memory,
            });
            if info.broker_control_ring.len == 0 {
                let channel = KernelBrokerChannel { rings: None };
                return Ok((channel, shared_memory, Notifications { ring: None }));
            }
            let ring = || {
                KernelControlRing::new(info.broker_control_ring)
                    .ok_or(ChannelError::Memory(SharedMemoryError::InvalidRange))
            };
            let LocalControlRingEndpoints {
                lanes,
                lane_demand: _,
                notification_consumer,
            } = ControlRing::new(ring()?, LAYOUT)
                .map_err(ChannelError::Ring)?
                .into_local();
            let [lane] = <[_; 1]>::try_from(lanes)
                .unwrap_or_else(|_| unreachable!("a single-lane layout has one lane"));
            let (request_producer, response_consumer) =
                (lane.request_producer, lane.response_consumer);
            let rings = litebox_platform::sync::Mutex::new(Some(Rings {
                requests: request_producer,
                responses: response_consumer,
            }));
            #[cfg(debug_assertions)]
            let rings = Arc::new(rings);
            let notifications = Notifications {
                ring: Some(NotificationRing {
                    consumer: notification_consumer,
                    words: ring()?,
                    #[cfg(debug_assertions)]
                    rings: rings.clone(),
                }),
            };
            let channel = KernelBrokerChannel { rings: Some(rings) };
            Ok((channel, shared_memory, notifications))
        })?;
    Ok((local, startup, notifications))
}

impl NotificationRing {
    /// Passes every published notification to `dispatch` (e.g.,
    /// `LiteBox::broker_notification_dispatcher`); if there is none, first
    /// waits for one until `deadline`, if any. Returns how many it passed:
    /// zero at the deadline.
    ///
    /// # Errors
    ///
    /// A malformed ring, or a wait the kernel rejects ([`Status::Stalled`]
    /// if nothing could publish).
    fn receive(
        &mut self,
        deadline: Option<Instant>,
        mut dispatch: impl FnMut(BrokerNotification),
    ) -> Result<usize, ChannelError> {
        loop {
            let start = self.words.start;
            let (received, wake_count) =
                self.read_published(&mut dispatch, || publish_rest(start))?;
            if received != 0 {
                return Ok(received);
            }
            let notified = LAYOUT.notifications().producer_wake_offset();
            match broker_wait(self.words.start, notified, wake_count, deadline) {
                Ok(()) => {}
                Err(Status::TimedOut) => return Ok(0),
                Err(status) => return Err(ChannelError::Kernel(status)),
            }
        }
    }

    /// Passes the notifications already published to `dispatch`, without
    /// waiting. Enters the kernel only after reading a full ring, for it to
    /// publish what did not fit. Returns how many it passed.
    ///
    /// # Errors
    ///
    /// A malformed ring, or a kernel call the kernel rejects.
    fn try_receive(
        &mut self,
        mut dispatch: impl FnMut(BrokerNotification),
    ) -> Result<usize, ChannelError> {
        let start = self.words.start;
        Ok(self
            .read_published(&mut dispatch, || publish_rest(start))?
            .0)
    }

    /// As [`Self::try_receive`], also returning the producer wake count to
    /// wait on while the ring stays empty; `publish_rest` has the kernel publish
    /// what did not fit in a full ring.
    ///
    /// Reads what is published, publishes its progress, and only then
    /// dispatches it, until a read finds nothing: dispatching may take long
    /// (e.g., waiting for a lock, or preempted), and meanwhile the kernel
    /// sees the ring consumed, so it does not end other threads' waits for
    /// what this one dispatches (see `litebox_common_vm_abi`, Threads).
    fn read_published(
        &mut self,
        dispatch: &mut impl FnMut(BrokerNotification),
        mut publish_rest: impl FnMut() -> Result<(), Status>,
    ) -> Result<(usize, u32), ChannelError> {
        let mut received = 0;
        loop {
            let mut batch = Vec::new();
            let wake_count = loop {
                match self.consumer.try_read(wire::decode_notification) {
                    Ok(ControlRingReadStatus::Message(notification)) => batch.push(notification),
                    Ok(ControlRingReadStatus::Empty { wake_count }) => break wake_count,
                    Err(error) => return Err(read_error(error)),
                }
            };
            if batch.is_empty() {
                return Ok((received, wake_count));
            }
            // The kernel sees the freed slots when it next publishes.
            self.consumer.publish_head().map_err(ChannelError::Ring)?;
            let full = batch.len() as u64 == CONTROL_RING_NOTIFICATION_SLOT_COUNT;
            received += batch.len();
            batch.into_iter().for_each(&mut *dispatch);
            if full {
                // A full ring: the kernel may hold more. This publishes them,
                // and so leaves the kernel to interrupt the process for them
                // once more, with nothing left to receive by then.
                publish_rest().map_err(ChannelError::Kernel)?;
            }
        }
    }
}

impl Notifications {
    /// Passes every published notification to `dispatch` (e.g.,
    /// `LiteBox::broker_notification_dispatcher`); if there is none, first
    /// waits for one until `deadline`, if any. Returns how many it passed:
    /// zero at the deadline. Without a ring, waits until `deadline`.
    ///
    /// # Errors
    ///
    /// A malformed ring, or a wait the kernel rejects ([`Status::Stalled`]
    /// if nothing could publish, as without a ring and a deadline).
    pub fn receive(
        &mut self,
        deadline: Option<Instant>,
        dispatch: impl FnMut(BrokerNotification),
    ) -> Result<usize, ChannelError> {
        match &mut self.ring {
            Some(ring) => ring.receive(deadline, dispatch),
            None => wait_until(deadline).map(|()| 0),
        }
    }

    /// Passes the notifications already published to `dispatch`, without
    /// waiting (none without a ring). Enters the kernel only after reading a
    /// full ring, for it to publish what did not fit. Returns how many it
    /// passed.
    ///
    /// # Errors
    ///
    /// A malformed ring, or a kernel call the kernel rejects.
    pub fn try_receive(
        &mut self,
        dispatch: impl FnMut(BrokerNotification),
    ) -> Result<usize, ChannelError> {
        self.ring
            .as_mut()
            .map_or(Ok(0), |ring| ring.try_receive(dispatch))
    }

    /// For the platform's waits and interrupts
    /// (`VmUserland::set_notification_receiver`).
    pub fn into_receiver<Dispatch, Failure>(
        self,
        dispatch: Dispatch,
        dispatch_failure: Failure,
    ) -> Receiver<Dispatch, Failure>
    where
        Dispatch: Fn(BrokerNotification) + Sync,
        Failure: Fn() + Sync,
    {
        Receiver {
            reading: spin::Mutex::new(Reading {
                notifications: Some(self),
                queue: VecDeque::new(),
            }),
            dispatching: AtomicBool::new(false),
            requested: AtomicBool::new(false),
            dispatch,
            dispatch_failure,
        }
    }
}

/// Receives the association's notifications as the userland receiver thread
/// does: each goes to `dispatch` (e.g.,
/// `LiteBox::broker_notification_dispatcher`); a failure to receive (e.g., a
/// malformed ring) fails the association's objects, once, with
/// `dispatch_failure` (e.g., `LiteBox::broker_failure_dispatcher`), and then
/// nothing more is received.
///
/// Threads may drain at once: each reads what is published, so that the
/// kernel sees the ring consumed at once, and one at a time dispatches what
/// was read, in order. Dispatching may take long (e.g., waiting for a lock,
/// or preempted): meanwhile, the others' waits do not end for notifications
/// that are only left to dispatch (see `litebox_common_vm_abi`, Threads).
pub struct Receiver<Dispatch, Failure> {
    /// Held only to read the ring or take from the queue.
    reading: spin::Mutex<Reading>,
    /// A thread dispatches the queue.
    dispatching: AtomicBool,
    /// A drain found `dispatching` set: its dispatcher dispatches again.
    requested: AtomicBool,
    dispatch: Dispatch,
    dispatch_failure: Failure,
}

struct Reading {
    /// `None` once receiving failed.
    notifications: Option<Notifications>,
    /// Read but not yet dispatched, in order.
    queue: VecDeque<BrokerNotification>,
}

impl<Dispatch, Failure> Receiver<Dispatch, Failure>
where
    Dispatch: Fn(BrokerNotification) + Sync,
    Failure: Fn() + Sync,
{
    /// Reads what is published into the queue, unless receiving failed;
    /// fails the association's objects if this fails it.
    fn read(&self) {
        let mut reading = self.reading.lock();
        if !reading.read() {
            drop(reading);
            (self.dispatch_failure)();
        }
    }

    /// The queue's first, reading what is published if it is empty. Only
    /// the dispatcher takes from the queue, so that it keeps the order.
    fn next(&self) -> Option<BrokerNotification> {
        let mut reading = self.reading.lock();
        if let Some(notification) = reading.queue.pop_front() {
            return Some(notification);
        }
        if !reading.read() {
            drop(reading);
            (self.dispatch_failure)();
            reading = self.reading.lock();
        }
        reading.queue.pop_front()
    }
}

impl Reading {
    /// Reads what is published into the queue, unless receiving failed;
    /// false if this fails it.
    fn read(&mut self) -> bool {
        let Self {
            notifications,
            queue,
        } = self;
        let Some(Err(error)) = notifications.as_mut().map(|notifications| {
            notifications.try_receive(|notification| queue.push_back(notification))
        }) else {
            return true;
        };
        log::error!("failed to receive broker notifications: {error}");
        *notifications = None;
        false
    }
}

impl<Dispatch, Failure> NotificationReceiver for Receiver<Dispatch, Failure>
where
    Dispatch: Fn(BrokerNotification) + Sync,
    Failure: Fn() + Sync,
{
    /// Reads what is published (nothing once receiving failed), then
    /// dispatches it, unless another thread dispatches: that one then
    /// dispatches it too, once it is done (it may have found the queue empty
    /// just before). Dispatching may wait (e.g., for a lock), and
    /// interrupted, drain again: nested, it so has the outer drain dispatch
    /// what it read.
    fn drain(&self) {
        self.read();
        self.requested.store(true, Ordering::SeqCst);
        // Checked once no longer dispatching: a request since then, which
        // this does not see, found dispatching free.
        while self.requested.load(Ordering::SeqCst) {
            if self.dispatching.swap(true, Ordering::SeqCst) {
                return;
            }
            self.requested.store(false, Ordering::SeqCst);
            while let Some(notification) = self.next() {
                (self.dispatch)(notification);
            }
            self.dispatching.store(false, Ordering::SeqCst);
        }
    }
}

fn read_error(error: ControlRingReadError<WireError>) -> ChannelError {
    match error {
        ControlRingReadError::Ring(error) => ChannelError::Ring(error),
        ControlRingReadError::Decode(error) => ChannelError::Wire(error),
    }
}

fn broker_wake(start: usize, offset: usize, count: u64) -> Result<u64, Status> {
    kcall::call(&FutexRequest::wake((start + offset) as u64, count)).map(|reply| reply.woken)
}

/// Whatever the kernel's announcement: the kernel never waits for room in the
/// notification ring.
fn publish_rest(start: usize) -> Result<(), Status> {
    let offset = LAYOUT.notifications().consumer_wake_offset();
    broker_wake(start, offset, 1).map(|_| ())
}

/// Waits until `deadline`, for nothing.
fn wait_until(deadline: Option<Instant>) -> Result<(), ChannelError> {
    let Some(deadline) = deadline else {
        return Err(ChannelError::Kernel(Status::Stalled));
    };
    let word = core::sync::atomic::AtomicU32::new(0);
    loop {
        match broker_wait(word.as_ptr() as usize, 0, 0, Some(deadline)) {
            Ok(()) => {}
            Err(Status::TimedOut) => return Ok(()),
            Err(status) => return Err(ChannelError::Kernel(status)),
        }
    }
}

fn broker_wait(
    start: usize,
    offset: usize,
    expected: u32,
    deadline: Option<Instant>,
) -> Result<(), Status> {
    // Zero means none, so the (theoretical) instant zero waits from 1 ns.
    let deadline = deadline.map_or(0, |deadline| deadline.as_nanos().max(1));
    kcall::call(&FutexRequest::wait(
        (start + offset) as u64,
        expected,
        deadline,
    ))
    .map(|_| ())
}

/// Self-check (debug builds) of the ring `Futex`'s contract; nothing without
/// a ring.
///
/// # Panics
///
/// On a failed check.
#[cfg(debug_assertions)]
pub fn self_check(notifications: &Notifications, platform: &VmUserland) {
    // The `BrokerCall`s have none.
    let Some(notifications) = &notifications.ring else {
        return;
    };
    let start = notifications.words.start;
    let current = |offset| {
        notifications
            .words
            .load_u32_acquire(offset)
            .expect("a ring word")
    };
    let requested = LAYOUT.requests(0).producer_wake_offset();
    let served = LAYOUT.requests(0).consumer_wake_offset();
    let responded = LAYOUT.responses(0).producer_wake_offset();
    let notified = LAYOUT.notifications().producer_wake_offset();
    for _ in 0..4 {
        assert!(
            broker_wake(start, requested, 1).is_ok_and(|woken| woken <= 1),
            "a Wake with nothing published"
        );
    }
    assert_eq!(broker_wake(start, requested, 0), Ok(0), "a Wake of none");
    assert_eq!(broker_wake(start, notified, 1), Ok(0), "no waiter");
    let mut rings = notifications.rings.lock();
    let rings = rings.as_mut().expect("the association works");
    let soon = platform
        .now()
        .checked_add(core::time::Duration::from_millis(1))
        .expect("the clock is far from overflowing");
    assert_eq!(
        broker_wait(start, served, current(served), None),
        Err(Status::Stalled)
    );
    assert_eq!(
        broker_wait(start, served, current(served), Some(soon)),
        Err(Status::TimedOut)
    );
    assert!(platform.now() >= soon, "a timed Wait returned early");
    assert_eq!(
        broker_wait(start, served, current(served).wrapping_add(1), None),
        Ok(()),
        "the word differs"
    );
    let announcement = (0..LAYOUT.memory_size())
        .step_by(size_of::<u32>())
        .find(|&offset| LAYOUT.permits_u32(offset) && LAYOUT.waitable_word_index(offset).is_none())
        .expect("an announcement word");
    assert_eq!(
        broker_wait(start, announcement, 0, None),
        Err(Status::InvalidArgument)
    );
    assert_eq!(
        broker_wake(start, announcement, 1),
        Err(Status::InvalidArgument)
    );
    assert_eq!(broker_wait(start, 0, 0, None), Err(Status::InvalidArgument));
    let mut wake = FutexRequest::wake((start + served) as u64, 1);
    wake.expected = 1;
    assert_eq!(kcall::call(&wake).map(|_| ()), Err(Status::InvalidArgument));
    let held = LAYOUT.responses(0).slot_count();
    for request_id in 0..=held {
        write_request(rings, request_id);
    }
    let stalled = loop {
        match broker_wait(start, responded, current(responded), None) {
            Ok(()) => {}
            stalled => break stalled,
        }
    };
    assert_eq!(stalled, Err(Status::Stalled), "the broker holds a response");
    assert_eq!(drain_responses(rings, 0).0, held);
    rings
        .responses
        .wake_producer()
        .expect("a Wake of the broker");
    await_response(rings, held);
}

#[cfg(debug_assertions)]
fn await_response(rings: &mut Rings, request_id: u64) {
    loop {
        let (answered, wake_count) = drain_responses(rings, request_id);
        if answered > request_id {
            return;
        }
        rings
            .responses
            .wait_for_message(wake_count)
            .expect("the response's Wait");
    }
}

#[cfg(debug_assertions)]
fn write_request(rings: &mut Rings, request_id: u64) {
    let request = wire::encode_request(&BrokerRequest {
        request_id: litebox_broker_protocol::RequestId(request_id),
        operation: litebox_broker_protocol::message::BrokerOperation::CheckReadiness(
            litebox_broker_protocol::ObjectHandle(u64::MAX),
        ),
    });
    while let ControlRingWriteStatus::Full { wake_count } = rings
        .requests
        .try_write(&request)
        .expect("a ring that works")
    {
        rings
            .requests
            .wait_for_capacity(wake_count)
            .expect("room for a request");
    }
    rings
        .requests
        .wake_consumer()
        .expect("a Wake of the broker");
}

#[cfg(debug_assertions)]
fn drain_responses(rings: &mut Rings, mut answered: u64) -> (u64, u32) {
    let wake_count = loop {
        match rings
            .responses
            .try_read(wire::decode_response)
            .expect("a well-formed response")
        {
            ControlRingReadStatus::Message(response) => {
                assert_eq!(
                    response.request_id,
                    litebox_broker_protocol::RequestId(answered),
                    "responses in order"
                );
                answered += 1;
            }
            ControlRingReadStatus::Empty { wake_count } => break wake_count,
        }
    };
    rings.responses.publish_head().expect("a ring that works");
    (answered, wake_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;
    use litebox_broker_protocol::ObjectHandle;
    use litebox_broker_protocol::message::ReadinessNotification;
    use litebox_broker_protocol::readiness::ReadinessFlags;

    /// A control ring in `memory`: the runner's notifications, and the
    /// kernel's notification producer.
    fn ring(memory: &mut [u64]) -> (NotificationRing, ControlRingProducer<KernelControlRing>) {
        let region = UserRange {
            start: memory.as_mut_ptr() as u64,
            len: LAYOUT.memory_size() as u64,
        };
        let ring = || KernelControlRing::new(region).expect("room for the ring");
        let notifications = NotificationRing {
            consumer: ControlRing::new(ring(), LAYOUT)
                .expect("ring")
                .into_local()
                .notification_consumer,
            words: ring(),
            #[cfg(debug_assertions)]
            rings: Arc::new(litebox_platform::sync::Mutex::new(None)),
        };
        let producer = ControlRing::new(ring(), LAYOUT)
            .expect("ring")
            .into_host()
            .notification_producer;
        (notifications, producer)
    }

    fn readiness(handle: u64) -> Vec<u8> {
        wire::encode_notification(&BrokerNotification::Readiness(ReadinessNotification {
            handle: ObjectHandle(handle),
            readiness: ReadinessFlags::READ,
        }))
    }

    fn ring_memory() -> Vec<u64> {
        alloc::vec![0u64; LAYOUT.memory_size() / size_of::<u64>()]
    }

    #[test]
    fn receiving_one_at_a_time_frees_every_slot() {
        let mut memory = ring_memory();
        let (mut notifications, mut producer) = ring(&mut memory);
        let slots = usize::try_from(CONTROL_RING_NOTIFICATION_SLOT_COUNT).unwrap();
        for round in 0..2 * slots {
            assert_eq!(
                producer.try_write(&readiness(7)),
                Ok(ControlRingWriteStatus::Written),
                "full at round {round}: received slots never freed"
            );
            assert_eq!(notifications.receive(None, |_| {}).expect("received"), 1);
        }
    }

    #[test]
    fn receiving_a_full_ring_has_the_kernel_publish_the_rest() {
        let mut memory = ring_memory();
        let (mut notifications, mut producer) = ring(&mut memory);
        for handle in 0..CONTROL_RING_NOTIFICATION_SLOT_COUNT {
            producer.try_write(&readiness(handle)).expect("written");
        }
        assert!(matches!(
            producer.try_write(&readiness(99)),
            Ok(ControlRingWriteStatus::Full { .. })
        ));
        // As `receive` and `try_receive` read, with the kernel call counted.
        let mut publish_rest_calls = 0;
        let (received, _) = notifications
            .read_published(&mut |_| {}, || {
                publish_rest_calls += 1;
                Ok(())
            })
            .expect("received");
        assert_eq!(
            received,
            usize::try_from(CONTROL_RING_NOTIFICATION_SLOT_COUNT).unwrap()
        );
        assert_eq!(publish_rest_calls, 1);
        // The kernel's next write finds room again.
        assert_eq!(
            producer.try_write(&readiness(99)),
            Ok(ControlRingWriteStatus::Written)
        );
    }

    #[test]
    fn notifications_are_consumed_before_their_dispatch() {
        let mut memory = ring_memory();
        let (notifications, producer) = ring(&mut memory);
        let producer = spin::Mutex::new(producer);
        producer.lock().try_write(&readiness(7)).expect("written");
        let dispatched = AtomicUsize::new(0);
        let receiver = Notifications {
            ring: Some(notifications),
        }
        .into_receiver(
            |_| {
                let mut producer = producer.lock();
                // Other threads' waits do not end for what this dispatches.
                assert!(!producer.has_unconsumed().expect("ring"));
                if dispatched.fetch_add(1, Ordering::Relaxed) == 0 {
                    // Published while dispatching: received in the same drain.
                    producer.try_write(&readiness(8)).expect("written");
                }
            },
            || panic!("receiving failed"),
        );
        receiver.drain();
        assert_eq!(dispatched.load(Ordering::Relaxed), 2);
        assert!(!producer.lock().has_unconsumed().expect("ring"));
    }

    #[test]
    fn a_drain_while_another_dispatches_leaves_it_to_that_one_in_order() {
        let mut memory = ring_memory();
        let (notifications, mut producer) = ring(&mut memory);
        let dispatched = spin::Mutex::new(Vec::new());
        let receiver = Notifications {
            ring: Some(notifications),
        }
        .into_receiver(
            |notification| {
                let BrokerNotification::Readiness(readiness) = notification;
                dispatched.lock().push(readiness.handle.0);
            },
            || panic!("receiving failed"),
        );
        // As if another thread dispatched.
        receiver.dispatching.store(true, Ordering::SeqCst);
        producer.try_write(&readiness(1)).expect("written");
        producer.try_write(&readiness(2)).expect("written");
        receiver.drain();
        assert!(dispatched.lock().is_empty());
        assert!(
            !producer.has_unconsumed().expect("ring"),
            "read, for other threads' waits"
        );
        producer.try_write(&readiness(3)).expect("written");
        // That thread, done, finds the request, and dispatches all, in order.
        receiver.dispatching.store(false, Ordering::SeqCst);
        assert!(receiver.requested.load(Ordering::SeqCst));
        receiver.drain();
        assert_eq!(*dispatched.lock(), [1, 2, 3]);
    }

    #[test]
    fn a_receive_failure_fails_the_association_once_and_stops_receiving() {
        let mut memory = ring_memory();
        let (notifications, mut producer) = ring(&mut memory);
        let dispatched = AtomicUsize::new(0);
        let failures = AtomicUsize::new(0);
        let receiver = Notifications {
            ring: Some(notifications),
        }
        .into_receiver(
            |_| {
                dispatched.fetch_add(1, Ordering::Relaxed);
            },
            || {
                failures.fetch_add(1, Ordering::Relaxed);
            },
        );

        producer.try_write(&readiness(7)).expect("written");
        receiver.drain();
        assert_eq!(dispatched.load(Ordering::Relaxed), 1);
        assert_eq!(failures.load(Ordering::Relaxed), 0);

        // Not a notification: as the userland receiver, fail rather than
        // panic, and receive nothing more.
        producer.try_write(&[0xff; 4]).expect("written");
        producer.try_write(&readiness(8)).expect("written");
        receiver.drain();
        assert_eq!(failures.load(Ordering::Relaxed), 1);
        receiver.drain();
        assert_eq!(dispatched.load(Ordering::Relaxed), 1);
        assert_eq!(failures.load(Ordering::Relaxed), 1);
    }
}
