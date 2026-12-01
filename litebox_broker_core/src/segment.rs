// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Keyed shared segments.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};
use core::ops::Range;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use spin::{Mutex, MutexGuard};

use crate::{
    BrokerCoreLimits, BrokerError, BrokerProcess,
    fs::shared_storage::{CreateSharedMemoryError, SharedFileMemoryProvider, SharedFileObject},
    id::{IdAllocator, MAX_ALLOCATED_ID},
    object::ObjectRights,
    pid_namespace::PerNamespaceIds,
    quota,
};
use litebox_broker_protocol::{
    fs::MapFileResponse,
    segment::{
        AttachSegmentRequest, AttachedSegment, GetSegmentRequest, SegmentAreas, SegmentError,
        SegmentId, SegmentInfo, SegmentSlotStatus, SegmentSlotStatusRequest, SegmentStatus,
        SetSegmentRequest,
    },
    shared_futex::SharedMemoryId,
};

use litebox_broker_protocol::segment::SEGMENT_PAGE_SIZE as PAGE_SIZE;

// Guests see IDs as non-negative `int`s.
const _: () = assert!(MAX_ALLOCATED_ID <= i32::MAX.cast_unsigned());
// Guests also see slots as non-negative `int`s.
const MAX_SLOTS: u32 = i32::MAX.cast_unsigned();

/// The outcome of a segment operation.
pub type SegmentResult<T> = core::result::Result<T, SegmentError>;

/// Broker-wide keyed shared segment state.
pub(crate) struct SegmentService {
    /// Also bounds how many segments exist at once.
    ids: Arc<SegmentIds>,
    /// Page-rounded bytes of the live segments.
    bytes: Arc<AtomicU64>,
    /// Creates segment storage, if the deployment has any.
    provider: Option<Arc<dyn SharedFileMemoryProvider>>,
}

impl SegmentService {
    pub(crate) fn new(
        limits: &BrokerCoreLimits,
        provider: Option<Arc<dyn SharedFileMemoryProvider>>,
    ) -> crate::Result<Self> {
        Ok(Self {
            ids: Arc::new(SegmentIds::new(limits.max_segments)?),
            bytes: Arc::new(AtomicU64::new(0)),
            provider,
        })
    }
}

/// Broker-wide segment IDs.
///
/// IDs are unique across namespaces, so an attachment that outlives a
/// namespace switch still names one segment. The ID range is much wider than
/// the live-segment cap, and freed IDs are reused only after every other free
/// ID, so churn neither exhausts them nor quickly recycles a stale one.
struct SegmentIds {
    max: usize,
    allocator: Mutex<IdAllocator>,
}

impl SegmentIds {
    /// Allows up to `max` live segments; zero disables segments.
    fn new(max: usize) -> crate::Result<Self> {
        Self::with_id_range(max, MAX_ALLOCATED_ID)
    }

    /// Allows up to `max` live segments, with IDs in `1..=last_id`.
    fn with_id_range(max: usize, last_id: u32) -> crate::Result<Self> {
        Ok(Self {
            max,
            allocator: Mutex::new(IdAllocator::new(last_id)?),
        })
    }

    fn reserve(self: &Arc<Self>) -> Outcome<IdLease> {
        if self.max == 0 {
            return Err(SegmentError::Unavailable.into());
        }
        let mut allocator = self.allocator.lock();
        if allocator.allocated() >= self.max {
            return Err(SegmentError::NoSpace.into());
        }
        let id = allocator.allocate().map_err(|error| match error {
            BrokerError::ResourceExhausted => Failure::Segment(SegmentError::NoSpace),
            error => Failure::Broker(error),
        })?;
        Ok(IdLease {
            ids: Arc::clone(self),
            id,
        })
    }
}

/// A reserved ID, freed when its segment is dropped.
struct IdLease {
    ids: Arc<SegmentIds>,
    id: u32,
}

impl Drop for IdLease {
    fn drop(&mut self) {
        self.ids.allocator.lock().release(self.id);
    }
}

/// A segment's share of its creator's job's and the broker's budgets,
/// released when the segment is freed.
// TODO: Runners keep delivered backing objects after their segment is freed and
// this charge refunded, so the byte limits do not bound the host memory that a
// misbehaving runner holds; bounding it needs a way to revoke deliveries.
struct SegmentCharge {
    job_segments: Arc<AtomicUsize>,
    job_bytes: Arc<AtomicU64>,
    broker_bytes: Arc<AtomicU64>,
    bytes: u64,
}

impl SegmentCharge {
    /// Charges one segment of `bytes` to `process`'s job and the broker, or
    /// fails with `NoSpace` and charges nothing.
    fn reserve(process: &BrokerProcess, bytes: u64) -> SegmentResult<Self> {
        let limits = process.core.limits;
        let job = &process.job;
        let broker_bytes = &process.core.segments.bytes;
        if !quota::try_increment(&job.segments, limits.max_segments_per_job) {
            return Err(SegmentError::NoSpace);
        }
        if !quota::try_add(&job.segment_bytes, bytes, limits.max_segment_bytes_per_job) {
            job.segments.fetch_sub(1, Ordering::Relaxed);
            return Err(SegmentError::NoSpace);
        }
        if !quota::try_add(broker_bytes, bytes, limits.max_total_segment_bytes) {
            job.segment_bytes.fetch_sub(bytes, Ordering::Relaxed);
            job.segments.fetch_sub(1, Ordering::Relaxed);
            return Err(SegmentError::NoSpace);
        }
        Ok(Self {
            job_segments: Arc::clone(&job.segments),
            job_bytes: Arc::clone(&job.segment_bytes),
            broker_bytes: Arc::clone(broker_bytes),
            bytes,
        })
    }
}

impl Drop for SegmentCharge {
    fn drop(&mut self) {
        self.broker_bytes.fetch_sub(self.bytes, Ordering::Relaxed);
        self.job_bytes.fetch_sub(self.bytes, Ordering::Relaxed);
        self.job_segments.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Segment {
    status: SegmentStatus,
    /// Attaches delivering the backing object, which pin the segment like
    /// areas but are not counted in its metadata until delivered.
    delivering: u64,
    /// Page-rounded length of `backing`.
    length: u64,
    /// Where the segment is in its namespace's slots.
    slot: u32,
    creator: Arc<PerNamespaceIds>,
    last_operator: Option<Arc<PerNamespaceIds>>,
    memory: SharedMemoryId,
    backing: Arc<dyn SharedFileObject>,
    _id: IdLease,
    _charge: SegmentCharge,
}

impl Segment {
    fn ready_to_free(&self) -> bool {
        self.status.removed && self.status.attachments == 0 && self.delivering == 0
    }

    /// Fails with `NoSpace` unless `count` more areas or delivering attaches fit.
    fn check_room(&self, count: u64) -> SegmentResult<()> {
        self.status
            .attachments
            .checked_add(self.delivering)
            .and_then(|total| total.checked_add(count))
            .map(drop)
            .ok_or(SegmentError::NoSpace)
    }

    /// Counts `count` more areas mapped by `process`.
    fn record_attach(&mut self, process: &BrokerProcess, count: u64) {
        self.status.attachments += count;
        self.status.attach_time = now(process);
        self.last_operator = Some(Arc::clone(&process.ids));
    }

    /// Stops counting `count` areas that `process` no longer maps.
    fn record_detach(&mut self, process: &BrokerProcess, count: u64) {
        self.status.attachments -= count;
        self.status.detach_time = now(process);
        self.last_operator = Some(Arc::clone(&process.ids));
    }
}

fn now(process: &BrokerProcess) -> u64 {
    process.core.timer_provider.current_time().as_secs()
}

type Entry = Arc<Mutex<Segment>>;
type Namespace = Mutex<Registry>;

/// The live segments of one namespace.
#[derive(Default)]
struct Registry {
    segments: BTreeMap<SegmentId, Entry>,
    keys: BTreeMap<i32, SegmentId>,
    /// Small indexes that enumerate the segments, unlike their broker-wide IDs.
    slots: BTreeMap<u32, SegmentId>,
    /// Where the search for a free slot starts.
    next_slot: u32,
}

impl Registry {
    /// Takes the first free slot from `next_slot` on, wrapping around within
    /// `0..count`, so that a freed slot is reused only after the others.
    fn take_slot(&mut self, count: u32) -> Option<u32> {
        let slots = &self.slots;
        let free = |mut range: Range<u32>| range.find(|slot| !slots.contains_key(slot));
        let start = if self.next_slot < count {
            self.next_slot
        } else {
            0
        };
        let slot = free(start..count).or_else(|| free(0..start))?;
        self.next_slot = slot + 1;
        Some(slot)
    }

    /// Looks up `request.key`, returning `None` if it has no segment and
    /// `request` allows creating one.
    fn find(&self, request: GetSegmentRequest) -> Option<SegmentResult<SegmentId>> {
        let Some((&id, entry)) = self
            .keys
            .get(&request.key)
            .and_then(|id| self.segments.get_key_value(id))
        else {
            return (!request.create).then_some(Err(SegmentError::Missing));
        };
        Some(if request.create && request.exclusive {
            Err(SegmentError::Exists)
        } else if request.size > entry.lock().status.size {
            Err(SegmentError::InvalidArgument)
        } else {
            Ok(id)
        })
    }

    /// Frees segment `id`, which occupies `slot`.
    fn remove(&mut self, id: SegmentId, slot: u32) {
        self.segments.remove(&id);
        self.slots.remove(&slot);
    }

    /// Frees segment `id` if it is removed and nothing maps or pins it.
    fn prune(&mut self, id: SegmentId, segment: &Segment) {
        if segment.ready_to_free() {
            self.remove(id, segment.slot);
        }
    }
}

#[derive(Clone)]
struct SegmentRef {
    id: SegmentId,
    namespace: Weak<Namespace>,
    entry: Entry,
}

impl SegmentRef {
    fn update_and_prune(&self, update: impl FnOnce(&mut Segment)) {
        let namespace = self.namespace.upgrade();
        let mut registry = namespace.as_ref().map(|ns| ns.lock());
        let mut entry = self.entry.lock();
        update(&mut entry);
        if let Some(registry) = &mut registry {
            registry.prune(self.id, &entry);
        }
    }

    /// Ends an attach's delivery, counting it as one area mapped by `process`
    /// if `delivered` is set.
    fn end_delivery(&self, process: &BrokerProcess, delivered: bool) {
        self.update_and_prune(|entry| {
            entry.delivering -= 1;
            if delivered {
                entry.record_attach(process, 1);
            }
        });
    }

    fn record_detach(&self, process: &BrokerProcess, count: u64) {
        self.update_and_prune(|entry| entry.record_detach(process, count));
    }
}

#[derive(Clone)]
struct Attachment {
    segment: SegmentRef,
    /// How many areas the process maps.
    count: u64,
}

/// A process's segment namespace, and the areas of segments it maps.
#[derive(Default)]
pub(crate) struct ProcessSegments {
    // Lock order: process, namespace, segment, IDs. The registry owns all live
    // segments in it; mappings can outlive that namespace, but must not pin
    // unrelated segments in an otherwise dead namespace.
    namespace: Arc<Namespace>,
    attachments: BTreeMap<SegmentId, Attachment>,
    /// Attaches delivering a backing object, each about to add one area.
    attaching: u64,
    closed: bool,
}

impl ProcessSegments {
    /// Fails with `NoSpace` unless the process may map `count` more areas,
    /// besides those its attaches are delivering.
    fn check_room(&self, limits: &BrokerCoreLimits, count: u64) -> SegmentResult<()> {
        let areas = (self.attachments.values())
            .map(|a| a.count)
            .fold(self.attaching, u64::saturating_add);
        if count <= limits.max_segment_areas_per_process.saturating_sub(areas) {
            Ok(())
        } else {
            Err(SegmentError::NoSpace)
        }
    }

    /// Moves the process to a new, empty namespace. Its attachments live on.
    pub(crate) fn reset_namespace(&mut self) {
        self.namespace = Arc::default();
    }

    /// Creates segment state for a child, sharing its creator's namespace. It
    /// maps no areas unless it inherits them ([`inherit`]).
    pub(crate) fn new_for_child(&self) -> Self {
        Self {
            namespace: Arc::clone(&self.namespace),
            ..Self::default()
        }
    }

    /// Whether `other` is in the same namespace.
    #[cfg(test)]
    pub(crate) fn shares_namespace_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.namespace, &other.namespace)
    }

    /// Releases every area of `process` and leaves its namespace, refusing
    /// later requests.
    pub(crate) fn close(&mut self, process: &BrokerProcess) {
        if !self.closed {
            self.closed = true;
            for (_, a) in core::mem::take(&mut self.attachments) {
                a.segment.record_detach(process, a.count);
            }
            self.reset_namespace();
        }
    }
}

/// Why a request did not complete: an ordinary guest error, or a failure of
/// the request itself.
enum Failure {
    Segment(SegmentError),
    Broker(BrokerError),
}

impl From<SegmentError> for Failure {
    fn from(error: SegmentError) -> Self {
        Self::Segment(error)
    }
}

impl From<BrokerError> for Failure {
    fn from(error: BrokerError) -> Self {
        Self::Broker(error)
    }
}

type Outcome<T> = core::result::Result<T, Failure>;

fn finish<T>(outcome: Outcome<T>) -> crate::Result<SegmentResult<T>> {
    match outcome {
        Ok(value) => Ok(Ok(value)),
        Err(Failure::Segment(error)) => Ok(Err(error)),
        Err(Failure::Broker(error)) => Err(error),
    }
}

/// Looks up a key in `process`'s namespace, creating a zero-filled segment if
/// `request` allows.
pub fn get(
    process: &BrokerProcess,
    request: GetSegmentRequest,
) -> crate::Result<SegmentResult<SegmentId>> {
    finish(Caller::new(process).and_then(|caller| caller.get(request)))
}

/// Reads a segment's metadata, with process IDs as `process` sees them.
pub fn status(
    process: &BrokerProcess,
    id: SegmentId,
) -> crate::Result<SegmentResult<SegmentStatus>> {
    finish(Caller::new(process).and_then(|caller| caller.status(id)))
}

/// Reads the metadata of the segment in a slot of `process`'s namespace, with
/// process IDs as `process` sees them.
pub fn slot_status(
    process: &BrokerProcess,
    request: SegmentSlotStatusRequest,
) -> crate::Result<SegmentResult<SegmentSlotStatus>> {
    finish(Caller::new(process).and_then(|caller| caller.slot_status(request)))
}

/// Summarizes `process`'s namespace and the segment limits that apply to it:
/// the tighter of the broker's and its job's.
pub fn info(process: &BrokerProcess) -> crate::Result<SegmentResult<SegmentInfo>> {
    finish(Caller::new(process).and_then(|caller| caller.info()))
}

/// Changes a segment's permission bits.
pub fn set(
    process: &BrokerProcess,
    request: SetSegmentRequest,
) -> crate::Result<SegmentResult<()>> {
    finish(Caller::new(process).and_then(|caller| caller.set(request)))
}

/// Unpublishes a segment's key. Existing attachments keep it alive and
/// attachable by ID.
pub fn remove(process: &BrokerProcess, id: SegmentId) -> crate::Result<SegmentResult<()>> {
    finish(Caller::new(process).and_then(|caller| caller.remove(id)))
}

/// Attaches a segment, counting one more area of it mapped by `process`, and
/// lends `process` its backing object.
///
/// `deliver(object, writable, length)` lends the object to this association
/// only, attenuated to `writable`, and returns its delivery token. It runs
/// without broker locks held, while the segment stays pinned. A failed
/// delivery changes nothing.
pub fn attach(
    process: &BrokerProcess,
    request: AttachSegmentRequest,
    deliver: impl FnOnce(&dyn SharedFileObject, bool, u64) -> SegmentResult<u64>,
) -> crate::Result<SegmentResult<AttachedSegment>> {
    finish(Caller::new(process).and_then(|caller| caller.attach(request, deliver)))
}

/// Counts `areas.count` more areas of a segment that `process` already maps.
pub fn retain(process: &BrokerProcess, areas: SegmentAreas) -> crate::Result<SegmentResult<()>> {
    finish(Caller::new(process).and_then(|caller| caller.retain(areas)))
}

/// Stops counting `areas.count` areas of a segment that `process` no longer
/// maps, recording a detach.
pub fn release(process: &BrokerProcess, areas: SegmentAreas) -> crate::Result<SegmentResult<()>> {
    finish(Caller::new(process).and_then(|caller| caller.release(areas)))
}

/// Copies the areas of segments that `parent` maps to its new `child`, which
/// inherits its address space, or fails and copies none.
///
/// Callers hold `parent`'s state lock, which keeps `child` pending.
pub(crate) fn inherit(parent: &BrokerProcess, child: &BrokerProcess) -> crate::Result<()> {
    let parent_segments = parent.segments.lock();
    let mut dest = child.segments.lock();
    if parent_segments.closed || dest.closed {
        return Err(BrokerError::PeerClosed);
    }
    if !dest.attachments.is_empty() {
        return Err(BrokerError::Internal);
    }
    // Validate every count before making the first change. Hold segment locks
    // in ID order so concurrent inheritance cannot invalidate the checks.
    let mut inherited = alloc::vec::Vec::new();
    inherited
        .try_reserve_exact(parent_segments.attachments.len())
        .map_err(|_| BrokerError::OutOfMemory)?;
    for (id, a) in &parent_segments.attachments {
        let s = a.segment.entry.lock();
        s.check_room(a.count)
            .map_err(|_| BrokerError::ResourceExhausted)?;
        inherited.push((id, a, s));
    }
    for (id, a, mut s) in inherited {
        // Fork's implicit attaches count as the forking process's.
        s.record_attach(parent, a.count);
        dest.attachments.insert(*id, a.clone());
    }
    Ok(())
}

/// Locks `id`'s segment in `namespace`, then releases the namespace before
/// calling `f`.
fn with_segment<R>(
    namespace: &Namespace,
    id: SegmentId,
    f: impl FnOnce(&Entry, &mut Segment) -> Outcome<R>,
) -> Outcome<R> {
    let registry = namespace.lock();
    let entry = Arc::clone(
        registry
            .segments
            .get(&id)
            .ok_or(SegmentError::InvalidArgument)?,
    );
    let mut segment = entry.lock();
    drop(registry);
    f(&entry, &mut segment)
}

struct Caller<'a> {
    process: &'a BrokerProcess,
    can_write: bool,
}

impl<'a> Caller<'a> {
    fn new(process: &'a BrokerProcess) -> Outcome<Self> {
        let rights = process.require_object_rights(ObjectRights::WAIT)?;
        Ok(Self {
            process,
            can_write: rights.contains(ObjectRights::WRITE),
        })
    }

    fn now(&self) -> u64 {
        now(self.process)
    }

    /// Fails with `AccessDenied` if the association may not change segments.
    fn require_write(&self) -> SegmentResult<()> {
        if self.can_write {
            Ok(())
        } else {
            Err(SegmentError::AccessDenied)
        }
    }

    fn segments(&self) -> Outcome<MutexGuard<'_, ProcessSegments>> {
        let local = self.process.segments.lock();
        if local.closed {
            Err(BrokerError::PeerClosed.into())
        } else {
            Ok(local)
        }
    }

    fn namespace(&self) -> Outcome<Arc<Namespace>> {
        Ok(Arc::clone(&self.segments()?.namespace))
    }

    fn get(&self, request: GetSegmentRequest) -> Outcome<SegmentId> {
        let namespace = self.namespace()?;
        if request.key != 0
            && let Some(found) = namespace.lock().find(request)
        {
            return Ok(found?);
        }
        let limits = self.process.core.limits;
        if request.size == 0 || request.size > limits.max_segment_size {
            return Err(SegmentError::InvalidArgument.into());
        }
        self.require_write()?;
        let service = &self.process.core.segments;
        let provider = service
            .provider
            .as_deref()
            .ok_or(SegmentError::Unavailable)?;
        let length = request
            .size
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(SegmentError::InvalidArgument)?;
        let id = service.ids.reserve()?;
        let charge = SegmentCharge::reserve(self.process, length)?;
        // Without the namespace locked: storage creation calls into the host.
        let backing = provider
            .create_segment(usize::try_from(length).map_err(|_| SegmentError::InvalidArgument)?)
            .map_err(|error| match error {
                CreateSharedMemoryError::NoSpace => Failure::Segment(SegmentError::NoSpace),
                CreateSharedMemoryError::OutOfMemory => Failure::Broker(BrokerError::OutOfMemory),
                CreateSharedMemoryError::Io => Failure::Segment(SegmentError::Io),
                CreateSharedMemoryError::Unsupported => Failure::Segment(SegmentError::Unavailable),
            })?;
        let memory = crate::shared_futex::issue_shared_memory_id(self.process)?;
        let mut registry = namespace.lock();
        // Another request may have published the key in the meantime.
        if request.key != 0
            && let Some(found) = registry.find(request)
        {
            return Ok(found?);
        }
        let number = SegmentId(id.id);
        // Live segments never outnumber the slots, which `max_segments` IDs bound.
        let slot = registry
            .take_slot(
                u32::try_from(limits.max_segments)
                    .unwrap_or(MAX_SLOTS)
                    .min(MAX_SLOTS),
            )
            .ok_or(SegmentError::NoSpace)?;
        let now = self.now();
        registry.slots.insert(slot, number);
        registry.segments.insert(
            number,
            Arc::new(Mutex::new(Segment {
                status: SegmentStatus {
                    key: request.key,
                    size: request.size,
                    mode: request.mode & 0o777,
                    creator_pid: 0,
                    last_pid: 0,
                    attachments: 0,
                    change_time: now,
                    attach_time: 0,
                    detach_time: 0,
                    removed: false,
                },
                delivering: 0,
                length,
                slot,
                creator: Arc::clone(&self.process.ids),
                last_operator: None,
                memory,
                backing,
                _id: id,
                _charge: charge,
            })),
        );
        if request.key != 0 {
            registry.keys.insert(request.key, number);
        }
        Ok(number)
    }

    fn status(&self, id: SegmentId) -> Outcome<SegmentStatus> {
        self.status_in(&*self.namespace()?, id)
    }

    fn slot_status(&self, request: SegmentSlotStatusRequest) -> Outcome<SegmentSlotStatus> {
        let namespace = self.namespace()?;
        let id = *namespace
            .lock()
            .slots
            .get(&request.slot)
            .ok_or(SegmentError::InvalidArgument)?;
        let status = self.status_in(&namespace, id)?;
        Ok(SegmentSlotStatus { id, status })
    }

    fn info(&self) -> Outcome<SegmentInfo> {
        let namespace = self.namespace()?;
        let registry = namespace.lock();
        let bytes = registry
            .segments
            .values()
            .map(|entry| entry.lock().length)
            .fold(0, u64::saturating_add);
        let limits = self.process.core.limits;
        Ok(SegmentInfo {
            segments: u32::try_from(registry.segments.len()).unwrap_or(u32::MAX),
            bytes,
            highest_slot: registry.slots.last_key_value().map(|(&slot, _)| slot),
            max_segment_size: limits.max_segment_size,
            max_segments: u32::try_from(limits.max_segments.min(limits.max_segments_per_job))
                .unwrap_or(u32::MAX),
            max_total_bytes: limits
                .max_total_segment_bytes
                .min(limits.max_segment_bytes_per_job),
        })
    }

    /// Reads segment `id`'s metadata in `namespace`, with process IDs as the
    /// caller sees them.
    fn status_in(&self, namespace: &Namespace, id: SegmentId) -> Outcome<SegmentStatus> {
        with_segment(namespace, id, |_, s| {
            let namespace = self.process.pid_namespace();
            let mut status = s.status;
            status.creator_pid = s.creator.id_in_namespace(namespace).unwrap_or_default();
            status.last_pid = s
                .last_operator
                .as_ref()
                .and_then(|ids| ids.id_in_namespace(namespace))
                .unwrap_or_default();
            Ok(status)
        })
    }

    fn set(&self, request: SetSegmentRequest) -> Outcome<()> {
        with_segment(&*self.namespace()?, request.id, |_, s| {
            self.require_write()?;
            s.status.mode = request.mode & 0o777;
            s.status.change_time = self.now();
            Ok(())
        })
    }

    fn remove(&self, id: SegmentId) -> Outcome<()> {
        let namespace = self.namespace()?;
        let mut registry = namespace.lock();
        let entry = Arc::clone(
            registry
                .segments
                .get(&id)
                .ok_or(SegmentError::InvalidArgument)?,
        );
        let mut s = entry.lock();
        self.require_write()?;
        registry.keys.remove(&s.status.key);
        s.status.removed = true;
        s.status.key = 0;
        registry.prune(id, &s);
        Ok(())
    }

    fn attach(
        &self,
        request: AttachSegmentRequest,
        deliver: impl FnOnce(&dyn SharedFileObject, bool, u64) -> SegmentResult<u64>,
    ) -> Outcome<AttachedSegment> {
        let id = request.id;
        let namespace = {
            let mut local = self.segments()?;
            local.check_room(&self.process.core.limits, 1)?;
            local.attaching += 1;
            Arc::clone(&local.namespace)
        };
        let delivered = self.pin_and_deliver(&namespace, request, deliver);
        let mut local = self.process.segments.lock();
        local.attaching -= 1;
        let (segment, attached) = delivered?;
        if local.closed {
            segment.end_delivery(self.process, false);
            return Err(BrokerError::PeerClosed.into());
        }
        segment.end_delivery(self.process, true);
        local
            .attachments
            .entry(id)
            .or_insert(Attachment { segment, count: 0 })
            .count += 1;
        Ok(attached)
    }

    /// Pins segment `request.id` in `namespace` and delivers its backing
    /// object, returning the segment still pinned.
    fn pin_and_deliver(
        &self,
        namespace: &Arc<Namespace>,
        request: AttachSegmentRequest,
        deliver: impl FnOnce(&dyn SharedFileObject, bool, u64) -> SegmentResult<u64>,
    ) -> Outcome<(SegmentRef, AttachedSegment)> {
        let AttachSegmentRequest { id, writable } = request;
        let (segment, backing, length, memory, size) = with_segment(namespace, id, |entry, s| {
            if writable {
                self.require_write()?;
            }
            s.check_room(1)?;
            s.delivering += 1;
            let segment = SegmentRef {
                id,
                namespace: Arc::downgrade(namespace),
                entry: Arc::clone(entry),
            };
            Ok((
                segment,
                Arc::clone(&s.backing),
                s.length,
                s.memory,
                s.status.size,
            ))
        })?;
        // Without broker locks: delivery calls into the host.
        match deliver(&*backing, writable, length) {
            Ok(token) => Ok((
                segment,
                AttachedSegment {
                    mapping: MapFileResponse {
                        memory,
                        token,
                        writable,
                    },
                    size,
                },
            )),
            Err(error) => {
                segment.end_delivery(self.process, false);
                Err(error.into())
            }
        }
    }

    fn retain(&self, areas: SegmentAreas) -> Outcome<()> {
        let SegmentAreas { id, count } = areas;
        let mut local = self.segments()?;
        if count == 0 || !local.attachments.contains_key(&id) {
            return Err(SegmentError::InvalidArgument.into());
        }
        local.check_room(&self.process.core.limits, count)?;
        let held = local
            .attachments
            .get_mut(&id)
            .ok_or(SegmentError::InvalidArgument)?;
        let mut s = held.segment.entry.lock();
        s.check_room(count)?;
        s.record_attach(self.process, count);
        held.count += count;
        Ok(())
    }

    fn release(&self, areas: SegmentAreas) -> Outcome<()> {
        let SegmentAreas { id, count } = areas;
        let mut local = self.segments()?;
        let held = (local.attachments.get_mut(&id))
            .filter(|held| count != 0 && count <= held.count)
            .ok_or(SegmentError::InvalidArgument)?;
        held.segment.record_detach(self.process, count);
        held.count -= count;
        if held.count == 0 {
            local.attachments.remove(&id);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CallerCredential, PolicyEngine,
        fs::{
            errors::MapSharedError,
            shared_storage::{HostHandle, SharedFileMemory},
            storage::MemoryStorage,
        },
        random::TestRandomProvider,
        test_support::{ManualTimerProvider, TestBroker, TestBrokerBuilder},
    };
    use alloc::boxed::Box;
    use core::time::Duration;
    use litebox_broker_protocol::{
        ProcessId,
        process::{AllocateChildRequest, CreateNamespacesRequest, PidNamespaceOptions},
    };

    struct Provider;
    impl SharedFileObject for Provider {
        fn host_handle(&self, _: bool) -> Result<Box<dyn HostHandle + '_>, MapSharedError> {
            Err(MapSharedError::Unsupported)
        }
    }
    impl SharedFileMemoryProvider for Provider {
        fn create(&self) -> Result<SharedFileMemory, CreateSharedMemoryError> {
            Ok(SharedFileMemory {
                storage: Box::new(MemoryStorage::new(alloc::borrow::Cow::default())),
                object: Arc::new(Provider),
            })
        }
    }

    struct Setup {
        broker: TestBroker,
        clock: Arc<ManualTimerProvider>,
        root: Arc<BrokerProcess>,
    }

    fn setup_with(limits: BrokerCoreLimits) -> Setup {
        setup_with_provider(limits, Arc::new(Provider))
    }

    fn setup_with_provider(
        limits: BrokerCoreLimits,
        provider: Arc<dyn SharedFileMemoryProvider>,
    ) -> Setup {
        let clock = Arc::new(ManualTimerProvider::default());
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_limits(limits)
        .with_random_provider(Arc::new(TestRandomProvider))
        .with_timer_provider(clock.clone())
        .with_segment_memory_provider(provider)
        .build()
        .unwrap();
        let root = new_root(&broker);
        Setup {
            broker,
            clock,
            root,
        }
    }

    fn setup() -> Setup {
        setup_with(BrokerCoreLimits::DEFAULT)
    }

    fn new_root(broker: &TestBroker) -> Arc<BrokerProcess> {
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        root
    }

    /// Allocates a pending child, inheriting `parent`'s attachments if `inherit` is set.
    fn allocate_child(parent: &BrokerProcess, inherit: bool) -> ProcessId {
        parent
            .allocate_child_process(AllocateChildRequest {
                inherit_segment_attachments: inherit,
                ..AllocateChildRequest::default()
            })
            .unwrap()
            .process_id
    }

    fn new_child(parent: &BrokerProcess, inherit: bool) -> Arc<BrokerProcess> {
        let child = parent
            .take_child_process(allocate_child(parent, inherit))
            .unwrap();
        child.complete_start().unwrap();
        child
    }

    fn tick(clock: &ManualTimerProvider) {
        clock.advance(Duration::from_secs(1));
    }

    const fn request(key: i32, size: u64, create: bool, exclusive: bool) -> GetSegmentRequest {
        GetSegmentRequest {
            key,
            size,
            mode: 0o600,
            create,
            exclusive,
        }
    }
    fn lookup(p: &BrokerProcess, key: i32) -> SegmentResult<SegmentId> {
        get(p, request(key, 0, false, false)).unwrap()
    }
    fn create(p: &BrokerProcess, key: i32) -> SegmentId {
        get(p, request(key, 123, true, true)).unwrap().unwrap()
    }
    fn status_of(p: &BrokerProcess, id: SegmentId) -> SegmentStatus {
        status(p, id).unwrap().unwrap()
    }
    fn new_namespace(p: &BrokerProcess, target: ProcessId) -> crate::Result<()> {
        p.create_namespaces(CreateNamespacesRequest {
            process_id: target,
            children_pid_namespace: None,
            new_segment_namespace: true,
            copy_host_names: false,
            copy_mount_view: false,
        })
    }

    fn attach_with(
        p: &BrokerProcess,
        id: SegmentId,
        writable: bool,
        token: SegmentResult<u64>,
    ) -> SegmentResult<AttachedSegment> {
        attach(p, AttachSegmentRequest { id, writable }, |_, _, _| token).unwrap()
    }
    fn attach_one(p: &BrokerProcess, id: SegmentId, writable: bool) -> AttachedSegment {
        attach_with(p, id, writable, Ok(871)).unwrap()
    }
    fn held_count(p: &BrokerProcess, id: SegmentId) -> u64 {
        p.segments
            .lock()
            .attachments
            .get(&id)
            .map_or(0, |a| a.count)
    }
    fn retain_areas(p: &BrokerProcess, id: SegmentId, count: u64) -> SegmentResult<()> {
        retain(p, SegmentAreas { id, count }).unwrap()
    }
    fn release_areas(p: &BrokerProcess, id: SegmentId, count: u64) -> SegmentResult<()> {
        release(p, SegmentAreas { id, count }).unwrap()
    }

    #[test]
    fn segment_lifetime_across_namespaces() {
        let Setup {
            broker,
            root: parent,
            ..
        } = setup();
        let id = create(&parent, 91);
        assert_eq!(lookup(&parent, 91), Ok(id));
        assert_eq!(
            get(&parent, request(91, 0, true, true)).unwrap(),
            Err(SegmentError::Exists)
        );
        assert_eq!(
            get(&parent, request(91, 124, false, false)).unwrap(),
            Err(SegmentError::InvalidArgument)
        );
        let other = new_root(&broker);
        assert_eq!(
            status(&other, id).unwrap(),
            Err(SegmentError::InvalidArgument)
        );
        // A child shares its creator's namespace until it moves to a new one.
        let child = new_child(&parent, false);
        assert_eq!(lookup(&child, 91), Ok(id));
        new_namespace(&child, child.id()).unwrap();
        assert_eq!(
            status(&child, id).unwrap(),
            Err(SegmentError::InvalidArgument)
        );
        assert_ne!(id, create(&child, 91));
        remove(&parent, id).unwrap().unwrap();
        assert_eq!(
            status(&parent, id).unwrap(),
            Err(SegmentError::InvalidArgument)
        );
        assert_eq!(lookup(&parent, 91), Err(SegmentError::Missing));
        assert_ne!(id, create(&parent, 91));
    }

    #[test]
    fn setting_the_mode_is_a_change() {
        let Setup { root: p, clock, .. } = setup();
        let id = create(&p, 11);
        let created = status_of(&p, id);
        assert_eq!(created.creator_pid, p.id().0);
        assert_eq!(created.change_time, ManualTimerProvider::EPOCH_SECONDS);
        tick(&clock);
        assert_eq!(
            set(&p, SetSegmentRequest { id, mode: 0o1640 }).unwrap(),
            Ok(())
        );
        let s = status_of(&p, id);
        assert_eq!(
            (s.mode, s.change_time),
            (0o640, ManualTimerProvider::EPOCH_SECONDS + 1)
        );
    }

    #[test]
    fn slots_enumerate_a_namespace_and_are_reused_after_the_others() {
        let limits = BrokerCoreLimits {
            max_segments: 3,
            ..BrokerCoreLimits::DEFAULT
        };
        let Setup { root: p, .. } = setup_with(limits);
        let info_of = |p: &BrokerProcess| info(p).unwrap().unwrap();
        let at_slot = |p: &BrokerProcess, slot| {
            slot_status(p, SegmentSlotStatusRequest { slot })
                .unwrap()
                .map(|found| (found.id, found.status.size))
        };
        let empty = info_of(&p);
        assert_eq!(
            (empty.segments, empty.bytes, empty.highest_slot),
            (0, 0, None)
        );
        assert_eq!(empty.max_segments, 3);
        let first = create(&p, 0);
        let second = create(&p, 0);
        let info = info_of(&p);
        assert_eq!((info.segments, info.bytes), (2, 2 * PAGE_SIZE));
        assert_eq!(info.highest_slot, Some(1));
        assert_eq!(at_slot(&p, 0), Ok((first, 123)));
        assert_eq!(at_slot(&p, 1), Ok((second, 123)));
        assert_eq!(at_slot(&p, 2), Err(SegmentError::InvalidArgument));
        remove(&p, first).unwrap().unwrap();
        assert_eq!(at_slot(&p, 0), Err(SegmentError::InvalidArgument));
        // Linux: a freed slot is reused only after the others (`idr_alloc_cyclic`).
        let third = create(&p, 0);
        assert_eq!(at_slot(&p, 2).map(|(id, _)| id), Ok(third));
        let fourth = create(&p, 0);
        assert_eq!(at_slot(&p, 0).map(|(id, _)| id), Ok(fourth));
        assert_eq!(info_of(&p).highest_slot, Some(2));
        // Another namespace has slots of its own.
        new_namespace(&p, p.id()).unwrap();
        assert_eq!(info_of(&p).highest_slot, None);
        assert_eq!(at_slot(&p, 0), Err(SegmentError::InvalidArgument));
    }

    #[test]
    fn a_read_only_association_changes_no_segments() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::WAIT,
        ))
        .with_random_provider(Arc::new(TestRandomProvider))
        .with_segment_memory_provider(Arc::new(Provider))
        .build()
        .unwrap();
        let p = new_root(&broker);
        assert_eq!(
            get(&p, request(64, 123, true, true)).unwrap(),
            Err(SegmentError::AccessDenied)
        );
        assert_eq!(lookup(&p, 64), Err(SegmentError::Missing));
        assert!(matches!(
            new_namespace(&p, p.id()),
            Err(BrokerError::PolicyDenied)
        ));
    }

    #[test]
    fn segments_are_freed_with_their_namespace() {
        let limits =
            BrokerCoreLimits::DEFAULT.with_segment_limits((2, 2), (1 << 20, 1 << 20), 1 << 16);
        let Setup { broker, root, .. } = setup_with(limits);
        create(&root, 1);
        create(&root, 2);
        assert_eq!(
            get(&root, request(3, 123, true, true)).unwrap(),
            Err(SegmentError::NoSpace)
        );
        // Leaving its only namespace frees its segments.
        new_namespace(&root, root.id()).unwrap();
        create(&root, 1);
        create(&root, 2);
        // The last process of a namespace frees its segments as it exits.
        root.cleanup(true);
        let next = new_root(&broker);
        create(&next, 1);
        create(&next, 2);
    }

    #[test]
    fn segment_quotas_bound_each_job_and_the_broker() {
        const PAGE: u64 = PAGE_SIZE;
        let limits =
            BrokerCoreLimits::DEFAULT.with_segment_limits((4, 2), (5 * PAGE, 3 * PAGE), 2 * PAGE);
        let Setup { broker, root, .. } = setup_with(limits);
        let private = |size| request(0, size, true, false);
        assert_eq!(
            get(&root, private(2 * PAGE + 1)).unwrap(),
            Err(SegmentError::InvalidArgument)
        );
        let first = get(&root, private(2 * PAGE)).unwrap().unwrap();
        // The job's bytes.
        assert_eq!(
            get(&root, private(2 * PAGE)).unwrap(),
            Err(SegmentError::NoSpace)
        );
        get(&root, private(1)).unwrap().unwrap();
        // The job's count.
        assert_eq!(get(&root, private(1)).unwrap(), Err(SegmentError::NoSpace));
        let other_job = new_root(&broker.with_pid_namespace(Arc::clone(&broker.pid_namespace)));
        get(&other_job, private(PAGE + 1)).unwrap().unwrap();
        // The broker's bytes, though the job could hold more.
        assert_eq!(
            get(&other_job, private(1)).unwrap(),
            Err(SegmentError::NoSpace)
        );
        remove(&root, first).unwrap().unwrap();
        get(&other_job, private(1)).unwrap().unwrap();
    }

    #[test]
    fn the_creator_pid_follows_the_callers_pid_namespace() {
        let Setup { root: parent, .. } = setup();
        let id = create(&parent, 21);
        parent
            .create_namespaces(CreateNamespacesRequest {
                process_id: parent.id(),
                children_pid_namespace: Some(PidNamespaceOptions::default()),
                new_segment_namespace: false,
                copy_host_names: false,
                copy_mount_view: false,
            })
            .unwrap();
        let child = new_child(&parent, false);
        // The parent is not in the child's PID namespace.
        assert_eq!(status_of(&child, id).creator_pid, 0);
        assert_eq!(status_of(&parent, id).creator_pid, parent.id().0);
    }

    #[test]
    fn segment_storage_errors_preserve_classification() {
        struct FailingProvider(Mutex<Option<CreateSharedMemoryError>>);
        impl SharedFileMemoryProvider for FailingProvider {
            fn create(&self) -> Result<SharedFileMemory, CreateSharedMemoryError> {
                unreachable!("segment creation uses the fixed-length provider method")
            }

            fn create_segment(
                &self,
                len: usize,
            ) -> Result<Arc<dyn SharedFileObject>, CreateSharedMemoryError> {
                match *self.0.lock() {
                    Some(error) => Err(error),
                    None => Provider.create_segment(len),
                }
            }
        }

        let provider = Arc::new(FailingProvider(Mutex::new(Some(
            CreateSharedMemoryError::Io,
        ))));
        let limits = BrokerCoreLimits::DEFAULT.with_segment_limits(
            (1, 1),
            (PAGE_SIZE, PAGE_SIZE),
            PAGE_SIZE,
        );
        let Setup { root: p, .. } = setup_with_provider(limits, provider.clone());
        for (error, expected) in [
            (
                CreateSharedMemoryError::NoSpace,
                Ok(Err(SegmentError::NoSpace)),
            ),
            (
                CreateSharedMemoryError::OutOfMemory,
                Err(BrokerError::OutOfMemory),
            ),
            (CreateSharedMemoryError::Io, Ok(Err(SegmentError::Io))),
            (
                CreateSharedMemoryError::Unsupported,
                Ok(Err(SegmentError::Unavailable)),
            ),
        ] {
            *provider.0.lock() = Some(error);
            assert_eq!(get(&p, request(81, 123, true, true)), expected);
            assert_eq!(lookup(&p, 81), Err(SegmentError::Missing));
        }
        // Failed creations released their IDs and budgets.
        *provider.0.lock() = None;
        let id = create(&p, 81);
        assert_eq!(lookup(&p, 81), Ok(id));
    }

    #[test]
    fn segment_ids_are_bounded_and_reused_after_wrapping() {
        assert!(matches!(
            Arc::new(SegmentIds::new(0).unwrap()).reserve(),
            Err(Failure::Segment(SegmentError::Unavailable))
        ));
        // Two live segments, with IDs 1 to 3.
        let ids = Arc::new(SegmentIds::with_id_range(2, 3).unwrap());
        let first = ids.reserve().ok().unwrap();
        let second = ids.reserve().ok().unwrap();
        assert_eq!((first.id, second.id), (1, 2));
        assert!(matches!(
            ids.reserve(),
            Err(Failure::Segment(SegmentError::NoSpace))
        ));
        drop(first);
        // A freed ID waits until the others have been used, then wraps around.
        let last = ids.reserve().ok().unwrap();
        assert_eq!(last.id, 3);
        drop(last);
        assert_eq!(ids.reserve().ok().unwrap().id, 1);
    }

    #[test]
    fn attachments_outlive_namespace_moves_and_fork() {
        let Setup { root: parent, .. } = setup();
        let id = create(&parent, 91);
        let attached = attach_one(&parent, id, true);
        assert_eq!(attached.size, 123);
        assert!(attached.mapping.writable);
        let child = new_child(&parent, true);
        let inherited = status_of(&parent, id);
        assert_eq!(inherited.attachments, 2);
        // Linux: fork's implicit attach runs as the parent (ipc/shm.c `shm_open`).
        assert_eq!(inherited.last_pid, parent.id().0);
        let ro = attach_one(&child, id, false);
        assert_eq!(attached.mapping.memory, ro.mapping.memory);
        assert!(!ro.mapping.writable);
        new_namespace(&child, child.id()).unwrap();
        assert_eq!(
            status(&child, id).unwrap(),
            Err(SegmentError::InvalidArgument)
        );
        remove(&parent, id).unwrap().unwrap();
        assert!(status_of(&parent, id).removed);
        assert_eq!(lookup(&parent, 91), Err(SegmentError::Missing));
        let replacement = create(&parent, 91);
        assert_ne!(id, replacement);
        // The child's areas outlive its move to another namespace.
        assert_eq!(release_areas(&child, id, 1), Ok(()));
        assert_eq!(status_of(&parent, id).attachments, 2);
        child.cleanup(true);
        assert_eq!(status_of(&parent, id).attachments, 1);
        assert_eq!(release_areas(&parent, id, 1), Ok(()));
        assert_eq!(
            status(&parent, id).unwrap(),
            Err(SegmentError::InvalidArgument)
        );
        assert_eq!(status_of(&parent, replacement).attachments, 0);
    }

    #[test]
    fn attaches_deliver_their_access() {
        let Setup { root: p, .. } = setup();
        let id = create(&p, 11);
        let delivered_access = |writable| {
            let mut delivered = None;
            attach(
                &p,
                AttachSegmentRequest { id, writable },
                |_, writable, _| {
                    delivered = Some(writable);
                    Ok(1)
                },
            )
            .unwrap()
            .unwrap();
            delivered
        };
        assert_eq!(delivered_access(false), Some(false));
        assert_eq!(delivered_access(true), Some(true));
    }

    #[test]
    fn a_failed_delivery_changes_nothing() {
        let Setup { root: p, clock, .. } = setup();
        let id = create(&p, 41);
        let before = status_of(&p, id);
        tick(&clock);
        assert_eq!(
            attach_with(&p, id, true, Err(SegmentError::Io)),
            Err(SegmentError::Io)
        );
        assert_eq!(status_of(&p, id), before);
        assert_eq!(held_count(&p, id), 0);
        attach_one(&p, id, true);
        let after = status_of(&p, id);
        assert_eq!(after.attachments, 1);
        assert_eq!(after.last_pid, p.id().0);
        assert_eq!(after.attach_time, before.change_time + 1);
        assert_eq!(after.detach_time, 0);
    }

    #[test]
    fn delivery_keeps_a_removed_segment_alive() {
        let Setup { root: p, .. } = setup();
        for delivered in [true, false] {
            let id = create(&p, 51);
            let request = AttachSegmentRequest {
                id,
                writable: false,
            };
            let result = attach(&p, request, |_, _, _| {
                remove(&p, id).unwrap().unwrap();
                assert!(status_of(&p, id).removed);
                if delivered {
                    Ok(1)
                } else {
                    Err(SegmentError::Io)
                }
            })
            .unwrap();
            assert_eq!(result.is_ok(), delivered);
            if delivered {
                assert_eq!(status_of(&p, id).attachments, 1);
                assert_eq!(release_areas(&p, id, 1), Ok(()));
            }
            assert_eq!(status(&p, id).unwrap(), Err(SegmentError::InvalidArgument));
        }
    }

    #[test]
    fn closing_during_delivery_unpins_the_segment() {
        let Setup { root: p, .. } = setup();
        let q = new_child(&p, false);
        let id = create(&p, 52);
        let request = AttachSegmentRequest {
            id,
            writable: false,
        };
        let result = attach(&q, request, |_, _, _| {
            q.segments.lock().close(&q);
            Ok(1)
        });
        assert!(matches!(result, Err(BrokerError::PeerClosed)));
        remove(&p, id).unwrap().unwrap();
        assert_eq!(status(&p, id).unwrap(), Err(SegmentError::InvalidArgument));
    }

    #[test]
    fn a_process_maps_at_most_its_limit_of_areas() {
        let Setup { root: p, .. } = setup_with(BrokerCoreLimits {
            max_segment_areas_per_process: 3,
            ..BrokerCoreLimits::DEFAULT
        });
        let id = create(&p, 62);
        attach_one(&p, id, true);
        assert_eq!(retain_areas(&p, id, 3), Err(SegmentError::NoSpace));
        assert_eq!(retain_areas(&p, id, 2), Ok(()));
        assert_eq!(retain_areas(&p, id, 1), Err(SegmentError::NoSpace));
        assert_eq!(attach_with(&p, id, true, Ok(1)), Err(SegmentError::NoSpace));
        // The limit is per process.
        let other = new_child(&p, false);
        attach_one(&other, id, true);
        assert_eq!(release_areas(&p, id, 1), Ok(()));
        attach_one(&p, id, true);
        assert_eq!(status_of(&p, id).attachments, 4);
    }

    #[test]
    fn only_held_areas_are_retained_or_released() {
        let Setup { root: p, .. } = setup();
        let id = create(&p, 61);
        assert_eq!(retain_areas(&p, id, 1), Err(SegmentError::InvalidArgument));
        assert_eq!(release_areas(&p, id, 1), Err(SegmentError::InvalidArgument));
        attach_one(&p, id, true);
        assert_eq!(retain_areas(&p, id, 0), Err(SegmentError::InvalidArgument));
        assert_eq!(release_areas(&p, id, 0), Err(SegmentError::InvalidArgument));
        assert_eq!(release_areas(&p, id, 2), Err(SegmentError::InvalidArgument));
        assert_eq!(retain_areas(&p, id, u64::MAX), Err(SegmentError::NoSpace));
        assert_eq!(status_of(&p, id).attachments, 1);
        assert_eq!(release_areas(&p, id, 1), Ok(()));
        assert_eq!(held_count(&p, id), 0);
        assert_eq!(retain_areas(&p, id, 1), Err(SegmentError::InvalidArgument));
    }

    #[test]
    fn areas_record_attaches_and_detaches() {
        let Setup {
            root: parent,
            clock,
            ..
        } = setup();
        let id = create(&parent, 71);
        attach_one(&parent, id, true);
        let child = new_child(&parent, true);
        tick(&clock);
        // Linux: a split opens a VMA as the splitting process (`shm_open`).
        assert_eq!(retain_areas(&child, id, 1), Ok(()));
        let split = status_of(&parent, id);
        assert_eq!(split.attachments, 3);
        assert_eq!(split.last_pid, child.id().0);
        assert_eq!(split.attach_time, ManualTimerProvider::EPOCH_SECONDS + 1);
        assert_eq!(split.detach_time, 0);
        tick(&clock);
        assert_eq!(release_areas(&parent, id, 1), Ok(()));
        let detached = status_of(&parent, id);
        assert_eq!(detached.attachments, 2);
        assert_eq!(detached.last_pid, parent.id().0);
        assert_eq!(detached.detach_time, ManualTimerProvider::EPOCH_SECONDS + 2);
        assert_eq!(detached.attach_time, split.attach_time);
        assert_eq!(held_count(&child, id), 2);
    }

    #[test]
    fn only_inheriting_children_start_with_areas() {
        let Setup { root: parent, .. } = setup();
        let id = create(&parent, 72);
        attach_one(&parent, id, true);
        retain_areas(&parent, id, 2).unwrap();
        let plain = new_child(&parent, false);
        assert_eq!(held_count(&plain, id), 0);
        let forked = new_child(&parent, true);
        assert_eq!(held_count(&forked, id), 3);
        assert_eq!(status_of(&parent, id).attachments, 6);
    }

    #[test]
    fn a_child_inherits_all_areas_or_none() {
        let Setup { root: parent, .. } = setup_with(BrokerCoreLimits {
            max_segment_areas_per_process: u64::MAX,
            ..BrokerCoreLimits::DEFAULT
        });
        let first = create(&parent, 73);
        let second = create(&parent, 74);
        attach_one(&parent, first, true);
        attach_one(&parent, second, true);
        // The parent maps `u64::MAX` areas, which its child could not add to the second segment.
        retain_areas(&parent, second, u64::MAX - 2).unwrap();
        let inherited = parent.allocate_child_process(AllocateChildRequest {
            inherit_segment_attachments: true,
            ..AllocateChildRequest::default()
        });
        assert!(matches!(inherited, Err(BrokerError::ResourceExhausted)));
        assert_eq!(status_of(&parent, first).attachments, 1);
        assert_eq!(status_of(&parent, second).attachments, u64::MAX - 1);
    }

    #[test]
    fn owner_death_releases_taken_failed_child_attachments() {
        let Setup { root: parent, .. } = setup();
        let id = create(&parent, 61);
        attach_one(&parent, id, true);
        let child_id = allocate_child(&parent, true);
        let child = parent.take_child_process(child_id).unwrap();
        assert_eq!(status_of(&parent, id).attachments, 2);
        parent.handle_owner_death();
        assert_eq!(child.startup_result(), Some(Err(BrokerError::PeerClosed)));
        assert_eq!(status_of(&parent, id).attachments, 1);
    }

    #[test]
    fn a_removed_segment_keeps_its_slot_while_attached() {
        let Setup { root: p, .. } = setup();
        let at_slot = |slot| {
            slot_status(&p, SegmentSlotStatusRequest { slot })
                .unwrap()
                .map(|found| found.id)
        };
        let id = create(&p, 0);
        attach_one(&p, id, true);
        remove(&p, id).unwrap().unwrap();
        assert_eq!(at_slot(0), Ok(id));
        assert_eq!(release_areas(&p, id, 1), Ok(()));
        assert_eq!(at_slot(0), Err(SegmentError::InvalidArgument));
    }

    #[test]
    fn an_attached_segment_outlives_its_namespace() {
        let limits =
            BrokerCoreLimits::DEFAULT.with_segment_limits((2, 2), (1 << 20, 1 << 20), 1 << 16);
        let Setup { root, .. } = setup_with(limits);
        let attached = create(&root, 1);
        create(&root, 2);
        attach_one(&root, attached, true);
        // Leaving its only namespace frees the unattached segment but not the attached one.
        new_namespace(&root, root.id()).unwrap();
        let fresh = create(&root, 1);
        assert_eq!(
            get(&root, request(2, 123, true, true)).unwrap(),
            Err(SegmentError::NoSpace)
        );
        assert_eq!(release_areas(&root, attached, 1), Ok(()));
        assert_ne!(create(&root, 2), fresh);
    }

    #[test]
    fn the_last_pid_follows_the_callers_pid_namespace() {
        let Setup { root: parent, .. } = setup();
        let id = create(&parent, 21);
        parent
            .create_namespaces(CreateNamespacesRequest {
                process_id: parent.id(),
                children_pid_namespace: Some(PidNamespaceOptions::default()),
                new_segment_namespace: false,
                copy_host_names: false,
                copy_mount_view: false,
            })
            .unwrap();
        let child_id = parent
            .allocate_child_process(AllocateChildRequest::default())
            .unwrap()
            .process_id;
        let child = parent.take_child_process(child_id).unwrap();
        child.complete_start().unwrap();
        attach_one(&child, id, false);
        assert_eq!(status_of(&child, id).last_pid, child.id().0);
        assert_eq!(status_of(&parent, id).last_pid, child_id.0);
        assert_ne!(child_id, child.id());
    }
}
