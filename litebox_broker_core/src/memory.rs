// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The broker's record of each process's guest address space.
//!
//! The broker finds free ranges for new regions and keeps the only record of
//! them; the runner maps guest memory as recorded. The broker derives what
//! depends on the record, such as which segment attachments the process still
//! maps.

use alloc::collections::{BTreeMap, BTreeSet};

use litebox_broker_protocol::memory::{
    FindFreeRequest, MemoryError, Region, RegionAttributes, SetRegionRequest,
};
use litebox_broker_protocol::segment::AttachmentId;

use crate::{BrokerError, BrokerProcess};

/// The outcome of an address-space request.
pub type MemoryResult<T> = core::result::Result<T, MemoryError>;

/// One process's recorded guest regions.
#[derive(Clone, Default)]
pub(crate) struct AddressSpace {
    /// Regions by start, each with its end and attributes. Adjacent regions differ.
    regions: BTreeMap<u64, (u64, RegionAttributes)>,
    /// How many regions map each attachment.
    attachment_regions: BTreeMap<AttachmentId, u64>,
    /// Attachments that lost a region since the last change ended.
    touched: BTreeSet<AttachmentId>,
}

impl AddressSpace {
    /// The record a child that inherits the address space starts with.
    pub(crate) fn copy_for_child(&self) -> Self {
        Self {
            touched: BTreeSet::new(),
            ..self.clone()
        }
    }

    fn put(&mut self, start: u64, end: u64, attributes: RegionAttributes) {
        if let Some(id) = attributes.attachment {
            *self.attachment_regions.entry(id).or_default() += 1;
        }
        self.regions.insert(start, (end, attributes));
    }

    fn take(&mut self, start: u64) -> Option<(u64, RegionAttributes)> {
        let (end, attributes) = self.regions.remove(&start)?;
        if let Some(id) = attributes.attachment {
            self.touched.insert(id);
            if let Some(count) = self.attachment_regions.get_mut(&id) {
                *count -= 1;
                if *count == 0 {
                    self.attachment_regions.remove(&id);
                }
            }
        }
        Some((end, attributes))
    }

    /// Forgets whatever `start..end` maps, splitting the regions that straddle it.
    fn clear(&mut self, start: u64, end: u64) {
        if let Some((&before, &(before_end, attributes))) = self.regions.range(..start).next_back()
            && before_end > start
        {
            self.take(before);
            self.put(before, start, attributes);
            if before_end > end {
                self.put(end, before_end, attributes);
                return;
            }
        }
        let inside: alloc::vec::Vec<u64> =
            self.regions.range(start..end).map(|(&s, _)| s).collect();
        for region in inside {
            if let Some((region_end, attributes)) = self.take(region)
                && region_end > end
            {
                self.put(end, region_end, attributes);
            }
        }
    }

    /// Merges the region at `start` with identical neighbors that touch it.
    fn coalesce(&mut self, mut start: u64) {
        let Some(&(mut end, attributes)) = self.regions.get(&start) else {
            return;
        };
        if let Some((&before, &(before_end, before_attributes))) =
            self.regions.range(..start).next_back()
            && before_end == start
            && before_attributes == attributes
        {
            self.take(before);
            self.take(start);
            start = before;
            self.put(start, end, attributes);
        }
        if let Some(&(after_end, after_attributes)) = self.regions.get(&end)
            && after_attributes == attributes
        {
            self.take(end);
            self.take(start);
            end = after_end;
            self.put(start, end, attributes);
        }
    }

    /// Whether any region maps attachment `id`.
    pub(crate) fn maps_attachment(&self, id: AttachmentId) -> bool {
        self.attachment_regions.contains_key(&id)
    }

    /// Takes the attachments that lost their last region since the last change ended.
    fn take_vacated(&mut self) -> alloc::vec::Vec<AttachmentId> {
        let touched = core::mem::take(&mut self.touched);
        (touched.into_iter())
            .filter(|id| !self.attachment_regions.contains_key(id))
            .collect()
    }

    /// Finds a free range as `request` asks, as `litebox_common_linux`'s
    /// `FreeRangeRequest` does.
    fn find_free(&self, request: FindFreeRequest) -> Option<u64> {
        let FindFreeRequest {
            start,
            end,
            length,
            alignment,
            top_down,
            guard,
        } = request;
        if !alignment.is_power_of_two() || length == 0 {
            return None;
        }
        let low_limit = start.checked_next_multiple_of(alignment)?;
        let high_limit = end;
        if high_limit.checked_sub(low_limit)? < length {
            return None;
        }
        let find_in_gap = |gap: core::ops::Range<u64>| {
            let start = if top_down {
                gap.end.checked_sub(length)? & !(alignment - 1)
            } else {
                gap.start.checked_next_multiple_of(alignment)?
            };
            (start >= gap.start && start.checked_add(length)? <= gap.end).then_some(start)
        };
        // A region that grows down also blocks the guard gap below its start.
        let blocked = |(&start, &(end, attributes)): (&u64, &(u64, RegionAttributes))| {
            let guard = if attributes.grows_down { guard } else { 0 };
            start.saturating_sub(guard).min(high_limit)..end.max(low_limit)
        };
        if top_down {
            let mut boundary = high_limit;
            for blocked in self.regions.iter().rev().map(blocked) {
                if let Some(start) = find_in_gap(blocked.end..boundary) {
                    return Some(start);
                }
                boundary = blocked.start;
            }
            find_in_gap(low_limit..boundary)
        } else {
            let mut boundary = low_limit;
            for blocked in self.regions.iter().map(blocked) {
                if let Some(start) = find_in_gap(boundary..blocked.start) {
                    return Some(start);
                }
                boundary = blocked.end;
            }
            find_in_gap(boundary..high_limit)
        }
    }

    fn next(&self, address: u64) -> Option<Region> {
        let found = (self.regions.range(..=address).next_back())
            .filter(|(_, (end, _))| *end > address)
            .or_else(|| self.regions.range(address..).next());
        found.map(|(&start, &(end, attributes))| Region {
            start,
            end,
            attributes,
        })
    }
}

/// Records what `request`'s range of `process`'s address space now holds. A
/// region that maps an attachment places it, if it is pending.
pub fn set_region(
    process: &BrokerProcess,
    request: SetRegionRequest,
) -> crate::Result<MemoryResult<()>> {
    let SetRegionRequest {
        start,
        end,
        attributes,
    } = request;
    if start >= end {
        return Ok(Err(MemoryError::InvalidArgument));
    }
    let mut memory = process.memory.lock();
    // A change splits at most one region in two, and adds at most one more.
    let regions = memory.regions.len() as u64;
    if attributes.is_some()
        && regions.saturating_add(2) > process.core.limits.max_memory_regions_per_process
    {
        return Ok(Err(MemoryError::NoSpace));
    }
    if let Some(id) = attributes.and_then(|attributes| attributes.attachment) {
        let mut segments = process.segments.lock();
        if segments.is_closed() {
            return Err(BrokerError::PeerClosed);
        }
        if segments.bind(id, start).is_err() {
            return Ok(Err(MemoryError::InvalidArgument));
        }
    }
    memory.clear(start, end);
    if let Some(attributes) = attributes {
        memory.put(start, end, attributes);
        memory.coalesce(start);
    }
    Ok(Ok(()))
}

/// Ends a change to `process`'s address space: the placed attachments that no
/// region maps any more end.
pub fn end_change(process: &BrokerProcess) -> crate::Result<MemoryResult<()>> {
    let mut memory = process.memory.lock();
    let vacated = memory.take_vacated();
    if !vacated.is_empty() {
        process.segments.lock().end(process, vacated);
    }
    Ok(Ok(()))
}

/// Finds a free range in `process`'s address space as `request` asks.
pub fn find_free(
    process: &BrokerProcess,
    request: FindFreeRequest,
) -> crate::Result<MemoryResult<Option<u64>>> {
    Ok(Ok(process.memory.lock().find_free(request)))
}

/// Reads the first recorded region of `process` that ends past `address`.
pub fn next_region(
    process: &BrokerProcess,
    address: u64,
) -> crate::Result<MemoryResult<Option<Region>>> {
    Ok(Ok(process.memory.lock().next(address)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BrokerCoreLimits, CallerCredential, PolicyEngine,
        fs::{
            errors::MapSharedError,
            shared_storage::{
                CreateSharedMemoryError, HostHandle, SharedFileMemory, SharedFileMemoryProvider,
                SharedFileObject,
            },
            storage::MemoryStorage,
        },
        object::ObjectRights,
        random::TestRandomProvider,
        segment,
        test_support::TestBrokerBuilder,
    };
    use alloc::{boxed::Box, sync::Arc, vec::Vec};
    use litebox_broker_protocol::memory::RegionAccess;
    use litebox_broker_protocol::process::AllocateChildRequest;
    use litebox_broker_protocol::segment::{GetSegmentRequest, SegmentError, SegmentId};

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

    const PAGE: u64 = 0x1000;

    fn process(limits: BrokerCoreLimits) -> (crate::test_support::TestBroker, Arc<BrokerProcess>) {
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_limits(limits)
        .with_random_provider(Arc::new(TestRandomProvider))
        .with_segment_memory_provider(Arc::new(Provider))
        .build()
        .unwrap();
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        process.complete_start().unwrap();
        (broker, process)
    }

    fn segment(p: &BrokerProcess) -> SegmentId {
        let request = GetSegmentRequest {
            key: 0,
            size: 2 * PAGE,
            mode: 0o600,
            create: true,
            exclusive: false,
        };
        segment::get(p, request).unwrap().unwrap()
    }

    fn attach(p: &BrokerProcess, id: SegmentId) -> AttachmentId {
        let attached = segment::attach(p, id, |_, _, _| Ok(1)).unwrap();
        attached.unwrap().attachment
    }

    fn attributes(attachment: Option<AttachmentId>) -> RegionAttributes {
        RegionAttributes {
            access: RegionAccess::READ | RegionAccess::WRITE,
            shared: attachment.is_some(),
            attachment,
            grows_down: false,
            data: [0; 32],
        }
    }

    fn set(
        p: &BrokerProcess,
        pages: core::ops::Range<u64>,
        attributes: Option<RegionAttributes>,
    ) -> MemoryResult<()> {
        let request = SetRegionRequest {
            start: pages.start * PAGE,
            end: pages.end * PAGE,
            attributes,
        };
        set_region(p, request).unwrap()
    }

    fn map(p: &BrokerProcess, pages: core::ops::Range<u64>, attachment: Option<AttachmentId>) {
        set(p, pages, Some(attributes(attachment))).unwrap();
        end_change(p).unwrap().unwrap();
    }

    fn unmap(p: &BrokerProcess, pages: core::ops::Range<u64>) {
        set(p, pages, None).unwrap();
        end_change(p).unwrap().unwrap();
    }

    fn attachments(p: &BrokerProcess, id: SegmentId) -> u64 {
        segment::status(p, id).unwrap().unwrap().attachments
    }

    fn regions(p: &BrokerProcess) -> Vec<(u64, u64)> {
        let mut found = Vec::new();
        let mut at = 0;
        while let Some(region) = next_region(p, at).unwrap().unwrap() {
            found.push((region.start / PAGE, region.end / PAGE));
            at = region.end;
        }
        found
    }

    #[test]
    fn an_attachment_ends_with_its_last_region() {
        let (_broker, p) = process(BrokerCoreLimits::DEFAULT);
        let id = segment(&p);
        let attachment = attach(&p, id);
        map(&p, 10..12, Some(attachment));
        unmap(&p, 10..11);
        assert_eq!(attachments(&p, id), 1);
        unmap(&p, 11..12);
        assert_eq!(attachments(&p, id), 0);
        assert_eq!(regions(&p), []);
    }

    #[test]
    fn an_attachment_ends_only_once_a_change_ends() {
        let (_broker, p) = process(BrokerCoreLimits::DEFAULT);
        let id = segment(&p);
        let attachment = attach(&p, id);
        map(&p, 10..12, Some(attachment));
        // A change that unmaps the attachment's pages, then maps them again elsewhere in the range.
        set(&p, 10..12, None).unwrap();
        set(&p, 11..12, Some(attributes(Some(attachment)))).unwrap();
        end_change(&p).unwrap().unwrap();
        assert_eq!(attachments(&p, id), 1);
        unmap(&p, 0..20);
        assert_eq!(attachments(&p, id), 0);
    }

    #[test]
    fn pending_attachments_end_only_when_released() {
        let (_broker, p) = process(BrokerCoreLimits::DEFAULT);
        let id = segment(&p);
        let pending = attach(&p, id);
        map(&p, 0..4, None);
        unmap(&p, 0..20);
        assert_eq!(attachments(&p, id), 1);
        assert_eq!(segment::release(&p, pending).unwrap(), Ok(()));
        assert_eq!(attachments(&p, id), 0);
        // Only a pending attachment of the caller's can be released, or mapped.
        let placed = attach(&p, id);
        map(&p, 0..1, Some(placed));
        assert_eq!(
            segment::release(&p, placed).unwrap(),
            Err(SegmentError::InvalidArgument)
        );
        assert_eq!(
            set(&p, 2..3, Some(attributes(Some(AttachmentId(99))))),
            Err(MemoryError::InvalidArgument)
        );
    }

    #[test]
    fn detach_finds_the_newest_mapped_attachment_at_its_base() {
        let (_broker, p) = process(BrokerCoreLimits::DEFAULT);
        let id = segment(&p);
        let older = attach(&p, id);
        map(&p, 10..12, Some(older));
        unmap(&p, 10..11);
        let newer = attach(&p, id);
        map(&p, 10..11, Some(newer));
        assert_eq!(segment::detach(&p, 10 * PAGE).unwrap(), Ok(newer));
        unmap(&p, 10..11);
        assert_eq!(attachments(&p, id), 1);
        assert_eq!(segment::detach(&p, 10 * PAGE).unwrap(), Ok(older));
        unmap(&p, 11..12);
        assert_eq!(
            segment::detach(&p, 10 * PAGE).unwrap(),
            Err(SegmentError::InvalidArgument)
        );
        assert_eq!(attachments(&p, id), 0);
    }

    #[test]
    fn a_child_inherits_the_record_and_its_attachments() {
        let (_broker, parent) = process(BrokerCoreLimits::DEFAULT);
        let id = segment(&parent);
        let attachment = attach(&parent, id);
        map(&parent, 10..12, Some(attachment));
        let pending = attach(&parent, id);
        let child = parent
            .allocate_child_process(AllocateChildRequest {
                inherit_address_space: true,
                ..AllocateChildRequest::default()
            })
            .unwrap()
            .process_id;
        let child = parent.take_child_process(child).unwrap();
        child.complete_start().unwrap();
        assert_eq!(attachments(&parent, id), 3);
        assert_eq!(regions(&child), [(10, 12)]);
        unmap(&child, 10..12);
        assert_eq!(attachments(&parent, id), 2);
        // The child has no pending attachments of its parent's.
        assert_eq!(
            segment::release(&child, pending).unwrap(),
            Err(SegmentError::InvalidArgument)
        );
    }

    #[test]
    fn regions_coalesce_and_are_bounded() {
        let (_broker, p) = process(BrokerCoreLimits {
            max_memory_regions_per_process: 4,
            ..BrokerCoreLimits::DEFAULT
        });
        map(&p, 0..2, None);
        map(&p, 2..4, None);
        assert_eq!(regions(&p), [(0, 4)]);
        unmap(&p, 1..2);
        assert_eq!(regions(&p), [(0, 1), (2, 4)]);
        assert_eq!(set(&p, 10..11, Some(attributes(None))), Ok(()));
        assert_eq!(
            set(&p, 20..21, Some(attributes(None))),
            Err(MemoryError::NoSpace)
        );
        assert_eq!(set(&p, 3..3, None), Err(MemoryError::InvalidArgument));
    }

    #[test]
    fn free_ranges_skip_regions_and_guard_gaps() {
        let (_broker, p) = process(BrokerCoreLimits::DEFAULT);
        let stack = RegionAttributes {
            grows_down: true,
            ..attributes(None)
        };
        map(&p, 2..4, None);
        set(&p, 10..12, Some(stack)).unwrap();
        let find = |length: u64, top_down: bool| {
            let request = FindFreeRequest {
                start: PAGE,
                end: 16 * PAGE,
                length: length * PAGE,
                alignment: PAGE,
                top_down,
                guard: 3 * PAGE,
            };
            find_free(&p, request)
                .unwrap()
                .unwrap()
                .map(|start| start / PAGE)
        };
        assert_eq!(find(1, false), Some(1));
        assert_eq!(find(3, false), Some(4));
        // The guard gap below the stack keeps pages 7 to 9 free, so four pages fit only above it.
        assert_eq!(find(4, false), Some(12));
        assert_eq!(find(4, true), Some(12));
        assert_eq!(find(5, true), None);
    }
}
