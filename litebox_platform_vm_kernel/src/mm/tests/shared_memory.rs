// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use crate::mm::pgtable::SHMEM;
use crate::mm::shared_memory::{
    MAX_SIZE, RELEASE_BATCH, Reaper, SharedMemoryError, SharedMemoryFault, Shmem,
};
use std::sync::Arc;

type Memory = Shmem<HostMemory>;

const START: usize = 0x1_0000;
const P: u64 = PAGE_SIZE as u64;

fn shared(flags: VmFlags) -> PageTableFlags {
    vmflags_to_pteflags(flags | VmFlags::VM_SHARED)
}

fn write_bytes(memory: &Memory, offset: u64, bytes: &[u8]) {
    // Safety: nothing shrinks the memory meanwhile.
    assert_eq!(unsafe { memory.write_at(offset, &bytes) }, Ok(bytes.len()));
}

fn read_bytes(memory: &Memory, offset: u64, length: usize) -> Vec<u8> {
    let mut bytes = std::vec![0xAA; length];
    // Safety: nothing shrinks the memory meanwhile.
    let read = unsafe { memory.read_at(offset, &mut bytes.as_mut_slice()) }.unwrap();
    bytes.truncate(read);
    bytes
}

fn set_len(memory: &Memory, len: u64) -> Result<(), SharedMemoryError> {
    // Safety: nothing reads or writes the memory meanwhile.
    unsafe { memory.set_len(len) }
}

/// Faults page `index` in at page `index` from [`START`].
fn populate(
    memory: &Memory,
    table: &TestPageTable,
    index: u64,
    flags: VmFlags,
    write: bool,
) -> Result<(), SharedMemoryFault> {
    let page = Page::containing_address(VirtAddr::new(START as u64 + index * P));
    // Safety: host test; the table is never loaded.
    unsafe { memory.populate(table, page, index * P, shared(flags), write) }
}

/// Attaches `table`, which maps the memory from [`START`] at byte 0.
fn attach(memory: &Memory, table: &Arc<TestPageTable>) {
    memory.attach(table).unwrap();
    let view = START..address(1024);
    memory
        .add_view(&Arc::downgrade(table), view, START)
        .unwrap();
}

/// A memory of `pages` pages, mapped read-write by an attached table with page
/// `populated` faulted in.
fn mapped_memory(pages: u64, populated: u64) -> (Memory, Arc<TestPageTable>) {
    let memory = Memory::new(None);
    set_len(&memory, pages * P).unwrap();
    let table = Arc::new(new_table());
    attach(&memory, &table);
    populate(&memory, &table, populated, RW, true).unwrap();
    (memory, table)
}

fn address(index: u64) -> usize {
    START + usize::try_from(index * P).unwrap()
}

fn byte(frame: PhysFrame<Size4KiB>, offset: usize) -> u8 {
    // Safety: HostMemory uses PA == VA, and the frame is live.
    unsafe { ((frame.start_address().as_u64() as *const u8).add(offset)).read() }
}

#[test]
fn reads_and_writes_are_pread_and_pwrite() {
    let before = live_frames();
    let memory = Memory::new(None);
    // A write past the end grows the memory, leaving a hole of zeros.
    write_bytes(&memory, P + 10, b"hello");
    assert_eq!(memory.len(), P + 15);
    assert_eq!(memory.frame_count(), 1);
    let all = read_bytes(&memory, 0, 2 * PAGE_SIZE);
    assert_eq!(all.len(), PAGE_SIZE + 15);
    assert!(all[..PAGE_SIZE + 10].iter().all(|b| *b == 0));
    assert_eq!(&all[PAGE_SIZE + 10..], b"hello");
    write_bytes(&memory, P - 2, b"abcd");
    assert_eq!(read_bytes(&memory, P - 2, 4), b"abcd");
    // Safety: nothing shrinks the memory meanwhile.
    let written = unsafe { memory.write_at(MAX_SIZE, &&b"x"[..]) };
    assert_eq!(written, Err(SharedMemoryError::TooLarge));
    drop(memory);
    assert_eq!(live_frames(), before);
}

#[test]
fn writable_shared_memory_frames_cannot_be_pinned() {
    let (_memory, table) = mapped_memory(1, 0);
    let pages = range(START, 1);
    assert!(table.pin(pages).is_none());

    // Safety: the leaf is present and the mapping stays unchanged.
    unsafe { table.pin_lazily(pages) };
    let page = Page::containing_address(VirtAddr::new(START as u64));
    // Safety: the page is in the lazy pin and already present.
    let result = unsafe { table.pinned_frame(page) };
    assert!(matches!(result, Err(PageFaultError::AccessError(_))));
    table.unpin(pages);
}

#[test]
fn faults_map_the_memory_s_own_frames() {
    let before = live_frames();
    let memory = Memory::new(None);
    set_len(&memory, 2 * P).unwrap();
    let table = Arc::new(new_table());
    attach(&memory, &table);
    populate(&memory, &table, 0, RW, false).unwrap();
    check_mapped(&table, address(0), shared(RW) | SHMEM);
    let frame = memory.frame_of(0).unwrap();
    assert_eq!(mapped_frame(&table, address(0)), frame);
    write(frame, 7);
    assert_eq!(read_bytes(&memory, 0, 1), [7]);
    assert_eq!(
        populate(&memory, &table, 2, RW, false),
        Err(SharedMemoryFault::BeyondEnd)
    );
    let reader = Arc::new(new_table());
    attach(&memory, &reader);
    populate(&memory, &reader, 0, VmFlags::VM_READ, false).unwrap();
    assert_eq!(
        populate(&memory, &reader, 0, VmFlags::VM_READ, true),
        Err(SharedMemoryFault::AccessDenied)
    );
    // Leaves keep the frames past the memory.
    drop(memory);
    assert_eq!(read(frame), 7);
    drop((table, reader));
    assert_eq!(live_frames(), before);
    assert_eq!(shared_frames(), 0);
}

#[test]
fn clones_refault_shared_memory_and_keep_nothing_a_shrink_revoked() {
    let (memory, parent) = mapped_memory(2, 0);
    populate(&memory, &parent, 1, RW, true).unwrap();
    set_len(&memory, P).unwrap();
    let child = Arc::new(clone(&parent));
    check_unmapped(&child, address(0));
    attach(&memory, &child);
    populate(&memory, &child, 0, RW, true).unwrap();
    assert_eq!(Some(mapped_frame(&child, address(0))), memory.frame_of(0));
    // A shrink finds the leaf it refaulted.
    set_len(&memory, 0).unwrap();
    check_unmapped(&child, address(0));
}

#[test]
fn shrinks_flush_pages_past_the_end_everywhere_before_returning() {
    let before = live_frames();
    let memory = Memory::new(None);
    write_bytes(&memory, 0, &[0xFF; 3 * PAGE_SIZE]);
    let tables = [Arc::new(new_table()), Arc::new(new_table())];
    for table in &tables {
        attach(&memory, table);
        for index in 0..3 {
            populate(&memory, table, index, RW, true).unwrap();
        }
    }
    let first = memory.frame_of(0).unwrap();
    take_flushes();
    let mapped = live_frames();

    // A truncate to the same size clears what a mapping wrote past the end,
    // and takes nothing out.
    set_len(&memory, 3 * P - P / 2).unwrap();
    let last = memory.frame_of(2).unwrap();
    // Safety: HostMemory uses PA == VA, and the frame is live.
    unsafe {
        (last.start_address().as_u64() as *mut u8)
            .add(PAGE_SIZE - 1)
            .write(0xEE);
    }
    set_len(&memory, 3 * P - P / 2).unwrap();
    assert_eq!((byte(last, PAGE_SIZE - 1), take_flushes().len()), (0, 0));
    set_len(&memory, P / 2).unwrap();
    assert_eq!(byte(first, PAGE_SIZE / 2), 0);
    for table in &tables {
        check_mapped(table, address(0), shared(RW) | SHMEM);
        check_unmapped(table, address(1));
        check_unmapped(table, address(2));
    }
    // Flushed with the frames live, then freed.
    let flushes = take_flushes();
    assert_eq!(flushes.len(), 2);
    assert!(
        flushes
            .iter()
            .all(|(_, pages, live)| *pages == span(address(1), 2) && *live == mapped)
    );
    assert_eq!(live_frames(), mapped - 2);
    set_len(&memory, 2 * P).unwrap();
    assert_eq!(read_bytes(&memory, P, 1), [0]);
    drop((tables, memory));
    assert_eq!(live_frames(), before);
    assert_eq!(shared_frames(), 0);
}

#[test]
fn shrinks_walk_views_at_their_offsets_in_batches() {
    let (memory, table) = mapped_memory(300, 0);
    // Pages 2 and 3 again from page 400.
    let second = address(400);
    let base = second.wrapping_sub(2 * PAGE_SIZE);
    memory
        .add_view(&Arc::downgrade(&table), second..address(402), base)
        .unwrap();
    for index in 1..300 {
        populate(&memory, &table, index, RW, false).unwrap();
    }
    let page = |address: usize, offset: u64| {
        let page = Page::containing_address(VirtAddr::new(address as u64));
        // Safety: host test; the table is never loaded.
        unsafe { memory.populate(&table, page, offset, shared(RW), false) }.unwrap();
    };
    page(second, 2 * P);
    page(address(401), 3 * P);
    set_len(&memory, 3 * P).unwrap();
    for index in (3..300).chain([401]) {
        check_unmapped(&table, address(index));
    }
    check_mapped(&table, second, shared(RW) | SHMEM);
}

#[test]
fn drops_outside_kernel_threads_leave_frames_to_the_reaper() {
    let before = live_frames();
    let reaper = Arc::new(Reaper::new(Arc::new(crate::kthread::WaitQueue::new())));
    let memory = Memory::new(Some(Arc::clone(&reaper)));
    write_bytes(&memory, 0, &std::vec![1; 1024 * PAGE_SIZE]);
    // Sparse past the end of a batch's walk, so that batches may free none.
    for i in 0..40 {
        write_bytes(&memory, (2000 + i * 700) * P, &[1]);
    }
    let held = live_frames();
    drop(memory);
    assert_eq!((reaper.is_idle(), live_frames()), (false, held));
    assert!(reaper.reap(1));
    assert!(held - live_frames() <= RELEASE_BATCH);
    // Each call resumes where the last stopped.
    let mut calls = 1;
    while reaper.reap(1) {
        calls += 1;
        assert!(calls < 1000, "no progress");
    }
    assert!(reaper.is_idle());
    assert_eq!(live_frames(), before);
}
