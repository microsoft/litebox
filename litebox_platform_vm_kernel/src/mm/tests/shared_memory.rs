// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use crate::mm::pgtable::SHMEM;
use crate::mm::shared_memory::{MAX_SIZE, Reaper, SharedMemoryError, SharedMemoryFault, Shmem};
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
fn faults_map_the_memory_s_own_frames() {
    let before = live_frames();
    let memory = Memory::new(None);
    set_len(&memory, 2 * P).unwrap();
    let table = new_table();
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
    let reader = new_table();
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
fn shrinks_give_up_the_pages_past_the_end() {
    let before = live_frames();
    let memory = Memory::new(None);
    write_bytes(&memory, 0, &[0xFF; 3 * PAGE_SIZE]);
    let table = new_table();
    populate(&memory, &table, 1, RW, true).unwrap();
    let second = memory.frame_of(1).unwrap();

    // To the same size, a shrink clears what a mapping wrote past the end.
    set_len(&memory, P + 10).unwrap();
    // Safety: HostMemory uses PA == VA, and the frame is live.
    unsafe {
        (second.start_address().as_u64() as *mut u8)
            .add(20)
            .write(0xEE);
    }
    set_len(&memory, P + 10).unwrap();
    assert_eq!((byte(second, 9), byte(second, 20)), (0xFF, 0));

    set_len(&memory, P / 2).unwrap();
    assert_eq!(memory.frame_count(), 1);
    set_len(&memory, 3 * P).unwrap();
    assert!(
        read_bytes(&memory, P / 2, 2 * PAGE_SIZE)
            .iter()
            .all(|b| *b == 0)
    );
    drop((table, memory));
    assert_eq!(live_frames(), before);
}

#[test]
fn drops_outside_kernel_threads_leave_frames_to_the_reaper() {
    let before = live_frames();
    let reaper = Arc::new(Reaper::new(Arc::new(crate::kthread::WaitQueue::new())));
    let memory = Memory::new(Some(Arc::clone(&reaper)));
    write_bytes(&memory, 0, &[1; 3 * PAGE_SIZE]);
    let held = live_frames();
    drop(memory);
    assert_eq!((reaper.pending(), live_frames()), (1, held));
    reaper.reap();
    assert_eq!(live_frames(), before);
}
