// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Mach IPC, MIG, Mach VM, and process-syscall behavior, driven through the
//! syscall dispatcher like guest code.

use super::*;
use litebox_common_macos::{
    errno::Errno,
    mach::{
        MACH_PORT_DEAD, MACH_PORT_QLIMIT_KERNEL, MACH_PORT_UREFS_MAX, MachMsgHeader,
        MachMsgPortDescriptor, MachPortOptions, mpo, msg_return, msg_type, msgh_bits, port_right,
    },
    syscall::{MachPortName, mach_trap, nr},
};

const CARRY: u64 = 1 << 29;

/// Every trap leaves the name table's reverse index and free list consistent.
pub(super) fn trap(task: &Task<Platform>, number: u32, args: &[usize]) -> usize {
    let mut ctx = PtRegs::default();
    ctx.regs[16] = 0u32.wrapping_sub(number) as usize;
    ctx.regs[..args.len()].copy_from_slice(args);
    task.handle_syscall_request(&mut ctx);
    task.global.ipc.lock().check_index();
    ctx.regs[0]
}

pub(super) fn kr(task: &Task<Platform>, number: u32, args: &[usize]) -> KernReturn {
    KernReturn::from_raw(i32::try_from(trap(task, number, args)).unwrap())
}

pub(super) fn bsd(task: &Task<Platform>, number: usize, args: &[usize]) -> Result<usize, usize> {
    let mut ctx = PtRegs::default();
    ctx.regs[16] = number;
    ctx.regs[..args.len()].copy_from_slice(args);
    task.handle_syscall_request(&mut ctx);
    if ctx.pstate & CARRY == 0 {
        Ok(ctx.regs[0])
    } else {
        Err(ctx.regs[0])
    }
}

pub(super) fn new_task() -> Task<Platform> {
    task(MacosShimBuilder::new(Platform::new()).build())
}

pub(super) fn guest_page(task: &Task<Platform>) -> usize {
    let own = trap(task, mach_trap::TASK_SELF, &[]);
    let mut address = 0usize;
    assert_eq!(
        kr(
            task,
            mach_trap::MACH_VM_ALLOCATE,
            &[own, (&raw mut address) as usize, PAGE_SIZE, 1]
        ),
        KernReturn::SUCCESS
    );
    address
}

/// `mach_msg2` with a scalar buffer, as libsyscall packs it.
#[expect(clippy::too_many_arguments)]
fn msg2(
    task: &Task<Platform>,
    buffer: &mut [u8],
    options: u64,
    header: MachMsgHeader,
    send_size: u32,
    descriptors: u32,
    receive_name: u32,
    receive_size: u32,
) -> u32 {
    buffer[..24].copy_from_slice(zerocopy::IntoBytes::as_bytes(&header));
    msg2_at(
        task,
        buffer.as_mut_ptr() as usize,
        options,
        header,
        send_size,
        descriptors,
        receive_name,
        receive_size,
        0,
    )
}

/// `mach_msg2` with the message buffer at guest address `data` and a send or receive timeout
/// in milliseconds.
#[expect(clippy::too_many_arguments)]
fn msg2_at(
    task: &Task<Platform>,
    data: usize,
    options: u64,
    header: MachMsgHeader,
    send_size: u32,
    descriptors: u32,
    receive_name: u32,
    receive_size: u32,
    timeout: u32,
) -> u32 {
    let pack =
        |low: u32, high: u32| usize::try_from(u64::from(high) << 32 | u64::from(low)).unwrap();
    let result = trap(
        task,
        mach_trap::MACH_MSG2,
        &[
            data,
            usize::try_from(options).unwrap(),
            pack(header.bits, send_size),
            pack(header.remote_port, header.local_port),
            pack(header.voucher_port, header.id.cast_unsigned()),
            pack(descriptors, receive_name),
            pack(receive_size, 0),
            timeout as usize,
        ],
    );
    u32::try_from(result).unwrap()
}

fn header_of(buffer: &[u8]) -> MachMsgHeader {
    zerocopy::FromBytes::read_from_bytes(&buffer[..24]).unwrap()
}

pub(super) fn construct(task: &Task<Platform>, flags: u32) -> u32 {
    let options = MachPortOptions {
        flags,
        ..Default::default()
    };
    construct_with(task, &options)
}

pub(super) fn construct_with(task: &Task<Platform>, options: &MachPortOptions) -> u32 {
    let mut name = 0u32;
    let own = trap(task, mach_trap::TASK_SELF, &[]);
    assert_eq!(
        kr(
            task,
            mach_trap::MACH_PORT_CONSTRUCT,
            &[
                own,
                core::ptr::from_ref(options) as usize,
                0x1234,
                core::ptr::from_mut(&mut name) as usize,
            ],
        ),
        KernReturn::SUCCESS
    );
    name
}

#[test]
fn self_traps_name_one_send_right_per_object() {
    let task = new_task();
    let own = trap(&task, mach_trap::TASK_SELF, &[]);
    // The first name in a fresh space, like a native task's mach_task_self().
    assert_eq!(own, 0x103);
    assert_eq!(trap(&task, mach_trap::TASK_SELF, &[]), own);
    let thread = trap(&task, mach_trap::THREAD_SELF, &[]);
    let host = trap(&task, mach_trap::HOST_SELF, &[]);
    assert!(thread != own && host != own && host != thread);
    // Each trap added a user reference: two deallocations release the name,
    // after which it no longer names the task.
    for _ in 0..2 {
        assert_eq!(
            kr(&task, mach_trap::MACH_PORT_DEALLOCATE, &[own, own]),
            KernReturn::SUCCESS
        );
    }
    assert_eq!(
        kr(&task, mach_trap::MACH_PORT_DEALLOCATE, &[own, host]),
        KernReturn::from_raw(msg_return::SEND_INVALID_DEST.cast_signed())
    );
    let own = trap(&task, mach_trap::TASK_SELF, &[]);
    // ipc_entry_claim reuses the released index with the next generation.
    assert_eq!(own, 0x113);
    assert_eq!(
        kr(&task, mach_trap::MACH_PORT_DEALLOCATE, &[own, 0x103]),
        KernReturn::INVALID_NAME
    );
    // A name that is not a task port is not a valid target.
    assert_eq!(
        kr(&task, mach_trap::MACH_PORT_DEALLOCATE, &[host, own]),
        KernReturn::from_raw(msg_return::SEND_INVALID_DEST.cast_signed())
    );
    assert_eq!(
        kr(&task, mach_trap::MACH_PORT_DEALLOCATE, &[own, 0xdead_0003]),
        KernReturn::INVALID_NAME
    );
    // MACH_PORT_NULL and MACH_PORT_DEAD deallocate trivially.
    assert_eq!(
        kr(&task, mach_trap::MACH_PORT_DEALLOCATE, &[own, 0]),
        KernReturn::SUCCESS
    );
}

#[test]
fn port_rights_follow_xnu_reference_rules() {
    let task = new_task();
    let own = trap(&task, mach_trap::TASK_SELF, &[]);
    let receive = construct(&task, mpo::INSERT_SEND_RIGHT) as usize;
    // Send references: add, reject underflow, drop to zero (receive remains).
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_MOD_REFS,
            &[own, receive, port_right::SEND as usize, 2]
        ),
        KernReturn::SUCCESS
    );
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_MOD_REFS,
            &[
                own,
                receive,
                port_right::SEND as usize,
                (-4i32).cast_unsigned() as usize
            ]
        ),
        KernReturn::INVALID_VALUE
    );
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_MOD_REFS,
            &[
                own,
                receive,
                port_right::SEND as usize,
                (-3i32).cast_unsigned() as usize
            ]
        ),
        KernReturn::SUCCESS
    );
    assert_eq!(
        kr(&task, mach_trap::MACH_PORT_DEALLOCATE, &[own, receive]),
        KernReturn::INVALID_RIGHT
    );
    // MAKE_SEND inserts a send right under the receive right's name only.
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_INSERT_RIGHT,
            &[own, receive, receive, msg_type::MAKE_SEND as usize]
        ),
        KernReturn::SUCCESS
    );
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_INSERT_RIGHT,
            &[own, 0x7_0003, receive, msg_type::MAKE_SEND as usize]
        ),
        KernReturn::RIGHT_EXISTS
    );
    // Destroying the receive right with the send right's reference.
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_DESTRUCT,
            &[own, receive, (-1i32).cast_unsigned() as usize, 0]
        ),
        KernReturn::SUCCESS
    );
    assert_eq!(
        kr(&task, mach_trap::MACH_PORT_DEALLOCATE, &[own, receive]),
        KernReturn::INVALID_NAME
    );

    // A guarded port needs its guard; other port types and bad options fail.
    let guarded = construct(&task, mpo::CONTEXT_AS_GUARD) as usize;
    assert_eq!(
        kr(&task, mach_trap::MACH_PORT_DESTRUCT, &[own, guarded, 0, 1]),
        KernReturn::INVALID_ARGUMENT
    );
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_MOD_REFS,
            &[
                own,
                guarded,
                port_right::RECEIVE as usize,
                (-1i32).cast_unsigned() as usize
            ]
        ),
        KernReturn::INVALID_RIGHT
    );
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_DESTRUCT,
            &[own, guarded, 0, 0x1234]
        ),
        KernReturn::SUCCESS
    );
    for flags in [mpo::SERVICE_PORT, 0x4_0000, mpo::QLIMIT] {
        let options = MachPortOptions {
            flags,
            qlimit: 4096,
            ..Default::default()
        };
        let mut name = 0u32;
        assert_ne!(
            kr(
                &task,
                mach_trap::MACH_PORT_CONSTRUCT,
                &[
                    own,
                    core::ptr::from_ref(&options) as usize,
                    0,
                    core::ptr::from_mut(&mut name) as usize
                ]
            ),
            KernReturn::SUCCESS
        );
        assert_eq!(name, 0);
    }
    // Dead names come from mach_port_allocate.
    let mut dead = 0u32;
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_ALLOCATE,
            &[
                own,
                port_right::DEAD_NAME as usize,
                core::ptr::from_mut(&mut dead) as usize
            ]
        ),
        KernReturn::SUCCESS
    );
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_DEALLOCATE,
            &[own, dead as usize]
        ),
        KernReturn::SUCCESS
    );
}

/// Of two receivers racing for one message, one gets it and the other times out.
#[test]
fn racing_receivers_for_one_message_never_report_an_invalid_name() {
    use crate::syscalls::mm::hook;
    let task = new_task();
    let port = construct(&task, mpo::INSERT_SEND_RIGHT);
    assert_eq!(
        simple_send(&task, msg_type::COPY_SEND, port, 0, 0),
        msg_return::SUCCESS
    );
    let receive = |task: &Task<Platform>| receive_now(task, port, &mut [0u8; 256]);
    let racer = task.new_sibling(0);
    let (go, start) = std::sync::mpsc::channel::<()>();
    let (report, held) = std::sync::mpsc::channel::<bool>();
    let (finish, finished) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let racer = scope.spawn(move || {
            <Platform as litebox::platform::ThreadProvider>::run_test_thread(|| {
                start.recv_timeout(BOUND).unwrap();
                report.send(racer.global.ipc.try_lock().is_none()).unwrap();
                let result = receive(&racer);
                // Only a hook that let this racer run first waits for this.
                let _ = finish.send(());
                result
            })
        });
        let mut go = Some(go);
        task.global.mapping_hook.set(move |point| {
            if point == hook::Point::MessageFound
                && let Some(go) = go.take()
            {
                go.send(()).unwrap();
                // A racer that can take the IPC lock may receive before this receiver resumes.
                if !held.recv_timeout(BOUND).unwrap() {
                    finished.recv_timeout(BOUND).unwrap();
                }
            }
        });
        let received = receive(&task);
        task.global.mapping_hook.clear();
        assert_eq!(
            (received, racer.join().unwrap()),
            (msg_return::SUCCESS, msg_return::RCV_TIMED_OUT)
        );
    });
}

#[test]
fn mach_msg_queues_messages_and_send_once_notifications() {
    const ID: i32 = 0x4242;
    let task = new_task();
    let port = construct(&task, mpo::INSERT_SEND_RIGHT);
    let reply = u32::try_from(trap(&task, mach_trap::MACH_REPLY_PORT, &[])).unwrap();
    let mut buffer = [0u8; 256];
    buffer[24..28].copy_from_slice(&7u32.to_ne_bytes());
    let send = MachMsgHeader {
        bits: msgh_bits::ports(msg_type::COPY_SEND, msg_type::MAKE_SEND_ONCE),
        size: 0,
        remote_port: port,
        local_port: reply,
        voucher_port: 0,
        id: ID,
    };
    assert_eq!(
        msg2(&task, &mut buffer, 1, send, 28, 0, 0, 0),
        msg_return::SUCCESS
    );
    // An audit trailer (MACH_RCV_TRAILER_ELEMENTS(3)) is too large for 40 bytes.
    let audit_trailer = 3 << 24;
    let receive_header = MachMsgHeader::default();
    assert_eq!(
        msg2(
            &task,
            &mut buffer,
            2 | 4 | audit_trailer,
            receive_header,
            0,
            0,
            port,
            40
        ),
        msg_return::RCV_TOO_LARGE
    );
    assert_eq!(header_of(&buffer).size, 28);
    buffer.fill(0);
    assert_eq!(
        msg2(
            &task,
            &mut buffer,
            2 | audit_trailer,
            receive_header,
            0,
            0,
            port,
            256
        ),
        msg_return::SUCCESS
    );
    let received = header_of(&buffer);
    assert_eq!(received.id, ID);
    assert_eq!(received.size, 28);
    assert_eq!(received.local_port, port);
    assert_eq!(
        received.bits,
        msgh_bits::ports(msg_type::PORT_SEND_ONCE, msg_type::PORT_SEND)
    );
    assert_eq!(buffer[24..28], 7u32.to_ne_bytes());
    // The trailer: format 0, 52 bytes, seqno 0, sender uid/gid, audit pid.
    let trailer = &buffer[28..80];
    assert_eq!(trailer[4..8], 52u32.to_ne_bytes());
    assert_eq!(trailer[12..16], 1000u32.to_ne_bytes());
    assert_eq!(trailer[40..44], 2u32.to_ne_bytes());
    // Dropping the received send-once right notifies the reply port.
    let own = trap(&task, mach_trap::TASK_SELF, &[]);
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_DEALLOCATE,
            &[own, received.remote_port as usize]
        ),
        KernReturn::SUCCESS
    );
    assert_eq!(
        msg2(&task, &mut buffer, 2, receive_header, 0, 0, reply, 256),
        msg_return::SUCCESS
    );
    // MACH_NOTIFY_SEND_ONCE.
    assert_eq!(header_of(&buffer).id, 0o107);
    // Empty queue with a zero timeout; bad names; bad destinations.
    assert_eq!(
        msg2(
            &task,
            &mut buffer,
            2 | 0x100,
            receive_header,
            0,
            0,
            reply,
            256
        ),
        msg_return::RCV_TIMED_OUT
    );
    assert_eq!(
        msg2(&task, &mut buffer, 2, receive_header, 0, 0, 0x99_0003, 256),
        msg_return::RCV_INVALID_NAME
    );
    let bad = MachMsgHeader {
        remote_port: 0x99_0003,
        ..send
    };
    assert_eq!(
        msg2(&task, &mut buffer, 1, bad, 24, 0, 0, 0),
        msg_return::SEND_INVALID_DEST
    );
    assert_eq!(
        msg2(&task, &mut buffer, 1, send, 20, 0, 0, 0),
        msg_return::SEND_MSG_TOO_SMALL
    );
}

/// [`mig_call_on`] with a new reply port.
pub(super) fn mig_call(
    task: &Task<Platform>,
    remote: u32,
    id: i32,
    body: &[u8],
    complex: bool,
) -> Vec<u8> {
    let reply = u32::try_from(trap(task, mach_trap::MACH_REPLY_PORT, &[])).unwrap();
    mig_call_on(task, reply, remote, id, body, complex)
}

/// Send a MIG request to `remote` with reply port `reply` and return the
/// reply, asserting its kernel-reply header.
fn mig_call_on(
    task: &Task<Platform>,
    reply: u32,
    remote: u32,
    id: i32,
    body: &[u8],
    complex: bool,
) -> Vec<u8> {
    let mut buffer = vec![0u8; 512];
    buffer[24..24 + body.len()].copy_from_slice(body);
    let mut bits = msgh_bits::ports(msg_type::COPY_SEND, msg_type::MAKE_SEND_ONCE);
    let descriptors = if complex {
        bits |= msgh_bits::COMPLEX;
        u32::from_ne_bytes(body[..4].try_into().unwrap())
    } else {
        0
    };
    let header = MachMsgHeader {
        bits,
        size: 0,
        remote_port: remote,
        local_port: reply,
        voucher_port: 0,
        id,
    };
    let size = u32::try_from(24 + body.len()).unwrap();
    assert_eq!(
        msg2(task, &mut buffer, 3, header, size, descriptors, reply, 512),
        msg_return::SUCCESS
    );
    let received = header_of(&buffer);
    assert_eq!(received.id, id.wrapping_add(100));
    assert_eq!(
        received.remote_port, 0,
        "kernel replies carry no reply port"
    );
    // ipc_object_copyout_dest: the consumed send-once destination reads as
    // the reply port's own receive name.
    assert_eq!(received.local_port, reply);
    buffer.truncate(received.size as usize);
    buffer
}

pub(super) fn ndr(fields: &[u32]) -> Vec<u8> {
    let mut body = litebox_common_macos::mach::NDR_RECORD.to_vec();
    for field in fields {
        body.extend_from_slice(&field.to_ne_bytes());
    }
    body
}

pub(super) fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

#[test]
fn mig_server_answers_host_and_task_routines() {
    let task = new_task();
    let own = u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap();
    let host = u32::try_from(trap(&task, mach_trap::HOST_SELF, &[])).unwrap();
    // host_info(HOST_PRIORITY_INFO, count 8): RetCode, count, 8 priorities.
    let reply = mig_call(&task, host, 200, &ndr(&[5, 8]), false);
    assert_eq!((word(&reply, 32), word(&reply, 36)), (0, 8));
    assert_eq!(word(&reply, 40), 80);
    // Too small a count fails like host_info's own check.
    let reply = mig_call(&task, host, 200, &ndr(&[5, 2]), false);
    assert_eq!(word(&reply, 32), KernReturn::FAILURE.raw().cast_unsigned());
    // task_info(TASK_AUDIT_TOKEN): pid in val[5].
    let reply = mig_call(&task, own, 3405, &ndr(&[15, 8]), false);
    assert_eq!((word(&reply, 32), word(&reply, 36)), (0, 8));
    assert_eq!(word(&reply, 40 + 5 * 4), 2);
    // task_get_special_port(TASK_BOOTSTRAP_PORT) is unset: a null MOVE_SEND.
    let reply = mig_call(&task, own, 3409, &ndr(&[4]), false);
    assert_ne!(header_of(&reply).bits & msgh_bits::COMPLEX, 0);
    assert_eq!((word(&reply, 24), word(&reply, 28)), (1, 0));
    assert_eq!(u32::from(reply[24 + 4 + 10]), msg_type::MOVE_SEND);
    // host_get_clock_service(SYSTEM_CLOCK) returns a send right.
    let reply = mig_call(&task, host, 206, &ndr(&[0]), false);
    assert!(litebox_common_macos::mach::port_name_is_valid(word(
        &reply, 28
    )));
    // semaphore_create, then semaphore_signal/wait traps on its name.
    let reply = mig_call(&task, own, 3418, &ndr(&[0, 1]), false);
    let semaphore = word(&reply, 28) as usize;
    assert_eq!(
        kr(&task, mach_trap::SEMAPHORE_WAIT, &[semaphore]),
        KernReturn::SUCCESS
    );
    assert_eq!(
        kr(&task, mach_trap::SEMAPHORE_SIGNAL, &[semaphore]),
        KernReturn::SUCCESS
    );
    assert_eq!(
        kr(&task, mach_trap::SEMAPHORE_WAIT, &[semaphore]),
        KernReturn::SUCCESS
    );
    // Unknown routines get MIG_BAD_ID.
    let reply = mig_call(&task, own, 3499, &ndr(&[]), false);
    assert_eq!(
        word(&reply, 32).cast_signed(),
        litebox_common_macos::mach::mig::BAD_ID
    );
    // Release kernels allow one restartable-ranges registration per task
    // (restartable.c task_restartable_ranges_register).
    let mut ranges = ndr(&[1]);
    ranges.extend_from_slice(&0x1_0000u64.to_ne_bytes());
    ranges.extend_from_slice(&[16, 0, 8, 0, 0, 0, 0, 0]);
    let reply = mig_call(&task, own, 8000, &ranges, false);
    assert_eq!(word(&reply, 32), 0);
    let reply = mig_call(&task, own, 8000, &ranges, false);
    assert_eq!(
        word(&reply, 32),
        KernReturn::NOT_SUPPORTED.raw().cast_unsigned()
    );
}

const SEND: u64 = 0x1;
const RECEIVE: u64 = 0x2;
const RCV_LARGE: u64 = 0x4;
const RCV_LARGE_IDENTITY: u64 = 0x8;
const SEND_TIMEOUT: u64 = 0x10;
const RCV_TIMEOUT: u64 = 0x100;

pub(super) fn mod_refs(task: &Task<Platform>, name: u32, right: u32, delta: i32) -> KernReturn {
    let own = trap(task, mach_trap::TASK_SELF, &[]);
    kr(
        task,
        mach_trap::MACH_PORT_MOD_REFS,
        &[
            own,
            name as usize,
            right as usize,
            delta.cast_unsigned() as usize,
        ],
    )
}

/// A simple message from `remote_type` of `remote` and `local_type` of
/// `local`, with a four-byte body.
fn simple_send(
    task: &Task<Platform>,
    remote_type: u32,
    remote: u32,
    local_type: u32,
    local: u32,
) -> u32 {
    let header = MachMsgHeader {
        bits: msgh_bits::ports(remote_type, local_type),
        size: 0,
        remote_port: remote,
        local_port: local,
        voucher_port: 0,
        id: 7,
    };
    msg2(task, &mut [0u8; 64], SEND, header, 28, 0, 0, 0)
}

/// A complex message to `remote` carrying `name` with `disposition` in one
/// port descriptor.
fn send_port(task: &Task<Platform>, remote: u32, name: u32, disposition: u32) -> u32 {
    let mut buffer = [0u8; 64];
    buffer[24..28].copy_from_slice(&1u32.to_ne_bytes());
    let descriptor = MachMsgPortDescriptor {
        name,
        disposition: u8::try_from(disposition).unwrap(),
        ..Default::default()
    };
    buffer[28..40].copy_from_slice(zerocopy::IntoBytes::as_bytes(&descriptor));
    let header = MachMsgHeader {
        bits: msgh_bits::ports(msg_type::MAKE_SEND, 0) | msgh_bits::COMPLEX,
        size: 0,
        remote_port: remote,
        local_port: 0,
        voucher_port: 0,
        id: 9,
    };
    msg2(task, &mut buffer, SEND, header, 40, 1, 0, 0)
}

fn receive_now(task: &Task<Platform>, port: u32, buffer: &mut [u8]) -> u32 {
    let size = u32::try_from(buffer.len()).unwrap();
    msg2(
        task,
        buffer,
        RECEIVE | RCV_TIMEOUT,
        MachMsgHeader::default(),
        0,
        0,
        port,
        size,
    )
}

#[test]
fn aliased_destination_and_reply_copy_in_jointly() {
    let task = new_task();
    // One send reference to the task port: MOVE_SEND plus COPY_SEND of the
    // same name needs only that reference (DEST_EXTRA_COPY).
    let own = u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap();
    assert_eq!(
        simple_send(&task, msg_type::MOVE_SEND, own, msg_type::COPY_SEND, own),
        msg_return::SUCCESS
    );
    assert_eq!(
        mod_refs(&task, own, port_right::SEND, 0),
        KernReturn::INVALID_NAME,
        "the only reference moved"
    );

    // MOVE_SEND twice needs two references; with one, nothing moves.
    let port = construct(&task, mpo::INSERT_SEND_RIGHT);
    assert_eq!(
        simple_send(&task, msg_type::MOVE_SEND, port, msg_type::MOVE_SEND, port),
        msg_return::SEND_INVALID_DEST
    );
    assert_eq!(
        mod_refs(&task, port, port_right::SEND, -1),
        KernReturn::SUCCESS
    );
    assert_eq!(
        mod_refs(&task, port, port_right::SEND, 2),
        KernReturn::INVALID_RIGHT
    );
    assert_eq!(
        simple_send(&task, msg_type::MAKE_SEND, port, msg_type::MAKE_SEND, port),
        msg_return::SUCCESS
    );
    let mut buffer = [0u8; 128];
    assert_eq!(receive_now(&task, port, &mut buffer), msg_return::SUCCESS);
    // The receiver gets the reply send right under its receive name.
    assert_eq!(header_of(&buffer).remote_port, port);
    assert_eq!(
        mod_refs(&task, port, port_right::SEND, 1),
        KernReturn::SUCCESS
    );
    assert_eq!(
        simple_send(&task, msg_type::MOVE_SEND, port, msg_type::MOVE_SEND, port),
        msg_return::SUCCESS
    );
    assert_eq!(
        mod_refs(&task, port, port_right::SEND, 0),
        KernReturn::INVALID_RIGHT,
        "both references moved"
    );
    // COPY_SEND twice moves nothing.
    assert_eq!(receive_now(&task, port, &mut buffer), msg_return::SUCCESS);
    assert_eq!(
        simple_send(&task, msg_type::COPY_SEND, port, msg_type::COPY_SEND, port),
        msg_return::SUCCESS
    );
    assert_eq!(
        mod_refs(&task, port, port_right::SEND, 0),
        KernReturn::SUCCESS
    );
}

#[test]
fn long_receive_right_chain_is_destroyed_without_recursion() {
    const CHAIN: usize = 100_000;
    let task = new_task();
    let counts = || task.global.ipc.lock().live_counts();
    let own = trap(&task, mach_trap::TASK_SELF, &[]);
    let before = counts();
    // Each port's queue holds a message carrying the previous port's
    // receive right.
    let mut previous = construct(&task, 0);
    for _ in 0..CHAIN {
        let holder = construct(&task, 0);
        assert_eq!(
            send_port(&task, holder, previous, msg_type::MOVE_RECEIVE),
            msg_return::SUCCESS
        );
        previous = holder;
    }
    assert_eq!(counts().0, before.0 + CHAIN + 1);
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_DESTRUCT,
            &[own, previous as usize, 0, 0]
        ),
        KernReturn::SUCCESS
    );
    assert_eq!(counts(), before);
}

#[test]
fn send_once_messages_stop_at_the_kernel_queue_limit_and_return_their_rights() {
    let task = new_task();
    let port = construct(&task, 0);
    let header = MachMsgHeader {
        bits: msgh_bits::ports(msg_type::MAKE_SEND_ONCE, 0),
        size: 0,
        remote_port: port,
        local_port: 0,
        voucher_port: 0,
        id: 1,
    };
    let mut buffer = [0u8; 64];
    // Send-once messages pass the queue limit of 5, up to the hard limit.
    for _ in 0..MACH_PORT_QLIMIT_KERNEL {
        assert_eq!(
            msg2(&task, &mut buffer, SEND | SEND_TIMEOUT, header, 24, 0, 0, 0),
            msg_return::SUCCESS
        );
    }
    assert_eq!(
        msg2(&task, &mut buffer, SEND | SEND_TIMEOUT, header, 24, 0, 0, 0),
        msg_return::SEND_TIMED_OUT
    );
    assert_eq!(
        msg2(&task, &mut buffer, SEND, header, 24, 0, 0, 0),
        msg_return::SEND_NO_BUFFER
    );
    assert_eq!(
        header_of(&buffer).bits,
        msgh_bits::ports(msg_type::PORT_SEND_ONCE, 0)
    );
    // A failed send gets its moved send-once right back as received, under a new name
    // (`mach_msg_receive_pseudo`).
    let own = trap(&task, mach_trap::TASK_SELF, &[]);
    let once = 0x7_0003;
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_INSERT_RIGHT,
            &[own, once, port as usize, msg_type::MAKE_SEND_ONCE as usize]
        ),
        KernReturn::SUCCESS
    );
    let moved = MachMsgHeader {
        bits: msgh_bits::ports(msg_type::MOVE_SEND_ONCE, 0),
        remote_port: u32::try_from(once).unwrap(),
        ..header
    };
    assert_eq!(
        msg2(&task, &mut buffer, SEND, moved, 24, 0, 0, 0),
        msg_return::SEND_NO_BUFFER
    );
    let returned = header_of(&buffer);
    assert_eq!(returned.bits, msgh_bits::ports(msg_type::PORT_SEND_ONCE, 0));
    assert_ne!(returned.remote_port, moved.remote_port);
    assert_eq!(
        mod_refs(&task, moved.remote_port, port_right::SEND_ONCE, 0),
        KernReturn::INVALID_NAME
    );
    let once = returned.remote_port;
    assert_eq!(
        mod_refs(&task, once, port_right::SEND_ONCE, 0),
        KernReturn::SUCCESS
    );
    // It names the port: the port's death leaves a dead name.
    assert_eq!(
        mod_refs(&task, port, port_right::RECEIVE, -1),
        KernReturn::SUCCESS
    );
    assert_eq!(
        mod_refs(&task, once, port_right::DEAD_NAME, 0),
        KernReturn::SUCCESS
    );
}

#[test]
fn unread_mig_replies_stop_at_the_kernel_queue_limit() {
    let task = new_task();
    let own = u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap();
    let reply = u32::try_from(trap(&task, mach_trap::MACH_REPLY_PORT, &[])).unwrap();
    let mut buffer = [0u8; 64];
    buffer[24..32].copy_from_slice(&litebox_common_macos::mach::NDR_RECORD);
    let request = MachMsgHeader {
        bits: msgh_bits::ports(msg_type::COPY_SEND, msg_type::MAKE_SEND_ONCE),
        size: 0,
        remote_port: own,
        local_port: reply,
        voucher_port: 0,
        id: 3499,
    };
    for _ in 0..MACH_PORT_QLIMIT_KERNEL + 3 {
        assert_eq!(
            msg2(&task, &mut buffer, SEND, request, 32, 0, 0, 0),
            msg_return::SUCCESS
        );
    }
    // Replies past the hard limit were destroyed, without notifications.
    for _ in 0..MACH_PORT_QLIMIT_KERNEL {
        assert_eq!(receive_now(&task, reply, &mut buffer), msg_return::SUCCESS);
        assert_eq!(header_of(&buffer).id, 3599);
    }
    assert_eq!(
        receive_now(&task, reply, &mut buffer),
        msg_return::RCV_TIMED_OUT
    );
}

#[test]
fn overflowing_guest_pointers_and_ids_fail_without_panicking() {
    let task = new_task();
    let port = construct(&task, mpo::INSERT_SEND_RIGHT);
    let header = MachMsgHeader {
        bits: msgh_bits::ports(msg_type::COPY_SEND, 0),
        size: 0,
        remote_port: port,
        local_port: 0,
        voucher_port: 0,
        id: 7,
    };
    assert_eq!(
        msg2_at(&task, usize::MAX - 8, SEND, header, 28, 0, 0, 0, 0),
        msg_return::SEND_INVALID_DATA
    );
    assert_eq!(
        simple_send(&task, msg_type::COPY_SEND, port, 0, 0),
        msg_return::SUCCESS
    );
    assert_eq!(
        msg2_at(
            &task,
            usize::MAX - 1,
            RECEIVE | RCV_LARGE,
            MachMsgHeader::default(),
            0,
            0,
            port,
            16,
            0
        ),
        msg_return::RCV_INVALID_DATA
    );
    // MIG reply ids wrap like the generated C.
    let own = u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap();
    let reply = mig_call(&task, own, i32::MAX, &ndr(&[]), false);
    assert_eq!(header_of(&reply).id, i32::MAX.wrapping_add(100));
}

#[test]
fn received_destination_rights_are_consumed() {
    let task = new_task();
    let port = construct(&task, mpo::INSERT_SEND_RIGHT);
    let mut buffer = [0u8; 128];
    for _ in 0..3 {
        assert_eq!(
            simple_send(&task, msg_type::COPY_SEND, port, 0, 0),
            msg_return::SUCCESS
        );
        assert_eq!(receive_now(&task, port, &mut buffer), msg_return::SUCCESS);
        assert_eq!(header_of(&buffer).local_port, port);
    }
    // Still exactly the one send reference INSERT_SEND_RIGHT made.
    assert_eq!(
        mod_refs(&task, port, port_right::SEND, -1),
        KernReturn::SUCCESS
    );
    assert_eq!(
        mod_refs(&task, port, port_right::SEND, -1),
        KernReturn::INVALID_RIGHT
    );
    // A destructive RCV_TOO_LARGE also reports the receive name.
    assert_eq!(
        simple_send(&task, msg_type::MAKE_SEND_ONCE, port, 0, 0),
        msg_return::SUCCESS
    );
    let mut small = [0u8; 24];
    assert_eq!(
        receive_now(&task, port, &mut small),
        msg_return::RCV_TOO_LARGE
    );
    assert_eq!(header_of(&small).local_port, port);
    assert_eq!(
        receive_now(&task, port, &mut buffer),
        msg_return::RCV_TIMED_OUT,
        "the consumed send-once right sent no notification"
    );
}

#[test]
fn generated_names_skip_inserted_names() {
    let task = new_task();
    let own = trap(&task, mach_trap::TASK_SELF, &[]);
    let port = construct(&task, 0);
    // The next generated index is 3: take it explicitly.
    assert_eq!(port, 0x203);
    let inserted = 0x303;
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_INSERT_RIGHT,
            &[
                own,
                inserted,
                port as usize,
                msg_type::MAKE_SEND_ONCE as usize
            ]
        ),
        KernReturn::SUCCESS
    );
    let generated = trap(&task, mach_trap::MACH_REPLY_PORT, &[]);
    assert_eq!(generated, 0x403);
    // The inserted send-once right survived: releasing it notifies `port`.
    assert_eq!(
        kr(&task, mach_trap::MACH_PORT_DEALLOCATE, &[own, inserted]),
        KernReturn::SUCCESS
    );
    let mut buffer = [0u8; 128];
    assert_eq!(receive_now(&task, port, &mut buffer), msg_return::SUCCESS);
    assert_eq!(header_of(&buffer).id, 0o107);
    // A different generation of a used index is refused.
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_INSERT_RIGHT,
            &[own, 0x407, port as usize, msg_type::MAKE_SEND as usize]
        ),
        KernReturn::FAILURE
    );
}

#[test]
fn inserted_names_need_roll_bits_and_a_nonzero_index() {
    let task = new_task();
    let own = trap(&task, mach_trap::TASK_SELF, &[]);
    let port = construct(&task, 0);
    let insert = |name: usize| {
        kr(
            &task,
            mach_trap::MACH_PORT_INSERT_RIGHT,
            &[own, name, port as usize, msg_type::MAKE_SEND_ONCE as usize],
        )
    };
    // ipc_entry_alloc_name: the low two bits must be set, index 0 is
    // reserved.
    for name in [0xf0, 0x500, 0x501, 0x502] {
        assert_eq!(insert(name), KernReturn::INVALID_VALUE, "{name:#x}");
    }
    assert_eq!(insert(0x03), KernReturn::FAILURE);
    assert_eq!(insert(0xf3), KernReturn::FAILURE);
    // The refused rights were destroyed: each sent a send-once notification.
    let mut buffer = [0u8; 128];
    for _ in 0..6 {
        assert_eq!(receive_now(&task, port, &mut buffer), msg_return::SUCCESS);
    }
    let generated = trap(&task, mach_trap::MACH_REPLY_PORT, &[]);
    assert_ne!(generated >> 8, 0);
    assert_eq!(generated & 0x3, 0x3);
}

#[test]
fn released_inserted_names_come_back_with_a_new_generation() {
    let task = new_task();
    let own = trap(&task, mach_trap::TASK_SELF, &[]);
    let port = construct(&task, 0);
    // An index above every generated one.
    let inserted = 0x5003;
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_INSERT_RIGHT,
            &[
                own,
                inserted,
                port as usize,
                msg_type::MAKE_SEND_ONCE as usize
            ]
        ),
        KernReturn::SUCCESS
    );
    assert_eq!(
        kr(&task, mach_trap::MACH_PORT_DEALLOCATE, &[own, inserted]),
        KernReturn::SUCCESS
    );
    // Generate names until index 0x50 is reached again: the stale name is
    // never handed out.
    let generated: Vec<usize> = (0..0x60)
        .map(|_| trap(&task, mach_trap::MACH_REPLY_PORT, &[]))
        .collect();
    assert_eq!(generated[0], 0x5013);
    assert!(generated.iter().all(|&name| name != inserted));
    assert!(generated.iter().any(|&name| name >> 8 > 0x50));
}

fn insert_right(task: &Task<Platform>, name: u32, poly: u32, disposition: u32) -> KernReturn {
    let own = trap(task, mach_trap::TASK_SELF, &[]);
    kr(
        task,
        mach_trap::MACH_PORT_INSERT_RIGHT,
        &[own, name as usize, poly as usize, disposition as usize],
    )
}

#[test]
fn a_send_right_never_joins_a_send_once_name() {
    let task = new_task();
    let port = construct(&task, 0);
    let send_once = 0x5003;
    assert_eq!(
        insert_right(&task, send_once, port, msg_type::MAKE_SEND_ONCE),
        KernReturn::SUCCESS
    );
    // ipc_object_copyout_name: the port's send right belongs under its
    // receive name.
    assert_eq!(
        insert_right(&task, send_once, port, msg_type::MAKE_SEND),
        KernReturn::RIGHT_EXISTS
    );
    assert_eq!(
        mod_refs(&task, send_once, port_right::SEND, 0),
        KernReturn::INVALID_RIGHT,
        "the name still holds only the send-once right"
    );
    assert_eq!(
        mod_refs(&task, port, port_right::SEND, 0),
        KernReturn::INVALID_RIGHT,
        "the refused send right was destroyed"
    );
    assert_eq!(
        mod_refs(&task, send_once, port_right::SEND_ONCE, 0),
        KernReturn::SUCCESS
    );
    assert_eq!(
        simple_send(&task, msg_type::MOVE_SEND_ONCE, send_once, 0, 0),
        msg_return::SUCCESS
    );
    assert_eq!(
        mod_refs(&task, send_once, port_right::SEND_ONCE, 0),
        KernReturn::INVALID_NAME
    );
    let mut buffer = [0u8; 128];
    assert_eq!(receive_now(&task, port, &mut buffer), msg_return::SUCCESS);
    assert_eq!(header_of(&buffer).id, 7);
    assert_eq!(
        receive_now(&task, port, &mut buffer),
        msg_return::RCV_TIMED_OUT
    );

    // With the receive right in transit, the send right's own name is the
    // other name; once the last send reference moves, none is left and the
    // send-once name is simply in use.
    let port = construct(&task, mpo::INSERT_SEND_RIGHT);
    let holder = construct(&task, 0);
    let send_once = 0x6003;
    assert_eq!(
        insert_right(&task, send_once, port, msg_type::MAKE_SEND_ONCE),
        KernReturn::SUCCESS
    );
    assert_eq!(
        send_port(&task, holder, port, msg_type::MOVE_RECEIVE),
        msg_return::SUCCESS
    );
    assert_eq!(
        insert_right(&task, send_once, port, msg_type::COPY_SEND),
        KernReturn::RIGHT_EXISTS
    );
    assert_eq!(
        insert_right(&task, send_once, port, msg_type::MOVE_SEND),
        KernReturn::NAME_EXISTS
    );
    assert_eq!(
        mod_refs(&task, port, port_right::SEND, 0),
        KernReturn::INVALID_NAME,
        "the moved send right was destroyed"
    );
    assert_eq!(
        mod_refs(&task, send_once, port_right::SEND_ONCE, -1),
        KernReturn::SUCCESS
    );
}

#[test]
fn insert_right_merges_send_and_receive_rights_under_one_name() {
    let task = new_task();
    let port = construct(&task, 0);
    // The trap's fast path, then a copied-in send right merging back.
    for disposition in [
        msg_type::MAKE_SEND,
        msg_type::COPY_SEND,
        msg_type::MOVE_SEND,
    ] {
        assert_eq!(
            insert_right(&task, port, port, disposition),
            KernReturn::SUCCESS
        );
    }
    assert_eq!(
        mod_refs(&task, port, port_right::SEND, -2),
        KernReturn::SUCCESS
    );
    assert_eq!(
        mod_refs(&task, port, port_right::SEND, 0),
        KernReturn::INVALID_RIGHT
    );
    // User references stay pegged at the maximum.
    assert_eq!(
        insert_right(&task, port, port, msg_type::MAKE_SEND),
        KernReturn::SUCCESS
    );
    let pegged = i32::try_from(MACH_PORT_UREFS_MAX).unwrap() - 1;
    assert_eq!(
        mod_refs(&task, port, port_right::SEND, pegged),
        KernReturn::SUCCESS
    );
    assert_eq!(
        insert_right(&task, port, port, msg_type::COPY_SEND),
        KernReturn::SUCCESS
    );
    assert_eq!(
        mod_refs(&task, port, port_right::SEND, -pegged),
        KernReturn::SUCCESS,
        "pegged references do not move"
    );
    // A receive right moves back into its send name, or to a new name.
    assert_eq!(
        insert_right(&task, port, port, msg_type::MOVE_RECEIVE),
        KernReturn::SUCCESS
    );
    let mut buffer = [0u8; 128];
    assert_eq!(
        receive_now(&task, port, &mut buffer),
        msg_return::RCV_TIMED_OUT
    );
    let renamed = 0x7003;
    let other = construct(&task, 0);
    assert_eq!(
        insert_right(&task, renamed, other, msg_type::MOVE_RECEIVE),
        KernReturn::SUCCESS
    );
    assert_eq!(
        receive_now(&task, renamed, &mut buffer),
        msg_return::RCV_TIMED_OUT
    );
    assert_eq!(
        receive_now(&task, other, &mut buffer),
        msg_return::RCV_INVALID_NAME
    );
    // The send right keeps `port`: a receive right named elsewhere is
    // destroyed with the refused insertion, and the port dies.
    assert_eq!(
        insert_right(&task, 0x8003, port, msg_type::MOVE_RECEIVE),
        KernReturn::RIGHT_EXISTS
    );
    assert_eq!(
        mod_refs(&task, port, port_right::DEAD_NAME, 0),
        KernReturn::SUCCESS
    );
}

#[test]
fn insert_right_fails_in_the_traps_order() {
    let task = new_task();
    let port = construct(&task, 0);
    let mut dead = 0u32;
    let own = trap(&task, mach_trap::TASK_SELF, &[]);
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_ALLOCATE,
            &[
                own,
                port_right::DEAD_NAME as usize,
                core::ptr::from_mut(&mut dead) as usize
            ]
        ),
        KernReturn::SUCCESS
    );
    // ipc_object_copyin first, then mach_port_insert_right's checks.
    let cases = [
        (
            0x9003,
            0,
            msg_type::MAKE_SEND_ONCE,
            KernReturn::INVALID_NAME,
        ),
        (0, 0, msg_type::MAKE_SEND, KernReturn::INVALID_NAME),
        (
            0x9003,
            MACH_PORT_DEAD,
            msg_type::MOVE_SEND,
            KernReturn::INVALID_NAME,
        ),
        (
            0x9003,
            0xa003,
            msg_type::MAKE_SEND,
            KernReturn::INVALID_NAME,
        ),
        (0x9003, port, 99, KernReturn::INVALID_RIGHT),
        (0x9003, port, msg_type::COPY_SEND, KernReturn::INVALID_RIGHT),
        (0, port, msg_type::MAKE_SEND_ONCE, KernReturn::INVALID_VALUE),
        (
            0x9003,
            dead,
            msg_type::COPY_SEND,
            KernReturn::INVALID_CAPABILITY,
        ),
        (
            dead,
            dead,
            msg_type::COPY_SEND,
            KernReturn::INVALID_CAPABILITY,
        ),
        (port, port, msg_type::COPY_SEND, KernReturn::INVALID_RIGHT),
        (0x9003, port, msg_type::MAKE_SEND_ONCE, KernReturn::SUCCESS),
        (
            0x9003,
            port,
            msg_type::MAKE_SEND_ONCE,
            KernReturn::NAME_EXISTS,
        ),
    ];
    for (name, poly, disposition, expected) in cases {
        assert_eq!(
            insert_right(&task, name, poly, disposition),
            expected,
            "insert {poly:#x} as {name:#x} with {disposition}"
        );
    }
    // The refused send-once rights notified the port.
    let mut buffer = [0u8; 128];
    for _ in 0..2 {
        assert_eq!(receive_now(&task, port, &mut buffer), msg_return::SUCCESS);
        assert_eq!(header_of(&buffer).id, 0o107);
    }
    assert_eq!(
        receive_now(&task, port, &mut buffer),
        msg_return::RCV_TIMED_OUT
    );
}

/// A complex message to the send right `remote` carrying the receive right
/// `name`.
fn send_receive_right(task: &Task<Platform>, remote: u32, name: u32) -> u32 {
    let mut buffer = [0u8; 64];
    buffer[24..28].copy_from_slice(&1u32.to_ne_bytes());
    let descriptor = MachMsgPortDescriptor {
        name,
        disposition: u8::try_from(msg_type::MOVE_RECEIVE).unwrap(),
        ..Default::default()
    };
    buffer[28..40].copy_from_slice(zerocopy::IntoBytes::as_bytes(&descriptor));
    let header = MachMsgHeader {
        bits: msgh_bits::ports(msg_type::COPY_SEND, 0) | msgh_bits::COMPLEX,
        size: 0,
        remote_port: remote,
        local_port: 0,
        voucher_port: 0,
        id: 9,
    };
    msg2(task, &mut buffer, SEND, header, 40, 1, 0, 0)
}

#[test]
fn circular_receive_rights_are_destroyed() {
    let task = new_task();
    let counts = || task.global.ipc.lock().live_counts();
    let own = trap(&task, mach_trap::TASK_SELF, &[]);
    let before = counts();
    for length in [1, 2, 3, 5] {
        let ports: Vec<u32> = (0..length)
            .map(|_| construct(&task, mpo::INSERT_SEND_RIGHT))
            .collect();
        // Each port's receive right travels to the next port's queue ...
        for pair in ports.windows(2) {
            assert_eq!(
                send_receive_right(&task, pair[1], pair[0]),
                msg_return::SUCCESS
            );
        }
        assert_eq!(counts().0, before.0 + length);
        // ... and closing the loop destroys the message instead, and with
        // it every port of the loop.
        assert_eq!(
            send_receive_right(&task, ports[0], ports[length - 1]),
            msg_return::SUCCESS,
            "loop of {length}"
        );
        assert_eq!(counts().0, before.0, "loop of {length} leaked ports");
        // The remaining send rights name dead ports.
        assert_eq!(
            simple_send(&task, msg_type::COPY_SEND, ports[0], 0, 0),
            msg_return::SEND_INVALID_DEST
        );
        for &port in &ports {
            assert_eq!(
                mod_refs(&task, port, port_right::DEAD_NAME, -1),
                KernReturn::SUCCESS
            );
        }
        assert_eq!(counts(), before, "loop of {length}");
    }
    // A loop closed through a chain hanging off it.
    let (a, b, c) = (
        construct(&task, mpo::INSERT_SEND_RIGHT),
        construct(&task, mpo::INSERT_SEND_RIGHT),
        construct(&task, mpo::INSERT_SEND_RIGHT),
    );
    assert_eq!(send_receive_right(&task, b, a), msg_return::SUCCESS);
    assert_eq!(send_receive_right(&task, a, c), msg_return::SUCCESS);
    assert_eq!(send_receive_right(&task, c, b), msg_return::SUCCESS);
    assert_eq!(counts().0, before.0);
    // A message carrying its full destination's own receive right is destroyed without waiting.
    let full = full_port(&task);
    let (result, _) = send_descriptor(&task, full, full, msg_type::MOVE_RECEIVE, 0);
    assert_eq!(result, msg_return::SUCCESS);
    assert_eq!(counts().0, before.0);
    for port in [a, b, c, full] {
        assert_eq!(
            kr(
                &task,
                mach_trap::MACH_PORT_DEALLOCATE,
                &[own, port as usize]
            ),
            KernReturn::SUCCESS
        );
    }
    assert_eq!(counts(), before);
}

#[test]
fn received_receive_rights_leave_transit() {
    let task = new_task();
    let a = construct(&task, mpo::INSERT_SEND_RIGHT);
    let b = construct(&task, mpo::INSERT_SEND_RIGHT);
    let mut buffer = [0u8; 128];
    for _ in 0..3 {
        // A's receive right travels to B and is received back into A's send
        // name; B's receive right may then travel to A.
        assert_eq!(send_receive_right(&task, b, a), msg_return::SUCCESS);
        assert_eq!(receive_now(&task, b, &mut buffer), msg_return::SUCCESS);
        assert_eq!(word(&buffer, 28), a);
        assert_eq!(send_receive_right(&task, a, b), msg_return::SUCCESS);
        assert_eq!(receive_now(&task, a, &mut buffer), msg_return::SUCCESS);
        assert_eq!(word(&buffer, 28), b);
    }
    // Both still live and receive.
    for port in [a, b] {
        assert_eq!(
            simple_send(&task, msg_type::COPY_SEND, port, 0, 0),
            msg_return::SUCCESS
        );
        assert_eq!(receive_now(&task, port, &mut buffer), msg_return::SUCCESS);
    }
}

#[test]
fn feature_reports_are_deduplicated_and_capped() {
    let task = new_task();
    let own = u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap();
    let reported = || task.global.reported_unsupported.lock().clone();
    // Two unknown MIG routines are both reported.
    for id in [4_000_001, 4_000_002, 4_000_001] {
        mig_call(&task, own, id, &[], false);
    }
    assert_eq!(
        reported(),
        [("MIG routine", 4_000_001), ("MIG routine", 4_000_002)].into()
    );
    assert!(!task.log_unsupported_once("MIG routine", 4_000_001, format_args!("")));
    assert!(task.log_unsupported_once("task_info flavor", 4_000_001, format_args!("")));
    let mut id = 0;
    while reported().len() < crate::syscalls::mach_ipc::MAX_REPORTS {
        assert!(task.log_unsupported_once("fcntl command", id, format_args!("")));
        id += 1;
    }
    assert!(!task.log_unsupported_once("fcntl command", id, format_args!("")));
    assert!(!task.log_unsupported_once("another feature", 0, format_args!("")));
    assert_eq!(reported().len(), crate::syscalls::mach_ipc::MAX_REPORTS);
}

#[test]
fn destroyed_ports_and_released_names_are_reclaimed() {
    let task = new_task();
    let own = u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap();
    let reply = u32::try_from(trap(&task, mach_trap::MACH_REPLY_PORT, &[])).unwrap();
    let counts = || {
        let semaphores = task.global.semaphores.lock().live_count();
        (task.global.ipc.lock().live_counts(), semaphores)
    };
    let cycle = || {
        let port = trap(&task, mach_trap::MACH_REPLY_PORT, &[]);
        assert_eq!(
            kr(
                &task,
                mach_trap::MACH_PORT_DESTRUCT,
                &[own as usize, port, 0, 0]
            ),
            KernReturn::SUCCESS
        );
        let created = mig_call_on(&task, reply, own, 3418, &ndr(&[0, 0]), false);
        let semaphore = word(&created, 28);
        let mut destroy = 1u32.to_ne_bytes().to_vec();
        destroy.extend_from_slice(zerocopy::IntoBytes::as_bytes(&MachMsgPortDescriptor {
            name: semaphore,
            disposition: u8::try_from(msg_type::MOVE_SEND).unwrap(),
            ..Default::default()
        }));
        let destroyed = mig_call_on(&task, reply, own, 3419, &destroy, true);
        assert_eq!(word(&destroyed, 32), 0);
        // Releasing the last send right reclaims a semaphore that was never destroyed, also
        // after it moved into its own name and then to the next name of its index.
        let created = mig_call_on(&task, reply, own, 3418, &ndr(&[0, 0]), false);
        let semaphore = word(&created, 28);
        let renamed = (semaphore & !0xff) | (semaphore + 0x10) & 0xff;
        for (name, disposition, result) in [
            (semaphore, msg_type::MOVE_SEND, KernReturn::SUCCESS),
            (renamed, msg_type::COPY_SEND, KernReturn::FAILURE),
            (renamed, msg_type::MOVE_SEND, KernReturn::SUCCESS),
        ] {
            assert_eq!(insert_right(&task, name, semaphore, disposition), result);
        }
        let released = [own as usize, renamed as usize];
        assert_eq!(
            kr(&task, mach_trap::MACH_PORT_DEALLOCATE, &released),
            KernReturn::SUCCESS
        );
        port
    };
    let first = cycle();
    let before = counts();
    for _ in 0..1000 {
        cycle();
    }
    assert_eq!(counts(), before);
    // The name index is reused with a new generation.
    assert_eq!(cycle() & !0xff, first & !0xff);
}

/// `semaphore_create` accepts exactly the user policies; `SYNC_POLICY_LIFO` wakes the last waiter
/// first.
#[test]
fn semaphore_create_accepts_exactly_the_user_policies() {
    use super::sync::{await_waits, spawn_sibling};
    let task = new_task();
    let own = u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap();
    let seconds: usize = BOUND.as_secs().try_into().unwrap();
    let mut waits = 0;
    // The policy and, if accepted, which of two waiters queued in order a signal wakes.
    for (policy, first) in [
        (0, Some(0)),
        (1, None),
        (2, Some(1)),
        (3, None),
        (4, Some(0)),
        (6, Some(1)),
        (8, None),
    ] {
        let reply = mig_call(&task, own, 3418, &ndr(&[policy, 0]), false);
        let complex = header_of(&reply).bits & msgh_bits::COMPLEX != 0;
        assert_eq!(complex, first.is_some(), "policy {policy}");
        let Some(first) = first else {
            assert_eq!(
                word(&reply, 32),
                KernReturn::INVALID_ARGUMENT.raw().cast_unsigned()
            );
            continue;
        };
        let semaphore = word(&reply, 28) as usize;
        let signal = || kr(&task, mach_trap::SEMAPHORE_SIGNAL, &[semaphore]);
        std::thread::scope(|scope| {
            let waiters = [0; 2].map(|_| {
                let waiter = spawn_sibling(scope, task.new_sibling(0), move |waiter| {
                    kr(
                        waiter,
                        mach_trap::SEMAPHORE_TIMEDWAIT,
                        &[semaphore, seconds, 0],
                    )
                });
                waits += 1;
                await_waits(&task, waits);
                waiter
            });
            assert_eq!(signal(), KernReturn::SUCCESS);
            let start = std::time::Instant::now();
            let woken = loop {
                if let Some(woken) = waiters
                    .iter()
                    .position(std::thread::ScopedJoinHandle::is_finished)
                {
                    break woken;
                }
                assert!(start.elapsed() < BOUND, "no waiter woke");
                std::thread::yield_now();
            };
            assert_eq!(woken, first, "policy {policy}");
            assert_eq!(signal(), KernReturn::SUCCESS);
            for waiter in waiters {
                assert_eq!(waiter.join().unwrap(), KernReturn::SUCCESS);
            }
        });
    }
}

#[test]
fn moving_a_receive_right_drops_its_guard() {
    let task = new_task();
    let carrier = construct(&task, 0);
    let guarded = construct(&task, mpo::CONTEXT_AS_GUARD);
    assert_eq!(
        send_port(&task, carrier, guarded, msg_type::MOVE_RECEIVE),
        msg_return::SUCCESS
    );
    let mut buffer = [0u8; 128];
    assert_eq!(
        receive_now(&task, carrier, &mut buffer),
        msg_return::SUCCESS
    );
    let moved = word(&buffer, 28);
    // Unguarded now, so mod_refs may destroy it.
    assert_eq!(
        mod_refs(&task, moved, port_right::RECEIVE, -1),
        KernReturn::SUCCESS
    );
    // MPO_IMMOVABLE_RECEIVE rights cannot move at all.
    let immovable = construct(&task, mpo::CONTEXT_AS_GUARD | mpo::IMMOVABLE_RECEIVE);
    assert_eq!(
        send_port(&task, carrier, immovable, msg_type::MOVE_RECEIVE),
        msg_return::SEND_INVALID_RIGHT
    );
    assert_eq!(
        receive_now(&task, carrier, &mut buffer),
        msg_return::RCV_TIMED_OUT
    );
}

#[test]
fn mach_vm_map_follows_xnu_placement_rules() {
    use litebox_common_macos::{
        VmProtection,
        syscall::{MachVmAddressMask, MachVmFlags, MachVmProtection},
        user_pointers::UserPtrMut,
    };

    let task = new_task();
    let own = MachPortName(u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap());
    let slot = core::cell::Cell::new(0usize);
    let address = UserPtrMut::from_ptr(slot.as_ptr());
    let map = |at: usize, size: usize, mask: usize, flags: MachVmFlags, protection| {
        slot.set(at);
        task.sys_mach_vm_map(
            own,
            address,
            size,
            MachVmAddressMask(mask),
            flags,
            MachVmProtection::new(protection, false),
        )
    };
    let rw = VmProtection::READ | VmProtection::WRITE;
    // ANYWHERE with an alignment mask.
    assert_eq!(
        map(0, PAGE_SIZE, 0x3f_ffff, MachVmFlags::ANYWHERE, rw),
        KernReturn::SUCCESS
    );
    let aligned = slot.get();
    assert_eq!(aligned & 0x3f_ffff, 0);
    // A 1 TiB alignment maps one page, never the alignment slack.
    let huge = (1usize << 40) - 1;
    assert_eq!(
        map(0, PAGE_SIZE, huge, MachVmFlags::ANYWHERE, rw),
        KernReturn::SUCCESS
    );
    let huge_aligned = slot.get();
    assert_eq!(huge_aligned & huge, 0);
    let around: Vec<_> = task
        .global
        .mm
        .mappings()
        .into_iter()
        .filter(|(range, _)| range.start < huge_aligned + huge && huge_aligned < range.end)
        .map(|(range, _)| range)
        .collect();
    assert_eq!(around, vec![huge_aligned..huge_aligned + PAGE_SIZE]);
    assert_eq!(
        task.sys_mach_vm_deallocate(own, huge_aligned, PAGE_SIZE),
        KernReturn::SUCCESS
    );
    // A PROT_NONE reservation succeeds where free and fails where occupied.
    // Freed pages return to the host, whose own threads may map one before
    // it is reserved, so the free case takes a bounded number of attempts.
    let reserved = (0..8).find_map(|_| {
        assert_eq!(
            map(0, PAGE_SIZE, 0, MachVmFlags::ANYWHERE, rw),
            KernReturn::SUCCESS
        );
        let page = slot.get();
        assert_eq!(
            task.sys_mach_vm_deallocate(own, page, PAGE_SIZE),
            KernReturn::SUCCESS
        );
        let result = map(
            page,
            PAGE_SIZE,
            0,
            MachVmFlags::empty(),
            VmProtection::empty(),
        );
        (result == KernReturn::SUCCESS).then_some(page)
    });
    assert!(reserved.is_some(), "no freed page stayed free to reserve");
    assert_eq!(
        map(aligned, PAGE_SIZE, 0, MachVmFlags::empty(), rw),
        KernReturn::NO_SPACE
    );
    // OVERWRITE replaces it; ANYWHERE|OVERWRITE is invalid; a misaligned
    // FIXED start fails the mask check.
    assert_eq!(
        map(
            aligned,
            PAGE_SIZE,
            0,
            MachVmFlags::OVERWRITE,
            VmProtection::READ
        ),
        KernReturn::SUCCESS
    );
    assert_eq!(
        map(
            0,
            PAGE_SIZE,
            0,
            MachVmFlags::ANYWHERE | MachVmFlags::OVERWRITE,
            rw
        ),
        KernReturn::INVALID_ARGUMENT
    );
    assert_eq!(
        map(
            aligned + PAGE_SIZE,
            PAGE_SIZE,
            0x3f_ffff,
            MachVmFlags::empty(),
            rw
        ),
        KernReturn::NO_SPACE
    );
    assert_eq!(
        map(0, 0, 0, MachVmFlags::ANYWHERE, rw),
        KernReturn::INVALID_ARGUMENT
    );
    // 0x200 is outside VM_FLAGS_USER_MAP.
    assert_eq!(
        map(0, PAGE_SIZE, 0, MachVmFlags::from_bits_retain(0x200), rw),
        KernReturn::INVALID_ARGUMENT
    );
    // mach_vm_allocate of zero bytes succeeds with address 0; a foreign
    // target is not a task.
    slot.set(7);
    assert_eq!(
        task.sys_mach_vm_allocate(own, address, 0, MachVmFlags::ANYWHERE),
        KernReturn::SUCCESS
    );
    assert_eq!(slot.get(), 0);
    assert_eq!(
        task.sys_mach_vm_allocate(
            MachPortName(0x55_0003),
            address,
            PAGE_SIZE,
            MachVmFlags::ANYWHERE
        ),
        KernReturn::from_raw(msg_return::SEND_INVALID_DEST.cast_signed())
    );
    assert_eq!(
        task.sys_mach_vm_deallocate(own, aligned, PAGE_SIZE),
        KernReturn::SUCCESS
    );
}

#[test]
fn mach_vm_anywhere_placement_honours_non_contiguous_masks() {
    use litebox_common_macos::{
        syscall::{MachVmAddressMask, MachVmFlags, MachVmProtection},
        user_pointers::UserPtrMut,
    };

    let task = new_task();
    let own = MachPortName(u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap());
    let slot = core::cell::Cell::new(0usize);
    let address = UserPtrMut::from_ptr(slot.as_ptr());
    let rw = VmProtection::READ | VmProtection::WRITE;
    for mask in [0x8000, 0x1_0000] {
        let effective = mask | (PAGE_SIZE - 1);
        // A hint that is a multiple of `effective + 1` but has mask bits set.
        let hints = [0, 0x2_0001_c000, 0x2_0005_0000];
        for hint in hints {
            slot.set(hint);
            assert_eq!(
                task.sys_mach_vm_map(
                    own,
                    address,
                    PAGE_SIZE,
                    MachVmAddressMask(mask),
                    MachVmFlags::ANYWHERE,
                    MachVmProtection::new(rw, false),
                ),
                KernReturn::SUCCESS
            );
            assert_eq!(slot.get() & effective, 0, "mask {mask:#x} hint {hint:#x}");
        }
    }
}

#[test]
fn mach_vm_anywhere_never_places_below_an_occupied_hint() {
    use litebox::platform::PageManagementProvider;
    use litebox_common_macos::{syscall::MachVmFlags, user_pointers::UserPtrMut};

    let task = new_task();
    let own = MachPortName(u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap());
    let slot = core::cell::Cell::new(0usize);
    let address = UserPtrMut::from_ptr(slot.as_ptr());
    let allocate = |at: usize, size: usize| {
        slot.set(at);
        task.sys_mach_vm_allocate(own, address, size, MachVmFlags::ANYWHERE)
    };
    assert_eq!(allocate(0, 2 * PAGE_SIZE), KernReturn::SUCCESS);
    let below = slot.get();
    let hint = below + PAGE_SIZE;
    // Free space below the occupied hint must not be used.
    assert_eq!(
        task.sys_mach_vm_deallocate(own, below, PAGE_SIZE),
        KernReturn::SUCCESS
    );
    assert_eq!(allocate(hint, PAGE_SIZE), KernReturn::SUCCESS);
    assert!(slot.get() > hint, "{:#x} below hint {hint:#x}", slot.get());
    // No room above the hint is KERN_NO_SPACE, like vm_map_locate_space_anywhere.
    let top = <Platform as PageManagementProvider<PAGE_SIZE>>::PLACEMENT_ADDR_MAX;
    assert_eq!(
        allocate(top - PAGE_SIZE, 2 * PAGE_SIZE),
        KernReturn::NO_SPACE
    );
}

/// MIG `mach_vm_map` of anonymous memory, which libsyscall sends when the
/// maximum protection is not VM_PROT_ALL. Returns the kern_return_t and the
/// mapped address.
fn mig_vm_map(
    task: &Task<Platform>,
    address: usize,
    size: usize,
    flags: u32,
    current: u32,
    maximum: u32,
) -> (KernReturn, usize) {
    const VM_INHERIT_DEFAULT: u32 = 1;
    let own = u32::try_from(trap(task, mach_trap::TASK_SELF, &[])).unwrap();
    // One port descriptor (MEMORY_OBJECT_NULL), then the scalar arguments.
    let mut body = 1u32.to_ne_bytes().to_vec();
    body.extend_from_slice(zerocopy::IntoBytes::as_bytes(&MachMsgPortDescriptor {
        disposition: u8::try_from(msg_type::COPY_SEND).unwrap(),
        ..Default::default()
    }));
    body.extend_from_slice(&litebox_common_macos::mach::NDR_RECORD);
    for field in [address as u64, size as u64, 0] {
        body.extend_from_slice(&field.to_ne_bytes());
    }
    body.extend_from_slice(&flags.to_ne_bytes());
    body.extend_from_slice(&0u64.to_ne_bytes());
    for field in [0, current, maximum, VM_INHERIT_DEFAULT] {
        body.extend_from_slice(&field.to_ne_bytes());
    }
    let reply = mig_call(task, own, 4811, &body, true);
    let code = KernReturn::from_raw(word(&reply, 32).cast_signed());
    let mapped = if code == KernReturn::SUCCESS {
        usize::try_from(u64::from_ne_bytes(reply[36..44].try_into().unwrap())).unwrap()
    } else {
        0
    };
    (code, mapped)
}

/// Like XNU's vm_map_protect, a mapping's maximum protection bounds later
/// protection changes (KERN_PROTECTION_FAILURE, or EACCES for mprotect).
#[test]
fn mach_vm_map_enforces_the_maximum_protection() {
    use litebox_common_macos::{
        VmProtection,
        syscall::{MachVmFlags, MachVmProtection},
    };
    const VM_FLAGS_ANYWHERE: u32 = 1;
    const READ: u32 = 1;
    const RW: u32 = 3;

    let task = new_task();
    let own = MachPortName(u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap());
    let rw = VmProtection::READ | VmProtection::WRITE;
    let (code, address) = mig_vm_map(&task, 0, PAGE_SIZE, VM_FLAGS_ANYWHERE, READ, READ);
    assert_eq!(code, KernReturn::SUCCESS);
    assert_eq!(
        task.sys_mach_vm_protect(
            own,
            address,
            PAGE_SIZE,
            false,
            MachVmProtection::new(rw, false)
        ),
        KernReturn::PROTECTION_FAILURE
    );
    assert_eq!(
        task.sys_mprotect(address, PAGE_SIZE, rw),
        Err(Errno::EACCES)
    );
    // Lowering and restoring access within the maximum succeeds.
    for protection in [VmProtection::empty(), VmProtection::READ] {
        assert_eq!(
            task.sys_mach_vm_protect(
                own,
                address,
                PAGE_SIZE,
                false,
                MachVmProtection::new(protection, false)
            ),
            KernReturn::SUCCESS
        );
    }
    // A current protection beyond the maximum is invalid.
    assert_eq!(
        mig_vm_map(&task, 0, PAGE_SIZE, VM_FLAGS_ANYWHERE, RW, READ).0,
        KernReturn::INVALID_ARGUMENT
    );

    // libmalloc reserves address space with max = cur = VM_PROT_NONE and
    // later maps usable memory over parts of it with FIXED|OVERWRITE.
    let (code, reserved) = mig_vm_map(&task, 0, 4 * PAGE_SIZE, VM_FLAGS_ANYWHERE, 0, 0);
    assert_eq!(code, KernReturn::SUCCESS);
    assert_eq!(
        task.sys_mprotect(reserved, PAGE_SIZE, VmProtection::READ),
        Err(Errno::EACCES)
    );
    let slot = core::cell::Cell::new(reserved + PAGE_SIZE);
    assert_eq!(
        task.sys_mach_vm_map(
            own,
            litebox_common_macos::user_pointers::UserPtrMut::from_ptr(slot.as_ptr()),
            PAGE_SIZE,
            litebox_common_macos::syscall::MachVmAddressMask(0),
            MachVmFlags::OVERWRITE,
            MachVmProtection::new(rw, false),
        ),
        KernReturn::SUCCESS
    );
    assert_eq!(slot.get(), reserved + PAGE_SIZE);
    assert_eq!(
        task.sys_mach_vm_protect(
            own,
            reserved + PAGE_SIZE,
            PAGE_SIZE,
            false,
            MachVmProtection::new(VmProtection::empty(), false)
        ),
        KernReturn::SUCCESS
    );
    assert_eq!(
        task.sys_mprotect(reserved + PAGE_SIZE, PAGE_SIZE, rw),
        Ok(())
    );
    // The rest of the reservation keeps its maximum.
    assert_eq!(
        task.sys_mprotect(reserved + 2 * PAGE_SIZE, PAGE_SIZE, VmProtection::READ),
        Err(Errno::EACCES)
    );
}

fn access_at(task: &Task<Platform>, address: usize) -> VmProtection {
    let (_, flags) = task.global.mm.overlapping(address..address + 1)[0];
    let mut protection = VmProtection::empty();
    for (flag, bit) in [
        (
            litebox_common_linux::vmem::VmFlags::VM_READ,
            VmProtection::READ,
        ),
        (
            litebox_common_linux::vmem::VmFlags::VM_WRITE,
            VmProtection::WRITE,
        ),
        (
            litebox_common_linux::vmem::VmFlags::VM_EXEC,
            VmProtection::EXECUTE,
        ),
    ] {
        protection.set(bit, flags.contains(flag));
    }
    protection
}

/// libmalloc's VM_PROT_NONE/VM_PROT_NONE guard reservations refuse every
/// later protection change until pages replacing them are mapped, as
/// vm_map_protect_preflight checks each entry.
#[test]
fn maximum_protection_lives_until_its_pages_are_replaced_or_unmapped() {
    use litebox_common_macos::syscall::{MachVmFlags, MachVmProtection};
    use litebox_common_macos::{MmapFlags, user_pointers::UserPtrMut};
    const VM_FLAGS_FIXED: u32 = 0;
    const VM_FLAGS_ANYWHERE: u32 = 1;
    const VM_FLAGS_OVERWRITE: u32 = 0x4000;
    const ALL: u32 = 7;

    let task = new_task();
    let own = MachPortName(u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap());
    let rw = VmProtection::READ | VmProtection::WRITE;
    let vm_protect = |address, size, protection| {
        task.sys_mach_vm_protect(
            own,
            address,
            size,
            false,
            MachVmProtection::new(protection, false),
        )
    };
    let (code, guard) = mig_vm_map(&task, 0, 4 * PAGE_SIZE, VM_FLAGS_ANYWHERE, 0, 0);
    assert_eq!(code, KernReturn::SUCCESS);
    for protection in [VmProtection::READ, rw] {
        assert_eq!(
            task.sys_mprotect(guard, PAGE_SIZE, protection),
            Err(Errno::EACCES)
        );
        assert_eq!(
            vm_protect(guard, PAGE_SIZE, protection),
            KernReturn::PROTECTION_FAILURE
        );
    }
    // Unmapping drops the limit: the same pages mapped again at an mmap
    // hint, which replaces nothing, accept any protection.
    let remap = |address| {
        task.sys_mmap(
            address,
            PAGE_SIZE,
            VmProtection::empty(),
            MmapFlags::ANONYMOUS | MmapFlags::PRIVATE,
            -1,
            0,
        )
    };
    assert_eq!(
        task.sys_mach_vm_deallocate(own, guard, PAGE_SIZE),
        KernReturn::SUCCESS
    );
    assert_eq!(remap(guard), Ok(guard));
    assert_eq!(vm_protect(guard, PAGE_SIZE, rw), KernReturn::SUCCESS);
    task.sys_munmap(guard + PAGE_SIZE, PAGE_SIZE).unwrap();
    assert_eq!(remap(guard + PAGE_SIZE), Ok(guard + PAGE_SIZE));
    assert_eq!(task.sys_mprotect(guard + PAGE_SIZE, PAGE_SIZE, rw), Ok(()));
    // A protection change spanning an unlimited and a limited page changes
    // neither.
    assert_eq!(
        task.sys_mprotect(guard + PAGE_SIZE, 2 * PAGE_SIZE, VmProtection::READ),
        Err(Errno::EACCES)
    );
    assert_eq!(
        vm_protect(guard + PAGE_SIZE, 2 * PAGE_SIZE, VmProtection::READ),
        KernReturn::PROTECTION_FAILURE
    );
    assert_eq!(access_at(&task, guard + PAGE_SIZE), rw);
    assert_eq!(
        access_at(&task, guard + 2 * PAGE_SIZE),
        VmProtection::empty()
    );
    // Fixed replacements with the maximum VM_PROT_ALL drop the limit:
    // mach_vm_map with VM_FLAGS_OVERWRITE and mmap with MAP_FIXED.
    assert_eq!(
        mig_vm_map(
            &task,
            guard + 2 * PAGE_SIZE,
            PAGE_SIZE,
            VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
            0,
            ALL
        ),
        (KernReturn::SUCCESS, guard + 2 * PAGE_SIZE)
    );
    assert_eq!(
        task.sys_mmap(
            guard + 3 * PAGE_SIZE,
            PAGE_SIZE,
            VmProtection::empty(),
            MmapFlags::ANONYMOUS | MmapFlags::PRIVATE | MmapFlags::FIXED,
            -1,
            0,
        ),
        Ok(guard + 3 * PAGE_SIZE)
    );
    assert_eq!(task.sys_mprotect(guard, 4 * PAGE_SIZE, rw), Ok(()));
    // So does mach_vm_allocate with VM_FLAGS_OVERWRITE.
    let (code, limited) = mig_vm_map(&task, 0, PAGE_SIZE, VM_FLAGS_ANYWHERE, 1, 1);
    assert_eq!(code, KernReturn::SUCCESS);
    let slot = core::cell::Cell::new(limited);
    assert_eq!(
        task.sys_mach_vm_allocate(
            own,
            UserPtrMut::from_ptr(slot.as_ptr()),
            PAGE_SIZE,
            MachVmFlags::OVERWRITE
        ),
        KernReturn::SUCCESS
    );
    assert_eq!(vm_protect(limited, PAGE_SIZE, rw), KernReturn::SUCCESS);
    task.sys_munmap(guard, 4 * PAGE_SIZE).unwrap();
    task.sys_munmap(limited, PAGE_SIZE).unwrap();
}

/// vm_map_protect with set_max: the new maximum must be within every page's
/// maximum; it then becomes the maximum and masks the current protection.
#[test]
fn mach_vm_protect_lowers_the_maximum_protection() {
    use litebox_common_macos::syscall::MachVmProtection;
    const VM_FLAGS_ANYWHERE: u32 = 1;
    const RW: u32 = 3;

    let task = new_task();
    let own = MachPortName(u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap());
    let rw = VmProtection::READ | VmProtection::WRITE;
    let protect = |address, size, set_maximum, protection| {
        task.sys_mach_vm_protect(
            own,
            address,
            size,
            set_maximum,
            MachVmProtection::new(protection, false),
        )
    };
    let (code, address) = mig_vm_map(&task, 0, 4 * PAGE_SIZE, VM_FLAGS_ANYWHERE, RW, RW);
    assert_eq!(code, KernReturn::SUCCESS);
    // Above the maximum.
    assert_eq!(
        protect(address, PAGE_SIZE, true, VmProtection::all()),
        KernReturn::PROTECTION_FAILURE
    );
    assert_eq!(
        protect(address, PAGE_SIZE, true, VmProtection::READ),
        KernReturn::SUCCESS
    );
    assert_eq!(access_at(&task, address), VmProtection::READ);
    assert_eq!(access_at(&task, address + PAGE_SIZE), rw);
    assert_eq!(
        protect(address, PAGE_SIZE, false, rw),
        KernReturn::PROTECTION_FAILURE
    );
    assert_eq!(
        task.sys_mprotect(address, PAGE_SIZE, rw),
        Err(Errno::EACCES)
    );
    // Raising it back fails, for the whole range, before anything changes.
    assert_eq!(
        protect(address, 2 * PAGE_SIZE, true, rw),
        KernReturn::PROTECTION_FAILURE
    );
    assert_eq!(access_at(&task, address + PAGE_SIZE), rw);
    // A hole fails the whole range with KERN_INVALID_ADDRESS.
    task.sys_munmap(address + 2 * PAGE_SIZE, PAGE_SIZE).unwrap();
    assert_eq!(
        protect(
            address + PAGE_SIZE,
            3 * PAGE_SIZE,
            true,
            VmProtection::empty()
        ),
        KernReturn::INVALID_ADDRESS
    );
    assert_eq!(access_at(&task, address + PAGE_SIZE), rw);
    assert_eq!(access_at(&task, address + 3 * PAGE_SIZE), rw);
    task.sys_munmap(address + 3 * PAGE_SIZE, PAGE_SIZE).unwrap();
    // Lowering further is allowed and masks the current protection.
    assert_eq!(
        protect(address, 2 * PAGE_SIZE, true, VmProtection::empty()),
        KernReturn::SUCCESS
    );
    assert_eq!(access_at(&task, address), VmProtection::empty());
    assert_eq!(access_at(&task, address + PAGE_SIZE), VmProtection::empty());
    assert_eq!(
        protect(address + PAGE_SIZE, PAGE_SIZE, false, VmProtection::READ),
        KernReturn::PROTECTION_FAILURE
    );
    // Unmapping drops the lowered maximum.
    task.sys_munmap(address, 2 * PAGE_SIZE).unwrap();
    let remapped = task.sys_mmap(
        address,
        2 * PAGE_SIZE,
        VmProtection::empty(),
        litebox_common_macos::MmapFlags::ANONYMOUS | litebox_common_macos::MmapFlags::PRIVATE,
        -1,
        0,
    );
    assert_eq!(remapped, Ok(address));
    assert_eq!(
        protect(address, 2 * PAGE_SIZE, false, rw),
        KernReturn::SUCCESS
    );
    task.sys_munmap(address, 2 * PAGE_SIZE).unwrap();
}

/// vm_map_protect_preflight walks the range in address order, so a hole
/// and a refused maximum fail with whichever comes first, and neither
/// changes anything.
#[test]
fn protection_errors_follow_address_order() {
    use litebox_common_macos::syscall::MachVmProtection;
    const VM_FLAGS_ANYWHERE: u32 = 1;
    const RW: u32 = 3;

    let task = new_task();
    let own = MachPortName(u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap());
    let rw = VmProtection::READ | VmProtection::WRITE;
    let set_maximum = |address, size, protection| {
        task.sys_mach_vm_protect(
            own,
            address,
            size,
            true,
            MachVmProtection::new(protection, false),
        )
    };
    let (code, address) = mig_vm_map(&task, 0, 4 * PAGE_SIZE, VM_FLAGS_ANYWHERE, RW, RW);
    assert_eq!(code, KernReturn::SUCCESS);
    // A READ maximum, a hole, then another READ maximum.
    assert_eq!(
        set_maximum(address, PAGE_SIZE, VmProtection::READ),
        KernReturn::SUCCESS
    );
    assert_eq!(
        set_maximum(address + 2 * PAGE_SIZE, PAGE_SIZE, VmProtection::READ),
        KernReturn::SUCCESS
    );
    task.sys_munmap(address + PAGE_SIZE, PAGE_SIZE).unwrap();
    let unchanged = || {
        assert_eq!(access_at(&task, address), VmProtection::READ);
        assert_eq!(
            access_at(&task, address + 2 * PAGE_SIZE),
            VmProtection::READ
        );
        assert_eq!(access_at(&task, address + 3 * PAGE_SIZE), rw);
        assert_eq!(
            task.sys_mprotect(address + 3 * PAGE_SIZE, PAGE_SIZE, VmProtection::READ),
            Ok(())
        );
        assert_eq!(
            task.sys_mprotect(address + 3 * PAGE_SIZE, PAGE_SIZE, rw),
            Ok(())
        );
        assert_eq!(
            task.sys_mprotect(address, PAGE_SIZE, VmProtection::READ),
            Ok(())
        );
    };
    // The limited page first: the maximum is refused.
    assert_eq!(
        set_maximum(address, 2 * PAGE_SIZE, rw),
        KernReturn::PROTECTION_FAILURE
    );
    assert_eq!(
        task.sys_mprotect(address, 2 * PAGE_SIZE, rw),
        Err(Errno::EACCES)
    );
    unchanged();
    // The hole first: the range is not mapped.
    assert_eq!(
        set_maximum(address + PAGE_SIZE, 3 * PAGE_SIZE, rw),
        KernReturn::INVALID_ADDRESS
    );
    assert_eq!(
        task.sys_mprotect(address + PAGE_SIZE, 3 * PAGE_SIZE, rw),
        Err(Errno::ENOMEM)
    );
    unchanged();
    task.sys_munmap(address, 4 * PAGE_SIZE).unwrap();
}

/// A replacement that fails before it touches a NONE/NONE page leaves the
/// page mapped, and the page keeps its maximum.
#[test]
fn failed_replacement_keeps_the_maximum_of_pages_it_left_mapped() {
    use litebox_common_macos::MmapFlags;
    use litebox_common_macos::syscall::MachVmProtection;
    const VM_FLAGS_ANYWHERE: u32 = 1;
    const VM_FLAGS_FIXED: u32 = 0;
    const VM_FLAGS_OVERWRITE: u32 = 0x4000;
    const ALL: u32 = 7;

    let task = new_task();
    let own = MachPortName(u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap());
    let rw = VmProtection::READ | VmProtection::WRITE;
    let (code, guard) = mig_vm_map(&task, 0, 2 * PAGE_SIZE, VM_FLAGS_ANYWHERE, 0, 0);
    assert_eq!(code, KernReturn::SUCCESS);
    task.sys_munmap(guard + PAGE_SIZE, PAGE_SIZE).unwrap();
    let still_limited = || {
        assert_eq!(access_at(&task, guard), VmProtection::empty());
        assert_eq!(task.sys_mprotect(guard, PAGE_SIZE, rw), Err(Errno::EACCES));
        assert_eq!(
            task.sys_mach_vm_protect(
                own,
                guard,
                PAGE_SIZE,
                false,
                MachVmProtection::new(rw, false)
            ),
            KernReturn::PROTECTION_FAILURE
        );
    };
    // The second page is unmapped, so each replacement fails before it
    // changes the first.
    assert!(
        task.sys_mmap(
            guard,
            2 * PAGE_SIZE,
            rw,
            MmapFlags::ANONYMOUS | MmapFlags::PRIVATE | MmapFlags::FIXED,
            -1,
            0,
        )
        .is_err()
    );
    still_limited();
    assert_ne!(
        mig_vm_map(
            &task,
            guard,
            2 * PAGE_SIZE,
            VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
            3,
            ALL
        )
        .0,
        KernReturn::SUCCESS
    );
    still_limited();
    task.sys_munmap(guard, PAGE_SIZE).unwrap();
}

/// Shim teardown releases every guest mapping, including one with no access
/// and no maximum (libmalloc's guarded ranges), so a later shim on the same
/// platform can map that range again.
#[test]
fn teardown_releases_mappings_whose_maximum_is_none() {
    const VM_FLAGS_FIXED: u32 = 0;
    const VM_FLAGS_ANYWHERE: u32 = 1;
    const RW: u32 = 3;
    const ALL: u32 = 7;

    let platform = Platform::new();
    let first = task(MacosShimBuilder::new(platform).build());
    let (code, reserved) = mig_vm_map(&first, 0, 4 * PAGE_SIZE, VM_FLAGS_ANYWHERE, 0, 0);
    assert_eq!(code, KernReturn::SUCCESS);
    drop(first);
    let second = task(MacosShimBuilder::new(platform).build());
    assert_eq!(
        mig_vm_map(&second, reserved, 4 * PAGE_SIZE, VM_FLAGS_FIXED, RW, ALL),
        (KernReturn::SUCCESS, reserved)
    );
}

#[test]
fn mach_vm_fixed_realigns_an_unaligned_start() {
    use litebox_common_macos::{syscall::MachVmFlags, user_pointers::UserPtrMut};

    let task = new_task();
    let own = MachPortName(u32::try_from(trap(&task, mach_trap::TASK_SELF, &[])).unwrap());
    let slot = core::cell::Cell::new(0usize);
    let address = UserPtrMut::from_ptr(slot.as_ptr());
    let allocate = |at: usize, size: usize, flags: MachVmFlags| {
        slot.set(at);
        task.sys_mach_vm_allocate(own, address, size, flags)
    };
    assert_eq!(
        allocate(0, 2 * PAGE_SIZE, MachVmFlags::ANYWHERE),
        KernReturn::SUCCESS
    );
    let base = slot.get();
    let sentinel = base + PAGE_SIZE;
    UserPtrMut::<u8>::from_usize(sentinel)
        .write_at_offset::<Platform>(0, 0xa5)
        .unwrap();
    // FIXED|OVERWRITE of one page from inside the first page replaces only
    // the first page.
    assert_eq!(
        allocate(base + 1, PAGE_SIZE, MachVmFlags::OVERWRITE),
        KernReturn::SUCCESS
    );
    assert_eq!(slot.get(), base);
    assert_eq!(read_guest(sentinel, 1), Some(vec![0xa5]));
    // Without OVERWRITE, a free first page suffices.
    assert_eq!(
        task.sys_mach_vm_deallocate(own, base, PAGE_SIZE),
        KernReturn::SUCCESS
    );
    assert_eq!(
        allocate(base + 1, PAGE_SIZE, MachVmFlags::empty()),
        KernReturn::SUCCESS
    );
    assert_eq!(read_guest(sentinel, 1), Some(vec![0xa5]));
}

#[test]
fn process_and_security_syscalls_match_an_unsigned_process() {
    let task = new_task();
    let status = 0xffff_ffffu32;
    let mut out = status;
    assert_eq!(bsd(&task, nr::ISSETUGID, &[]), Ok(0));
    // csops(CS_OPS_STATUS) on itself: no flags; other pids are invisible.
    assert_eq!(
        bsd(
            &task,
            nr::CSOPS,
            &[0, 0, core::ptr::from_mut(&mut out) as usize, 4]
        ),
        Ok(0)
    );
    assert_eq!(out, 0);
    assert_eq!(
        bsd(&task, nr::CSOPS, &[77, 0, 0, 0]),
        Err(Errno::ESRCH.raw())
    );
    assert_eq!(
        bsd(&task, nr::CSOPS, &[0, 16, 0, 4]),
        Err(Errno::EINVAL.raw())
    );
    // SIP fully enabled; Rosetta and MAC policies absent.
    let mask = 0x1u32;
    assert_eq!(
        bsd(
            &task,
            nr::CSRCTL,
            &[0, core::ptr::from_ref(&mask) as usize, 4]
        ),
        Err(Errno::EPERM.raw())
    );
    assert_eq!(bsd(&task, nr::CSRCTL, &[0, 0, 4]), Err(Errno::EINVAL.raw()));
    assert_eq!(
        bsd(&task, nr::CROSSARCH_TRAP, &[0]),
        Err(Errno::ENOTSUP.raw())
    );
    assert_eq!(
        bsd(&task, nr::CROSSARCH_TRAP, &[1]),
        Err(Errno::EINVAL.raw())
    );
    let policy = c"AMFI";
    assert_eq!(
        bsd(&task, nr::MAC_SYSCALL, &[policy.as_ptr() as usize, 0x5a, 0]),
        Err(Errno::ENOPOLICY.raw())
    );
    // sigprocmask keeps SIGKILL/SIGSTOP unmaskable.
    let all = u32::MAX;
    let mut old = 0u32;
    assert_eq!(
        bsd(
            &task,
            nr::SIGPROCMASK,
            &[3, core::ptr::from_ref(&all) as usize, 0]
        ),
        Ok(0)
    );
    assert_eq!(
        bsd(
            &task,
            nr::SIGPROCMASK,
            &[1, 0, core::ptr::from_mut(&mut old) as usize]
        ),
        Ok(0)
    );
    assert_eq!(old, !((1 << 8) | (1 << 16)));
    assert_eq!(
        bsd(
            &task,
            nr::SIGPROCMASK,
            &[9, core::ptr::from_ref(&all) as usize, 0]
        ),
        Err(Errno::EINVAL.raw())
    );
    // map_with_linking_np leaves fixups to dyld.
    assert_eq!(
        bsd(&task, nr::MAP_WITH_LINKING_NP, &[0; 4]),
        Err(Errno::EINVAL.raw())
    );
    // abort_with_payload ends the guest with SIGABRT.
    let reason = c"test abort";
    assert!(
        bsd(
            &task,
            nr::ABORT_WITH_PAYLOAD,
            &[1, 2, 0, 0, reason.as_ptr() as usize, 0]
        )
        .is_ok()
    );
    assert_eq!(task.process.exit_status(), Some(128 + 6));
}

#[test]
fn terminate_with_payload_kills_only_the_guest_itself() {
    let task = new_task();
    let reason = c"test terminate";
    let terminate = |pid: usize| {
        bsd(
            &task,
            nr::TERMINATE_WITH_PAYLOAD,
            &[pid, 1, 2, 0, 0, reason.as_ptr() as usize],
        )
    };
    // terminate_with_payload_internal: EINVAL before any process lookup.
    for pid in [0, (-1isize).cast_unsigned(), 0xffff_ffff] {
        assert_eq!(terminate(pid), Err(Errno::EINVAL.raw()));
    }
    assert_eq!(terminate(77), Err(Errno::ESRCH.raw()));
    assert_eq!(task.process.exit_status(), None);
    // The guest itself is killed with SIGKILL, unlike abort_with_payload's SIGABRT.
    assert!(terminate(task.params.pid.cast_unsigned() as usize).is_ok());
    assert_eq!(task.process.exit_status(), Some(128 + 9));
}

/// A four-byte message to a send right of `port`.
pub(super) fn timed_send(task: &Task<Platform>, port: u32, timeout: u32) -> u32 {
    let header = MachMsgHeader {
        bits: msgh_bits::ports(msg_type::COPY_SEND, 0),
        remote_port: port,
        id: 7,
        ..Default::default()
    };
    send_from_buffer(task, header, timeout).0
}

/// A send of `header` and four bytes with a timeout, and the header it leaves in its buffer.
fn send_from_buffer(
    task: &Task<Platform>,
    header: MachMsgHeader,
    timeout: u32,
) -> (u32, MachMsgHeader) {
    let mut buffer = [0u8; 64];
    buffer[..24].copy_from_slice(zerocopy::IntoBytes::as_bytes(&header));
    let data = buffer.as_mut_ptr() as usize;
    let options = SEND | SEND_TIMEOUT;
    let result = msg2_at(task, data, options, header, 28, 0, 0, 0, timeout);
    (result, header_of(&buffer))
}

/// A send of one port descriptor with a timeout, and the message it leaves in its buffer.
pub(super) fn send_descriptor(
    task: &Task<Platform>,
    remote: u32,
    name: u32,
    disposition: u32,
    timeout: u32,
) -> (u32, [u8; 40]) {
    let mut buffer = [0u8; 40];
    buffer[24..28].copy_from_slice(&1u32.to_ne_bytes());
    let descriptor = MachMsgPortDescriptor {
        name,
        disposition: u8::try_from(disposition).unwrap(),
        ..Default::default()
    };
    buffer[28..40].copy_from_slice(zerocopy::IntoBytes::as_bytes(&descriptor));
    let header = MachMsgHeader {
        bits: msgh_bits::ports(msg_type::COPY_SEND, 0) | msgh_bits::COMPLEX,
        remote_port: remote,
        id: 9,
        ..Default::default()
    };
    let data = buffer.as_mut_ptr() as usize;
    let options = SEND | SEND_TIMEOUT;
    let result = msg2_at(task, data, options, header, 40, 1, 0, 0, timeout);
    (result, buffer)
}

/// A receive with `options` into a `size`-byte buffer with a timeout: its result and buffer.
fn receive_with(
    task: &Task<Platform>,
    port: u32,
    options: u64,
    size: u32,
    timeout: u32,
) -> (u32, [u8; 256]) {
    let mut buffer = [0u8; 256];
    let data = buffer.as_mut_ptr() as usize;
    let options = RECEIVE | RCV_TIMEOUT | options;
    let header = MachMsgHeader::default();
    let result = msg2_at(task, data, options, header, 0, 0, port, size, timeout);
    (result, buffer)
}

/// Returns the result and the received message id.
pub(super) fn timed_receive(task: &Task<Platform>, port: u32, timeout: u32) -> (u32, i32) {
    let (result, buffer) = receive_with(task, port, 0, 256, timeout);
    (result, header_of(&buffer).id)
}

/// A port with a send right in this space and a full queue.
pub(super) fn full_port(task: &Task<Platform>) -> u32 {
    let port = construct(task, mpo::INSERT_SEND_RIGHT);
    for _ in 0..litebox_common_macos::mach::MACH_PORT_QLIMIT_DEFAULT {
        assert_eq!(timed_send(task, port, 0), msg_return::SUCCESS);
    }
    port
}

/// A blocked receive ends when its right moves or dies, and a blocked send succeeds when its
/// port dies, destroying its message (`ipc_kmsg_send`). The send holds the rights it copied in:
/// its `COPY_SEND` descriptor's name releases the send right while it sleeps.
#[test]
fn blocked_mach_msgs_follow_their_port() {
    use super::sync::{await_waits, spawn_sibling};
    let task = new_task();
    let [moved, died, carrier] = [0; 3].map(|_| construct(&task, 0));
    let full = full_port(&task);
    let copied = construct(&task, mpo::INSERT_SEND_RIGHT);
    std::thread::scope(|scope| {
        let receive = |port| move |waiter: &Task<Platform>| timed_receive(waiter, port, 10_000).0;
        let send_copy = move |sender: &Task<Platform>| {
            send_descriptor(sender, full, copied, msg_type::COPY_SEND, 10_000).0
        };
        let waiters = [
            spawn_sibling(scope, task.new_sibling(0), receive(moved)),
            spawn_sibling(scope, task.new_sibling(0), receive(died)),
            spawn_sibling(scope, task.new_sibling(0), send_copy),
        ];
        await_waits(&task, 3);
        let released = mod_refs(&task, copied, port_right::SEND, -1);
        assert_eq!(released, KernReturn::SUCCESS);
        // Lets the waiters block, so only a wakeup ends their waits before the timeouts.
        std::thread::sleep(core::time::Duration::from_millis(20));
        let sent = send_port(&task, carrier, moved, msg_type::MOVE_RECEIVE);
        assert_eq!(sent, msg_return::SUCCESS);
        for port in [died, full] {
            assert_eq!(
                mod_refs(&task, port, port_right::RECEIVE, -1),
                KernReturn::SUCCESS
            );
        }
        let ended = waiters.map(|waiter| waiter.join().unwrap());
        let changed = msg_return::RCV_PORT_CHANGED;
        assert_eq!(ended, [changed, changed, msg_return::SUCCESS]);
    });
}

/// A message posted to blocked receivers goes to the first that can take it, with the next
/// sequence number (`ipc_mqueue_post`): a `MACH_RCV_LARGE` receiver with too small a buffer
/// learns its size and leaves it to the next receiver or the queue; another receiver gets
/// `MACH_RCV_TOO_LARGE` and destroys it.
#[test]
fn messages_posted_to_blocked_receivers_go_to_the_first_that_fits() {
    use super::sync::{await_waits, spawn_sibling};
    /// `MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_SEQNO)`: the 28-byte message needs 40 bytes.
    const SEQNO_TRAILER: u64 = 1 << 24;
    let (large, too_large) = (RCV_LARGE, msg_return::RCV_TOO_LARGE);
    // The blocked receivers in queue order, with their options and buffer sizes, and how
    // their receives end; the seqno of the message if it stays queued.
    let rows = [
        (
            &[(large, 32), (0, 64)][..],
            &[(too_large, 28, 0), (msg_return::SUCCESS, 28, 0)][..],
            None,
        ),
        (&[(large, 32)], &[(too_large, 28, 0)], Some(1)),
        // The bare header of the destroyed message.
        (&[(0, 32)], &[(too_large, 24, 0)], None),
        // The destroyed message took its seqno.
        (&[], &[], Some(3)),
    ];
    let task = new_task();
    let port = construct(&task, mpo::INSERT_SEND_RIGHT);
    // A receive with a `size`-byte buffer: its result, its header's size field and seqno.
    let receive = move |task: &Task<Platform>, options: u64, size, timeout| {
        let (result, buffer) = receive_with(task, port, SEQNO_TRAILER | options, size, timeout);
        (result, header_of(&buffer).size, word(&buffer, 36))
    };
    let mut waits = 0;
    for (index, (receivers, ended, queued)) in rows.into_iter().enumerate() {
        std::thread::scope(|scope| {
            let receivers = receivers.iter().map(|&(options, size)| {
                let sibling = task.new_sibling(0);
                let receiver = spawn_sibling(scope, sibling, move |task| {
                    receive(task, options, size, 10_000)
                });
                waits += 1;
                await_waits(&task, waits);
                receiver
            });
            let receivers: Vec<_> = receivers.collect();
            assert_eq!(
                timed_send(&task, port, 0),
                msg_return::SUCCESS,
                "row {index}"
            );
            let receivers = receivers
                .into_iter()
                .map(|receiver| receiver.join().unwrap());
            assert_eq!(receivers.collect::<Vec<_>>(), ended, "row {index}");
        });
        let left = queued.map(|seqno| (msg_return::SUCCESS, 28, seqno));
        let none = (msg_return::RCV_TIMED_OUT, 0, 0);
        let received = receive(&task, 0, 64, 0);
        assert_eq!(received, left.unwrap_or(none), "row {index}");
    }
    // A receiver learns the size only of a message then taken: a send-once notification the
    // budget cannot queue is lost unseen, and the receiver learns of the next message, with its
    // receive name under MACH_RCV_LARGE_IDENTITY.
    let carrier = construct(&task, mpo::INSERT_SEND_RIGHT);
    let sent = simple_send(
        &task,
        msg_type::COPY_SEND,
        carrier,
        msg_type::MAKE_SEND_ONCE,
        port,
    );
    assert_eq!(sent, msg_return::SUCCESS);
    let (result, buffer) = receive_with(&task, carrier, 0, 256, 0);
    assert_eq!(result, msg_return::SUCCESS);
    let send_once = header_of(&buffer).remote_port;
    std::thread::scope(|scope| {
        let options = SEQNO_TRAILER | large | RCV_LARGE_IDENTITY;
        let receiver = spawn_sibling(scope, task.new_sibling(0), move |task| {
            receive_with(task, port, options, 32, 10_000)
        });
        await_waits(&task, waits + 1);
        // Room for the notification's body, not for queue slots.
        let taken = {
            let mut ipc = task.global.ipc.lock();
            let taken = ipc.exhaust_queued_bytes() - 64;
            ipc.return_queued_bytes(64);
            taken
        };
        let released = mod_refs(&task, send_once, port_right::SEND_ONCE, -1);
        assert_eq!(released, KernReturn::SUCCESS);
        task.global.ipc.lock().return_queued_bytes(taken);
        assert_eq!(timed_send(&task, port, 0), msg_return::SUCCESS);
        let (result, buffer) = receiver.join().unwrap();
        let header = header_of(&buffer);
        assert_eq!((result, header.size), (too_large, 28));
        assert_eq!(header.local_port, port);
    });
    assert_eq!(receive(&task, 0, 64, 0), (msg_return::SUCCESS, 28, 4));
}

/// A failed send returns its header rights as received (`mach_msg_receive_pseudo`), adding
/// `MACH_MSG_IPC_SPACE` for one it cannot name; past the queued-bytes budget it fails before
/// their copy-in (`ipc_kmsg_alloc`) and keeps them.
#[test]
fn failed_sends_return_their_header_rights() {
    let task = new_task();
    let full = full_port(&task);
    let header = MachMsgHeader {
        bits: msgh_bits::ports(msg_type::COPY_SEND, msg_type::MAKE_SEND_ONCE),
        remote_port: full,
        local_port: construct(&task, 0),
        voucher_port: 0x1234,
        ..Default::default()
    };
    let returned_bits = msgh_bits::ports(msg_type::PORT_SEND, msg_type::PORT_SEND_ONCE);
    // Without and after waiting.
    for timeout in [0, 1] {
        let (result, returned) = send_from_buffer(&task, header, timeout);
        assert_eq!(result, msg_return::SEND_TIMED_OUT);
        assert_eq!((returned.bits, returned.remote_port), (returned_bits, full));
        assert_ne!(returned.local_port, 0);
    }
    // Descriptor rights are copied in before the queue is found full, and come back too.
    let receive = construct(&task, 0);
    let (result, returned) = send_descriptor(&task, full, receive, msg_type::MAKE_SEND_ONCE, 0);
    assert_eq!(result, msg_return::SEND_TIMED_OUT);
    let descriptor: MachMsgPortDescriptor =
        zerocopy::FromBytes::read_from_bytes(&returned[28..40]).unwrap();
    assert_eq!(u32::from(descriptor.disposition), msg_type::PORT_SEND_ONCE);
    assert_ne!(descriptor.name, receive);
    assert_eq!(
        mod_refs(&task, descriptor.name, port_right::SEND_ONCE, -1),
        KernReturn::SUCCESS
    );
    task.global.ipc.lock().exhaust_names();
    let (result, returned) = send_from_buffer(&task, header, 1);
    assert_eq!(result, msg_return::SEND_TIMED_OUT | msg_return::IPC_SPACE);
    // The send-once right that could not be named is destroyed.
    assert_eq!((returned.bits, returned.local_port), (returned_bits, 0));
    // Without a voucher disposition, the field round-trips (`ipc_kmsg_copyin_header`).
    assert_eq!(returned.voucher_port, 0x1234);
    task.global.ipc.lock().exhaust_queued_bytes();
    let (result, returned) = send_from_buffer(&task, header, 0);
    assert_eq!(
        (result, returned.bits),
        (msg_return::SEND_NO_BUFFER, header.bits)
    );
}
