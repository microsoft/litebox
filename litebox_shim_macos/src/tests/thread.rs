// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::mach::{bsd, guest_page, new_task};
use super::ulock::{BOUND_US, UL_UNFAIR_LOCK, await_waiters, port_of, ulock_wait};
use super::*;
use litebox::utils::TruncateExt as _;
use litebox_common_macos::{syscall::nr, user_pointers::UserPtrMut};

/// libpthread's join: once the terminating thread has left the task, the kernel publishes its
/// port name, low bits clear, in the join word, wakes the joiner, then releases the name.
#[test]
fn bsdthread_terminate_wakes_the_join_ulock_then_releases_the_port() {
    let task = new_task();
    let join_page = guest_page(&task);
    let stack = guest_page(&task);
    let worker = task.new_sibling(0);
    let worker_port = port_of(&task, &worker);
    let join_word = UserPtrMut::<u32>::from_usize(join_page);
    join_word
        .write_at_offset::<Platform>(0, worker_port.trunc())
        .unwrap();
    std::thread::scope(|scope| {
        let joiner = task.new_sibling(0);
        let waiter = scope
            .spawn(move || ulock_wait(&joiner, UL_UNFAIR_LOCK, join_page, worker_port, BOUND_US));
        await_waiters(&task, join_page, 1);
        assert_eq!(
            bsd(
                &worker,
                nr::BSDTHREAD_TERMINATE,
                &[stack, PAGE_SIZE, worker_port, join_page]
            ),
            Ok(0)
        );
        assert_eq!(
            worker.continuation(&mut PtRegs::default()),
            ContinueOperation::Terminate
        );
        assert!(
            task.global
                .ipc
                .lock()
                .thread_for_name(worker_port.trunc())
                .is_some()
        );
        let id = worker.thread.guest.id;
        drop(worker);
        assert!(!task.process.0.threads.lock().contains_key(&id));
        assert_eq!(waiter.join().unwrap(), Ok(0));
    });
    let port: u32 = worker_port.trunc();
    assert_eq!(join_word.read_at_offset::<Platform>(0), Some(port & !0x3));
    assert!(!task.global.mm.range_has_permissions(
        stack..stack + PAGE_SIZE,
        litebox::platform::page_mgmt::MemoryRegionPermissions::READ
    ));
    assert_eq!(
        task.global.ipc.lock().deallocate(worker_port.trunc()),
        KernReturn::INVALID_NAME
    );
}

/// A shim panic ends a started thread without `bsdthread_terminate` or a process exit, so it
/// ends the process with SIGABRT, even after the main thread has ended.
#[test]
fn a_shim_panic_on_a_started_thread_ends_the_process() {
    let main = new_task();
    let process = main.process.clone();
    let worker = main.new_sibling(0);
    terminate_thread(main);
    let panicked = on_thread(worker, |_| panic!("shim panic"));
    assert!(panicked.recv_timeout(BOUND).is_err());
    assert_eq!(
        process.wait_for_exit(),
        Some(128 + litebox_common_macos::SIGABRT)
    );
}
