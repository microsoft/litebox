// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A forked child must not continue the parent's DRBG stream. This lives in
//! its own test binary so no other test thread can hold a lock across `fork`.

#![cfg(all(target_arch = "x86_64", unix))]

#[test]
fn forked_child_gets_an_independent_random_stream() {
    litebox_crypto::init();
    let mut fds = [0i32; 2];
    // Safety: valid array for the two descriptors.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // Safety: the child only generates randomness, writes it, and exits.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    let mut sample = [0u8; 64];
    litebox_crypto::random(&mut sample[..16]);
    litebox_crypto::random(&mut sample[16..]);
    if pid == 0 {
        // Safety: writes the sample to the pipe, then exits without unwinding.
        unsafe {
            libc::write(fds[1], sample.as_ptr().cast(), sample.len());
            libc::_exit(0);
        }
    }
    let mut child = [0u8; 64];
    // Safety: reads into a valid buffer; waits for the child.
    unsafe {
        assert_eq!(
            libc::read(fds[0], child.as_mut_ptr().cast(), child.len()),
            64
        );
        let mut status = 0;
        libc::waitpid(pid, &raw mut status, 0);
    }
    assert_ne!(sample, child, "child repeated the parent's DRBG output");
}
