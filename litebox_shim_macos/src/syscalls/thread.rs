// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! libpthread's kernel side (`bsdthread_*`), after libpthread's `kern/kern_support.c`, and
//! per-thread signal state, after XNU's `bsd/kern/kern_sig.c`.

use crate::{ShimPlatform, Task, thread::NewThread};
use alloc::boxed::Box;
use core::sync::atomic::Ordering;
use litebox::utils::TruncateExt;
use litebox_common_linux::PtRegs;
use litebox_common_macos::{
    errno::Errno,
    mach::port_name_is_valid,
    syscall::{BsdthreadCreateFlags, MachPortName, SigSet, SigmaskHow, UlockFlags, UlockOpcode},
    user_pointers::{UserPtr, UserPtrMut},
};
use zerocopy::{FromBytes, Immutable, IntoBytes};

// TODO: bsdthread_ctl, which libpthread requires BSDTHREADCTL and SETSELF to announce.
/// `PTHREAD_FEATURE_SUPPORTED` without the workqueue features (KEVENT, WORKLOOP,
/// COOPERATIVE_WORKQ), which are not emulated. The guest is not JIT-entitled.
pub(crate) const PTHREAD_FEATURE_SUPPORTED: u32 = 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x4000_0000;
/// `_PTHREAD_REG_DEFAULT_USE_ULOCK` (kern_internal.h).
const PTHREAD_REG_DEFAULT_USE_ULOCK: u32 = 0x100;
const PTHREAD_MUTEX_POLICY_FIRSTFIT_NP: u32 = 3;
const MAX_PTHREAD_SIZE: i32 = 64 * 1024;

/// `struct _pthread_registration_data` (libpthread `kern/kern_internal.h`).
#[derive(Clone, Copy, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C, packed)]
pub(crate) struct PthreadRegistrationData {
    pub version: u64,
    pub dispatch_queue_offset: u64,
    pub main_qos: u64,
    pub tsd_offset: u32,
    pub return_to_kernel_offset: u32,
    pub mach_thread_self_offset: u32,
    pub stack_addr_hint: u64,
    pub mutex_default_policy: u32,
    pub joinable_offset_bits: u32,
    pub wq_quantum_expiry_offset: u32,
}
const _: () = assert!(
    size_of::<PthreadRegistrationData>() == 0x38
        && core::mem::offset_of!(PthreadRegistrationData, stack_addr_hint) == 0x24
        && core::mem::offset_of!(PthreadRegistrationData, wq_quantum_expiry_offset) == 0x34
);

#[derive(Clone, Copy, Debug)]
pub(crate) struct PthreadRegistration {
    pub threadstart: usize,
    pub tsd_offset: u32,
    pub mach_thread_self_offset: u32,
}

/// `sigcantmask`: SIGKILL and SIGSTOP.
const UNMASKABLE_SIGNALS: u32 = (1 << (9 - 1)) | (1 << (17 - 1));

impl<P: ShimPlatform> Task<P> {
    /// One registration per process.
    pub(crate) fn sys_bsdthread_register(
        &self,
        threadstart: usize,
        pthread_size: i32,
        data: usize,
        data_size: usize,
    ) -> Result<u32, Errno> {
        if !(0..=MAX_PTHREAD_SIZE).contains(&pthread_size) {
            return Err(Errno::EINVAL);
        }
        let pthread_size = pthread_size.cast_unsigned();
        let mut registration = PthreadRegistrationData::default();
        let copy_size = size_of::<PthreadRegistrationData>().min(data_size);
        if data != 0 {
            if data_size < size_of::<u64>() {
                return Err(Errno::EINVAL);
            }
            let copied = UserPtr::<u8>::from_usize(data)
                .to_owned_slice::<P>(copy_size)
                .ok_or(Errno::EFAULT)?;
            registration.as_mut_bytes()[..copy_size].copy_from_slice(&copied);
            if registration.version != data_size as u64 {
                return Err(Errno::EINVAL);
            }
        }
        let mut registered = self.global.pthread_registration.lock();
        if registered.is_some() {
            return Err(Errno::EINVAL);
        }
        let slot: u32 = size_of::<u64>().trunc();
        let max_tsd_offset =
            if pthread_size >= slot && registration.tsd_offset <= pthread_size - slot {
                pthread_size - registration.tsd_offset - slot
            } else {
                registration.tsd_offset = 0;
                0
            };
        let clamp = |value: u32| if value > max_tsd_offset { 0 } else { value };
        if registration.dispatch_queue_offset > u64::from(max_tsd_offset) {
            registration.dispatch_queue_offset = 0;
        }
        registration.return_to_kernel_offset = clamp(registration.return_to_kernel_offset);
        registration.mach_thread_self_offset = clamp(registration.mach_thread_self_offset);
        registration.wq_quantum_expiry_offset = clamp(registration.wq_quantum_expiry_offset);
        *registered = Some(PthreadRegistration {
            threadstart,
            tsd_offset: registration.tsd_offset,
            mach_thread_self_offset: registration.mach_thread_self_offset,
        });
        drop(registered);
        if data != 0 {
            registration.version = size_of::<PthreadRegistrationData>() as u64;
            // TODO: main-thread QoS and stack_addr_hint. Unspecified (0) is XNU's main_qos
            // without main-thread QoS; without a hint libpthread keeps its own.
            registration.main_qos = 0;
            registration.stack_addr_hint = 0;
            // First-fit with ulocks (the pthread_mutex_default_policy boot-arg); psynch is not
            // emulated. 0 keeps libpthread's psynch default (`_pthread_mutex_global_init`).
            registration.mutex_default_policy =
                PTHREAD_REG_DEFAULT_USE_ULOCK | PTHREAD_MUTEX_POLICY_FIRSTFIT_NP;
            UserPtrMut::<u8>::from_usize(data)
                .copy_from_slice::<P>(0, &registration.as_bytes()[..copy_size])
                .ok_or(Errno::EINVAL)?;
        }
        Ok(PTHREAD_FEATURE_SUPPORTED)
    }

    /// `_bsdthread_create` at the registered `thread_start`. Returns `pthread`.
    pub(crate) fn sys_bsdthread_create(
        &self,
        function: usize,
        argument: usize,
        stack: usize,
        pthread: usize,
        flags: BsdthreadCreateFlags,
    ) -> Result<usize, Errno> {
        let Some(registration) = *self.global.pthread_registration.lock() else {
            return Err(Errno::EINVAL);
        };
        // TODO: caller-supplied stacks; libpthread joins such a thread through
        // __semwait_signal_nocancel. Any error but EMFILE makes pthread_create fail with EAGAIN.
        if stack != pthread {
            self.log_unsupported_once("bsdthread_create(custom stack)", 0, format_args!(""));
            return Err(Errno::ENOTSUP);
        }
        let tsd_base = if registration.tsd_offset == 0 {
            0
        } else {
            // machine_thread_set_tsd_base: addresses beyond the map become 0.
            let base = pthread.wrapping_add(registration.tsd_offset as usize);
            if base > P::TASK_ADDR_MAX { 0 } else { base }
        };
        let child = self.try_new_sibling(tsd_base).ok_or(Errno::ENOMEM)?;
        let port = self.global.ipc.lock().copyout_send(child.thread.guest.port);
        let release_port = || {
            let _ = self.global.ipc.lock().deallocate(port);
        };
        let flags = match self.prepare_thread(port, pthread, flags, registration) {
            Ok(flags) => flags,
            Err(error) => {
                release_port();
                return Err(error);
            }
        };
        let mut ctx = PtRegs {
            pc: registration.threadstart,
            sp: stack,
            ..PtRegs::default()
        };
        ctx.regs[..6].copy_from_slice(&[
            pthread,
            port as usize,
            function,
            argument,
            stack,
            flags.bits() as usize,
        ]);
        // SAFETY: the context is guest register state; faults in guest code are the guest's.
        let spawned = unsafe {
            litebox::platform::ThreadProvider::spawn_thread(
                self.global.platform,
                &ctx,
                Box::new(NewThread(child)),
            )
        };
        if let Err(error) = spawned {
            litebox_util_log::error!(error:% = error; "cannot start a guest thread");
            release_port();
            return Err(Errno::ENOMEM);
        }
        Ok(pthread)
    }

    /// `_bsdthread_create`: validate after allocating the thread and port.
    fn prepare_thread(
        &self,
        port: u32,
        pthread: usize,
        flags: BsdthreadCreateFlags,
        registration: PthreadRegistration,
    ) -> Result<BsdthreadCreateFlags, Errno> {
        if !port_name_is_valid(port) {
            return Err(Errno::EMFILE);
        }
        if !flags.contains(BsdthreadCreateFlags::CUSTOM) {
            return Err(Errno::EINVAL);
        }
        let mut flags = flags;
        if registration.tsd_offset != 0 {
            flags |= BsdthreadCreateFlags::TSD_BASE_SET;
        }
        if flags.contains(BsdthreadCreateFlags::SUSPENDED) {
            // thread_resume is not emulated.
            self.log_unsupported_once(
                "bsdthread_create(PTHREAD_START_SUSPENDED)",
                0,
                format_args!(""),
            );
            return Err(Errno::EINVAL);
        }
        // TODO: PTHREAD_START_SETSCHED and PTHREAD_START_QOSCLASS; the host schedules guest
        // threads.
        if registration.mach_thread_self_offset != 0 && registration.tsd_offset != 0 {
            let slot = pthread
                .wrapping_add(registration.tsd_offset as usize)
                .wrapping_add(registration.mach_thread_self_offset as usize);
            UserPtrMut::<u64>::from_usize(slot)
                .write_at_offset::<P>(0, u64::from(port))
                .ok_or(Errno::EFAULT)?;
        }
        Ok(flags)
    }

    /// `bsdthread_terminate`; the thread never returns.
    pub(crate) fn sys_bsdthread_terminate(
        &self,
        stack: usize,
        size: usize,
        port: MachPortName,
        sema_or_ulock: usize,
    ) {
        let mut port = port;
        // pthread_shims.c: port names end in 0x3 and ulocks are aligned, so any other value is
        // a join ulock, woken once the thread has left the task; the port name lives until then.
        let semaphore = MachPortName(sema_or_ulock.trunc());
        if sema_or_ulock != 0 && sema_or_ulock != (semaphore.0 | 0x3) as usize {
            self.thread.join_ulock.set(Some((sema_or_ulock, port)));
            port = MachPortName::NULL;
        }
        // TODO: signal the semaphore libpthread passes for a thread on a caller-supplied
        // stack, which bsdthread_create refuses.
        if stack != 0 && size != 0 {
            // TODO: XNU keeps the main thread's stack mapped, made reusable and inaccessible.
            let _ = self.mach_vm_deallocate(stack, size);
        }
        if port != MachPortName::NULL {
            let _ = self.global.ipc.lock().deallocate(port.0);
        }
        self.thread.terminated.set(true);
    }

    /// `uthread_joiner_wake`: publish the port name, low bits clear, in the join word, wake
    /// every joiner, then release the name.
    pub(crate) fn wake_joiner(&self, address: usize, port: MachPortName) {
        // copyoutmap_atomic32 refuses an unaligned word.
        if address.is_multiple_of(4) {
            let _ = UserPtrMut::<u32>::from_usize(address).write_at_offset::<P>(0, port.0 & !0x3);
        }
        let _ = self.sys_ulock_wake(
            UlockOpcode::UnfairLock,
            UlockFlags::WAKE_ALL | UlockFlags::WAKE_ALLOW_NON_OWNER,
            address,
            0,
        );
        let _ = self.global.ipc.lock().deallocate(port.0);
    }

    /// `sigprocmask`: XNU applies the process mask to every thread.
    pub(crate) fn sys_sigprocmask(
        &self,
        how: SigmaskHow,
        mask: Option<UserPtr<SigSet>>,
        old_mask: Option<UserPtrMut<SigSet>>,
    ) -> Result<(), Errno> {
        self.change_signal_mask(how, mask, old_mask)
    }

    fn change_signal_mask(
        &self,
        how: SigmaskHow,
        mask: Option<UserPtr<SigSet>>,
        old_mask: Option<UserPtrMut<SigSet>>,
    ) -> Result<(), Errno> {
        let old = self.thread.guest.signal_mask.load(Ordering::Relaxed);
        if let Some(mask) = mask {
            let SigSet(new) = mask.read_at_offset::<P>(0).ok_or(Errno::EFAULT)?;
            let change = |current: u32| match how {
                SigmaskHow::Block => Some(current | (new & !UNMASKABLE_SIGNALS)),
                SigmaskHow::Unblock => Some(current & !(new & !UNMASKABLE_SIGNALS)),
                SigmaskHow::SetMask => Some(new & !UNMASKABLE_SIGNALS),
                SigmaskHow::Unknown(_) => None,
            };
            change(old).ok_or(Errno::EINVAL)?;
            // One read-modify-write per thread, so a concurrent change is not lost.
            let apply = |thread: &crate::GuestThread<P>| {
                let _ = thread
                    .signal_mask
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, change);
            };
            self.for_each_thread(apply);
        }
        if let Some(old_mask) = old_mask {
            // XNU ignores this copyout's failure.
            let _ = old_mask.write_at_offset::<P>(0, SigSet(old));
        }
        Ok(())
    }
}
