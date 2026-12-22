// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::{ChannelError, VmUserland};
use core::sync::atomic::Ordering;
use litebox_broker_transport::call_lane_pool::Admission;
use litebox_common_vm_abi::Status;
use litebox_platform::sync::{Mutex, MutexGuard, RawMutex as _};
use litebox_platform_vm_userland::RawMutex;

pub(crate) struct VmAdmission;

pub(crate) struct VmState<T> {
    state: Mutex<VmUserland, T>,
    /// Nonzero once a lane is freed (or the pool failed) since a waiter
    /// last found every lane taken.
    lane_freed: RawMutex,
}

impl Admission for VmAdmission {
    type Error = ChannelError;
    type State<T> = VmState<T>;
    type Guard<'a, T: 'a> = MutexGuard<'a, VmUserland, T>;

    fn init<T>(value: T) -> Self::State<T> {
        VmState {
            state: Mutex::new(value),
            lane_freed: RawMutex::INIT,
        }
    }

    fn lock<T>(state: &Self::State<T>) -> Self::Guard<'_, T> {
        state.state.lock()
    }

    fn wait<'a, T>(state: &'a Self::State<T>, guard: Self::Guard<'a, T>) -> Self::Guard<'a, T> {
        // Only a full, live pool can reset this under the lock. If a new
        // waiter resets it before we block, all lanes are taken again.
        state
            .lane_freed
            .underlying_atomic()
            .store(0, Ordering::SeqCst);
        drop(guard);
        let _ = state.lane_freed.block(0);
        state.state.lock()
    }

    fn notify_one<T>(state: &Self::State<T>) {
        state
            .lane_freed
            .underlying_atomic()
            .store(1, Ordering::SeqCst);
        state.lane_freed.wake_one();
    }

    fn notify_all<T>(state: &Self::State<T>) {
        state
            .lane_freed
            .underlying_atomic()
            .store(1, Ordering::SeqCst);
        state.lane_freed.wake_all();
    }

    fn copy_error(error: &ChannelError) -> ChannelError {
        *error
    }

    fn is_lane_shortage(error: &ChannelError) -> bool {
        matches!(error, ChannelError::Kernel(Status::NoMemory))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use litebox_broker_transport::call_lane_pool::Pool;

    #[test]
    fn out_of_order_release_reuses_the_free_lane_and_failure_ends_both() {
        let pool = Pool::<_, VmAdmission>::new(alloc::vec![0usize, 1]);
        let mut first = pool.claim(|_| unreachable!()).unwrap();
        let mut second = pool
            .claim(|count| {
                assert_eq!(count, 2);
                Ok(())
            })
            .unwrap();
        second
            .release_if_live(|n| {
                assert_eq!(*n, 1);
                Ok(())
            })
            .unwrap();
        let _next = pool.claim(|_| unreachable!()).unwrap();
        assert!(pool.record_failure(ChannelError::UnexpectedResponse));
        assert!(matches!(
            first.release_if_live::<()>(|_| unreachable!()),
            Err(ChannelError::UnexpectedResponse)
        ));
        assert!(matches!(
            pool.claim(|_| unreachable!()),
            Err(ChannelError::UnexpectedResponse)
        ));
    }
}
