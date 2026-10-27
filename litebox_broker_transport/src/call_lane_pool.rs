// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Local-side admission and exchange of concurrent calls on independent lanes.

mod exchange;

use crate::control_ring::ControlRingError;
#[cfg(feature = "std")]
use alloc::string::ToString;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use litebox_broker_protocol::wire::WireError;
#[cfg(feature = "std")]
use std::io::Error;

/// Protocol failures of an active call, apart from platform wait/wake errors.
#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum CallFrameError {
    #[error("broker control ring: {0:?}")]
    Ring(ControlRingError),
    #[error("malformed broker frame: {0}")]
    Wire(WireError),
    #[error("broker answered a different request")]
    UnexpectedResponse,
}

/// A lock with a condition on lane availability. Only the pool signals, under
/// the lock.
pub trait Admission {
    type Error;
    type State<T>;
    type Guard<'a, T: 'a>: DerefMut<Target = T>;
    fn init<T>(value: T) -> Self::State<T>;
    fn lock<T>(state: &Self::State<T>) -> Self::Guard<'_, T>;
    /// Releases the lock, blocks, and reacquires the lock before returning.
    ///
    /// Any notification sent after the release must end the wait, even one
    /// sent before this blocks: the pool notifies a failure only once.
    /// Spurious returns are allowed; the pool rechecks its state.
    fn wait<'a, T>(state: &'a Self::State<T>, guard: Self::Guard<'a, T>) -> Self::Guard<'a, T>;
    fn notify_one<T>(state: &Self::State<T>);
    fn notify_all<T>(state: &Self::State<T>);
    fn copy_error(error: &Self::Error) -> Self::Error;
    /// Whether a demand failed only because the broker lacks the resources to
    /// serve another lane, so that calls can go on with the lanes it serves.
    fn is_lane_shortage(_error: &Self::Error) -> bool {
        false
    }
}

#[cfg(feature = "std")]
pub struct Hosted;
#[cfg(feature = "std")]
pub type LocalCallLanePool<Lane> = Pool<Lane, Hosted>;
#[cfg(feature = "std")]
pub type LaneClaim<'a, Lane> = Claim<'a, Lane, Hosted>;

/// [`Hosted`] admission's lock and lane condition.
#[cfg(feature = "std")]
pub struct HostedState<T> {
    state: std::sync::Mutex<T>,
    lane_freed: std::sync::Condvar,
}

/// Admission of concurrent calls to a fixed set of call lanes.
///
/// A call holds a lane from writing its request until reading its response,
/// so calls on different lanes never wait for each other. Calls claim the
/// lowest free lane, so an association uses only as many lanes as it has
/// concurrent calls; callers beyond the lane count wait for a lane to free up.
/// Lane 0 is always demanded; before a call first claims any higher lane, the
/// claim raises the demand so the broker starts serving that lane.
///
/// The pool also records the failure that ended the association, since claims
/// must check it and wait under the same lock. Other users of the association,
/// such as its notification receiver, check that record through
/// [`current_failure`](Self::current_failure) and
/// [`run_if_live`](Self::run_if_live).
pub struct Pool<Lane, A: Admission> {
    state: A::State<Inner<Lane, A>>,
}

type PoolGuard<'a, Lane, A> = <A as Admission>::Guard<'a, Inner<Lane, A>>;

struct Inner<Lane, A: Admission> {
    /// Each lane, or `None` while a call holds it. Only those demanded so far
    /// remain after a lane shortage.
    lanes: Vec<Option<Lane>>,
    /// Number of lanes demanded so far.
    demanded_lane_count: usize,
    /// Number of claims waiting for a free lane. Freeing a lane notifies only
    /// if one waits, since a notification can cost a system call even with no
    /// waiters.
    waiting_claim_count: usize,
    failure: Option<A::Error>,
}

impl<Lane, A: Admission> Inner<Lane, A> {
    /// Fails with a copy of the association's failure, if one was recorded.
    fn check_live(&self) -> Result<(), A::Error> {
        match &self.failure {
            Some(failure) => Err(A::copy_error(failure)),
            None => Ok(()),
        }
    }
}

/// A lane held by one call; releasing or dropping the claim frees the lane.
pub struct Claim<'lanes, Lane, A: Admission> {
    lanes: &'lanes Pool<Lane, A>,
    index: usize,
    /// The lane, or `None` once released.
    lane: Option<Lane>,
}

impl<Lane, A: Admission> Deref for Claim<'_, Lane, A> {
    type Target = Lane;

    fn deref(&self) -> &Lane {
        self.lane
            .as_ref()
            .expect("claimed lane is present until released")
    }
}

impl<Lane, A: Admission> DerefMut for Claim<'_, Lane, A> {
    fn deref_mut(&mut self) -> &mut Lane {
        self.lane
            .as_mut()
            .expect("claimed lane is present until released")
    }
}

impl<Lane, A: Admission> Drop for Claim<'_, Lane, A> {
    fn drop(&mut self) {
        if self.lane.is_some() {
            let lanes = self.lanes;
            self.free(&mut lanes.lock());
        }
    }
}

impl<Lane, A: Admission> Claim<'_, Lane, A> {
    /// Runs `operation` on the lane and frees the lane, both while excluding
    /// failure recording, so a call completes only while the association is
    /// live.
    ///
    /// If the association has failed or `operation` fails, the claim keeps
    /// the lane until dropped, so the caller can fail the association first.
    pub fn release_if_live<T>(
        &mut self,
        operation: impl FnOnce(&mut Lane) -> Result<T, A::Error>,
    ) -> Result<T, A::Error> {
        let lanes = self.lanes;
        let mut state = lanes.lock();
        state.check_live()?;
        let value = operation(self)?;
        self.free(&mut state);
        Ok(value)
    }

    /// Returns the lane to its slot, under the admission lock.
    fn free(&mut self, state: &mut Inner<Lane, A>) {
        state.lanes[self.index] = self.lane.take();
        if state.waiting_claim_count > 0 {
            A::notify_one(&self.lanes.state);
        }
    }
}

impl<Lane, A: Admission> Pool<Lane, A> {
    /// Creates live admission over `lanes`, of which only lane 0 is demanded.
    ///
    /// # Panics
    ///
    /// Panics if `lanes` is empty.
    pub fn new(lanes: Vec<Lane>) -> Self {
        assert!(!lanes.is_empty(), "call lanes need at least one lane");
        Self {
            state: A::init(Inner {
                lanes: lanes.into_iter().map(Some).collect(),
                demanded_lane_count: 1,
                waiting_claim_count: 0,
                failure: None,
            }),
        }
    }

    /// Claims the lowest free lane, blocking while every lane is held.
    ///
    /// When the claimed lane is the first beyond those demanded so far,
    /// `demand` is called with the new lane count, under the admission lock so
    /// demand only rises. If it fails, the lane stays free and undemanded; but
    /// at a [lane shortage](Admission::is_lane_shortage), the pool gives up the
    /// undemanded lanes for good, rather than have each later call retry, and
    /// the claim takes one of the others.
    pub fn claim(
        &self,
        demand: impl FnOnce(usize) -> Result<(), A::Error>,
    ) -> Result<Claim<'_, Lane, A>, A::Error> {
        let (mut state, mut index) = self.wait_for_free_lane(self.lock())?;
        if index >= state.demanded_lane_count {
            match demand(index + 1) {
                Ok(()) => state.demanded_lane_count = index + 1,
                Err(error) if A::is_lane_shortage(&error) => {
                    let served = state.demanded_lane_count;
                    state.lanes.truncate(served);
                    (state, index) = self.wait_for_free_lane(state)?;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(Claim {
            lanes: self,
            index,
            lane: state.lanes[index].take(),
        })
    }

    /// Returns the index of the lowest free lane, once there is one.
    fn wait_for_free_lane<'a>(
        &'a self,
        mut state: PoolGuard<'a, Lane, A>,
    ) -> Result<(PoolGuard<'a, Lane, A>, usize), A::Error> {
        loop {
            state.check_live()?;
            if let Some(index) = state.lanes.iter().position(Option::is_some) {
                return Ok((state, index));
            }
            state.waiting_claim_count += 1;
            state = A::wait(&self.state, state);
            state.waiting_claim_count -= 1;
        }
    }

    /// Records the first failure, which ends the association, and wakes every
    /// waiting claim.
    ///
    /// Returns whether this call recorded the first failure.
    pub fn record_failure(&self, error: A::Error) -> bool {
        let mut state = self.lock();
        if state.failure.is_some() {
            return false;
        }
        state.failure = Some(error);
        A::notify_all(&self.state);
        true
    }

    /// Returns a copy of the failure that ended the association, if one was
    /// recorded.
    pub fn current_failure(&self) -> Option<A::Error> {
        self.lock().failure.as_ref().map(A::copy_error)
    }

    /// Runs an operation while excluding failure recording.
    pub fn run_if_live<T>(
        &self,
        operation: impl FnOnce() -> Result<T, A::Error>,
    ) -> Result<T, A::Error> {
        let state = self.lock();
        state.check_live()?;
        operation()
    }

    fn lock(&self) -> PoolGuard<'_, Lane, A> {
        A::lock(&self.state)
    }
}

#[cfg(feature = "std")]
impl Admission for Hosted {
    type Error = Error;
    type State<T> = HostedState<T>;
    type Guard<'a, T: 'a> = std::sync::MutexGuard<'a, T>;
    fn init<T>(value: T) -> Self::State<T> {
        HostedState {
            state: std::sync::Mutex::new(value),
            lane_freed: std::sync::Condvar::new(),
        }
    }
    fn lock<T>(state: &Self::State<T>) -> Self::Guard<'_, T> {
        state
            .state
            .lock()
            .expect("broker call-lanes mutex poisoned")
    }
    fn wait<'a, T>(state: &'a Self::State<T>, guard: Self::Guard<'a, T>) -> Self::Guard<'a, T> {
        state
            .lane_freed
            .wait(guard)
            .expect("broker call-lanes mutex poisoned")
    }
    fn notify_one<T>(state: &Self::State<T>) {
        state.lane_freed.notify_one();
    }
    fn notify_all<T>(state: &Self::State<T>) {
        state.lane_freed.notify_all();
    }
    fn copy_error(error: &Error) -> Error {
        copy_error(error)
    }
}

/// Copies `error`, since [`Error`] is not `Clone`.
#[cfg(feature = "std")]
pub(crate) fn copy_error(error: &Error) -> Error {
    match error.raw_os_error() {
        Some(code) => Error::from_raw_os_error(code),
        None => Error::new(error.kind(), error.to_string()),
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use alloc::vec;
    use std::io::{Error, ErrorKind};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{Admission, Hosted, LocalCallLanePool, Pool, Vec};

    fn no_demand(_: usize) -> Result<(), Error> {
        unreachable!("lane 0 needs no demand")
    }

    #[test]
    fn calls_claim_the_lowest_free_lane_and_demand_each_new_lane_once() {
        let lanes = LocalCallLanePool::new(vec![0, 1, 2]);
        let mut demands = Vec::new();
        let first = lanes.claim(no_demand).unwrap();
        let second = lanes
            .claim(|count| {
                demands.push(count);
                Ok(())
            })
            .unwrap();
        assert_eq!((*first, *second), (0, 1));
        drop(first);
        let reused = lanes.claim(no_demand).unwrap();
        assert_eq!(*reused, 0);
        drop((reused, second));
        let again = lanes.claim(no_demand).unwrap();
        let next = lanes
            .claim(|_| panic!("lane 1 is already demanded"))
            .unwrap();
        assert_eq!((*again, *next), (0, 1));
        assert_eq!(demands, [2]);
    }

    #[test]
    fn a_failed_demand_leaves_the_lane_free_and_undemanded() {
        let lanes = LocalCallLanePool::new(vec![0, 1]);
        let _first = lanes.claim(no_demand).unwrap();
        assert!(matches!(
            lanes.claim(|_| Err(Error::from(ErrorKind::Other))),
            Err(error) if error.kind() == ErrorKind::Other
        ));
        let mut demanded = None;
        let second = lanes
            .claim(|count| {
                demanded = Some(count);
                Ok(())
            })
            .unwrap();
        assert_eq!((*second, demanded), (1, Some(2)));
    }

    /// [`Hosted`], but out of memory is a lane shortage.
    struct Scarce;

    impl Admission for Scarce {
        type Error = Error;
        type State<T> = <Hosted as Admission>::State<T>;
        type Guard<'a, T: 'a> = <Hosted as Admission>::Guard<'a, T>;
        fn init<T>(value: T) -> Self::State<T> {
            Hosted::init(value)
        }
        fn lock<T>(state: &Self::State<T>) -> Self::Guard<'_, T> {
            Hosted::lock(state)
        }
        fn wait<'a, T>(state: &'a Self::State<T>, guard: Self::Guard<'a, T>) -> Self::Guard<'a, T> {
            Hosted::wait(state, guard)
        }
        fn notify_one<T>(state: &Self::State<T>) {
            Hosted::notify_one(state);
        }
        fn notify_all<T>(state: &Self::State<T>) {
            Hosted::notify_all(state);
        }
        fn copy_error(error: &Error) -> Error {
            Hosted::copy_error(error)
        }
        fn is_lane_shortage(error: &Error) -> bool {
            error.kind() == ErrorKind::OutOfMemory
        }
    }

    #[test]
    fn a_lane_shortage_leaves_calls_the_demanded_lanes_and_is_not_retried() {
        let lanes = Pool::<_, Scarce>::new(vec![0, 1, 2]);
        let first = lanes.claim(no_demand).unwrap();
        let second = lanes.claim(|_| Ok(())).unwrap();
        let (refused, refusal) = mpsc::channel();
        std::thread::scope(|scope| {
            let lanes = &lanes;
            let waiter = scope.spawn(move || {
                let claim = lanes.claim(|count| {
                    refused.send(count).unwrap();
                    Err(Error::from(ErrorKind::OutOfMemory))
                });
                *claim.unwrap()
            });
            assert_eq!(refusal.recv_timeout(Duration::from_secs(10)), Ok(3));
            drop(second);
            assert_eq!(waiter.join().unwrap(), 1);
        });
        let _second = lanes.claim(no_demand).unwrap();
        drop(first);
        assert_eq!(*lanes.claim(no_demand).unwrap(), 0);
        assert!(lanes.current_failure().is_none());
    }

    #[test]
    fn claims_wait_while_every_lane_is_held() {
        let lanes = LocalCallLanePool::new(vec![0]);
        let held = lanes.claim(no_demand).unwrap();
        let (claimed, claim) = mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let lane = lanes.claim(no_demand).map(|lane| *lane);
                claimed.send(lane.is_ok()).unwrap();
            });
            assert!(claim.recv_timeout(Duration::from_millis(50)).is_err());
            drop(held);
            assert!(claim.recv_timeout(Duration::from_secs(10)).unwrap());
        });
    }

    #[test]
    fn a_release_frees_the_lane_only_if_live_and_its_operation_succeeds() {
        let lanes = LocalCallLanePool::new(vec![0, 1]);
        let mut released = lanes.claim(no_demand).unwrap();
        assert_eq!(released.release_if_live(|lane| Ok(*lane)).unwrap(), 0);
        // Dropping a released claim leaves its lane free.
        drop(released);
        let mut held = lanes.claim(no_demand).unwrap();
        assert_eq!(*held, 0);
        assert!(matches!(
            held.release_if_live(|_| Err::<(), _>(Error::from(ErrorKind::Other))),
            Err(error) if error.kind() == ErrorKind::Other
        ));
        assert_eq!(*lanes.claim(|_| Ok(())).unwrap(), 1);
        assert!(lanes.record_failure(Error::from(ErrorKind::BrokenPipe)));
        assert!(matches!(
            held.release_if_live(|_| -> Result<(), Error> { unreachable!() }),
            Err(error) if error.kind() == ErrorKind::BrokenPipe
        ));
        assert_eq!(*held, 0);
    }

    #[test]
    fn a_failure_wakes_waiting_claims_and_rejects_new_ones() {
        let lanes = LocalCallLanePool::new(vec![0]);
        let _held = lanes.claim(no_demand).unwrap();
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| lanes.claim(no_demand).map(|lane| *lane));
            std::thread::sleep(Duration::from_millis(10));
            assert!(lanes.record_failure(Error::from(ErrorKind::BrokenPipe)));
            assert!(matches!(
                waiter.join().unwrap(),
                Err(error) if error.kind() == ErrorKind::BrokenPipe
            ));
        });
        assert!(!lanes.record_failure(Error::from(ErrorKind::Other)));
        assert_eq!(
            lanes.current_failure().unwrap().kind(),
            ErrorKind::BrokenPipe
        );
        assert!(matches!(
            lanes.run_if_live(|| Ok(())),
            Err(error) if error.kind() == ErrorKind::BrokenPipe
        ));
    }
}
