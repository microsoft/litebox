// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The virtual clock and its timers.
//!
//! Magnetar has no clock, so the platform keeps virtual time that only the
//! guest's progress advances: each reading advances it by [`TICK_NANOS`], and
//! the only thread, when it blocks, advances it to when it would wake, the
//! earlier of its timeout and the next timer deadline (see [`Clock::block`]).
//! Time is thus a deterministic function of what the guest does.

use alloc::vec::Vec;
use core::time::Duration;

/// Nanoseconds that each reading of the clock advances it by.
pub const TICK_NANOS: u64 = 1000;

/// A virtual clock, in nanoseconds since boot, with one-shot timers that
/// deliver signals of type `S`.
pub struct Clock<S> {
    nanos: u64,
    /// Timers by ID; `None` marks a free ID.
    timers: Vec<Option<Timer<S>>>,
}

struct Timer<S> {
    signal: S,
    /// When the timer fires, if it is armed.
    deadline: Option<u64>,
    /// Whether the timer has woken the blocked thread since it was armed.
    woke: bool,
}

/// Why a blocked thread woke.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wakeup {
    /// A timer reached its deadline, so its signal is pending.
    Timer,
    /// The timeout passed.
    TimedOut,
}

impl<S: Copy> Default for Clock<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: Copy> Clock<S> {
    /// Creates a clock at boot, with no timers.
    pub const fn new() -> Self {
        Self {
            nanos: 0,
            timers: Vec::new(),
        }
    }

    /// Returns the time without advancing it.
    pub fn now(&self) -> u64 {
        self.nanos
    }

    /// Advances the time by [`TICK_NANOS`], and returns it, as each reading by
    /// the guest does.
    pub fn tick(&mut self) -> u64 {
        self.nanos = self.nanos.saturating_add(TICK_NANOS);
        self.nanos
    }

    /// Creates a disarmed timer that delivers `signal`, and returns its ID.
    pub fn create_timer(&mut self, signal: S) -> usize {
        let timer = Some(Timer {
            signal,
            deadline: None,
            woke: false,
        });
        if let Some(id) = self.timers.iter().position(Option::is_none) {
            self.timers[id] = timer;
            id
        } else {
            self.timers.push(timer);
            self.timers.len() - 1
        }
    }

    /// Arms timer `id` to fire `duration` from now, replacing any earlier
    /// deadline; a zero `duration` disarms it.
    ///
    /// # Panics
    ///
    /// Panics if `id` is not a timer's.
    pub fn set_timer(&mut self, id: usize, duration: Duration) {
        let now = self.nanos;
        let timer = self.timer(id);
        timer.deadline = (!duration.is_zero()).then(|| now.saturating_add(nanos(duration)));
        timer.woke = false;
    }

    /// Deletes timer `id`, whose ID can then be reused.
    ///
    /// # Panics
    ///
    /// Panics if `id` is not a timer's.
    pub fn delete_timer(&mut self, id: usize) {
        let slot = self
            .timers
            .get_mut(id)
            .filter(|slot| slot.is_some())
            .expect("no such timer");
        *slot = None;
    }

    /// Disarms the timers whose deadline has passed, calling `fire` with the
    /// signal of each, in order of ID.
    pub fn take_expired(&mut self, mut fire: impl FnMut(S)) {
        let now = self.nanos;
        for timer in self.timers.iter_mut().flatten() {
            if timer.deadline.is_some_and(|deadline| deadline <= now) {
                timer.deadline = None;
                fire(timer.signal);
            }
        }
    }

    /// Blocks the only thread until the next timer deadline or until
    /// `timeout` passes, whichever is earlier, by advancing the time to it;
    /// a timeout wins a tie.
    ///
    /// Each arming of a timer wakes the thread at most once, so only the
    /// armed timers that have not woken it since they were armed count. If
    /// the earliest of those is already due, as when the time reached its
    /// deadline after the caller last took the expired timers (see
    /// [`Self::take_expired`]), it wakes the thread at once, leaving the time
    /// unchanged.
    ///
    /// Returns `None`, leaving the time unchanged, if nothing can wake the
    /// thread: there is no timeout, and every armed timer has woken it
    /// already. A thread that keeps waiting without taking the signals thus
    /// runs out of timers to wake it, rather than spinning.
    pub fn block(&mut self, timeout: Option<Duration>) -> Option<Wakeup> {
        let now = self.nanos;
        let timeout = timeout.map(|timeout| now.saturating_add(nanos(timeout)));
        let next = self
            .timers
            .iter_mut()
            .flatten()
            .filter(|timer| !timer.woke)
            .filter_map(|timer| Some((timer.deadline?, timer)))
            .min_by_key(|&(deadline, _)| deadline);
        if let Some((deadline, timer)) = next
            && (deadline <= now || timeout.is_none_or(|timeout| deadline < timeout))
        {
            timer.woke = true;
            self.nanos = deadline.max(now);
            return Some(Wakeup::Timer);
        }
        self.nanos = timeout?;
        Some(Wakeup::TimedOut)
    }

    fn timer(&mut self, id: usize) -> &mut Timer<S> {
        self.timers
            .get_mut(id)
            .and_then(Option::as_mut)
            .expect("no such timer")
    }
}

fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MICRO: Duration = Duration::from_micros(1);

    fn expired(clock: &mut Clock<u8>) -> Vec<u8> {
        let mut signals = Vec::new();
        clock.take_expired(|signal| signals.push(signal));
        signals
    }

    #[test]
    fn readings_tick() {
        let mut clock = Clock::<u8>::new();
        assert_eq!(clock.tick(), TICK_NANOS);
        assert_eq!(clock.tick(), 2 * TICK_NANOS);
        assert_eq!(clock.now(), 2 * TICK_NANOS);
    }

    #[test]
    fn blocking_without_timeout_or_timer_deadlocks() {
        let mut clock = Clock::<u8>::new();
        let timer = clock.create_timer(1);
        assert_eq!(clock.block(None), None);
        // A disarmed timer cannot wake the thread either.
        clock.set_timer(timer, Duration::ZERO);
        assert_eq!(clock.block(None), None);
        assert_eq!(clock.now(), 0);
    }

    #[test]
    fn blocking_without_timeout_waits_for_the_next_timer() {
        let mut clock = Clock::<u8>::new();
        let late = clock.create_timer(1);
        let early = clock.create_timer(2);
        clock.set_timer(late, 3 * MICRO);
        clock.set_timer(early, 2 * MICRO);
        assert_eq!(clock.block(None), Some(Wakeup::Timer));
        assert_eq!(clock.now(), 2000);
        assert_eq!(expired(&mut clock), [2]);
        assert_eq!(clock.block(None), Some(Wakeup::Timer));
        assert_eq!(clock.now(), 3000);
        assert_eq!(expired(&mut clock), [1]);
        assert_eq!(clock.block(None), None);
    }

    #[test]
    fn blocking_with_timeout_wakes_at_the_earlier_of_timeout_and_timer() {
        let mut clock = Clock::<u8>::new();
        assert_eq!(clock.block(Some(MICRO)), Some(Wakeup::TimedOut));
        assert_eq!(clock.now(), 1000);

        let timer = clock.create_timer(1);
        clock.set_timer(timer, 2 * MICRO);
        assert_eq!(clock.block(Some(5 * MICRO)), Some(Wakeup::Timer));
        assert_eq!(clock.now(), 3000);
        assert_eq!(expired(&mut clock), [1]);

        clock.set_timer(timer, 2 * MICRO);
        assert_eq!(clock.block(Some(MICRO)), Some(Wakeup::TimedOut));
        assert_eq!(clock.now(), 4000);
        // A tie times out, and the timer then fires too.
        assert_eq!(clock.block(Some(MICRO)), Some(Wakeup::TimedOut));
        assert_eq!(clock.now(), 5000);
        assert_eq!(expired(&mut clock), [1]);
    }

    #[test]
    fn a_timer_that_came_due_before_blocking_wakes_at_once() {
        let mut clock = Clock::<u8>::new();
        let timer = clock.create_timer(1);
        clock.set_timer(timer, Duration::from_nanos(1));
        // As when a reading between taking the expired timers and blocking
        // reaches the deadline.
        clock.tick();
        assert_eq!(clock.block(Some(5 * MICRO)), Some(Wakeup::Timer));
        assert_eq!(clock.now(), TICK_NANOS);
        assert_eq!(expired(&mut clock), [1]);
        assert_eq!(expired(&mut clock), [] as [u8; 0]);
    }

    #[test]
    fn each_arming_wakes_at_most_once() {
        let mut clock = Clock::<u8>::new();
        let timer = clock.create_timer(1);
        clock.set_timer(timer, MICRO);
        assert_eq!(clock.block(None), Some(Wakeup::Timer));
        assert_eq!(clock.now(), 1000);
        // Waiting again without taking the signal: the timer, although due,
        // cannot wake the thread again.
        assert_eq!(clock.block(Some(MICRO)), Some(Wakeup::TimedOut));
        assert_eq!(clock.now(), 2000);
        assert_eq!(clock.block(None), None);
        // Arming the timer again lets it wake the thread again.
        clock.set_timer(timer, MICRO);
        assert_eq!(clock.block(None), Some(Wakeup::Timer));
        assert_eq!(clock.now(), 3000);
        assert_eq!(expired(&mut clock), [1]);
    }

    #[test]
    fn rearming_replaces_the_deadline() {
        let mut clock = Clock::<u8>::new();
        let timer = clock.create_timer(1);
        clock.set_timer(timer, 5 * MICRO);
        clock.set_timer(timer, MICRO);
        assert_eq!(clock.block(None), Some(Wakeup::Timer));
        assert_eq!(clock.now(), 1000);
    }

    #[test]
    fn deleted_timers_neither_wake_nor_fire_and_their_ids_are_reused() {
        let mut clock = Clock::<u8>::new();
        let first = clock.create_timer(1);
        let second = clock.create_timer(2);
        clock.set_timer(first, MICRO);
        clock.set_timer(second, 2 * MICRO);
        clock.delete_timer(first);
        assert_eq!(clock.block(None), Some(Wakeup::Timer));
        assert_eq!(clock.now(), 2000);
        assert_eq!(expired(&mut clock), [2]);
        assert_eq!(clock.create_timer(3), first);
    }

    #[test]
    fn far_deadlines_saturate() {
        let mut clock = Clock::<u8>::new();
        let timer = clock.create_timer(1);
        clock.set_timer(timer, Duration::MAX);
        assert_eq!(clock.block(Some(Duration::MAX)), Some(Wakeup::TimedOut));
        assert_eq!(clock.now(), u64::MAX);
        assert_eq!(expired(&mut clock), [1]);
    }
}
