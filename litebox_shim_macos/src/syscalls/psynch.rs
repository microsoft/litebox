// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The psynch calls behind pthread mutexes and condition variables (BSD 301-305 and 312), after
//! libpthread's `kern/kern_synch.c`.
//!
//! TODO: rwlocks (psynch_rw_rdlock, psynch_rw_wrlock, psynch_rw_unlock).
//!
//! All queues share one table lock and a waiter leaves its queue only under it, so a wakeup never
//! misses its waiter (XNU's `KERN_NOT_WAITING` broadcast) and `kw_intr` is unused; a targeted
//! signal racing its waiter's timeout thus wakes only that waiter, where XNU broadcasts. Priority
//! inheritance and the mutex owner are not modeled.

#![expect(
    clippy::similar_names,
    reason = "the sequence words keep kern_synch.c's names (cgen, csgen, cugen, mgen, mugen)"
)]

use crate::{
    GuestThread, ShimPlatform, Task, ThreadId,
    thread::TASK_THREADMAX,
    wait::{QueueEntry as _, WaitResult, Waiter},
};
use alloc::{collections::BTreeMap, collections::VecDeque, sync::Arc, vec::Vec};
use litebox::{sync::MutexGuard, utils::TruncateExt};
use litebox_common_macos::errno::Errno;

const PTHRW_COUNT_SHIFT: u32 = 8;
const PTHRW_INC: u32 = 1 << PTHRW_COUNT_SHIFT;
const PTHRW_BIT_MASK: u32 = PTHRW_INC - 1;
const PTHRW_COUNT_MASK: u32 = !PTHRW_BIT_MASK;
const PTHRW_MAX_READERS: u32 = PTHRW_COUNT_MASK;

/// L word bits.
const PTH_RWL_KBIT: u32 = 0x01;
const PTH_RWL_EBIT: u32 = 0x02;
const PTH_RWL_MTX_WAIT: u32 = 0x20;
const PTH_RWL_MBIT: u32 = 0x40;
const PTHRW_RWL_INIT: u32 = 0x80;

/// S word bits.
const PTH_RWS_SBIT: u32 = 0x01;
const PTH_RWS_CV_CBIT: u32 = PTH_RWS_SBIT;
const PTH_RWS_CV_PBIT: u32 = 0x02;
const PTH_RWS_CV_MBIT: u32 = PTH_RWL_MBIT;

/// Mutex option bits the kernel reads from `flags`.
const PTHREAD_PSHARED_FLAGS_MASK: u32 = 0x30;
const PTHREAD_PROCESS_SHARED: u32 = 0x10;
const PTHREAD_MTX_OPT_POLICY_MASK: u32 = 0x1c0;
const PTHREAD_MTX_OPT_POLICY_FIRSTFIT: u32 = 0x080;
const PTHREAD_MTX_OPT_MUTEX: u32 = 0x2000;

/// "Error" bits a failed cvwait returns above its errno (`kern_internal.h`).
pub(crate) const ECVCLEARED: u32 = 0x100;
pub(crate) const ECVPREPOST: u32 = 0x200;

/// Wait queues a process may have (XNU has no limit): one per thread plus 7 per thread for
/// condition variables left with fake entries. Past it, only a mutex unlock may create a queue.
pub(crate) const PSYNCH_MAX_QUEUES: usize = 8 * TASK_THREADMAX as usize;
/// Extra queues for a mutex unlock's prepost: libpthread leaves at most one per thread and aborts
/// if an unlock fails. About 18 MiB for all queues at the limit.
const PSYNCH_MUTEX_DROP_QUEUES: usize = TASK_THREADMAX as usize;
/// Prepost and broadcast entries (`kw_fakecount`) of all condition variables, about 4 MiB at the
/// limit. When full, a signal that would only add one fails with ENOMEM (libpthread drops it)
/// unless `Kwq::compact_fakes` frees room.
pub(crate) const PSYNCH_MAX_FAKES: usize = 2 * PSYNCH_MAX_QUEUES;

fn is_seqlower(x: u32, y: u32) -> bool {
    let (x, y) = (x & PTHRW_COUNT_MASK, y & PTHRW_COUNT_MASK);
    if x < y {
        y - x < PTHRW_MAX_READERS / 2
    } else {
        x - y > PTHRW_MAX_READERS / 2
    }
}

fn is_seqlower_eq(x: u32, y: u32) -> bool {
    x & PTHRW_COUNT_MASK == y & PTHRW_COUNT_MASK || is_seqlower(x, y)
}

fn is_seqhigher(x: u32, y: u32) -> bool {
    let (x, y) = (x & PTHRW_COUNT_MASK, y & PTHRW_COUNT_MASK);
    if x > y {
        x - y < PTHRW_MAX_READERS / 2
    } else {
        y - x > PTHRW_MAX_READERS / 2
    }
}

fn is_seqhigher_eq(x: u32, y: u32) -> bool {
    x & PTHRW_COUNT_MASK == y & PTHRW_COUNT_MASK || is_seqhigher(x, y)
}

fn diff_genseq(x: u32, y: u32) -> u32 {
    let (x, y) = (x & PTHRW_COUNT_MASK, y & PTHRW_COUNT_MASK);
    if x >= y {
        x - y
    } else {
        (PTHRW_MAX_READERS - y)
            .wrapping_add(x)
            .wrapping_add(PTHRW_INC)
    }
}

/// `KSYN_WQTYPE_*`: a queue serves one kind at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Mutex,
    Cvar,
}

/// `kwe_state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KweState {
    InWait,
    /// A signal that arrived before its waiter.
    Prepost,
    /// A broadcast that arrived before some of its waiters.
    Broadcast,
}

/// A thread blocked in `ksyn_wait`.
struct Blocked<P: ShimPlatform> {
    waiter: Waiter<P>,
    /// Wakers consult its cancellation state.
    guest: Arc<GuestThread<P>>,
}

/// `ksyn_waitq_element`: a blocked thread, or a condition variable's prepost or broadcast (a
/// "fake" entry).
struct Kwe<P: ShimPlatform> {
    state: KweState,
    /// The sequence the entry waits at, without the bits.
    lockseq: u32,
    /// Signals a prepost stands for.
    count: u32,
    blocked: Option<Blocked<P>>,
}

impl<P: ShimPlatform> Kwe<P> {
    fn thread(&self) -> Option<ThreadId> {
        self.blocked.as_ref().map(|blocked| blocked.waiter.thread())
    }

    /// `uthread_is_cancelled`: signals pass the blocked thread by.
    fn is_cancelled(&self) -> bool {
        self.blocked
            .as_ref()
            .is_some_and(|blocked| blocked.guest.is_cancelled())
    }
}

/// `ksyn_queue`: in sequence order, except a first-fit mutex queues in arrival order.
struct KsynQueue<P: ShimPlatform> {
    entries: VecDeque<Kwe<P>>,
    firstnum: u32,
    lastnum: u32,
}

impl<P: ShimPlatform> Default for KsynQueue<P> {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
            firstnum: 0,
            lastnum: 0,
        }
    }
}

impl<P: ShimPlatform> KsynQueue<P> {
    fn count(&self) -> usize {
        self.entries.len()
    }

    fn find_seq(&self, seq: u32) -> Option<usize> {
        self.entries.iter().position(|kwe| kwe.lockseq == seq)
    }

    fn contains(&self, thread: ThreadId) -> bool {
        self.entries.iter().any(|kwe| kwe.thread() == Some(thread))
    }
}

#[derive(Clone, Copy, Default)]
struct Prepost {
    count: u32,
    lseq: u32,
}

/// `ksyn_wait_queue`.
struct Kwq<P: ShimPlatform> {
    /// `kw_type`; `None` until a call initializes the queue.
    kind: Option<Kind>,
    /// `kw_iocount`, including blocked threads.
    iocount: u32,
    /// Fake entries in the queue (`kw_fakecount`).
    fakecount: u32,
    /// `fakecount` as [`PsynchTable::fakes`] last counted it.
    fakes_counted: u32,
    highseq: u32,
    lword: u32,
    uword: u32,
    sword: u32,
    /// A condition variable keeps it as `kw_cvkernelseq`.
    lastunlockseq: u32,
    prepost: Prepost,
    /// `KSYN_KWF_ZEROEDOUT`.
    zeroed_out: bool,
    /// `kw_ksynqueues[KSYN_QUEUE_WRITE]`, the only queue mutexes and condition variables use.
    queue: KsynQueue<P>,
    /// `kwe_psynchretval` of each thread dequeued by a wakeup and not yet returned.
    granted: Vec<(ThreadId, u32)>,
}

impl<P: ShimPlatform> Default for Kwq<P> {
    fn default() -> Self {
        Self {
            kind: None,
            iocount: 0,
            fakecount: 0,
            fakes_counted: 0,
            highseq: 0,
            lword: 0,
            uword: 0,
            sword: 0,
            lastunlockseq: 0,
            prepost: Prepost::default(),
            zeroed_out: false,
            queue: KsynQueue::default(),
            granted: Vec::new(),
        }
    }
}

impl<P: ShimPlatform> Kwq<P> {
    fn inqueue(&self) -> usize {
        self.queue.count()
    }

    /// `_kwq_is_used` (`kw_intr` is always clear here).
    fn is_used(&self) -> bool {
        self.inqueue() != 0 || self.prepost.count != 0
    }

    fn clear_preposted_wakeup(&mut self) {
        self.prepost = Prepost::default();
    }

    fn mark_preposted_wakeup(&mut self, count: u32, lseq: u32) {
        self.prepost = Prepost { count, lseq };
    }

    /// `ksyn_wqfind`'s initialization of a new or reused queue, after `CLEAR_REINIT_BITS`.
    fn initialize(&mut self, kind: Kind, mgen: u32, ugen: u32, sgen: u32) {
        self.kind = Some(kind);
        self.clear_preposted_wakeup();
        self.lastunlockseq = PTHRW_RWL_INIT;
        self.lword = mgen;
        self.uword = ugen;
        self.sword = sgen;
        self.zeroed_out = false;
    }

    /// `update_low_high`; only the high sequence is read.
    fn update_high(&mut self, lockseq: u32) {
        if self.inqueue() == 1 || is_seqhigher(lockseq, self.highseq) {
            self.highseq = lockseq;
        }
    }

    /// `ksyn_queue_insert`; first fit appends.
    fn insert(&mut self, kwe: Kwe<P>, firstfit: bool) -> Result<(), Errno> {
        let lockseq = kwe.lockseq;
        let queue = &mut self.queue;
        if queue.entries.is_empty() {
            queue.entries.push_back(kwe);
            queue.firstnum = lockseq;
            queue.lastnum = lockseq;
        } else if firstfit {
            queue.entries.push_back(kwe);
            if is_seqlower(lockseq, queue.firstnum) {
                queue.firstnum = lockseq;
            }
            if is_seqhigher(lockseq, queue.lastnum) {
                queue.lastnum = lockseq;
            }
        } else if lockseq == queue.firstnum || lockseq == queue.lastnum {
            // A prepost or broadcast for a canceled waiter's sequence queues after it. XNU allows
            // only a prepost, at the tail, which can lose a broadcast or break sequence order.
            let beside_canceled = kwe.state != KweState::InWait
                && queue
                    .find_seq(lockseq)
                    .is_some_and(|index| queue.entries[index].is_cancelled());
            if !beside_canceled {
                return Err(Errno::EBUSY);
            }
            let index = queue
                .entries
                .iter()
                .position(|queued| is_seqhigher(queued.lockseq, lockseq))
                .unwrap_or(queue.entries.len());
            queue.entries.insert(index, kwe);
        } else if is_seqlower(queue.lastnum, lockseq) {
            queue.entries.push_back(kwe);
            queue.lastnum = lockseq;
        } else if is_seqlower(lockseq, queue.firstnum) {
            queue.entries.push_front(kwe);
            queue.firstnum = lockseq;
        } else {
            let index = queue
                .entries
                .iter()
                .position(|queued| is_seqhigher(queued.lockseq, lockseq))
                .ok_or(Errno::ESRCH)?;
            queue.entries.insert(index, kwe);
        }
        self.update_high(lockseq);
        Ok(())
    }

    /// `ksyn_queue_remove_item`.
    fn remove(&mut self, index: usize) -> Kwe<P> {
        let queue = &mut self.queue;
        let kwe = queue.entries.remove(index).expect("a queued entry");
        // Shrinking to 2 * len keeps removal amortized constant.
        let len = queue.entries.len();
        if queue.entries.capacity() > 4 * len + 8 {
            queue.entries.shrink_to(2 * len);
        }
        if let (Some(first), Some(last)) = (queue.entries.front(), queue.entries.back()) {
            queue.firstnum = first.lockseq;
            queue.lastnum = last.lockseq;
        } else {
            queue.firstnum = 0;
            queue.lastnum = 0;
        }
        if self.inqueue() > 0 {
            if self.highseq == kwe.lockseq {
                self.highseq = self.queue.lastnum;
            }
        } else {
            self.highseq = 0;
        }
        kwe
    }

    fn discard_fake(&mut self, index: usize) {
        self.remove(index);
        self.fakecount -= 1;
    }

    /// Drops the fake entries no later call can reach and returns how many: keeps the highest
    /// `outstanding + 1` sequences, or those down to a broadcast entry, and keeps them all when a
    /// thread is blocked below them.
    fn compact_fakes(&mut self) -> u32 {
        if self.kind != Some(Kind::Cvar) {
            return 0;
        }
        let entries = &self.queue.entries;
        let Some(last_fake) = entries
            .iter()
            .rposition(|kwe| kwe.state != KweState::InWait)
        else {
            return 0;
        };
        if entries
            .range(..last_fake)
            .any(|kwe| kwe.state == KweState::InWait)
        {
            return 0;
        }
        let pending = diff_genseq(self.lword, self.sword) >> PTHRW_COUNT_SHIFT;
        let queued = entries.len() - (last_fake + 1);
        let outstanding = (pending as usize).saturating_sub(queued);
        let mut kept = 0;
        let mut covered = false;
        let mut dropped = 0;
        for index in (0..=last_fake).rev() {
            let kwe = &entries[index];
            if index < last_fake && kwe.lockseq == entries[index + 1].lockseq {
                continue;
            }
            if covered {
                dropped = index + 1;
                break;
            }
            kept += 1;
            covered = kwe.state == KweState::Broadcast || kept > outstanding;
        }
        for _ in 0..dropped {
            self.discard_fake(0);
        }
        u32::try_from(dropped).expect("queued entries fit in u32")
    }

    /// `ksyn_prepost`.
    fn prepost_fake(&mut self, state: KweState, lockseq: u32) {
        let kwe = Kwe {
            state,
            lockseq,
            count: 1,
            blocked: None,
        };
        if self.insert(kwe, false).is_ok() {
            self.fakecount += 1;
        }
    }

    /// `ksyn_signal`; the entry at `index` must be a blocked thread.
    fn signal(&mut self, index: usize, value: u32) {
        let kwe = self.remove(index);
        let blocked = kwe.blocked.expect("only a blocked thread is signaled");
        self.granted.push((blocked.waiter.thread(), value));
        blocked.waiter.wake();
    }

    /// `false` if a waker took it first.
    fn withdraw(&mut self, thread: ThreadId) -> bool {
        let Some(index) = self
            .queue
            .entries
            .iter()
            .position(|kwe| kwe.thread() == Some(thread))
        else {
            return false;
        };
        self.remove(index);
        true
    }

    fn take_grant(&mut self, thread: ThreadId) -> u32 {
        let index = self
            .granted
            .iter()
            .position(|&(granted, _)| granted == thread)
            .expect("a dequeued waiter was granted");
        let (_, value) = self.granted.swap_remove(index);
        // The same spare capacity bound as `remove`'s.
        let len = self.granted.len();
        if self.granted.capacity() > 4 * len + 8 {
            self.granted.shrink_to(2 * len);
        }
        value
    }

    /// `UPDATE_CVKWQ`.
    fn update_cv(&mut self, mgen: u32, ugen: u32, rw_wc: u32) {
        let sinit = rw_wc & PTH_RWS_CV_CBIT != 0;
        if self.zeroed_out {
            self.lword = mgen;
            self.uword = ugen;
            self.sword = rw_wc;
            self.zeroed_out = false;
        } else {
            if is_seqhigher(mgen, self.lword) {
                self.lword = mgen;
            }
            if is_seqhigher(ugen, self.uword) {
                self.uword = ugen;
            }
            if sinit && is_seqhigher(rw_wc, self.sword) {
                self.sword = rw_wc;
            }
        }
        if sinit && is_seqlower(self.lastunlockseq, rw_wc) {
            self.lastunlockseq = rw_wc & PTHRW_COUNT_MASK;
        }
    }
}

/// By the object's address (`ksyn_wq_hash_lookup`'s key).
pub(crate) struct PsynchTable<P: ShimPlatform> {
    queues: BTreeMap<usize, Kwq<P>>,
    /// Fake entries of all queues, against [`PSYNCH_MAX_FAKES`]. Exact while the lock is free:
    /// each change to a queue's fake entries is counted by its `release` (or `make_room_for_fake`)
    /// in the same lock hold.
    fakes: usize,
}

impl<P: ShimPlatform> Default for PsynchTable<P> {
    fn default() -> Self {
        Self {
            queues: BTreeMap::new(),
            fakes: 0,
        }
    }
}

enum Blocking {
    Granted(u32),
    /// `ETIMEDOUT` or `EINTR`.
    Ended(Errno),
    /// The thread could not queue at its sequence (`ksyn_wait`'s insert).
    Refused(Errno),
}

impl<P: ShimPlatform> PsynchTable<P> {
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn waiters(&self, address: usize) -> usize {
        self.queues.get(&address).map_or(0, Kwq::inqueue)
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn queue_count(&self) -> usize {
        self.queues.len()
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn queue_capacity(&self, address: usize) -> usize {
        self.queues
            .get(&address)
            .map_or(0, |kwq| kwq.queue.entries.capacity())
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn grant_capacity(&self, address: usize) -> usize {
        self.queues
            .get(&address)
            .map_or(0, |kwq| kwq.granted.capacity())
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn fake_count(&self) -> usize {
        self.fakes
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn release_all_waiters(&mut self) -> usize {
        let mut released = 0;
        for kwq in self.queues.values_mut() {
            while let Some(index) = kwq
                .queue
                .entries
                .iter()
                .position(|kwe| kwe.state == KweState::InWait)
            {
                kwq.signal(index, 0);
                released += 1;
            }
        }
        released
    }

    /// `ksyn_wqfind`. A new queue beyond `limit` is refused with ENOMEM.
    fn find(
        &mut self,
        key: usize,
        kind: Kind,
        mgen: u32,
        ugen: u32,
        sgen: u32,
        limit: usize,
    ) -> Result<(), Errno> {
        if !self.queues.contains_key(&key) && self.queues.len() >= limit {
            return Err(Errno::ENOMEM);
        }
        let kwq = self.queues.entry(key).or_default();
        if kwq.kind != Some(kind) {
            if kwq.is_used() || kwq.iocount != 0 {
                return Err(Errno::EINVAL);
            }
            kwq.kind = None;
        }
        if kwq.kind.is_none() {
            kwq.initialize(kind, mgen, ugen, sgen);
        }
        kwq.iocount += 1;
        Ok(())
    }

    fn kwq(&mut self, key: usize) -> &mut Kwq<P> {
        self.queues.get_mut(&key).expect("a call holds the queue")
    }

    fn fakes_full(&self) -> bool {
        self.fakes >= PSYNCH_MAX_FAKES
    }

    /// When the fake-entry budget is full, compacts every condition variable's fake entries.
    fn make_room_for_fake(&mut self) {
        if !self.fakes_full() {
            return;
        }
        for kwq in self.queues.values_mut() {
            let dropped = kwq.compact_fakes();
            kwq.fakes_counted -= dropped;
            self.fakes -= dropped as usize;
        }
    }

    /// `ksyn_wqrelease`.
    fn release(&mut self, key: usize) {
        let kwq = self.queues.get_mut(&key).expect("a call holds the queue");
        let counted = core::mem::replace(&mut kwq.fakes_counted, kwq.fakecount);
        self.fakes = self.fakes + kwq.fakecount as usize - counted as usize;
        kwq.iocount -= 1;
        if kwq.iocount == 0 && !kwq.is_used() {
            self.queues.remove(&key);
        }
    }

    /// `ksyn_cvupdate_fixup`.
    fn cv_fixup(&mut self, key: usize, updatebits: &mut u32) {
        let kwq = self.kwq(key);
        if kwq.lword & PTHRW_COUNT_MASK == kwq.sword & PTHRW_COUNT_MASK {
            if kwq.inqueue() != 0 {
                let lword = kwq.lword;
                free_items(kwq, lword, false);
            }
            kwq.lword = 0;
            kwq.uword = 0;
            kwq.sword = 0;
            kwq.zeroed_out = true;
            *updatebits |= PTH_RWS_CV_CBIT;
        } else if kwq.inqueue() != 0 && kwq.fakecount as usize == kwq.inqueue() {
            *updatebits |= PTH_RWS_CV_PBIT;
        }
    }
}

/// `ksyn_queue_free_items`, up to `upto` or all.
fn free_items<P: ShimPlatform>(kwq: &mut Kwq<P>, upto: u32, all: bool) {
    let upto = upto & PTHRW_COUNT_MASK;
    while let Some(kwe) = kwq.queue.entries.front() {
        if !all && is_seqhigher(kwe.lockseq, upto) {
            break;
        }
        if kwe.state == KweState::InWait {
            kwq.signal(0, PTHRW_INC | PTH_RWS_CV_MBIT | PTH_RWL_MTX_WAIT);
        } else {
            kwq.discard_fake(0);
        }
    }
}

/// `ksyn_handle_cvbroad`: fake entries up to `upto` fold into one broadcast entry unless the
/// condition variable is balanced. With `fakes_full`, a broadcast that would add an entry
/// without removing one fails with ENOMEM before any effect.
fn handle_cvbroad<P: ShimPlatform>(
    kwq: &mut Kwq<P>,
    upto: u32,
    updatebits: &mut u32,
    fakes_full: bool,
) -> Result<(), Errno> {
    let adds_entry = diff_genseq(kwq.lword, kwq.sword) != 0;
    if fakes_full && cvbroad_only_adds(kwq, upto) {
        return Err(Errno::ENOMEM);
    }
    let mut woken = 0u32;
    // Every entry up to `upto` leaves the queue except canceled waiters.
    let mut index = 0;
    while let Some(kwe) = kwq.queue.entries.get(index) {
        if is_seqhigher(kwe.lockseq, upto) {
            break;
        }
        if kwe.state != KweState::InWait {
            kwq.discard_fake(index);
        } else if kwe.is_cancelled() {
            index += 1;
        } else {
            kwq.signal(index, PTH_RWL_MTX_WAIT);
            woken = woken.wrapping_add(PTHRW_INC);
        }
    }
    if adds_entry {
        kwq.prepost_fake(KweState::Broadcast, upto);
    }
    *updatebits |= woken;
    Ok(())
}

/// Whether a broadcast up to `upto` would add an entry without removing one; canceled waiters
/// stay queued.
fn cvbroad_only_adds<P: ShimPlatform>(kwq: &Kwq<P>, upto: u32) -> bool {
    diff_genseq(kwq.lword, kwq.sword) != 0
        && kwq
            .queue
            .entries
            .iter()
            .take_while(|kwe| !is_seqhigher(kwe.lockseq, upto))
            .all(Kwe::is_cancelled)
}

/// `ksyn_queue_find_signalseq`: prefers a blocked thread at or above `signalseq`.
fn find_signalseq<P: ShimPlatform>(
    queue: &KsynQueue<P>,
    uptoseq: u32,
    signalseq: u32,
) -> Option<usize> {
    let mut result = None;
    for (index, kwe) in queue.entries.iter().enumerate() {
        match kwe.state {
            KweState::Prepost | KweState::Broadcast => {
                if kwe.state == KweState::Prepost && is_seqhigher(kwe.lockseq, uptoseq) {
                    return result;
                }
                if !is_seqlower(kwe.lockseq, uptoseq) {
                    return Some(index);
                }
            }
            KweState::InWait => {
                if is_seqhigher(kwe.lockseq, uptoseq) {
                    return result;
                }
                if kwe.is_cancelled() {
                    continue;
                }
                if is_seqhigher_eq(kwe.lockseq, signalseq) {
                    return Some(index);
                }
                result.get_or_insert(index);
            }
        }
    }
    result
}

/// `ksyn_queue_find_cvpreposeq`, passing canceled waiters by so they hide no entry beside them.
fn find_cvpreposeq<P: ShimPlatform>(queue: &KsynQueue<P>, cgen: u32) -> Option<usize> {
    let lgen = cgen & PTHRW_COUNT_MASK;
    let (index, kwe) = queue
        .entries
        .iter()
        .enumerate()
        .find(|(_, kwe)| is_seqhigher_eq(kwe.lockseq, cgen) && !kwe.is_cancelled())?;
    (kwe.state != KweState::InWait || kwe.lockseq == lgen).then_some(index)
}

/// psynch's `uint32_t` results are zero-extended into x0.
fn syscall_value(result: Result<u32, Errno>) -> Result<usize, Errno> {
    result.map(|value| value as usize)
}

impl<P: ShimPlatform> Task<P> {
    /// `ksyn_wqfind` under the table lock; refuses process-shared objects, and a new queue beyond
    /// `limit` with ENOMEM.
    #[expect(clippy::too_many_arguments)]
    fn psynch_find(
        &self,
        table: &mut PsynchTable<P>,
        address: usize,
        flags: u32,
        kind: Kind,
        mgen: u32,
        ugen: u32,
        sgen: u32,
        limit: usize,
    ) -> Result<(), Errno> {
        if flags & PTHREAD_PSHARED_FLAGS_MASK == PTHREAD_PROCESS_SHARED {
            // TODO: process-shared objects, keyed by VM object and offset as in `ksyn_wqfind`.
            self.log_unsupported_once(
                "process-shared psynch object",
                0,
                format_args!("flags {flags:#x}"),
            );
            return Err(Errno::ENOTSUP);
        }
        let result = table.find(address, kind, mgen, ugen, sgen, limit);
        if result == Err(Errno::ENOMEM) {
            self.log_psynch_limit();
        }
        result
    }

    fn log_psynch_limit(&self) {
        self.log_unsupported_once(
            "psynch table limit",
            0,
            format_args!(
                "more than {PSYNCH_MAX_QUEUES} wait queues ({PSYNCH_MUTEX_DROP_QUEUES} more for \
                 mutex unlocks) or {PSYNCH_MAX_FAKES} condition variable preposts"
            ),
        );
    }

    /// `ksyn_wait` (`THREAD_ABORTSAFE`). The queue's reference keeps it in the table while the
    /// lock is released.
    fn psynch_block<'a>(
        &'a self,
        mut table: MutexGuard<'a, P, PsynchTable<P>>,
        key: usize,
        lockseq: u32,
        firstfit: bool,
        deadline: Option<P::Instant>,
    ) -> (MutexGuard<'a, P, PsynchTable<P>>, Blocking) {
        let thread = self.thread.guest.id;
        let (waiter, registered) = self.new_waiter(deadline);
        let kwe = Kwe {
            state: KweState::InWait,
            lockseq: lockseq & PTHRW_COUNT_MASK,
            count: 1,
            blocked: Some(Blocked {
                waiter,
                guest: Arc::clone(&self.thread.guest),
            }),
        };
        if let Err(error) = table.kwq(key).insert(kwe, firstfit) {
            return (table, Blocking::Refused(error));
        }
        drop(table);
        let result = self.wait_for_wakeup(registered, deadline, || {
            self.global.psynch.lock().kwq(key).queue.contains(thread)
        });
        #[cfg(all(test, target_os = "macos"))]
        self.global
            .mapping_hook
            .reach(crate::syscalls::mm::hook::Point::PsynchWaited);
        let mut table = self.global.psynch.lock();
        let kwq = table.kwq(key);
        let outcome = match result {
            WaitResult::TimedOut if kwq.withdraw(thread) => Blocking::Ended(Errno::ETIMEDOUT),
            WaitResult::Interrupted if kwq.withdraw(thread) => Blocking::Ended(Errno::EINTR),
            _ => Blocking::Granted(kwq.take_grant(thread)),
        };
        (table, outcome)
    }

    /// `psynch_mutexwait` (BSD 301) and `psynch_mutexdrop` (BSD 302).
    pub(crate) fn sys_psynch_mutex(
        &self,
        drop: bool,
        mutex: usize,
        mgen: u32,
        ugen: u32,
        flags: u32,
    ) -> Result<usize, Errno> {
        if drop {
            let mut table = self.global.psynch.lock();
            self.psynch_mutexdrop(&mut table, mutex, mgen, ugen, flags)
                .map(|()| 0)
        } else {
            syscall_value(self.psynch_mutexwait(mutex, mgen, ugen, flags))
        }
    }

    /// `_psynch_mutexwait`.
    fn psynch_mutexwait(
        &self,
        mutex: usize,
        mgen: u32,
        ugen: u32,
        flags: u32,
    ) -> Result<u32, Errno> {
        let firstfit = flags & PTHREAD_MTX_OPT_POLICY_MASK == PTHREAD_MTX_OPT_POLICY_FIRSTFIT;
        let lseq = mgen & PTHRW_COUNT_MASK;
        let mut table = self.global.psynch.lock();
        self.psynch_find(
            &mut table,
            mutex,
            flags,
            Kind::Mutex,
            mgen,
            ugen,
            0,
            PSYNCH_MAX_QUEUES,
        )?;
        let kwq = table.kwq(mutex);
        if kwq.prepost.count != 0 && (firstfit || lseq == kwq.prepost.lseq) {
            kwq.prepost.count -= 1;
            if !firstfit {
                if kwq.prepost.count > 0 {
                    // "more than one prepost"
                    kwq.prepost.lseq = kwq.prepost.lseq.wrapping_add(PTHRW_INC);
                    table.release(mutex);
                    return Err(Errno::EINVAL);
                }
                kwq.clear_preposted_wakeup();
            }
            let updatebits = if kwq.inqueue() == 0 {
                lseq
            } else {
                kwq.highseq & PTHRW_COUNT_MASK
            } | PTH_RWL_KBIT
                | PTH_RWL_EBIT;
            table.release(mutex);
            return Ok(updatebits & !PTH_RWL_MTX_WAIT);
        }
        let (mut table, outcome) = self.psynch_block(table, mutex, mgen, firstfit, None);
        let result = match outcome {
            Blocking::Granted(value) => Ok(value & !PTH_RWL_MTX_WAIT),
            Blocking::Ended(error) | Blocking::Refused(error) => Err(error),
        };
        table.release(mutex);
        result
    }

    /// `_psynch_mutexdrop` and `_psynch_mutexdrop_internal`.
    fn psynch_mutexdrop(
        &self,
        table: &mut PsynchTable<P>,
        mutex: usize,
        mgen: u32,
        ugen: u32,
        flags: u32,
    ) -> Result<(), Errno> {
        self.psynch_find(
            table,
            mutex,
            flags,
            Kind::Mutex,
            mgen,
            ugen,
            0,
            PSYNCH_MAX_QUEUES + PSYNCH_MUTEX_DROP_QUEUES,
        )?;
        let firstfit = flags & PTHREAD_MTX_OPT_POLICY_MASK == PTHREAD_MTX_OPT_POLICY_FIRSTFIT;
        let nextgen = ugen.wrapping_add(PTHRW_INC);
        let kwq = table.kwq(mutex);
        kwq.lastunlockseq = ugen & PTHRW_COUNT_MASK;
        let updatebits = (kwq.highseq & PTHRW_COUNT_MASK) | PTH_RWL_EBIT | PTH_RWL_KBIT;
        let mut prepost = false;
        if firstfit {
            if kwq.inqueue() == 0 {
                let count = kwq.prepost.count + 1;
                kwq.mark_preposted_wakeup(count, mgen & PTHRW_COUNT_MASK);
            } else {
                kwq.signal(0, updatebits);
            }
        } else if kwq.inqueue() == 0 {
            prepost = true;
        } else {
            let low_writer = kwq.queue.firstnum & PTHRW_COUNT_MASK;
            // The grant could be a condition variable's, so the mutex-wait bit stays set for a
            // thread that left its wait.
            if low_writer == nextgen {
                kwq.signal(0, updatebits | PTH_RWL_MTX_WAIT);
            } else if is_seqhigher(low_writer, nextgen) {
                prepost = true;
            } else if let Some(index) = kwq.queue.find_seq(nextgen) {
                kwq.signal(index, updatebits | PTH_RWL_MTX_WAIT);
            } else {
                prepost = true;
            }
        }
        if prepost {
            // A second prepost is a userspace bug XNU only reports.
            if kwq.prepost.count == 0 {
                kwq.mark_preposted_wakeup(1, nextgen & PTHRW_COUNT_MASK);
            }
        }
        table.release(mutex);
        Ok(())
    }

    /// `psynch_cvsignal` (BSD 304) and `psynch_cvbroad` (BSD 303). A broadcast's `cvudgen`
    /// holds U above the number of waiters it wakes.
    pub(crate) fn sys_psynch_cvsignal(
        &self,
        cv: usize,
        cvlsgen: u64,
        cvudgen: u64,
        thread_port: Option<u32>,
        flags: u32,
    ) -> Result<usize, Errno> {
        let csgen: u32 = (cvlsgen >> 32).trunc();
        let cgen: u32 = cvlsgen.trunc();
        let (cugen, broadcast, port) = match thread_port {
            None => {
                if TruncateExt::<u32>::trunc(cvudgen) >> PTHRW_COUNT_SHIFT > TASK_THREADMAX {
                    // "difference greater than maximum possible thread count"
                    return Err(Errno::EBUSY);
                }
                ((cvudgen >> 32).trunc(), true, 0)
            }
            Some(port) => (cvudgen.trunc(), false, port),
        };
        let result = self.psynch_cvsignal(cv, cgen, cugen, csgen, flags, broadcast, port);
        syscall_value(result)
    }

    /// `__psynch_cvsignal`; a nonzero `port` names the thread to wake.
    #[expect(clippy::too_many_arguments)]
    fn psynch_cvsignal(
        &self,
        cv: usize,
        cgen: u32,
        cugen: u32,
        csgen: u32,
        flags: u32,
        broadcast: bool,
        port: u32,
    ) -> Result<u32, Errno> {
        let uptoseq = cgen & PTHRW_COUNT_MASK;
        let fromseq = (cugen & PTHRW_COUNT_MASK).wrapping_add(PTHRW_INC);
        if (port == 0 && is_seqhigher(fromseq, uptoseq)) || is_seqhigher(csgen, uptoseq) {
            // "invalid L, U and S values"
            return Err(Errno::EINVAL);
        }
        let target = match port {
            0 => None,
            port => Some(
                self.global
                    .ipc
                    .lock()
                    .thread_for_name(port)
                    .ok_or(Errno::ESRCH)?,
            ),
        };
        let mut table = self.global.psynch.lock();
        self.psynch_find(
            &mut table,
            cv,
            flags,
            Kind::Cvar,
            cgen,
            cugen,
            csgen,
            PSYNCH_MAX_QUEUES,
        )?;
        // A refused signal must leave no effect, so it can be retried.
        let signal = |table: &mut PsynchTable<P>| {
            let fakes_full = table.fakes_full();
            let kwq = table.kwq(cv);
            let words = (
                kwq.lword,
                kwq.uword,
                kwq.sword,
                kwq.lastunlockseq,
                kwq.zeroed_out,
            );
            kwq.update_cv(cgen, cugen, csgen);
            let mut updatebits = 0;
            let mut broadcast = broadcast;
            let mut woke_in_range = false;
            let mut result = Ok(());
            if !broadcast && diff_genseq(kwq.lword, kwq.sword) != 0 {
                if let Some(thread) = target {
                    match cvsignal_thread(
                        kwq,
                        thread,
                        uptoseq,
                        fromseq,
                        &mut updatebits,
                        &mut broadcast,
                        fakes_full,
                    ) {
                        Ok(woke) => woke_in_range = woke,
                        Err(error) => result = Err(error),
                    }
                } else {
                    result = cvsignal_any(
                        kwq,
                        uptoseq,
                        fromseq,
                        &mut updatebits,
                        &mut broadcast,
                        fakes_full,
                    );
                }
            }
            if broadcast {
                result =
                    handle_cvbroad(kwq, uptoseq, &mut updatebits, fakes_full && !woke_in_range);
            }
            if result.is_err() {
                (
                    kwq.lword,
                    kwq.uword,
                    kwq.sword,
                    kwq.lastunlockseq,
                    kwq.zeroed_out,
                ) = words;
            }
            result.map(|()| updatebits)
        };
        // Compaction scans every queue, so it runs only after a refusal.
        let mut result = signal(&mut table);
        if result == Err(Errno::ENOMEM) {
            table.make_room_for_fake();
            result = signal(&mut table);
        }
        let mut updatebits = match result {
            Ok(updatebits) => updatebits,
            Err(error) => {
                table.release(cv);
                self.log_psynch_limit();
                return Err(error);
            }
        };
        let kwq = table.kwq(cv);
        kwq.sword = kwq.sword.wrapping_add(updatebits & PTHRW_COUNT_MASK);
        table.cv_fixup(cv, &mut updatebits);
        table.release(cv);
        Ok(updatebits)
    }

    /// `psynch_cvwait` (BSD 305), `_psynch_cvwait` and `psynch_cvcontinue`. A failure returns
    /// [`ECVCLEARED`] and [`ECVPREPOST`] above the errno; the second value is those bits.
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn sys_psynch_cvwait(
        &self,
        cv: usize,
        cvlsgen: u64,
        cvugen: u32,
        mutex: usize,
        mugen: u64,
        flags: u32,
        seconds: i64,
        nanoseconds: u32,
    ) -> Result<usize, (Errno, u32)> {
        // "for conformance reasons": a pending cancellation aborts the wait.
        self.testcancel_wait();
        let csgen: u32 = (cvlsgen >> 32).trunc();
        let cgen: u32 = cvlsgen.trunc();
        let ugen: u32 = (mugen >> 32).trunc();
        let mgen: u32 = mugen.trunc();
        let lockseq = cgen & PTHRW_COUNT_MASK;
        // U may be out of range when a condition variable is used only for timeouts; S must not.
        if is_seqhigher_eq(csgen, lockseq) {
            return Err((Errno::EINVAL, 0));
        }
        let mut table = self.global.psynch.lock();
        let found = self.psynch_find(
            &mut table,
            cv,
            flags,
            Kind::Cvar,
            cgen,
            cvugen,
            csgen,
            PSYNCH_MAX_QUEUES,
        );
        // libpthread relocks the mutex after any failure, so a refused queue still hands it on.
        if mutex != 0
            && (found.is_ok() || found == Err(Errno::ENOMEM))
            && let Err(error) = self.psynch_mutexdrop(&mut table, mutex, mgen, ugen, flags)
        {
            if found.is_ok() {
                table.release(cv);
            }
            return Err((error, 0));
        }
        found.map_err(|error| (error, 0))?;
        let kwq = table.kwq(cv);
        kwq.update_cv(cgen, cvugen, csgen);
        if let Some(index) = find_cvpreposeq(&kwq.queue, lockseq) {
            let mut updatebits = 0;
            let (state, found) = {
                let kwe = &kwq.queue.entries[index];
                (kwe.state, kwe.lockseq)
            };
            let result = match state {
                KweState::Prepost if found == lockseq => {
                    let kwe = &mut kwq.queue.entries[index];
                    kwe.count -= 1;
                    if kwe.count == 0 {
                        kwq.discard_fake(index);
                    }
                    Ok(())
                }
                // A later signal becomes a broadcast so its waiter still gets one; it removes the
                // prepost first, so it needs no budget.
                KweState::Prepost => handle_cvbroad(kwq, found, &mut updatebits, false),
                KweState::Broadcast => Ok(()),
                // "thread entry with same sequence already present"
                KweState::InWait => Err(Errno::EBUSY),
            };
            if result.is_ok() {
                updatebits |= PTHRW_INC;
                kwq.sword = kwq.sword.wrapping_add(PTHRW_INC);
                table.cv_fixup(cv, &mut updatebits);
            }
            table.release(cv);
            return result
                .map(|()| updatebits as usize)
                .map_err(|error| (error, 0));
        }
        let deadline = (seconds != 0 || nanoseconds & 0x3fff_ffff != 0)
            .then(|| {
                // XNU computes the interval in 64 unsigned bits.
                let nanoseconds = seconds
                    .cast_unsigned()
                    .wrapping_mul(1_000_000_000)
                    .wrapping_add(u64::from(nanoseconds & 0x3fff_ffff));
                self.deadline_after(core::time::Duration::from_nanos(nanoseconds))
            })
            .flatten();
        let (mut table, outcome) = self.psynch_block(table, cv, cgen, false, deadline);
        let result = match outcome {
            Blocking::Granted(value) => Ok(if value & PTH_RWS_CV_MBIT != 0 {
                PTHRW_INC | PTH_RWS_CV_CBIT
            } else {
                0
            }),
            Blocking::Refused(error) => Err((error, 0)),
            Blocking::Ended(error) => {
                let kwq = table.kwq(cv);
                kwq.sword = kwq.sword.wrapping_add(PTHRW_INC);
                let bits = if kwq.lword & PTHRW_COUNT_MASK == kwq.sword & PTHRW_COUNT_MASK {
                    if kwq.inqueue() != 0 {
                        let lword = kwq.lword;
                        free_items(kwq, lword, true);
                    }
                    kwq.lword = 0;
                    kwq.uword = 0;
                    kwq.sword = 0;
                    kwq.zeroed_out = true;
                    ECVCLEARED
                } else if kwq.inqueue() != 0 && kwq.fakecount as usize == kwq.inqueue() {
                    ECVPREPOST
                } else {
                    0
                };
                Err((error, bits))
            }
        };
        table.release(cv);
        result.map(|value| value as usize)
    }

    /// `psynch_cvclrprepost` (BSD 312).
    pub(crate) fn sys_psynch_cvclrprepost(
        &self,
        cv: usize,
        cvgen: u32,
        cvugen: u32,
        cvsgen: u32,
        preposeq: u32,
        flags: u32,
    ) -> Result<usize, Errno> {
        let mutex = flags & PTHREAD_MTX_OPT_MUTEX != 0;
        let mut table = self.global.psynch.lock();
        let (kind, sgen) = if mutex {
            (Kind::Mutex, 0)
        } else {
            (Kind::Cvar, cvsgen)
        };
        self.psynch_find(
            &mut table,
            cv,
            flags,
            kind,
            cvgen,
            cvugen,
            sgen,
            PSYNCH_MAX_QUEUES,
        )?;
        let kwq = table.kwq(cv);
        if mutex {
            let firstfit = flags & PTHREAD_MTX_OPT_POLICY_MASK == PTHREAD_MTX_OPT_POLICY_FIRSTFIT;
            if firstfit && kwq.prepost.count != 0 && is_seqlower_eq(kwq.prepost.lseq, cvgen) {
                kwq.clear_preposted_wakeup();
            }
        } else {
            free_items(kwq, preposeq, false);
        }
        table.release(cv);
        Ok(0)
    }
}

/// `_ksyn_cvsignal_any`. With `fakes_full`, a signal that would add a prepost fails with ENOMEM
/// before any effect.
fn cvsignal_any<P: ShimPlatform>(
    kwq: &mut Kwq<P>,
    uptoseq: u32,
    signalseq: u32,
    updatebits: &mut u32,
    broadcast: &mut bool,
    fakes_full: bool,
) -> Result<(), Errno> {
    let Some(index) = find_signalseq(&kwq.queue, uptoseq, signalseq) else {
        if fakes_full {
            return Err(Errno::ENOMEM);
        }
        kwq.prepost_fake(KweState::Prepost, uptoseq);
        return Ok(());
    };
    let (state, lockseq) = {
        let kwe = &kwq.queue.entries[index];
        (kwe.state, kwe.lockseq)
    };
    match state {
        // Waking a lower waiter could starve the signal's own; spurious wakeups are allowed.
        KweState::InWait if is_seqlower(lockseq, signalseq) => *broadcast = true,
        KweState::InWait => {
            kwq.signal(index, PTH_RWL_MTX_WAIT);
            *updatebits = updatebits.wrapping_add(PTHRW_INC);
        }
        KweState::Prepost => kwq.queue.entries[index].count += 1,
        // An existing broadcast covers this signal.
        KweState::Broadcast => {}
    }
    Ok(())
}

/// `_ksyn_cvsignal_thread`: wakes `thread` if queued and not canceled, otherwise broadcasts;
/// returns whether it woke `thread` at or below `uptoseq`. With `fakes_full`, fails with ENOMEM
/// before any effect if `thread` is past `uptoseq` and the broadcast would only add an entry.
fn cvsignal_thread<P: ShimPlatform>(
    kwq: &mut Kwq<P>,
    thread: ThreadId,
    uptoseq: u32,
    signalseq: u32,
    updatebits: &mut u32,
    broadcast: &mut bool,
    fakes_full: bool,
) -> Result<bool, Errno> {
    let Some(index) = kwq
        .queue
        .entries
        .iter()
        .position(|kwe| kwe.thread() == Some(thread) && !kwe.is_cancelled())
    else {
        *broadcast = true;
        return Ok(false);
    };
    let lockseq = kwq.queue.entries[index].lockseq;
    let past_range = is_seqhigher(lockseq, uptoseq);
    if fakes_full && past_range && cvbroad_only_adds(kwq, uptoseq) {
        return Err(Errno::ENOMEM);
    }
    kwq.signal(index, PTH_RWL_MTX_WAIT);
    // Past the signal's range, or below its own sequence (see `cvsignal_any`): wake everyone.
    if past_range || is_seqlower(lockseq, signalseq) {
        *broadcast = true;
    } else {
        *updatebits = updatebits.wrapping_add(PTHRW_INC);
    }
    Ok(!past_range)
}
