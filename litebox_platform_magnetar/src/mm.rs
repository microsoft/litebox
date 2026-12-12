// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Page tracking for task RAM.
//!
//! Magnetar memory is flat and always accessible, so mapping a page does not
//! change the memory, only what the page must hold: a page newly committed
//! must read as zeros. Guest RAM starts zeroed, so only pages that were
//! committed before, and so may have been written, need zeroing. The tracker
//! records, per page of task RAM, whether it is committed and whether it may
//! be dirty, and reports the dirty pages that a commit must zero.

use core::ops::Range;

use crate::layout::{PAGE_BYTES, TASK_RAM_END, TASK_RAM_START};

/// Pages of task RAM.
pub const TASK_RAM_PAGES: usize = (TASK_RAM_END - TASK_RAM_START) / PAGE_BYTES;

const WORDS: usize = TASK_RAM_PAGES.div_ceil(64);

/// Whether `range` is a nonempty, page-aligned range within task RAM.
pub fn is_task_ram(range: &Range<usize>) -> bool {
    range.start < range.end
        && range.start.is_multiple_of(PAGE_BYTES)
        && range.end.is_multiple_of(PAGE_BYTES)
        && TASK_RAM_START <= range.start
        && range.end <= TASK_RAM_END
}

/// Committed and dirty state for every page of task RAM.
pub struct PageTracker {
    committed: [u64; WORDS],
    dirty: [u64; WORDS],
}

impl Default for PageTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl PageTracker {
    /// Creates a tracker for zeroed task RAM with no committed pages.
    pub const fn new() -> Self {
        Self {
            committed: [0; WORDS],
            dirty: [0; WORDS],
        }
    }

    /// Whether any page of `range` is committed.
    ///
    /// `range` must satisfy [`is_task_ram`].
    pub fn any_committed(&self, range: &Range<usize>) -> bool {
        any(&self.committed, pages(range))
    }

    /// Whether every page of `range` is committed.
    ///
    /// `range` must satisfy [`is_task_ram`].
    pub fn all_committed(&self, range: &Range<usize>) -> bool {
        words(pages(range)).all(|(word, mask)| self.committed[word] & mask == mask)
    }

    /// Whether the `length` bytes at `address` may be accessed: they lie in
    /// task RAM, on committed pages. An empty access is valid anywhere in task
    /// RAM, up to its end.
    pub fn is_accessible(&self, address: usize, length: usize) -> bool {
        let Some(end) = address.checked_add(length) else {
            return false;
        };
        if address < TASK_RAM_START || end > TASK_RAM_END {
            return false;
        }
        length == 0
            || self
                .all_committed(&(address - address % PAGE_BYTES..end.next_multiple_of(PAGE_BYTES)))
    }

    /// Commits the pages of `range`, calling `zero` on each maximal run of
    /// pages that must be zeroed first.
    ///
    /// If `keep_committed`, pages that are already committed keep their
    /// contents, as when committing within a reservation; otherwise every
    /// page reads as zeros afterwards, as when replacing a mapping.
    ///
    /// `range` must satisfy [`is_task_ram`].
    pub fn commit(
        &mut self,
        range: &Range<usize>,
        keep_committed: bool,
        mut zero: impl FnMut(Range<usize>),
    ) {
        let pages = pages(range);
        if !any(&self.dirty, pages.clone()) {
            // The common case, as pages are rarely reused: nothing to zero.
            fill(&mut self.committed, pages.clone(), true);
            fill(&mut self.dirty, pages, true);
            return;
        }
        let mut run: Option<Range<usize>> = None;
        for page in pages {
            let stale = test(&self.dirty, page) && !(keep_committed && test(&self.committed, page));
            set(&mut self.committed, page, true);
            set(&mut self.dirty, page, true);
            let address = TASK_RAM_START + page * PAGE_BYTES;
            if let Some(pending) = run
                .as_mut()
                .filter(|pending| stale && pending.end == address)
            {
                pending.end += PAGE_BYTES;
                continue;
            }
            if let Some(pending) = run.take() {
                zero(pending);
            }
            if stale {
                run = Some(address..address + PAGE_BYTES);
            }
        }
        if let Some(pending) = run {
            zero(pending);
        }
    }

    /// Decommits the pages of `range` that lie in task RAM, which keep their
    /// contents until they are committed again, and ignores the rest of
    /// `range`.
    ///
    /// `range` must be page-aligned.
    pub fn decommit(&mut self, range: &Range<usize>) {
        let ram = range.start.max(TASK_RAM_START)..range.end.min(TASK_RAM_END);
        if ram.start < ram.end {
            fill(&mut self.committed, pages(&ram), false);
        }
    }
}

fn pages(range: &Range<usize>) -> Range<usize> {
    debug_assert!(is_task_ram(range));
    (range.start - TASK_RAM_START) / PAGE_BYTES..(range.end - TASK_RAM_START) / PAGE_BYTES
}

/// The words of a bitmap that hold the bits of `pages`, each with the mask
/// of those bits.
fn words(pages: Range<usize>) -> impl Iterator<Item = (usize, u64)> {
    (pages.start / 64..pages.end.div_ceil(64)).map(move |word| {
        let first = pages.start.max(word * 64) - word * 64;
        let end = pages.end.min(word * 64 + 64) - word * 64;
        (word, (u64::MAX >> (64 - (end - first))) << first)
    })
}

fn any(bits: &[u64; WORDS], pages: Range<usize>) -> bool {
    words(pages).any(|(word, mask)| bits[word] & mask != 0)
}

fn fill(bits: &mut [u64; WORDS], pages: Range<usize>, value: bool) {
    for (word, mask) in words(pages) {
        if value {
            bits[word] |= mask;
        } else {
            bits[word] &= !mask;
        }
    }
}

fn test(bits: &[u64; WORDS], page: usize) -> bool {
    bits[page / 64] & (1 << (page % 64)) != 0
}

fn set(bits: &mut [u64; WORDS], page: usize, value: bool) {
    if value {
        bits[page / 64] |= 1 << (page % 64);
    } else {
        bits[page / 64] &= !(1 << (page % 64));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn page(index: usize) -> usize {
        TASK_RAM_START + index * PAGE_BYTES
    }

    /// Commits `pages`, returning the runs of pages zeroed, as (first, end)
    /// page indices.
    fn commit(tracker: &mut PageTracker, pages: Range<usize>, keep: bool) -> Vec<(usize, usize)> {
        let index = |address: usize| (address - TASK_RAM_START) / PAGE_BYTES;
        let mut zeroed = Vec::new();
        tracker.commit(&(page(pages.start)..page(pages.end)), keep, |range| {
            zeroed.push((index(range.start), index(range.end)));
        });
        zeroed
    }

    #[test]
    fn task_ram_bounds() {
        assert!(is_task_ram(&(TASK_RAM_START..TASK_RAM_END)));
        assert!(!is_task_ram(&(TASK_RAM_START..TASK_RAM_START)));
        assert!(!is_task_ram(&(TASK_RAM_START - PAGE_BYTES..TASK_RAM_START)));
        assert!(!is_task_ram(
            &(TASK_RAM_END - PAGE_BYTES..TASK_RAM_END + PAGE_BYTES)
        ));
        assert!(!is_task_ram(&(TASK_RAM_START + 1..TASK_RAM_END)));
    }

    #[test]
    fn fresh_pages_are_not_zeroed() {
        let mut tracker = PageTracker::new();
        assert_eq!(commit(&mut tracker, 0..4, false), []);
        assert!(tracker.any_committed(&(page(3)..page(5))));
        assert!(!tracker.any_committed(&(page(4)..page(5))));
    }

    #[test]
    fn reused_pages_are_zeroed_in_runs() {
        let mut tracker = PageTracker::new();
        let _ = commit(&mut tracker, 0..2, false);
        let _ = commit(&mut tracker, 3..4, false);
        tracker.decommit(&(page(0)..page(4)));
        assert!(!tracker.any_committed(&(page(0)..page(4))));
        assert_eq!(commit(&mut tracker, 0..5, false), [(0, 2), (3, 4)]);
    }

    #[test]
    fn replacing_zeroes_committed_pages() {
        let mut tracker = PageTracker::new();
        let _ = commit(&mut tracker, 0..3, false);
        assert_eq!(commit(&mut tracker, 1..3, false), [(1, 3)]);
    }

    #[test]
    fn committing_keeps_committed_pages() {
        let mut tracker = PageTracker::new();
        let _ = commit(&mut tracker, 0..3, false);
        tracker.decommit(&(page(1)..page(2)));
        assert_eq!(commit(&mut tracker, 0..3, true), [(1, 2)]);
    }

    #[test]
    fn ranges_span_bitmap_words() {
        let mut tracker = PageTracker::new();
        assert_eq!(commit(&mut tracker, 60..130, false), []);
        tracker.decommit(&(page(63)..page(129)));
        assert!(tracker.any_committed(&(page(128)..page(130))));
        assert!(!tracker.any_committed(&(page(63)..page(129))));
        assert_eq!(commit(&mut tracker, 0..140, true), [(63, 129)]);
        assert_eq!(commit(&mut tracker, 0..140, false), [(0, 140)]);
    }

    #[test]
    fn all_committed_needs_every_page() {
        let mut tracker = PageTracker::new();
        let _ = commit(&mut tracker, 60..130, false);
        assert!(tracker.all_committed(&(page(60)..page(130))));
        assert!(!tracker.all_committed(&(page(59)..page(130))));
        assert!(!tracker.all_committed(&(page(60)..page(131))));
        tracker.decommit(&(page(100)..page(101)));
        assert!(!tracker.all_committed(&(page(60)..page(130))));
        assert!(tracker.all_committed(&(page(101)..page(130))));
    }

    #[test]
    fn accessible_bytes_lie_on_committed_pages() {
        let mut tracker = PageTracker::new();
        let _ = commit(&mut tracker, 1..3, false);
        assert!(tracker.is_accessible(page(1), 2 * PAGE_BYTES));
        assert!(tracker.is_accessible(page(2) - 1, 2));
        assert!(tracker.is_accessible(page(3) - 8, 8));
        // Bytes on the uncommitted pages around them.
        assert!(!tracker.is_accessible(page(1) - 1, 2));
        assert!(!tracker.is_accessible(page(3) - 8, 9));
        tracker.decommit(&(page(2)..page(3)));
        assert!(!tracker.is_accessible(page(2) - 1, 2));
    }

    #[test]
    fn empty_accesses_are_valid_anywhere_in_task_ram() {
        let tracker = PageTracker::new();
        assert!(tracker.is_accessible(page(5) + 3, 0));
        assert!(tracker.is_accessible(TASK_RAM_END, 0));
        assert!(!tracker.is_accessible(TASK_RAM_START - 1, 0));
        assert!(!tracker.is_accessible(TASK_RAM_END + 1, 0));
        assert!(!tracker.is_accessible(usize::MAX, 2));
    }

    #[test]
    fn decommitting_ignores_pages_outside_task_ram() {
        let mut tracker = PageTracker::new();
        let all = 0..TASK_RAM_PAGES;
        let _ = commit(&mut tracker, all.clone(), false);
        tracker.decommit(&(TASK_RAM_END - PAGE_BYTES..TASK_RAM_END + PAGE_BYTES));
        tracker.decommit(&(TASK_RAM_START - PAGE_BYTES..TASK_RAM_START + PAGE_BYTES));
        // Ranges with no task RAM at all.
        tracker.decommit(&(TASK_RAM_END..TASK_RAM_END + PAGE_BYTES));
        tracker.decommit(&(0..TASK_RAM_START));
        assert_eq!(
            commit(&mut tracker, all, true),
            [(0, 1), (TASK_RAM_PAGES - 1, TASK_RAM_PAGES)]
        );
    }

    #[test]
    fn last_page_is_tracked() {
        let mut tracker = PageTracker::new();
        let last = TASK_RAM_PAGES - 1..TASK_RAM_PAGES;
        let _ = commit(&mut tracker, last.clone(), false);
        tracker.decommit(&(page(last.start)..page(last.end)));
        assert_eq!(
            commit(&mut tracker, last.clone(), false),
            [(last.start, last.end)]
        );
    }
}
