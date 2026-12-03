// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A memory's frames by page index, in a radix tree as Linux's xarray: a
//! shrink seeks to the first page past the end, and removes the rest a
//! bounded number of slots per call. Nodes are allocated fallibly, linked only
//! once all of an insert's are allocated, and freed once empty. Each is a
//! page, which the kernel heap serves from a page of its own: larger blocks
//! come from slabs it may stall interrupts to refill.

use alloc::boxed::Box;
use alloc::vec::Vec;
use arrayvec::ArrayVec;
use core::num::NonZeroU64;
use litebox::utils::TruncateExt as _;

use crate::arch::{PhysAddr, PhysFrame};

const LEAF_BITS: u32 = 9;
const INNER_BITS: u32 = 7;
/// Enough levels for every page of [`super::MAX_SIZE`]: 9 + 6 * 7 = 51 bits.
const MAX_HEIGHT: usize = 7;

/// A frame's address with bit 0 set, so never zero.
type Entry = Option<NonZeroU64>;

fn encode(frame: PhysFrame) -> NonZeroU64 {
    NonZeroU64::new(frame.start_address().as_u64() | 1).expect("bit 0 is set")
}

fn decode(entry: NonZeroU64) -> PhysFrame {
    PhysFrame::containing_address(PhysAddr::new(entry.get() & !1))
}

const _: () = assert!(
    size_of::<Entry>() << LEAF_BITS == 4096 && size_of::<Option<Node>>() << INNER_BITS == 4096
);

fn slots<T>(level: u32) -> Result<Box<[Option<T>]>, ()> {
    let mut slots = Vec::new();
    slots.try_reserve_exact(fanout(level)).map_err(|_| ())?;
    slots.resize_with(fanout(level), || None);
    Ok(slots.into_boxed_slice())
}

struct Node {
    used: usize,
    kind: Kind,
}

enum Kind {
    Leaf(Box<[Entry]>),
    Inner(Box<[Option<Node>]>),
}

impl Node {
    fn new(level: u32) -> Result<Self, ()> {
        let kind = if level == 0 {
            Kind::Leaf(slots(level)?)
        } else {
            Kind::Inner(slots(level)?)
        };
        Ok(Self { used: 0, kind })
    }
}

fn fanout(level: u32) -> usize {
    1 << if level == 0 { LEAF_BITS } else { INNER_BITS }
}

/// The lowest index bit a node at `level` indexes by.
fn shift(level: u32) -> u32 {
    if level == 0 {
        0
    } else {
        LEAF_BITS + INNER_BITS * (level - 1)
    }
}

fn slot(index: u64, level: u32) -> usize {
    ((index >> shift(level)) & (fanout(level) as u64 - 1)).trunc()
}

/// Whether a tree of `height` levels holds `index`.
fn holds(height: u32, index: u64) -> bool {
    height > 0 && index >> shift(height) == 0
}

fn height_for(index: u64) -> u32 {
    let mut height = 1;
    while !holds(height, index) {
        height += 1;
    }
    height
}

/// Levels `top` down to a leaf, holding only `frame` at `index`.
fn branch(index: u64, frame: PhysFrame, top: u32) -> Result<Node, ()> {
    let mut node = Node::new(0)?;
    if let Kind::Leaf(frames) = &mut node.kind {
        frames[slot(index, 0)] = Some(encode(frame));
    }
    node.used = 1;
    for level in 1..=top {
        let mut parent = Node::new(level)?;
        if let Kind::Inner(children) = &mut parent.kind {
            children[slot(index, level)] = Some(node);
        }
        parent.used = 1;
        node = parent;
    }
    Ok(node)
}

#[derive(Default)]
pub(super) struct Pages {
    root: Option<Node>,
    /// See [`holds`].
    height: u32,
    len: usize,
}

impl Pages {
    pub(super) const fn new() -> Self {
        Self {
            root: None,
            height: 0,
            len: 0,
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.len
    }

    fn covers(&self, index: u64) -> bool {
        holds(self.height, index)
    }

    pub(super) fn get(&self, index: u64) -> Option<PhysFrame> {
        if !self.covers(index) {
            return None;
        }
        let mut node = self.root.as_ref()?;
        let mut level = self.height - 1;
        loop {
            match &node.kind {
                Kind::Leaf(frames) => return frames[slot(index, 0)].map(decode),
                Kind::Inner(children) => node = children[slot(index, level)].as_ref()?,
            }
            level -= 1;
        }
    }

    /// Puts `frame` at `index`, which has none. On failure, changes nothing.
    pub(super) fn insert(&mut self, index: u64, frame: PhysFrame) -> Result<(), ()> {
        let height = self.height.max(height_for(index));
        let Some(mut node) = self.root.as_mut().filter(|_| height == self.height) else {
            // A new root, or new levels: the old tree hangs at slot 0 of each.
            let mut top = branch(index, frame, height - 1)?;
            let mut levels = ArrayVec::<Node, MAX_HEIGHT>::new();
            if self.root.is_some() {
                for level in self.height..height - 1 {
                    levels.push(Node::new(level)?);
                }
            }
            if let Some(mut below) = self.root.take() {
                for mut level in levels {
                    if let Kind::Inner(children) = &mut level.kind {
                        children[0] = Some(below);
                    }
                    level.used = 1;
                    below = level;
                }
                if let Kind::Inner(children) = &mut top.kind {
                    children[0] = Some(below);
                }
                top.used += 1;
            }
            self.root = Some(top);
            self.height = height;
            self.len += 1;
            return Ok(());
        };
        let mut level = height - 1;
        loop {
            match &mut node.kind {
                Kind::Leaf(frames) => {
                    frames[slot(index, 0)] = Some(encode(frame));
                    node.used += 1;
                    break;
                }
                Kind::Inner(children) => {
                    let child = &mut children[slot(index, level)];
                    if child.is_none() {
                        *child = Some(branch(index, frame, level - 1)?);
                        node.used += 1;
                        break;
                    }
                    node = child.as_mut().expect("checked above");
                }
            }
            level -= 1;
        }
        self.len += 1;
        Ok(())
    }

    /// Removes the frame at `index`, if any, and the nodes left empty.
    pub(super) fn remove(&mut self, index: u64) -> Option<PhysFrame> {
        let mut taken = ArrayVec::<PhysFrame, 1>::new();
        // One slot's budget: `index`'s, as leaf slots cost one each.
        self.take_from(index, &mut taken, 1);
        taken.pop()
    }

    /// Removes frames from `start` on, in order, into `taken` until it is
    /// full, visiting at most `budget` leaf slots or empty subtrees (and the
    /// paths to them). Returns where to resume, if anything may be left.
    pub(super) fn take_from<const N: usize>(
        &mut self,
        start: u64,
        taken: &mut ArrayVec<PhysFrame, N>,
        mut budget: usize,
    ) -> Option<u64> {
        if !self.covers(start) {
            return None;
        }
        let root = self.root.as_mut()?;
        let resume = take(
            root,
            self.height - 1,
            0,
            start,
            taken,
            &mut budget,
            &mut self.len,
        );
        if root.used == 0 {
            self.root = None;
            self.height = 0;
        }
        // Drop the levels that hold only slot 0, as `insert` grew them.
        while let Some(root) = &mut self.root
            && root.used == 1
            && let Kind::Inner(children) = &mut root.kind
            && let Some(child) = children[0].take()
        {
            self.root = Some(child);
            self.height -= 1;
        }
        resume
    }
}

fn take<const N: usize>(
    node: &mut Node,
    level: u32,
    base: u64,
    start: u64,
    taken: &mut ArrayVec<PhysFrame, N>,
    budget: &mut usize,
    len: &mut usize,
) -> Option<u64> {
    let first = if start > base { slot(start, level) } else { 0 };
    let Node { used, kind } = node;
    for index in first..fanout(level) {
        let child_base = base + ((index as u64) << shift(level));
        let at = child_base.max(start);
        // Descending into a child is free, so every call makes progress.
        let empty = match kind {
            Kind::Leaf(_) => true,
            Kind::Inner(children) => children[index].is_none(),
        };
        if empty {
            if *budget == 0 {
                return Some(at);
            }
            *budget -= 1;
        }
        match kind {
            Kind::Leaf(frames) => {
                if let Some(frame) = frames[index] {
                    if taken.is_full() {
                        return Some(at);
                    }
                    frames[index] = None;
                    *used -= 1;
                    *len -= 1;
                    taken.push(decode(frame));
                }
            }
            Kind::Inner(children) => {
                if let Some(child) = &mut children[index] {
                    let resume = take(child, level - 1, child_base, start, taken, budget, len);
                    if child.used == 0 {
                        children[index] = None;
                        *used -= 1;
                    }
                    if resume.is_some() {
                        return resume;
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(n: u64) -> PhysFrame {
        PhysFrame::containing_address(PhysAddr::new(n << 12))
    }

    fn take_all(pages: &mut Pages, start: u64, budget: usize) -> Vec<PhysFrame> {
        let (mut all, mut next) = (Vec::new(), Some(start));
        while let Some(at) = next {
            let mut taken = ArrayVec::<PhysFrame, 2>::new();
            next = pages.take_from(at, &mut taken, budget);
            all.extend(taken);
        }
        all
    }

    #[test]
    fn sparse_pages_grow_take_in_order_and_free_their_nodes() {
        let mut pages = Pages::new();
        // The first page needs several levels; the next ones grow the tree
        // under it, and land at slot 0 of the levels it added.
        let indexes = [512 * 512, 3, 600, 1 << 30, (1 << 51) - 1];
        for (n, index) in indexes.iter().enumerate() {
            pages.insert(*index, frame(n as u64)).unwrap();
        }
        for (n, index) in indexes.iter().enumerate() {
            assert_eq!(pages.get(*index), Some(frame(n as u64)));
        }
        assert_eq!(pages.get(4), None);
        // Small budgets and batches resume where they stopped.
        assert_eq!(
            take_all(&mut pages, 600, 1),
            [frame(2), frame(0), frame(3), frame(4)]
        );
        assert_eq!(
            (pages.len(), pages.height, pages.get(3)),
            (1, 1, Some(frame(1)))
        );
        assert_eq!(take_all(&mut pages, 0, 1), [frame(1)]);
        assert!(pages.root.is_none());
    }

    #[test]
    fn takes_visit_at_most_their_budget() {
        let mut pages = Pages::new();
        for index in 0..2000 {
            pages.insert(index, frame(index)).unwrap();
        }
        let mut taken = ArrayVec::<PhysFrame, 4096>::new();
        assert_eq!(pages.take_from(1000, &mut taken, 100), Some(1100));
        assert_eq!(taken.len(), 100);
    }
}
