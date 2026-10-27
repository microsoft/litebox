// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Each free block is represented at its largest coalesced order only.

use super::bitmap::Bitmap;
use super::{Frames, PAGE};

const MAX_ORDER: u32 = 18; // 1 GiB
const ORDERS: usize = MAX_ORDER as usize + 1;

pub(super) struct Arena {
    pub(super) next: Option<&'static mut Self>,
    base: usize,
    pages: usize,
    words: &'static mut [u64],
    // Only the head at the original order may be freed.
    #[cfg(debug_assertions)]
    live: &'static mut [u64],
    sets: [Bitmap; ORDERS],
    available: u32,
}

struct Block<'a> {
    arena: &'a mut Arena,
    page: usize,
    order: u32,
}

pub(super) struct Seed {
    pub(super) arena: &'static mut Arena,
    pub(super) added_bytes: usize,
}

// Cost of each placement: the largest aligned order it would break.
fn edge_costs(start: usize, end: usize, count: usize) -> [u32; 2] {
    let mut costs = [0; 2];
    for order in 1..=MAX_ORDER {
        let block = 1 << order;
        let first = start.next_multiple_of(block);
        if first + block > end {
            break;
        }
        if first < start + count {
            costs[0] = order;
        }
        if end - end % block > end - count {
            costs[1] = order;
        }
    }
    costs
}

impl Arena {
    /// # Safety
    ///
    /// Same as [`Frames::add_memory`].
    pub(super) unsafe fn init(pool: &Frames, start: usize, size: usize) -> Option<Seed> {
        assert!(start.is_multiple_of(PAGE) && size.is_multiple_of(PAGE));
        // Size for the whole range so the layout doesn't depend on placement.
        let mut count = 0;
        let sets = core::array::from_fn(|order| Bitmap::new(&mut count, (size / PAGE) >> order));
        let copies = if cfg!(debug_assertions) { 2 } else { 1 };
        let bytes = size_of::<Self>() + copies * count * size_of::<u64>();
        let reserved = bytes.div_ceil(PAGE);
        let mut base = start / PAGE;
        let mut pages = size / PAGE;
        if pages <= reserved {
            return None;
        }
        let added_bytes = (pages - reserved) * PAGE;
        let [front, back] = edge_costs(base, base + pages, reserved);
        let storage = if let Some(page) = pool.reserve_metadata(reserved, front.min(back)) {
            page
        } else {
            pages -= reserved;
            if front < back {
                base += reserved;
                start / PAGE
            } else {
                base + pages
            }
        };
        let header = (storage * PAGE) as *mut Self;
        // Safety: the reserved pages are permanently excluded from the pool
        // and fit the aligned header followed by `copies * count` words.
        let arena = unsafe {
            let data = header.add(1).cast::<u64>();
            data.write_bytes(0, copies * count);
            header.write(Self {
                next: None,
                base,
                pages,
                words: core::slice::from_raw_parts_mut(data, count),
                #[cfg(debug_assertions)]
                live: core::slice::from_raw_parts_mut(data.add(count), count),
                sets,
                available: 0,
            });
            &mut *header
        };
        arena.insert_range(base, base + pages);
        Some(Seed { arena, added_bytes })
    }

    fn insert_range(&mut self, mut page: usize, end: usize) {
        while page < end {
            let order = page
                .trailing_zeros()
                .min((end - page).ilog2())
                .min(MAX_ORDER);
            self.insert(page, order);
            page += 1 << order;
        }
    }

    pub(super) fn contains(&self, page: usize) -> bool {
        page.wrapping_sub(self.base) < self.pages
    }

    // Subtract before shifting: bit zero is the first aligned block even
    // when the arena starts partway through a block.
    fn insert(&mut self, page: usize, order: u32) {
        self.sets[order as usize].insert(self.words, (page - self.base) >> order);
        self.available |= 1 << order;
    }

    fn remove(&mut self, page: usize, order: u32) -> bool {
        let Some(empty) = self.sets[order as usize].remove(self.words, (page - self.base) >> order)
        else {
            return false;
        };
        if empty {
            self.available &= !(1 << order);
        }
        true
    }

    // Minimize the split across all arenas, not just the first one with space.
    fn take_block(&mut self, order: u32, below: u32) -> Option<Block<'_>> {
        if order >= below {
            return None;
        }
        let mask = u32::MAX << order;
        let mut best = below;
        for arena in core::iter::successors(Some(&*self), |a| a.next.as_deref()) {
            best = best.min((arena.available & mask).trailing_zeros());
            if best == order {
                break;
            }
        }
        if best == below {
            return None;
        }
        let mut arena = self;
        while arena.available & (1 << best) == 0 {
            arena = arena.next.as_deref_mut()?;
        }
        let bit = arena.sets[best as usize].first(arena.words);
        let page = arena.base.next_multiple_of(1 << best) + (bit << best);
        assert!(arena.remove(page, best));
        Some(Block {
            arena,
            page,
            order: best,
        })
    }

    pub(super) fn reserve(&mut self, pages: usize, below: u32) -> Option<usize> {
        let min = pages.next_power_of_two().ilog2();
        let Block { arena, page, order } = self.take_block(min, below)?;
        // Metadata consumes only the requested prefix, not a power of two.
        arena.insert_range(page + pages, page + (1 << order));
        Some(page)
    }

    pub(super) fn allocate(&mut self, requested: u32) -> Option<usize> {
        let Block { arena, page, order } = self.take_block(requested, MAX_ORDER + 1)?;
        for split in (requested..order).rev() {
            arena.insert(page + (1 << split), split);
        }
        #[cfg(debug_assertions)]
        arena.sets[requested as usize].insert(arena.live, (page - arena.base) >> requested);
        Some(page)
    }

    pub(super) fn free(&mut self, mut page: usize, mut order: u32) {
        assert!(order <= MAX_ORDER && page.is_multiple_of(1 << order));
        assert!(page >= self.base && page + (1 << order) <= self.base + self.pages);
        #[cfg(debug_assertions)]
        assert!(
            self.sets[order as usize]
                .remove(self.live, (page - self.base) >> order)
                .is_some(),
            "free of a non-live block or wrong order"
        );
        while order < MAX_ORDER {
            let size = 1 << order;
            let buddy = page ^ size;
            if buddy < self.base
                || buddy + size > self.base + self.pages
                || !self.remove(buddy, order)
            {
                break;
            }
            page = page.min(buddy);
            order += 1;
        }
        self.insert(page, order);
    }
}
