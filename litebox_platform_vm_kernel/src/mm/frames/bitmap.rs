// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A summary bit is set exactly when its child word is nonempty.
//! A lookup visits at most five words for the 512 GiB direct map.

pub(super) struct Bitmap {
    start: u32,
    leaves: u32,
}

impl Bitmap {
    pub(super) fn new(offset: &mut usize, blocks: usize) -> Self {
        let leaves = blocks.div_ceil(64);
        let set = Self {
            start: u32::try_from(*offset).unwrap(),
            leaves: u32::try_from(leaves).unwrap(),
        };
        *offset += leaves;
        let mut width = leaves;
        while width > 1 {
            width = width.div_ceil(64);
            *offset += width;
        }
        set
    }

    /// Requires a nonempty bitmap.
    pub(super) fn first(&self, words: &[u64]) -> usize {
        fn find(words: &[u64], width: usize) -> usize {
            let index = if width == 1 {
                0
            } else {
                find(&words[width..], width.div_ceil(64))
            };
            index * 64 + words[index].trailing_zeros() as usize
        }
        find(&words[self.start as usize..], self.leaves as usize)
    }

    pub(super) fn insert(&self, words: &mut [u64], mut bit: usize) {
        let mut start = self.start as usize;
        let mut width = self.leaves as usize;
        loop {
            let word = &mut words[start + bit / 64];
            let old = *word;
            debug_assert_eq!(old & (1 << (bit % 64)), 0);
            *word |= 1 << (bit % 64);
            if old != 0 || width == 1 {
                break;
            }
            start += width;
            width = width.div_ceil(64);
            bit /= 64;
        }
    }

    /// `None` if absent, otherwise whether the bitmap became empty.
    pub(super) fn remove(&self, words: &mut [u64], mut bit: usize) -> Option<bool> {
        let mut start = self.start as usize;
        let mut width = self.leaves as usize;
        loop {
            let word = &mut words[start + bit / 64];
            let mask = 1 << (bit % 64);
            if *word & mask == 0 {
                return None;
            }
            *word &= !mask;
            if *word != 0 {
                return Some(false);
            }
            if width == 1 {
                return Some(true);
            }
            start += width;
            width = width.div_ceil(64);
            bit /= 64;
        }
    }
}
