// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Guest code placed in Magnetar's code window before boot.
//!
//! Magnetar fixes all code when the image is committed to, and code cannot be
//! read or written as data. The guest program's code is therefore linked into
//! the window, and the embedder gives the platform a readable mirror of each
//! such region. The shim's loader compares the mirror with the program file
//! (`PageManagementProvider::preplaced_code`), and the platform reads gate
//! instructions from it.

use core::ops::Range;

/// A region of guest code placed in the code window.
#[derive(Clone, Copy, Debug)]
pub struct XipRegion {
    /// Address at which the region executes.
    pub start: usize,
    /// The bytes that execute in the region, in address order.
    pub mirror: &'static [u8],
}

impl XipRegion {
    /// The addresses of the region, or `None` if it would end past the
    /// address space.
    pub fn range(&self) -> Option<Range<usize>> {
        Some(self.start..self.start.checked_add(self.mirror.len())?)
    }

    /// The mirror of `range`, if it lies within the region.
    pub fn code(&self, range: &Range<usize>) -> Option<&'static [u8]> {
        let offset = range.start.checked_sub(self.start)?;
        self.mirror.get(offset..offset.checked_add(range.len())?)
    }
}

/// The mirror of `range`, if it is not empty and lies within one of
/// `regions`.
pub fn find(regions: &[XipRegion], range: &Range<usize>) -> Option<&'static [u8]> {
    if range.is_empty() {
        return None;
    }
    regions.iter().find_map(|region| region.code(range))
}
