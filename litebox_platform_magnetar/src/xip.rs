// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Guest code placed in Magnetar's code window before boot.
//!
//! Magnetar fixes all code when the image is committed to, and code cannot be
//! read or written as data. The runner therefore places the guest program's
//! code in the window and gives the platform a readable mirror of each such
//! region, which the loader compares against the program and the platform
//! decodes gates with.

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

/// The mirror of `range`, if it lies within one of `regions`.
pub fn find(regions: &[XipRegion], range: &Range<usize>) -> Option<&'static [u8]> {
    if range.is_empty() {
        return None;
    }
    regions.iter().find_map(|region| region.code(range))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    const REGIONS: [XipRegion; 2] = [
        XipRegion {
            start: 0x1000,
            mirror: &CODE,
        },
        XipRegion {
            start: 0x2000,
            mirror: &CODE,
        },
    ];

    #[test]
    fn finds_contained_ranges() {
        assert_eq!(find(&REGIONS, &(0x1000..0x1010)), Some(&CODE[..]));
        assert_eq!(find(&REGIONS, &(0x2004..0x2008)), Some(&CODE[4..8]));
    }

    #[test]
    fn rejects_other_ranges() {
        assert_eq!(find(&REGIONS, &(0x1008..0x1018)), None);
        assert_eq!(find(&REGIONS, &(0x0ff0..0x1000)), None);
        assert_eq!(find(&REGIONS, &(0x1004..0x1004)), None);
        assert_eq!(find(&REGIONS, &(usize::MAX - 1..usize::MAX)), None);
    }

    #[test]
    fn regions_past_the_address_space_have_no_range() {
        assert_eq!(REGIONS[0].range(), Some(0x1000..0x1010));
        let region = XipRegion {
            start: usize::MAX - 8,
            mirror: &CODE,
        };
        assert_eq!(region.range(), None);
    }
}
