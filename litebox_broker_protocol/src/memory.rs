// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The broker's record of each process's guest address space: the regions the
//! guest has mapped, which the runner records as it maps them, at addresses the
//! broker finds.

use bitflags::bitflags;
use thiserror::Error;

use crate::segment::AttachmentId;

bitflags! {
    /// How the guest may access a region.
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct RegionAccess: u8 {
        const READ = 1;
        const WRITE = 2;
        const EXEC = 4;
    }
}

wire_flags!(RegionAccess: u8);

wire_struct! {
    /// What a mapped region is.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RegionAttributes {
        /// How the guest may access it.
        pub access: RegionAccess,
        /// Whether its pages are shared with other mappings of their memory.
        pub shared: bool,
        /// The segment attachment it maps part of, if any.
        pub attachment: Option<AttachmentId>,
        /// Whether it grows down, so that free ranges found keep a guard gap below it.
        pub grows_down: bool,
        /// The runner's own description of the region, which the broker keeps but
        /// does not interpret. Adjacent regions merge only if it is equal too.
        pub data: [u8; 32],
    }
}

wire_struct! {
    /// Records what `start..end` now holds: one region, or nothing.
    ///
    /// Attachments left with no region end once the change ends
    /// ([`crate::message::MemoryRequest::EndChange`]).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SetRegionRequest {
        /// Start of the range.
        pub start: u64,
        /// End of the range, past `start`.
        pub end: u64,
        /// The region that now covers the range, or `None` if nothing does.
        pub attributes: Option<RegionAttributes>,
    }
}

wire_struct! {
    /// Finds a free range for a new region.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct FindFreeRequest {
        /// Start of the range to place it within.
        pub start: u64,
        /// End of the range to place it within.
        pub end: u64,
        /// Its length.
        pub length: u64,
        /// The alignment of its start, a power of two.
        pub alignment: u64,
        /// Whether to take the highest free range rather than the lowest.
        pub top_down: bool,
        /// The gap to leave free below each region that grows down.
        pub guard: u64,
    }
}

wire_struct! {
    /// One mapped region.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Region {
        /// Start of the region.
        pub start: u64,
        /// End of the region.
        pub end: u64,
        /// What the region is.
        pub attributes: RegionAttributes,
    }
}

wire_enum! {
    /// Address-space failure that is meaningful to the guest.
    #[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
    pub enum MemoryError {
        #[error("invalid range or attachment")]
        InvalidArgument,
        #[error("too many regions")]
        NoSpace,
    }
}
