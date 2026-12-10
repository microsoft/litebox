// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! RISC-V helpers independent of host operating systems and guest ABIs.

pub mod fp;

/// Inclusive lower bound for user instruction and stack pointers, excluding the null guard.
pub const USER_ADDR_MIN: usize = 0x1_0000;
/// Exclusive upper bound for user addresses: the Sv39 user range less a final
/// guard page. LiteBox uses it even on hosts with wider virtual addresses.
pub const USER_ADDR_END: usize = (1 << 38) - 4096;

bitflags::bitflags! {
    /// The single-letter extensions of RV64GC beyond the RV64I base ISA, which every guest has.
    /// V is absent, as [`fp::FpState`] holds no vector state.
    ///
    /// Bit positions are LiteBox's own and must not be relied on to match any ABI encoding.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CpuFeatures: u64 {
        /// Integer multiplication and division.
        const M = 1 << 0;
        /// Atomic instructions.
        const A = 1 << 1;
        /// Single-precision floating point.
        const F = 1 << 2;
        /// Double-precision floating point.
        const D = 1 << 3;
        /// Compressed instructions.
        const C = 1 << 4;
    }
}
