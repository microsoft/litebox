// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Definitions for the RV64 signal context.

use core::mem::offset_of;

use litebox::arch::riscv64::fp::FpState;
use zerocopy::{FromBytes, Immutable, IntoBytes};

/// The kernel's `struct __riscv_ctx_hdr`: the header of a record in the extension list.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable)]
struct CtxHdr {
    magic: u32,
    size: u32,
}

impl CtxHdr {
    /// The header that ends the extension list (`END_MAGIC`, `END_HDR_SIZE`).
    const END: Self = Self { magic: 0, size: 0 };
}

/// The RV64 kernel's `struct sigcontext`.
/// See: <https://elixir.bootlin.com/linux/v6.6/source/arch/riscv/include/uapi/asm/sigcontext.h>
///
/// After the integer registers comes a 528-byte union, aligned to 16. It holds the FP state
/// (`sc_fpregs`), of which Linux uses only the D state in the first 264 bytes. Its last 12 bytes
/// are a reserved word and the first header of the extension list (`sc_extdesc`). LiteBox gives
/// guests no V extension, so that list holds only the end header.
#[repr(C, align(16))]
#[derive(Clone, FromBytes, IntoBytes, Immutable)]
pub struct Sigcontext {
    /// `sc_regs`: the PC, then `x1`-`x31`.
    pub regs: [u64; 32],
    /// `sc_fpregs.d`: `f0`-`f31` and `fcsr`.
    pub fp: FpState,
    /// The rest of `sc_fpregs.q`, which Linux neither writes nor reads.
    unused: [u8; 252],
    /// `sc_extdesc.reserved`.
    reserved: u32,
    /// `sc_extdesc.hdr`.
    first_record: CtxHdr,
}

const _: () = assert!(
    size_of::<Sigcontext>() == 784
        && align_of::<Sigcontext>() == 16
        && offset_of!(Sigcontext, fp) == 256
        && offset_of!(Sigcontext, reserved) == 256 + 516
        && offset_of!(Sigcontext, first_record) == 256 + 520
        && offset_of!(super::Ucontext, mcontext) == 176
        && size_of::<super::Ucontext>() == 960
);

impl Sigcontext {
    /// Returns the context Linux saves for a thread with these registers and no V state.
    pub fn new(regs: [u64; 32], fp: FpState) -> Self {
        Self {
            regs,
            fp,
            unused: [0; _],
            reserved: 0,
            first_record: CtxHdr::END,
        }
    }

    /// Returns whether `rt_sigreturn` accepts this context, as Linux does for a thread with no
    /// V state: the reserved word is zero and the extension list holds only the end header.
    #[must_use]
    pub fn is_restorable(&self) -> bool {
        self.reserved == 0 && self.first_record == CtxHdr::END
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_accepts_only_an_empty_extension_list() {
        let saved = Sigcontext::new([1; 32], FpState::new([2; 32], 3));
        assert!(saved.is_restorable());

        let mut reserved = saved.clone();
        reserved.reserved = 1;
        // A V record (`RISCV_V_MAGIC`), an unknown record, and an end header with a size.
        let records = [
            CtxHdr {
                magic: 0x5346_5457,
                size: 0,
            },
            CtxHdr { magic: 1, size: 0 },
            CtxHdr { magic: 0, size: 8 },
        ]
        .map(|first_record| Sigcontext {
            first_record,
            ..saved.clone()
        });
        for context in core::iter::once(&reserved).chain(&records) {
            assert!(!context.is_restorable());
        }
    }
}
