// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! `.eh_frame` parsing shared by the AArch64 and RV64 rewriters.

use alloc::vec::Vec;

/// A frame description entry: the code it describes and whether it has an
/// LSDA.
pub(crate) struct Fde {
    /// The first code address.
    pub(crate) start: u64,
    /// The address past the last code byte. Greater than `start`.
    pub(crate) end: u64,
    /// Whether it has a language-specific data area, which for C++ holds the
    /// call-site table naming the landing pads that the unwinder jumps to.
    pub(crate) has_lsda: bool,
}

/// The `.eh_frame` FDEs in `data`, loaded at `eh_frame_address`, skipping
/// those that describe no code. Also returns whether every entry parsed:
/// `false` if an entry is malformed, which stops parsing, or if an FDE is
/// malformed or its range overflows, which skips only that FDE.
pub(crate) fn fdes(
    data: &[u8],
    eh_frame_address: u64,
    text_address: Option<u64>,
    got_address: Option<u64>,
) -> (Vec<Fde>, bool) {
    let mut section = gimli::EhFrame::new(data, gimli::LittleEndian);
    section.set_address_size(8);
    let mut bases = gimli::BaseAddresses::default().set_eh_frame(eh_frame_address);
    if let Some(text_address) = text_address {
        bases = bases.set_text(text_address);
    }
    if let Some(got_address) = got_address {
        bases = bases.set_got(got_address);
    }
    let mut entries = gimli::UnwindSection::entries(&section, &bases);
    let mut fdes = Vec::new();
    let mut complete = true;
    loop {
        let entry = match entries.next() {
            Ok(Some(entry)) => entry,
            Ok(None) => return (fdes, complete),
            Err(_) => return (fdes, false),
        };
        if let gimli::CieOrFde::Fde(partial) = entry {
            let Ok(fde) = partial.parse(gimli::UnwindSection::cie_from_offset) else {
                complete = false;
                continue;
            };
            if fde.len() == 0 {
                continue;
            }
            match fde.initial_address().checked_add(fde.len()) {
                Some(end) => fdes.push(Fde {
                    start: fde.initial_address(),
                    end,
                    has_lsda: fde.lsda().is_some(),
                }),
                None => complete = false,
            }
        }
    }
}
