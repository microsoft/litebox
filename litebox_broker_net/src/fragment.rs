// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Mechanical fragmentation after egress authorization. The sender never
//! supplies independent fragments or a variable-length IPv4 header.

/// Emit a previously authorized Ethernet/IPv4 packet, starting at an aligned
/// payload offset. Returns the first unsent offset if the sink fills.
pub fn fragment(
    frame: &[u8],
    ident: u16,
    start: usize,
    scratch: &mut [u8],
    mut emit: impl FnMut(&[u8]) -> bool,
) -> Option<usize> {
    const HEAD: usize = 14 + 20;
    const CHUNK: usize = (super::ETHERNET_MTU - HEAD) & !7;
    let (header, payload) = frame.split_at_checked(HEAD)?;
    if header[12..15] != [8, 0, 0x45]
        || header[20] & !0x40 != 0
        || header[21] != 0
        || !start.is_multiple_of(8)
        || usize::from(u16::from_be_bytes([header[16], header[17]])) != payload.len() + 20
    {
        return None;
    }
    let mut offset = start;
    while offset < payload.len() {
        let end = (offset + CHUNK).min(payload.len());
        let part = scratch.get_mut(..HEAD + end - offset)?;
        part[..HEAD].copy_from_slice(header);
        part[HEAD..].copy_from_slice(&payload[offset..end]);
        let ip = &mut part[14..HEAD];
        ip[2..4].copy_from_slice(&u16::try_from(20 + end - offset).ok()?.to_be_bytes());
        ip[4..6].copy_from_slice(&ident.to_be_bytes());
        let flags = u16::try_from(offset / 8).ok()? | if end < payload.len() { 0x2000 } else { 0 };
        ip[6..8].copy_from_slice(&flags.to_be_bytes());
        ip[10..12].fill(0);
        let sum = ip.as_chunks::<2>().0.iter().fold(0u16, |s, b| {
            let (v, carry) = s.overflowing_add(u16::from_be_bytes([b[0], b[1]]));
            v + u16::from(carry)
        });
        ip[10..12].copy_from_slice(&(!sum).to_be_bytes());
        if !emit(part) {
            return Some(offset);
        }
        offset = end;
    }
    None
}
