// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The public output frame, which a proof of the run attests.
//!
//! As in magnetar-guest-sdk, the frame is a little-endian `u32` payload length
//! followed by at most [`MAX_FRAME_PAYLOAD`] payload bytes, zero-filled to the
//! end of the frame.

use crate::layout::MAX_FRAME_PAYLOAD;

/// Bytes of the frame: the length word and the largest payload.
pub const FRAME_BYTES: usize = 4 + MAX_FRAME_PAYLOAD;

/// Encodes the frame with `payload`, or returns `None` if `payload` is longer
/// than [`MAX_FRAME_PAYLOAD`].
pub fn encode(payload: &[u8]) -> Option<[u8; FRAME_BYTES]> {
    if payload.len() > MAX_FRAME_PAYLOAD {
        return None;
    }
    let mut frame = [0; FRAME_BYTES];
    let length = u32::try_from(payload.len()).ok()?;
    frame[..4].copy_from_slice(&length.to_le_bytes());
    frame[4..4 + payload.len()].copy_from_slice(payload);
    Some(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_layout() {
        let payload: [u8; 44] = core::array::from_fn(|i| u8::try_from(i + 1).unwrap());
        let frame = encode(&payload).unwrap();
        assert_eq!(frame[..4], [44, 0, 0, 0]);
        assert_eq!(frame[4..48], payload);
        assert!(frame[48..].iter().all(|&byte| byte == 0));
        assert!(encode(&[0; MAX_FRAME_PAYLOAD]).is_some());
        assert!(encode(&[0; MAX_FRAME_PAYLOAD + 1]).is_none());
    }
}
