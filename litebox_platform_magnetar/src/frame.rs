// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The public output frame, the statement a proof of the guest's run attests.
//!
//! As in magnetar-guest-sdk, the frame is a little-endian `u32` payload length
//! followed by at most [`MAX_FRAME_PAYLOAD`] payload bytes, zero-filled to the
//! end of the frame. The payload is the guest program's exit:
//!
//! | Offset | Bytes | Field                                   |
//! | -----: | ----: | --------------------------------------- |
//! |      0 |     4 | exit status, little-endian `u32`        |
//! |      4 |     8 | standard output length, little-endian   |
//! |     12 |    32 | SHA-256 of standard output              |

use crate::layout::MAX_FRAME_PAYLOAD;

/// Bytes of the frame: the length word and the largest payload.
pub const FRAME_BYTES: usize = 4 + MAX_FRAME_PAYLOAD;

/// Bytes of the exit payload.
pub const EXIT_PAYLOAD_BYTES: usize = 4 + 8 + 32;

const _: () = assert!(EXIT_PAYLOAD_BYTES <= MAX_FRAME_PAYLOAD);

/// Encodes the frame for a guest program that exited with `status` after
/// writing `stdout_len` bytes, whose SHA-256 is `stdout_sha256`, to its
/// standard output.
pub fn exit_frame(status: u32, stdout_len: u64, stdout_sha256: &[u8; 32]) -> [u8; FRAME_BYTES] {
    let mut frame = [0; FRAME_BYTES];
    #[expect(clippy::cast_possible_truncation, reason = "a small constant")]
    frame[..4].copy_from_slice(&(EXIT_PAYLOAD_BYTES as u32).to_le_bytes());
    let payload = &mut frame[4..4 + EXIT_PAYLOAD_BYTES];
    payload[..4].copy_from_slice(&status.to_le_bytes());
    payload[4..12].copy_from_slice(&stdout_len.to_le_bytes());
    payload[12..].copy_from_slice(stdout_sha256);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_frame_layout() {
        let digest: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let frame = exit_frame(6, 18, &digest);
        assert_eq!(frame[..4], [44, 0, 0, 0]);
        assert_eq!(frame[4..8], [6, 0, 0, 0]);
        assert_eq!(frame[8..16], [18, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(frame[16..48], digest);
        assert!(frame[48..].iter().all(|&byte| byte == 0));
        assert_eq!(frame.len(), 112);
    }
}
