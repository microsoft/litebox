// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Streaming SHA-256.
//!
//! The compression function is Magnetar's SHA-256 `ECALL` (`a7 = 1`), one
//! block per call, which costs 10 rows.

/// The SHA-256 chaining state, aligned as the `ECALL` requires.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
struct State([u32; 8]);

/// A block buffer, aligned as the `ECALL` requires.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
struct Block([u8; BLOCK_BYTES]);

const BLOCK_BYTES: usize = 64;

/// The state that every message's hash starts from: the initial hash value
/// H(0) of FIPS 180-4, section 5.3.3.
const INITIAL_STATE: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// A streaming SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256 {
    state: State,
    block: Block,
    buffered: usize,
    length: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Creates a hasher of the empty message.
    pub const fn new() -> Self {
        Self {
            state: State(INITIAL_STATE),
            block: Block([0; BLOCK_BYTES]),
            buffered: 0,
            length: 0,
        }
    }

    /// The number of bytes hashed so far.
    pub fn len(&self) -> u64 {
        self.length
    }

    /// Whether no bytes have been hashed.
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Appends `data` to the message.
    pub fn update(&mut self, mut data: &[u8]) {
        self.length = self.length.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let take = (BLOCK_BYTES - self.buffered).min(data.len());
            self.block.0[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered == BLOCK_BYTES {
                compress(&mut self.state, &self.block);
                self.buffered = 0;
            }
        }
    }

    /// Pads the message and returns its digest.
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_length = self.length.wrapping_mul(8);
        self.block.0[self.buffered] = 0x80;
        self.block.0[self.buffered + 1..].fill(0);
        if self.buffered + 1 > BLOCK_BYTES - 8 {
            compress(&mut self.state, &self.block);
            self.block.0.fill(0);
        }
        self.block.0[BLOCK_BYTES - 8..].copy_from_slice(&bit_length.to_be_bytes());
        compress(&mut self.state, &self.block);
        let mut digest = [0; 32];
        for (bytes, word) in digest.as_chunks_mut().0.iter_mut().zip(self.state.0) {
            *bytes = word.to_be_bytes();
        }
        digest
    }
}

/// Hashes one block into `state` with Magnetar's SHA-256 call.
#[inline(never)]
fn compress(state: &mut State, block: &Block) {
    // SAFETY: The call reads the 64-byte block and updates the 32-byte state,
    // both 8-byte aligned in guest RAM, and clobbers only `t0`.
    unsafe {
        core::arch::asm!(
            "ecall",
            in("a7") 1,
            in("a0") core::ptr::from_mut(state),
            in("a1") core::ptr::from_ref(block),
            in("a2") BLOCK_BYTES,
            lateout("t0") _,
            options(nostack),
        );
    }
}
