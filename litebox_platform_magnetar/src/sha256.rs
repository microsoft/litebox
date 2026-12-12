// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Streaming SHA-256, for the digest of the guest's standard output.
//!
//! On Magnetar the compression function is the SHA-256 `ECALL` (`a7 = 1`),
//! which costs about one row per block; elsewhere it is computed in software,
//! so that the hasher is tested on the host.

/// The SHA-256 chaining state, aligned as the `ECALL` requires.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
struct State([u32; 8]);

/// A block buffer, aligned as the `ECALL` requires.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
struct Block([u8; BLOCK_BYTES]);

const BLOCK_BYTES: usize = 64;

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
#[cfg(all(target_arch = "riscv64", target_vendor = "magnetar"))]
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

/// Hashes one block into `state` (FIPS 180-4, section 6.2.2).
#[cfg(not(all(target_arch = "riscv64", target_vendor = "magnetar")))]
#[expect(clippy::many_single_char_names, reason = "the standard's names")]
fn compress(state: &mut State, block: &Block) {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut w = [0u32; 64];
    for (word, bytes) in w.iter_mut().zip(block.0.as_chunks().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state.0;
    for (k, w) in K.iter().zip(w) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(*k)
            .wrapping_add(w);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (word, value) in state.0.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *word = word.wrapping_add(value);
    }
}

#[cfg(test)]
mod tests {
    use super::Sha256;

    fn hex(digest: [u8; 32]) -> alloc::string::String {
        use core::fmt::Write as _;
        digest
            .iter()
            .fold(alloc::string::String::new(), |mut out, byte| {
                write!(out, "{byte:02x}").unwrap();
                out
            })
    }

    fn digest(data: &[u8]) -> alloc::string::String {
        let mut hasher = Sha256::new();
        hasher.update(data);
        assert_eq!(hasher.len(), data.len() as u64);
        hex(hasher.finalize())
    }

    #[test]
    fn known_answers() {
        assert_eq!(
            digest(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            digest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn padding_edges() {
        // 55 bytes pad within one block; 56 and 64 need a second block.
        assert_eq!(
            digest(&[b'a'; 55]),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
        );
        assert_eq!(
            digest(&[b'a'; 56]),
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
        );
        assert_eq!(
            digest(&[b'a'; 64]),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
    }

    #[test]
    fn split_updates_match_one_update() {
        let data: alloc::vec::Vec<u8> = (0..200u8).collect();
        let mut hasher = Sha256::new();
        for chunk in data.chunks(7) {
            hasher.update(chunk);
        }
        assert_eq!(hex(hasher.finalize()), digest(&data));
    }
}
