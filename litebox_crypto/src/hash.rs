// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! SHA-2, HMAC-SHA256, and HKDF.

use crate::{Error, ffi, init};
use alloc::boxed::Box;
use zeroize::Zeroize;

macro_rules! sha {
    ($name:ident, $oneshot:ident, $state:ident, $len:expr, $init:ident, $append:ident, $result:ident) => {
        /// Incremental hash. The SymCrypt state is boxed so it never moves.
        pub struct $name(Box<ffi::$state>);

        impl $name {
            /// Digest length in bytes.
            pub const OUTPUT_LEN: usize = $len;

            pub fn new() -> Self {
                init();
                let mut state = Box::new(ffi::$state([0; size_of::<ffi::$state>()]));
                // Safety: valid state object.
                unsafe { ffi::$init(&raw mut *state) };
                Self(state)
            }

            pub fn update(&mut self, data: &[u8]) {
                // Safety: initialized state; valid input buffer.
                unsafe { ffi::$append(&raw mut *self.0, data.as_ptr(), data.len()) };
            }

            pub fn finalize(mut self) -> [u8; $len] {
                let mut out = [0u8; $len];
                // Safety: initialized state; output has the result size.
                unsafe { ffi::$result(&raw mut *self.0, out.as_mut_ptr()) };
                out
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                self.0.0.zeroize();
            }
        }

        /// One-shot hash; the state lives on the stack for this call only.
        pub fn $oneshot(data: &[u8]) -> [u8; $len] {
            init();
            let mut state = ffi::$state([0; size_of::<ffi::$state>()]);
            let mut out = [0u8; $len];
            // Safety: `state` stays in place for the three calls.
            unsafe {
                ffi::$init(&raw mut state);
                ffi::$append(&raw mut state, data.as_ptr(), data.len());
                ffi::$result(&raw mut state, out.as_mut_ptr());
            }
            state.0.zeroize();
            out
        }
    };
}

sha!(
    Sha256,
    sha256,
    Sha256State,
    32,
    SymCryptSha256Init,
    SymCryptSha256Append,
    SymCryptSha256Result
);
sha!(
    Sha384,
    sha384,
    Sha512State,
    48,
    SymCryptSha384Init,
    SymCryptSha384Append,
    SymCryptSha384Result
);
sha!(
    Sha512,
    sha512,
    Sha512State,
    64,
    SymCryptSha512Init,
    SymCryptSha512Append,
    SymCryptSha512Result
);

/// HMAC-SHA256 (`SymCryptHmacSha256`).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], Error> {
    init();
    let mut expanded = ffi::HmacSha256ExpandedKey([0; size_of::<ffi::HmacSha256ExpandedKey>()]);
    let mut out = [0u8; 32];
    // Safety: `expanded` stays in place between expansion and use.
    let result = unsafe {
        Error::check(ffi::SymCryptHmacSha256ExpandKey(
            &raw mut expanded,
            key.as_ptr(),
            key.len(),
        ))
    };
    if result.is_ok() {
        // Safety: expanded key initialized above; valid buffers.
        unsafe {
            ffi::SymCryptHmacSha256(
                &raw const expanded,
                data.as_ptr(),
                data.len(),
                out.as_mut_ptr(),
            );
        }
    }
    expanded.0.zeroize();
    result.map(|()| out)
}

/// The HMAC hash for [`hkdf`].
#[derive(Clone, Copy, Debug)]
pub enum HkdfHash {
    Sha256,
    Sha384,
}

/// HKDF (RFC 5869) extract-and-expand (`SymCryptHkdf`).
pub fn hkdf(
    hash: HkdfHash,
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    init();
    // Safety: reads algorithm descriptor pointers exported by SymCrypt.
    let mac = unsafe {
        match hash {
            HkdfHash::Sha256 => ffi::SymCryptHmacSha256Algorithm,
            HkdfHash::Sha384 => ffi::SymCryptHmacSha384Algorithm,
        }
    };
    // Safety: valid buffers.
    Error::check(unsafe {
        ffi::SymCryptHkdf(
            mac,
            ikm.as_ptr(),
            ikm.len(),
            salt.as_ptr(),
            salt.len(),
            info.as_ptr(),
            info.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    })
}
