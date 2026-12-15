// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The host boot ID is public. These roots are for testing and debugging only.

use std::io::Result as IoResult;

use litebox_broker_core::key::EndorsementConfig;
use litebox_platform::key::software::SoftwareRoots;

/// Preserve the OP-TEE userland runner's debug endorsement format.
pub const ENDORSEMENT: EndorsementConfig = EndorsementConfig {
    isolation_solution: *b"LVBS",
    signing_cert: &[],
    debug: true,
};

pub fn roots() -> IoResult<SoftwareRoots> {
    #[cfg(target_os = "linux")]
    let root = Some(boot_id_root(&std::fs::read(
        "/proc/sys/kernel/random/boot_id",
    )?)?);
    #[cfg(not(target_os = "linux"))]
    let root = None;
    Ok(SoftwareRoots::new(root, root))
}

/// HMAC zero-pads short keys, so padding to 32 bytes preserves existing derived keys.
#[cfg(target_os = "linux")]
fn boot_id_root(boot_id: &[u8]) -> IoResult<[u8; 32]> {
    use std::io::{Error as IoError, ErrorKind};

    let invalid = || IoError::new(ErrorKind::InvalidData, "malformed boot ID");
    let digits: Vec<u8> = boot_id
        .trim_ascii()
        .iter()
        .copied()
        .filter(|&byte| byte != b'-')
        .collect();
    if digits.len() != 32 {
        return Err(invalid());
    }
    let mut root = [0; 32];
    for (byte, pair) in root.iter_mut().zip(digits.chunks(2)) {
        let pair = std::str::from_utf8(pair).map_err(|_| invalid())?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| invalid())?;
    }
    Ok(root)
}

#[cfg(target_os = "linux")]
#[test]
fn boot_id_root_zero_pads_the_binary_id() {
    let root = boot_id_root(b"00112233-4455-6677-8899-aabbccddeeff\n").unwrap();
    assert_eq!(
        root[..16],
        0x00112233445566778899aabbccddeeff_u128.to_be_bytes()
    );
    assert_eq!(root[16..], [0; 16]);
}
