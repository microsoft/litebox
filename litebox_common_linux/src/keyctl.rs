// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Linux key management ABI (`linux/keyctl.h`).

use int_enum::IntEnum;

pub const KEY_SPEC_THREAD_KEYRING: i32 = -1;
pub const KEY_SPEC_PROCESS_KEYRING: i32 = -2;
pub const KEY_SPEC_SESSION_KEYRING: i32 = -3;
pub const KEY_SPEC_USER_KEYRING: i32 = -4;
pub const KEY_SPEC_USER_SESSION_KEYRING: i32 = -5;

/// Supported `keyctl` operations (`KEYCTL_*`).
#[non_exhaustive]
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, IntEnum)]
pub enum KeyctlOperation {
    GetKeyringId = 0,
    JoinSessionKeyring = 1,
    Describe = 6,
    Clear = 7,
    Link = 8,
    Unlink = 9,
    Search = 10,
    Read = 11,
}
