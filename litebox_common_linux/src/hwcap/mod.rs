// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Linux `AT_HWCAP` encodings of LiteBox CPU features.

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "riscv64")]
pub mod riscv64;
