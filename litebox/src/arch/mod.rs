// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Architecture-specific helpers independent of host operating systems and guest ABIs.

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "riscv64")]
pub mod riscv64;
#[cfg(target_arch = "x86_64")]
pub mod x86_64;

/// The target architecture's CPU features, for interfaces shared across architectures.
#[cfg(target_arch = "aarch64")]
pub type CpuFeatures = aarch64::CpuFeatures;
/// The target architecture's CPU features, for interfaces shared across architectures.
#[cfg(target_arch = "riscv64")]
pub type CpuFeatures = riscv64::CpuFeatures;
