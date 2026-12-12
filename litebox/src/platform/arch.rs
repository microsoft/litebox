// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Architecture-specific platform interfaces.

use thiserror::Error;

/// A provider of architecture-specific functionality.
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
pub trait ArchSpecificProvider {
    /// Get the architecture-specific `reg`, for the current guest context.
    ///
    /// Broadly speaking, the platform may use some architecture-specific registers for its own
    /// purposes, and the guest may not be able to directly access or work with them. This function
    /// (along with [`Self::set_arch_specific_register`]) provides the special handling for such
    /// registers. This allows the shim, on behalf of the guest, consistently handle such registers
    /// without needing to worry about platform-specifics.
    fn get_arch_specific_register(
        &self,
        reg: &ArchSpecificRegister,
    ) -> Result<usize, ArchSpecificError>;

    /// Set the architecture-specific `reg` to `val`, for the current guest context.
    ///
    /// See [`Self::get_arch_specific_register`] for details.
    fn set_arch_specific_register(
        &self,
        reg: &ArchSpecificRegister,
        val: usize,
    ) -> Result<(), ArchSpecificError>;

    /// AArch64 CPU features that guests may use: only those the host supports and whose
    /// architectural state (registers, PSTATE bits, and PAC keys) the platform preserves across
    /// syscalls, exceptions and signals, interrupts, and native fork. Shims must drop features
    /// their own mechanisms do not preserve (e.g., pointer authentication under copy-based fork).
    #[cfg(target_arch = "aarch64")]
    fn get_guest_cpu_features(&self) -> crate::arch::aarch64::CpuFeatures {
        crate::arch::aarch64::CpuFeatures::empty()
    }

    /// RISC-V extensions beyond RV64I that guests may use: only those the host supports and whose
    /// architectural state (such as the F and D registers and `fcsr`) the platform preserves
    /// across syscalls, exceptions and signals, interrupts, and native fork.
    #[cfg(target_arch = "riscv64")]
    fn get_guest_cpu_features(&self) -> crate::arch::riscv64::CpuFeatures {
        crate::arch::riscv64::CpuFeatures::empty()
    }
}

/// Architecture-specific registers.
///
/// Implementations of [`ArchSpecificProvider`] can choose to support any subset of these registers,
/// and are not required to support any of them, although this may (unsurprisingly) lead to reduced
/// functionality of certain shims.
#[cfg(target_arch = "x86_64")]
#[non_exhaustive]
pub enum ArchSpecificRegister {
    FsBase,
    GsBase,
}

/// Architecture-specific registers for AArch64.
#[cfg(target_arch = "aarch64")]
#[non_exhaustive]
pub enum ArchSpecificRegister {
    TpidrEl0,
    /// The read-only thread pointer register; Darwin keeps the thread's TSD
    /// base here.
    TpidrroEl0,
}

/// Guest-visible RISC-V register values, independent of how the platform stores them.
#[cfg(target_arch = "riscv64")]
#[non_exhaustive]
pub enum ArchSpecificRegister {
    /// Global pointer (x3), not the runner's per-thread anchor.
    Gp,
    /// Thread pointer (x4).
    Tp,
}

/// Errors that can be produced by a [`ArchSpecificProvider`] operation.
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum ArchSpecificError {
    #[error("register is (currently) not supported on the platform")]
    RegisterUnsupported,
    #[error("register is reserved by the platform and access is not allowed")]
    RegisterReserved,
    #[error("register value is outside the permitted range")]
    RegisterUnpermittedValue,
}
