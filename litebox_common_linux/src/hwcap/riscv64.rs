// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Linux RV64 `AT_HWCAP` encoding of [`CpuFeatures`].

use litebox::arch::riscv64::CpuFeatures;

/// Bit position of the single-letter extension `letter`, as in Linux uapi
/// `arch/riscv/include/uapi/asm/hwcap.h` (`COMPAT_HWCAP_ISA_*`).
const fn isa_bit(letter: u8) -> u64 {
    1 << (letter - b'a')
}

/// The RV64I base ISA, which every guest has.
const HWCAP_ISA_I: u64 = isa_bit(b'i');

const FEATURE_HWCAPS: &[(CpuFeatures, u64)] = &[
    (CpuFeatures::M, isa_bit(b'm')),
    (CpuFeatures::A, isa_bit(b'a')),
    (CpuFeatures::F, isa_bit(b'f')),
    (CpuFeatures::D, isa_bit(b'd')),
    (CpuFeatures::C, isa_bit(b'c')),
];

/// Linux `AT_HWCAP` auxiliary vector value. RV64 Linux has no `AT_HWCAP2`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxHwcaps {
    pub hwcap: u64,
}

impl LinuxHwcaps {
    /// Encodes RV64I plus `features`.
    #[must_use]
    pub fn from_cpu_features(features: CpuFeatures) -> Self {
        let hwcap = FEATURE_HWCAPS
            .iter()
            .filter(|&&(feature, _)| features.contains(feature))
            .fold(HWCAP_ISA_I, |hwcap, &(_, bit)| hwcap | bit);
        Self { hwcap }
    }

    /// Drops bits that encode no [`CpuFeatures`] flag, such as I and V.
    #[must_use]
    pub fn to_cpu_features(self) -> CpuFeatures {
        FEATURE_HWCAPS
            .iter()
            .filter(|&&(_, bit)| self.hwcap & bit != 0)
            .map(|&(feature, _)| feature)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::LinuxHwcaps;
    use litebox::arch::riscv64::CpuFeatures;

    #[test]
    fn feature_hwcaps_match_linux_uapi() {
        // Literal bit positions from Linux uapi `hwcap.h`: I = 8, M = 12, A = 0, F = 5, D = 3,
        // C = 2 and V = 21, independent of the table above.
        let imafdc = 1 << 8 | 1 << 12 | 1 << 0 | 1 << 5 | 1 << 3 | 1 << 2;
        assert_eq!(
            LinuxHwcaps::from_cpu_features(CpuFeatures::all()).hwcap,
            imafdc
        );
        assert_eq!(
            LinuxHwcaps::from_cpu_features(CpuFeatures::M).hwcap,
            1 << 8 | 1 << 12
        );
        assert_eq!(
            LinuxHwcaps {
                hwcap: imafdc | 1 << 21
            }
            .to_cpu_features(),
            CpuFeatures::all()
        );
    }
}
