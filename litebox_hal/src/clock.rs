// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The CPU's clock: a free-running counter ([`now`], in ticks) and its
//! frequency ([`Clock`]). On x86-64, the counter is the TSC, which ring 3
//! reads too: the kernel clock of `litebox_common_vm_abi` is [`Clock::nanos`],
//! with `StartupInfo::clock_khz` being [`Clock::khz`]. Its frequency comes
//! from the most authoritative source the machine has: Hyper-V's frequency
//! MSR (preferred over CPUID, as in Linux) or its reference counter (which
//! Linux doesn't calibrate against, but VTL1 may have no PIT or HPET); else
//! CPUID, the hypervisor's timing leaf, or else calibration against the
//! legacy PIT (which, e.g., Firecracker and Cloud Hypervisor lack).
//!
//! The frequency is measured once, at boot. Under Hyper-V, as in Linux, the
//! TSC is made invariant where Hyper-V offers it, so that it survives live
//! migration. TODO: without that, use the reference TSC page, as Linux does
//! (the legacy LVBS runner read the reference counter on every reading).

use core::arch::x86_64::__cpuid_count as cpuid;

const PIT_HZ: u64 = 1_193_182;
const CALIBRATION_MS: u64 = 50;
const CALIBRATION_TIMEOUT_CYCLES: u64 = 1 << 36;

/// Frequencies outside this range are not believed.
const PLAUSIBLE_KHZ: core::ops::RangeInclusive<u64> = 100_000..=100_000_000;

/// The counter: the TSC, as ring 3 reads it (see the module docs). Never
/// decreases, given a constant rate and, with several CPUs, synchronized
/// TSCs: an assumption, not checked (VMMs such as QEMU and KVM normally
/// keep them so, but need not).
pub fn now() -> u64 {
    // Safety: RDTSC has no side effects.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// The counter's frequency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    khz: u64,
}

impl Clock {
    /// Finds the frequency (logged, with its source). Call once, at boot;
    /// calibration takes a while.
    ///
    /// # Panics
    ///
    /// If no source works.
    pub fn measure() -> Self {
        Self::measure_with(true)
    }

    /// As [`Self::measure`], never calibrating against the PIT (e.g., VTL1
    /// may have none).
    ///
    /// # Panics
    ///
    /// If no other source works.
    pub fn measure_without_pit() -> Self {
        Self::measure_with(false)
    }

    fn measure_with(pit: bool) -> Self {
        let (khz, source) = tsc_khz(pit);
        litebox_util_log::info!(mhz:% = khz / 1000, source:? = source; "clock frequency");
        Self { khz }
    }

    /// Ticks per millisecond: the TSC frequency in kHz, as ring 3 gets it.
    pub fn khz(self) -> u64 {
        self.khz
    }

    /// [`now`] in nanoseconds.
    pub fn nanos(self) -> u64 {
        self.nanos_at(now())
    }

    /// Tick `ticks` (a [`now`] value) in nanoseconds, as [`Self::nanos`].
    pub fn nanos_at(self, ticks: u64) -> u64 {
        u64::try_from(u128::from(ticks) * 1_000_000 / u128::from(self.khz)).unwrap_or(u64::MAX)
    }

    /// The first tick [`now`] reaches where [`Self::nanos`] is at least
    /// `nanos`, e.g., to program a timer for a deadline in nanoseconds.
    pub fn ticks_at(self, nanos: u64) -> u64 {
        let ticks = (u128::from(nanos) * u128::from(self.khz)).div_ceil(1_000_000);
        u64::try_from(ticks).unwrap_or(u64::MAX)
    }
}

/// Where [`tsc_khz`] got the frequency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TscSource {
    /// CPUID leaf 0x15: the core crystal and its ratio (Intel).
    Cpuid,
    /// The hypervisor's timing leaf 0x40000010 (KVM via QEMU, VMware).
    Hypervisor,
    /// Hyper-V's `HV_X64_MSR_TSC_FREQUENCY`.
    HyperV,
    /// Calibration against Hyper-V's partition reference counter.
    HyperVReference,
    /// Calibration against the PIT.
    Pit,
}

/// # Panics
///
/// Without `pit`, if nothing else works.
fn tsc_khz(pit: bool) -> (u64, TscSource) {
    let hyperv = match hyperv_khz() {
        HyperV::Found(khz, source) => return (khz, source),
        HyperV::Unusable(why) => Some(why),
        HyperV::Absent => None,
    };
    if let Some(khz) = cpuid_khz().filter(|khz| PLAUSIBLE_KHZ.contains(khz)) {
        return (khz, TscSource::Cpuid);
    }
    if let Some(khz) = hypervisor_khz().filter(|khz| PLAUSIBLE_KHZ.contains(khz)) {
        return (khz, TscSource::Hypervisor);
    }
    if let Some(why) = hyperv {
        assert!(pit, "Hyper-V: {why}, and no PIT to calibrate against");
        litebox_util_log::warn!(why:% = why; "Hyper-V's timing unusable: calibrating against the PIT");
    }
    assert!(
        pit,
        "no TSC frequency source, and no PIT to calibrate against"
    );
    (calibrate_tsc_khz(), TscSource::Pit)
}

enum HyperV {
    Absent,
    Found(u64, TscSource),
    Unusable(&'static str),
}

fn cpuid_khz() -> Option<u64> {
    if cpuid(0, 0).eax < 0x15 {
        return None;
    }
    let leaf = cpuid(0x15, 0);
    let (denominator, numerator, crystal_hz) = (leaf.eax, leaf.ebx, leaf.ecx);
    (denominator != 0 && numerator != 0 && crystal_hz != 0)
        .then(|| u64::from(crystal_hz) * u64::from(numerator) / u64::from(denominator) / 1000)
}

fn hypervisor_khz() -> Option<u64> {
    const KVM: [u32; 3] = [0x4b4d_564b, 0x564b_4d56, 0x0000_004d]; // "KVMKVMKVM\0\0\0"
    const VMWARE: [u32; 3] = [0x6177_4d56, 0x4d56_6572, 0x6572_6177]; // "VMwareVMware"
    if cpuid(1, 0).ecx & (1 << 31) == 0 {
        return None;
    }
    let leaf = cpuid(0x4000_0000, 0);
    let signature = [leaf.ebx, leaf.ecx, leaf.edx];
    if signature != KVM && signature != VMWARE || leaf.eax < 0x4000_0010 {
        return None;
    }
    Some(u64::from(cpuid(0x4000_0010, 0).eax))
}

/// Makes the TSC invariant if Hyper-V offers it, as Linux does
/// (`ms_hyperv_init_platform`), and takes the frequency from Hyper-V
/// (`hv_get_tsc_khz`), else from its reference counter.
fn hyperv_khz() -> HyperV {
    const CALIBRATION_ATTEMPTS: u32 = 3;
    const VENDOR: u32 = 0x4000_0000;
    const INTERFACE: u32 = 0x4000_0001;
    const HV_1: u32 = 0x3123_7648; // "Hv#1"
    const FEATURES: u32 = 0x4000_0003;
    const TIME_REF_COUNT_AVAILABLE: u32 = 1 << 1;
    const ACCESS_FREQUENCY_MSRS: u32 = 1 << 11;
    const ACCESS_TSC_INVARIANT: u32 = 1 << 15;
    const FREQUENCY_MSRS_AVAILABLE: u32 = 1 << 8;
    const HV_X64_MSR_TSC_FREQUENCY: u32 = 0x4000_0022;
    const HV_X64_MSR_TSC_INVARIANT_CONTROL: u32 = 0x4000_0118;
    const HV_EXPOSE_INVARIANT_TSC: u64 = 1 << 0;
    if cpuid(1, 0).ecx & (1 << 31) == 0 || cpuid(VENDOR, 0).eax < FEATURES {
        return HyperV::Absent;
    }
    if cpuid(INTERFACE, 0).eax != HV_1 {
        return HyperV::Absent;
    }
    let features = cpuid(FEATURES, 0);
    if features.eax & ACCESS_TSC_INVARIANT != 0 {
        let control = x86_64::registers::model_specific::Msr::new(HV_X64_MSR_TSC_INVARIANT_CONTROL);
        // Safety: Hyper-V offers the MSR; bit 0 only exposes the invariant
        // TSC Hyper-V provides, and its CPUID bit.
        unsafe {
            let mut control = control;
            let value = control.read();
            if value & HV_EXPOSE_INVARIANT_TSC == 0 {
                control.write(value | HV_EXPOSE_INVARIANT_TSC);
            }
        }
        litebox_util_log::info!("Hyper-V: invariant TSC");
    } else {
        litebox_util_log::warn!(
            "Hyper-V: no invariant TSC; time may drift across a live migration (TODO: reference TSC page)"
        );
    }
    if features.eax & ACCESS_FREQUENCY_MSRS != 0 && features.edx & FREQUENCY_MSRS_AVAILABLE != 0 {
        // Safety: Hyper-V has the MSR, and lets the partition read it;
        // reading has no side effects.
        let hz =
            unsafe { x86_64::registers::model_specific::Msr::new(HV_X64_MSR_TSC_FREQUENCY).read() };
        let khz = hz / 1000;
        if PLAUSIBLE_KHZ.contains(&khz) {
            return HyperV::Found(khz, TscSource::HyperV);
        }
    }
    if features.eax & TIME_REF_COUNT_AVAILABLE == 0 {
        return HyperV::Unusable("no usable TSC frequency, and no reference counter");
    }
    for _ in 0..CALIBRATION_ATTEMPTS {
        let khz = calibrate_against_reference_counter();
        if PLAUSIBLE_KHZ.contains(&khz) {
            return HyperV::Found(khz, TscSource::HyperVReference);
        }
    }
    HyperV::Unusable("no plausible TSC frequency against the reference counter")
}

/// The caller checked that the partition has the reference counter.
fn calibrate_against_reference_counter() -> u64 {
    const HV_X64_MSR_TIME_REF_COUNT: u32 = 0x4000_0020;
    calibrate_against(
        || {
            // Safety: the partition has the MSR; reading has no side effects.
            unsafe { x86_64::registers::model_specific::Msr::new(HV_X64_MSR_TIME_REF_COUNT).read() }
        },
        now,
    )
}

/// Linux's `SMI_TRESHOLD` (sic) and `MAX_RETRIES` for `tsc_read_refs`.
const SAMPLE_WINDOW_CYCLES: u64 = 50_000;
const SAMPLE_ATTEMPTS: u32 = 5;

/// The TSC frequency in kHz over 10 ms of `reference`, a counter in 100 ns
/// units; 0 on failure, for the caller to retry. Each reading is paired with
/// the TSC's (see [`sample`]): a VP descheduled between the two would
/// otherwise skew the result.
fn calibrate_against(mut reference: impl FnMut() -> u64, mut tsc: impl FnMut() -> u64) -> u64 {
    const UNITS_PER_MS: u64 = 10_000;
    const CALIBRATION_UNITS: u64 = 10 * UNITS_PER_MS;
    let Some((start_ref, start)) = sample(&mut reference, &mut tsc) else {
        return 0;
    };
    loop {
        // A TSC that goes back gives an implausible frequency, or a time-out.
        if let Some((reference, ticks)) = sample(&mut reference, &mut tsc) {
            let elapsed = reference.wrapping_sub(start_ref);
            let ticks = ticks.wrapping_sub(start);
            if elapsed >= CALIBRATION_UNITS {
                let khz = u128::from(ticks) * u128::from(UNITS_PER_MS) / u128::from(elapsed);
                return u64::try_from(khz).unwrap_or(u64::MAX);
            }
        }
        if tsc().wrapping_sub(start) >= CALIBRATION_TIMEOUT_CYCLES {
            return 0;
        }
        core::hint::spin_loop();
    }
}

/// A reading of `reference` with the TSC at its time, as Linux's
/// `tsc_read_refs`: bracketed by two TSC readings close enough together.
fn sample(
    reference: &mut impl FnMut() -> u64,
    tsc: &mut impl FnMut() -> u64,
) -> Option<(u64, u64)> {
    for _ in 0..SAMPLE_ATTEMPTS {
        let before = tsc();
        let value = reference();
        let window = tsc().wrapping_sub(before);
        if window <= SAMPLE_WINDOW_CYCLES {
            return Some((value, before.wrapping_add(window / 2)));
        }
    }
    None
}

/// Uses PIT channel 2 exclusively for ~50 ms.
fn calibrate_tsc_khz() -> u64 {
    use x86_64::instructions::port::Port;

    const PORT_B: u16 = 0x61; // gate: bit 0, speaker: bit 1, OUT2: bit 5
    const PIT_CMD: u16 = 0x43;
    const PIT_CH2: u16 = 0x42;
    let latch = u16::try_from(PIT_HZ * CALIBRATION_MS / 1000).expect("PIT latch fits in 16 bits");

    // Safety: during boot, nothing else uses PIT channel 2 or port B.
    unsafe {
        let mut port_b = Port::<u8>::new(PORT_B);
        let v = port_b.read();
        port_b.write((v & !0x02) | 0x01);
        Port::<u8>::new(PIT_CMD).write(0xb0); // channel 2, lobyte/hibyte, mode 0
        let mut ch2 = Port::<u8>::new(PIT_CH2);
        let [lo, hi] = latch.to_le_bytes();
        ch2.write(lo);
        ch2.write(hi);

        // Mode 0 starts counting on the PIT clock after the MSB write.
        let start = now();
        let mut end = start;
        while port_b.read() & 0x20 == 0 {
            end = now();
            assert!(
                end - start < CALIBRATION_TIMEOUT_CYCLES,
                "TSC calibration: the legacy PIT (channel 2) never signalled"
            );
        }
        // Bits 4-7 are read-only.
        port_b.write(v & 0x0f);
        let khz = (end - start) / CALIBRATION_MS;
        assert!(khz != 0, "TSC calibration measured a zero frequency");
        khz
    }
}

#[cfg(test)]
mod tests {
    use super::calibrate_against;
    use core::cell::Cell;

    /// A 2 GHz TSC and a reference counter over simulated time (ns), each
    /// reading taking 50 ns; `delay` stalls after the `n`th reference
    /// reading.
    fn calibrate_2ghz(delay: Option<(u32, u64)>) -> u64 {
        let ns = Cell::new(1_000_000_u64);
        let readings = Cell::new(0_u32);
        calibrate_against(
            || {
                ns.set(ns.get() + 50);
                let value = ns.get() / 100;
                if let Some((n, by)) = delay
                    && readings.get() == n
                {
                    ns.set(ns.get() + by);
                }
                readings.set(readings.get() + 1);
                value
            },
            || {
                ns.set(ns.get() + 50);
                ns.get() * 2
            },
        )
    }

    #[test]
    fn calibration_measures_the_tsc() {
        let khz = calibrate_2ghz(None);
        assert!(khz.abs_diff(2_000_000) < 2_000, "{khz} kHz");
    }

    #[test]
    fn a_delay_between_paired_readings_skews_nothing() {
        // Unpaired, the first reading would be 5 ms early.
        let khz = calibrate_2ghz(Some((0, 5_000_000)));
        assert!(khz.abs_diff(2_000_000) < 2_000, "{khz} kHz");
    }

    #[test]
    fn readings_never_paired_give_up() {
        let ns = Cell::new(0_u64);
        let khz = calibrate_against(
            || {
                ns.set(ns.get() + 1_000_000);
                ns.get() / 100
            },
            || ns.get() * 2,
        );
        assert_eq!(khz, 0);
    }
}
