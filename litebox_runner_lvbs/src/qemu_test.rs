// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! QEMU test build (feature `qemu-test`, never in production): under QEMU/KVM,
//! with KVM's Hyper-V enlightenments (hypercalls, VP index, VP assist page,
//! TSC frequency, TLB flushes) but no VSM, booted by a stand-in VTL0 loader
//! (`dev_tools/lvbs_fake_vtl0`). VSM's setup is skipped (see `vtl`), and, in
//! place of returning to VTL0, this stand-in for VTL0 makes VTL calls through
//! the same dispatcher, with their parameters in VTL0's memory (guest RAM
//! outside VTL1's, foreign to the kernel, as on Hyper-V), and checks their
//! results: the platform root key, the identity signing key, the log's ring
//! buffer, text patches, the end of VTL0's boot, Hyper-V's flush hypercalls,
//! and OP-TEE (`litebox_optee_test_client`), with the payload's TAs and
//! scenario. Then it powers off, with success.
//!
//! The loader leaves a [`Handoff`] at [`HANDOFF`]: the payload (a tar of
//! `tas/<name>.elf` and, optionally, `cmds.json`), and scratch memory of
//! VTL0's for the calls' parameters.

use crate::optee::Vtl0;
use crate::{vsm, vtl};
use alloc::vec;
use alloc::vec::Vec;
use litebox_common_linux::errno::Errno;
use litebox_common_lvbs::{NUM_VTLCALL_PARAMS, VsmFunction};
use litebox_hal::hyperv::VpSet;
use litebox_optee_test_client::driver::{Driver, Transport};
use litebox_platform_vm_kernel::VmKernel;
use p384::pkcs8::DecodePublicKey as _;
use zerocopy::{FromBytes, FromZeros as _, Immutable, IntoBytes, KnownLayout};

/// Where the loader leaves its [`Handoff`], in VTL0's memory.
const HANDOFF: u64 = 0x9000;
const HANDOFF_MAGIC: u64 = u64::from_le_bytes(*b"LBXVTL0T");

const PAGE: u64 = 4096;
/// Scratch memory for the VTL calls, then the OP-TEE driver's, from its
/// start.
const CALLS_PAGES: u64 = 16;

/// ECDSA P-384, P-256 (unsupported), and an invalid key algorithm.
const KEY_ALG_P384: u64 = 0x0202;
const KEY_ALG_P256: u64 = 0x0201;
const KEY_ALG_INVALID: u64 = 0x0200;

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
struct Handoff {
    magic: u64,
    payload: u64,
    payload_len: u64,
    scratch: u64,
    scratch_len: u64,
}

/// Runs the checks (see the module docs), then powers off.
///
/// # Panics
///
/// On a failed check.
pub(crate) fn run(platform: &'static VmKernel) -> ! {
    litebox_util_log::info!("QEMU test: VTL0's stand-in runs");
    // VTL0 entered with PGE set; VTL1 has no global pages.
    assert!(
        !x86_64::registers::control::Cr4::read()
            .contains(x86_64::registers::control::Cr4Flags::PAGE_GLOBAL),
        "CR4.PGE is set in VTL1"
    );
    let mut handoff = Handoff::new_zeroed();
    platform
        .read_foreign(HANDOFF, handoff.as_mut_bytes())
        .expect("the loader's handoff");
    assert_eq!(handoff.magic, HANDOFF_MAGIC, "the loader's handoff");
    let vtl0 = Calls {
        platform,
        scratch: handoff.scratch,
    };
    hypercalls();
    vtl0.root_key_and_identity_key();
    vtl0.ring_buffer();
    vtl0.patch_text();
    optee(platform, &handoff);
    vtl0.end_of_boot();
    assert_eq!(
        vtl0.call(u64::from(u32::MAX), [0; 3]),
        err(Errno::EINVAL),
        "an unknown VTL call"
    );
    litebox_hal::serial_println!("[litebox] ALL TESTS PASSED");
    litebox_hal::power::exit(true)
}

/// KVM's flush hypercalls take the VP sets and GVA lists as Hyper-V's do.
fn hypercalls() {
    let mut vps = VpSet::default();
    vps.insert(litebox_hal::hyperv::vp_index());
    vtl::with_hypercalls(|hypercalls| {
        hypercalls.flush_all(&vps).expect("a flush of everything");
        let text = (run as *const () as u64) & !(PAGE - 1);
        hypercalls
            .flush_pages(&vps, text, 1)
            .expect("a flush of a page");
        hypercalls
            .flush_pages(&vps, text, 5000)
            .expect("a flush of pages past one range");
    });
    litebox_util_log::info!("QEMU test: flush hypercalls");
}

/// VTL0's VTL calls, its parameters in its scratch memory.
struct Calls {
    platform: &'static VmKernel,
    scratch: u64,
}

impl Calls {
    /// VTL call `function`, as VTL0 makes it: its result.
    fn call(&self, function: u64, params: [u64; NUM_VTLCALL_PARAMS - 1]) -> i64 {
        vsm::dispatch(self.platform, [function, params[0], params[1], params[2]])
    }

    fn vsm(&self, function: VsmFunction, params: [u64; NUM_VTLCALL_PARAMS - 1]) -> i64 {
        self.call(function as u64, params)
    }

    /// Page `n` of the calls' scratch memory.
    fn page(&self, n: u64) -> u64 {
        assert!(n < CALLS_PAGES);
        self.scratch + n * PAGE
    }

    fn write(&self, pa: u64, data: &[u8]) {
        self.platform
            .write_foreign(pa, data)
            .expect("VTL0's memory");
    }

    fn read(&self, pa: u64, len: usize) -> Vec<u8> {
        let mut bytes = vec![0; len];
        self.platform
            .read_foreign(pa, &mut bytes)
            .expect("VTL0's memory");
        bytes
    }

    fn root_key_and_identity_key(&self) {
        let public_key = self.page(1);
        let idk = |key_alg| {
            self.vsm(
                VsmFunction::GenerateIdentitySigningKey,
                [public_key, key_alg, 0],
            )
        };
        assert_eq!(idk(KEY_ALG_P384), err(Errno::ENOKEY), "no root key yet");
        let key = self.page(0);
        self.write(key, &[0x5a; litebox_common_lvbs::PRK_LEN]);
        assert_eq!(self.vsm(VsmFunction::SetPlatformRootKey, [key, 0, 0]), 0);
        assert_eq!(idk(KEY_ALG_P256), err(Errno::EOPNOTSUPP), "P-256");
        assert_eq!(idk(KEY_ALG_INVALID), err(Errno::EINVAL), "no curve");
        assert_eq!(idk(KEY_ALG_P384), 0, "P-384");
        let first = self.read(
            public_key,
            litebox_service_optee::idk::IDENTITY_SIGNING_PUBLIC_KEY_LEN,
        );
        p384::PublicKey::from_public_key_der(&first).expect("a P-384 DER public key");
        // The same key, until VTL1 reboots.
        self.write(
            public_key,
            &[0; litebox_service_optee::idk::IDENTITY_SIGNING_PUBLIC_KEY_LEN],
        );
        assert_eq!(idk(KEY_ALG_P384), 0);
        assert_eq!(
            self.read(public_key, first.len()),
            first,
            "the same public key"
        );
        litebox_util_log::info!("QEMU test: platform root key, identity signing key");
    }

    fn ring_buffer(&self) {
        let ring = self.page(2);
        assert_eq!(
            self.vsm(VsmFunction::AllocateRingbufferMemory, [ring, PAGE, 0]),
            0
        );
        let marker = "QEMU test: the ring buffer holds this";
        litebox_util_log::info!("{marker}");
        let text = self.read(ring, 4096);
        assert!(
            text.windows(marker.len()).any(|w| w == marker.as_bytes()),
            "the log reaches the ring buffer"
        );
    }

    fn patch_text(&self) {
        // Across a page: the first 2 bytes at the end of one page, the rest at
        // the start of the next.
        let (first, second) = (self.page(4), self.page(6));
        let target = first + PAGE - 2;
        self.write(target, &[0xcc; 2]);
        self.write(second, &[0xcc; 3]);
        let code = [0x0f, 0x1f, 0x44, 0x00, 0x00];
        let mut patch = Vec::new();
        patch.extend_from_slice(&target.to_le_bytes());
        patch.extend_from_slice(&second.to_le_bytes());
        patch.push(u8::try_from(code.len()).unwrap());
        patch.extend_from_slice(&code);
        patch.extend_from_slice(&[0; 2]);
        let at = self.page(3);
        self.write(at, &patch);
        assert_eq!(self.vsm(VsmFunction::PatchText, [at, 0, 0]), 0);
        assert_eq!(self.read(target, 2), code[..2]);
        assert_eq!(self.read(second, 3), code[2..]);
        // VTL1's own memory is not VTL0's to patch.
        let vtl1 = litebox_bootloader::vtl1::get().memory.start + 0x20_0000;
        patch[..8].copy_from_slice(&vtl1.to_le_bytes());
        patch[8..16].copy_from_slice(&0u64.to_le_bytes());
        patch[16] = 1;
        self.write(at, &patch);
        assert_eq!(
            self.vsm(VsmFunction::PatchText, [at, 0, 0]),
            err(Errno::EFAULT)
        );
        litebox_util_log::info!("QEMU test: text patches");
    }

    fn end_of_boot(&self) {
        assert_eq!(self.vsm(VsmFunction::SignalEndOfBoot, [0; 3]), 0);
        let key = self.page(0);
        assert_eq!(
            self.vsm(VsmFunction::SetPlatformRootKey, [key, 0, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(
            self.vsm(
                VsmFunction::AllocateRingbufferMemory,
                [self.page(2), PAGE, 0]
            ),
            err(Errno::EPERM)
        );
        litebox_util_log::info!("QEMU test: end of VTL0's boot");
    }
}

fn err(errno: Errno) -> i64 {
    i64::from(errno.as_neg())
}

/// OP-TEE's SMCs, as `OpteeMessage` VTL calls.
struct VtlCalls(&'static VmKernel);

impl Transport for VtlCalls {
    fn smc(&mut self, args: u64) {
        let result = vsm::dispatch(
            self.0,
            [VsmFunction::OpteeMessage as u64, args / PAGE, 0, 0],
        );
        assert_eq!(result, 0, "OpteeMessage");
    }

    fn instance_count(&self) -> usize {
        vsm::optee_instance_count()
    }
}

/// The payload's scenario, with its TAs, through VTL calls.
fn optee(platform: &'static VmKernel, handoff: &Handoff) {
    let mut payload = vec![0; usize::try_from(handoff.payload_len).unwrap()];
    platform
        .read_foreign(handoff.payload, &mut payload)
        .expect("the payload");
    let payload: &'static [u8] = payload.leak();
    let mut tas = Vec::new();
    let mut cmds = None;
    for entry in litebox_broker_core::fs::tar_ro::archive_entries(payload) {
        let (entry, content) = entry.expect("the payload is a tar");
        let Ok(name) = core::str::from_utf8(&entry.path) else {
            continue;
        };
        let name: &'static str = alloc::boxed::Box::leak(name.trim_start_matches("./").into());
        let data = &payload[content];
        if name == "cmds.json" {
            cmds = Some(data);
        } else if let Some(ta) = name
            .strip_prefix("tas/")
            .and_then(|name| name.strip_suffix(".elf"))
        {
            tas.push((ta, data));
        }
    }
    assert!(!tas.is_empty(), "the payload has no tas/<name>.elf");
    let scratch = handoff.scratch + CALLS_PAGES * PAGE..handoff.scratch + handoff.scratch_len;
    let mut driver = Driver::new(
        Vtl0(platform),
        VtlCalls(platform),
        scratch,
        tas.iter().map(|&(_, image)| image),
    );
    litebox_optee_test_client::script::run(&mut driver, &tas, cmds);
    litebox_util_log::info!("QEMU test: OP-TEE");
}
