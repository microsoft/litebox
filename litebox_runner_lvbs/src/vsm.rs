// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The VTL calls: VSM functions, by their IDs (`litebox_common_lvbs`), each
//! returning 0 or a negative errno (VTL0's ABI, as the legacy LVBS runner's).
//!
//! VTL0's Linux makes these as it boots (e.g., to bring up the other CPUs'
//! VTL1, [`boot_aps`]), and so must get their results. Not yet served:
//!
//! - HEKI's (VTL0 kernel protections): each succeeds without protecting
//!   anything, but text patches, which VTL1 applies unvalidated (see
//!   [`patch_text`]), as VTL0 may count on them.
//! - The OP-TEE messages and the identity signing key: unsupported.
//!
//! Their parameters are VTL0's, untrusted, and VTL0's memory foreign to the
//! kernel (see `litebox_platform_vm_kernel::foreign`): copied in once, and
//! validated as copied.

use crate::layout::{PAGE_BYTES, PAGE_SIZE};
use crate::vtl;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use litebox_common_linux::errno::Errno;
use litebox_common_lvbs::{HekiPatch, MAX_CORES, NUM_VTLCALL_PARAMS, PRK_LEN, VsmFunction};
use litebox_platform_vm_kernel::VmKernel;
use zerocopy::FromBytes;

/// What the VTL calls changed.
struct State {
    /// VTL0 signalled the end of its boot: it is no longer trusted.
    end_of_boot: AtomicBool,
    /// The platform root key is set (once: later keys are ignored).
    root_key_set: AtomicBool,
    /// Bit `i`: VP `i` has VTL1.
    vtl1_vps: [AtomicU64; MAX_CORES.div_ceil(64)],
}

static STATE: State = State {
    end_of_boot: AtomicBool::new(false),
    root_key_set: AtomicBool::new(false),
    vtl1_vps: [const { AtomicU64::new(0) }; MAX_CORES.div_ceil(64)],
};

/// Serves the VTL call `params` (its function ID, then its parameters): 0,
/// or a negative errno.
pub(crate) fn dispatch(platform: &'static VmKernel, params: [u64; NUM_VTLCALL_PARAMS]) -> i64 {
    let Some(function) = u32::try_from(params[0])
        .ok()
        .and_then(|id| VsmFunction::try_from(id).ok())
    else {
        litebox_util_log::warn!(function:% = format_args!("{:#x}", params[0]); "unknown VTL call");
        return i64::from(Errno::EINVAL.as_neg());
    };
    litebox_util_log::debug!(
        function:? = function,
        params:? = &params[1..];
        "VTL call"
    );
    let result = match function {
        VsmFunction::BootAPs => boot_aps(platform, params[1]),
        VsmFunction::SignalEndOfBoot => {
            STATE.end_of_boot.store(true, Ordering::SeqCst);
            litebox_util_log::info!("VTL0's boot ended: it is no longer trusted");
            Ok(())
        }
        VsmFunction::SetPlatformRootKey => set_platform_root_key(platform, params[1]),
        VsmFunction::AllocateRingbufferMemory => before_end_of_boot(),
        VsmFunction::PatchText => patch_text(platform, params[1], params[2]),
        // VTL1 comes up on the other CPUs only once they boot (`boot_aps`).
        VsmFunction::EnableAPsVtl
        // HEKI's, not served yet (see the module docs).
        | VsmFunction::LockRegs
        | VsmFunction::ProtectMemory
        | VsmFunction::LoadKData
        | VsmFunction::ValidateModule
        | VsmFunction::FreeModuleInit
        | VsmFunction::UnloadModule
        | VsmFunction::CopySecondaryKey
        | VsmFunction::KexecValidate => Ok(()),
        VsmFunction::OpteeMessage | VsmFunction::GenerateIdentitySigningKey => Err(Errno::ENOTSUP),
    };
    match result {
        Ok(()) => 0,
        Err(errno) => {
            litebox_util_log::warn!(function:? = function, errno:? = errno; "VTL call failed");
            i64::from(errno.as_neg())
        }
    }
}

/// `EPERM` once VTL0's boot ended.
fn before_end_of_boot() -> Result<(), Errno> {
    if STATE.end_of_boot.load(Ordering::SeqCst) {
        Err(Errno::EPERM)
    } else {
        Ok(())
    }
}

/// VTL0's `cpu_online_mask`, at page `mask_pfn`: a bit per CPU (Hyper-V's VP
/// index), [`MAX_CORES`] of them.
#[derive(FromBytes)]
#[repr(C)]
struct CpuMask([u64; MAX_CORES.div_ceil(64)]);

/// Brings VTL1 up on the CPUs in VTL0's `cpu_online_mask` at page
/// `mask_pfn` that lack it: each comes up in the kernel (see
/// `VmKernel::prepare_launched_cpu`) as VTL0 enters VTL1 on it.
fn boot_aps(platform: &'static VmKernel, mask_pfn: u64) -> Result<(), Errno> {
    let pa = mask_pfn.checked_mul(PAGE_SIZE).ok_or(Errno::EINVAL)?;
    let mut mask = CpuMask([0; MAX_CORES.div_ceil(64)]);
    platform
        .read_foreign(pa, zerocopy::IntoBytes::as_mut_bytes(&mut mask.0))
        .map_err(|_| Errno::EFAULT)?;
    let this = vtl::vp_index();
    mark_vtl1(this);
    let mut result = Ok(());
    for (word, bits) in mask.0.iter().enumerate() {
        for bit in (0..64).filter(|bit| bits & (1 << bit) != 0) {
            let vp = u32::try_from(word * 64 + bit).unwrap();
            if vp == this || has_vtl1(vp) {
                continue;
            }
            // Best effort, as the legacy LVBS runner: every CPU, the last
            // failure.
            if let Err(errno) = launch(platform, vp) {
                result = Err(errno);
            }
        }
    }
    result
}

fn has_vtl1(vp: u32) -> bool {
    STATE.vtl1_vps[vp as usize / 64].load(Ordering::SeqCst) & (1 << (vp % 64)) != 0
}

fn mark_vtl1(vp: u32) {
    STATE.vtl1_vps[vp as usize / 64].fetch_or(1 << (vp % 64), Ordering::SeqCst);
}

/// Enables VTL1 on VP `vp`, which runs [`crate::cpu_main`] once up.
fn launch(platform: &'static VmKernel, vp: u32) -> Result<(), Errno> {
    let Some(launch) = platform.prepare_launched_cpu(vp, crate::cpu_main) else {
        litebox_util_log::error!(vp:% = vp; "too many CPUs: VTL1 not brought up");
        return Err(Errno::ENOMEM);
    };
    match crate::hyperv::enable_vp_vtl(vp, launch.rip, launch.rsp) {
        Ok(()) => {
            mark_vtl1(vp);
            litebox_util_log::info!(vp:% = vp, cpu:% = launch.cpu; "VTL1 enabled on a CPU");
            Ok(())
        }
        Err(error) => {
            // Its prepared state stays unused.
            litebox_util_log::error!(vp:% = vp, error:? = error; "failed to enable VTL1 on a CPU");
            Err(Errno::EIO)
        }
    }
}

/// Sets the platform root key, from VTL0's `key_pa`, once, before the end of
/// VTL0's boot.
fn set_platform_root_key(platform: &VmKernel, key_pa: u64) -> Result<(), Errno> {
    before_end_of_boot()?;
    let mut key = [0u8; PRK_LEN];
    platform
        .read_foreign(key_pa, &mut key)
        .map_err(|_| Errno::EFAULT)?;
    if !STATE.root_key_set.swap(true, Ordering::SeqCst) {
        litebox_platform_vm_kernel::providers::set_platform_root_key(&key);
    }
    // Wipe the copy: the platform keeps its own.
    for byte in &mut key {
        // Safety: a valid, aligned byte of `key`.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    Ok(())
}

/// Applies the text patch VTL0 asks for: a [`HekiPatch`] at `patch_pa_0`,
/// continuing at page `patch_pa_1` if it crosses a page.
///
/// UNVALIDATED: HEKI's validation, against the patches VTL0's kernel data
/// lists, is not ported yet, so this writes any bytes VTL0 names to any
/// VTL0 address (not VTL1's: the platform refuses those). VTL0 asks so, as
/// HEKI's text protection, which VTL1 does not apply yet, would keep it from
/// patching itself.
fn patch_text(platform: &VmKernel, patch_pa_0: u64, patch_pa_1: u64) -> Result<(), Errno> {
    let in_first_page = |pa: u64, len: usize| {
        let offset = usize::try_from(pa % PAGE_SIZE).unwrap();
        (PAGE_BYTES - offset).min(len)
    };
    if patch_pa_0 == 0 || patch_pa_0 == patch_pa_1 || !patch_pa_1.is_multiple_of(PAGE_SIZE) {
        return Err(Errno::EINVAL);
    }
    let mut bytes = [0u8; size_of::<HekiPatch>()];
    let first = in_first_page(patch_pa_0, bytes.len());
    platform
        .read_foreign(patch_pa_0, &mut bytes[..first])
        .map_err(|_| Errno::EFAULT)?;
    if first < bytes.len() {
        if patch_pa_1 == 0 {
            return Err(Errno::EINVAL);
        }
        platform
            .read_foreign(patch_pa_1, &mut bytes[first..])
            .map_err(|_| Errno::EFAULT)?;
    }
    let patch = HekiPatch::try_from_bytes(&bytes).ok_or(Errno::EINVAL)?;
    let code = &patch.code[..usize::from(patch.size)];
    let first = in_first_page(patch.pa[0], code.len());
    platform
        .write_foreign(patch.pa[0], &code[..first])
        .map_err(|_| Errno::EFAULT)?;
    if first < code.len() {
        platform
            .write_foreign(patch.pa[1], &code[first..])
            .map_err(|_| Errno::EFAULT)?;
    }
    Ok(())
}
