// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Each CPU's VTL switches. VTL0 enters VTL1 on a CPU (one of its VPs) with a
//! VTL call, and VTL1 returns to it, on that CPU, with the call's result
//! ([`serve`]): VTL1 runs only between the two, and never enables interrupts.
//!
//! Hyper-V keeps each VTL's RIP, RSP, RFLAGS, control and descriptor table
//! registers, and most MSRs, but the VTLs share the general-purpose registers
//! and the extended state (x87, SSE, AVX, ...), and XCR0, which VTL1 keeps
//! as VTL0 set it. So VTL1 saves VTL0's registers and extended state as VTL0
//! enters ([`vtl_return`]), and restores them as it returns, but `rax` and
//! `rcx`, which the return takes (as the legacy LVBS runner does), and `r8`,
//! which holds a VTL call's result. A VTL call's function and parameters are
//! in VTL0's `rdi`, `rsi`, `rdx`, and `r8`.
//!
//! The first entry on each CPU, VTL1's boot there, comes with no saved state:
//! VTL0's registers are then zero, and its extended state initial, as VTL1
//! first returns, as with the legacy LVBS runner.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell, UnsafeCell};
use core::mem::offset_of;
use litebox_common_linux::errno::Errno;
use litebox_common_lvbs::NUM_VTLCALL_PARAMS;
use litebox_hal::hyperv::{self, Hypercalls};
use litebox_platform_vm_kernel::VmKernel;
use litebox_platform_vm_kernel::cpu::{self, MAX_CPUS};
use x86_64::VirtAddr;

#[repr(C, align(4096))]
struct Page([u8; 4096]);

impl Page {
    /// A page for good, as Hyper-V's.
    fn leak() -> hyperv::Page {
        let page = Box::leak(Box::new(Self([0; 4096])));
        hyperv::Page {
            gpa: VmKernel::va_to_pa(VirtAddr::from_ptr(page)).as_u64(),
            va: page.0.as_mut_ptr(),
        }
    }
}

/// An XSAVE area's unit: XSAVE needs 64-byte alignment.
#[derive(Clone, Copy)]
#[repr(C, align(64))]
struct XsaveChunk([u8; 64]);

/// VTL0's general-purpose registers but RSP, which Hyper-V keeps per VTL.
#[derive(Default)]
#[repr(C)]
struct Registers {
    rax: u64,
    rbx: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    rbp: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
}

/// What [`vtl_return`] needs.
#[repr(C)]
struct Switch {
    vtl0: Registers,
    /// VTL0's XSAVE area, for every component in XCR0.
    xsave_area: *mut u8,
    xsave_mask: u64,
    /// Hyper-V's VTL return, in the hypercall page.
    vtl_return: u64,
}

/// Why VTL0 entered VTL1 (the VP assist page's `vtl_entry_reason`).
const VTL_ENTRY_REASON_LOWER_VTL_CALL: u32 = 1;
/// Its offset in the VP assist page.
const VTL_ENTRY_REASON_OFFSET: usize = 8;

/// A CPU's VTL state; only that CPU uses it, with interrupts disabled.
pub(crate) struct VtlCpu {
    /// Hyper-V's index of the CPU (its VP).
    pub(crate) vp_index: u32,
    switch: UnsafeCell<Switch>,
    /// Holds [`Switch::xsave_area`].
    _vtl0_xsave: Vec<XsaveChunk>,
    /// The VP assist page, which Hyper-V writes the entry reason to.
    assist: hyperv::Page,
    /// Borrowed for each hypercall (see [`with_hypercalls`]).
    hypercalls: RefCell<Hypercalls>,
    /// The CPU panicked: it only returns to VTL0 from then on.
    panicking: Cell<bool>,
}

// Safety: only its CPU uses it (see `this_cpu`), with interrupts disabled.
unsafe impl Sync for VtlCpu {}

static CPUS: [spin::Once<&'static VtlCpu>; MAX_CPUS] = [const { spin::Once::new() }; MAX_CPUS];

/// The calling CPU's.
///
/// # Panics
///
/// Before its [`init_cpu`].
fn this_cpu() -> &'static VtlCpu {
    CPUS[cpu::current().index()]
        .get()
        .expect("the CPU's VTL state is set up")
}

/// The calling CPU's Hyper-V VP index.
pub(crate) fn vp_index() -> u32 {
    this_cpu().vp_index
}

/// The calling CPU's, if it has its per-CPU variables (see
/// `litebox_platform_vm_kernel`) and VTL state; for panics, which may come
/// before.
fn try_this_cpu() -> Option<&'static VtlCpu> {
    use x86_64::registers::control::{Cr4, Cr4Flags};
    use x86_64::registers::segmentation::{GS, Segment64};
    if !Cr4::read().contains(Cr4Flags::FSGSBASE) || GS::read_base().as_u64() == 0 {
        return None;
    }
    CPUS[cpu::current().index()].get().copied()
}

/// The calling CPU's VTL and Hyper-V setup, on it, once online; the boot
/// CPU's sets the partition up too (see `hyperv`).
///
/// # Panics
///
/// If Hyper-V refuses a setting.
pub(crate) fn init_cpu(_platform: &'static VmKernel) {
    let this = cpu::current();
    // VTL0's extended state: every component in XCR0, AMX too, which the
    // kernel's user XSAVE areas leave out.
    let xcr0 = x86_64::registers::xcontrol::XCr0::read_raw();
    let size = core::arch::x86_64::__cpuid_count(0x0d, 0).ebx as usize;
    let mut vtl0_xsave = alloc::vec![XsaveChunk([0; 64]); size.div_ceil(64)];
    // The initial MXCSR (all SIMD exceptions masked), which XRSTOR loads even
    // in the initial state; the rest initial (XSTATE_BV zero).
    vtl0_xsave[0].0[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
    let vtl1 = litebox_bootloader::vtl1::get();
    let (code, code_gpa) = vtl1.hypercall_page;
    let assist = Page::leak();
    // Safety: the assist page is this CPU's for good, and the hypercall
    // page the image's, which the bootloader reserves for Hyper-V's code.
    unsafe { hyperv::enable(assist.gpa, code_gpa) };
    // Safety: the hypercall page is enabled; the input and output pages are
    // this CPU's, for good.
    let hypercalls = unsafe { Hypercalls::new(code, Page::leak(), Page::leak()) };
    let vtl_cpu = Box::leak(Box::new(VtlCpu {
        vp_index: hyperv::vp_index(),
        switch: UnsafeCell::new(Switch {
            vtl0: Registers::default(),
            xsave_area: vtl0_xsave.as_mut_ptr().cast(),
            xsave_mask: xcr0,
            vtl_return: 0,
        }),
        _vtl0_xsave: vtl0_xsave,
        assist,
        hypercalls: RefCell::new(hypercalls),
        panicking: Cell::new(false),
    }));
    CPUS[this.index()].call_once(|| vtl_cpu);
    // A QEMU test build has no VSM (see `crate::qemu_test`).
    #[cfg(feature = "qemu-test")]
    let vtl_return = {
        let _ = (code, &vtl1);
        0
    };
    #[cfg(not(feature = "qemu-test"))]
    let vtl_return = with_hypercalls(|hypercalls| {
        if this == cpu::CpuId::BOOT {
            hypercalls
                .configure_partition()
                .expect("VSM partition configuration");
        }
        hypercalls
            .secure_vtl0()
            .expect("VTL0's secure configuration");
        let offsets = hypercalls
            .code_page_offsets()
            .expect("VSM code page offsets");
        if this == cpu::CpuId::BOOT {
            hypercalls
                .protect(vtl1.memory.clone(), hyperv::Access::NONE)
                .expect("VTL1's memory protection");
        }
        code + u64::from(offsets.vtl_return)
    });
    // Safety: only this CPU uses it, and nothing else borrows it now.
    unsafe { (*vtl_cpu.switch.get()).vtl_return = vtl_return };
    litebox_util_log::debug!(
        cpu:% = this,
        vp_index:% = vtl_cpu.vp_index,
        xcr0:% = format_args!("{xcr0:#x}");
        "VTL state set up"
    );
}

/// Runs `f` with the calling CPU's hypercalls.
///
/// # Panics
///
/// If the CPU is in a hypercall already (e.g., one that panicked).
pub(crate) fn with_hypercalls<R>(f: impl FnOnce(&mut Hypercalls) -> R) -> R {
    f(&mut this_cpu()
        .hypercalls
        .try_borrow_mut()
        .expect("nested hypercalls"))
}

/// Why VTL0 entered VTL1.
enum Entry {
    /// A VTL call, with its function and parameters.
    Call([u64; NUM_VTLCALL_PARAMS]),
    /// Something else (e.g., an interrupt): VTL1 sets up none.
    Other(u32),
}

impl VtlCpu {
    /// Returns to VTL0, with `result` (in `r8`) if any, and waits for its
    /// next entry.
    fn switch(&self, result: Option<i64>) -> Entry {
        let switch = self.switch.get();
        // Safety: only this CPU uses its switch, and nothing else borrows it
        // across the return: `vtl_return` takes VTL0's registers, and saves
        // them as VTL0 enters, through the pointer.
        unsafe {
            if let Some(result) = result {
                (*switch).vtl0.r8 = result.cast_unsigned();
            }
            vtl_return(switch);
        }
        // Safety: the VP assist page is this CPU's, which Hyper-V writes as
        // VTL0 enters VTL1, not since; the reason is 4-byte aligned in it.
        let reason = u32::from_le_bytes(unsafe {
            self.assist
                .va
                .add(VTL_ENTRY_REASON_OFFSET)
                .cast::<[u8; 4]>()
                .read_volatile()
        });
        if reason == VTL_ENTRY_REASON_LOWER_VTL_CALL {
            // Safety: as above; VTL0's registers are saved.
            let vtl0 = unsafe { &(*switch).vtl0 };
            Entry::Call([vtl0.rdi, vtl0.rsi, vtl0.rdx, vtl0.r8])
        } else {
            Entry::Other(reason)
        }
    }
}

/// The calling CPU's loop: returns to VTL0 (with 0, at first: its VTL1 boot
/// went well), and serves the VTL calls of its entries.
pub(crate) fn serve(platform: &'static VmKernel) -> ! {
    let cpu = this_cpu();
    let mut result = Some(0);
    loop {
        match cpu.switch(result) {
            Entry::Call(params) => result = Some(crate::vsm::dispatch(platform, params)),
            Entry::Other(reason) => {
                // VTL0 did not call: it gets its registers back as they were.
                litebox_util_log::warn!(reason:% = reason; "VTL0 entered VTL1 without a VTL call");
                result = None;
            }
        }
    }
}

/// After a panic: VTL0 takes a general protection fault, to crash-dump and
/// reboot, as VTL1 returns to it, and gets errors from then on. A CPU that
/// cannot return to VTL0 (e.g., early in VTL1's boot) halts, and so does
/// VTL0 on it.
pub(crate) fn panic_to_vtl0() -> ! {
    if let Some(cpu) = try_this_cpu()
        && !cpu.panicking.replace(true)
    {
        // Safety: only this CPU uses its switch, and its loop holds no
        // borrow of it across a VTL call.
        let ready = unsafe { (*cpu.switch.get()).vtl_return != 0 };
        if ready {
            // A general protection fault.
            if let Ok(mut hypercalls) = cpu.hypercalls.try_borrow_mut() {
                let _ = hypercalls.raise_vtl0_exception(13, 0);
            }
            let failed = i64::from(Errno::EIO.as_neg());
            loop {
                let _ = cpu.switch(Some(failed));
            }
        }
    }
    loop {
        x86_64::instructions::hlt();
    }
}

const RAX: usize = offset_of!(Switch, vtl0) + offset_of!(Registers, rax);
const RBX: usize = offset_of!(Switch, vtl0) + offset_of!(Registers, rbx);
const RCX: usize = offset_of!(Switch, vtl0) + offset_of!(Registers, rcx);
const RDX: usize = offset_of!(Switch, vtl0) + offset_of!(Registers, rdx);
const RSI: usize = offset_of!(Switch, vtl0) + offset_of!(Registers, rsi);
const RDI: usize = offset_of!(Switch, vtl0) + offset_of!(Registers, rdi);
const RBP: usize = offset_of!(Switch, vtl0) + offset_of!(Registers, rbp);
const R8: usize = offset_of!(Switch, vtl0) + offset_of!(Registers, r8);
const R9: usize = offset_of!(Switch, vtl0) + offset_of!(Registers, r9);
const R10: usize = offset_of!(Switch, vtl0) + offset_of!(Registers, r10);
const R11: usize = offset_of!(Switch, vtl0) + offset_of!(Registers, r11);
const R12: usize = offset_of!(Switch, vtl0) + offset_of!(Registers, r12);
const R13: usize = offset_of!(Switch, vtl0) + offset_of!(Registers, r13);
const R14: usize = offset_of!(Switch, vtl0) + offset_of!(Registers, r14);
const R15: usize = offset_of!(Switch, vtl0) + offset_of!(Registers, r15);

/// Restores VTL0's extended state and registers (see the module docs) from
/// `switch`, returns to VTL0, and, as VTL0 enters VTL1 again, saves them
/// there.
///
/// # Safety
///
/// `switch` is the calling CPU's, which nothing else uses meanwhile, its
/// XSAVE area for its mask, and its VTL return Hyper-V's. Interrupts are
/// disabled.
#[unsafe(naked)]
unsafe extern "C" fn vtl_return(switch: *mut Switch) {
    core::arch::naked_asm!(
        // VTL0's registers replace the callee-saved ones too.
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        // `switch`, for when VTL0 enters; the stack is 16-byte aligned.
        "push rdi",
        "mov rcx, [rdi + {xsave_area}]",
        "mov eax, [rdi + {xsave_mask}]",
        "mov edx, [rdi + {xsave_mask} + 4]",
        "xrstor64 [rcx]",
        "mov rbx, [rdi + {rbx}]",
        "mov rdx, [rdi + {rdx}]",
        "mov rsi, [rdi + {rsi}]",
        "mov rbp, [rdi + {rbp}]",
        "mov r8, [rdi + {r8}]",
        "mov r9, [rdi + {r9}]",
        "mov r10, [rdi + {r10}]",
        "mov r11, [rdi + {r11}]",
        "mov r12, [rdi + {r12}]",
        "mov r13, [rdi + {r13}]",
        "mov r14, [rdi + {r14}]",
        "mov r15, [rdi + {r15}]",
        "mov rax, [rdi + {vtl_return}]",
        "mov rdi, [rdi + {rdi}]",
        // Hyper-V's VTL return: rcx 0, a normal return.
        "xor ecx, ecx",
        "call rax",
        // VTL1 again, as VTL0 enters: its registers, but RSP, are live.
        "push rax",
        "mov rax, [rsp + 8]",
        "mov [rax + {rbx}], rbx",
        "mov [rax + {rcx}], rcx",
        "mov [rax + {rdx}], rdx",
        "mov [rax + {rsi}], rsi",
        "mov [rax + {rdi}], rdi",
        "mov [rax + {rbp}], rbp",
        "mov [rax + {r8}], r8",
        "mov [rax + {r9}], r9",
        "mov [rax + {r10}], r10",
        "mov [rax + {r11}], r11",
        "mov [rax + {r12}], r12",
        "mov [rax + {r13}], r13",
        "mov [rax + {r14}], r14",
        "mov [rax + {r15}], r15",
        "pop rbx",
        "mov [rax + {rax}], rbx",
        "mov rdi, rax",
        "mov rcx, [rdi + {xsave_area}]",
        "mov eax, [rdi + {xsave_mask}]",
        "mov edx, [rdi + {xsave_mask} + 4]",
        "xsave64 [rcx]",
        "pop rdi",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "ret",
        rax = const RAX,
        rbx = const RBX,
        rcx = const RCX,
        rdx = const RDX,
        rsi = const RSI,
        rdi = const RDI,
        rbp = const RBP,
        r8 = const R8,
        r9 = const R9,
        r10 = const R10,
        r11 = const R11,
        r12 = const R12,
        r13 = const R13,
        r14 = const R14,
        r15 = const R15,
        xsave_area = const offset_of!(Switch, xsave_area),
        xsave_mask = const offset_of!(Switch, xsave_mask),
        vtl_return = const offset_of!(Switch, vtl_return),
    );
}
