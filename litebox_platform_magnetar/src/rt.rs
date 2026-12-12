// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The Magnetar guest runtime: entry and halt, the panic handler, the global
//! allocator and the `__atomic_*` library calls.
//!
//! As in magnetar-guest-sdk, `_start` and `__panic_handler` each hold the
//! image's only halting `ECALL`s. `_start` sets up the stack and calls
//! `litebox_magnetar_main`, which the embedder defines; a normal halt has
//! written the output frame, and a panic sets the panic word before halting.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::RefCell;
use core::fmt::Write as _;
use core::ops::Deref;

use crate::console;
use crate::heap::Heap;
use crate::layout::TASK_RAM_START;

core::arch::global_asm!(
    r#"
    .option push
    .option norvc
    .option norelax
    .section .text.start,"ax",@progbits
    .globl _start
    .type _start,@function
_start:
    la t0, _STACK_PTR
    mv sp, t0
    call litebox_magnetar_main
    .globl __magnetar_halt
__magnetar_halt:
    li a7, 0
    ecall
    .size _start, .-_start

    .section .text.panic,"ax",@progbits
    .globl __panic_handler
    .type __panic_handler,@function
__panic_handler:
    li a0, 1
    la t0, PANIC_ADDR
    sd a0, 0(t0)
    li a7, 0
    ecall
    .size __panic_handler, .-__panic_handler
    .option pop
    "#
);

/// Returns the address of the linker symbol `$symbol`.
macro_rules! symbol_address {
    ($symbol:literal) => {{
        let address: usize;
        // SAFETY: Only computes the address of a linker symbol, without
        // accessing it.
        unsafe {
            core::arch::asm!(
                concat!("la {}, ", $symbol),
                out(reg) address,
                options(nomem, nostack, pure, preserves_flags),
            );
        }
        address
    }};
}
pub(crate) use symbol_address;

/// Halts the machine normally, after the output frame has been written.
pub(crate) fn halt() -> ! {
    // SAFETY: `__magnetar_halt` halts and never returns; it needs no stack.
    unsafe { core::arch::asm!("tail __magnetar_halt", options(noreturn, nostack)) }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let _ = writeln!(console::Writer, "panic: {info}");
    // SAFETY: `__panic_handler` sets the panic word and halts; it never
    // returns and needs no stack.
    unsafe { core::arch::asm!("tail __panic_handler", options(noreturn, nostack)) }
}

/// A cell for global state of the single Magnetar hart.
pub(crate) struct HartCell<T>(RefCell<T>);

// SAFETY: Magnetar runs one hart, with no interrupts or preemption, so the cell
// is never accessed concurrently; `RefCell` catches reentrant borrows.
unsafe impl<T> Sync for HartCell<T> {}

impl<T> HartCell<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self(RefCell::new(value))
    }
}

impl<T> Deref for HartCell<T> {
    type Target = RefCell<T>;

    fn deref(&self) -> &RefCell<T> {
        &self.0
    }
}

/// The global allocator, over the memory between the image and task RAM.
struct Allocator(HartCell<Option<Heap>>);

impl Allocator {
    fn with<R>(&self, f: impl FnOnce(&mut Heap) -> R) -> R {
        let mut heap = self.0.borrow_mut();
        let heap = heap.get_or_insert_with(|| {
            let start = symbol_address!("_HEAP_PTR");
            // SAFETY: The linker script reserves `_HEAP_PTR..TASK_RAM_START`,
            // which is zeroed at boot, for the heap alone.
            unsafe { Heap::new(start, TASK_RAM_START) }
        });
        f(heap)
    }
}

// SAFETY: `Heap` returns blocks that fit the layout and are disjoint until
// freed, and null when exhausted.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.with(|heap| heap.alloc(layout, false))
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.with(|heap| heap.alloc(layout, true))
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: The caller's contract.
        self.with(|heap| unsafe { heap.dealloc(ptr, layout) });
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: The caller's contract.
        self.with(|heap| unsafe { heap.realloc(ptr, layout, new_size) })
    }
}

#[global_allocator]
static ALLOCATOR: Allocator = Allocator(HartCell::new(None));

// Magnetar has no A extension, so the compiler lowers atomics to these
// library calls. One hart without interrupts makes plain accesses atomic.
macro_rules! sized_atomics {
    ($($module:ident: $int:ty, $bytes:literal;)*) => {$(
        mod $module {
            #[unsafe(export_name = concat!("__atomic_load_", $bytes))]
            unsafe extern "C" fn load(pointer: *const $int, _order: i32) -> $int {
                // SAFETY: The caller passes a valid, aligned pointer.
                unsafe { pointer.read_volatile() }
            }

            #[unsafe(export_name = concat!("__atomic_store_", $bytes))]
            unsafe extern "C" fn store(pointer: *mut $int, value: $int, _order: i32) {
                // SAFETY: The caller passes a valid, aligned pointer.
                unsafe { pointer.write_volatile(value) }
            }

            #[unsafe(export_name = concat!("__atomic_compare_exchange_", $bytes))]
            unsafe extern "C" fn compare_exchange(
                pointer: *mut $int,
                expected: *mut $int,
                desired: $int,
                _success: i32,
                _failure: i32,
            ) -> bool {
                // SAFETY: The caller passes valid, aligned pointers.
                unsafe {
                    let current = pointer.read_volatile();
                    if current == *expected {
                        pointer.write_volatile(desired);
                        true
                    } else {
                        *expected = current;
                        false
                    }
                }
            }

            sized_atomics!(@update $int, $bytes;
                exchange: |_, value| value,
                fetch_add: <$int>::wrapping_add,
                fetch_sub: <$int>::wrapping_sub,
                fetch_and: |old, value| old & value,
                fetch_or: |old, value| old | value,
                fetch_xor: |old, value| old ^ value,
                fetch_nand: |old, value| !(old & value),
            );
        }
    )*};
    (@update $int:ty, $bytes:literal; $($name:ident: $operation:expr,)*) => {$(
        #[unsafe(export_name = concat!("__atomic_", stringify!($name), "_", $bytes))]
        unsafe extern "C" fn $name(pointer: *mut $int, value: $int, _order: i32) -> $int {
            let operation: fn($int, $int) -> $int = $operation;
            // SAFETY: The caller passes a valid, aligned pointer.
            unsafe {
                let old = pointer.read_volatile();
                pointer.write_volatile(operation(old, value));
                old
            }
        }
    )*};
}

sized_atomics! {
    bytes1: u8, 1;
    bytes2: u16, 2;
    bytes4: u32, 4;
    bytes8: u64, 8;
}
