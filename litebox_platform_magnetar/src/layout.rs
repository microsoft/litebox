// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The guest memory layout, which the [linker script](crate::linker_script)
//! shares.
//!
//! Magnetar memory is `MEMORY_WORDS` 8-byte words. From the bottom up:
//!
//! - the null block (`NULL_WORDS`), then the stack, which grows down from
//!   `STACK_TOP`;
//! - the public input, the public output frame, the panic word, the page
//!   request word, and the advice region;
//! - the static image (`.rodata`, `.data`, `.bss`) and the runtime heap, up to
//!   `TASK_RAM_START`;
//! - task RAM, which the page manager hands to the guest program, up to
//!   `TASK_RAM_END`, below the `RESERVED_WORDS` that end memory.
//!
//! Code lives outside memory: the runtime's and the guest program's
//! instructions are the image's one executable segment, at `TEXT_START`. The
//! guest program's code, which executes in place, comes first and must end
//! within `XIP_WINDOW_BYTES` of it; the runtime's code follows it.

/// Bytes per Magnetar memory word.
pub const WORD_BYTES: usize = 8;
/// Words of guest memory (64 MiB).
pub const MEMORY_WORDS: usize = 1 << 23;
/// Words at address 0 that no section may use.
pub const NULL_WORDS: usize = 8;
/// Words at the top of memory that guest loads and stores cannot reach:
/// Magnetar uses four for hash-call requests and two as the sinks of disabled
/// accesses, and keeps two spare.
pub const RESERVED_WORDS: usize = 8;
/// The guest ABI version that key generation requires.
pub const GUEST_ABI: usize = 6;
/// The page size of task RAM and of the execute-in-place window.
pub const PAGE_BYTES: usize = 4096;

/// Bytes of the runtime stack.
pub const STACK_BYTES: usize = 1 << 20;
/// Bytes of the public input region.
pub const INPUT_BYTES: usize = 4096;
/// Bytes of the public output region.
pub const OUTPUT_BYTES: usize = 4096;
/// Bytes of the advice region (a power of two, aligned to its size).
pub const ADVICE_BYTES: usize = 4096;

/// The initial runtime stack pointer; the stack grows down from here.
pub const STACK_TOP: usize = NULL_WORDS * WORD_BYTES + STACK_BYTES;
/// Start of the public input region.
pub const INPUT_START: usize = STACK_TOP;
/// Start of the public output region, which holds the output frame.
pub const OUTPUT_START: usize = INPUT_START + INPUT_BYTES;
/// The word the panic handler sets before it halts.
pub const PANIC_ADDR: usize = OUTPUT_START + OUTPUT_BYTES;
/// The word whose access requests the next advice page.
pub const PAGE_REQUEST_ADDR: usize = PANIC_ADDR + WORD_BYTES;
/// Start of the advice region.
pub const ADVICE_START: usize = (PAGE_REQUEST_ADDR + WORD_BYTES).next_multiple_of(ADVICE_BYTES);

/// Start of task RAM; the static image and the runtime heap end below it.
pub const TASK_RAM_START: usize = 0x0200_0000;
/// End (exclusive) of task RAM: the last whole page below the reserved words.
pub const TASK_RAM_END: usize =
    (MEMORY_WORDS - RESERVED_WORDS) * WORD_BYTES / PAGE_BYTES * PAGE_BYTES;

/// Address of the image's executable segment.
pub const TEXT_START: usize = 0x4200_0000;
/// The most bytes from `TEXT_START` that the guest program's code may span.
pub const XIP_WINDOW_BYTES: usize = 0x20_0000;
/// The most instructions key generation accepts in the executable segment.
pub const MAX_TEXT_INSTRUCTIONS: usize = 1 << 19;
/// The most payload bytes the public output frame holds.
pub const MAX_FRAME_PAYLOAD: usize = 108;
