// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! VTL1's log (as the legacy LVBS runner's crash logger): every record goes
//! to the serial port and, once VTL0 gives one (`AllocateRingbufferMemory`),
//! to a ring buffer in VTL0's memory, from which VTL0 can recover VTL1's
//! latest logs, e.g., after VTL1 crashed. The ring holds raw text, written
//! from its start, wrapping around at its end.
//!
//! Panic messages go to the serial port only (see `crate::panic`): writing
//! the ring maps VTL0's memory, which takes page table locks.

use litebox_hal::serial;
use litebox_platform_vm_kernel::{VmKernel, kthread};

/// Formatted records longer than this are truncated.
const MAX_RECORD_SIZE: usize = 1024;

pub(crate) struct Logger;

/// The ring buffer, at VTL0's physical `pa`, `size` bytes, written next at
/// `offset`.
struct Ring {
    platform: &'static VmKernel,
    pa: u64,
    size: usize,
    offset: usize,
}

static RING: spin::Once<spin::Mutex<Ring>> = spin::Once::new();

/// Makes VTL0's `size` bytes at `pa` the ring buffer; only the first call
/// takes effect.
pub(crate) fn install_ring(platform: &'static VmKernel, pa: u64, size: usize) {
    RING.call_once(|| {
        spin::Mutex::new(Ring {
            platform,
            pa,
            size,
            offset: 0,
        })
    });
}

impl Ring {
    /// As the legacy runner's: text longer than the ring fills it from its
    /// start with its end; otherwise it goes at the offset, wrapping around.
    fn write(&mut self, text: &[u8]) {
        if self.size == 0 || text.is_empty() {
            return;
        }
        // Errors drop the text: VTL0 owns the ring, and logging goes on.
        if text.len() >= self.size {
            let _ = self
                .platform
                .write_foreign(self.pa, &text[text.len() - self.size..]);
            self.offset = 0;
            return;
        }
        let room = self.size - self.offset;
        let (first, wrapped) = text.split_at(text.len().min(room));
        let _ = self
            .platform
            .write_foreign(self.pa + self.offset as u64, first);
        if !wrapped.is_empty() {
            let _ = self.platform.write_foreign(self.pa, wrapped);
        }
        self.offset = (self.offset + text.len()) % self.size;
    }
}

/// Writes raw `text` (e.g., a TA's output) as records are.
pub(crate) fn write_text(text: &[u8]) {
    serial::print_str(&alloc::string::String::from_utf8_lossy(text));
    write_ring(text);
}

/// Kernel threads cannot copy to foreign memory; and text written as the
/// ring is (e.g., a record logged from its copy) is dropped from it. The ring
/// first: before it, early in the boot, the CPU's variables, which
/// `in_kthread` reads, may not be there yet.
fn write_ring(text: &[u8]) {
    if let Some(ring) = RING.get()
        && !kthread::in_kthread()
        && let Some(mut ring) = ring.try_lock()
    {
        ring.write(text);
    }
}

impl log::Log for Logger {
    fn enabled(&self, _metadata: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        let mut buf = arrayvec::ArrayString::<MAX_RECORD_SIZE>::new();
        let _ = litebox_util_log::format_record(&mut buf, record);
        serial::print_str(&buf);
        write_ring(buf.as_bytes());
    }

    fn flush(&self) {}
}
