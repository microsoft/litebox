// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Device probes and broker-facing types. Hardware queues and DMA stay in
//! the kernel; isolated services exchange bounded messages with these devices.

use crate::dma::Hal;
use crate::interrupt::InterruptTarget;
use crate::virtio::Discovery;
use crate::virtio::fs::{Shared, VirtioFs};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

#[derive(Debug)]
pub enum Polled<W> {
    Received(usize),
    /// Only a device that [interrupts](FuseDevice::interrupts) interrupts.
    Waiting(W),
}

/// A host directory served over FUSE, one request at a time (see
/// [`crate::virtio::fs`]), through bytes shared with the device ([`Shared`]).
/// Not internally synchronized.
pub struct FuseDevice(Box<VirtioFs>);

impl FuseDevice {
    /// The longest request header and arguments.
    pub const MAX_REQUEST_SIZE: usize = crate::virtio::fs::MAX_REQUEST_SIZE;
    /// The largest payload either way: a request's, or a reply's body.
    pub const MAX_PAYLOAD_SIZE: usize = crate::virtio::fs::MAX_PAYLOAD_SIZE;
    /// The largest reply body of a request with a payload.
    pub const MAX_SMALL_REPLY_SIZE: usize = crate::virtio::fs::MAX_SMALL_REPLY_SIZE;
    /// The longest request without a reply.
    pub const MAX_ONEWAY_SIZE: usize = crate::virtio::fs::MAX_ONEWAY_SIZE;
    /// A reply's header, before its body.
    pub const OUT_HEADER_SIZE: usize = crate::virtio::fs::OUT_HEADER_SIZE;

    /// Only configure queues and DMA buffers for the requested export tags.
    pub fn probe_matching(
        hal: &'static dyn Hal,
        interrupt: InterruptTarget,
        discovery: &mut Discovery,
        wanted: impl Fn(&[u8]) -> bool,
    ) -> Vec<Result<Self, crate::virtio::Error>> {
        VirtioFs::probe_matching(hal, interrupt.msi_message(), discovery, wanted)
            .into_iter()
            .map(|device| device.map(|device| Self(Box::new(device))))
            .collect()
    }

    /// Whether the device raises its interrupt; else it must be polled.
    pub fn interrupts(&self) -> bool {
        self.0.transport().interrupts()
    }

    /// The file system's name: untrusted bytes from the host.
    pub fn tag(&self) -> &[u8] {
        self.0.tag()
    }

    /// See [`VirtioFs::request`].
    pub fn request(&mut self) -> Option<Shared<'_>> {
        self.0.request()
    }

    /// See [`VirtioFs::payload`].
    pub fn payload(&mut self) -> Option<Shared<'_>> {
        self.0.payload()
    }

    /// See [`VirtioFs::transmit`].
    pub fn transmit(&mut self, request: usize, payload: usize, room: usize) -> bool {
        self.0.transmit(request, payload, room, true)
    }

    /// `prepare` runs before the interrupt is turned on and the last look, so
    /// a reply that look misses interrupts after `prepare`.
    pub fn transmit_polled<W>(
        &mut self,
        request: usize,
        payload: usize,
        room: usize,
        mut poll: impl FnMut() -> bool,
        prepare: impl FnOnce() -> W,
    ) -> Option<Polled<W>> {
        if !self.0.transmit(request, payload, room, false) {
            return None;
        }
        while poll() {
            if let Some(len) = self.0.receive() {
                return Some(Polled::Received(len));
            }
            core::hint::spin_loop();
        }
        let waiting = prepare();
        Some(
            if self.0.enable_interrupts()
                && let Some(len) = self.0.receive()
            {
                Polled::Received(len)
            } else {
                Polled::Waiting(waiting)
            },
        )
    }

    /// See [`VirtioFs::receive`].
    pub fn receive(&mut self) -> Option<usize> {
        self.0.receive()
    }

    /// See [`VirtioFs::reply_header`].
    pub fn reply_header(&self) -> Option<Shared<'_>> {
        self.0.reply_header()
    }

    /// See [`VirtioFs::reply_body`].
    pub fn reply_body(&self) -> Option<Shared<'_>> {
        self.0.reply_body()
    }

    /// See [`VirtioFs::oneway`].
    pub fn oneway(&mut self) -> Option<Shared<'_>> {
        self.0.oneway()
    }

    /// See [`VirtioFs::transmit_oneway`].
    pub fn transmit_oneway(&mut self, len: usize) -> bool {
        self.0.transmit_oneway(len)
    }

    /// See [`VirtioFs::oneway_done`].
    pub fn oneway_done(&mut self) -> bool {
        self.0.oneway_done()
    }
}

impl fmt::Display for FuseDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "virtio (pci {}, interrupts {})",
            self.0.transport().function(),
            self.interrupts()
        )
    }
}

/// A socket device's connection, by its ends' ports, whichever end
/// connected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId {
    pub guest_port: u32,
    pub host_port: u32,
}

/// State of a guest-initiated connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectState {
    /// The host has yet to answer.
    Connecting,
    /// The host accepted it; it is live, or gone since.
    Established,
    /// The host refused it, or it was reset (e.g., the host sent anything
    /// but its answer, or the transport reset), or it is unknown, or the
    /// host requested it (the user's was forgotten).
    Failed,
}

/// Read and write readiness as observed by the broker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionStatus {
    /// Received data waits to be read.
    pub readable: bool,
    /// The host sends no more: it shut down sending, or the connection is
    /// gone or unknown. Data already received can still be read.
    pub host_sending_ended: bool,
    /// A write takes data now (the host has credit for it, and a transmit
    /// buffer is free), or fails: the connection takes no more.
    pub writable: bool,
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::{FuseDevice, Polled};
    use crate::virtio::fs::{OUT_HEADER_SIZE, VirtioFs};
    use crate::virtio::queue::testing::{Registers, device_returns};
    use alloc::boxed::Box;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    fn a_polled_requests_reply_is_never_missed() {
        let len = u32::try_from(OUT_HEADER_SIZE).unwrap();
        let received = |polled: Option<Polled<()>>| matches!(polled, Some(Polled::Received(received)) if received == len as usize);
        for event_index in [false, true] {
            let registers = Registers::new();
            let mut fuse = FuseDevice(Box::new(VirtioFs::in_memory(&registers, event_index)));

            device_returns(fuse.0.requests(), 0, 0, len);
            let polled = fuse.transmit_polled(4, 0, 0, || true, || ());
            assert!(received(polled));
            assert!(!fuse.0.requests().asks_to_interrupt(), "during the poll");

            device_returns(fuse.0.requests(), 1, 0, len);
            assert!(received(fuse.transmit_polled(4, 0, 0, || false, || ())));

            let mut polls = 0;
            let polled = fuse.transmit_polled(
                4,
                0,
                0,
                || {
                    polls += 1;
                    polls <= 3
                },
                || (),
            );
            assert!(matches!(polled, Some(Polled::Waiting(()))));
            assert!(fuse.0.requests().asks_to_interrupt(), "waiting");
            device_returns(fuse.0.requests(), 2, 0, len);
            assert_eq!(fuse.receive(), Some(len as usize));

            device_returns(fuse.0.requests(), 3, 0, len);
            let stopped = catch_unwind(AssertUnwindSafe(|| {
                fuse.transmit_polled(4, 0, 0, || false, || panic!("prepare"))
            }));
            assert!(stopped.is_err());
            assert!(
                !fuse.0.requests().asks_to_interrupt(),
                "armed only after prepare"
            );
        }
    }
}
