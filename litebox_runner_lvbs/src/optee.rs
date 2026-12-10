// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! OP-TEE in VTL1: VTL0's OP-TEE driver's SMCs (`OpteeMessage` VTL calls),
//! served by `litebox_shim_vm_kernel::optee::smc` over VTL0's memory, with a
//! ring-3 runner process per TA instance (`litebox_runner_optee_on_vm_userland`,
//! embedded; see `build.rs`), which loads VTL0's TA images with the embedded
//! ldelf as dynamic TAs, verifying them.
//!
//! A TA runs only in the VTL call that needs it, on its CPU, until it replies
//! (cooperatively: see `Process::spawn_cooperative`), with a broker whose
//! threads never start, which serves its calls. TA output goes to VTL1's
//! log. No device events, and no timer: a TA's waits poll.

use crate::crashlog;
use alloc::boxed::Box;
use litebox_broker_core::stdio::StdioOutputStream;
use litebox_broker_vm_kernel::{Broker, Events, stdio::Console};
use litebox_common_optee::TeeUuid;
use litebox_common_optee::envelope::{LDELF_IMAGE, TA_IMAGE};
use litebox_common_vm_abi::{IDENTITY_LEN, WallClock};
use litebox_platform_vm_kernel::{Instant, VmKernel};
use litebox_shim_vm_kernel::optee::smc::{BadAddress, NormalWorld, Service};
use litebox_shim_vm_kernel::{Process, ProcessConfig, ProcessTimer};
use zerocopy::IntoBytes as _;

/// The ring-3 OP-TEE runner, built with its `dynamic-tas` feature.
const RUNNER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/optee-runner.elf"));
/// OP-TEE's TA loader, from `LITEBOX_LDELF` at build time; empty without it.
const LDELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ldelf.elf"));

pub(crate) struct Optee {
    service: Service<Vtl0, Process>,
    /// Kept for the TA processes' associations.
    _broker: Broker,
}

impl Optee {
    pub(crate) fn new(platform: &'static VmKernel, clock_khz: u64) -> Self {
        let broker = Broker::new(litebox_broker_vm_kernel::Config {
            platform,
            console: &Log,
            root: None,
            pod_archive: false,
            shares: alloc::vec::Vec::new(),
            network: None,
            socket_policy: litebox_broker_core::SocketPolicy::guest_network(),
            vsock: None,
            allow_process_duplication: false,
            pid_namespace: litebox_broker_protocol::process::PidNamespaceOptions::default(),
            wall_clock: WallClock::EPOCH_AT_BOOT,
            events: &NoEvents,
        });
        let handle = broker.handle();
        if LDELF.is_empty() {
            litebox_util_log::warn!("no ldelf (LITEBOX_LDELF at build time): no TA can load");
        }
        let spawn = Box::new(move |uuid: &TeeUuid, image: &[u8]| {
            let mut images = [&[][..]; 2];
            images[LDELF_IMAGE] = LDELF;
            images[TA_IMAGE] = image;
            let mut identity = [0u8; IDENTITY_LEN];
            identity[..size_of::<TeeUuid>()].copy_from_slice(uuid.as_bytes());
            let mut process = Process::spawn_cooperative(
                platform,
                &handle,
                &ProcessConfig {
                    runner: RUNNER,
                    images: &images,
                    identity,
                    clock_khz,
                    wall_clock: WallClock::EPOCH_AT_BOOT,
                    timer: &NoTimer,
                    started_runner: None,
                    #[cfg(debug_assertions)]
                    give_up_once: false,
                },
            )
            .map_err(|error| {
                litebox_util_log::error!(error:? = error; "failed to spawn a TA instance");
            })?;
            process.start().map_err(|dead| {
                litebox_util_log::error!(dead:? = dead; "TA instance died starting");
            })?;
            Ok(process)
        });
        Self {
            service: Service::new(Vtl0(platform), spawn),
            _broker: broker,
        }
    }

    /// Live TA instances, for tests.
    #[cfg(feature = "qemu-test")]
    pub(crate) fn instance_count(&self) -> usize {
        self.service.instance_count()
    }

    /// Serves the SMC whose arguments are at VTL0's `smc_args`.
    pub(crate) fn handle(&self, smc_args: u64) -> Result<(), BadAddress> {
        self.service.handle(smc_args)
    }
}

/// VTL0's memory, foreign to the kernel.
pub(crate) struct Vtl0(pub(crate) &'static VmKernel);

impl NormalWorld for Vtl0 {
    fn read(&self, address: u64, buffer: &mut [u8]) -> Result<(), BadAddress> {
        self.0.read_foreign(address, buffer).map_err(|_| BadAddress)
    }

    fn write(&self, address: u64, data: &[u8]) -> Result<(), BadAddress> {
        self.0.write_foreign(address, data).map_err(|_| BadAddress)
    }
}

/// TA output, to VTL1's log; no input.
struct Log;

impl Console for Log {
    fn read(&self, _output: &mut [u8]) -> Option<usize> {
        None
    }

    /// The end of input.
    fn has_input(&self) -> bool {
        true
    }

    fn write(&self, _stream: StdioOutputStream, input: &[u8]) -> usize {
        crashlog::write_text(input);
        input.len()
    }

    fn can_write(&self) -> bool {
        true
    }

    fn interrupts(&self) -> bool {
        false
    }
}

/// VTL1 has no devices.
struct NoEvents;

impl Events for NoEvents {
    /// VTL1 never waits for events: cooperative TAs poll (see the module docs).
    fn wait(&self, _deadline: Option<Instant>) -> bool {
        false
    }

    fn poll(&self) -> bool {
        false
    }
}

/// VTL1 has no timer: a deadline is polled for (see the module docs).
struct NoTimer;

impl ProcessTimer for NoTimer {
    fn arm(&self, _deadline: Option<Instant>) {}

    fn arm_if_earlier(&self, _deadline: Instant) {}

    fn may_leave_passed_to_software(&self) -> bool {
        true
    }
}
