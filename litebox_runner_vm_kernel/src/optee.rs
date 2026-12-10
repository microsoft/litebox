// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! OP-TEE as VTL1 serves it: `litebox_shim_vm_kernel::optee::smc`, with a
//! runner process per TA instance, each running cooperatively, only in its
//! calls, on the calling CPU (see `Process::spawn_cooperative`), its broker
//! serving its calls. From the payload: `runner.elf`, `ldelf.elf`, and TAs as
//! `tas/<name>.elf` (rewritten or not), raw ELF TAs, which the runner loads as
//! built-in TAs, or, built with `dynamic-tas`, as dynamic ones; and the test
//! client's scenario, `cmds.json`.
//!
//! The test client reaches it through a stand-in for the normal world's
//! OP-TEE driver (`litebox_optee_test_client::driver`), whose "physical"
//! memory is a buffer of the kernel's ([`Memory`]), and which loads the
//! payload's TAs.

use crate::payload::Payload;
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use litebox_common_optee::TeeUuid;
use litebox_common_optee::envelope::{LDELF_IMAGE, TA_IMAGE};
use litebox_common_vm_abi::{IDENTITY_LEN, WallClock};
use litebox_hal::clock::Clock;
use litebox_optee_test_client::driver::{Driver, Transport};
use litebox_platform_vm_kernel::VmKernel;
use litebox_shim_vm_kernel::optee::smc::{BadAddress, NormalWorld, Service};
use litebox_shim_vm_kernel::{Process, ProcessConfig, ProcessTimer};
use spin::mutex::SpinMutex;
use zerocopy::IntoBytes as _;

/// The normal world's memory: its "physical" addresses start here.
const BASE: u64 = 0x10_0000_0000;
/// Enough for the largest test TA, and a request's buffers, up to one past
/// the service's largest memref.
const SIZE: usize = 32 << 20;

/// The normal world's memory (see the module docs).
pub struct Memory(SpinMutex<Box<[u8]>>);

impl NormalWorld for &'static Memory {
    fn read(&self, address: u64, buffer: &mut [u8]) -> Result<(), BadAddress> {
        let range = range(address, buffer.len())?;
        buffer.copy_from_slice(&self.0.lock()[range]);
        Ok(())
    }

    fn write(&self, address: u64, data: &[u8]) -> Result<(), BadAddress> {
        let range = range(address, data.len())?;
        self.0.lock()[range].copy_from_slice(data);
        Ok(())
    }
}

fn range(address: u64, len: usize) -> Result<core::ops::Range<usize>, BadAddress> {
    let start =
        usize::try_from(address.checked_sub(BASE).ok_or(BadAddress)?).map_err(|_| BadAddress)?;
    let end = start.checked_add(len).filter(|&end| end <= SIZE);
    end.map(|end| start..end).ok_or(BadAddress)
}

/// SMCs, straight to the service.
pub struct Direct(Service<&'static Memory, Process>);

impl Transport for Direct {
    fn smc(&mut self, args: u64) {
        self.0
            .handle(args)
            .expect("the SMC arguments' page is the normal world's");
    }

    fn instance_count(&self) -> usize {
        self.0.instance_count()
    }
}

pub type Optee = Driver<&'static Memory, Direct>;

/// OP-TEE, with the payload's TAs for its normal world to load; and their
/// names, for the test client.
///
/// # Panics
///
/// On a missing or malformed payload file.
pub fn new(
    platform: &'static VmKernel,
    clock: Clock,
    wall_clock: WallClock,
    timer: &'static dyn ProcessTimer,
    payload: &Payload,
    broker: litebox_broker_vm_kernel::BrokerHandle,
) -> (Optee, Vec<(&'static str, &'static [u8])>) {
    let file = |name| {
        payload
            .file(name)
            .unwrap_or_else(|| panic!("payload has no {name}"))
    };
    let (runner, ldelf) = (file("runner.elf"), file("ldelf.elf"));
    let tas: Vec<(&'static str, &'static [u8])> = payload
        .files_under("tas/")
        .filter_map(|(name, image)| Some((name.strip_suffix(".elf")?, image)))
        .collect();
    assert!(!tas.is_empty(), "payload has no tas/<name>.elf");
    let spawn = Box::new(move |uuid: &TeeUuid, ta: &[u8]| {
        let mut images = [&[][..]; 2];
        images[LDELF_IMAGE] = ldelf;
        images[TA_IMAGE] = ta;
        let mut identity = [0u8; IDENTITY_LEN];
        identity[..size_of::<TeeUuid>()].copy_from_slice(uuid.as_bytes());
        let mut process = Process::spawn_cooperative(
            platform,
            &broker,
            &ProcessConfig {
                runner,
                images: &images,
                identity,
                clock_khz: clock.khz(),
                wall_clock,
                timer,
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
    let memory: &'static Memory = Box::leak(Box::new(Memory(SpinMutex::new(
        vec![0; SIZE].into_boxed_slice(),
    ))));
    let driver = Driver::new(
        memory,
        Direct(Service::new(memory, spawn)),
        BASE..BASE + SIZE as u64,
        tas.iter().map(|&(_, image)| image),
    );
    (driver, tas)
}
