// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! OP-TEE as VTL1 serves it: `litebox_shim_vm_kernel::optee::smc`, with a
//! runner process per TA instance, each running cooperatively, only in its
//! calls, on the calling CPU (see `Process::spawn_cooperative`), its broker
//! serving its calls. From the payload: `runner.elf`, `ldelf.elf`, and TAs as
//! `tas/<name>.elf` (rewritten or not), raw ELF TAs, which the runner loads as
//! built-in TAs, or, built with `dynamic-tas`, as dynamic ones.
//!
//! [`Optee`] stands in for the normal world's OP-TEE driver (Linux's), for
//! the test client: each request becomes an OP-TEE message in its shared
//! memory, sent with `CALL_WITH_REGD_ARG`, and its RPCs are answered as
//! tee-supplicant and the driver do, the TAs loaded from the payload. Its
//! "physical" memory is a buffer of the kernel's ([`Memory`]).

use super::Service;
use crate::payload::Payload;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use litebox_common_optee::envelope::{LDELF_IMAGE, TA_IMAGE};
use litebox_common_optee::{
    OpteeMessageCommand, OpteeMsgArgsHeader, OpteeRpcCommand, OpteeSmcReturnCode, TeeOrigin,
    TeeResult, TeeUuid, optee_msg_args_total_size,
};
use litebox_common_vm_abi::{IDENTITY_LEN, WallClock};
use litebox_hal::clock::Clock;
use litebox_platform_vm_kernel::VmKernel;
use litebox_shim_vm_kernel::optee::smc::{BadAddress, NormalWorld};
use litebox_shim_vm_kernel::optee::{Completion, EntryFunc, InParam, Invocation, OutParam};
use litebox_shim_vm_kernel::{Process, ProcessConfig, ProcessTimer};
use spin::mutex::SpinMutex;
use zerocopy::{FromBytes, IntoBytes as _};

const PAGE: u64 = PAGE_BYTES as u64;
const PAGE_BYTES: usize = 4096;
/// The normal world's memory: its "physical" addresses start here.
const BASE: u64 = 0x10_0000_0000;
/// Enough for the largest test TA, and a request's buffers, up to one past
/// the service's largest memref.
const SIZE: usize = 32 << 20;
/// The SMC arguments' page.
const SMC_ARGS: u64 = BASE;
/// The page of the registered shared memory messages go in, and its page
/// list.
const MESSAGE_LIST: u64 = BASE + PAGE;
const MESSAGE: u64 = BASE + 2 * PAGE;
const MESSAGE_SHM: u64 = 1;
/// Where a request's buffers go.
const FREE: u64 = BASE + 3 * PAGE;

const SMC_CALL_WITH_REGD_ARG: u64 = 0x13;
const SMC_RETURN_FROM_RPC: u64 = 0x3;

/// `OPTEE_MSG_ATTR_*`.
const VALUE_INPUT: u64 = 0x1;
const VALUE_OUTPUT: u64 = 0x2;
const VALUE_INOUT: u64 = 0x3;
const TMEM_INPUT: u64 = 0x9;
const TMEM_OUTPUT: u64 = 0xa;
const TMEM_INOUT: u64 = 0xb;
const META: u64 = 1 << 8;
const NONCONTIG: u64 = 1 << 9;

/// The normal world's memory (see the module docs).
pub struct Memory(SpinMutex<Box<[u8]>>);

impl Memory {
    fn range(address: u64, len: usize) -> Result<core::ops::Range<usize>, BadAddress> {
        let start = usize::try_from(address.checked_sub(BASE).ok_or(BadAddress)?)
            .map_err(|_| BadAddress)?;
        let end = start.checked_add(len).filter(|&end| end <= SIZE);
        end.map(|end| start..end).ok_or(BadAddress)
    }

    fn read(&self, address: u64, buffer: &mut [u8]) -> Result<(), BadAddress> {
        let range = Self::range(address, buffer.len())?;
        buffer.copy_from_slice(&self.0.lock()[range]);
        Ok(())
    }

    fn write(&self, address: u64, data: &[u8]) -> Result<(), BadAddress> {
        let range = Self::range(address, data.len())?;
        self.0.lock()[range].copy_from_slice(data);
        Ok(())
    }

    fn read_vec(&self, address: u64, len: usize) -> Vec<u8> {
        let mut bytes = vec![0; len];
        self.read(address, &mut bytes)
            .expect("in the normal world's memory");
        bytes
    }

    fn write_bytes(&self, address: u64, data: &[u8]) {
        self.write(address, data)
            .expect("in the normal world's memory");
    }

    fn u64(&self, address: u64) -> u64 {
        u64::read_from_bytes(&self.read_vec(address, 8)).expect("8 bytes")
    }

    fn u32(&self, address: u64) -> u32 {
        u32::read_from_bytes(&self.read_vec(address, 4)).expect("4 bytes")
    }
}

impl NormalWorld for &'static Memory {
    fn read(&self, address: u64, buffer: &mut [u8]) -> Result<(), BadAddress> {
        Memory::read(self, address, buffer)
    }

    fn write(&self, address: u64, data: &[u8]) -> Result<(), BadAddress> {
        Memory::write(self, address, data)
    }
}

pub struct Request {
    /// The `OpenSession` target.
    pub ta: TeeUuid,
    pub invocation: Invocation,
}

pub struct Optee {
    service: litebox_shim_vm_kernel::optee::smc::Service<&'static Memory, Process>,
    memory: &'static Memory,
    /// The TAs tee-supplicant would load, by UUID.
    tas: BTreeMap<TeeUuid, &'static [u8]>,
    /// Bump allocation of a request's buffers, from [`FREE`].
    next: u64,
    /// Shared memory allocated for RPCs, by reference: its data's address.
    rpc_shm: BTreeMap<u64, u64>,
    next_shm: u64,
}

impl Optee {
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
    ) -> Self {
        let file = |name| {
            payload
                .file(name)
                .unwrap_or_else(|| panic!("payload has no {name}"))
        };
        let (runner, ldelf) = (file("runner.elf"), file("ldelf.elf"));
        let mut tas = BTreeMap::new();
        for (name, image) in payload.files_under("tas/") {
            let Some(name) = name.strip_suffix(".elf") else {
                continue;
            };
            let head = litebox_common_optee::parse_ta_head(image)
                .unwrap_or_else(|| panic!("malformed TA header: {name}"));
            litebox_util_log::info!(name:% = name, uuid:? = head.uuid; "TA");
            assert!(
                tas.insert(head.uuid, image).is_none(),
                "two TAs with UUID {:?}",
                head.uuid
            );
        }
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
        let mut optee = Self {
            service: litebox_shim_vm_kernel::optee::smc::Service::new(memory, spawn),
            memory,
            tas,
            next: FREE,
            rpc_shm: BTreeMap::new(),
            next_shm: MESSAGE_SHM + 1,
        };
        optee.register_message_shm();
        optee
    }

    /// Live TA instances, for tests.
    pub fn instance_count(&self) -> usize {
        self.service.instance_count()
    }

    /// `len` bytes of fresh memory, page-aligned.
    fn allocate(&mut self, len: usize) -> u64 {
        let address = self.next;
        self.next = (address + len as u64).next_multiple_of(PAGE);
        assert!(
            self.next <= BASE + SIZE as u64,
            "the normal world's memory is full"
        );
        address
    }

    /// The SMC `args`, and, while it returns RPCs, the returns from them:
    /// its last results.
    fn smc(&mut self, mut args: [u64; 9]) -> [u64; 9] {
        loop {
            self.memory.write_bytes(SMC_ARGS, args.as_bytes());
            self.service
                .handle(SMC_ARGS)
                .expect("the SMC arguments' page is the normal world's");
            let results =
                <[u64; 9]>::read_from_bytes(&self.memory.read_vec(SMC_ARGS, 72)).expect("9 words");
            match results[0] {
                code if code == OpteeSmcReturnCode::RpcCmd as u64 => {
                    self.rpc();
                    args = [
                        SMC_RETURN_FROM_RPC,
                        results[1],
                        results[2],
                        results[3],
                        0,
                        0,
                        0,
                        0,
                        0,
                    ];
                }
                // Another CPU's call holds the TA: as the Linux driver, again.
                code if code == OpteeSmcReturnCode::EThreadLimit as u64 => {}
                _ => return results,
            }
        }
    }

    /// Registers the message page (`REGISTER_SHM`), with `CALL_WITH_ARG`.
    fn register_message_shm(&mut self) {
        let mut list = vec![0u64; 512];
        list[0] = MESSAGE;
        self.memory.write_bytes(MESSAGE_LIST, list.as_bytes());
        let message = message(
            OpteeMessageCommand::RegisterShm as u32,
            0,
            0,
            &[[TMEM_INPUT | NONCONTIG, MESSAGE_LIST, PAGE, MESSAGE_SHM]],
        );
        let at = self.allocate(message.len());
        self.memory.write_bytes(at, &message);
        let results = self.smc([0x4, at >> 32, at & 0xffff_ffff, 0, 0, 0, 0, 0, 0]);
        assert_eq!(results[0], 0, "message memory registration");
        assert_eq!(self.memory.u32(at + 20), 0, "message memory registration");
        self.next = FREE;
    }

    /// A page list of `pages`, as the Linux driver's `optee_fill_pages_list`:
    /// list pages of 511 page addresses, then the next list page's.
    fn page_list(&mut self, pages: &[u64]) -> u64 {
        const ENTRIES: usize = PAGE_BYTES / 8 - 1;
        let chunks: Vec<&[u64]> = pages.chunks(ENTRIES).collect();
        let lists: Vec<u64> = chunks.iter().map(|_| self.allocate(PAGE_BYTES)).collect();
        for (index, (chunk, &list)) in chunks.iter().zip(&lists).enumerate() {
            let mut entries = [0u64; ENTRIES + 1];
            entries[..chunk.len()].copy_from_slice(chunk);
            entries[ENTRIES] = lists.get(index + 1).copied().unwrap_or(0);
            self.memory.write_bytes(list, entries.as_bytes());
        }
        lists[0]
    }

    /// Answers the RPC after the message, as tee-supplicant and the driver
    /// do.
    fn rpc(&mut self) {
        let num_params = self.memory.u32(MESSAGE + 28);
        let rpc = MESSAGE + optee_msg_args_total_size(num_params) as u64;
        let param = |index: u64, word: u64| rpc + 32 + index * 32 + word * 8;
        let command = self.memory.u32(rpc);
        let result = if command == OpteeRpcCommand::LoadTa as u32 {
            let uuid = TeeUuid::from_u64_array([
                self.memory.u64(param(0, 1)),
                self.memory.u64(param(0, 2)),
            ]);
            match self.tas.get(&uuid).copied() {
                // Its size, or, in the memory given, its image.
                Some(image) if self.memory.u64(param(1, 0)) == TMEM_OUTPUT => {
                    self.memory
                        .write_bytes(param(1, 2), &(image.len() as u64).to_le_bytes());
                    TeeResult::Success
                }
                Some(image) => {
                    let shm_ref = self.memory.u64(param(1, 3));
                    let data = self.rpc_shm[&shm_ref] + self.memory.u64(param(1, 1));
                    self.memory.write_bytes(data, image);
                    TeeResult::Success
                }
                None => TeeResult::ItemNotFound,
            }
        } else if command == OpteeRpcCommand::ShmAlloc as u32 {
            let size = usize::try_from(self.memory.u64(param(0, 2))).expect("a size");
            let data = self.allocate(size);
            let pages: Vec<u64> = (0..(size as u64).div_ceil(PAGE))
                .map(|page| data + page * PAGE)
                .collect();
            let list = self.page_list(&pages);
            let shm_ref = self.next_shm;
            self.next_shm += 1;
            self.rpc_shm.insert(shm_ref, data);
            self.memory.write_bytes(
                param(0, 0),
                [TMEM_OUTPUT | NONCONTIG, list, size as u64, shm_ref].as_bytes(),
            );
            TeeResult::Success
        } else if command == OpteeRpcCommand::ShmFree as u32 {
            self.rpc_shm.remove(&self.memory.u64(param(0, 2)));
            TeeResult::Success
        } else {
            TeeResult::NotSupported
        };
        self.memory
            .write_bytes(rpc + 20, &(result as u32).to_le_bytes());
    }
}

/// A message: its header, then `[attr, a, b, c]` per parameter.
fn message(cmd: u32, func: u32, session: u32, params: &[[u64; 4]]) -> Vec<u8> {
    let header = OpteeMsgArgsHeader {
        cmd,
        func,
        session,
        cancel_id: 0,
        pad: 0,
        ret: 0,
        ret_origin: 0,
        num_params: u32::try_from(params.len()).expect("a few parameters"),
    };
    let mut bytes = header.as_bytes().to_vec();
    bytes.extend_from_slice(params.as_flattened().as_bytes());
    bytes
}

impl Service for Optee {
    type Request = Request;
    type Reply = Completion;

    fn call(&mut self, request: Request) -> Completion {
        let Request { ta, invocation } = request;
        self.next = FREE;
        let (cmd, meta) = match invocation.func {
            EntryFunc::OpenSession => {
                let [a, b] = ta.to_u64_array();
                let [client_a, client_b] = invocation.client_uuid.to_u64_array();
                let login = u64::from(invocation.login as u32);
                (
                    OpteeMessageCommand::OpenSession,
                    vec![
                        [META | VALUE_INPUT, a, b, 0],
                        [META | VALUE_INPUT, client_a, client_b, login],
                    ],
                )
            }
            EntryFunc::InvokeCommand => (OpteeMessageCommand::InvokeCommand, Vec::new()),
            EntryFunc::CloseSession => (OpteeMessageCommand::CloseSession, Vec::new()),
        };
        let skip = meta.len() as u64;
        let mut params = meta;
        // A memref's buffer, and its capacity.
        let mut buffers = [None; 4];
        if invocation.func != EntryFunc::CloseSession {
            for (index, param) in invocation.params.iter().enumerate() {
                let mut buffer = |data: &[u8], capacity: usize| {
                    // A NULL memref, for no capacity, as the client passes one.
                    if capacity == 0 {
                        return 0;
                    }
                    let address = self.allocate(capacity);
                    self.memory.write_bytes(address, data);
                    buffers[index] = Some((address, capacity));
                    address
                };
                params.push(match param {
                    InParam::None => [0; 4],
                    &InParam::ValueInput { a, b } => [VALUE_INPUT, a, b, 0],
                    InParam::ValueOutput => [VALUE_OUTPUT, 0, 0, 0],
                    &InParam::ValueInout { a, b } => [VALUE_INOUT, a, b, 0],
                    InParam::MemrefInput(data) => {
                        let size = data.len();
                        [TMEM_INPUT, buffer(data, size), size as u64, 0]
                    }
                    &InParam::MemrefOutput { capacity } => {
                        [TMEM_OUTPUT, buffer(&[], capacity), capacity as u64, 0]
                    }
                    InParam::MemrefInout { data, capacity } => {
                        [TMEM_INOUT, buffer(data, *capacity), *capacity as u64, 0]
                    }
                });
            }
        }
        let message = message(cmd as u32, invocation.cmd_id, invocation.session, &params);
        // The RPC message after it starts zeroed.
        self.memory.write_bytes(MESSAGE, &[0; PAGE_BYTES]);
        self.memory.write_bytes(MESSAGE, &message);
        let results = self.smc([SMC_CALL_WITH_REGD_ARG, 0, MESSAGE_SHM, 0, 0, 0, 0, 0, 0]);
        if results[0] != 0 {
            litebox_util_log::warn!(code:% = format_args!("{:#x}", results[0]); "OP-TEE SMC failed");
            return Completion {
                result: TeeResult::CommunicationError as u32,
                origin: *TeeOrigin::Comms.value(),
                session: 0,
                params: Default::default(),
            };
        }
        let word = |index: u64, word: u64| self.memory.u64(MESSAGE + 32 + index * 32 + word * 8);
        let mut out: [OutParam; 4] = Default::default();
        for (index, (param, out)) in invocation.params.iter().zip(&mut out).enumerate() {
            let wire = index as u64 + skip;
            *out = match param {
                InParam::ValueOutput | InParam::ValueInout { .. } => OutParam::Value {
                    a: word(wire, 1),
                    b: word(wire, 2),
                },
                InParam::MemrefOutput { .. } | InParam::MemrefInout { .. } => {
                    let size = word(wire, 2);
                    // A short buffer holds no output.
                    let data = match buffers[index] {
                        Some((address, capacity))
                            if usize::try_from(size).is_ok_and(|size| size <= capacity) =>
                        {
                            self.memory
                                .read_vec(address, usize::try_from(size).unwrap())
                        }
                        _ => Vec::new(),
                    };
                    OutParam::Memref { data, size }
                }
                _ => OutParam::None,
            };
        }
        Completion {
            result: self.memory.u32(MESSAGE + 20),
            origin: self.memory.u32(MESSAGE + 24),
            session: self.memory.u32(MESSAGE + 8),
            params: out,
        }
    }
}
