// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A stand-in for the normal world's OP-TEE driver (Linux's, with
//! tee-supplicant): each TA request becomes an OP-TEE message in registered
//! shared memory, sent with `CALL_WITH_REGD_ARG` (its memrefs in physically
//! contiguous buffers, a NULL memref for no capacity), and the SMC's RPCs are
//! answered as tee-supplicant and the driver do: the TAs it was given are
//! loaded (`LOAD_TA`) into shared memory it allocates (`SHM_ALLOC`, with
//! chained page lists, and `SHM_FREE`). A call that finds its TA busy
//! (`OPTEE_SMC_RETURN_ETHREAD_LIMIT`) is made again.
//!
//! Its memory is a region of the normal world's ([`Driver::new`]): the SMC
//! arguments' page, the message's page and its page list, then a request's
//! buffers, allocated anew for each request.

use crate::Tee;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;
use litebox_common_optee::{
    OpteeMessageCommand, OpteeMsgArgsHeader, OpteeRpcCommand, OpteeSmcReturnCode, TeeOrigin,
    TeeResult, TeeUuid, optee_msg_args_total_size,
};
use litebox_shim_vm_kernel::optee::smc::NormalWorld;
use litebox_shim_vm_kernel::optee::{Completion, EntryFunc, InParam, Invocation, OutParam};
use zerocopy::{FromBytes, IntoBytes as _};

const PAGE_BYTES: usize = 4096;
const PAGE: u64 = PAGE_BYTES as u64;

/// The message's registered shared memory.
const MESSAGE_SHM: u64 = 1;

const SMC_CALL_WITH_ARG: u64 = 0x4;
const SMC_RETURN_FROM_RPC: u64 = 0x3;
const SMC_CALL_WITH_REGD_ARG: u64 = 0x13;

/// `OPTEE_MSG_ATTR_*`.
const VALUE_INPUT: u64 = 0x1;
const VALUE_OUTPUT: u64 = 0x2;
const VALUE_INOUT: u64 = 0x3;
const TMEM_INPUT: u64 = 0x9;
const TMEM_OUTPUT: u64 = 0xa;
const TMEM_INOUT: u64 = 0xb;
const META: u64 = 1 << 8;
const NONCONTIG: u64 = 1 << 9;

/// How the driver reaches the secure world.
pub trait Transport {
    /// Makes the SMC whose arguments are in the page at `args`, a physical
    /// address of the normal world's, where its results then are.
    fn smc(&mut self, args: u64);

    /// Live TA instances, for scenarios that check them.
    fn instance_count(&self) -> usize;
}

pub struct Driver<M, T> {
    memory: M,
    transport: T,
    region: Range<u64>,
    /// The TAs tee-supplicant would load, by UUID.
    tas: BTreeMap<TeeUuid, &'static [u8]>,
    /// The next of a request's buffers.
    next: u64,
    /// Shared memory allocated for RPCs, by reference: its data's address.
    rpc_shm: BTreeMap<u64, u64>,
    next_shm: u64,
}

impl<M: NormalWorld, T: Transport> Driver<M, T> {
    /// A driver whose memory is `region` of `memory`, page-aligned, which
    /// loads `tas` (TA images, as `LOAD_TA` returns them); registers its
    /// message's shared memory.
    ///
    /// # Panics
    ///
    /// If `region` is not page-aligned or too small, or the registration
    /// fails.
    pub fn new(
        memory: M,
        transport: T,
        region: Range<u64>,
        tas: impl IntoIterator<Item = &'static [u8]>,
    ) -> Self {
        assert!(
            region.start.is_multiple_of(PAGE) && region.end >= region.start + 4 * PAGE,
            "a page-aligned region of at least 4 pages"
        );
        let tas = tas
            .into_iter()
            .map(|image| {
                let head = litebox_common_optee::parse_ta_head(image).expect("a TA image");
                (head.uuid, image)
            })
            .collect();
        let mut driver = Self {
            memory,
            transport,
            next: region.start + 3 * PAGE,
            region,
            tas,
            rpc_shm: BTreeMap::new(),
            next_shm: MESSAGE_SHM + 1,
        };
        driver.register_message_shm();
        driver
    }

    fn smc_args(&self) -> u64 {
        self.region.start
    }

    fn message_list(&self) -> u64 {
        self.region.start + PAGE
    }

    fn message(&self) -> u64 {
        self.region.start + 2 * PAGE
    }

    fn free(&self) -> u64 {
        self.region.start + 3 * PAGE
    }

    fn read_vec(&self, address: u64, len: usize) -> Vec<u8> {
        let mut bytes = vec![0; len];
        self.memory
            .read(address, &mut bytes)
            .expect("the driver's memory");
        bytes
    }

    fn write(&self, address: u64, data: &[u8]) {
        self.memory
            .write(address, data)
            .expect("the driver's memory");
    }

    fn u64(&self, address: u64) -> u64 {
        u64::read_from_bytes(&self.read_vec(address, 8)).expect("8 bytes")
    }

    fn u32(&self, address: u64) -> u32 {
        u32::read_from_bytes(&self.read_vec(address, 4)).expect("4 bytes")
    }

    /// `len` bytes of fresh memory, page-aligned.
    fn allocate(&mut self, len: usize) -> u64 {
        let address = self.next;
        self.next = (address + len as u64).next_multiple_of(PAGE);
        assert!(self.next <= self.region.end, "the driver's memory is full");
        address
    }

    /// The SMC `args`, and, while it returns RPCs, the returns from them: its
    /// last results.
    fn smc(&mut self, mut args: [u64; 9]) -> [u64; 9] {
        loop {
            self.write(self.smc_args(), args.as_bytes());
            self.transport.smc(self.smc_args());
            let results =
                <[u64; 9]>::read_from_bytes(&self.read_vec(self.smc_args(), 72)).expect("9 words");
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
        let mut list = vec![0u64; PAGE_BYTES / 8];
        list[0] = self.message();
        self.write(self.message_list(), list.as_bytes());
        let message = message(
            OpteeMessageCommand::RegisterShm as u32,
            0,
            0,
            &[[
                TMEM_INPUT | NONCONTIG,
                self.message_list(),
                PAGE,
                MESSAGE_SHM,
            ]],
        );
        let at = self.allocate(message.len());
        self.write(at, &message);
        let results = self.smc([
            SMC_CALL_WITH_ARG,
            at >> 32,
            at & 0xffff_ffff,
            0,
            0,
            0,
            0,
            0,
            0,
        ]);
        assert_eq!(results[0], 0, "message memory registration");
        assert_eq!(self.u32(at + 20), 0, "message memory registration");
        self.next = self.free();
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
            self.write(list, entries.as_bytes());
        }
        lists[0]
    }

    /// Answers the RPC after the message, as tee-supplicant and the driver
    /// do.
    fn rpc(&mut self) {
        let num_params = self.u32(self.message() + 28);
        let rpc = self.message() + optee_msg_args_total_size(num_params) as u64;
        let param = |index: u64, word: u64| rpc + 32 + index * 32 + word * 8;
        let command = self.u32(rpc);
        let result = if command == OpteeRpcCommand::LoadTa as u32 {
            let uuid = TeeUuid::from_u64_array([self.u64(param(0, 1)), self.u64(param(0, 2))]);
            match self.tas.get(&uuid).copied() {
                // Its size, or, in the memory given, its image.
                Some(image) if self.u64(param(1, 0)) == TMEM_OUTPUT => {
                    self.write(param(1, 2), &(image.len() as u64).to_le_bytes());
                    TeeResult::Success
                }
                Some(image) => {
                    let shm_ref = self.u64(param(1, 3));
                    let data = self.rpc_shm[&shm_ref] + self.u64(param(1, 1));
                    self.write(data, image);
                    TeeResult::Success
                }
                None => TeeResult::ItemNotFound,
            }
        } else if command == OpteeRpcCommand::ShmAlloc as u32 {
            let size = usize::try_from(self.u64(param(0, 2))).expect("a size");
            let data = self.allocate(size);
            let pages: Vec<u64> = (0..(size as u64).div_ceil(PAGE))
                .map(|page| data + page * PAGE)
                .collect();
            let list = self.page_list(&pages);
            let shm_ref = self.next_shm;
            self.next_shm += 1;
            self.rpc_shm.insert(shm_ref, data);
            self.write(
                param(0, 0),
                [TMEM_OUTPUT | NONCONTIG, list, size as u64, shm_ref].as_bytes(),
            );
            TeeResult::Success
        } else if command == OpteeRpcCommand::ShmFree as u32 {
            self.rpc_shm.remove(&self.u64(param(0, 2)));
            TeeResult::Success
        } else {
            TeeResult::NotSupported
        };
        self.write(rpc + 20, &(result as u32).to_le_bytes());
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

impl<M: NormalWorld, T: Transport> Tee for Driver<M, T> {
    fn call(&mut self, ta: &TeeUuid, invocation: Invocation) -> Completion {
        self.next = self.free();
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
                    // A NULL memref, for no capacity, as a client passes one.
                    if capacity == 0 {
                        return 0;
                    }
                    let address = self.allocate(capacity);
                    self.write(address, data);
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
        self.write(self.message(), &[0; PAGE_BYTES]);
        self.write(self.message(), &message);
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
        let message = self.message();
        let word = |index: u64, word: u64| self.u64(message + 32 + index * 32 + word * 8);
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
                            self.read_vec(address, usize::try_from(size).unwrap())
                        }
                        _ => Vec::new(),
                    };
                    OutParam::Memref { data, size }
                }
                _ => OutParam::None,
            };
        }
        Completion {
            result: self.u32(message + 20),
            origin: self.u32(message + 24),
            session: self.u32(message + 8),
            params: out,
        }
    }

    fn instance_count(&self) -> usize {
        self.transport.instance_count()
    }
}
