// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The service as the Linux OP-TEE driver drives it, over fake normal-world
//! memory and fake TA instances.

use super::*;
use alloc::sync::Arc;
use litebox_common_optee::{OpteeMsgArgsHeader, OpteeRpcCommand};

const PAGE: u64 = PAGE_SIZE as u64;

/// Pages of normal-world memory, created as written.
#[derive(Default)]
struct Memory(SpinMutex<BTreeMap<u64, Box<[u8; PAGE_SIZE]>>>);

impl NormalWorld for Arc<Memory> {
    fn read(&self, address: u64, buffer: &mut [u8]) -> Result<(), BadAddress> {
        let pages = self.0.lock();
        for (i, byte) in buffer.iter_mut().enumerate() {
            let at = address + i as u64;
            *byte = pages.get(&(at - at % PAGE)).ok_or(BadAddress)?[(at % PAGE) as usize];
        }
        Ok(())
    }

    fn write(&self, address: u64, data: &[u8]) -> Result<(), BadAddress> {
        let mut pages = self.0.lock();
        for (i, &byte) in data.iter().enumerate() {
            let at = address + i as u64;
            pages
                .entry(at - at % PAGE)
                .or_insert_with(|| Box::new([0; PAGE_SIZE]))[(at % PAGE) as usize] = byte;
        }
        Ok(())
    }
}

impl Memory {
    fn read(self: &Arc<Self>, address: u64, len: usize) -> Vec<u8> {
        let mut buffer = vec![0; len];
        NormalWorld::read(self, address, &mut buffer).unwrap();
        buffer
    }

    fn write(self: &Arc<Self>, address: u64, data: &[u8]) {
        NormalWorld::write(self, address, data).unwrap();
    }

    fn u64(self: &Arc<Self>, address: u64) -> u64 {
        u64::from_le_bytes(self.read(address, 8).try_into().unwrap())
    }

    fn set_u32(self: &Arc<Self>, address: u64, value: u32) {
        self.write(address, &value.to_le_bytes());
    }
}

/// What the fake instances saw, in order.
#[derive(Default)]
struct Log {
    spawned: Vec<(TeeUuid, usize)>,
    invocations: Vec<Invocation>,
}

/// Its sessions' local ID is 7. Invoke: param 0's input, reversed, comes back
/// in param 1, with its size; param 2's `a` plus 1; param 3, `(5, 6)`. Command
/// 2: param 1's size is past its capacity, a short buffer, or, with
/// `success`, a lie.
struct FakeTa(Arc<SpinMutex<Log>>);

impl InstanceProcess for FakeTa {
    type Dead = ();

    fn call(&mut self, invocation: Invocation) -> Result<Completion, ()> {
        self.0.lock().invocations.push(invocation.clone());
        let mut params: [OutParam; NUM_PARAMS] = Default::default();
        let mut result = TeeResult::Success;
        if invocation.func == EntryFunc::InvokeCommand {
            let input = match &invocation.params[0] {
                InParam::MemrefInput(data) => data.clone(),
                _ => Vec::new(),
            };
            let capacity = match invocation.params[1] {
                InParam::MemrefOutput { capacity } => capacity,
                _ => 0,
            };
            let mut data: Vec<u8> = input.iter().rev().copied().collect();
            let mut size = data.len() as u64;
            if invocation.cmd_id == 2 {
                size = capacity as u64 + 1;
                result = TeeResult::ShortBuffer;
            }
            if invocation.cmd_id == 3 {
                size = capacity as u64 + 1;
            }
            data.truncate(capacity);
            params[1] = OutParam::Memref { data, size };
            if let InParam::ValueInout { a, b } = invocation.params[2] {
                params[2] = OutParam::Value { a: a + 1, b };
            }
            params[3] = OutParam::Value { a: 5, b: 6 };
        }
        Ok(Completion {
            result: result as u32,
            origin: *TeeOrigin::TrustedApp.value(),
            session: 7,
            params,
        })
    }
}

const SMC_ARGS: u64 = 0x10_000;
/// A message by physical address.
const MESSAGE: u64 = 0x30_000;
/// Registered shared memory for messages: its page list, and its page.
const MESSAGE_SHM_LIST: u64 = 0x20_000;
const MESSAGE_SHM_PAGE: u64 = 0x21_000;
const MESSAGE_SHM: u64 = 0x1111;
/// The shared memory the driver allocates for a TA image: list, then pages.
const IMAGE_SHM_LIST: u64 = 0x100_000;
const IMAGE_SHM: u64 = 0x2222;
/// Memrefs' buffers.
const INPUT: u64 = 0x50_ff8;
const OUTPUT: u64 = 0x60_000;

const VALUE_INPUT: u64 = 0x1;
const VALUE_OUTPUT: u64 = 0x2;
const VALUE_INOUT: u64 = 0x3;
const TMEM_INPUT: u64 = 0x9;
const TMEM_OUTPUT: u64 = 0xa;
const META: u64 = 1 << 8;
const NONCONTIG: u64 = 1 << 9;

const HELLO_TA: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../litebox_runner_optee_on_linux_userland/tests/hello-ta.elf"
));

fn hello_uuid() -> TeeUuid {
    litebox_common_optee::parse_ta_head(HELLO_TA).unwrap().uuid
}

struct Driver {
    memory: Arc<Memory>,
    service: Service<Arc<Memory>, FakeTa>,
    log: Arc<SpinMutex<Log>>,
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
        num_params: u32::try_from(params.len()).unwrap(),
    };
    let mut bytes = header.as_bytes().to_vec();
    bytes.extend_from_slice(params.as_flattened().as_bytes());
    bytes
}

fn open_params(ta: TeeUuid) -> [[u64; 4]; 2] {
    let [a, b] = ta.to_u64_array();
    [
        [META | VALUE_INPUT, a, b, 0],
        // The public login: the client's UUID is ignored.
        [META | VALUE_INPUT, 0x55, 0x66, 0],
    ]
}

impl Driver {
    fn new() -> Self {
        let memory = Arc::new(Memory::default());
        let log = Arc::new(SpinMutex::new(Log::default()));
        let spawned = log.clone();
        let service = Service::new(
            memory.clone(),
            Box::new(move |uuid: &TeeUuid, image: &[u8]| {
                spawned.lock().spawned.push((*uuid, image.len()));
                Ok(FakeTa(spawned.clone()))
            }),
        );
        Self {
            memory,
            service,
            log,
        }
    }

    /// The SMC with `args`; its returned arguments.
    fn smc(&self, args: [u64; 9]) -> [u64; 9] {
        self.memory.write(SMC_ARGS, args.as_bytes());
        self.service.handle(SMC_ARGS).unwrap();
        <[u64; 9]>::read_from_bytes(&self.memory.read(SMC_ARGS, 72)).unwrap()
    }

    fn call_with_arg(&self, message: &[u8]) -> [u64; 9] {
        self.memory.write(MESSAGE, message);
        self.smc([0x4, MESSAGE >> 32, MESSAGE & 0xffff_ffff, 0, 0, 0, 0, 0, 0])
    }

    fn call_with_regd_arg(&self, message: &[u8]) -> [u64; 9] {
        self.memory.write(MESSAGE_SHM_PAGE, message);
        self.smc([0x13, 0, MESSAGE_SHM, 0, 0, 0, 0, 0, 0])
    }

    /// Registers `pages`, of `len` bytes from `offset` in the first, with its
    /// page list at `list`.
    fn register(&self, shm_ref: u64, list: u64, pages: &[u64], offset: u64, len: u64) -> u64 {
        self.write_page_list(list, pages);
        let reply = self.call_with_arg(&message(
            OpteeMessageCommand::RegisterShm as u32,
            0,
            0,
            &[[TMEM_INPUT | NONCONTIG, list + offset, len, shm_ref]],
        ));
        assert_eq!(reply[0], OpteeSmcReturnCode::Ok as u64);
        self.ret(MESSAGE)
    }

    fn write_page_list(&self, list: u64, pages: &[u64]) {
        let mut entries = vec![0u64; PAGE_SIZE / 8];
        entries[..pages.len()].copy_from_slice(pages);
        self.memory.write(list, entries.as_bytes());
    }

    fn ret(&self, message: u64) -> u64 {
        u64::from(u32::from_le_bytes(
            self.memory.read(message + 20, 4).try_into().unwrap(),
        ))
    }

    fn session(&self, message: u64) -> u32 {
        u32::from_le_bytes(self.memory.read(message + 8, 4).try_into().unwrap())
    }

    /// The `[attr, a, b, c]` of parameter `index` of the message at `message`.
    fn param(&self, message: u64, index: u64) -> [u64; 4] {
        core::array::from_fn(|word| self.memory.u64(message + 32 + index * 32 + word as u64 * 8))
    }

    /// The RPC message after an `OpenSession` (two parameters) in the
    /// registered message memory.
    fn rpc() -> u64 {
        MESSAGE_SHM_PAGE + optee_msg_args_total_size(2) as u64
    }

    fn rpc_cmd(&self) -> u32 {
        u32::from_le_bytes(self.memory.read(Self::rpc(), 4).try_into().unwrap())
    }

    /// Returns from the RPC `id`, its result success.
    fn return_from_rpc(&self, id: u64) -> [u64; 9] {
        self.memory.set_u32(Self::rpc() + 20, 0);
        self.smc([0x3, 0, 0, id, 0, 0, 0, 0, 0])
    }

    /// Opens a session to the TA in `image`, loaded as the driver does
    /// (`LOAD_TA`, `SHM_ALLOC`, `LOAD_TA`, `SHM_FREE`); the session.
    fn open_loading(&self, image: &[u8]) -> u32 {
        let (result, session) = self.try_open_loading(image);
        assert_eq!(result, 0);
        session
    }

    /// As [`Self::open_loading`]; the result and the session.
    fn try_open_loading(&self, image: &[u8]) -> (u64, u32) {
        let ta = hello_uuid();
        let reply = self.call_with_regd_arg(&message(0, 0, 0, &open_params(ta)));
        assert_eq!(reply[0], OpteeSmcReturnCode::RpcCmd as u64);
        let id = reply[3];
        assert_eq!(self.rpc_cmd(), OpteeRpcCommand::LoadTa as u32);
        assert_eq!(self.param(Self::rpc(), 0)[1..3], ta.to_u64_array());
        // The size, in the second parameter's TMEM.
        self.memory.write(
            Self::rpc() + 32 + 32 + 16,
            &(image.len() as u64).to_le_bytes(),
        );
        let reply = self.return_from_rpc(id);
        assert_eq!(reply[0], OpteeSmcReturnCode::RpcCmd as u64);
        assert_eq!(reply[3], id);
        assert_eq!(self.rpc_cmd(), OpteeRpcCommand::ShmAlloc as u32);
        assert_eq!(self.param(Self::rpc(), 0)[2], image.len() as u64);
        // Noncontiguous pages, from the page after the list on.
        let pages: Vec<u64> = (1..=(image.len() as u64).div_ceil(PAGE))
            .map(|page| IMAGE_SHM_LIST + page * PAGE)
            .collect();
        assert!(pages.len() < PAGE_SIZE / 8);
        self.write_page_list(IMAGE_SHM_LIST, &pages);
        self.memory.write(
            Self::rpc() + 32,
            [
                TMEM_OUTPUT | NONCONTIG,
                IMAGE_SHM_LIST,
                image.len() as u64,
                IMAGE_SHM,
            ]
            .as_bytes(),
        );
        let reply = self.return_from_rpc(id);
        assert_eq!(reply[0], OpteeSmcReturnCode::RpcCmd as u64);
        assert_eq!(self.rpc_cmd(), OpteeRpcCommand::LoadTa as u32);
        assert_eq!(
            self.param(Self::rpc(), 1)[1..],
            [0, image.len() as u64, IMAGE_SHM]
        );
        for (page, chunk) in pages.iter().zip(image.chunks(PAGE_SIZE)) {
            self.memory.write(*page, chunk);
        }
        let reply = self.return_from_rpc(id);
        assert_eq!(reply[0], OpteeSmcReturnCode::RpcCmd as u64);
        assert_eq!(self.rpc_cmd(), OpteeRpcCommand::ShmFree as u32);
        assert_eq!(self.param(Self::rpc(), 0)[2], IMAGE_SHM);
        let reply = self.return_from_rpc(id);
        assert_eq!(reply[0], OpteeSmcReturnCode::Ok as u64);
        (self.ret(MESSAGE_SHM_PAGE), self.session(MESSAGE_SHM_PAGE))
    }

    fn with_message_shm() -> Self {
        let driver = Self::new();
        assert_eq!(
            driver.register(MESSAGE_SHM, MESSAGE_SHM_LIST, &[MESSAGE_SHM_PAGE], 0, PAGE),
            0
        );
        driver
    }
}

#[test]
fn plain_smcs_answer_in_registers() {
    let driver = Driver::new();
    let reply = driver.smc([0x9, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(reply[0], OpteeSmcReturnCode::Ok as u64);
    assert_eq!(reply[1], (1 << 2) | (1 << 4) | (1 << 6));
    assert_eq!(reply[3], OpteeRpcArgs::MAX_RPC_ARG_PARAM_COUNT as u64);
    let reply = driver.smc([0x0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(reply[..4], OPTEE_MSG_OS_OPTEE_UUID.map(u64::from));
    let reply = driver.smc([0x7777, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_ne!(reply[0], OpteeSmcReturnCode::Ok as u64);
}

#[test]
fn a_session_opens_with_a_ta_the_normal_world_loads() {
    let driver = Driver::with_message_shm();
    let session = driver.open_loading(HELLO_TA);
    assert_ne!(session, 0);
    assert_eq!(driver.service.instance_count(), 1);
    let log = driver.log.lock();
    assert_eq!(log.spawned, [(hello_uuid(), HELLO_TA.len())]);
    let open = &log.invocations[0];
    assert_eq!(open.func, EntryFunc::OpenSession);
    assert_eq!(open.login, TeeLogin::Public);
    assert_eq!(open.client_uuid, TeeUuid::NIL);
    // The image's memory is forgotten.
    assert!(!driver.service.shm.lock().contains_key(&IMAGE_SHM));
    assert!(driver.service.rpcs.lock().live.is_empty());
}

#[test]
fn invocations_carry_memrefs_and_values_both_ways() {
    let driver = Driver::with_message_shm();
    let session = driver.open_loading(HELLO_TA);
    // Across a page boundary.
    driver.memory.write(INPUT, b"0123456789");
    driver.memory.write(OUTPUT, &[0xee; 16]);
    let reply = driver.call_with_arg(&message(
        OpteeMessageCommand::InvokeCommand as u32,
        1,
        session,
        &[
            [TMEM_INPUT, INPUT, 10, 0],
            [TMEM_OUTPUT, OUTPUT, 12, 0],
            [VALUE_INOUT, 41, 2, 3],
            [VALUE_OUTPUT, 0, 0, 9],
        ],
    ));
    assert_eq!(reply[0], OpteeSmcReturnCode::Ok as u64);
    assert_eq!(driver.ret(MESSAGE), 0);
    assert_eq!(driver.memory.read(OUTPUT, 12), b"9876543210\xee\xee");
    assert_eq!(driver.param(MESSAGE, 1)[2], 10);
    // `c` is kept.
    assert_eq!(driver.param(MESSAGE, 2)[1..], [42, 2, 3]);
    assert_eq!(driver.param(MESSAGE, 3)[1..], [5, 6, 9]);
    let log = driver.log.lock();
    let invoke = log.invocations.last().unwrap();
    // The instance sees its own session.
    assert_eq!(invoke.session, 7);
    assert_eq!(invoke.cmd_id, 1);
    assert!(matches!(&invoke.params[0], InParam::MemrefInput(data) if data == b"0123456789"));
    assert!(matches!(
        invoke.params[1],
        InParam::MemrefOutput { capacity: 12 }
    ));
}

#[test]
fn a_size_past_the_buffer_is_reported_only_short() {
    let driver = Driver::with_message_shm();
    let session = driver.open_loading(HELLO_TA);
    let invoke = |cmd| {
        driver.call_with_arg(&message(
            OpteeMessageCommand::InvokeCommand as u32,
            cmd,
            session,
            &[[TMEM_INPUT, INPUT, 4, 0], [TMEM_OUTPUT, OUTPUT, 2, 0]],
        ))
    };
    driver.memory.write(INPUT, b"abcd");
    let reply = invoke(2);
    assert_eq!(reply[0], OpteeSmcReturnCode::Ok as u64);
    assert_eq!(driver.ret(MESSAGE), TeeResult::ShortBuffer as u64);
    assert_eq!(driver.param(MESSAGE, 1)[2], 3);
    // A success whose size the client would trust past its buffer.
    let reply = invoke(3);
    assert_eq!(reply[0], OpteeSmcReturnCode::EBadAddr as u64);
}

#[test]
fn registered_memrefs_are_views_of_their_shared_memory() {
    let driver = Driver::with_message_shm();
    let session = driver.open_loading(HELLO_TA);
    // Two pages out of order, from offset 0x10.
    let pages = [0x80_000, 0x70_000];
    driver.register(0x3333, 0x90_000, &pages, 0x10, 2 * PAGE - 0x10);
    // The view crosses from the first page to the second.
    driver.memory.write(0x80_ffe, b"xy");
    driver.memory.write(0x70_000, b"zw");
    // `[attr, offs, size, shm_ref]`.
    let rmem_input = 0x5;
    let reply = driver.call_with_arg(&message(
        OpteeMessageCommand::InvokeCommand as u32,
        1,
        session,
        &[
            [rmem_input, PAGE - 0x12, 4, 0x3333],
            [TMEM_OUTPUT, OUTPUT, 4, 0],
        ],
    ));
    assert_eq!(reply[0], OpteeSmcReturnCode::Ok as u64);
    assert_eq!(driver.memory.read(OUTPUT, 4), b"wzyx");
    // Past the registered memory, or too large.
    for (offset, size) in [(2 * PAGE - 0x12, 4), (0, 16 << 20)] {
        let reply = driver.call_with_arg(&message(
            OpteeMessageCommand::InvokeCommand as u32,
            1,
            session,
            &[[rmem_input, offset, size, 0x3333]],
        ));
        assert_eq!(reply[0], OpteeSmcReturnCode::Ok as u64);
        assert_eq!(driver.ret(MESSAGE), TeeResult::BadParameters as u64);
    }
    // Unregistered, it is gone.
    let rmem_output = 0x6;
    driver.call_with_arg(&message(
        OpteeMessageCommand::UnregisterShm as u32,
        0,
        0,
        &[[rmem_output, 0, 0, 0x3333]],
    ));
    assert_eq!(driver.ret(MESSAGE), 0);
    assert!(!driver.service.shm.lock().contains_key(&0x3333));
}

#[test]
fn a_ta_loads_only_through_registered_message_memory() {
    let driver = Driver::new();
    // No RPC message: the TA is not found.
    let reply = driver.call_with_arg(&message(0, 0, 0, &open_params(hello_uuid())));
    assert_eq!(reply[0], OpteeSmcReturnCode::Ok as u64);
    assert_eq!(driver.ret(MESSAGE), TeeResult::ItemNotFound as u64);
    // An RPC message, but no registered memory to identify the call by.
    driver
        .memory
        .write(MESSAGE, &message(0, 0, 0, &open_params(hello_uuid())));
    driver.memory.write(
        MESSAGE + optee_msg_args_total_size(2) as u64,
        &message(0, 0, 0, &[[0; 4]; 2]),
    );
    let reply = driver.smc([0x12, 0, MESSAGE, 0, 0, 0, 0, 0, 0]);
    assert_eq!(reply[0], OpteeSmcReturnCode::EBadCmd as u64);
    assert_eq!(driver.log.lock().spawned, []);
}

#[test]
fn an_image_of_another_ta_is_refused() {
    let driver = Driver::with_message_shm();
    let mut image = HELLO_TA.to_vec();
    // Not an ELF.
    image[0] = 0;
    let (result, session) = driver.try_open_loading(&image);
    assert_eq!(result, TeeResult::SecurityError as u64);
    assert_eq!(session, 0);
    assert_eq!(driver.log.lock().spawned, []);
}

#[test]
fn a_return_from_an_unknown_rpc_fails() {
    let driver = Driver::with_message_shm();
    let reply = driver.smc([0x3, 0, 0, 77, 0, 0, 0, 0, 0]);
    assert_eq!(reply[0], OpteeSmcReturnCode::EBadCmd as u64);
}

#[test]
fn sessions_close_and_the_device_pta_lists_nothing() {
    let driver = Driver::with_message_shm();
    let session = driver.open_loading(HELLO_TA);
    driver.call_with_arg(&message(
        OpteeMessageCommand::CloseSession as u32,
        0,
        session,
        &[],
    ));
    assert_eq!(driver.ret(MESSAGE), 0);
    assert_eq!(driver.service.instance_count(), 0);

    driver.call_with_arg(&message(0, 0, 0, &open_params(DevicePta::UUID)));
    assert_eq!(driver.ret(MESSAGE), 0);
    let pta = driver.session(MESSAGE);
    driver.call_with_arg(&message(
        OpteeMessageCommand::InvokeCommand as u32,
        0,
        pta,
        &[[TMEM_OUTPUT, 0, 0, 0], [0; 4], [0; 4], [0; 4]],
    ));
    assert_eq!(driver.ret(MESSAGE), 0);
    assert_eq!(driver.param(MESSAGE, 0)[2], 0);
    driver.call_with_arg(&message(
        OpteeMessageCommand::CloseSession as u32,
        0,
        pta,
        &[],
    ));
    assert_eq!(driver.ret(MESSAGE), 0);
    // No instance ran for it.
    assert_eq!(driver.log.lock().spawned.len(), 1);
}
