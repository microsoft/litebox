// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Runs LiteBox against an in-process broker.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use litebox::fs::{Context, DirectoryAnchor};
use litebox_broker_core::{
    ObjectRights, PolicyEngine,
    random::{RandomProvider, RandomProviderError},
    stdio::{StdioOutputStream, StdioProvider, StdioProviderError},
    test_platform::TestRawMutex,
};
use litebox_broker_in_process::InProcessBrokerBuilder;
use litebox_broker_protocol::fs::{FileAccessMode, FileMode, FileOpenFlags};
use litebox_broker_protocol::key::{KeyFormat, KeyScope, KeyType, MAX_KEY_TRANSFER_SIZE};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use litebox_platform::sync::{RawMutexProvider, WaitWakerProvider};
use litebox_platform::time::{Instant, SystemTime, TimeProvider};

/// A platform whose clock never advances.
struct TestPlatform;

impl RawMutexProvider for TestPlatform {
    type RawMutex = TestRawMutex;
}

impl WaitWakerProvider for TestPlatform {}

impl TimeProvider for TestPlatform {
    type Instant = TestInstant;
    type SystemTime = TestSystemTime;

    fn now(&self) -> TestInstant {
        TestInstant(Duration::ZERO)
    }

    fn current_time(&self) -> TestSystemTime {
        TestSystemTime::UNIX_EPOCH
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct TestInstant(Duration);

impl Instant for TestInstant {
    fn checked_duration_since(&self, earlier: &Self) -> Option<Duration> {
        self.0.checked_sub(earlier.0)
    }

    fn checked_add(&self, duration: Duration) -> Option<Self> {
        self.0.checked_add(duration).map(Self)
    }

    fn saturating_add(&self, duration: Duration) -> Self {
        Self(self.0.saturating_add(duration))
    }
}

struct TestSystemTime(Duration);

impl SystemTime for TestSystemTime {
    const UNIX_EPOCH: Self = Self(Duration::ZERO);

    fn duration_since(&self, earlier: &Self) -> Result<Duration, Duration> {
        self.0
            .checked_sub(earlier.0)
            .ok_or_else(|| earlier.0.saturating_sub(self.0))
    }
}

/// Standard streams that record what is written to them.
#[derive(Default)]
struct RecordingStdio {
    written: Mutex<Vec<(StdioOutputStream, Vec<u8>)>>,
}

impl StdioProvider for RecordingStdio {
    fn read(&self, _output: &mut dyn ReadBuffer) -> Result<usize, StdioProviderError> {
        Ok(0)
    }

    fn write(
        &self,
        stream: StdioOutputStream,
        input: &dyn WriteBuffer,
    ) -> Result<usize, StdioProviderError> {
        let mut bytes = vec![0; input.len()];
        input.copy_to_slice_at(0, &mut bytes)?;
        self.written.lock().unwrap().push((stream, bytes));
        Ok(input.len())
    }
}

struct FixedRandom;

impl RandomProvider for FixedRandom {
    fn fill(&self, output: &mut [u8]) -> Result<(), RandomProviderError> {
        output.fill(0x5a);
        Ok(())
    }
}

/// Returns a tar archive holding a regular file `path` with `contents`.
fn tar_with_file(path: &str, contents: &[u8]) -> &'static [u8] {
    use tar_core::builder::{EntryBuilder, ExtensionMode, HeaderBuilder};
    let mut builder = EntryBuilder::with_mode(HeaderBuilder::new_ustar(), ExtensionMode::Gnu);
    builder
        .path(path.as_bytes())
        .entry_type(tar_core::EntryType::Regular)
        .mode(0o644)
        .unwrap()
        .size(contents.len() as u64)
        .unwrap();
    let mut archive = builder.finish_bytes();
    archive.extend_from_slice(contents);
    archive.resize(archive.len().next_multiple_of(512) + 1024, 0);
    archive.leak()
}

#[test]
fn litebox_uses_files_stdio_and_session_keys() {
    let stdio = Arc::new(RecordingStdio::default());
    let broker = InProcessBrokerBuilder::new(
        PolicyEngine::with_host_guaranteed_rights(ObjectRights::all()),
        tar_with_file("hello.txt", b"hello from the image\n"),
        stdio.clone(),
        Arc::new(FixedRandom),
    )
    .build(Box::leak(Box::new(TestPlatform)))
    .unwrap();
    let (litebox, _process_id, _thread) = broker.create_root_process().unwrap();
    let key = litebox
        .add_key(KeyScope::Session, KeyType::Data, b"name", b"secret")
        .unwrap();
    let mut output = vec![0xaa; MAX_KEY_TRANSFER_SIZE as usize + 1];
    let len = litebox.read_key(key, KeyFormat::Raw, &mut output).unwrap();
    assert_eq!(&output[..len], b"secret");
    assert!(output[len..].iter().all(|&byte| byte == 0xaa));

    let context = Context::new();

    let file = litebox
        .open_file(
            &context,
            DirectoryAnchor::None,
            "/hello.txt",
            FileAccessMode::ReadOnly,
            FileOpenFlags::NONE,
            FileMode::empty(),
        )
        .unwrap();
    let mut contents = [0; 64];
    let read = file.read(&mut contents[..], None, None).unwrap();
    assert_eq!(&contents[..read], b"hello from the image\n");

    let stdout = litebox
        .open_file(
            &context,
            DirectoryAnchor::None,
            "/dev/stdout",
            FileAccessMode::WriteOnly,
            FileOpenFlags::NONE,
            FileMode::empty(),
        )
        .unwrap();
    let written = stdout.write(&b"hello, console\n"[..], None, None).unwrap();
    assert_eq!(written, 15);
    assert_eq!(
        *stdio.written.lock().unwrap(),
        [(StdioOutputStream::Stdout, b"hello, console\n".to_vec())]
    );
}
