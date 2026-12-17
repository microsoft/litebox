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
    test_support::test_launch,
};
use litebox_broker_in_process::{InProcessBroker, InProcessBrokerBuilder};
use litebox_broker_protocol::ThreadId;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fs::{FileAccessMode, FileMode, FileOpenFlags};
use litebox_broker_protocol::key::{KeyFormat, KeyScope, KeyType, MAX_KEY_TRANSFER_SIZE};
use litebox_broker_protocol::security::{
    CommitRejection, CommitScope, Credential, CredentialRef, Launch, Privileges, SecurityError,
    Term,
};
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

/// Returns a broker serving `rootfs` that writes standard output to `stdio`.
fn broker(rootfs: &'static [u8], stdio: Arc<RecordingStdio>) -> InProcessBroker<TestPlatform> {
    InProcessBrokerBuilder::new(
        PolicyEngine::with_host_guaranteed_rights(ObjectRights::all()),
        rootfs,
        stdio,
        Arc::new(FixedRandom),
    )
    .build(Box::leak(Box::new(TestPlatform)))
    .unwrap()
}

#[test]
fn litebox_reads_and_commits_broker_held_credentials() {
    let broker = broker(tar_with_file("empty", b""), Arc::default());
    let launch = Launch {
        presentation: vec![7, 8],
        ..test_launch()
    };
    let (litebox, _process_id, initial) = broker.create_root_process(launch.clone()).unwrap();
    assert_eq!(litebox.presentation(), [7, 8]);
    let initial_holder = CredentialRef::Thread(ThreadId(initial.id()));
    let (launched, credential) = litebox.read_credential(initial_holder).unwrap();
    assert_eq!(credential, launch.into_parts().0);

    // A new thread shares its creator's credential.
    let thread = litebox.create_thread(initial.id()).unwrap();
    let thread_holder = CredentialRef::Thread(ThreadId(thread.id()));
    let read = |holder| litebox.read_credential(holder);
    assert_eq!(read(thread_holder), Ok((launched, credential.clone())));

    let changed = Credential {
        native: vec![1],
        ..credential.clone()
    };
    let commit = |version, credential: &Credential| {
        litebox
            .commit_credential(initial_holder, version, CommitScope::Holder, credential)
            .unwrap()
    };
    let committed = commit(launched, &changed).unwrap();
    assert_eq!(read(initial_holder), Ok((committed, changed.clone())));
    assert_eq!(read(thread_holder), Ok((launched, credential.clone())));
    assert_eq!(
        commit(launched, &credential),
        Err(CommitRejection::Conflict {
            version: committed,
            credential: Box::new(changed.clone()),
        })
    );
    assert_eq!(
        commit(
            committed,
            &Credential {
                term: Term {
                    privileges: Privileges::READ_ANY,
                    ..changed.term.clone()
                },
                ..changed.clone()
            }
        ),
        Err(CommitRejection::Refused(SecurityError::NotRestriction))
    );

    // The initial thread goes on with the thread's credential, which its sibling still shares.
    let sibling = litebox.create_thread(thread.id()).unwrap();
    thread.take_over_initial().unwrap();
    assert_eq!(read(initial_holder), Ok((launched, credential)));
    assert_eq!(read(thread_holder), Err(ErrorCode::UnknownObject));

    // A shared commit changes the credential of every thread holding it.
    let shared = litebox
        .commit_credential(initial_holder, launched, CommitScope::Shared, &changed)
        .unwrap()
        .unwrap();
    assert_eq!(
        read(CredentialRef::Thread(ThreadId(sibling.id()))),
        Ok((shared, changed))
    );
}

#[test]
fn litebox_uses_files_stdio_and_session_keys() {
    let stdio = Arc::new(RecordingStdio::default());
    let broker = broker(
        tar_with_file("hello.txt", b"hello from the image\n"),
        stdio.clone(),
    );
    let (litebox, _process_id, _thread) = broker.create_root_process(test_launch()).unwrap();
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
