// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker-held credentials.
//!
//! Every broker thread holds a credential object. A new thread shares its creator's object, and
//! a pending child's initial thread holds a copy, a new object with the same credential. Each
//! object state has a [`CredentialVersion`] from one broker-wide counter, so a version never
//! names two states: every new object and every change in place takes a fresh one. A commit
//! names the version it read and takes effect only if the holder still has it.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use litebox_broker_protocol::security::{Credential, CredentialVersion, SecurityError};
use spin::Mutex;

use crate::{BrokerCore, BrokerError, Result};

/// One state of a credential object: its version and the credential it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldCredential {
    /// The state's version.
    pub version: CredentialVersion,
    /// The credential.
    pub credential: Arc<Credential>,
}

/// Why a credential commit did not take effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitError {
    /// The holder no longer has the version the commit names; it holds this state instead.
    Conflict(HeldCredential),
    /// The broker refuses the new credential.
    Refused(SecurityError),
}

/// A credential object, which one or more threads hold.
///
/// No other lock is taken while its lock is held.
pub(crate) struct CredentialObject {
    state: Mutex<HeldCredential>,
}

impl CredentialObject {
    /// Creates an object holding `credential` at a fresh version.
    pub(crate) fn new(core: &BrokerCore, credential: Arc<Credential>) -> Result<Arc<Self>> {
        Ok(Self::with_state(HeldCredential {
            version: core.allocate_credential_version()?,
            credential,
        }))
    }

    /// Creates an object in state `state`, whose version no other object has.
    pub(crate) fn with_state(state: HeldCredential) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(state),
        })
    }

    /// Returns the object's current state.
    pub(crate) fn held(&self) -> HeldCredential {
        self.state.lock().clone()
    }

    /// Creates a new object holding this one's current credential at a fresh version.
    pub(crate) fn copy(&self, core: &BrokerCore) -> Result<Arc<Self>> {
        let credential = Arc::clone(&self.state.lock().credential);
        Self::new(core, credential)
    }

    /// Replaces this object's state with `next` if it still has version `expected`, and
    /// otherwise returns its current state.
    pub(crate) fn replace(
        &self,
        expected: CredentialVersion,
        next: HeldCredential,
    ) -> core::result::Result<(), HeldCredential> {
        let mut state = self.state.lock();
        if state.version != expected {
            return Err(state.clone());
        }
        *state = next;
        Ok(())
    }

    /// Moves `slot` to a new object in state `next` if its current object still has version
    /// `expected`, and otherwise returns that object's current state. The current object stays
    /// locked until `slot` has moved, so no change in place lands between the check and the move.
    pub(crate) fn move_slot(
        slot: &mut Arc<Self>,
        expected: CredentialVersion,
        next: HeldCredential,
    ) -> core::result::Result<(), HeldCredential> {
        let object = Arc::clone(slot);
        let state = object.state.lock();
        if state.version != expected {
            return Err(state.clone());
        }
        *slot = Self::with_state(next);
        drop(state);
        Ok(())
    }
}

/// Takes the next credential version from `next`, the core's counter, which starts at 1.
/// Fails rather than wrapping, so no version is ever reused.
pub(crate) fn allocate_version(next: &AtomicU64) -> Result<CredentialVersion> {
    next.try_update(Ordering::Relaxed, Ordering::Relaxed, |version| {
        version.checked_add(1)
    })
    .map(CredentialVersion)
    .map_err(|_| BrokerError::ResourceExhausted)
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use alloc::vec;
    use core::sync::atomic::{AtomicU64, Ordering};

    use litebox_broker_protocol::process::AllocateChildRequest;
    use litebox_broker_protocol::security::{
        CommitScope, Credential, CredentialRef, CredentialVersion, DomainId, Launch, Principal,
        PrincipalSet, SecurityError, Subject,
    };
    use litebox_broker_protocol::{ProcessId, ThreadId};

    use super::{CommitError, CredentialObject, HeldCredential, allocate_version};
    use crate::process::BrokerProcess;
    use crate::test_support::{TestBroker, TestBrokerBuilder, test_launch};
    use crate::{BrokerError, CallerCredential, ObjectRights, PolicyEngine};

    fn broker_with_launch(launch: Launch) -> TestBroker {
        TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_launch(launch)
        .build()
        .unwrap()
    }

    fn started_root(broker: &TestBroker) -> Arc<BrokerProcess> {
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        root
    }

    fn thread(id: ThreadId) -> CredentialRef {
        CredentialRef::Thread(id)
    }

    /// Allocates a pending child of `parent` created by its thread `creator`.
    fn allocate_child(parent: &BrokerProcess, creator: ThreadId) -> ProcessId {
        parent
            .allocate_child_process(AllocateChildRequest::new(creator))
            .unwrap()
            .process_id
    }

    /// Returns `held`'s credential with native data `native`: a change no term
    /// restricts, since no decision reads `native`.
    fn with_native(held: &HeldCredential, native: u8) -> Credential {
        Credential {
            native: vec![native],
            ..Credential::clone(&held.credential)
        }
    }

    /// Commits `credential` to `holder` of `process` at the version it holds.
    fn commit(
        process: &BrokerProcess,
        holder: CredentialRef,
        scope: CommitScope,
        credential: Credential,
    ) -> core::result::Result<CredentialVersion, CommitError> {
        let version = process.read_credential(holder).unwrap().version;
        process
            .commit_credential(holder, version, scope, credential)
            .unwrap()
    }

    #[test]
    fn root_holds_its_launch_credential_and_presentation() {
        let launch = Launch {
            native: vec![7],
            presentation: vec![1, 2, 3],
            ..test_launch()
        };
        let broker = broker_with_launch(launch.clone());
        let root = started_root(&broker);

        let held = root
            .read_credential(thread(root.initial_thread_id()))
            .unwrap();
        assert_eq!(*held.credential, launch.clone().into_parts().0);
        assert_eq!(root.presentation(), launch.presentation);

        // Every child gets the presentation unchanged.
        let child = allocate_child(&root, root.initial_thread_id());
        let child = root.take_child_process(child).unwrap();
        assert_eq!(child.presentation(), launch.presentation);
    }

    #[test]
    fn invalid_launch_creates_no_process() {
        let stranger = Principal::new(DomainId(2), 9);
        let broker = broker_with_launch(Launch {
            subject: Subject::new(Principal::new(DomainId(1), 1), stranger),
            ..test_launch()
        });
        assert_eq!(
            broker
                .create_process(CallerCredential::Unauthenticated)
                .err(),
            Some(BrokerError::InvalidLaunch(SecurityError::NotAdmitted))
        );
        assert_eq!(broker.core.live_processes.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn threads_and_children_take_their_creators_credential() {
        let broker = broker_with_launch(test_launch());
        let root = started_root(&broker);
        let initial = root.initial_thread_id();
        let first = root.create_thread(initial).unwrap();
        let held = root.read_credential(thread(initial)).unwrap();
        assert_eq!(root.read_credential(thread(first)), Ok(held.clone()));

        // Once the creator holds its own credential, new threads share that one and
        // pending children copy it, not the initial thread's.
        commit(
            &root,
            thread(first),
            CommitScope::Holder,
            with_native(&held, 1),
        )
        .unwrap();
        let committed = root.read_credential(thread(first)).unwrap();
        let second = root.create_thread(first).unwrap();
        assert_eq!(root.read_credential(thread(second)), Ok(committed.clone()));
        let child = allocate_child(&root, first);
        assert_eq!(
            root.read_credential(CredentialRef::PendingChild(child))
                .unwrap()
                .credential,
            committed.credential
        );

        // A thread names only threads of its own process as creators.
        let other = started_root(&broker);
        assert_eq!(other.create_thread(first), Err(BrokerError::UnknownObject));
        assert_eq!(
            other.allocate_child_process(AllocateChildRequest::new(first)),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            other.read_credential(thread(first)),
            Err(BrokerError::UnknownObject)
        );
    }

    #[test]
    fn holder_commit_leaves_other_holders_their_credential() {
        let broker = broker_with_launch(test_launch());
        let root = started_root(&broker);
        let initial = root.initial_thread_id();
        let sibling = root.create_thread(initial).unwrap();
        let before = root.read_credential(thread(initial)).unwrap();

        let version = commit(
            &root,
            thread(sibling),
            CommitScope::Holder,
            with_native(&before, 1),
        )
        .unwrap();

        assert_eq!(root.read_credential(thread(initial)), Ok(before.clone()));
        let after = root.read_credential(thread(sibling)).unwrap();
        assert_eq!(after.version, version);
        assert_eq!(*after.credential, with_native(&before, 1));
        // The holder's new object is its own: a shared commit through the
        // initial thread no longer reaches it, and gets another version.
        let shared = commit(
            &root,
            thread(initial),
            CommitScope::Shared,
            with_native(&before, 2),
        )
        .unwrap();
        assert_ne!(shared, version);
        assert_eq!(root.read_credential(thread(sibling)), Ok(after));
    }

    #[test]
    fn shared_commit_changes_every_holder() {
        let broker = broker_with_launch(test_launch());
        let root = started_root(&broker);
        let initial = root.initial_thread_id();
        let sibling = root.create_thread(initial).unwrap();
        let before = root.read_credential(thread(initial)).unwrap();

        let version = commit(
            &root,
            thread(sibling),
            CommitScope::Shared,
            with_native(&before, 1),
        )
        .unwrap();

        let after = root.read_credential(thread(initial)).unwrap();
        assert_ne!(after.version, before.version);
        assert_eq!(after.version, version);
        assert_eq!(*after.credential, with_native(&before, 1));
        assert_eq!(root.read_credential(thread(sibling)), Ok(after));
    }

    #[test]
    fn stale_commit_conflicts_with_the_current_credential() {
        let broker = broker_with_launch(test_launch());
        let root = started_root(&broker);
        let initial = root.initial_thread_id();
        let stale = root.read_credential(thread(initial)).unwrap();
        commit(
            &root,
            thread(initial),
            CommitScope::Holder,
            with_native(&stale, 1),
        )
        .unwrap();
        let current = root.read_credential(thread(initial)).unwrap();

        assert_eq!(
            root.commit_credential(
                thread(initial),
                stale.version,
                CommitScope::Holder,
                with_native(&stale, 2)
            ),
            Ok(Err(CommitError::Conflict(current.clone())))
        );
        assert_eq!(root.read_credential(thread(initial)), Ok(current));
    }

    #[test]
    fn refused_commit_leaves_the_credential() {
        let broker = broker_with_launch(test_launch());
        let root = started_root(&broker);
        let holder = thread(root.initial_thread_id());
        let held = root.read_credential(holder).unwrap();
        let mut broader = Credential::clone(&held.credential);
        broader.term.owners = PrincipalSet::all_of(DomainId(1));

        assert_eq!(
            root.commit_credential(holder, held.version, CommitScope::Holder, broader),
            Ok(Err(CommitError::Refused(SecurityError::NotRestriction)))
        );
        assert_eq!(root.read_credential(holder), Ok(held));
    }

    #[test]
    fn stale_version_neither_replaces_nor_moves() {
        let launch = test_launch();
        // Each state's contents differ, so a conflict cannot return the proposal.
        let state = |version: u8| HeldCredential {
            version: CredentialVersion(version.into()),
            credential: Arc::new(Credential {
                user: launch.user,
                term: launch.term.clone(),
                slots: vec![launch.subject.clone()],
                native: vec![version],
            }),
        };
        let object = CredentialObject::with_state(state(2));

        assert_eq!(
            object.replace(CredentialVersion(1), state(3)),
            Err(state(2))
        );
        assert_eq!(object.held(), state(2));
        let mut slot = Arc::clone(&object);
        assert_eq!(
            CredentialObject::move_slot(&mut slot, CredentialVersion(1), state(3)),
            Err(state(2))
        );
        assert!(Arc::ptr_eq(&slot, &object));
        assert_eq!(object.held(), state(2));
    }

    #[test]
    fn versions_run_out_rather_than_wrap() {
        let next = AtomicU64::new(u64::MAX - 1);
        assert_eq!(allocate_version(&next), Ok(CredentialVersion(u64::MAX - 1)));
        assert_eq!(allocate_version(&next), Err(BrokerError::ResourceExhausted));
        assert_eq!(allocate_version(&next), Err(BrokerError::ResourceExhausted));
    }

    #[test]
    fn pending_child_holds_an_independent_copy_only_its_creator_reaches() {
        let broker = broker_with_launch(test_launch());
        let root = started_root(&broker);
        let initial = root.initial_thread_id();
        let parent = root.read_credential(thread(initial)).unwrap();
        let child = allocate_child(&root, initial);
        let pending = CredentialRef::PendingChild(child);

        let copy = root.read_credential(pending).unwrap();
        assert_eq!(copy.credential, parent.credential);
        assert_ne!(copy.version, parent.version);
        // Every copy is a new object with a version of its own.
        let sibling = allocate_child(&root, initial);
        let sibling_copy = root
            .read_credential(CredentialRef::PendingChild(sibling))
            .unwrap();
        assert_ne!(sibling_copy.version, copy.version);
        // Both scopes change only the copy.
        for (scope, native) in [(CommitScope::Shared, 1), (CommitScope::Holder, 2)] {
            commit(&root, pending, scope, with_native(&parent, native)).unwrap();
            assert_eq!(
                *root.read_credential(pending).unwrap().credential,
                with_native(&parent, native)
            );
            assert_eq!(root.read_credential(thread(initial)), Ok(parent.clone()));
        }
        let prepared = root.read_credential(pending).unwrap();
        // No other process reaches it.
        let other = started_root(&broker);
        assert_eq!(
            other.read_credential(pending),
            Err(BrokerError::UnknownObject)
        );

        // Once started, the child's initial thread holds the prepared copy.
        let child = root.take_child_process(child).unwrap();
        assert_eq!(
            root.read_credential(pending),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            child.read_credential(thread(child.initial_thread_id())),
            Err(BrokerError::PeerClosed)
        );
        child.complete_start().unwrap();
        assert_eq!(
            child.read_credential(thread(child.initial_thread_id())),
            Ok(prepared)
        );
    }

    #[test]
    fn creating_thread_exit_discards_its_pending_children() {
        let broker = broker_with_launch(test_launch());
        let root = started_root(&broker);
        let initial = root.initial_thread_id();
        let creator = root.create_thread(initial).unwrap();
        let created = allocate_child(&root, creator);
        let kept = allocate_child(&root, initial);
        let pending = root.with_pending_child(created, Arc::clone).unwrap();

        root.exit_thread(creator).unwrap();

        assert_eq!(pending.startup_result(), Some(Err(BrokerError::PeerClosed)));
        assert!(pending.is_released());

        assert_eq!(
            root.read_credential(CredentialRef::PendingChild(created)),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            root.take_child_process(created).err(),
            Some(BrokerError::UnknownObject)
        );
        assert!(
            root.read_credential(CredentialRef::PendingChild(kept))
                .is_ok()
        );
    }

    #[test]
    fn thread_takes_over_the_initial_thread() {
        let broker = broker_with_launch(test_launch());
        let root = started_root(&broker);
        let initial = root.initial_thread_id();
        let taker = root.create_thread(initial).unwrap();
        let held = root.read_credential(thread(taker)).unwrap();
        commit(
            &root,
            thread(taker),
            CommitScope::Holder,
            with_native(&held, 1),
        )
        .unwrap();
        let committed = root.read_credential(thread(taker)).unwrap();
        let by_taker = allocate_child(&root, taker);
        let by_initial = allocate_child(&root, initial);
        let pending =
            [by_taker, by_initial].map(|child| root.with_pending_child(child, Arc::clone).unwrap());

        assert_eq!(
            root.take_over_initial_thread(initial),
            Err(BrokerError::InvalidArgument)
        );
        // The refused call leaves both pending children addressable.
        assert!([by_taker, by_initial].iter().all(|&child| {
            root.read_credential(CredentialRef::PendingChild(child))
                .is_ok()
        }));
        root.take_over_initial_thread(taker).unwrap();

        assert_eq!(root.read_credential(thread(initial)), Ok(committed));
        assert_eq!(
            root.read_credential(thread(taker)),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            root.take_over_initial_thread(taker),
            Err(BrokerError::UnknownObject)
        );
        for (child, pending) in [by_taker, by_initial].into_iter().zip(pending) {
            assert_eq!(pending.startup_result(), Some(Err(BrokerError::PeerClosed)));
            assert!(pending.is_released());
            assert_eq!(
                root.read_credential(CredentialRef::PendingChild(child)),
                Err(BrokerError::UnknownObject)
            );
            assert_eq!(
                root.take_child_process(child).err(),
                Some(BrokerError::UnknownObject)
            );
        }
    }

    #[test]
    fn take_over_needs_the_initial_thread_itself() {
        let broker = broker_with_launch(test_launch());
        // The process, its initial thread and one more thread use every ID.
        *broker.pid_namespace.id_allocator.lock() = crate::id::IdAllocator::new(3).unwrap();
        let root = started_root(&broker);
        let initial = root.initial_thread_id();
        let taker = root.create_thread(initial).unwrap();
        root.exit_thread(initial).unwrap();
        // The initial thread's ID is free again, so a new thread reuses it.
        let reused = root.create_thread(taker).unwrap();
        assert_eq!(reused, initial);
        let before = root.read_credential(thread(reused)).unwrap();
        commit(
            &root,
            thread(taker),
            CommitScope::Holder,
            with_native(&before, 1),
        )
        .unwrap();

        assert_eq!(
            root.take_over_initial_thread(taker),
            Err(BrokerError::UnknownObject)
        );
        // Nor may the thread that reused the initial thread's ID take over.
        assert_eq!(
            root.take_over_initial_thread(reused),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(root.read_credential(thread(reused)), Ok(before));
        assert!(root.read_credential(thread(taker)).is_ok());
    }

    #[test]
    fn ending_process_refuses_credential_requests() {
        let broker = broker_with_launch(test_launch());
        let root = started_root(&broker);
        let holder = thread(root.initial_thread_id());
        let held = root.read_credential(holder).unwrap();

        root.request_cancellation();

        assert_eq!(root.read_credential(holder), Err(BrokerError::PeerClosed));
        assert_eq!(
            root.commit_credential(
                holder,
                held.version,
                CommitScope::Holder,
                with_native(&held, 1),
            ),
            Err(BrokerError::PeerClosed)
        );
    }
}
