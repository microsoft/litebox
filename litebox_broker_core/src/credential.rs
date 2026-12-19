// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker-held credentials.
//!
//! Every broker thread holds a credential object. A new thread shares its creator's object, and
//! a pending child's initial thread holds a copy, a new object with the same credential. A
//! commit is checked against the holder's credential under its object's lock, so no other
//! change lands between the check and the commit.

use alloc::sync::Arc;

use litebox_broker_protocol::security::{Credential, SecurityError};
use spin::Mutex;

/// A credential object, which one or more threads hold.
///
/// No other lock is taken while its lock is held.
pub(crate) struct CredentialObject {
    credential: Mutex<Arc<Credential>>,
}

impl CredentialObject {
    /// Creates an object holding `credential`.
    pub(crate) fn new(credential: Arc<Credential>) -> Arc<Self> {
        Arc::new(Self {
            credential: Mutex::new(credential),
        })
    }

    /// Returns the credential the object holds.
    pub(crate) fn credential(&self) -> Arc<Credential> {
        Arc::clone(&self.credential.lock())
    }

    /// Creates a new object holding this one's current credential.
    pub(crate) fn copy(&self) -> Arc<Self> {
        Self::new(self.credential())
    }

    /// Replaces this object's credential with `next` if the broker accepts it as a change from
    /// the current one (see [`Credential::validate_change`]).
    pub(crate) fn replace(&self, next: Credential) -> Result<(), SecurityError> {
        let mut current = self.credential.lock();
        next.validate_change(&current)?;
        *current = Arc::new(next);
        Ok(())
    }

    /// Points `held` at a new object holding `next` if the broker accepts it as a change from
    /// the credential `held`'s current object holds (see [`Credential::validate_change`]). That
    /// object stays locked until `held` points at the new one, so no change in place lands
    /// between the check and the move.
    pub(crate) fn repoint(held: &mut Arc<Self>, next: Credential) -> Result<(), SecurityError> {
        let object = Arc::clone(held);
        let current = object.credential.lock();
        next.validate_change(&current)?;
        *held = Self::new(Arc::new(next));
        drop(current);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use alloc::vec;
    use core::sync::atomic::Ordering;

    use litebox_broker_protocol::process::AllocateChildRequest;
    use litebox_broker_protocol::security::{
        CommitScope, Credential, CredentialRef, DomainId, Principal, PrincipalSet, RootSecurity,
        SecurityError, Subject,
    };
    use litebox_broker_protocol::{ProcessId, ThreadId};

    use crate::process::BrokerProcess;
    use crate::test_support::{TestBroker, TestBrokerBuilder, test_root_security};
    use crate::{BrokerError, CallerCredential, ObjectRights, PolicyEngine};

    fn broker_with_root_security(root_security: RootSecurity) -> TestBroker {
        TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_root_security(root_security)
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

    /// Returns `held` with native data `native`: a change no term restricts,
    /// since no decision reads `native`.
    fn with_native(held: &Credential, native: u8) -> Credential {
        Credential {
            native: vec![native],
            ..held.clone()
        }
    }

    /// Commits `credential` to `holder` of `process`.
    fn commit(
        process: &BrokerProcess,
        holder: CredentialRef,
        scope: CommitScope,
        credential: Credential,
    ) -> core::result::Result<(), SecurityError> {
        process
            .commit_credential(holder, scope, credential)
            .unwrap()
    }

    #[test]
    fn root_holds_its_initial_credential_and_presentation() {
        let mut root_security = test_root_security();
        root_security.credential.native = vec![7];
        root_security.presentation = vec![1, 2, 3];
        let broker = broker_with_root_security(root_security.clone());
        let root = started_root(&broker);

        let held = root
            .read_credential(thread(root.initial_thread_id()))
            .unwrap();
        assert_eq!(*held, root_security.credential);
        assert_eq!(root.presentation(), root_security.presentation);

        // Every child gets the presentation unchanged.
        let child = allocate_child(&root, root.initial_thread_id());
        let child = root.take_child_process(child).unwrap();
        assert_eq!(child.presentation(), root_security.presentation);
    }

    #[test]
    fn invalid_root_security_creates_no_process() {
        let stranger = Principal::new(DomainId(2), 9);
        let mut root_security = test_root_security();
        root_security.credential.subjects[0] =
            Subject::new(Principal::new(DomainId(1), 1), stranger);
        let broker = broker_with_root_security(root_security);
        assert_eq!(
            broker
                .create_process(CallerCredential::Unauthenticated)
                .err(),
            Some(BrokerError::InvalidRootSecurity(SecurityError::NotAdmitted))
        );
        assert_eq!(broker.core.live_processes.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn threads_and_children_take_their_creators_credential() {
        let broker = broker_with_root_security(test_root_security());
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
            root.read_credential(CredentialRef::PendingChild(child)),
            Ok(committed)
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
        let broker = broker_with_root_security(test_root_security());
        let root = started_root(&broker);
        let initial = root.initial_thread_id();
        let sibling = root.create_thread(initial).unwrap();
        let before = root.read_credential(thread(initial)).unwrap();

        commit(
            &root,
            thread(sibling),
            CommitScope::Holder,
            with_native(&before, 1),
        )
        .unwrap();

        assert_eq!(root.read_credential(thread(initial)), Ok(before.clone()));
        let after = root.read_credential(thread(sibling)).unwrap();
        assert_eq!(*after, with_native(&before, 1));
        // The holder's new object is its own: a shared commit through the
        // initial thread no longer reaches it.
        commit(
            &root,
            thread(initial),
            CommitScope::Shared,
            with_native(&before, 2),
        )
        .unwrap();
        assert_eq!(root.read_credential(thread(sibling)), Ok(after));
    }

    #[test]
    fn shared_commit_changes_every_holder() {
        let broker = broker_with_root_security(test_root_security());
        let root = started_root(&broker);
        let initial = root.initial_thread_id();
        let sibling = root.create_thread(initial).unwrap();
        let before = root.read_credential(thread(initial)).unwrap();

        commit(
            &root,
            thread(sibling),
            CommitScope::Shared,
            with_native(&before, 1),
        )
        .unwrap();

        let after = root.read_credential(thread(initial)).unwrap();
        assert_eq!(*after, with_native(&before, 1));
        assert_eq!(root.read_credential(thread(sibling)), Ok(after));
    }

    #[test]
    fn refused_commit_leaves_the_credential() {
        let broker = broker_with_root_security(test_root_security());
        let root = started_root(&broker);
        let holder = thread(root.initial_thread_id());
        let held = root.read_credential(holder).unwrap();
        let mut broader = Credential::clone(&held);
        broader.term.owners = PrincipalSet::all_of(DomainId(1));

        for scope in [CommitScope::Holder, CommitScope::Shared] {
            assert_eq!(
                commit(&root, holder, scope, broader.clone()),
                Err(SecurityError::NotRestriction)
            );
            assert_eq!(root.read_credential(holder), Ok(held.clone()));
        }
    }

    #[test]
    fn commit_is_checked_against_the_current_credential() {
        let broker = broker_with_root_security(test_root_security());
        let root = started_root(&broker);
        let initial = root.initial_thread_id();
        let sibling = root.create_thread(initial).unwrap();
        let stale = root.read_credential(thread(initial)).unwrap();
        let mut narrowed = Credential::clone(&stale);
        narrowed.term.no_elevation = true;
        commit(
            &root,
            thread(sibling),
            CommitScope::Shared,
            narrowed.clone(),
        )
        .unwrap();

        // A change from the credential read earlier is a restriction of that
        // one but would widen the one the object now holds.
        for scope in [CommitScope::Holder, CommitScope::Shared] {
            assert_eq!(
                commit(&root, thread(initial), scope, with_native(&stale, 1)),
                Err(SecurityError::NotRestriction)
            );
            assert_eq!(
                root.read_credential(thread(initial)).as_deref(),
                Ok(&narrowed)
            );
        }
    }

    #[test]
    fn pending_child_holds_an_independent_copy_only_its_creator_reaches() {
        let broker = broker_with_root_security(test_root_security());
        let root = started_root(&broker);
        let initial = root.initial_thread_id();
        let parent = root.read_credential(thread(initial)).unwrap();
        let child = allocate_child(&root, initial);
        let pending = CredentialRef::PendingChild(child);

        assert_eq!(root.read_credential(pending), Ok(parent.clone()));
        // Every copy is a new object: both scopes change only this one, not
        // the creator's nor another pending child's.
        let sibling = CredentialRef::PendingChild(allocate_child(&root, initial));
        for (scope, native) in [(CommitScope::Shared, 1), (CommitScope::Holder, 2)] {
            commit(&root, pending, scope, with_native(&parent, native)).unwrap();
            assert_eq!(
                root.read_credential(pending).as_deref(),
                Ok(&with_native(&parent, native))
            );
            assert_eq!(root.read_credential(thread(initial)), Ok(parent.clone()));
            assert_eq!(root.read_credential(sibling), Ok(parent.clone()));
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
        let broker = broker_with_root_security(test_root_security());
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
        let broker = broker_with_root_security(test_root_security());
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
        let broker = broker_with_root_security(test_root_security());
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
        let broker = broker_with_root_security(test_root_security());
        let root = started_root(&broker);
        let holder = thread(root.initial_thread_id());
        let held = root.read_credential(holder).unwrap();

        root.request_cancellation();

        assert_eq!(root.read_credential(holder), Err(BrokerError::PeerClosed));
        assert_eq!(
            root.commit_credential(holder, CommitScope::Holder, with_native(&held, 1)),
            Err(BrokerError::PeerClosed)
        );
    }
}
