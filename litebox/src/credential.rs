// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker-held authority of this process and the subjects it registers.
//!
//! The broker gives each process an authority: the [`AuthorityTerm`]s that
//! describe the subjects the process may act as. LiteBox can read it, replace
//! it with a restriction, and register a [`Subject`] it admits for later
//! requests. The broker validates each step, so these values grant nothing by
//! themselves. Credential requests are requests of the process service, so
//! they fail with [`ProcessError`]s.

use alloc::sync::Arc;
use alloc::vec::Vec;

use litebox_broker_protocol::authority::{
    AuthorityTerm, Principal, PrincipalPattern, Privileges, Subject,
};
use litebox_broker_protocol::{ObjectHandle, ProcessId};
use litebox_platform::time::TimeProvider;

use crate::LiteBox;
use crate::broker::BrokerControl;
use crate::process::ProcessError;
use crate::sync::{Mutex, RawSyncPrimitivesProvider};

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> LiteBox<Platform> {
    /// Returns this process's authority: its distinct terms in canonical
    /// order.
    pub fn authority(&self) -> Result<Vec<AuthorityTerm>, ProcessError> {
        let broker = self.broker_control().ok_or(ProcessError::Unavailable)?;
        Ok(broker.get_authority()?)
    }

    /// Replaces the authority of this process or of its pending child
    /// `process_id` with `terms`, which may repeat and come in any order, if
    /// they restrict it. On failure the authority is unchanged.
    ///
    /// Fails with [`ProcessError::InvalidChild`] if `process_id` is neither,
    /// with [`ProcessError::PolicyDenied`] if the terms are invalid or not a
    /// restriction, and with [`ProcessError::ResourceExhausted`] if there are
    /// more than [`MAX_AUTHORITY_TERMS`] terms, even repeated ones, or a list
    /// in a term exceeds its size limit.
    ///
    /// Registered subjects stay registered, but requests naming one that the
    /// new authority does not admit fail.
    ///
    /// [`MAX_AUTHORITY_TERMS`]: litebox_broker_protocol::authority::MAX_AUTHORITY_TERMS
    pub fn restrict_authority(
        &self,
        process_id: ProcessId,
        terms: &[AuthorityTerm],
    ) -> Result<(), ProcessError> {
        let broker = self.broker_control().ok_or(ProcessError::Unavailable)?;
        Ok(broker.restrict_authority(process_id, terms)?)
    }

    /// Registers `subject` for this process's later requests.
    ///
    /// Fails with [`ProcessError::PolicyDenied`] if this process's authority
    /// does not admit `subject`, and with [`ProcessError::ResourceExhausted`]
    /// if a list in it exceeds its size limit or this process or the broker
    /// holds too many objects.
    pub fn register_subject(&self, subject: &Subject) -> Result<RegisteredSubject, ProcessError> {
        let broker = self.broker_control().ok_or(ProcessError::Unavailable)?;
        let handle = broker.create_subject(subject)?;
        Ok(RegisteredSubject {
            broker,
            handle,
            privileges: subject.privileges,
        })
    }
}

/// Subjects registered for this process's requests, each on first use.
pub struct SubjectCache<Platform: RawSyncPrimitivesProvider> {
    registered: Mutex<Platform, Vec<(Subject, Arc<RegisteredSubject>)>>,
    /// The process's authority, as [`Self::get`] first read it.
    authority: Mutex<Platform, Option<Vec<AuthorityTerm>>>,
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> Default for SubjectCache<Platform> {
    fn default() -> Self {
        Self {
            registered: Mutex::new(Vec::new()),
            authority: Mutex::new(None),
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> SubjectCache<Platform> {
    /// The subject that accesses objects as `owner` and `group`, with no
    /// memberships, for `litebox`'s requests. If `privileged`, it holds the
    /// privileges of the first term that admits it in the process's
    /// authority, which the first privileged call reads; otherwise none.
    pub fn get(
        &self,
        litebox: &LiteBox<Platform>,
        owner: Principal,
        group: Principal,
        privileged: bool,
    ) -> Result<Arc<RegisteredSubject>, ProcessError> {
        let matches = |pattern: &PrincipalPattern, principal: Principal| {
            pattern.exact.contains(&principal) || pattern.domains.contains(&principal.domain)
        };
        let offered = if privileged {
            let mut authority = self.authority.lock();
            if authority.is_none() {
                *authority = Some(litebox.authority()?);
            }
            authority
                .iter()
                .flatten()
                .find(|term| {
                    term.required.is_empty()
                        && matches(&term.owners, owner)
                        && matches(&term.groups, group)
                })
                .map_or(Privileges::empty(), |term| term.privileges)
        } else {
            Privileges::empty()
        };
        self.register(
            litebox,
            Subject {
                owner,
                group,
                identities: Vec::new(),
                privileges: offered,
            },
        )
    }

    /// `subject`, registered for `litebox`'s requests unless an equal one
    /// already is. At this process's or the broker's object limit, it
    /// unregisters the unused subjects and tries once more.
    pub fn register(
        &self,
        litebox: &LiteBox<Platform>,
        subject: Subject,
    ) -> Result<Arc<RegisteredSubject>, ProcessError> {
        let find = |registered: &[(Subject, Arc<RegisteredSubject>)]| {
            registered
                .iter()
                .find(|(known, _)| *known == subject)
                .map(|(_, registered)| Arc::clone(registered))
        };
        if let Some(registered) = find(&self.registered.lock()) {
            return Ok(registered);
        }
        let registered = match litebox.register_subject(&subject) {
            Err(ProcessError::ResourceExhausted) if subject.within_size_limits() => {
                self.release_unused();
                litebox.register_subject(&subject)
            }
            registered => registered,
        };
        let registered = Arc::new(registered?);
        let mut known = self.registered.lock();
        // Another thread may have registered the same subject meanwhile; keep the first.
        if let Some(existing) = find(&known) {
            return Ok(existing);
        }
        known.push((subject, Arc::clone(&registered)));
        Ok(registered)
    }

    /// Unregisters the subjects nothing outside this collection holds.
    pub fn release_unused(&self) {
        // Only this collection hands out more references, under its lock, so
        // an unused subject stays unused.
        let unused: Vec<_> = self
            .registered
            .lock()
            .extract_if(.., |(_, subject)| Arc::strong_count(subject) == 1)
            .collect();
        // Unregistering calls the broker, so it happens with no lock held.
        drop(unused);
    }
}

/// A subject registered with the broker for this process's requests.
///
/// Other processes cannot use it. Dropping it unregisters it.
pub struct RegisteredSubject {
    broker: Arc<dyn BrokerControl>,
    handle: ObjectHandle,
    privileges: Privileges,
}

impl RegisteredSubject {
    /// The handle that requests name this subject by.
    #[must_use]
    pub fn handle(&self) -> ObjectHandle {
        self.handle
    }

    /// The privileges this subject holds.
    #[must_use]
    pub fn privileges(&self) -> Privileges {
        self.privileges
    }
}

impl core::fmt::Debug for RegisteredSubject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RegisteredSubject")
            .field("handle", &self.handle)
            .finish_non_exhaustive()
    }
}

impl Drop for RegisteredSubject {
    fn drop(&mut self) {
        // Failure means the process service failed, which releases the subject.
        let _ = self.broker.close_object(self.handle);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::sync::Mutex;

    use litebox_broker_local::test_support::test_broker_local;
    use litebox_broker_protocol::authority::{
        DomainId, MAX_SET_PRINCIPALS, Principal, PrincipalId, Privileges,
    };
    use litebox_broker_protocol::error::ErrorCode;
    use litebox_broker_protocol::message::{
        BrokerOperation, BrokerRequest, BrokerResponse, BrokerResult, ProcessRequest,
        ProcessResponse,
    };
    use litebox_broker_protocol::shared_buffer::{
        SHARED_BUFFER_LAYOUT, SHARED_BUFFER_POOL_SIZE, SHARED_BUFFER_SLOT_SIZE,
    };
    use litebox_broker_protocol::wire::{MAX_ENCODED_TERMS_SIZE, decode_subject, encode_terms};
    use litebox_broker_transport::channel::LocalCallChannel;
    use litebox_broker_transport::shared_memory::{HeapSharedMemory, SharedBufferPool};

    use super::*;
    use crate::platform::mock::MockPlatform;

    #[derive(Default)]
    struct Requests {
        authority_buffer_lengths: Vec<u32>,
        subjects: Vec<Subject>,
        closed: Vec<ObjectHandle>,
    }

    /// Serves a fixed authority and subject registration through shared
    /// buffers, as a broker would, recording the requests.
    struct CredentialChannel {
        buffers: SharedBufferPool<Arc<HeapSharedMemory>>,
        authority: Vec<AuthorityTerm>,
        requests: Arc<Mutex<Requests>>,
        /// The most subjects the process may hold registered at once.
        limit: usize,
    }

    impl LocalCallChannel for CredentialChannel {
        type Error = ();

        fn call(&self, request: BrokerRequest) -> Result<BrokerResponse, Self::Error> {
            let mut requests = self.requests.lock().unwrap();
            let response = match request.operation {
                BrokerOperation::Process(ProcessRequest::GetAuthority(buffer)) => {
                    requests.authority_buffer_lengths.push(buffer.length());
                    let terms = encode_terms(&self.authority).unwrap();
                    if terms.len() <= buffer.length() as usize {
                        self.buffers.write_sequence(buffer, 0, &terms).unwrap();
                    }
                    ProcessResponse::GetAuthority(u32::try_from(terms.len()).unwrap())
                }
                BrokerOperation::Process(ProcessRequest::CreateSubject(_))
                    if requests.subjects.len() - requests.closed.len() == self.limit =>
                {
                    return Ok(BrokerResponse {
                        request_id: request.request_id,
                        result: BrokerResult::Error(ErrorCode::ResourceExhausted),
                    });
                }
                BrokerOperation::Process(ProcessRequest::CreateSubject(buffer)) => {
                    let mut subject = alloc::vec![0; buffer.length() as usize];
                    self.buffers.read_sequence(buffer, 0, &mut subject).unwrap();
                    requests.subjects.push(decode_subject(&subject).unwrap());
                    ProcessResponse::CreateSubject(ObjectHandle(7))
                }
                BrokerOperation::CloseObject(handle) => {
                    requests.closed.push(handle);
                    return Ok(BrokerResponse {
                        request_id: request.request_id,
                        result: BrokerResult::ObjectClosed,
                    });
                }
                operation => panic!("unexpected operation {operation:?}"),
            };
            Ok(BrokerResponse {
                request_id: request.request_id,
                result: BrokerResult::Process(response),
            })
        }
    }

    #[test]
    fn credentials_cross_shared_buffers_and_subjects_close_on_drop() {
        let principal = |id| Principal {
            domain: DomainId(1),
            id: PrincipalId(id),
        };
        // Terms with full lists, together longer than one shared-buffer slot.
        let authority: Vec<_> = (0..9)
            .map(|term| AuthorityTerm {
                required: (0..u32::try_from(MAX_SET_PRINCIPALS).unwrap())
                    .map(|id| principal(term * 2048 + id))
                    .collect(),
                ..AuthorityTerm::default()
            })
            .collect();
        let subject = Subject {
            owner: principal(1),
            group: principal(2),
            identities: Vec::new(),
            privileges: Privileges::empty(),
        };
        let memory = Arc::new(HeapSharedMemory::new(SHARED_BUFFER_POOL_SIZE));
        let requests = Arc::new(Mutex::new(Requests::default()));
        let channel = CredentialChannel {
            buffers: SharedBufferPool::new(memory.clone(), SHARED_BUFFER_LAYOUT).unwrap(),
            authority: authority.clone(),
            requests: requests.clone(),
            limit: usize::MAX,
        };
        let litebox =
            LiteBox::new_with_broker_local(MockPlatform::new(), test_broker_local(channel, memory));

        assert_eq!(litebox.authority().unwrap(), authority);
        let registered = litebox.register_subject(&subject).unwrap();
        assert_eq!(requests.lock().unwrap().closed, []);
        drop(registered);

        let requests = requests.lock().unwrap();
        assert_eq!(
            requests.authority_buffer_lengths,
            [SHARED_BUFFER_SLOT_SIZE, MAX_ENCODED_TERMS_SIZE]
        );
        assert_eq!(requests.subjects, [subject]);
        assert_eq!(requests.closed, [ObjectHandle(7)]);
    }

    #[test]
    fn subject_cache_registers_each_subject_until_unused() {
        let principal = |id| Principal {
            domain: DomainId(1),
            id: PrincipalId(id),
        };
        let plain = Subject {
            owner: principal(1),
            group: principal(2),
            identities: Vec::new(),
            privileges: Privileges::empty(),
        };
        let member = Subject {
            identities: alloc::vec![principal(3)],
            ..plain.clone()
        };
        let memory = Arc::new(HeapSharedMemory::new(SHARED_BUFFER_POOL_SIZE));
        let requests = Arc::new(Mutex::new(Requests::default()));
        let channel = CredentialChannel {
            buffers: SharedBufferPool::new(memory.clone(), SHARED_BUFFER_LAYOUT).unwrap(),
            authority: Vec::new(),
            requests: requests.clone(),
            limit: usize::MAX,
        };
        let litebox =
            LiteBox::new_with_broker_local(MockPlatform::new(), test_broker_local(channel, memory));
        let subjects = SubjectCache::default();

        let privileged = Subject {
            privileges: Privileges::CHANGE_ROOT,
            ..plain.clone()
        };
        let first = subjects.register(&litebox, privileged.clone()).unwrap();
        // Subjects that differ only in their privileges or memberships are distinct.
        let unprivileged = subjects.get(&litebox, plain.owner, plain.group, false);
        let unprivileged = unprivileged.unwrap();
        assert!(unprivileged.privileges().is_empty());
        let again = subjects.register(&litebox, plain.clone()).unwrap();
        assert!(Arc::ptr_eq(&unprivileged, &again));
        let with_member = subjects.register(&litebox, member.clone()).unwrap();
        assert_eq!(
            requests.lock().unwrap().subjects,
            [privileged.clone(), plain, member]
        );

        drop((with_member, unprivileged, again));
        subjects.release_unused();
        assert_eq!(requests.lock().unwrap().closed.len(), 2);
        drop(first);
        subjects.release_unused();
        assert_eq!(requests.lock().unwrap().closed.len(), 3);
        // A released subject is registered again on its next use.
        drop(subjects.register(&litebox, privileged).unwrap());
        assert_eq!(requests.lock().unwrap().subjects.len(), 4);
    }

    #[test]
    fn subject_cache_releases_unused_subjects_at_the_object_limit() {
        let principal = |id| Principal {
            domain: DomainId(1),
            id: PrincipalId(id),
        };
        let subject = |owner| Subject {
            owner: principal(owner),
            group: principal(2),
            identities: Vec::new(),
            privileges: Privileges::empty(),
        };
        let memory = Arc::new(HeapSharedMemory::new(SHARED_BUFFER_POOL_SIZE));
        let requests = Arc::new(Mutex::new(Requests::default()));
        let channel = CredentialChannel {
            buffers: SharedBufferPool::new(memory.clone(), SHARED_BUFFER_LAYOUT).unwrap(),
            authority: Vec::new(),
            requests: requests.clone(),
            limit: 1,
        };
        let litebox =
            LiteBox::new_with_broker_local(MockPlatform::new(), test_broker_local(channel, memory));
        let subjects = SubjectCache::default();

        let held = subjects.register(&litebox, subject(1)).unwrap();
        // A subject in use stays registered, so there is no room for another.
        assert_eq!(
            subjects.register(&litebox, subject(3)).unwrap_err(),
            ProcessError::ResourceExhausted
        );
        assert_eq!(requests.lock().unwrap().closed, []);
        drop(held);
        // A subject too large to send frees no room, so it unregisters nothing.
        let oversized = Subject {
            identities: (0..=u32::try_from(MAX_SET_PRINCIPALS).unwrap())
                .map(principal)
                .collect(),
            ..subject(1)
        };
        assert_eq!(
            subjects.register(&litebox, oversized).unwrap_err(),
            ProcessError::ResourceExhausted
        );
        assert_eq!(requests.lock().unwrap().closed, []);
        // An unused one is unregistered to make room.
        drop(subjects.register(&litebox, subject(3)).unwrap());
        let requests = requests.lock().unwrap();
        assert_eq!(requests.subjects, [subject(1), subject(3)]);
        assert_eq!(requests.closed, [ObjectHandle(7)]);
    }
}
