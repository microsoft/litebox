// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Each process's authority and the subjects it registers.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use litebox_broker_protocol::authority::{AuthorityTerm, Subject};
use litebox_broker_protocol::{ObjectHandle, ProcessId};

use super::{Authority, AuthorityError, canonicalize_subject};
use crate::object::{ObjectEntry, ObjectRights};
use crate::{BrokerError, BrokerProcess, Result};

/// A canonical subject registered by one process. The weak pointer names the
/// last authority that admitted it: it keeps that allocation, and so its
/// address, from being reused, without keeping its terms alive.
pub(crate) struct SubjectObject {
    subject: Arc<Subject>,
    admitted_under: Weak<Authority>,
}

impl BrokerProcess {
    /// Returns this process's current authority.
    #[must_use]
    pub fn authority(&self) -> Arc<Authority> {
        Arc::clone(&self.authority.lock())
    }

    /// Replaces the authority of this process or of its pending child `target`
    /// with `terms`, if they are a restriction of it (see
    /// [`Authority::is_restriction_of`]). A rejected proposal changes nothing.
    ///
    /// Returns `UnknownObject` if `target` is neither, `ResourceExhausted` if
    /// the terms exceed their limits, `OutOfMemory` if they cannot be
    /// allocated, and `PolicyDenied` if they are invalid or not a restriction.
    pub fn restrict_authority(&self, target: ProcessId, terms: Vec<AuthorityTerm>) -> Result<()> {
        let proposed = Arc::new(Authority::new(terms).map_err(authority_error)?);
        // The check's cost is guest-controlled, so it runs with no lock held,
        // and the restriction is installed only if the authority it checked
        // is still current. Only the target and its creator restrict it, so
        // retries are bounded by their own concurrency.
        loop {
            let checked = self.with_restriction_target(target, BrokerProcess::authority)?;
            if !proposed.is_restriction_of(&checked) {
                return Err(BrokerError::PolicyDenied);
            }
            if self.with_restriction_target(target, |process| {
                process.replace_authority(&checked, &proposed)
            })? {
                return Ok(());
            }
        }
    }

    fn with_restriction_target<R>(
        &self,
        target: ProcessId,
        f: impl FnOnce(&BrokerProcess) -> R,
    ) -> Result<R> {
        if target == self.id() {
            Ok(f(self))
        } else {
            self.with_pending_child(target, |child| f(child))
        }
    }

    /// Installs `proposed` if this process's authority is still `checked`,
    /// returning whether it did.
    fn replace_authority(&self, checked: &Arc<Authority>, proposed: &Arc<Authority>) -> bool {
        let mut current = self.authority.lock();
        let unchanged = Arc::ptr_eq(&current, checked);
        if unchanged {
            // `checked` keeps the replaced authority alive, so it is not
            // freed under the lock.
            *current = Arc::clone(proposed);
        }
        unchanged
    }

    /// Registers `subject`, in canonical form, if this process's authority
    /// admits it. Its handle has no rights, cannot be duplicated into another
    /// process and is released on close or process teardown.
    ///
    /// Returns `ResourceExhausted` if the subject exceeds its size limits or the
    /// process or broker has no free object reference, and `PolicyDenied` if it
    /// is not admitted.
    pub fn create_subject(&self, mut subject: Subject) -> Result<ObjectHandle> {
        if !subject.within_size_limits() {
            return Err(BrokerError::ResourceExhausted);
        }
        canonicalize_subject(&mut subject);
        let authority = self.authority();
        if !authority.admits(&subject) {
            return Err(BrokerError::PolicyDenied);
        }
        self.reserve_object_reference(ObjectRights::empty())?
            .commit(ObjectEntry::Subject(SubjectObject {
                subject: Arc::new(subject),
                admitted_under: Arc::downgrade(&authority),
            }))
    }

    /// Returns the subject this process registered as `handle`, checking that
    /// its current authority still admits it.
    ///
    /// Returns `UnknownObject` if `handle` names no object this process can
    /// use, `InvalidRights` if it is not a subject, and `StaleSubject` if a
    /// restriction revoked it; the caller must register an admitted
    /// replacement.
    pub fn subject(&self, handle: ObjectHandle) -> Result<Arc<Subject>> {
        let object = self.authorized_object(handle, ObjectRights::empty())?;
        let (subject, current, unchanged) = {
            let object = object.read();
            let ObjectEntry::Subject(registered) = &*object else {
                return Err(BrokerError::InvalidRights);
            };
            let current = self.authority();
            let unchanged = registered.admitted_under.as_ptr() == Arc::as_ptr(&current);
            (Arc::clone(&registered.subject), current, unchanged)
        };
        if !unchanged {
            // Admission's cost is guest-controlled, so it runs with no lock
            // held.
            if !current.admits(&subject) {
                return Err(BrokerError::StaleSubject);
            }
            if let ObjectEntry::Subject(registered) = &mut *object.write() {
                registered.admitted_under = Arc::downgrade(&current);
            }
        }
        Ok(subject)
    }
}

/// Terms beyond their limits exhaust a resource and a failed allocation runs
/// out of memory; any other rejection is a policy decision.
fn authority_error(error: AuthorityError) -> BrokerError {
    match error {
        AuthorityError::TooManyTerms | AuthorityError::SetTooLarge => {
            BrokerError::ResourceExhausted
        }
        AuthorityError::OutOfMemory => BrokerError::OutOfMemory,
        AuthorityError::UnmappedPrincipal | AuthorityError::InvalidPrivileges => {
            BrokerError::PolicyDenied
        }
    }
}
