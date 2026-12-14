// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The broker subjects that threads act as, and the authority terms that admit them.
//!
//! Each live thread's committed credentials map to one authority term, and the process's
//! authority is the distinct terms of its live threads. A credential change can only keep or
//! narrow its thread's term; when that changes the process's terms, the process commits them to
//! the broker before the change takes effect.

use alloc::vec;
use alloc::vec::Vec;

use litebox::credential::SubjectCache;
use litebox::process::ProcessError;
use litebox_broker_protocol::ProcessId;
use litebox_broker_protocol::authority::{
    AuthorityTerm, Principal, PrincipalPattern, Privileges, Subject,
};
use litebox_common_linux::IdentityDomains;
use litebox_common_linux::errno::Errno;

use crate::syscalls::credentials::Credentials;
use crate::{GlobalState, ShimPlatform};

impl<Platform: ShimPlatform> GlobalState<Platform> {
    /// Restricts this process's authority to its one thread running as `credentials`, which
    /// may use the privileges the authority offers now.
    pub(crate) fn start_authority(&self, credentials: &Credentials) -> Result<(), Errno> {
        let offered = self
            .litebox
            .authority()?
            .iter()
            .fold(Privileges::empty(), |offered, term| {
                offered | term.privileges
            });
        let mut terms = self.subjects.terms.lock();
        terms.offered = offered;
        let term = self.subjects.term(offered, credentials);
        self.litebox
            .restrict_authority(self.own_process_id(), core::slice::from_ref(&term))?;
        terms.held = vec![term];
        terms.holders = vec![1];
        Ok(())
    }

    /// The filesystem context of a thread running as `credentials`.
    pub(crate) fn fs_context_for(
        &self,
        credentials: &Credentials,
    ) -> Result<litebox::fs::Context, Errno> {
        let offered = self.subjects.terms.lock().offered;
        let subject = self.subjects.subject(offered, credentials);
        let registered = self.subjects.registered.register(&self.litebox, subject)?;
        Ok(litebox::fs::Context::new(registered))
    }

    /// Replaces a live thread's committed credentials `old` with `new` in this process's
    /// authority, which changes only if the broker accepts the restriction.
    pub(crate) fn commit_credentials(
        &self,
        old: &Credentials,
        new: &Credentials,
    ) -> Result<(), ProcessError> {
        let mut terms = self.subjects.terms.lock();
        let (old, new) = (
            self.subjects.term(terms.offered, old),
            self.subjects.term(terms.offered, new),
        );
        let mut changed = terms.clone();
        if old != new {
            changed.leave(&old);
            changed.join(new);
        }
        if changed.held != terms.held || terms.stale {
            self.litebox
                .restrict_authority(self.own_process_id(), &changed.held)?;
            changed.stale = false;
        }
        *terms = changed;
        Ok(())
    }

    /// Restricts this process's authority to its live threads' terms if an exited thread's
    /// term may remain in it.
    pub(crate) fn settle_authority(&self) -> Result<(), ProcessError> {
        let mut terms = self.subjects.terms.lock();
        if terms.stale {
            self.litebox
                .restrict_authority(self.own_process_id(), &terms.held)?;
            terms.stale = false;
        }
        Ok(())
    }

    /// Counts a new thread running as `credentials`, the committed credentials of the live
    /// thread creating it, so the authority already holds its term.
    pub(crate) fn hold_credentials(&self, credentials: &Credentials) {
        let mut terms = self.subjects.terms.lock();
        let term = self.subjects.term(terms.offered, credentials);
        terms.join(term);
    }

    /// Stops counting an exiting thread whose committed credentials are `credentials`, dropping
    /// its term from the authority if no other live thread holds it.
    pub(crate) fn release_credentials(&self, credentials: &Credentials) {
        let mut terms = self.subjects.terms.lock();
        let count = terms.held.len();
        let term = self.subjects.term(terms.offered, credentials);
        terms.leave(&term);
        // The last thread keeps the authority for the process's teardown.
        if (terms.held.len() != count || terms.stale) && !terms.held.is_empty() {
            let restricted = self
                .litebox
                .restrict_authority(self.own_process_id(), &terms.held);
            if let Err(error) = &restricted {
                litebox_util_log::error!(error:% = error; "failed to drop an exited thread's term");
            }
            terms.stale = restricted.is_err();
        }
    }

    /// Restricts the authority of the pending child `child` to one thread running as
    /// `credentials`.
    pub(crate) fn restrict_child(
        &self,
        child: ProcessId,
        credentials: &Credentials,
    ) -> Result<(), ProcessError> {
        let offered = self.subjects.terms.lock().offered;
        let term = self.subjects.term(offered, credentials);
        self.litebox
            .restrict_authority(child, core::slice::from_ref(&term))
    }

    /// Unregisters the subjects no thread or request uses anymore.
    pub(crate) fn release_unused_subjects(&self) {
        self.subjects.registered.release_unused();
    }

    fn own_process_id(&self) -> ProcessId {
        ProcessId(self.process_id.cast_unsigned())
    }
}

/// The subjects this process has registered, the terms of its live threads, and the domains
/// its user and group IDs name principals in.
pub(crate) struct Subjects<Platform: ShimPlatform> {
    domains: IdentityDomains,
    registered: SubjectCache<Platform>,
    terms: litebox::sync::Mutex<Platform, Terms>,
}

/// The distinct terms of a process's live threads.
#[derive(Clone, Default)]
struct Terms {
    /// The privileges the process's authority offered when it started.
    offered: Privileges,
    /// The distinct terms, which the process's authority consists of.
    held: Vec<AuthorityTerm>,
    /// The number of live threads holding each of `held`.
    holders: Vec<usize>,
    /// Whether the process's authority may still hold a term an exited thread dropped,
    /// because the broker refused the restriction.
    stale: bool,
}

impl Terms {
    /// Counts one more thread holding `term`.
    fn join(&mut self, term: AuthorityTerm) {
        if let Some(index) = self.held.iter().position(|held| *held == term) {
            self.holders[index] += 1;
        } else {
            self.held.push(term);
            self.holders.push(1);
        }
    }

    /// Counts one fewer thread holding `term`, dropping it once none does.
    fn leave(&mut self, term: &AuthorityTerm) {
        if let Some(index) = self.held.iter().position(|held| held == term) {
            self.holders[index] -= 1;
            if self.holders[index] == 0 {
                self.held.remove(index);
                self.holders.remove(index);
            }
        }
    }
}

impl<Platform: ShimPlatform> Subjects<Platform> {
    pub(crate) fn new(domains: IdentityDomains) -> Self {
        Self {
            domains,
            registered: SubjectCache::default(),
            terms: litebox::sync::Mutex::new(Terms::default()),
        }
    }

    pub(crate) fn domains(&self) -> IdentityDomains {
        self.domains
    }

    /// The term of a thread running as `credentials`, in a process offered `offered`.
    ///
    /// With permitted capabilities, a thread may act as any user and group, with any
    /// memberships and every offered privilege. Otherwise it may act only as its own users and
    /// groups, with exactly its supplementary groups and no privileges.
    fn term(&self, offered: Privileges, credentials: &Credentials) -> AuthorityTerm {
        let domains = self.domains;
        if credentials.permitted {
            let domain = |domain| PrincipalPattern {
                exact: Vec::new(),
                domains: vec![domain],
            };
            return AuthorityTerm {
                owners: domain(domains.user_domain()),
                groups: domain(domains.group_domain()),
                required: Vec::new(),
                optional: domain(domains.group_domain()),
                privileges: offered,
            };
        }
        let exact = |principals: &[Principal]| {
            let mut exact = principals.to_vec();
            exact.sort_unstable();
            exact.dedup();
            PrincipalPattern {
                exact,
                domains: Vec::new(),
            }
        };
        let (user, group) = (credentials.user, credentials.group);
        let users = [user.real, user.effective, user.saved, user.fs].map(|id| domains.user(id));
        let groups =
            [group.real, group.effective, group.saved, group.fs].map(|id| domains.group(id));
        AuthorityTerm {
            owners: exact(&users),
            groups: exact(&groups),
            required: self.memberships(credentials),
            optional: PrincipalPattern::default(),
            privileges: Privileges::empty(),
        }
    }

    /// The subject that file requests made by a thread running as `credentials` act as: its
    /// filesystem IDs and supplementary groups, with the offered privileges its effective
    /// capabilities map to.
    fn subject(&self, offered: Privileges, credentials: &Credentials) -> Subject {
        let mut privileges = Privileges::empty();
        privileges.set(
            Privileges::all() - Privileges::CHANGE_ROOT,
            credentials.effective_fs,
        );
        privileges.set(Privileges::CHANGE_ROOT, credentials.effective_other);
        Subject {
            owner: self.domains.user(credentials.user.fs),
            group: self.domains.group(credentials.group.fs),
            identities: self.memberships(credentials),
            privileges: privileges & offered,
        }
    }

    /// The principals of the supplementary groups of `credentials`.
    fn memberships(&self, credentials: &Credentials) -> Vec<Principal> {
        credentials
            .groups
            .iter()
            .map(|&id| self.domains.group(id))
            .collect()
    }
}
