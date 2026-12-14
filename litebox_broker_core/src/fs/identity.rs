// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Trusted file-service configuration: how numeric owners in POSIX-format storage name
//! principals, and the principals that own objects the broker builds.

use litebox_broker_protocol::authority::{DomainId, Principal, PrincipalId};
use litebox_broker_protocol::fs::FileMode;

use crate::descriptor::{Access, FileKind, SecurityDescriptor};

/// Translates the numeric owners and groups of POSIX-format storage (host files, 9P, FUSE, tar
/// images) to principals and back.
///
/// Ids too wide for a principal id, and the reserved id `u32::MAX`, read as
/// [`Principal::UNMAPPED`]; principals of other domains cannot be stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NumericIdentityMap {
    owner_domain: DomainId,
    group_domain: DomainId,
}

impl NumericIdentityMap {
    /// A map whose numeric owners name principals in `owner_domain` and numeric groups in
    /// `group_domain`, or `None` if the domains are equal or either is [`DomainId::UNMAPPED`].
    #[must_use]
    pub const fn new(owner_domain: DomainId, group_domain: DomainId) -> Option<Self> {
        if owner_domain.0 == group_domain.0
            || owner_domain.0 == DomainId::UNMAPPED.0
            || group_domain.0 == DomainId::UNMAPPED.0
        {
            return None;
        }
        Some(Self {
            owner_domain,
            group_domain,
        })
    }

    /// The domain of the owners stored as numbers.
    #[must_use]
    pub const fn owner_domain(self) -> DomainId {
        self.owner_domain
    }

    /// The domain of the groups stored as numbers.
    #[must_use]
    pub const fn group_domain(self) -> DomainId {
        self.group_domain
    }

    /// The principal a stored numeric owner names.
    #[must_use]
    pub const fn owner(self, id: u64) -> Principal {
        principal(self.owner_domain, id)
    }

    /// The principal a stored numeric group names.
    #[must_use]
    pub const fn group(self, id: u64) -> Principal {
        principal(self.group_domain, id)
    }

    /// The numeric owner that stores `owner`, if it has one.
    #[must_use]
    pub fn owner_id(self, owner: Principal) -> Option<u32> {
        numeric(self.owner_domain, owner)
    }

    /// The numeric group that stores `group`, if it has one.
    #[must_use]
    pub fn group_id(self, group: Principal) -> Option<u32> {
        numeric(self.group_domain, group)
    }
}

const fn principal(domain: DomainId, id: u64) -> Principal {
    if id >= u32::MAX as u64 {
        return Principal::UNMAPPED;
    }
    Principal {
        domain,
        #[expect(clippy::cast_possible_truncation, reason = "checked above")]
        id: PrincipalId(id as u32),
    }
}

fn numeric(domain: DomainId, principal: Principal) -> Option<u32> {
    (principal.domain == domain && principal.id.0 != u32::MAX).then_some(principal.id.0)
}

/// An object's owner and group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ownership {
    /// The owner.
    pub owner: Principal,
    /// The group.
    pub group: Principal,
}

impl Ownership {
    /// A `kind` object's descriptor with this owner and group and `mode`.
    #[must_use]
    pub const fn descriptor(self, kind: FileKind, mode: FileMode) -> SecurityDescriptor {
        SecurityDescriptor {
            kind,
            owner: self.owner,
            group: self.group,
            access: Access::Mode(mode),
        }
    }
}

/// Trusted per-file-service configuration, which the deployment always supplies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileServiceSetting {
    /// How numeric owners in POSIX-format storage name principals.
    pub identities: NumericIdentityMap,
    /// Owner and group of the objects the broker builds: in-memory roots, virtual directories,
    /// devices, procfs, whiteouts and anonymous-inode objects.
    pub system: Ownership,
    /// Owner and group of the root of a tar image with no indexed entries.
    pub empty_archive: Ownership,
}
