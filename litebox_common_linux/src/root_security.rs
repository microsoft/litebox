// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The root security of POSIX guests: the initial credential and presentation map a host front
//! end hands the broker for a guest's first process, which runs as POSIX ids.
//!
//! Only trusted launch channels (host front ends) build root security. The broker never
//! interprets the presentation map; POSIX shims can decode it with [`PosixDomains::decode`].

use alloc::vec::Vec;

use litebox_broker_protocol::security::{
    Credential, DomainId, Principal, PrincipalList, PrincipalSet, Privileges, RootSecurity,
    SecurityError, Subject, Term,
};

/// The POSIX guest whose encoding a root's security follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestFlavor {
    /// A Linux guest.
    Linux,
    /// A macOS guest.
    MacOs,
}

impl GuestFlavor {
    /// The privileges the guest's root holds: for Linux, every privilege a Linux capability maps
    /// to; for macOS, every privilege macOS root maps to.
    #[must_use]
    pub const fn root_privileges(self) -> Privileges {
        let linux = Privileges::READ_ANY
            .union(Privileges::LOOKUP_ANY)
            .union(Privileges::TRAVERSE_ANY)
            .union(Privileges::WRITE_ANY)
            .union(Privileges::EXECUTE_ANY)
            .union(Privileges::ACT_AS_OWNER)
            .union(Privileges::SET_ANY_OWNER)
            .union(Privileges::MANAGE_VIEWS);
        match self {
            Self::Linux => linux,
            Self::MacOs => linux.union(Privileges::DELETE_ANY),
        }
    }
}

/// The domains a POSIX guest presents its ids in: uid `u` is `(user, u)` and gid `g` is
/// `(group, g)`. The two domains differ, and neither is `UNMAPPED`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PosixDomains {
    user: DomainId,
    group: DomainId,
}

/// The version of the presentation map's encoding that [`PosixDomains::encode`] writes.
const PRESENTATION_VERSION: u8 = 1;

/// The length of an encoded presentation map: the version byte, then each domain as a
/// little-endian `u32`.
const PRESENTATION_LEN: usize = 1 + 2 * size_of::<u32>();

impl PosixDomains {
    /// The user domain a root uses unless its launch channel names another.
    pub const DEFAULT_USER: DomainId = DomainId(1);
    /// The group domain a root uses unless its launch channel names another.
    pub const DEFAULT_GROUP: DomainId = DomainId(2);
    /// The default user and group domains.
    pub const DEFAULT: Self = Self {
        user: Self::DEFAULT_USER,
        group: Self::DEFAULT_GROUP,
    };

    /// The domains presenting uids in `user` and gids in `group`, or `None` if they are the same
    /// or either is `UNMAPPED`.
    #[must_use]
    pub const fn new(user: DomainId, group: DomainId) -> Option<Self> {
        if user.0 == group.0 || user.0 == DomainId::UNMAPPED.0 || group.0 == DomainId::UNMAPPED.0 {
            return None;
        }
        Some(Self { user, group })
    }

    /// The domain uids are presented in.
    #[must_use]
    pub const fn user(self) -> DomainId {
        self.user
    }

    /// The domain gids are presented in.
    #[must_use]
    pub const fn group(self) -> DomainId {
        self.group
    }

    /// The principal uid `uid` presents.
    #[must_use]
    pub const fn user_principal(self, uid: u32) -> Principal {
        Principal::new(self.user, uid)
    }

    /// The principal gid `gid` presents.
    #[must_use]
    pub const fn group_principal(self, gid: u32) -> Principal {
        Principal::new(self.group, gid)
    }

    /// Encodes the domains as a root's presentation map.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(PRESENTATION_LEN);
        bytes.push(PRESENTATION_VERSION);
        bytes.extend_from_slice(&self.user.0.to_le_bytes());
        bytes.extend_from_slice(&self.group.0.to_le_bytes());
        bytes
    }

    /// Decodes a presentation map [`Self::encode`] wrote.
    ///
    /// # Errors
    ///
    /// Returns [`PresentationError`] unless `bytes` is exactly a known version's encoding of two
    /// valid domains.
    pub fn decode(bytes: &[u8]) -> Result<Self, PresentationError> {
        let (&version, domains) = bytes.split_first().ok_or(PresentationError::Malformed)?;
        if version != PRESENTATION_VERSION {
            return Err(PresentationError::UnknownVersion);
        }
        let (user, group) = domains
            .split_first_chunk::<4>()
            .and_then(|(user, rest)| Some((user, <&[u8; 4]>::try_from(rest).ok()?)))
            .ok_or(PresentationError::Malformed)?;
        Self::new(
            DomainId(u32::from_le_bytes(*user)),
            DomainId(u32::from_le_bytes(*group)),
        )
        .ok_or(PresentationError::Malformed)
    }
}

/// Error decoding a POSIX presentation map.
#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum PresentationError {
    /// The map is in a version of the encoding this build does not know.
    #[error("unknown presentation map version")]
    UnknownVersion,
    /// The map is not a valid encoding.
    #[error("malformed presentation map")]
    Malformed,
}

/// The uid a POSIX root runs as unless its launch channel names one.
pub const DEFAULT_UID: u32 = 1000;
/// The gid a POSIX root runs as unless its launch channel names one.
pub const DEFAULT_GID: u32 = 1000;

/// The most distinct supplementary groups a POSIX root holds, Linux's `NGROUPS_MAX`.
pub const MAX_GROUPS: usize = 65_536;

/// Error building a POSIX root's security.
#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum PosixRootSecurityError {
    /// The uid, the gid or a supplementary group is `u32::MAX`, `(uid_t)-1`, which names no one.
    #[error("the id {0} is reserved")]
    ReservedId(u32),
    /// The root has more than [`MAX_GROUPS`] distinct supplementary groups.
    #[error("more than {MAX_GROUPS} supplementary groups")]
    TooManyGroups,
    /// The broker's model refuses the root's security.
    #[error(transparent)]
    Refused(#[from] SecurityError),
}

/// Builds the security of a guest's first process, running as `uid` and `gid` with the
/// supplementary groups `groups`, in any order and possibly repeated, as `flavor` encodes them in
/// `domains`.
///
/// The credential's one subject has `uid` as its owner, `gid` as its group, and `groups` as its
/// identities. Its term offers only `uid` as owner and `gid` as group, has `groups` as both its
/// grantable and binding memberships, so the subject can drop no group, and holds no privileges.
/// For uid 0, the subject holds the guest root's privileges (see
/// [`GuestFlavor::root_privileges`]), and the term offers every id of each domain, lets it hold
/// any group and drop every group, and holds root's privileges. The credential has no user and
/// no native data; the presentation map encodes `domains`.
///
/// # Errors
///
/// Returns [`PosixRootSecurityError::ReservedId`] if any id is `u32::MAX`,
/// [`PosixRootSecurityError::TooManyGroups`] for more than [`MAX_GROUPS`] distinct groups,
/// whatever the uid, and [`PosixRootSecurityError::Refused`] if the model refuses the result.
pub fn posix_root_security(
    flavor: GuestFlavor,
    domains: PosixDomains,
    uid: u32,
    gid: u32,
    groups: &[u32],
) -> Result<RootSecurity, PosixRootSecurityError> {
    if let Some(&id) = [uid, gid].iter().chain(groups).find(|&&id| id == u32::MAX) {
        return Err(PosixRootSecurityError::ReservedId(id));
    }
    let groups: PrincipalList = groups
        .iter()
        .map(|&gid| domains.group_principal(gid))
        .collect();
    if groups.len() > MAX_GROUPS {
        return Err(PosixRootSecurityError::TooManyGroups);
    }
    let root = uid == 0;
    let privileges = if root {
        flavor.root_privileges()
    } else {
        Privileges::empty()
    };
    let term = if root {
        Term {
            owners: PrincipalSet::all_of(domains.user),
            groups: PrincipalSet::all_of(domains.group),
            grantable: PrincipalSet::all_of(domains.group),
            binding: PrincipalList::new(),
            privileges,
            no_elevation: false,
        }
    } else {
        Term {
            owners: PrincipalSet::principal(domains.user_principal(uid)),
            groups: PrincipalSet::principal(domains.group_principal(gid)),
            grantable: PrincipalSet::listed(
                domains.group,
                groups.ids(domains.group).iter().copied(),
            ),
            binding: groups.clone(),
            privileges,
            no_elevation: false,
        }
    };
    let security = RootSecurity {
        credential: Credential {
            user: None,
            term,
            subjects: alloc::vec![Subject {
                owner: domains.user_principal(uid),
                group: domains.group_principal(gid),
                identities: groups,
                deny_only: PrincipalList::new(),
                privileges,
            }],
            native: Vec::new(),
        },
        presentation: domains.encode(),
    };
    security.validate()?;
    Ok(security)
}

/// The security of a guest's first process whose launch channel names no ids: [`DEFAULT_UID`]
/// and [`DEFAULT_GID`], with no supplementary groups, in the default domains.
///
/// # Panics
///
/// Never panics in practice: the default root security is valid.
#[must_use]
pub fn default_posix_root_security(flavor: GuestFlavor) -> RootSecurity {
    posix_root_security(flavor, PosixDomains::DEFAULT, DEFAULT_UID, DEFAULT_GID, &[])
        .expect("the default POSIX root security is valid")
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use litebox_broker_protocol::security::{
        Credential, DomainId, MAX_BINDING, PrincipalList, PrincipalSet, Privileges,
    };

    use super::{
        GuestFlavor, MAX_GROUPS, PosixDomains, PosixRootSecurityError, PresentationError,
        default_posix_root_security, posix_root_security,
    };

    /// The credential of a valid Linux root security, and its one subject.
    fn linux_credential(domains: PosixDomains, uid: u32, gid: u32, groups: &[u32]) -> Credential {
        let credential = posix_root_security(GuestFlavor::Linux, domains, uid, gid, groups)
            .unwrap()
            .credential;
        assert_eq!(credential.subjects.len(), 1);
        credential
    }

    const DOMAINS: PosixDomains = PosixDomains::DEFAULT;

    fn group_list(ids: &[u32]) -> PrincipalList {
        ids.iter().map(|&id| DOMAINS.group_principal(id)).collect()
    }

    #[test]
    fn non_root_term_offers_only_its_ids() {
        // Group 0 makes no root.
        let credential = linux_credential(DOMAINS, 1000, 0, &[20, 10, 20]);
        let (term, subject) = (&credential.term, &credential.subjects[0]);
        let groups = group_list(&[10, 20]);
        assert_eq!(subject.owner, DOMAINS.user_principal(1000));
        assert_eq!(subject.group, DOMAINS.group_principal(0));
        assert_eq!(subject.identities, groups);
        assert!(subject.deny_only.is_empty());
        assert_eq!(subject.privileges, Privileges::empty());
        assert_eq!(
            term.owners,
            PrincipalSet::principal(DOMAINS.user_principal(1000))
        );
        assert_eq!(
            term.groups,
            PrincipalSet::principal(DOMAINS.group_principal(0))
        );
        assert_eq!(
            term.grantable,
            PrincipalSet::listed(DOMAINS.group(), [10, 20])
        );
        assert_eq!(term.binding, groups);
        assert_eq!(term.privileges, Privileges::empty());
        assert!(!term.no_elevation);
        assert_eq!(credential.user, None);
        assert_eq!(credential.native, Vec::<u8>::new());
    }

    #[test]
    fn root_term_offers_whole_domains_and_root_privileges() {
        let credential = linux_credential(DOMAINS, 0, 5, &[4]);
        let (term, subject) = (&credential.term, &credential.subjects[0]);
        let linux_root = GuestFlavor::Linux.root_privileges();
        assert_eq!(subject.owner, DOMAINS.user_principal(0));
        assert_eq!(subject.group, DOMAINS.group_principal(5));
        assert_eq!(subject.identities, group_list(&[4]));
        assert_eq!(subject.privileges, linux_root);
        assert_eq!(term.owners, PrincipalSet::all_of(DOMAINS.user()));
        assert_eq!(term.groups, PrincipalSet::all_of(DOMAINS.group()));
        assert_eq!(term.grantable, PrincipalSet::all_of(DOMAINS.group()));
        assert!(term.binding.is_empty());
        assert_eq!(term.privileges, linux_root);
        assert!(!term.no_elevation);

        let macos = posix_root_security(GuestFlavor::MacOs, DOMAINS, 0, 0, &[])
            .unwrap()
            .credential;
        assert_eq!(macos.term.privileges, GuestFlavor::MacOs.root_privileges());
        assert_eq!(macos.subjects[0].privileges, macos.term.privileges);
        // Without uid 0 the flavors agree.
        assert_eq!(
            default_posix_root_security(GuestFlavor::MacOs),
            default_posix_root_security(GuestFlavor::Linux)
        );
    }

    #[test]
    fn root_security_holds_up_to_max_binding_groups() {
        let groups: Vec<u32> = (0..u32::try_from(MAX_BINDING).unwrap()).collect();
        let credential = linux_credential(DOMAINS, 1000, 1000, &groups);
        assert_eq!(credential.term.binding.len(), MAX_BINDING);

        // Root binds no group, but holds no more groups than anyone else.
        let root = linux_credential(DOMAINS, 0, 0, &groups);
        assert_eq!(root.subjects[0].identities.len(), MAX_GROUPS);
        // Repeats count once.
        let repeated: Vec<u32> = groups.iter().chain(&[0]).copied().collect();
        assert!(posix_root_security(GuestFlavor::Linux, DOMAINS, 1000, 1000, &repeated).is_ok());
        let too_many: Vec<u32> = (0..=u32::try_from(MAX_GROUPS).unwrap()).collect();
        for uid in [1000, 0] {
            assert_eq!(
                posix_root_security(GuestFlavor::Linux, DOMAINS, uid, 1000, &too_many),
                Err(PosixRootSecurityError::TooManyGroups)
            );
        }
    }

    #[test]
    fn root_security_refuses_the_reserved_id() {
        for (uid, gid, groups) in [
            (u32::MAX, 0, &[][..]),
            (0, u32::MAX, &[]),
            (1000, 1000, &[4, u32::MAX]),
        ] {
            assert_eq!(
                posix_root_security(GuestFlavor::Linux, DOMAINS, uid, gid, groups),
                Err(PosixRootSecurityError::ReservedId(u32::MAX))
            );
        }
        let highest = u32::MAX - 1;
        assert!(
            posix_root_security(GuestFlavor::Linux, DOMAINS, highest, highest, &[highest]).is_ok()
        );
    }

    #[test]
    fn domains_must_differ_and_be_mapped() {
        assert_eq!(PosixDomains::new(DomainId(3), DomainId(3)), None);
        assert_eq!(PosixDomains::new(DomainId::UNMAPPED, DomainId(3)), None);
        assert_eq!(PosixDomains::new(DomainId(3), DomainId::UNMAPPED), None);
        let domains = PosixDomains::new(DomainId(7), DomainId(3)).unwrap();
        let security = posix_root_security(GuestFlavor::Linux, domains, 5, 6, &[8]).unwrap();
        let subject = &security.credential.subjects[0];
        assert_eq!(subject.owner.domain, DomainId(7));
        assert_eq!(subject.group.domain, DomainId(3));
        assert_eq!(subject.identities.ids(DomainId(3)), [8]);
        assert_eq!(PosixDomains::decode(&security.presentation), Ok(domains));
        let root = linux_credential(domains, 0, 0, &[]).term;
        assert_eq!(root.owners, PrincipalSet::all_of(DomainId(7)));
        assert_eq!(root.groups, PrincipalSet::all_of(DomainId(3)));
        assert_eq!(root.grantable, PrincipalSet::all_of(DomainId(3)));
    }

    #[test]
    fn presentation_decoding_is_strict() {
        let encoded = DOMAINS.encode();
        assert_eq!(encoded, vec![1, 1, 0, 0, 0, 2, 0, 0, 0]);
        assert_eq!(PosixDomains::decode(&encoded), Ok(DOMAINS));
        assert_eq!(PosixDomains::decode(&[]), Err(PresentationError::Malformed));
        assert_eq!(
            PosixDomains::decode(&encoded[..encoded.len() - 1]),
            Err(PresentationError::Malformed)
        );
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            PosixDomains::decode(&trailing),
            Err(PresentationError::Malformed)
        );
        let mut version = encoded.clone();
        version[0] = 2;
        assert_eq!(
            PosixDomains::decode(&version),
            Err(PresentationError::UnknownVersion)
        );
        let same = [1, 2, 0, 0, 0, 2, 0, 0, 0];
        assert_eq!(
            PosixDomains::decode(&same),
            Err(PresentationError::Malformed)
        );
        let unmapped = [1, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(
            PosixDomains::decode(&unmapped),
            Err(PresentationError::Malformed)
        );
    }
}
