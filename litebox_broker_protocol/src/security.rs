// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The guest-neutral security model: principals, rights, privileges, subjects and terms.
//!
//! Every guest's credentials and object security are encodings into these concepts, and the
//! broker evaluates only them. The pattern and term algebra here is pure: shims compute meets and
//! check terms with it, and the broker re-checks every commit with the same code. The access
//! evaluator over descriptors lives in broker core.
//!
//! Variable-size values ([`PrincipalSet`], [`Pattern`], [`Subject`] and [`Term`]) can hold tens
//! of thousands of principals, so they do not cross the control ring; they have byte codecs
//! (`to_bytes` and `from_bytes`) for shared-buffer payloads instead.

mod ids;
mod pattern;
mod term;
#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use bitflags::bitflags;
use thiserror::Error;

use crate::fs::FileMode;
use crate::{ProcessId, ThreadId};

/// Most principals a term's `binding` may hold (Linux `NGROUPS_MAX`).
///
/// Loading a launch and every commit check the bound, and a term's release relies on it.
pub const MAX_BINDING: usize = 65_536;

/// Most slots a credential holds, and so the most an [`ActAs`] can name.
pub const MAX_SLOTS: usize = 8;

/// An opaque principal domain, registered by the deployment.
///
/// Separate numeric spaces (POSIX uids and gids) use different domains. This crate defines only
/// the reserved [`DomainId::UNMAPPED`]; host front ends choose the domains of each guest.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainId(pub u32);

impl DomainId {
    /// The reserved domain of identities the broker cannot map.
    ///
    /// A principal in it matches nothing, no subject holds one, and no term or subject may name
    /// the domain at all.
    pub const UNMAPPED: Self = Self(u32::MAX);
}

wire_struct! {
    /// A broker identity: an opaque id within a domain.
    ///
    /// Principals order by domain, then id.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Principal {
        /// Domain the id belongs to.
        pub domain: DomainId,
        /// Id within the domain.
        pub id: u32,
    }
}

impl Principal {
    /// An identity the broker cannot map, as storage reports an unmapped id.
    pub const UNMAPPED: Self = Self::new(DomainId::UNMAPPED, 0);

    /// Creates the principal `id` in `domain`.
    pub const fn new(domain: DomainId, id: u32) -> Self {
        Self { domain, id }
    }

    /// Whether the principal is in the reserved [`DomainId::UNMAPPED`] domain.
    pub const fn is_unmapped(self) -> bool {
        self.domain.0 == DomainId::UNMAPPED.0
    }

    /// Whether `self` and `other` name the same identity.
    ///
    /// Two `UNMAPPED` principals are never the same, so an object with an `UNMAPPED` owner never
    /// has the same owner as another object. Use this, not `==`, for same-owner tests.
    pub fn same_as(self, other: Self) -> bool {
        self == other && !self.is_unmapped()
    }
}

/// A finite set of principals.
///
/// The set is kept canonical: domains ascend, and each domain has a non-empty, strictly ascending
/// list of ids, so equal sets compare equal and set operations are linear merges.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PrincipalSet {
    domains: Vec<(DomainId, Vec<u32>)>,
}

/// One domain's part of a [`Pattern`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DomainPattern {
    /// Exactly the listed ids, which a canonical pattern keeps non-empty and strictly ascending.
    Listed(Vec<u32>),
    /// Every id of the domain except the listed ones, which a canonical pattern keeps strictly
    /// ascending. `AllBut` with no ids is the whole domain.
    AllBut(Vec<u32>),
}

/// A set of principals that is finite or cofinite within each of finitely many domains.
///
/// Patterns are closed under union, intersection and difference. A domain the pattern does not
/// name contributes no principal. The pattern is kept canonical: domains ascend, ids within each
/// domain strictly ascend, and no domain is `Listed` with no ids.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Pattern {
    domains: Vec<(DomainId, DomainPattern)>,
}

bitflags! {
    /// Overrides a subject holds: each grants named rights on any object of its kind, or allows
    /// a named operation, possibly under a condition the access check applies.
    ///
    /// Only the privileges with consumers are defined; decoding refuses unknown bits.
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct Privileges: u32 {
        /// Grants `READ`, `READ_XATTR`, `READ_ATTRIBUTES` and `READ_SECURITY`.
        const READ_ANY = 1 << 0;
        /// Grants traverse, except on a directory whose entries the request changes.
        const LOOKUP_ANY = 1 << 1;
        /// Grants traverse.
        const TRAVERSE_ANY = 1 << 2;
        /// Grants `WRITE`, `APPEND`, `REMOVE`, `TOUCH`, `REPARENT` and `WRITE_XATTR`; with
        /// [`Self::READ_ANY`], also `LINK` on a regular file without elevation grants.
        const WRITE_ANY = 1 << 3;
        /// Grants `EXECUTE` if some effective entry allows `EXECUTE` to anyone.
        const EXECUTE_ANY = 1 << 4;
        /// Grants `DELETE`.
        const DELETE_ANY = 1 << 5;
        /// Grants the owner's standing rights except `WRITE_OWNER`, and owner standing.
        const ACT_AS_OWNER = 1 << 6;
        /// Allows any owner or group on a file-system object.
        const SET_ANY_OWNER = 1 << 7;
        /// Allows mounting, binding, moving and rerooting, creating or joining views, and setting
        /// host names.
        const MANAGE_VIEWS = 1 << 8;
    }
}

bitflags! {
    /// Rights on file-system objects. "File" covers every non-directory.
    ///
    /// Decoding refuses unknown bits.
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct FileRights: u32 {
        /// Read data, or list a directory.
        const READ = 1 << 0;
        /// Write data, or add a file to a directory.
        const WRITE = 1 << 1;
        /// Append data, or add a subdirectory to a directory.
        const APPEND = 1 << 2;
        /// Execute a file, or traverse a directory.
        const EXECUTE = 1 << 3;
        /// Delete this object.
        const DELETE = 1 << 4;
        /// Delete any entry of a directory.
        const DELETE_CHILD = 1 << 5;
        /// Remove an entry of a directory, subject to the deletion rule.
        const REMOVE = 1 << 6;
        /// Move a directory to a new parent.
        const REPARENT = 1 << 7;
        /// Set both times to now.
        const TOUCH = 1 << 8;
        /// Hard-link a file.
        const LINK = 1 << 9;
        /// Read times and flags.
        const READ_ATTRIBUTES = 1 << 10;
        /// Change times and the flags that restrict no access.
        const WRITE_ATTRIBUTES = 1 << 11;
        /// Read extended attributes.
        const READ_XATTR = 1 << 12;
        /// Write or remove extended attributes.
        const WRITE_XATTR = 1 << 13;
        /// Read entries and flags.
        const READ_SECURITY = 1 << 14;
        /// Change entries and flags.
        const WRITE_SECURITY = 1 << 15;
        /// Change the owner or group.
        const WRITE_OWNER = 1 << 16;
    }
}

/// One acting identity, held in a slot of a broker-held credential.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Subject {
    /// Default owner for new objects; the subject always holds it.
    pub owner: Principal,
    /// Default group for new objects; the subject always holds it.
    pub group: Principal,
    /// Enabled memberships, which match allow and deny entries.
    pub identities: PrincipalSet,
    /// Memberships that match deny entries only.
    pub deny_only: PrincipalSet,
    /// Overrides the subject holds.
    pub privileges: Privileges,
}

/// The bound on what a credential may become, which admits every slot of the credential.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Term {
    /// Owner choices: each slot acts as one owner at a time.
    pub owners: Pattern,
    /// Group choices: each slot acts as one group at a time.
    pub groups: Pattern,
    /// Memberships that may grant access.
    pub grantable: Pattern,
    /// Memberships no slot may drop, since deny entries may name them. A binding membership
    /// outside `grantable` is deny-only. Holds at most [`MAX_BINDING`] principals.
    pub binding: PrincipalSet,
    /// Privileges any slot may hold.
    pub privileges: Privileges,
    /// Forbids elevation at exec (Linux `no_new_privs`).
    pub no_elevation: bool,
}

/// A refused security-model value.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecurityError {
    /// A term's `binding` would hold more than [`MAX_BINDING`] principals.
    #[error("term binding holds more than MAX_BINDING principals")]
    BindingTooLarge,
    /// A term or subject names the reserved `UNMAPPED` domain.
    #[error("term or subject names the UNMAPPED domain")]
    NamesUnmapped,
}

/// Error decoding or encoding a variable-size security payload.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecurityCodecError {
    /// The payload is longer than the caller's limit.
    #[error("security payload exceeds its length limit")]
    TooLarge,
    /// The payload ends before the value does, or a count exceeds the bytes that remain.
    #[error("truncated security payload")]
    Truncated,
    /// Bytes remain after the value.
    #[error("trailing security payload bytes")]
    TrailingBytes,
    /// Domains or ids are unsorted or repeated, or a domain has no ids where it needs some.
    #[error("non-canonical security payload")]
    NonCanonical,
    /// A tag, boolean or flag word holds an unknown value.
    #[error("invalid security payload value")]
    InvalidValue,
    /// The decoded value is one the model refuses.
    #[error(transparent)]
    Refused(#[from] SecurityError),
    /// Allocating the encoded or decoded value failed.
    #[error("security payload allocation failed")]
    OutOfMemory,
}

wire_enum! {
    /// A credential holder of the requesting process.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum CredentialRef {
        /// The thread's override if it has one, otherwise its own credential.
        Thread(ThreadId),
        /// The copy prepared for a pending child.
        PendingChild(ProcessId),
    }
}

wire_struct! {
    /// A non-empty set of credential slot indices, each below [`MAX_SLOTS`].
    ///
    /// There is no default slot, so the set is never empty.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct SlotSet {
        bits: u8,
    }
    validate |value| value.bits != 0
}

const _: () = assert!(MAX_SLOTS <= u8::BITS as usize);

impl SlotSet {
    /// The set holding only `index`, if it is below [`MAX_SLOTS`].
    pub const fn single(index: usize) -> Option<Self> {
        if index < MAX_SLOTS {
            Some(Self { bits: 1 << index })
        } else {
            None
        }
    }

    /// The set whose bit `i` names slot `i`, if any bit is set.
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits == 0 { None } else { Some(Self { bits }) }
    }

    /// The bit mask, whose bit `i` names slot `i`.
    pub const fn bits(self) -> u8 {
        self.bits
    }

    /// Whether the set names slot `index`.
    pub const fn contains(self, index: usize) -> bool {
        index < MAX_SLOTS && self.bits & (1 << index) != 0
    }

    /// The named slot indices, ascending.
    pub fn iter(self) -> impl Iterator<Item = usize> {
        (0..MAX_SLOTS).filter(move |&index| self.contains(index))
    }
}

wire_struct! {
    /// The credential and slots a request acts as.
    ///
    /// The broker checks that the holder belongs to the requesting process. A request never
    /// supplies the subject it acts as, and nothing is acted as by default.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct ActAs {
        /// The credential holder.
        pub credential: CredentialRef,
        /// The slots of that credential the request acts as; the request succeeds iff one of them
        /// alone satisfies the whole operation.
        pub slots: SlotSet,
    }
}

wire_struct! {
    /// A file-system descriptor in its wire form: an owner, a group and mode bits.
    ///
    /// Until a guest needs file entries, file descriptors cross the wire only as modes. The mode
    /// keeps all twelve permission and special bits; decoding refuses others. Owner and group may
    /// be `UNMAPPED`, as storage reports ids it cannot map.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct ModeDescriptor {
        /// Owner of the object.
        pub owner: Principal,
        /// Group of the object.
        pub group: Principal,
        /// Permission and special mode bits.
        pub mode: FileMode,
    }
}
