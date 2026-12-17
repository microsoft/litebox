// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The guest-neutral security model: principals, rights, privileges, subjects and terms.
//!
//! Every guest's credentials and object security are encodings into these concepts, and the
//! broker's access evaluator reads only them. The set, list and term algebra here is pure, so
//! shims can compute changes with the same code the broker uses to re-check every commit. The
//! access evaluator over descriptors lives in broker core.
//!
//! Variable-size values ([`PrincipalSet`], [`PrincipalList`], [`Subject`] and [`Term`]) can hold
//! tens of thousands of principals, so they do not cross the control ring. A [`Credential`] holding
//! them crosses in a shared-buffer payload instead, through a byte codec (`to_bytes` and
//! `from_bytes`) that encodes each distinct id list once.

pub(crate) mod credential;
mod ids;
mod principals;
mod term;
#[cfg(test)]
mod tests;

use alloc::boxed::Box;
use alloc::vec::Vec;

use bitflags::bitflags;
use thiserror::Error;

use crate::fs::FileMode;
use crate::shared_buffer::{
    MAX_SHARED_BUFFER_SEQUENCE_SLOTS, SHARED_BUFFER_SLOT_SIZE, SharedBufferSequence,
};
use crate::{ProcessId, ThreadId};

/// Most principals a term's `binding` may hold (Linux `NGROUPS_MAX`).
///
/// Loading a launch and every commit check the bound, and a term's release relies on it.
pub const MAX_BINDING: usize = 65_536;

/// Most slots a credential holds, and so the most an [`ActAs`] can name.
pub const MAX_SLOTS: usize = 8;

/// Most bytes of a credential's [`Credential::native`] data.
///
/// The data is a guest's own record of state the model doesn't hold, such as an NT token's
/// small fields, so a page bounds it while keeping every credential copy cheap.
pub const MAX_NATIVE_SIZE: usize = 4096;

/// Most bytes of a launch's [`Launch::presentation`] map.
///
/// The map tells a guest how to present its principals, such as which domains hold its user
/// and group ids; a page leaves ample room while bounding what every process keeps a copy of.
pub const MAX_PRESENTATION_SIZE: usize = 4096;

/// Most bytes of a credential's encoding: one operation-scoped shared-buffer sequence, in which
/// credentials cross between a guest and the broker.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a sequence has 16 slots, which fits u32"
)]
pub const MAX_CREDENTIAL_SIZE: u32 =
    MAX_SHARED_BUFFER_SEQUENCE_SLOTS as u32 * SHARED_BUFFER_SLOT_SIZE;

/// Most ids a credential's sets and lists hold in total, summed over every domain of each
/// (an `AllBut` part's excluded ids included): room for [`MAX_BINDING`] in each of the term's
/// three sets and its binding, and in each slot's two lists.
///
/// The encoding stores a shared id list once, so its size does not bound the decoded value;
/// this does, so that decoding a payload never expands it by more than a few megabytes.
pub const MAX_CREDENTIAL_IDS: usize = (4 + 2 * MAX_SLOTS) * MAX_BINDING;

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

/// A finite list of principals, sorted and without repeats.
///
/// Holds the memberships a credential names one by one: a [`Subject`]'s `identities` and
/// `deny_only`, and a [`Term`]'s `binding`. A [`PrincipalSet`] may instead hold every id of a
/// domain but some, as root's choices of owner and group do.
///
/// Ids are grouped by domain, as in [`PrincipalSet`], so operations mixing lists and sets proceed
/// one domain at a time, and the credential encoding stores each id list once however many slots
/// share it.
///
/// The list is kept canonical: domains ascend, and each domain has a non-empty, strictly
/// ascending list of ids, so equal lists compare equal and their operations are linear merges.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PrincipalList {
    domains: Vec<(DomainId, Vec<u32>)>,
}

/// The ids a [`PrincipalSet`] holds in one domain.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IdSet {
    /// Exactly the listed ids, which a canonical set keeps non-empty and strictly ascending.
    Listed(Vec<u32>),
    /// Every id of the domain except the listed ones, which a canonical set keeps strictly
    /// ascending. `AllBut` with no ids is the whole domain.
    AllBut(Vec<u32>),
}

/// A set of principals that is finite or cofinite within each of finitely many domains.
///
/// These sets are closed under union, intersection and difference. A domain the set does not
/// name contributes no principal. The set is kept canonical: domains ascend, ids within each
/// domain strictly ascend, and no domain is `Listed` with no ids.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PrincipalSet {
    domains: Vec<(DomainId, IdSet)>,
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
    pub identities: PrincipalList,
    /// Memberships that match deny entries only.
    pub deny_only: PrincipalList,
    /// Overrides the subject holds.
    pub privileges: Privileges,
}

/// The bound on what a credential may become, which admits every slot of the credential.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Term {
    /// Owner choices: each slot acts as one owner at a time.
    pub owners: PrincipalSet,
    /// Group choices: each slot acts as one group at a time.
    pub groups: PrincipalSet,
    /// Memberships that may grant access.
    pub grantable: PrincipalSet,
    /// Memberships no slot may drop, since deny entries may name them. A binding membership
    /// outside `grantable` is deny-only. Holds at most [`MAX_BINDING`] principals.
    pub binding: PrincipalList,
    /// Privileges any slot may hold.
    pub privileges: Privileges,
    /// Forbids elevation at exec (Linux `no_new_privs`).
    pub no_elevation: bool,
}

wire_enum! {
    /// A refused security-model value.
    ///
    /// The broker refuses a launch or a credential commit with one of these; a refusal names
    /// what the launch or commit asked for, not a transport or broker failure.
    #[derive(Clone, Copy, Debug, Error, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum SecurityError {
        /// A term's `binding` would hold more than [`MAX_BINDING`] principals.
        #[error("term binding holds more than MAX_BINDING principals")]
        BindingTooLarge,
        /// A term, subject or user names the reserved `UNMAPPED` domain.
        #[error("term, subject or user names the UNMAPPED domain")]
        NamesUnmapped,
        /// A credential holds no slot, or more than [`MAX_SLOTS`].
        #[error("credential holds no slot or more than MAX_SLOTS")]
        SlotCount,
        /// A credential's term does not admit one of its slots.
        #[error("credential term does not admit a slot")]
        NotAdmitted,
        /// A slot of a credential with a user does not hold the user.
        #[error("credential slot does not hold the user")]
        UserNotHeld,
        /// A credential's term does not offer its user as an owner choice, or cannot grant it.
        #[error("credential term does not offer the user")]
        UserNotOffered,
        /// A commit changes the credential's user, which is fixed for the credential's life.
        #[error("credential user cannot change")]
        UserChanged,
        /// A commit's term is not a restriction of the term it replaces.
        #[error("new term is not a restriction of the old term")]
        NotRestriction,
        /// A credential's native data exceeds [`MAX_NATIVE_SIZE`].
        #[error("credential native data exceeds MAX_NATIVE_SIZE")]
        NativeTooLarge,
        /// A launch's presentation map exceeds [`MAX_PRESENTATION_SIZE`].
        #[error("launch presentation exceeds MAX_PRESENTATION_SIZE")]
        PresentationTooLarge,
        /// A credential's encoding exceeds [`MAX_CREDENTIAL_SIZE`], or its sets and lists
        /// hold more than [`MAX_CREDENTIAL_IDS`] ids.
        #[error("credential exceeds MAX_CREDENTIAL_SIZE or MAX_CREDENTIAL_IDS")]
        CredentialTooLarge,
        /// A term holds a privilege bit this protocol does not define.
        #[error("term holds an unknown privilege")]
        UnknownPrivileges,
    }
}

/// Error decoding or encoding a credential payload.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecurityCodecError {
    /// The payload, or the value's encoding, is longer than [`MAX_CREDENTIAL_SIZE`].
    #[error("security payload exceeds MAX_CREDENTIAL_SIZE")]
    TooLarge,
    /// The payload ends before the value does, or a count exceeds the bytes that remain.
    #[error("truncated security payload")]
    Truncated,
    /// Bytes remain after the value.
    #[error("trailing security payload bytes")]
    TrailingBytes,
    /// Domains, ids or id lists are unsorted or repeated, a domain has no ids where it needs
    /// some, or an id list is unused.
    #[error("non-canonical security payload")]
    NonCanonical,
    /// A tag, boolean, flag word or id-list index holds an unknown value.
    #[error("invalid security payload value")]
    InvalidValue,
    /// The model refuses the value decoded or to encode. Decoding refuses a value as soon as it
    /// holds more than [`MAX_CREDENTIAL_IDS`] ids, before reading the rest of the payload.
    #[error(transparent)]
    Refused(#[from] SecurityError),
    /// Allocating the encoded or decoded value failed.
    #[error("security payload allocation failed")]
    OutOfMemory,
}

/// A broker-held credential: the slots a thread acts as and the term that bounds them.
///
/// A valid credential (see [`Credential::validate`]) holds between one and [`MAX_SLOTS`] slots,
/// each of which its term admits.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Credential {
    /// A principal fixed for the credential's life (an NT token's user), if any: every slot
    /// holds it, and the term offers it as an owner and includes it in `grantable`.
    pub user: Option<Principal>,
    /// The bound on what the credential may become.
    pub term: Term,
    /// The acting identities, by slot index.
    pub slots: Vec<Subject>,
    /// Opaque guest data, at most [`MAX_NATIVE_SIZE`] bytes, that the broker stores and copies
    /// but never decides on.
    pub native: Vec<u8>,
}

/// A root process's initial credential and presentation map, which its host's trusted launch
/// channel supplies.
///
/// The root's initial thread holds a credential with this term, user and native data, and the
/// subject as its only slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch {
    /// The initial credential's term.
    pub term: Term,
    /// The initial credential's slot 0.
    pub subject: Subject,
    /// The initial credential's user.
    pub user: Option<Principal>,
    /// The initial credential's native data.
    pub native: Vec<u8>,
    /// Opaque bytes, at most [`MAX_PRESENTATION_SIZE`], that tell the guest how to present its
    /// principals. The broker never interprets them: every process of the launch receives them
    /// unchanged when it connects.
    pub presentation: Vec<u8>,
}

/// The version of one credential state.
///
/// The broker takes versions from one increasing counter, so a version never names two states:
/// a commit names the version it read, and takes effect only if the holder still has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialVersion(pub u64);

wire_enum! {
    /// Which holders a credential commit changes.
    ///
    /// A pending child's copy has no other holder, so both scopes change it alike.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum CommitScope {
        /// Only the named holder, which gets a new credential object; every other holder keeps
        /// the old one (copy on write, as Linux credentials change).
        Holder,
        /// Every holder of the named holder's credential object, which changes in place (as an
        /// NT token's adjustments or macOS set-id calls change every thread sharing it).
        Shared,
    }
}

wire_enum! {
    /// A credential holder of the requesting process.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum CredentialRef {
        /// The thread's credential.
        Thread(ThreadId),
        /// The copy prepared for a pending child.
        PendingChild(ProcessId),
    }
}

wire_struct! {
    /// Request to read a credential holder's credential.
    ///
    /// The broker writes the credential's encoding (see [`Credential::to_bytes`]) at the start of
    /// the buffer; a buffer of [`MAX_CREDENTIAL_SIZE`] bytes holds every credential.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ReadCredentialRequest {
        /// The holder to read.
        pub holder: CredentialRef,
        /// Where the broker writes the credential.
        pub buffer: SharedBufferSequence,
    }
}

wire_struct! {
    /// Request to replace a credential holder's credential, if it still has the version read.
    ///
    /// If the proposal is valid on its own but the holder has another version, the broker writes
    /// the current credential's encoding at the start of the buffer instead, so a buffer of
    /// [`MAX_CREDENTIAL_SIZE`] bytes always suffices.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CommitCredentialRequest {
        /// The holder to change.
        pub holder: CredentialRef,
        /// The version the change is based on.
        pub version: CredentialVersion,
        /// Which holders the change applies to.
        pub scope: CommitScope,
        /// Byte length of the new credential's encoding at the start of the buffer.
        pub length: u32,
        /// Holds the new credential, and receives the current one on a conflict.
        pub buffer: SharedBufferSequence,
    }
}

wire_struct! {
    /// A credential the broker wrote into a request's shared buffer.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CredentialSnapshot {
        /// The credential's version.
        pub version: CredentialVersion,
        /// Byte length of its encoding at the start of the buffer.
        pub length: u32,
    }
}

/// Why the broker did not commit a credential change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitRejection {
    /// The holder no longer has the version the commit named.
    Conflict {
        /// The holder's current version.
        version: CredentialVersion,
        /// The holder's current credential, for the caller to base a retry on. Boxed, so a
        /// rejection, which callers pass up, stays small.
        credential: Box<Credential>,
    },
    /// The model refuses the change.
    Refused(SecurityError),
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
    /// A request names a holder in its own process; it never supplies the subject it acts as, and
    /// nothing is acted as by default.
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
    /// Until a guest needs file entries, file-system descriptors cross the wire only as modes.
    /// The mode keeps all twelve permission and special bits; decoding refuses others. Owner and
    /// group may be `UNMAPPED`, as storage reports ids it cannot map.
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
