// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Wire forms of the security model.
//!
//! Fixed-size values use [`Wire`]. A [`Credential`] can hold hundreds of thousands of
//! principals, so it crosses in a shared-buffer payload through a byte codec instead. Its
//! principal sets and lists group principals by domain, and they usually repeat one another's id
//! lists (a non-root POSIX credential's supplementary groups are its grantable set, its binding
//! and its identities), so the payload holds each distinct id list once, in a table that the
//! sets and lists index:
//!
//! - credential: `u32` id-list count, then per id list `u32` id count and ids; the user, as an
//!   optional principal; the term; `u8` slot count, then the slots as subjects; `u32` native
//!   length, then the native bytes;
//! - principal list: `u32` domain count, then per domain `u32` domain and `u32` id-list index
//!   (of a non-empty id list);
//! - principal set: `u32` domain count, then per domain `u32` domain, `u8` kind (0 listed, 1 all
//!   but) and `u32` id-list index (of a non-empty id list if listed);
//! - subject: owner, group, identities, deny-only memberships, `u32` privileges;
//! - term: owners, groups, grantable, binding, `u32` privileges, `u8` no-elevation flag.
//!
//! Domains and ids strictly ascend, id lists strictly ascend (comparing them as id sequences),
//! and the credential uses every id list, so each credential has exactly one encoding. Decoding
//! refuses any other encoding, bounds every count by the bytes that remain before allocating,
//! stops before the value would hold more than [`MAX_CREDENTIAL_IDS`] ids, and refuses a
//! credential the model refuses.

use alloc::vec::Vec;

use crate::security::credential::CredentialParts;
use crate::security::{
    Credential, CredentialCodecError, CredentialVersion, DomainId, FileRights, IdSet,
    MAX_CREDENTIAL_IDS, MAX_CREDENTIAL_SIZE, Principal, PrincipalList, PrincipalSet, Privileges,
    SecurityError, Subject, Term,
};

use super::{Decoder, Encoder, Wire, WireError};

wire_newtype!(DomainId: u32);
wire_newtype!(CredentialVersion: u64);
wire_flags!(Privileges: u32);
wire_flags!(FileRights: u32);

const LISTED: u8 = 0;
const ALL_BUT: u8 = 1;

const COUNT_SIZE: usize = <u32 as Wire>::MAX_SIZE;
const ID_SIZE: usize = <u32 as Wire>::MAX_SIZE;
const LIST_DOMAIN_SIZE: usize = <DomainId as Wire>::MAX_SIZE + COUNT_SIZE;
const SET_DOMAIN_SIZE: usize = LIST_DOMAIN_SIZE + <u8 as Wire>::MAX_SIZE;
const SUBJECT_MIN_SIZE: usize =
    2 * <Principal as Wire>::MAX_SIZE + 2 * COUNT_SIZE + <Privileges as Wire>::MAX_SIZE;

impl From<WireError> for CredentialCodecError {
    fn from(_: WireError) -> Self {
        Self::Malformed
    }
}

/// Reads a count of items at least `item_size` bytes long each, refusing one the remaining bytes
/// cannot hold.
fn decode_count(
    decoder: &mut Decoder<'_>,
    item_size: usize,
) -> Result<usize, CredentialCodecError> {
    let count =
        usize::try_from(u32::decode(decoder)?).map_err(|_| CredentialCodecError::Malformed)?;
    if count > decoder.remaining().len() / item_size {
        return Err(CredentialCodecError::Malformed);
    }
    Ok(count)
}

fn vec_with_capacity<T>(count: usize) -> Result<Vec<T>, CredentialCodecError> {
    let mut items = Vec::new();
    items
        .try_reserve_exact(count)
        .map_err(|_| CredentialCodecError::OutOfMemory)?;
    Ok(items)
}

fn encode_count(count: usize, encoder: &mut Encoder) {
    // The encoder runs only on credentials whose encoding fits `MAX_CREDENTIAL_SIZE`, so every
    // count is far below 2^32.
    u32::try_from(count).unwrap_or(u32::MAX).encode(encoder);
}

fn part_ids(part: &IdSet) -> &[u32] {
    let (IdSet::Listed(ids) | IdSet::AllBut(ids)) = part;
    ids
}

impl<'a> CredentialParts<'a> {
    /// The distinct id lists the credential's sets and lists hold, strictly ascending.
    ///
    /// The table holds at most one reference per domain part of a value the caller already
    /// holds, so it is smaller than that value and needs no separate bound.
    fn id_lists(self) -> Vec<&'a [u32]> {
        let term = self.term;
        let mut lists: Vec<&[u32]> = [&term.owners, &term.groups, &term.grantable]
            .into_iter()
            .flat_map(|set| set.domains().map(|(_, part)| part_ids(part)))
            .chain(
                self.principal_lists()
                    .flat_map(|list| list.domains().map(|(_, ids)| ids)),
            )
            .collect();
        lists.sort_unstable();
        lists.dedup();
        lists
    }

    /// The byte length of the credential's payload encoding.
    pub(crate) fn encoded_len(self) -> usize {
        self.encoded_len_with(&self.id_lists())
    }

    fn encoded_len_with(self, lists: &[&[u32]]) -> usize {
        let list_len =
            |list: &PrincipalList| COUNT_SIZE + list.domains().count() * LIST_DOMAIN_SIZE;
        let set_len = |set: &PrincipalSet| COUNT_SIZE + set.domains().count() * SET_DOMAIN_SIZE;
        let table_len = COUNT_SIZE
            + lists
                .iter()
                .map(|ids| COUNT_SIZE + ids.len() * ID_SIZE)
                .sum::<usize>();
        let user_len =
            <bool as Wire>::MAX_SIZE + self.user.map_or(0, |_| <Principal as Wire>::MAX_SIZE);
        let term = self.term;
        let term_len = set_len(&term.owners)
            + set_len(&term.groups)
            + set_len(&term.grantable)
            + list_len(&term.binding)
            + <Privileges as Wire>::MAX_SIZE
            + <bool as Wire>::MAX_SIZE;
        let slots_len = <u8 as Wire>::MAX_SIZE
            + self
                .slots
                .iter()
                .map(|slot| {
                    SUBJECT_MIN_SIZE - 2 * COUNT_SIZE
                        + list_len(&slot.identities)
                        + list_len(&slot.deny_only)
                })
                .sum::<usize>();
        table_len + user_len + term_len + slots_len + COUNT_SIZE + self.native.len()
    }

    fn encode(self, lists: &[&[u32]], encoder: &mut Encoder) {
        let index = |ids: &[u32]| {
            let index = lists
                .binary_search(&ids)
                .expect("the table holds every id list the credential holds");
            u32::try_from(index).unwrap_or(u32::MAX)
        };
        let encode_list = |list: &PrincipalList, encoder: &mut Encoder| {
            encode_count(list.domains().count(), encoder);
            for (domain, ids) in list.domains() {
                domain.encode(encoder);
                index(ids).encode(encoder);
            }
        };
        let encode_set = |set: &PrincipalSet, encoder: &mut Encoder| {
            encode_count(set.domains().count(), encoder);
            for (domain, part) in set.domains() {
                domain.encode(encoder);
                let kind = match part {
                    IdSet::Listed(_) => LISTED,
                    IdSet::AllBut(_) => ALL_BUT,
                };
                kind.encode(encoder);
                index(part_ids(part)).encode(encoder);
            }
        };

        encode_count(lists.len(), encoder);
        for ids in lists {
            encode_count(ids.len(), encoder);
            for id in *ids {
                id.encode(encoder);
            }
        }
        self.user.encode(encoder);
        let term = self.term;
        encode_set(&term.owners, encoder);
        encode_set(&term.groups, encoder);
        encode_set(&term.grantable, encoder);
        encode_list(&term.binding, encoder);
        term.privileges.encode(encoder);
        term.no_elevation.encode(encoder);
        u8::try_from(self.slots.len())
            .unwrap_or(u8::MAX)
            .encode(encoder);
        for slot in self.slots {
            slot.owner.encode(encoder);
            slot.group.encode(encoder);
            encode_list(&slot.identities, encoder);
            encode_list(&slot.deny_only, encoder);
            slot.privileges.encode(encoder);
        }
        encode_count(self.native.len(), encoder);
        encoder.bytes.extend_from_slice(self.native);
    }
}

/// The id lists of a payload being decoded.
struct ListTable {
    lists: Vec<Vec<u32>>,
    used: Vec<bool>,
    /// Ids the decoded value lists so far, counting each use of a list.
    ids: usize,
}

impl ListTable {
    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CredentialCodecError> {
        let count = decode_count(decoder, COUNT_SIZE)?;
        let mut lists: Vec<Vec<u32>> = vec_with_capacity(count)?;
        for _ in 0..count {
            let len = decode_count(decoder, ID_SIZE)?;
            let mut ids = vec_with_capacity(len)?;
            for _ in 0..len {
                ids.push(u32::decode(decoder)?);
            }
            if lists.last().is_some_and(|last| *last >= ids) {
                return Err(CredentialCodecError::Malformed);
            }
            lists.push(ids);
        }
        let mut used = vec_with_capacity(count)?;
        used.resize(count, false);
        Ok(Self {
            lists,
            used,
            ids: 0,
        })
    }

    /// Decodes a list index, returning a copy of the list it names.
    fn take(&mut self, decoder: &mut Decoder<'_>) -> Result<Vec<u32>, CredentialCodecError> {
        let index =
            usize::try_from(u32::decode(decoder)?).map_err(|_| CredentialCodecError::Malformed)?;
        let list = self
            .lists
            .get(index)
            .ok_or(CredentialCodecError::Malformed)?;
        self.ids = self.ids.saturating_add(list.len());
        if self.ids > MAX_CREDENTIAL_IDS {
            return Err(SecurityError::CredentialTooLarge.into());
        }
        self.used[index] = true;
        let mut ids = vec_with_capacity(list.len())?;
        ids.extend_from_slice(list);
        Ok(ids)
    }

    fn decode_list(
        &mut self,
        decoder: &mut Decoder<'_>,
    ) -> Result<PrincipalList, CredentialCodecError> {
        let count = decode_count(decoder, LIST_DOMAIN_SIZE)?;
        let mut domains = vec_with_capacity(count)?;
        for _ in 0..count {
            let domain = DomainId::decode(decoder)?;
            domains.push((domain, self.take(decoder)?));
        }
        PrincipalList::from_canonical(domains).ok_or(CredentialCodecError::Malformed)
    }

    fn decode_set(
        &mut self,
        decoder: &mut Decoder<'_>,
    ) -> Result<PrincipalSet, CredentialCodecError> {
        let count = decode_count(decoder, SET_DOMAIN_SIZE)?;
        let mut domains = vec_with_capacity(count)?;
        for _ in 0..count {
            let domain = DomainId::decode(decoder)?;
            let kind = u8::decode(decoder)?;
            let ids = self.take(decoder)?;
            let part = match kind {
                LISTED => IdSet::Listed(ids),
                ALL_BUT => IdSet::AllBut(ids),
                _ => return Err(CredentialCodecError::Malformed),
            };
            domains.push((domain, part));
        }
        PrincipalSet::from_canonical(domains).ok_or(CredentialCodecError::Malformed)
    }

    fn decode_subject(
        &mut self,
        decoder: &mut Decoder<'_>,
    ) -> Result<Subject, CredentialCodecError> {
        Ok(Subject {
            owner: Principal::decode(decoder)?,
            group: Principal::decode(decoder)?,
            identities: self.decode_list(decoder)?,
            deny_only: self.decode_list(decoder)?,
            privileges: Privileges::decode(decoder)?,
        })
    }

    fn decode_credential(decoder: &mut Decoder<'_>) -> Result<Credential, CredentialCodecError> {
        let mut table = Self::decode(decoder)?;
        let user = Option::<Principal>::decode(decoder)?;
        let term = Term {
            owners: table.decode_set(decoder)?,
            groups: table.decode_set(decoder)?,
            grantable: table.decode_set(decoder)?,
            binding: table.decode_list(decoder)?,
            privileges: Privileges::decode(decoder)?,
            no_elevation: bool::decode(decoder)?,
        };
        let slot_count = usize::from(u8::decode(decoder)?);
        if slot_count > decoder.remaining().len() / SUBJECT_MIN_SIZE {
            return Err(CredentialCodecError::Malformed);
        }
        let mut slots = vec_with_capacity(slot_count)?;
        for _ in 0..slot_count {
            slots.push(table.decode_subject(decoder)?);
        }
        let native_len = decode_count(decoder, 1)?;
        let mut native = vec_with_capacity(native_len)?;
        native.extend_from_slice(decoder.slice(native_len)?);
        if !table.used.iter().all(|used| *used) {
            return Err(CredentialCodecError::Malformed);
        }
        Ok(Credential {
            user,
            term,
            slots,
            native,
        })
    }
}

impl Credential {
    /// The byte length of the credential's payload encoding.
    pub fn encoded_len(&self) -> usize {
        self.parts().encoded_len()
    }

    /// Encodes the credential as a payload.
    ///
    /// Fails with [`CredentialCodecError::Refused`] holding [`SecurityError::CredentialTooLarge`]
    /// if the encoding would exceed [`MAX_CREDENTIAL_SIZE`] or [`SecurityError::SlotCount`] if
    /// the credential holds more slots than the encoding can count, and with
    /// [`CredentialCodecError::OutOfMemory`] if allocating the buffer fails. It does not
    /// otherwise check the credential, so the broker refuses an invalid one when it decodes it.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CredentialCodecError> {
        let parts = self.parts();
        if u8::try_from(parts.slots.len()).is_err() {
            return Err(SecurityError::SlotCount.into());
        }
        let lists = parts.id_lists();
        let len = parts.encoded_len_with(&lists);
        if len > MAX_CREDENTIAL_SIZE as usize {
            return Err(SecurityError::CredentialTooLarge.into());
        }
        let mut encoder = Encoder {
            bytes: vec_with_capacity(len)?,
        };
        parts.encode(&lists, &mut encoder);
        Ok(encoder.finish())
    }

    /// Decodes a payload of at most [`MAX_CREDENTIAL_SIZE`] bytes holding exactly one
    /// credential.
    ///
    /// Fails with [`CredentialCodecError::Malformed`] for any encoding but the canonical one,
    /// with [`CredentialCodecError::Refused`] for a credential the model refuses (see
    /// [`Self::validate`]), including a payload longer than [`MAX_CREDENTIAL_SIZE`], and with
    /// [`CredentialCodecError::OutOfMemory`] if allocating the credential fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CredentialCodecError> {
        if bytes.len() > MAX_CREDENTIAL_SIZE as usize {
            return Err(SecurityError::CredentialTooLarge.into());
        }
        let mut decoder = Decoder::new(bytes);
        let credential = ListTable::decode_credential(&mut decoder)?;
        decoder.finish()?;
        credential.validate()?;
        Ok(credential)
    }
}

#[cfg(test)]
mod tests;
