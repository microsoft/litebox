// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! FUSE reply metadata decoding, locally or in a restricted driver.
//! The server and the driver are separate trust boundaries. Decode a single
//! snapshot, never DMA memory. A driver returns only the fields the broker
//! consumes; verify their provenance against that snapshot before using them.
//! In particular the driver cannot choose node IDs, handles, names or modes.

use super::abi::{self, Attr, Dirent, EntryOut, InitOut, Opcode, OpenOut, Reader, Time};
use super::transport::TransportError;
use super::{Error, out_of_memory};
use alloc::vec::Vec;
use zerocopy::{FromBytes, Immutable, IntoBytes};

#[cfg(test)]
mod tests;

/// The largest snapshot is a directory batch. READ and WRITE file contents
/// are never part of the driver protocol.
pub const MAX_METADATA: usize = 64 * 1024;

/// At most one exchange per successful metadata reply, serialized per connection.
/// Implementations must bound the wait and fail closed if the service exits
/// or stops replying.
pub trait Session: Sync {
    /// # Errors
    ///
    /// The driver could not complete the exchange.
    fn exchange(&self, request: &[u8]) -> Result<Vec<u8>, TransportError>;
}

const INIT: u8 = 1;
const ENTRY: u8 = 2;
const CREATE: u8 = 3;
const ATTR: u8 = 4;
const OPEN: u8 = 5;
const WRITE: u8 = 6;
const LINK: u8 = 7;
const DIR: u8 = 8;

fn kind(op: Opcode) -> Option<u8> {
    Some(match op {
        Opcode::Init => INIT,
        Opcode::Lookup | Opcode::Mkdir | Opcode::Symlink => ENTRY,
        Opcode::Create => CREATE,
        Opcode::Getattr | Opcode::Setattr => ATTR,
        Opcode::Open | Opcode::Opendir => OPEN,
        Opcode::Write => WRITE,
        Opcode::Readlink => LINK,
        Opcode::Readdir => DIR,
        Opcode::Read
        | Opcode::Forget
        | Opcode::BatchForget
        | Opcode::Release
        | Opcode::Releasedir
        | Opcode::Access
        | Opcode::Unlink
        | Opcode::Rmdir
        | Opcode::Fsync
        | Opcode::Fsyncdir
        | Opcode::Rename => return None,
    })
}

/// Decode one tagged metadata snapshot in ring 3. The broker has already
/// correlated the response with its request and chooses the expected type.
/// No sequence state or request arguments need to cross this boundary.
pub fn process(request: &[u8]) -> Vec<u8> {
    match request.split_first() {
        Some((&tag, body)) if body.len() <= MAX_METADATA => project(tag, body),
        _ => alloc::vec![0],
    }
}

pub(super) enum Decoded<'a> {
    Init(InitOut),
    Entry(EntryOut),
    Created(EntryOut, OpenOut),
    Attr(Attr),
    Open(OpenOut),
    Written(u32),
    Link(&'a [u8]),
    Directory(Vec<Dirent<'a>>),
    Empty,
}

pub(super) fn entry(reply: Decoded<'_>) -> Result<EntryOut, Error> {
    match reply {
        Decoded::Entry(entry) => Ok(entry),
        _ => Err(Error::InvalidResponse),
    }
}

pub(super) fn attr(reply: Decoded<'_>) -> Result<Attr, Error> {
    match reply {
        Decoded::Attr(attr) => Ok(attr),
        _ => Err(Error::InvalidResponse),
    }
}

fn decode(kind: u8, bytes: &[u8]) -> Result<Decoded<'_>, Error> {
    let mut r = Reader::new(bytes);
    Ok(match kind {
        INIT => Decoded::Init(InitOut::decode(&mut r)?),
        ENTRY => Decoded::Entry(EntryOut::decode(&mut r)?),
        CREATE => Decoded::Created(EntryOut::decode(&mut r)?, abi::decode_open_out(&mut r)?),
        ATTR => Decoded::Attr(abi::decode_attr_out(&mut r)?),
        OPEN => Decoded::Open(abi::decode_open_out(&mut r)?),
        WRITE => {
            let written = r.u32()?;
            r.skip(4)?;
            Decoded::Written(written)
        }
        LINK if !bytes.is_empty() && !bytes.contains(&0) => Decoded::Link(bytes),
        DIR => Decoded::Directory(Dirent::decode_all(bytes)?),
        _ => return Err(Error::InvalidResponse),
    })
}

/// Fixed-width projections for the little-endian VM ABI. No FUSE padding,
/// generation, expiry or reserved fields cross back into the broker.
#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
struct Attributes {
    ino: u64,
    size: u64,
    seconds: [i64; 3],
    nanos: [u32; 3],
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    blksize: u32,
}

impl From<Attr> for Attributes {
    fn from(a: Attr) -> Self {
        let times = [a.atime, a.mtime, a.ctime];
        Self {
            ino: a.ino,
            size: a.size,
            seconds: times.map(|t| t.seconds),
            nanos: times.map(|t| t.nanoseconds),
            mode: a.mode,
            nlink: a.nlink,
            uid: a.uid,
            gid: a.gid,
            blksize: a.blksize,
        }
    }
}

#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
struct DirectoryRecord {
    ino: u64,
    off: u64,
    len: u32,
    typ: u32,
}

const _: () = assert!(size_of::<DirectoryRecord>() == abi::DIRENT_SIZE);

/// An invalid host reply is a per-operation error, not
/// a reason to stop the service. Names and symlink targets stay in the
/// broker's snapshot; a directory reply is an index, not a second name list.
fn project(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(if kind == DIR { MAX_METADATA } else { 128 });
    out.push(kind);
    if kind == DIR {
        // Stream into one bounded allocation. The driver needn't hold a
        // second vector of borrowed names or grow through many slab sizes.
        let result = Dirent::decode_each(body, |e| {
            let record = DirectoryRecord {
                ino: e.ino,
                off: e.off,
                len: u32::try_from(e.name.len()).map_err(|_| Error::InvalidResponse)?,
                typ: e.typ,
            };
            out.extend_from_slice(record.as_bytes());
            Ok(())
        });
        return if result.is_ok() { out } else { alloc::vec![0] };
    }
    let Ok(decoded) = decode(kind, body) else {
        return alloc::vec![0];
    };
    let entry = |out: &mut Vec<u8>, e: EntryOut| {
        out.extend_from_slice(&e.nodeid.to_le_bytes());
        if e.nodeid != 0 {
            out.extend_from_slice(Attributes::from(e.attr).as_bytes());
        }
    };
    let open = |out: &mut Vec<u8>, o: OpenOut| {
        out.extend_from_slice(&o.fh.to_le_bytes());
        out.extend_from_slice(&o.open_flags.to_le_bytes());
    };
    match decoded {
        Decoded::Init(i) => {
            for v in [i.major, i.minor, i.flags, i.max_write] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            if let Some(pages) = i.max_pages {
                out.extend_from_slice(&pages.to_le_bytes());
            }
        }
        Decoded::Entry(e) => entry(&mut out, e),
        Decoded::Created(e, o) => {
            entry(&mut out, e);
            open(&mut out, o);
        }
        Decoded::Attr(a) => out.extend_from_slice(Attributes::from(a).as_bytes()),
        Decoded::Open(o) => open(&mut out, o),
        Decoded::Written(n) => out.extend_from_slice(&n.to_le_bytes()),
        Decoded::Link(target) => out.extend_from_slice(&(target.len() as u64).to_le_bytes()),
        Decoded::Directory(_) | Decoded::Empty => return alloc::vec![0],
    }
    out
}

fn same(actual: &[u8], expected: &[u8]) -> Result<(), Error> {
    if actual != expected {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}

fn attributes(raw: &[u8], r: &mut Reader<'_>) -> Result<Attr, Error> {
    let raw = raw
        .first_chunk::<{ abi::ATTR_SIZE }>()
        .ok_or(Error::InvalidResponse)?;
    let fields = r.bytes(size_of::<Attributes>())?;
    // Exclude blocks, rdev and flags. Compare against the exact server
    // snapshot, not a second read of a host-writable buffer.
    same(&fields[..16], &raw[..16])?;
    same(&fields[16..68], &raw[24..76])?;
    same(&fields[68..], &raw[80..84])?;
    let a = Attributes::read_from_bytes(fields).map_err(|_| Error::InvalidResponse)?;
    let time = |i: usize| Time {
        seconds: a.seconds[i],
        nanoseconds: a.nanos[i],
    };
    Attr {
        ino: a.ino,
        size: a.size,
        atime: time(0),
        mtime: time(1),
        ctime: time(2),
        mode: a.mode,
        nlink: a.nlink,
        uid: a.uid,
        gid: a.gid,
        blksize: a.blksize,
    }
    .checked()
}

fn opened(raw: &[u8], r: &mut Reader<'_>) -> Result<OpenOut, Error> {
    let raw = raw
        .first_chunk::<{ abi::OPEN_OUT_SIZE }>()
        .ok_or(Error::InvalidResponse)?;
    let fields = r.bytes(12)?;
    same(fields, &raw[..12])?;
    let mut fields = Reader::new(fields);
    Ok(OpenOut {
        fh: fields.u64()?,
        open_flags: fields.u32()?,
    })
}

fn directory<'a>(mut raw: &'a [u8], index: &[u8]) -> Result<Vec<Dirent<'a>>, Error> {
    let (records, rest) = index.as_chunks::<{ abi::DIRENT_SIZE }>();
    if !rest.is_empty() || index.len() > raw.len() {
        return Err(Error::InvalidResponse);
    }
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(index.len() / abi::DIRENT_SIZE)
        .map_err(out_of_memory)?;
    for record in records {
        let (header, tail) = raw
            .split_at_checked(abi::DIRENT_SIZE)
            .ok_or(Error::InvalidResponse)?;
        same(header, record)?;
        let e = DirectoryRecord::read_from_bytes(record).map_err(|_| Error::InvalidResponse)?;
        let len = usize::try_from(e.len).map_err(|_| Error::InvalidResponse)?;
        let name = tail.get(..len).ok_or(Error::InvalidResponse)?;
        if name.is_empty() || len > abi::FUSE_NAME_MAX || name.contains(&0) || name.contains(&b'/')
        {
            return Err(Error::InvalidResponse);
        }
        entries.push(Dirent {
            ino: e.ino,
            off: e.off,
            typ: e.typ,
            name,
        });
        raw = tail
            .get(len.next_multiple_of(8)..)
            .ok_or(Error::InvalidResponse)?;
    }
    same(raw, &[])?;
    Ok(entries)
}

fn verify<'a>(kind: u8, raw: &'a [u8], answer: &[u8]) -> Result<Decoded<'a>, Error> {
    let mut r = Reader::new(answer.strip_prefix(&[kind]).ok_or(Error::InvalidResponse)?);
    let result = match kind {
        INIT => {
            let prefix = raw.first_chunk::<24>().ok_or(Error::InvalidResponse)?;
            let fields = r.bytes(16)?;
            same(&fields[..8], &prefix[..8])?;
            same(&fields[8..12], &prefix[12..16])?;
            same(&fields[12..], &prefix[20..])?;
            let mut f = Reader::new(fields);
            let major = f.u32()?;
            let minor = f.u32()?;
            let max_pages = if minor >= abi::MAX_PAGES_MINOR_VERSION && raw.len() >= 30 {
                let pages = r.u16()?;
                same(&pages.to_le_bytes(), &raw[28..30])?;
                Some(pages)
            } else {
                None
            };
            Decoded::Init(InitOut {
                major,
                minor,
                flags: f.u32()?,
                max_write: f.u32()?,
                max_pages,
            })
        }
        ENTRY | CREATE => {
            let (entry, rest) = raw
                .split_at_checked(abi::ENTRY_OUT_SIZE)
                .ok_or(Error::InvalidResponse)?;
            let nodeid = r.u64()?;
            same(&nodeid.to_le_bytes(), &entry[..8])?;
            let attr = if nodeid == 0 {
                Attr::default()
            } else {
                attributes(&entry[40..], &mut r)?
            };
            let e = EntryOut { nodeid, attr };
            if kind == CREATE {
                Decoded::Created(e, opened(rest, &mut r)?)
            } else {
                Decoded::Entry(e)
            }
        }
        ATTR => Decoded::Attr(attributes(
            raw.get(16..).ok_or(Error::InvalidResponse)?,
            &mut r,
        )?),
        OPEN => Decoded::Open(opened(raw, &mut r)?),
        WRITE => {
            let out = raw
                .first_chunk::<{ abi::WRITE_OUT_SIZE }>()
                .ok_or(Error::InvalidResponse)?;
            let n = r.u32()?;
            same(&n.to_le_bytes(), &out[..4])?;
            Decoded::Written(n)
        }
        LINK => {
            same(r.rest(), &(raw.len() as u64).to_le_bytes())?;
            if raw.is_empty() || raw.contains(&0) {
                return Err(Error::InvalidResponse);
            }
            Decoded::Link(raw)
        }
        DIR => Decoded::Directory(directory(raw, r.rest())?),
        _ => return Err(Error::InvalidResponse),
    };
    same(r.rest(), &[])?;
    Ok(result)
}

/// Memoize the pure decoder, not filesystem operations. Every request still
/// reaches the server. A hit requires the same tag and every byte of the new
/// snapshot, and the projection is verified against that snapshot as usual.
/// A small FIFO covers repeated path components and uniform writes without
/// retaining names, open handles or directory batches.
#[derive(Default)]
pub(super) struct Decoder {
    recent: [(Vec<u8>, Vec<u8>); 4],
    next: usize,
}

impl Decoder {
    pub(super) fn parse<'a>(
        &mut self,
        op: Opcode,
        bytes: &'a [u8],
        session: Option<&dyn Session>,
    ) -> Result<Decoded<'a>, Error> {
        let Some(tag) = kind(op) else {
            return Ok(Decoded::Empty);
        };
        let Some(session) = session else {
            // Hosted clients may decode locally. The VM kernel only verifies
            // projections; the decoder itself is linked into the driver ELF.
            #[cfg(not(target_os = "none"))]
            return decode(tag, bytes);
            #[cfg(target_os = "none")]
            return Err(Error::Io);
        };
        if bytes.len() > MAX_METADATA {
            return Err(Error::InvalidResponse);
        }
        let checked = |answer: &[u8]| match verify(tag, bytes, answer) {
            Err(Error::InvalidResponse) => Err(Error::Io), // forged or malformed projection
            result => result,
        };
        let reusable = matches!(op, Opcode::Lookup | Opcode::Getattr | Opcode::Write)
            && bytes.len() <= abi::ENTRY_OUT_SIZE;
        if reusable {
            for (request, answer) in &self.recent {
                if request.split_first() == Some((&tag, bytes)) {
                    return checked(answer);
                }
            }
        }
        let mut request = Vec::new();
        request
            .try_reserve_exact(1 + bytes.len())
            .map_err(out_of_memory)?;
        request.push(tag);
        request.extend_from_slice(bytes);
        let answer = session.exchange(&request).map_err(|_| Error::Io)?;
        if answer == [0] {
            return Err(Error::InvalidResponse);
        }
        let decoded = checked(&answer)?;
        if reusable {
            self.recent[self.next] = (request, answer);
            self.next = (self.next + 1) % self.recent.len();
        }
        Ok(decoded)
    }
}
