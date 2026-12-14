// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! 9P client implementation
//!
//! This module provides a high-level client for the 9P2000.L protocol.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};

use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use litebox_platform::sync::{Mutex, MutexGuard, RawSyncPrimitivesProvider};

use super::Error;
use super::fcall::{self, Fcall, FcallStr, GetattrMask, TaggedFcall};
use super::id_pool::IdPool;
use super::transport::{self, Read, Write};
use crate::transfer::bounce_buffer;

/// Pool of 9P Fid values
struct FidPool<Platform: RawSyncPrimitivesProvider> {
    inner: Mutex<Platform, IdPool>,
}

impl<Platform: RawSyncPrimitivesProvider> FidPool<Platform> {
    fn new() -> Self {
        Self {
            inner: Mutex::new(IdPool::new()),
        }
    }

    /// Allocate a new fid wrapped in a refcounted handle. The pool slot is
    /// recycled when the [`Fid`] is dropped.
    fn allocate(self: &Arc<Self>) -> Result<Fid<Platform>, Error> {
        let id = self.inner.lock().allocate().ok_or(Error::Io)?;
        Ok(Fid {
            inner: Arc::new(FidInner {
                id,
                pool: Arc::clone(self),
            }),
        })
    }

    /// Return a fid value to the pool.
    fn recycle(&self, id: fcall::Fid) {
        self.inner.lock().recycle(id);
    }
}

/// Refcounted handle to a 9P fid value.
pub(super) struct Fid<Platform: RawSyncPrimitivesProvider> {
    inner: Arc<FidInner<Platform>>,
}

impl<Platform: RawSyncPrimitivesProvider> Clone for Fid<Platform> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider> Fid<Platform> {
    /// The wire-level u32 fid for encoding into 9P messages.
    fn id(&self) -> fcall::Fid {
        self.inner.id
    }
}

impl<Platform: RawSyncPrimitivesProvider> core::fmt::Debug for Fid<Platform> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Fid({})", self.inner.id)
    }
}

struct FidInner<Platform: RawSyncPrimitivesProvider> {
    id: fcall::Fid,
    pool: Arc<FidPool<Platform>>,
}

impl<Platform: RawSyncPrimitivesProvider> Drop for FidInner<Platform> {
    fn drop(&mut self) {
        self.pool.recycle(self.id);
    }
}

/// The outcome of a [`Client::walk`].
pub(super) struct WalkResult<Platform: RawSyncPrimitivesProvider> {
    /// The qids of the components that were walked, in order.
    pub(super) wqids: Vec<fcall::Qid>,
    /// The fid for the final location.
    ///
    /// `Some` iff `wqids.len() == wnames.len()`: per 9P2000.L, a short walk does not establish a
    /// new fid, so a partial walk yields qids but nothing to address them with.
    pub(super) fid: Option<Fid<Platform>>,
}

impl<Platform: RawSyncPrimitivesProvider> WalkResult<Platform> {
    /// The fid for a walk that reached the requested path, treating a short walk as `ENOENT`.
    pub(super) fn into_complete_fid(self) -> Result<Fid<Platform>, Error> {
        self.fid.ok_or(Error::Remote(super::ENOENT))
    }
}

/// 9P client state for writing to the connection
struct ClientWriteState<T> {
    /// The underlying transport
    transport: T,
    /// Write buffer
    wbuf: Vec<u8>,
}

/// 9P client
///
/// This client provides synchronous 9P protocol operations. It uses a transport
/// that implements both Read and Write traits.
pub(super) struct Client<Platform: RawSyncPrimitivesProvider, T: Read + Write> {
    /// Maximum message size negotiated with server
    msize: u32,
    /// Write state protected by a mutex
    write_state: Mutex<Platform, ClientWriteState<T>>,
    /// Read buffer for responses
    rbuf: Mutex<Platform, Vec<u8>>,
    /// Pool of fid values, shared with every live [`Fid`] handle.
    fids: Arc<FidPool<Platform>>,
    /// Next tag for synchronous operations
    next_tag: AtomicU16,
    /// Whether the transport state is no longer safe to use.
    transport_failed: AtomicBool,
    /// Serializes the connection's mode and owner changes (see `NineP::change_metadata`).
    metadata: Mutex<Platform, ()>,
}

impl<Platform: RawSyncPrimitivesProvider, T: Read + Write> Client<Platform, T> {
    /// Cap on the number of entries `readdir_all` will accumulate from an
    /// untrusted server before bailing with `InvalidResponse`.
    const MAX_READDIR_ENTRIES: usize = 1_000_000;

    /// Create a new 9P client and perform version negotiation
    ///
    /// # Arguments
    /// * `transport` - The underlying transport for read/write operations
    /// * `max_msize` - Maximum message size to request
    pub(super) fn new(mut transport: T, max_msize: u32) -> Result<Self, Error> {
        const MIN_MSIZE: u32 = 4096 + fcall::READDIRHDRSZ;
        let bufsize = max_msize.max(MIN_MSIZE);

        let mut wbuf = Vec::with_capacity(bufsize as usize);
        let mut rbuf = Vec::with_capacity(bufsize as usize);

        // Perform version handshake
        transport::write_message(
            &mut transport,
            &mut wbuf,
            TaggedFcall {
                tag: fcall::NOTAG,
                fcall: Fcall::Tversion(fcall::Tversion {
                    msize: bufsize,
                    version: fcall::FcallStr::Borrowed(b"9P2000.L"),
                }),
            },
        )
        .map_err(|_| Error::Io)?;

        let response = transport::read_message(&mut transport, &mut rbuf, bufsize as usize)?;

        let msize = match response {
            TaggedFcall {
                tag: fcall::NOTAG,
                fcall: Fcall::Rversion(fcall::Rversion { msize, version }),
            } => {
                if &*version != b"9P2000.L" {
                    return Err(Error::InvalidResponse);
                }
                msize.min(bufsize)
            }
            TaggedFcall {
                fcall: Fcall::Rlerror(e),
                ..
            } => return Err(Error::from(e)),
            _ => return Err(Error::InvalidResponse),
        };

        wbuf.truncate(msize as usize);
        rbuf.truncate(msize as usize);

        Ok(Client {
            msize,
            write_state: Mutex::new(ClientWriteState { transport, wbuf }),
            rbuf: Mutex::new(rbuf),
            fids: Arc::new(FidPool::new()),
            next_tag: AtomicU16::new(1),
            transport_failed: AtomicBool::new(false),
            metadata: Mutex::new(()),
        })
    }

    pub(super) fn lock_metadata(&self) -> MutexGuard<'_, Platform, ()> {
        self.metadata.lock()
    }

    /// Send a request and wait for the response
    fn fcall<F, R>(&self, fcall: Fcall<'_>, f: F) -> Result<R, Error>
    where
        F: FnOnce(Fcall<'_>) -> Result<R, Error>,
    {
        if self.transport_failed.load(Ordering::Acquire) {
            return Err(Error::Io);
        }

        let tag = self.next_tag();

        let mut write_state = self.write_state.lock();
        let ClientWriteState { transport, wbuf } = &mut *write_state;
        if transport::write_message(transport, wbuf, TaggedFcall { tag, fcall }).is_err() {
            self.transport_failed.store(true, Ordering::Release);
            return Err(Error::Io);
        }

        let mut rbuf = self.rbuf.lock();
        // Loop until we get a response with matching tag (in case of stale responses)
        // TODO: support concurrent requests by allowing out-of-order responses and matching tags accordingly
        loop {
            let response = match transport::read_message(transport, &mut rbuf, self.msize as usize)
            {
                Ok(response) => response,
                Err(Error::Io) => {
                    self.transport_failed.store(true, Ordering::Release);
                    return Err(Error::Io);
                }
                Err(err) => return Err(err),
            };
            if response.tag == tag {
                return f(response.fcall);
            }
        }
    }

    fn next_tag(&self) -> u16 {
        // NOTAG is reserved for Tversion/Rversion, so cycle through 1..NOTAG.
        // `try_update` returns the value before the update, which is the tag
        // we want to use for this fcall.
        self.next_tag
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                debug_assert!(current != fcall::NOTAG);
                Some(if current == fcall::NOTAG - 1 {
                    1
                } else {
                    current + 1
                })
            })
            .unwrap()
    }

    /// Attach to a remote filesystem
    pub(super) fn attach(
        &self,
        uname: &str,
        aname: &str,
    ) -> Result<(fcall::Qid, Fid<Platform>), Error> {
        let fid = self.fids.allocate()?;
        let id = fid.id();
        let result = self.fcall(
            Fcall::Tattach(fcall::Tattach {
                afid: fcall::NOFID,
                fid: id,
                n_uname: fcall::NONUNAME,
                uname: fcall::FcallStr::Borrowed(uname.as_bytes()),
                aname: fcall::FcallStr::Borrowed(aname.as_bytes()),
            }),
            |response| match response {
                Fcall::Rattach(fcall::Rattach { qid }) => Ok(qid),
                Fcall::Rlerror(e) => Err(Error::from(e)),
                _ => Err(Error::InvalidResponse),
            },
        );
        match result {
            Ok(qid) => Ok((qid, fid)),
            Err(err) => {
                if !matches!(err, Error::Remote(_)) {
                    self.clunk(fid);
                }
                Err(err)
            }
        }
    }

    /// Walks the path from the given fid.
    ///
    /// The given wnames should not exceed the maximum number of elements (fcall::MAXWELEM),
    /// which is checked at the beginning of the function. This is an internal function that
    /// is used by [`walk_chunked`](Client::walk_chunked), which handles the case where the
    /// number of elements exceeds the limit.
    fn walk_once(
        &self,
        fid: &Fid<Platform>,
        wnames: &[FcallStr],
    ) -> Result<(Vec<fcall::Qid>, Fid<Platform>), Error> {
        if wnames.len() > fcall::MAXWELEM {
            return Err(Error::InvalidPathname);
        }
        let new_fid = self.fids.allocate()?;
        let wnames_len = wnames.len();
        let result = self.fcall(
            Fcall::Twalk(fcall::Twalk {
                fid: fid.id(),
                new_fid: new_fid.id(),
                wnames: wnames.to_vec(),
            }),
            |response| match response {
                Fcall::Rwalk(fcall::Rwalk { wqids }) => {
                    // A server returning more qids than we requested is a
                    // protocol violation; reject rather than silently accept.
                    if wqids.len() > wnames_len {
                        return Err(Error::InvalidResponse);
                    }
                    Ok(wqids)
                }
                Fcall::Rlerror(err) => Err(Error::from(err)),
                _ => Err(Error::InvalidResponse),
            },
        );
        match result {
            Ok(wqids) => Ok((wqids, new_fid)),
            Err(err) => {
                if !matches!(err, Error::Remote(_)) {
                    self.clunk(new_fid);
                }
                Err(err)
            }
        }
    }

    /// Walks the path from the given fid, handling paths longer than fcall::MAXWELEM by walking in chunks.
    ///
    /// Returns the qids for each walked path component, along with a new fid for the final
    /// location if the whole path was walked.
    fn walk_chunked(
        &self,
        fid: &Fid<Platform>,
        wnames: &[FcallStr],
    ) -> Result<WalkResult<Platform>, Error> {
        if wnames.is_empty() {
            let (wqids, fid) = self.walk_once(fid, wnames)?;
            return Ok(WalkResult {
                wqids,
                fid: Some(fid),
            });
        }
        let mut wqids = Vec::with_capacity(fcall::MAXWELEM);
        let mut prev: Option<Fid<Platform>> = None;
        for chunk in wnames.chunks(fcall::MAXWELEM) {
            let from = prev.as_ref().unwrap_or(fid);
            let (mut new_wqids, new_f) = match self.walk_once(from, chunk) {
                Ok(v) => v,
                Err(err) => {
                    if let Some(p) = prev {
                        self.clunk(p);
                    }
                    return Err(err);
                }
            };
            let new_len = new_wqids.len();
            wqids.append(&mut new_wqids);
            if let Some(p) = prev.take() {
                self.clunk(p);
            }
            // It means that the walk failed at the nwqid-th element
            if new_len < chunk.len() {
                // XXX: Per 9P2000.L the server does not establish `new_f` on a short walk, so not
                // sure why we have a clunk here; it does lead to a round-trip cost (and a
                // swallowed `Rlerror`) on every short walk, so might be good to clean up?
                self.clunk(new_f);
                return Ok(WalkResult { wqids, fid: None });
            }
            prev = Some(new_f);
        }
        Ok(WalkResult {
            wqids,
            fid: Some(prev.unwrap()),
        })
    }

    /// Walk to a path from a given fid.
    pub(super) fn walk<S: AsRef<[u8]>>(
        &self,
        fid: &Fid<Platform>,
        wnames: &[S],
    ) -> Result<WalkResult<Platform>, Error> {
        let wnames: Vec<fcall::FcallStr<'_>> = wnames
            .iter()
            .map(|s| fcall::FcallStr::Borrowed(s.as_ref()))
            .collect();
        self.walk_chunked(fid, &wnames)
    }

    /// Open a file
    pub(super) fn open(
        &self,
        fid: &Fid<Platform>,
        flags: fcall::LOpenFlags,
    ) -> Result<fcall::Qid, Error> {
        self.fcall(
            Fcall::Tlopen(fcall::Tlopen {
                fid: fid.id(),
                flags,
            }),
            |response| match response {
                Fcall::Rlopen(fcall::Rlopen { qid, .. }) => Ok(qid),
                Fcall::Rlerror(e) => Err(Error::from(e)),
                _ => Err(Error::InvalidResponse),
            },
        )
    }

    /// Create a file with the given name and flags.
    ///
    /// The input `dfid` initially represents the parent directory of the new
    /// file; on success the same fid value represents the new file server-side.
    /// On error, we clunk it here.
    pub(super) fn create(
        &self,
        dfid: Fid<Platform>,
        name: &str,
        flags: fcall::LOpenFlags,
        mode: u32,
        gid: u32,
    ) -> Result<(fcall::Qid, Fid<Platform>), Error> {
        let res = self.fcall(
            Fcall::Tlcreate(fcall::Tlcreate {
                fid: dfid.id(),
                name: fcall::FcallStr::Borrowed(name.as_bytes()),
                flags,
                mode,
                gid,
            }),
            |response| match response {
                Fcall::Rlcreate(fcall::Rlcreate { qid, iounit: _ }) => Ok(qid),
                Fcall::Rlerror(e) => Err(Error::from(e)),
                _ => Err(Error::InvalidResponse),
            },
        );
        match res {
            Ok(qid) => Ok((qid, dfid)),
            Err(err) => {
                self.clunk(dfid);
                Err(err)
            }
        }
    }

    /// Read from a file
    ///
    /// Like Linux's v9fs, sends `Tread`s until `buf` is full or one returns nothing, so a read
    /// larger than a message is not cut short. If a later `Tread` fails, returns what earlier
    /// ones read, unless the broker itself failed, such as when copying to `buf` faulted.
    pub(super) fn read(
        &self,
        fid: &Fid<Platform>,
        offset: u64,
        buf: &mut dyn ReadBuffer,
    ) -> Result<usize, Error> {
        let max_count = self
            .msize
            .checked_sub(fcall::IOHDRSZ)
            .ok_or(Error::InvalidResponse)? as usize;
        let mut read = 0;
        while read < buf.len() {
            let count = (buf.len() - read).min(max_count);
            match self.fcall(
                Fcall::Tread(fcall::Tread {
                    fid: fid.id(),
                    offset: offset
                        .checked_add(read as u64)
                        .ok_or(Error::InvalidResponse)?,
                    count: u32::try_from(count).map_err(|_| Error::InvalidResponse)?,
                }),
                |response| match response {
                    Fcall::Rread(fcall::Rread { data }) => {
                        if data.len() > count {
                            return Err(Error::InvalidResponse);
                        }
                        buf.copy_from_slice_at(read, &data)?;
                        Ok(data.len())
                    }
                    Fcall::Rlerror(e) => Err(Error::from(e)),
                    _ => Err(Error::InvalidResponse),
                },
            ) {
                Ok(0) => break,
                Ok(received) => read += received,
                Err(error @ Error::Broker(_)) => return Err(error),
                Err(_) if read != 0 => break,
                Err(error) => return Err(error),
            }
        }
        Ok(read)
    }

    /// Write to a file
    pub(super) fn write(
        &self,
        fid: &Fid<Platform>,
        offset: u64,
        data: &dyn WriteBuffer,
    ) -> Result<usize, Error> {
        let max_count = self
            .msize
            .checked_sub(fcall::IOHDRSZ)
            .ok_or(Error::InvalidResponse)? as usize;
        let count = data.len().min(max_count);
        let mut bytes = bounce_buffer(count)?;
        data.copy_to_slice_at(0, &mut bytes)?;
        self.fcall(
            Fcall::Twrite(fcall::Twrite {
                fid: fid.id(),
                offset,
                data: alloc::borrow::Cow::Owned(bytes),
            }),
            |response| match response {
                Fcall::Rwrite(fcall::Rwrite { count: written }) => {
                    let written = written as usize;
                    if written > count {
                        return Err(Error::InvalidResponse);
                    }
                    Ok(written)
                }
                Fcall::Rlerror(e) => Err(Error::from(e)),
                _ => Err(Error::InvalidResponse),
            },
        )
    }

    /// Get file attributes
    pub(super) fn getattr(
        &self,
        fid: &Fid<Platform>,
        req_mask: GetattrMask,
    ) -> Result<fcall::Rgetattr, Error> {
        self.fcall(
            Fcall::Tgetattr(fcall::Tgetattr {
                fid: fid.id(),
                req_mask,
            }),
            |response| match response {
                Fcall::Rgetattr(r) => Ok(r),
                Fcall::Rlerror(e) => Err(Error::from(e)),
                _ => Err(Error::InvalidResponse),
            },
        )
    }

    /// Set file attributes
    pub(super) fn setattr(
        &self,
        fid: &Fid<Platform>,
        valid: fcall::SetattrMask,
        stat: fcall::SetAttr,
    ) -> Result<(), Error> {
        self.fcall(
            Fcall::Tsetattr(fcall::Tsetattr {
                fid: fid.id(),
                valid,
                stat,
            }),
            |response| match response {
                Fcall::Rsetattr(_) => Ok(()),
                Fcall::Rlerror(e) => Err(Error::from(e)),
                _ => Err(Error::InvalidResponse),
            },
        )
    }

    /// Read directory entries starting at the given offset.
    ///
    /// The `offset` is an opaque cookie from the server (taken from
    /// [`DirEntry::offset`](fcall::DirEntry::offset)); pass `0` to start from the beginning.
    /// Use [`readdir_all`](Client::readdir_all) to read all entries.
    pub(super) fn readdir(
        &self,
        fid: &Fid<Platform>,
        offset: u64,
    ) -> Result<Vec<fcall::DirEntry<'static>>, Error> {
        let count = self
            .msize
            .checked_sub(fcall::READDIRHDRSZ)
            .ok_or(Error::InvalidResponse)?;
        self.fcall(
            Fcall::Treaddir(fcall::Treaddir {
                fid: fid.id(),
                offset,
                count,
            }),
            |response| match response {
                Fcall::Rreaddir(fcall::Rreaddir { data }) => Ok(data
                    .data
                    .into_iter()
                    .map(fcall::DirEntry::into_owned)
                    .collect()),
                Fcall::Rlerror(e) => Err(Error::from(e)),
                _ => Err(Error::InvalidResponse),
            },
        )
    }

    /// Read all directory entries
    pub(super) fn readdir_all(
        &self,
        fid: &Fid<Platform>,
    ) -> Result<Vec<fcall::DirEntry<'static>>, Error> {
        let mut all_entries = Vec::new();
        let mut offset = 0u64;
        loop {
            let entries = self.readdir(fid, offset)?;
            if entries.is_empty() {
                break;
            }
            let next_offset = entries.last().unwrap().offset;
            if all_entries
                .len()
                .checked_add(entries.len())
                .is_none_or(|len| len > Self::MAX_READDIR_ENTRIES)
            {
                return Err(Error::InvalidResponse);
            }
            offset = next_offset;
            all_entries.extend(entries);
        }
        Ok(all_entries)
    }

    /// Create a directory
    pub(super) fn mkdir(
        &self,
        dfid: &Fid<Platform>,
        name: &str,
        mode: u32,
        gid: u32,
    ) -> Result<fcall::Qid, Error> {
        self.fcall(
            Fcall::Tmkdir(fcall::Tmkdir {
                dfid: dfid.id(),
                name: fcall::FcallStr::Borrowed(name.as_bytes()),
                mode,
                gid,
            }),
            |response| match response {
                Fcall::Rmkdir(fcall::Rmkdir { qid }) => Ok(qid),
                Fcall::Rlerror(e) => Err(Error::from(e)),
                _ => Err(Error::InvalidResponse),
            },
        )
    }

    /// Read the target of the symbolic link represented by fid.
    pub(super) fn readlink(&self, fid: &Fid<Platform>) -> Result<Vec<u8>, Error> {
        self.fcall(
            Fcall::Treadlink(fcall::Treadlink { fid: fid.id() }),
            |response| match response {
                Fcall::Rreadlink(fcall::Rreadlink { target }) => Ok(target.into_owned()),
                Fcall::Rlerror(e) => Err(Error::from(e)),
                _ => Err(Error::InvalidResponse),
            },
        )
    }

    /// Remove the file represented by fid and clunk the fid, even if the remove fails.
    pub(super) fn remove(&self, fid: Fid<Platform>) -> Result<(), Error> {
        self.fcall(
            Fcall::Tremove(fcall::Tremove { fid: fid.id() }),
            |response| match response {
                Fcall::Rremove(_) => Ok(()),
                Fcall::Rlerror(e) => Err(Error::from(e)),
                _ => Err(Error::InvalidResponse),
            },
        )
        // `fid` drops here regardless of result
    }

    /// Remove (unlink) a file or directory
    pub(super) fn unlinkat(
        &self,
        dfid: &Fid<Platform>,
        name: &str,
        flags: u32,
    ) -> Result<(), Error> {
        self.fcall(
            Fcall::Tunlinkat(fcall::Tunlinkat {
                dfid: dfid.id(),
                name: fcall::FcallStr::Borrowed(name.as_bytes()),
                flags,
            }),
            |response| match response {
                Fcall::Runlinkat(_) => Ok(()),
                Fcall::Rlerror(e) => Err(Error::from(e)),
                _ => Err(Error::InvalidResponse),
            },
        )
    }

    /// Rename a file
    pub(super) fn rename(
        &self,
        fid: &Fid<Platform>,
        dfid: &Fid<Platform>,
        name: &str,
    ) -> Result<(), Error> {
        self.fcall(
            Fcall::Trename(fcall::Trename {
                fid: fid.id(),
                dfid: dfid.id(),
                name: fcall::FcallStr::Borrowed(name.as_bytes()),
            }),
            |response| match response {
                Fcall::Rrename(_) => Ok(()),
                Fcall::Rlerror(e) => Err(Error::from(e)),
                _ => Err(Error::InvalidResponse),
            },
        )
    }

    /// Fsync a file
    pub(super) fn fsync(&self, fid: &Fid<Platform>, datasync: bool) -> Result<(), Error> {
        self.fcall(
            Fcall::Tfsync(fcall::Tfsync {
                fid: fid.id(),
                datasync: u32::from(datasync),
            }),
            |response| match response {
                Fcall::Rfsync(_) => Ok(()),
                Fcall::Rlerror(e) => Err(Error::from(e)),
                _ => Err(Error::InvalidResponse),
            },
        )
    }

    /// Clunk (close) a fid.
    pub(super) fn clunk(&self, fid: Fid<Platform>) {
        let _ = self.fcall(
            Fcall::Tclunk(fcall::Tclunk { fid: fid.id() }),
            |response| match response {
                Fcall::Rclunk(_) => Ok(()),
                Fcall::Rlerror(e) => Err(Error::from(e)),
                _ => Err(Error::InvalidResponse),
            },
        );
        // Per 9P2000.L semantics, the server-side fid is destroyed even if clunk fails.
    }

    /// Clone a fid (walk with empty path)
    pub(super) fn clone_fid(&self, fid: &Fid<Platform>) -> Result<Fid<Platform>, Error> {
        let empty: [&str; 0] = [];
        self.walk(fid, &empty)?.into_complete_fid()
    }
}
