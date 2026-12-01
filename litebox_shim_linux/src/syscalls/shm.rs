// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! System V shared memory.

use crate::{ShimPlatform, Task, UserPtrMut};
use litebox::segment::{SegmentAttachment, SegmentError};
use litebox_broker_protocol::fs::FileMode;
use litebox_broker_protocol::segment::{
    GetSegmentRequest, SEGMENT_PAGE_SIZE, SegmentId, SegmentInfo, SegmentStatus, SetSegmentRequest,
};
use litebox_common_linux::{
    IpcPerm, MapFlags, PAGE_SIZE, ProtFlags, ShmLimits, ShmMode, ShmUsage, ShmatFlags, ShmctlCmd,
    ShmgetFlags, ShmidDs, errno::Errno, vmem::SharedObjectMapping,
};

// Segment byte totals count broker pages, which `IPC_INFO` and `SHM_INFO` report as guest pages.
const _: () = assert!(SEGMENT_PAGE_SIZE == PAGE_SIZE as u64);

/// `status` as a `shmid_ds`, owned and created by `uid` and `gid`.
fn shmid_ds(status: &SegmentStatus, uid: u32, gid: u32) -> ShmidDs {
    let mut mode = ShmMode::from_bits_retain(u32::from(status.mode));
    mode.set(ShmMode::SHM_DEST, status.removed);
    ShmidDs {
        shm_perm: IpcPerm {
            key: status.key,
            uid,
            gid,
            cuid: uid,
            cgid: gid,
            mode: mode.bits(),
            ..IpcPerm::default()
        },
        shm_segsz: status.size,
        shm_atime: status.attach_time.cast_signed(),
        shm_dtime: status.detach_time.cast_signed(),
        shm_ctime: status.change_time.cast_signed(),
        shm_cpid: status.creator_pid.cast_signed(),
        shm_lpid: status.last_pid.cast_signed(),
        shm_nattch: status.attachments,
        ..ShmidDs::default()
    }
}

/// Returns what `IPC_INFO` and `SHM_INFO` return: the highest index in use, or zero if none is.
fn highest_index(info: &SegmentInfo) -> usize {
    info.highest_slot.map_or(0, |slot| slot as usize)
}

impl<Platform: ShimPlatform> Task<Platform> {
    /// Fails with `EINVAL` in a `vfork` child, which has its parent's address space and broker
    /// association until it execs: it must not act in its parent's name or change the parent's
    /// attachments.
    fn einval_in_vfork_child(&self) -> Result<(), Errno> {
        if self.vfork.borrow().is_some() {
            log_unsupported!("SysV shared memory in a vfork child");
            Err(Errno::EINVAL)
        } else {
            Ok(())
        }
    }

    pub(crate) fn sys_shmget(
        &self,
        key: i32,
        size: usize,
        flags: ShmgetFlags,
    ) -> Result<usize, Errno> {
        self.einval_in_vfork_child()?;
        let id = self.global.litebox.get_segment(GetSegmentRequest {
            key,
            size: size as u64,
            mode: (flags.bits().cast_unsigned() & 0o777) as u16,
            create: flags.contains(ShmgetFlags::IPC_CREAT),
            exclusive: flags.contains(ShmgetFlags::IPC_EXCL),
        })?;
        Ok(id.0 as usize)
    }

    pub(crate) fn sys_shmat(
        &self,
        shmid: i32,
        addr: usize,
        flags: ShmatFlags,
    ) -> Result<UserPtrMut<u8>, Errno> {
        self.einval_in_vfork_child()?;
        let id = SegmentId(u32::try_from(shmid).map_err(|_| Errno::EINVAL)?);
        let remap = flags.contains(ShmatFlags::SHM_REMAP);
        let address = if addr == 0 {
            if remap {
                return Err(Errno::EINVAL);
            }
            None
        } else {
            let addr = if addr.is_multiple_of(PAGE_SIZE) {
                addr
            } else if flags.contains(ShmatFlags::SHM_RND) {
                addr & !(PAGE_SIZE - 1)
            } else {
                return Err(Errno::EINVAL);
            };
            match addr {
                // Linux refuses to replace from the rounded address 0, and otherwise fails to map
                // there, below `mmap_min_addr`.
                0 if remap => return Err(Errno::EINVAL),
                0 => return Err(Errno::EPERM),
                addr => Some(addr),
            }
        };
        let placement = match address {
            None => MapFlags::empty(),
            Some(_) if remap => MapFlags::MAP_FIXED,
            Some(_) => MapFlags::MAP_FIXED_NOREPLACE,
        };
        let writable = !flags.contains(ShmatFlags::SHM_RDONLY);
        let executable = flags.contains(ShmatFlags::SHM_EXEC);
        let mut prot = ProtFlags::PROT_READ;
        prot.set(ProtFlags::PROT_WRITE, writable);
        prot.set(ProtFlags::PROT_EXEC, executable);
        let litebox = &self.global.litebox;
        let privileged = self.credentials.euid == 0;
        let free_address = address.filter(|_| !remap);
        if !privileged || free_address.is_some() {
            let status = litebox.segment_status(id)?;
            if !privileged {
                // Every segment shows its caller as its owner, so the owner's bits apply.
                let mut wanted = FileMode::RUSR;
                wanted.set(FileMode::WUSR, writable);
                wanted.set(FileMode::XUSR, executable);
                if !FileMode::from_bits_truncate(status.mode).contains(wanted) {
                    return Err(Errno::EACCES);
                }
            }
            if let Some(addr) = free_address {
                // Linux fails an attach over a mapping without recording it, so check before the
                // broker counts the attachment. Should another thread map the range meanwhile, the
                // attach fails after, and the segment shows it attached and detached.
                let len = usize::try_from(status.size).map_err(|_| Errno::EINVAL)?;
                if !self.global.mm.is_unmapped(addr, len) {
                    return Err(Errno::EINVAL);
                }
            }
        }
        litebox
            .attach_segment::<_, PAGE_SIZE, _, _>(
                self.global.platform,
                id,
                |SegmentAttachment { object, size }| {
                    let len = usize::try_from(size)
                        .ok()
                        .and_then(|size| size.checked_next_multiple_of(PAGE_SIZE))
                        .ok_or(Errno::ENOMEM)?;
                    // SAFETY: This creates a guest VMA at an unmapped range or, with
                    // `SHM_REMAP`, replaces guest VMAs as `MAP_FIXED` does. Host code does not
                    // borrow from guest VMAs: guest pointer access uses fault-aware copies. Other
                    // views of the backing object are independent mappings.
                    let (mapped, vacated) = unsafe {
                        self.global.mm.attach_sysv(
                            address,
                            len,
                            prot,
                            placement,
                            SharedObjectMapping {
                                file: object,
                                offset: 0,
                            },
                            id,
                        )
                    };
                    if let Some(start) = address.filter(|_| remap) {
                        self.clear_replaced_file_mappings(start, len, mapped.is_ok());
                    }
                    self.release_sysv_attachments(vacated);
                    mapped
                },
            )
            .map_err(|error| match error {
                // `shmat` reports any lack of resources as ENOMEM; ENOSPC is `shmget`'s.
                SegmentError::NoSpace | SegmentError::Io => Errno::ENOMEM,
                error => error.into(),
            })?
    }

    pub(crate) fn sys_shmdt(&self, addr: usize) -> Result<(), Errno> {
        self.einval_in_vfork_child()?;
        // SAFETY: As for `munmap`, the host reaches guest pages only through fault-aware copies
        // and holds no borrow of them, so sibling threads that still use the detached pages fault
        // as on Linux.
        let (ended, result) = unsafe { self.global.mm.detach_sysv(addr) };
        self.release_sysv_attachments(ended);
        result
    }

    /// Stops the broker counting the ended attachments of `segments`, one per attachment.
    pub(crate) fn release_sysv_attachments(&self, segments: impl IntoIterator<Item = SegmentId>) {
        for segment in segments {
            if let Err(error) = self.global.litebox.release_segment(segment) {
                // The broker then counts the attachment until this process ends.
                litebox_util_log::warn!(segment:?, error:?; "failed to release a shared segment attachment");
            }
        }
    }

    pub(crate) fn sys_shmctl(
        &self,
        shmid: i32,
        cmd: ShmctlCmd,
        buf: UserPtrMut<ShmidDs>,
    ) -> Result<usize, Errno> {
        self.einval_in_vfork_child()?;
        // Linux rejects a negative `shmid` even for commands that ignore it.
        let number = u32::try_from(shmid).map_err(|_| Errno::EINVAL)?;
        let id = SegmentId(number);
        let litebox = &self.global.litebox;
        match cmd {
            ShmctlCmd::Remove => litebox.remove_segment(id)?,
            ShmctlCmd::Set => {
                let ds = buf.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                if (ds.shm_perm.uid, ds.shm_perm.gid)
                    != (self.credentials.euid, self.credentials.egid)
                {
                    log_unsupported!("shmctl(IPC_SET) giving a segment to another owner");
                }
                litebox.set_segment(SetSegmentRequest {
                    id,
                    mode: (ds.shm_perm.mode & 0o777) as u16,
                })?;
            }
            ShmctlCmd::Stat => {
                let ds = shmid_ds(
                    &litebox.segment_status(id)?,
                    self.credentials.euid,
                    self.credentials.egid,
                );
                buf.write_at_offset::<Platform>(0, ds)
                    .ok_or(Errno::EFAULT)?;
            }
            // Indexes are the broker's slots, which enumerate the namespace's segments as
            // Linux's IPC indexes do.
            ShmctlCmd::StatIndex | ShmctlCmd::StatIndexAny => {
                let found = litebox.segment_slot_status(number)?;
                let ds = shmid_ds(&found.status, self.credentials.euid, self.credentials.egid);
                buf.write_at_offset::<Platform>(0, ds)
                    .ok_or(Errno::EFAULT)?;
                return Ok(found.id.0 as usize);
            }
            ShmctlCmd::Limits => {
                let info = litebox.segment_info()?;
                let segments = u64::from(info.max_segments);
                let limits = ShmLimits {
                    shmmax: info.max_segment_size,
                    shmmin: 1,
                    shmmni: segments,
                    // Linux bounds a process's attached segments only by `shmmni`.
                    shmseg: segments,
                    shmall: info.max_total_bytes / SEGMENT_PAGE_SIZE,
                    ..ShmLimits::default()
                };
                buf.cast::<ShmLimits>()
                    .write_at_offset::<Platform>(0, limits)
                    .ok_or(Errno::EFAULT)?;
                return Ok(highest_index(&info));
            }
            ShmctlCmd::Usage => {
                let info = litebox.segment_info()?;
                let pages = info.bytes / SEGMENT_PAGE_SIZE;
                let usage = ShmUsage {
                    used_ids: i32::try_from(info.segments).unwrap_or(i32::MAX),
                    shm_tot: pages,
                    // The host doesn't report which pages are resident, so count every page,
                    // which no swap holds.
                    shm_rss: pages,
                    ..ShmUsage::default()
                };
                buf.cast::<ShmUsage>()
                    .write_at_offset::<Platform>(0, usage)
                    .ok_or(Errno::EFAULT)?;
                return Ok(highest_index(&info));
            }
        }
        Ok(0)
    }
}
