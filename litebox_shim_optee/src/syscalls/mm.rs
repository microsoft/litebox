// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Implementation of memory management related syscalls, eg., `mmap`, `munmap`, etc.

use litebox::user_pointers::UserPtrMut;
use litebox_common_linux::mm::MmapPlacement;
use litebox_common_linux::vmem::MappingError;
use litebox_common_linux::{MapFlags, ProtFlags, errno::Errno};
use litebox_common_optee::PAGE_SIZE;

use crate::{Task, UserMutPtr};

#[inline]
fn align_up(addr: usize, align: usize) -> Option<usize> {
    debug_assert!(align.is_power_of_two());
    addr.checked_next_multiple_of(align)
}

impl<Platform: crate::OpteeShimPlatform> Task<Platform> {
    #[inline]
    fn do_mmap_anonymous(
        &self,
        suggested_addr: Option<usize>,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
    ) -> Result<UserMutPtr<Platform, u8>, MappingError> {
        let op = |_| Ok(0);
        self.global
            .mm
            .do_mmap(
                suggested_addr,
                len,
                prot,
                flags,
                MmapPlacement {
                    direction: litebox::platform::page_mgmt::AllocationDirection::BottomUp,
                    allowed_range: None,
                },
                op,
            )
            // OP-TEE has no SysV attachments to end.
            .0
            .map(UserPtrMut::to_platform_ptr::<Platform>)
    }

    /// Handle syscall `mmap`
    pub(crate) fn sys_mmap(
        &self,
        addr: usize,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
        _fd: i32,
        offset: usize,
    ) -> Result<UserMutPtr<Platform, u8>, Errno> {
        // check alignment
        if !offset.is_multiple_of(PAGE_SIZE) || !addr.is_multiple_of(PAGE_SIZE) || len == 0 {
            return Err(Errno::EINVAL);
        }
        if flags.intersects(
            MapFlags::MAP_SHARED
                | MapFlags::MAP_32BIT
                | MapFlags::MAP_GROWSDOWN
                | MapFlags::MAP_LOCKED
                | MapFlags::MAP_NONBLOCK
                | MapFlags::MAP_SYNC
                | MapFlags::MAP_HUGETLB
                | MapFlags::MAP_HUGE_2MB
                | MapFlags::MAP_HUGE_1GB,
        ) {
            #[cfg(debug_assertions)]
            todo!("Unsupported flags {:?}", flags);
            #[cfg(not(debug_assertions))]
            return Err(Errno::EINVAL);
        }

        let aligned_len = align_up(len, PAGE_SIZE).ok_or(Errno::ENOMEM)?;
        if aligned_len == 0 {
            return Err(Errno::ENOMEM);
        }
        if offset.checked_add(aligned_len).is_none() {
            return Err(Errno::EOVERFLOW);
        }

        let suggested_addr = (addr != 0).then_some(addr);
        let result = if flags.contains(MapFlags::MAP_ANONYMOUS) {
            self.do_mmap_anonymous(suggested_addr, aligned_len, prot, flags)
        } else {
            #[cfg(debug_assertions)]
            {
                panic!("we don't support file-backed mmap");
            }

            #[cfg(not(debug_assertions))]
            return Err(Errno::EINVAL);
        };
        result.map_err(Errno::from)
    }

    /// Handle syscall `munmap`
    pub(crate) fn sys_munmap(
        &self,
        addr: UserMutPtr<Platform, u8>,
        len: usize,
    ) -> Result<(), Errno> {
        self.global
            .mm
            .sys_munmap(UserPtrMut::from_platform_ptr::<Platform>(addr), len)
            .0
    }

    /// Handle syscall `mprotect`
    #[inline]
    pub(crate) fn sys_mprotect(
        &self,
        addr: UserMutPtr<Platform, u8>,
        len: usize,
        prot: ProtFlags,
    ) -> Result<(), Errno> {
        self.global
            .mm
            .sys_mprotect(UserPtrMut::from_platform_ptr::<Platform>(addr), len, prot)
    }
}
