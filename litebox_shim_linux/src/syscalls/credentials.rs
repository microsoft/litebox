// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Per-thread credentials: user and group IDs, supplementary groups and capabilities, changed
//! by Linux's rules.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use litebox_common_linux::errno::Errno;
use litebox_common_linux::{CapSet, SetIds};

use crate::{ShimPlatform, Task, UserPtr, UserPtrMut};

/// The ID that a set-ID request leaves unchanged, `-1`, which is never a valid ID.
const UNCHANGED: u32 = u32::MAX;

/// The most supplementary groups a thread may have (Linux's `NGROUPS_MAX`).
const MAX_GROUPS: usize = 65536;

/// The capabilities that Linux's filesystem ID changes raise or drop (`CAP_FS_SET`).
const FS_CAPABILITIES: CapSet = CapSet::CHOWN
    .union(CapSet::DAC_OVERRIDE)
    .union(CapSet::DAC_READ_SEARCH)
    .union(CapSet::FOWNER)
    .union(CapSet::FSETID)
    .union(CapSet::LINUX_IMMUTABLE)
    .union(CapSet::MKNOD)
    .union(CapSet::MAC_OVERRIDE);

/// Every capability Linux defines.
const ALL_CAPABILITIES: CapSet = CapSet::from_bits_retain((CapSet::LAST_CAP.bits() << 1) - 1);

/// The real, effective, saved and filesystem IDs of a user or a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ids {
    pub(crate) real: u32,
    pub(crate) effective: u32,
    pub(crate) saved: u32,
    pub(crate) fs: u32,
}

impl Ids {
    /// Whether `id` is the real, effective or saved ID, which a set-ID request may switch to
    /// without privilege.
    fn holds(self, id: u32) -> bool {
        id == self.real || id == self.effective || id == self.saved
    }

    /// The IDs after `request`, by Linux's rules for the user or group variants of `setuid`,
    /// `setreuid`, `setresuid` and `setfsuid`, where `capable` is whether the caller may set any
    /// ID.
    fn set(self, request: SetIds, capable: bool) -> Result<Self, Errno> {
        let given = |id: u32| id != UNCHANGED;
        let or_old = |id: u32, old: u32| if given(id) { id } else { old };
        let mut new = self;
        match request {
            SetIds::Id(UNCHANGED) => return Err(Errno::EINVAL),
            SetIds::Id(id) if capable => {
                new = Self {
                    real: id,
                    effective: id,
                    saved: id,
                    fs: id,
                };
            }
            SetIds::Id(id) if id == self.real || id == self.saved => {
                new.effective = id;
                new.fs = id;
            }
            SetIds::Id(_) => return Err(Errno::EPERM),
            SetIds::RealEffective(real, effective) => {
                if !capable
                    && ((given(real) && real != self.real && real != self.effective)
                        || (given(effective) && !self.holds(effective)))
                {
                    return Err(Errno::EPERM);
                }
                new.real = or_old(real, self.real);
                new.effective = or_old(effective, self.effective);
                if given(real) || (given(effective) && effective != self.real) {
                    new.saved = new.effective;
                }
                new.fs = new.effective;
            }
            SetIds::RealEffectiveSaved(real, effective, saved) => {
                // Like Linux, a request that changes nothing leaves even the filesystem ID.
                if (!given(real) || real == self.real)
                    && (!given(effective) || (effective == self.effective && effective == self.fs))
                    && (!given(saved) || saved == self.saved)
                {
                    return Ok(self);
                }
                if !capable
                    && [real, effective, saved]
                        .iter()
                        .any(|&id| given(id) && !self.holds(id))
                {
                    return Err(Errno::EPERM);
                }
                new.real = or_old(real, self.real);
                new.effective = or_old(effective, self.effective);
                new.saved = or_old(saved, self.saved);
                new.fs = new.effective;
            }
            SetIds::Fs(id) => {
                if given(id) && (self.holds(id) || id == self.fs || capable) {
                    new.fs = id;
                }
            }
        }
        Ok(new)
    }
}

/// A thread's credentials, as Linux keeps them without `capset` or `SECBIT_KEEP_CAPS`.
///
/// Capabilities follow the user IDs, so each set is either empty or full, except that the
/// effective set may hold just [`FS_CAPABILITIES`] or just the capabilities outside them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Credentials {
    pub(crate) user: Ids,
    pub(crate) group: Ids,
    /// The supplementary group IDs, strictly ascending.
    pub(crate) groups: Vec<u32>,
    /// Whether the permitted set holds every capability rather than none.
    pub(crate) permitted: bool,
    /// Whether the effective set holds [`FS_CAPABILITIES`].
    pub(crate) effective_fs: bool,
    /// Whether the effective set holds every other capability.
    pub(crate) effective_other: bool,
}

impl Credentials {
    /// The credentials a program starts with, given its real and effective user and group IDs
    /// and its supplementary groups (strictly ascending).
    pub(crate) fn new(user: [u32; 2], group: [u32; 2], groups: Vec<u32>) -> Self {
        let ids = |[real, effective]: [u32; 2]| Ids {
            real,
            effective,
            saved: effective,
            fs: effective,
        };
        Self {
            user: ids(user),
            group: ids(group),
            groups,
            permitted: false,
            effective_fs: false,
            effective_other: false,
        }
        .exec()
    }

    /// The credentials after `execve`. Set-user-ID and set-group-ID files grant nothing in
    /// LiteBox, so the saved and filesystem IDs become the effective ones, and capabilities
    /// follow the user IDs as Linux's do for root.
    pub(crate) fn exec(&self) -> Self {
        let exec = |ids: Ids| Ids {
            saved: ids.effective,
            fs: ids.effective,
            ..ids
        };
        let effective = self.user.effective == 0;
        Self {
            user: exec(self.user),
            group: exec(self.group),
            groups: self.groups.clone(),
            permitted: self.user.real == 0 || effective,
            effective_fs: effective,
            effective_other: effective,
        }
    }

    /// The credentials that `access` checks with: the real IDs in place of the filesystem ones,
    /// with the permitted capabilities only for the real root user (Linux's
    /// `access_override_creds`).
    pub(crate) fn access_override(&self) -> Self {
        let effective = self.permitted && self.user.real == 0;
        Self {
            user: Ids {
                fs: self.user.real,
                ..self.user
            },
            group: Ids {
                fs: self.group.real,
                ..self.group
            },
            groups: self.groups.clone(),
            permitted: self.permitted,
            effective_fs: effective,
            effective_other: effective,
        }
    }

    /// The permitted capabilities.
    pub(crate) fn permitted_capabilities(&self) -> CapSet {
        if self.permitted {
            ALL_CAPABILITIES
        } else {
            CapSet::empty()
        }
    }

    /// The effective capabilities.
    pub(crate) fn effective_capabilities(&self) -> CapSet {
        let mut effective = CapSet::empty();
        effective.set(FS_CAPABILITIES, self.effective_fs);
        effective.set(ALL_CAPABILITIES - FS_CAPABILITIES, self.effective_other);
        effective
    }

    /// The credentials after a user ID request, with Linux's capability fixups.
    fn set_user_ids(&self, request: SetIds) -> Result<Self, Errno> {
        let (old, user) = (self.user, self.user.set(request, self.effective_other)?);
        let mut new = Self {
            user,
            ..self.clone()
        };
        if let SetIds::Fs(_) = request {
            if old.fs == 0 && user.fs != 0 {
                new.effective_fs = false;
            } else if old.fs != 0 && user.fs == 0 {
                new.effective_fs = new.permitted;
            }
        } else {
            if old.holds(0) && !user.holds(0) {
                new.permitted = false;
                new.effective_fs = false;
                new.effective_other = false;
            }
            if old.effective == 0 && user.effective != 0 {
                new.effective_fs = false;
                new.effective_other = false;
            } else if old.effective != 0 && user.effective == 0 {
                new.effective_fs = new.permitted;
                new.effective_other = new.permitted;
            }
        }
        Ok(new)
    }

    /// The credentials after a group ID request.
    fn set_group_ids(&self, request: SetIds) -> Result<Self, Errno> {
        Ok(Self {
            group: self.group.set(request, self.effective_other)?,
            ..self.clone()
        })
    }

    /// Whether changing from these credentials to `new` makes the process non-dumpable, as
    /// changing the effective or filesystem IDs or gaining permitted capabilities does on Linux.
    fn clears_dumpable(&self, new: &Self) -> bool {
        (
            self.user.effective,
            self.user.fs,
            self.group.effective,
            self.group.fs,
        ) != (
            new.user.effective,
            new.user.fs,
            new.group.effective,
            new.group.fs,
        ) || (new.permitted && !self.permitted)
    }
}

impl<Platform: ShimPlatform> Task<Platform> {
    /// Handle syscall `getuid`.
    pub(crate) fn sys_getuid(&self) -> u32 {
        self.credentials.borrow().user.real
    }

    /// Handle syscall `geteuid`.
    pub(crate) fn sys_geteuid(&self) -> u32 {
        self.credentials.borrow().user.effective
    }

    /// Handle syscall `getgid`.
    pub(crate) fn sys_getgid(&self) -> u32 {
        self.credentials.borrow().group.real
    }

    /// Handle syscall `getegid`.
    pub(crate) fn sys_getegid(&self) -> u32 {
        self.credentials.borrow().group.effective
    }

    /// Handle syscalls `getresuid` and `getresgid`, given whether to report the group IDs.
    pub(crate) fn sys_getres_ids(
        &self,
        group: bool,
        pointers: [UserPtrMut<u32>; 3],
    ) -> Result<usize, Errno> {
        let credentials = self.credentials.borrow();
        let ids = if group {
            credentials.group
        } else {
            credentials.user
        };
        for (pointer, id) in pointers
            .into_iter()
            .zip([ids.real, ids.effective, ids.saved])
        {
            pointer
                .write_at_offset::<Platform>(0, id)
                .ok_or(Errno::EFAULT)?;
        }
        Ok(0)
    }

    /// Handle syscalls `setuid`, `setreuid`, `setresuid` and `setfsuid`.
    pub(crate) fn sys_set_user_ids(&self, request: SetIds) -> Result<usize, Errno> {
        let old = Arc::clone(&self.credentials.borrow());
        let changed = self.change_credentials(old.set_user_ids(request)?);
        Self::set_ids_result(request, old.user.fs, changed)
    }

    /// Handle syscalls `setgid`, `setregid`, `setresgid` and `setfsgid`.
    pub(crate) fn sys_set_group_ids(&self, request: SetIds) -> Result<usize, Errno> {
        let old = Arc::clone(&self.credentials.borrow());
        let changed = self.change_credentials(old.set_group_ids(request)?);
        Self::set_ids_result(request, old.group.fs, changed)
    }

    /// The result of a set-ID `request` whose change ended with `changed`: the previous
    /// filesystem ID `old_fs` for `setfsuid` and `setfsgid`, which never fail, and otherwise 0.
    fn set_ids_result(
        request: SetIds,
        old_fs: u32,
        changed: Result<(), Errno>,
    ) -> Result<usize, Errno> {
        match request {
            SetIds::Fs(_) => Ok(old_fs as usize),
            _ => changed.map(|()| 0),
        }
    }

    /// Handle syscall `getgroups`.
    pub(crate) fn sys_getgroups(&self, size: i32, list: UserPtrMut<u32>) -> Result<usize, Errno> {
        let size = usize::try_from(size).map_err(|_| Errno::EINVAL)?;
        let credentials = self.credentials.borrow();
        let groups = &credentials.groups;
        if size != 0 {
            if groups.len() > size {
                return Err(Errno::EINVAL);
            }
            list.write_slice_at_offset::<Platform>(0, groups)
                .ok_or(Errno::EFAULT)?;
        }
        Ok(groups.len())
    }

    /// Handle syscall `setgroups`.
    ///
    /// Unlike Linux, which keeps repeated IDs, the new groups are distinct.
    pub(crate) fn sys_setgroups(&self, size: i32, list: UserPtr<u32>) -> Result<usize, Errno> {
        let old = Arc::clone(&self.credentials.borrow());
        if !old.effective_other {
            return Err(Errno::EPERM);
        }
        let size = usize::try_from(size.cast_unsigned()).map_err(|_| Errno::EINVAL)?;
        if size > MAX_GROUPS {
            return Err(Errno::EINVAL);
        }
        let mut groups = Vec::with_capacity(size);
        for index in 0..size {
            let group = list
                .read_at_offset::<Platform>(index.cast_signed())
                .ok_or(Errno::EFAULT)?;
            if group == UNCHANGED {
                return Err(Errno::EINVAL);
            }
            groups.push(group);
        }
        groups.sort_unstable();
        groups.dedup();
        self.change_credentials(Credentials {
            groups,
            ..Credentials::clone(&old)
        })?;
        Ok(0)
    }

    /// Makes `new` this thread's credentials, committing them to the process's authority first.
    /// A `vfork` child's credentials stay in the shim until it starts its own program.
    ///
    /// Fails with `ENOMEM`, changing nothing, if the broker refuses them.
    pub(crate) fn change_credentials(&self, new: Credentials) -> Result<(), Errno> {
        let old = Arc::clone(&self.credentials.borrow());
        if *old == new {
            return Ok(());
        }
        let context = self
            .global
            .fs_context_for(&new)
            .map_err(|_| Errno::ENOMEM)?;
        if self.vfork.borrow().is_none() && self.global.commit_credentials(&old, &new).is_err() {
            drop(context);
            self.global.release_unused_subjects();
            return Err(Errno::ENOMEM);
        }
        if old.clears_dumpable(&new) {
            self.process().dumpable.store(false, Ordering::Relaxed);
        }
        self.credentials.replace(Arc::new(new));
        self.fs_context.replace(Some(context));
        drop(old);
        self.global.release_unused_subjects();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscalls::tests::{TestPlatform, init_platform};
    use litebox_common_linux::{MapFlags, PAGE_SIZE, ProtFlags};

    const ROOT: Credentials = Credentials {
        user: Ids {
            real: 0,
            effective: 0,
            saved: 0,
            fs: 0,
        },
        group: Ids {
            real: 0,
            effective: 0,
            saved: 0,
            fs: 0,
        },
        groups: Vec::new(),
        permitted: true,
        effective_fs: true,
        effective_other: true,
    };

    fn ids(real: u32, effective: u32, saved: u32, fs: u32) -> Ids {
        Ids {
            real,
            effective,
            saved,
            fs,
        }
    }

    #[test]
    fn set_ids_follows_linux_rules() {
        let old = ids(1, 2, 3, 4);
        let cases = [
            (SetIds::Id(UNCHANGED), true, Err(Errno::EINVAL)),
            (SetIds::Id(9), true, Ok(ids(9, 9, 9, 9))),
            (SetIds::Id(3), false, Ok(ids(1, 3, 3, 3))),
            (SetIds::Id(2), false, Err(Errno::EPERM)),
            // `setreuid`: the real ID may become the old effective one, the effective ID any held
            // one, and the saved ID follows the effective one when the real ID is given or the
            // effective one differs from the old real ID.
            (
                SetIds::RealEffective(2, UNCHANGED),
                false,
                Ok(ids(2, 2, 2, 2)),
            ),
            (
                SetIds::RealEffective(3, UNCHANGED),
                false,
                Err(Errno::EPERM),
            ),
            (
                SetIds::RealEffective(UNCHANGED, 3),
                false,
                Ok(ids(1, 3, 3, 3)),
            ),
            (
                SetIds::RealEffective(UNCHANGED, 1),
                false,
                Ok(ids(1, 1, 3, 1)),
            ),
            (
                SetIds::RealEffective(UNCHANGED, 4),
                false,
                Err(Errno::EPERM),
            ),
            (SetIds::RealEffective(9, 8), true, Ok(ids(9, 8, 8, 8))),
            // `setresuid`: any held ID, or a no-op that leaves the filesystem ID.
            (
                SetIds::RealEffectiveSaved(3, 1, 2),
                false,
                Ok(ids(3, 1, 2, 1)),
            ),
            (
                SetIds::RealEffectiveSaved(UNCHANGED, 4, UNCHANGED),
                false,
                Err(Errno::EPERM),
            ),
            (
                SetIds::RealEffectiveSaved(9, UNCHANGED, UNCHANGED),
                true,
                Ok(ids(9, 2, 3, 2)),
            ),
            (SetIds::RealEffectiveSaved(1, UNCHANGED, 3), false, Ok(old)),
            (
                SetIds::RealEffectiveSaved(UNCHANGED, 2, UNCHANGED),
                false,
                Ok(ids(1, 2, 3, 2)),
            ),
            // `setfsuid`: any held ID, the old filesystem ID, or anything when capable.
            (SetIds::Fs(3), false, Ok(ids(1, 2, 3, 3))),
            (SetIds::Fs(9), false, Ok(old)),
            (SetIds::Fs(9), true, Ok(ids(1, 2, 3, 9))),
            (SetIds::Fs(UNCHANGED), true, Ok(old)),
        ];
        for (request, capable, expected) in cases {
            assert_eq!(old.set(request, capable), expected, "{request:?}");
        }
    }

    #[test]
    fn user_id_changes_fix_up_capabilities() {
        // Dropping effective root keeps the permitted set, and regaining it restores both.
        let user = ROOT.set_user_ids(SetIds::RealEffectiveSaved(UNCHANGED, 1000, UNCHANGED));
        let user = user.unwrap();
        assert!(user.permitted && !user.effective_fs && !user.effective_other);
        assert!(user.effective_capabilities().is_empty());
        let root = user.set_user_ids(SetIds::RealEffectiveSaved(UNCHANGED, 0, UNCHANGED));
        assert_eq!(root, Ok(ROOT));

        // Leaving root in every ID drops the permitted set for good.
        let user = ROOT.set_user_ids(SetIds::Id(1000)).unwrap();
        assert!(!user.permitted && !user.effective_fs && !user.effective_other);
        assert!(user.permitted_capabilities().is_empty());
        assert_eq!(user.set_user_ids(SetIds::Id(0)), Err(Errno::EPERM));

        // Leaving root as the filesystem ID drops just the filesystem capabilities, which Linux
        // restores only when the filesystem ID itself returns to root.
        let fs_user = ROOT.set_user_ids(SetIds::Fs(1000)).unwrap();
        assert!(!fs_user.effective_fs && fs_user.effective_other);
        let effective = fs_user.effective_capabilities();
        assert_eq!(
            effective.bits(),
            (ALL_CAPABILITIES - FS_CAPABILITIES).bits()
        );
        assert_eq!(fs_user.set_user_ids(SetIds::Fs(0)), Ok(ROOT));
        let seteuid = fs_user.set_user_ids(SetIds::RealEffectiveSaved(UNCHANGED, 0, UNCHANGED));
        let seteuid = seteuid.unwrap();
        assert_eq!(seteuid.user, ROOT.user);
        assert!(!seteuid.effective_fs);

        // Group changes need the capabilities but never change them.
        let group = ROOT.set_group_ids(SetIds::Id(1000)).unwrap();
        assert_eq!(
            (group.group, group.effective_fs),
            (ids(1000, 1000, 1000, 1000), true)
        );
        assert_eq!(user.set_group_ids(SetIds::Id(1)), Err(Errno::EPERM));
    }

    #[test]
    fn exec_and_access_follow_the_user_ids() {
        let user = Credentials::new([1000; 2], [1; 2], Vec::new());
        assert!(!user.permitted);
        let real_root = Credentials::new([0, 1000], [0; 2], Vec::new());
        assert!(real_root.permitted && !real_root.effective_fs && !real_root.effective_other);
        assert_eq!(Credentials::new([0; 2], [0; 2], Vec::new()), ROOT);

        let mut credentials = ROOT.set_user_ids(SetIds::Fs(5)).unwrap();
        credentials = credentials
            .set_group_ids(SetIds::RealEffective(UNCHANGED, 6))
            .unwrap();
        assert_eq!(credentials.exec().group, ids(0, 6, 6, 6));
        assert_eq!(credentials.exec().user, ROOT.user);
        assert!(credentials.exec().effective_fs);

        // `access` uses the real IDs, and the permitted capabilities for the real root user.
        let access = real_root.access_override();
        assert_eq!(access.user, ids(0, 1000, 1000, 0));
        assert!(access.effective_fs && access.effective_other);
        let user = ROOT
            .set_user_ids(SetIds::RealEffective(1000, UNCHANGED))
            .unwrap();
        let access = user.access_override();
        assert_eq!(access.user.fs, 1000);
        assert!(access.permitted && !access.effective_fs);
    }

    #[test]
    fn set_ids_syscalls_commit_the_new_credentials() {
        let task = init_platform();
        assert_eq!(task.sys_set_group_ids(SetIds::Id(1000)), Ok(0));
        assert_eq!(task.sys_set_user_ids(SetIds::Fs(1000)), Ok(0));
        assert_eq!(task.sys_set_user_ids(SetIds::Fs(2000)), Ok(1000));
        // A `setfsuid` that is refused still reports the filesystem ID.
        assert_eq!(task.sys_set_user_ids(SetIds::Fs(UNCHANGED)), Ok(2000));
        assert_eq!(
            task.sys_set_user_ids(SetIds::RealEffectiveSaved(1000, 1000, 1000)),
            Ok(0)
        );
        assert_eq!(task.sys_getuid(), 1000);
        assert_eq!(task.sys_set_user_ids(SetIds::Id(0)), Err(Errno::EPERM));
        assert_eq!(task.sys_set_user_ids(SetIds::Fs(0)), Ok(1000));
        assert_eq!(task.sys_set_user_ids(SetIds::Fs(UNCHANGED)), Ok(1000));
        let mut ids = [u32::MAX; 3];
        let pointers = ids
            .each_mut()
            .map(|id| UserPtrMut::from_ptr(core::ptr::from_mut(id)));
        assert_eq!(task.sys_getres_ids(true, pointers), Ok(0));
        assert_eq!(ids, [1000; 3]);
    }

    #[test]
    fn refused_changes_leave_the_credentials() {
        let task = init_platform();
        let other = task.clone_for_test().unwrap();
        assert_eq!(other.sys_set_user_ids(SetIds::Id(1000)), Ok(0));
        // The deployment withdraws the root term, so the broker refuses subjects for other IDs.
        let process = litebox_broker_protocol::ProcessId(task.pid.cast_unsigned());
        let litebox = &task.global.litebox;
        let mut authority = litebox.authority().unwrap();
        authority.retain(|term| !term.owners.exact.is_empty());
        litebox.restrict_authority(process, &authority).unwrap();
        assert_eq!(task.sys_set_user_ids(SetIds::Id(5)), Err(Errno::ENOMEM));
        assert_eq!(task.sys_set_user_ids(SetIds::Fs(5)), Ok(0));
        assert_eq!(*task.credentials.borrow().as_ref(), ROOT);
    }

    #[test]
    fn a_change_past_the_term_limit_fails_with_enomem() {
        use litebox_broker_protocol::authority::MAX_AUTHORITY_TERMS;

        let task = init_platform();
        // Each thread with its own user ID holds a distinct term, beside the root term.
        let threads: Vec<_> = (1..MAX_AUTHORITY_TERMS)
            .map(|uid| {
                let thread = task.clone_for_test().unwrap();
                let uid = u32::try_from(uid).unwrap();
                assert_eq!(thread.sys_set_user_ids(SetIds::Id(uid)), Ok(0));
                thread
            })
            .collect();
        let thread = task.clone_for_test().unwrap();
        assert_eq!(
            thread.sys_set_user_ids(SetIds::Id(1000)),
            Err(Errno::ENOMEM)
        );
        assert_eq!(*thread.credentials.borrow().as_ref(), ROOT);
        // A refused change keeps no subject: without the release, these would exhaust the
        // broker's references.
        for uid in 0..=crate::syscalls::test_broker::MAX_TEST_BROKER_REFERENCES {
            let uid = 2000 + u32::try_from(uid).unwrap();
            assert_eq!(thread.sys_set_user_ids(SetIds::Id(uid)), Err(Errno::ENOMEM));
        }
        assert_eq!(thread.sys_set_user_ids(SetIds::Fs(1000)), Ok(0));
        assert_eq!(thread.sys_set_user_ids(SetIds::Fs(UNCHANGED)), Ok(1000));
        // Once a thread exits, its term is free for another.
        drop(threads);
        assert_eq!(thread.sys_set_user_ids(SetIds::Id(1000)), Ok(0));
    }

    #[test]
    fn an_exiting_thread_releases_its_subject() {
        use litebox::process::ProcessError;
        use litebox_broker_protocol::authority::{Privileges, Subject};

        let task = init_platform();
        // These threads' subjects take all of the broker's references.
        let threads: Vec<_> = (0..=crate::syscalls::test_broker::MAX_TEST_BROKER_REFERENCES)
            .map(|fsuid| {
                let thread = task.clone_for_test().unwrap();
                let fsuid = 2000 + u32::try_from(fsuid).unwrap();
                assert_eq!(thread.sys_set_user_ids(SetIds::Fs(fsuid)), Ok(0));
                thread
            })
            .collect();
        let domains = task.global.subjects.domains();
        let other = Subject {
            owner: domains.user(9999),
            group: domains.group(0),
            identities: Vec::new(),
            privileges: Privileges::empty(),
        };
        // Registered outside the shim's cache, which would release unused subjects itself.
        let litebox = &task.global.litebox;
        assert_eq!(
            litebox.register_subject(&other).unwrap_err(),
            ProcessError::ResourceExhausted
        );
        drop(threads);
        assert!(litebox.register_subject(&other).is_ok());
    }

    #[test]
    fn only_a_full_setuid_gives_up_root_access() {
        use litebox_broker_protocol::authority::{Privileges, Subject};

        let task = init_platform();
        let domains = task.global.subjects.domains();
        let root = Subject {
            owner: domains.user(0),
            group: domains.group(0),
            identities: Vec::new(),
            privileges: Privileges::empty(),
        };
        let litebox = &task.global.litebox;
        let seteuid = |uid| SetIds::RealEffectiveSaved(UNCHANGED, uid, UNCHANGED);
        assert_eq!(task.sys_set_user_ids(seteuid(1000)), Ok(0));
        assert!(litebox.register_subject(&root).is_ok());
        assert_eq!(task.sys_set_user_ids(seteuid(0)), Ok(0));
        assert_eq!(task.sys_set_user_ids(SetIds::Id(1000)), Ok(0));
        assert!(matches!(
            litebox.register_subject(&root),
            Err(litebox::process::ProcessError::PolicyDenied)
        ));
    }

    #[test]
    fn groups_round_trip_through_setgroups_and_getgroups() {
        let task = init_platform();
        let requested = [27_u32, 4, 27, 1000];
        assert_eq!(
            task.sys_setgroups(4, UserPtr::from_ptr(requested.as_ptr())),
            Ok(0)
        );
        assert_eq!(task.sys_getgroups(0, UserPtrMut::from_usize(0)), Ok(3));
        let mut groups = [0_u32; 3];
        let list = UserPtrMut::from_ptr(groups.as_mut_ptr());
        assert_eq!(task.sys_getgroups(2, list), Err(Errno::EINVAL));
        assert_eq!(task.sys_getgroups(-1, list), Err(Errno::EINVAL));
        assert_eq!(task.sys_getgroups(3, list), Ok(3));
        assert_eq!(groups, [4, 27, 1000]);

        let invalid = [4, UNCHANGED];
        let invalid = UserPtr::from_ptr(invalid.as_ptr());
        assert_eq!(task.sys_setgroups(2, invalid), Err(Errno::EINVAL));
        assert_eq!(task.sys_setgroups(-1, invalid), Err(Errno::EINVAL));
        // Like Linux, each ID is checked as it is read, so a bad ID before an unreadable one
        // fails with EINVAL. The guard is 64 KiB-aligned so it spans whole host pages: macOS
        // AArch64 protects each 16 KiB host page as the union of its 4 KiB guest pages.
        let align = 16 * PAGE_SIZE;
        let read_write = ProtFlags::PROT_READ | ProtFlags::PROT_WRITE;
        let anonymous = MapFlags::MAP_ANON | MapFlags::MAP_PRIVATE;
        let pages = task
            .sys_mmap(0, 3 * align, read_write, anonymous, -1, 0)
            .unwrap();
        let guard = (pages.as_usize() + align).next_multiple_of(align);
        task.sys_mprotect(UserPtrMut::from_usize(guard), align, ProtFlags::PROT_NONE)
            .unwrap();
        let tail = UserPtrMut::<u32>::from_usize(guard - size_of::<u32>());
        let list = UserPtr::from_usize(tail.as_usize());
        for (group, errno) in [(UNCHANGED, Errno::EINVAL), (4, Errno::EFAULT)] {
            tail.write_at_offset::<TestPlatform>(0, group).unwrap();
            assert_eq!(task.sys_setgroups(2, list), Err(errno));
        }
        task.sys_munmap(pages, 3 * align).unwrap();
        assert_eq!(task.sys_setgroups(0, UserPtr::from_usize(0)), Ok(0));
        assert_eq!(task.sys_getgroups(0, UserPtrMut::from_usize(0)), Ok(0));
        // A subject has at most `MAX_SET_PRINCIPALS` memberships.
        let size = litebox_broker_protocol::authority::MAX_SET_PRINCIPALS + 1;
        let many: Vec<u32> = (0..u32::try_from(size).unwrap()).collect();
        let many = UserPtr::from_ptr(many.as_ptr());
        let size = i32::try_from(size).unwrap();
        assert_eq!(task.sys_setgroups(size, many), Err(Errno::ENOMEM));

        assert_eq!(task.sys_set_user_ids(SetIds::Id(1000)), Ok(0));
        assert_eq!(
            task.sys_setgroups(0, UserPtr::from_usize(0)),
            Err(Errno::EPERM)
        );
    }
}
