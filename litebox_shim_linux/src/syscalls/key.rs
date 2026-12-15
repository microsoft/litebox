// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Linux serials are broker key IDs. Only the optional session keyring (`@s`) is supported.

use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_char;

use litebox::key::KeyError;
use litebox::user_pointers::{UserPtr, UserPtrMut};
use litebox_broker_protocol::key::{
    KeyFormat, KeyId, KeyScope, KeyType, MAX_KEY_NAME_SIZE, MAX_KEY_PAYLOAD_SIZE,
};
use litebox_common_linux::errno::Errno;
use litebox_common_linux::keyctl::{
    KEY_SPEC_PROCESS_KEYRING, KEY_SPEC_SESSION_KEYRING, KEY_SPEC_THREAD_KEYRING,
    KEY_SPEC_USER_KEYRING, KEY_SPEC_USER_SESSION_KEYRING, KeyctlOperation,
};
use litebox_common_linux::{PAGE_SIZE, ReinterpretTruncatedFromUsize as _};
use zeroize::Zeroizing;

use crate::{ShimPlatform, Task};

const MAX_KEY_TYPE_LEN: usize = 32;
const ANONYMOUS_KEYRING_NAME: &[u8] = b"_ses";
const KEY_PERMISSIONS: u32 = 0x3f01_0000;
const KEYRING_PERMISSIONS: u32 = 0x3f03_0000;
// Linux also grants the owner link permission on named session keyrings.
const NAMED_KEYRING_PERMISSIONS: u32 = 0x3f13_0000;

fn key_errno(error: KeyError) -> Errno {
    match error {
        KeyError::Unavailable => Errno::ENOKEY,
        KeyError::NotLinked => Errno::ENOENT,
        KeyError::NotKeyring => Errno::ENOTDIR,
        KeyError::Unsupported => Errno::EOPNOTSUPP,
        KeyError::InvalidArgument | KeyError::ShortBuffer(_) => Errno::EINVAL,
        KeyError::NoSpace => Errno::EDQUOT,
        KeyError::NoMemory => Errno::ENOMEM,
        KeyError::AccessDenied => Errno::EACCES,
        _ => Errno::EIO,
    }
}

/// `key_serial_t` is signed and 32-bit even on 64-bit Linux.
fn serial_arg(arg: usize) -> i32 {
    i32::reinterpret_truncated_from_usize(arg)
}

fn serial(key: KeyId) -> usize {
    key.get() as usize
}

/// Linux counts the terminating NUL in the limit.
fn read_string<Platform: ShimPlatform>(
    pointer: UserPtr<c_char>,
    limit: usize,
) -> Result<Vec<u8>, Errno> {
    let pointer = pointer.cast::<u8>();
    let mut bytes = Vec::new();
    for offset in 0..limit {
        let offset = isize::try_from(offset).map_err(|_| Errno::EINVAL)?;
        let byte = pointer
            .read_at_offset::<Platform>(offset)
            .ok_or(Errno::EFAULT)?;
        if byte == 0 {
            return Ok(bytes);
        }
        bytes.push(byte);
    }
    Err(Errno::EINVAL)
}

fn read_key_type<Platform: ShimPlatform>(pointer: UserPtr<c_char>) -> Result<Vec<u8>, Errno> {
    let kind = read_string::<Platform>(pointer, MAX_KEY_TYPE_LEN)?;
    match kind.first() {
        None => Err(Errno::EINVAL),
        Some(b'.') => Err(Errno::EPERM),
        _ => Ok(kind),
    }
}

/// Linux returns the required length and writes nothing unless the whole result fits.
fn copy_out<Platform: ShimPlatform>(
    buffer: usize,
    buffer_len: usize,
    data: &[u8],
) -> Result<usize, Errno> {
    if buffer != 0 && buffer_len >= data.len() && !data.is_empty() {
        UserPtrMut::<u8>::from_usize(buffer)
            .copy_from_slice::<Platform>(0, data)
            .ok_or(Errno::EFAULT)?;
    }
    Ok(data.len())
}

/// Keep explicit IDs until the broker selects the keyring for the operation.
fn keyring_scope(id: i32) -> Result<KeyScope, Errno> {
    match id {
        KEY_SPEC_SESSION_KEYRING => Ok(KeyScope::Session),
        KEY_SPEC_THREAD_KEYRING
        | KEY_SPEC_PROCESS_KEYRING
        | KEY_SPEC_USER_KEYRING
        | KEY_SPEC_USER_SESSION_KEYRING => Err(Errno::EOPNOTSUPP),
        _ => KeyId::new(id.cast_unsigned())
            .map(KeyScope::SessionById)
            .ok_or(Errno::ENOKEY),
    }
}

impl<Platform: ShimPlatform> Task<Platform> {
    fn key(&self, key: i32, create: bool) -> Result<KeyId, Errno> {
        if key < 0 {
            return self
                .global
                .litebox
                .keyring_id(keyring_scope(key)?, create)
                .map_err(key_errno);
        }
        KeyId::new(key.cast_unsigned()).ok_or(Errno::ENOKEY)
    }

    pub(crate) fn sys_add_key(
        &self,
        key_type: UserPtr<c_char>,
        description: UserPtr<c_char>,
        payload: UserPtr<u8>,
        plen: usize,
        keyring: i32,
    ) -> Result<usize, Errno> {
        let key_type = read_key_type::<Platform>(key_type)?;
        let name = if description.is_null() {
            Vec::new()
        } else {
            read_string::<Platform>(description, MAX_KEY_NAME_SIZE as usize)?
        };
        if key_type.starts_with(b"keyring") && name.starts_with(b".") {
            return Err(Errno::EPERM);
        }
        if key_type != b"user" {
            return Err(Errno::ENODEV);
        }
        if name.is_empty() || !(1..=MAX_KEY_PAYLOAD_SIZE as usize).contains(&plen) {
            return Err(Errno::EINVAL);
        }
        let payload = Zeroizing::new(
            payload
                .to_owned_slice::<Platform>(plen)
                .ok_or(Errno::EFAULT)?,
        );
        let scope = keyring_scope(keyring)?;
        self.global
            .litebox
            .add_key(scope, KeyType::Data, &name, &payload)
            .map(serial)
            .map_err(key_errno)
    }

    /// Lookup only: there is no userspace upcall on a miss.
    pub(crate) fn sys_request_key(
        &self,
        key_type: UserPtr<c_char>,
        description: UserPtr<c_char>,
        callout_info: UserPtr<c_char>,
        dest_keyring: i32,
    ) -> Result<usize, Errno> {
        let key_type = read_key_type::<Platform>(key_type)?;
        let name = read_string::<Platform>(description, MAX_KEY_NAME_SIZE as usize)?;
        // Linux validates the callout even when the key already exists.
        if !callout_info.is_null() {
            read_string::<Platform>(callout_info, PAGE_SIZE)?;
        }
        self.search(KeyScope::Session, &key_type, &name, dest_keyring)
    }

    fn search(
        &self,
        scope: KeyScope,
        key_type: &[u8],
        name: &[u8],
        dest: i32,
    ) -> Result<usize, Errno> {
        let litebox = &self.global.litebox;
        if name.is_empty() {
            return Err(Errno::ENOKEY);
        }
        let key_type = match key_type {
            b"user" => KeyType::Data,
            b"keyring" => KeyType::Keyring,
            _ => return Err(Errno::ENOKEY),
        };
        let key = match litebox.search_key(scope, key_type, name) {
            // `_ses` can be a literal name or Linux's name for an anonymous keyring.
            Err(KeyError::Unavailable)
                if key_type == KeyType::Keyring && name == ANONYMOUS_KEYRING_NAME =>
            {
                litebox.search_key(scope, key_type, b"")
            }
            result => result,
        }
        .map_err(key_errno)?;
        if dest != 0 {
            self.link_key(keyring_scope(dest)?, key)?;
        }
        Ok(serial(key))
    }

    // With only the session keyring, a data key visible in the destination is already linked.
    fn link_key(&self, scope: KeyScope, key: KeyId) -> Result<(), Errno> {
        let info = self
            .global
            .litebox
            .key_info(scope, key)
            .map_err(key_errno)?;
        match info.key_type {
            KeyType::Data => Ok(()),
            KeyType::Keyring => Err(Errno::EDEADLK),
            _ => Err(Errno::ENOKEY),
        }
    }

    pub(crate) fn sys_keyctl(
        &self,
        operation: KeyctlOperation,
        arg2: usize,
        arg3: usize,
        arg4: usize,
        arg5: usize,
    ) -> Result<usize, Errno> {
        let litebox = &self.global.litebox;
        match operation {
            KeyctlOperation::GetKeyringId => {
                // Despite its name, Linux accepts a visible data key here too.
                let id = serial_arg(arg2);
                let create = i32::reinterpret_truncated_from_usize(arg3) != 0;
                let key = self.key(id, create)?;
                if id > 0 {
                    litebox
                        .key_info(KeyScope::Session, key)
                        .map_err(key_errno)?;
                }
                Ok(serial(key))
            }
            KeyctlOperation::JoinSessionKeyring => {
                // The broker stores the session keyring per process, not per thread.
                if self.process().nr_threads() > 1 {
                    return Err(Errno::EINVAL);
                }
                let name = if arg2 == 0 {
                    None
                } else {
                    let name = read_string::<Platform>(
                        UserPtr::from_usize(arg2),
                        MAX_KEY_NAME_SIZE as usize,
                    )?;
                    if name.starts_with(b".") {
                        return Err(Errno::EPERM);
                    }
                    Some(name)
                };
                litebox
                    .join_session_keyring(name.as_deref())
                    .map(serial)
                    .map_err(key_errno)
            }
            KeyctlOperation::Describe => {
                self.keyctl_describe(self.key(serial_arg(arg2), false)?, arg3, arg4)
            }
            KeyctlOperation::Read => {
                self.keyctl_read(self.key(serial_arg(arg2), false)?, arg3, arg4)
            }
            KeyctlOperation::Search => {
                let key_type = read_key_type::<Platform>(UserPtr::from_usize(arg3))?;
                let name =
                    read_string::<Platform>(UserPtr::from_usize(arg4), MAX_KEY_NAME_SIZE as usize)?;
                self.search(
                    keyring_scope(serial_arg(arg2))?,
                    &key_type,
                    &name,
                    serial_arg(arg5),
                )
            }
            KeyctlOperation::Link => {
                let scope = keyring_scope(serial_arg(arg3))?;
                let key = self.key(serial_arg(arg2), false)?;
                self.link_key(scope, key)?;
                Ok(0)
            }
            KeyctlOperation::Unlink => {
                let scope = keyring_scope(serial_arg(arg3))?;
                let key = self.key(serial_arg(arg2), false)?;
                litebox.unlink_key(scope, key).map_err(key_errno)?;
                Ok(0)
            }
            KeyctlOperation::Clear => {
                let scope = keyring_scope(serial_arg(arg2))?;
                litebox.clear_keyring(scope).map_err(key_errno)?;
                Ok(0)
            }
            _ => Err(Errno::EOPNOTSUPP),
        }
    }

    fn keyctl_read(&self, key: KeyId, buffer: usize, buffer_len: usize) -> Result<usize, Errno> {
        let litebox = &self.global.litebox;
        let info = litebox
            .key_info(KeyScope::Session, key)
            .map_err(key_errno)?;
        if buffer != 0
            && info.key_type == KeyType::Keyring
            && !buffer_len.is_multiple_of(size_of::<i32>())
        {
            return Err(Errno::EINVAL);
        }
        let mut size = info.size as usize;
        loop {
            if buffer == 0 || buffer_len < size {
                return Ok(size);
            }
            let mut data = Zeroizing::new(vec![0; size]);
            match litebox.read_key(key, KeyFormat::Raw, &mut data) {
                Ok(length) => return copy_out::<Platform>(buffer, buffer_len, &data[..length]),
                // The payload or keyring may have grown since the size query.
                Err(KeyError::ShortBuffer(needed)) if needed > size => size = needed,
                Err(error) => return Err(key_errno(error)),
            }
        }
    }

    fn keyctl_describe(
        &self,
        key: KeyId,
        buffer: usize,
        buffer_len: usize,
    ) -> Result<usize, Errno> {
        let litebox = &self.global.litebox;
        let key_type = litebox
            .key_info(KeyScope::Session, key)
            .map_err(key_errno)?
            .key_type;
        let mut name = vec![0; MAX_KEY_NAME_SIZE as usize];
        let length = litebox
            .read_key(key, KeyFormat::Name, &mut name)
            .map_err(key_errno)?;
        let name = &name[..length];
        let (kind, permissions, name) = match key_type {
            KeyType::Data => ("user", KEY_PERMISSIONS, name),
            KeyType::Keyring if name.is_empty() => {
                ("keyring", KEYRING_PERMISSIONS, ANONYMOUS_KEYRING_NAME)
            }
            KeyType::Keyring => ("keyring", NAMED_KEYRING_PERMISSIONS, name),
            _ => ("unknown", KEY_PERMISSIONS, name),
        };
        let mut description = alloc::format!(
            "{kind};{};{};{permissions:08x};",
            self.credentials.euid,
            self.credentials.egid,
        )
        .into_bytes();
        description.extend_from_slice(name);
        description.push(0);
        copy_out::<Platform>(buffer, buffer_len, &description)
    }
}

#[test]
fn only_the_session_keyring_can_be_created() {
    let task = super::tests::init_platform();
    let get = |id: i32, create| {
        task.sys_keyctl(
            KeyctlOperation::GetKeyringId,
            id.cast_unsigned() as usize,
            create,
            0,
            0,
        )
    };
    for id in [
        KEY_SPEC_THREAD_KEYRING,
        KEY_SPEC_PROCESS_KEYRING,
        KEY_SPEC_USER_KEYRING,
        KEY_SPEC_USER_SESSION_KEYRING,
    ] {
        assert_eq!(get(id, 1), Err(Errno::EOPNOTSUPP));
    }
    assert_eq!(get(KEY_SPEC_SESSION_KEYRING, 0), Err(Errno::ENOKEY));
    let ring = get(KEY_SPEC_SESSION_KEYRING, 1).unwrap();
    assert_eq!(get(KEY_SPEC_SESSION_KEYRING, 0), Ok(ring));
}
