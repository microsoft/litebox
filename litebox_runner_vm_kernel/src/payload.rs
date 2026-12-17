// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The first boot module: a tar of named files. The kernel takes the files it
//! needs; `rootfs.tar`, if any, is the broker's root's read-only layer.

use alloc::collections::BTreeMap;
use litebox_bootloader::handoff::BootInfo;
use litebox_broker_core::fs::tar_ro::archive_entries;
use litebox_platform_vm_kernel::KERNEL_OFFSET;

/// Borrow images from the immutable boot archive, not from a mounted
/// filesystem or a workload's writable view. No ELF is loaded here.
pub struct Drivers {
    pub console: Option<&'static [u8]>,
    pub net: Option<&'static [u8]>,
    pub vsock: Option<&'static [u8]>,
    pub fs: Option<&'static [u8]>,
}

pub struct Payload {
    files: BTreeMap<&'static str, &'static [u8]>,
}

impl Payload {
    /// # Errors
    ///
    /// No boot module, or not a tar.
    pub fn read(info: &BootInfo) -> Result<Self, &'static str> {
        let module = info
            .modules
            .first()
            .ok_or("no payload module (pass QEMU's -initrd or Cloud Hypervisor's --initramfs)")?;
        let len = usize::try_from(module.end - module.start).unwrap();
        // Safety: boot modules are excluded from the heap and stay mapped at
        // `PA + KERNEL_OFFSET` for the kernel's lifetime.
        let data: &'static [u8] = unsafe {
            core::slice::from_raw_parts((module.start.as_u64() + KERNEL_OFFSET) as *const u8, len)
        };
        let mut files = BTreeMap::new();
        for entry in archive_entries(data) {
            let (entry, content) = entry.map_err(|_| "payload is not a tar")?;
            if !entry.is_file() {
                continue;
            }
            let Ok(name) = core::str::from_utf8(&entry.path) else {
                continue;
            };
            // A ustar name with a prefix is joined into a new buffer, not borrowed from `data`.
            let name: &'static str = alloc::boxed::Box::leak(name.trim_start_matches("./").into());
            files.insert(name, &data[content]);
        }
        Ok(Self { files })
    }

    pub fn file(&self, name: &str) -> Option<&'static [u8]> {
        self.files.get(name).copied()
    }

    /// Top-level boot files take precedence over the system root's copies.
    /// Never search inside container subtrees, symlinks, or virtio-fs shares.
    pub fn drivers(&self) -> Result<Drivers, &'static str> {
        use crate::{console_driver, fs_driver, net_driver, vsock_driver};
        let mut images = Drivers {
            console: self.file(console_driver::IMAGE),
            net: self.file(net_driver::IMAGE),
            vsock: self.file(vsock_driver::IMAGE),
            fs: self.file(fs_driver::IMAGE),
        };
        if let Some(root) = self.file("rootfs.tar")
            && [images.console, images.net, images.vsock, images.fs].contains(&None)
        {
            for entry in archive_entries(root) {
                let (entry, content) = entry.map_err(|_| "invalid rootfs archive")?;
                if !entry.is_file() {
                    continue;
                }
                let Ok(path) = core::str::from_utf8(&entry.path) else {
                    continue;
                };
                let Some(name) = path
                    .trim_start_matches("./")
                    .strip_prefix(".litebox/drivers/")
                else {
                    continue;
                };
                let slot = match name {
                    console_driver::IMAGE => &mut images.console,
                    net_driver::IMAGE => &mut images.net,
                    vsock_driver::IMAGE => &mut images.vsock,
                    fs_driver::IMAGE => &mut images.fs,
                    _ => continue,
                };
                slot.get_or_insert(&root[content]);
            }
        }
        Ok(images)
    }

    /// Files whose names start with `prefix`, as (the rest of the name, data).
    #[cfg(feature = "optee")]
    pub fn files_under<'a>(
        &'a self,
        prefix: &'a str,
    ) -> impl Iterator<Item = (&'static str, &'static [u8])> + 'a {
        self.files
            .iter()
            .filter_map(move |(name, data)| Some((name.strip_prefix(prefix)?, *data)))
    }
}
