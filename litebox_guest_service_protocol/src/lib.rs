// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The protocol between the LiteBox guest service and the containerd shim: the Rust that
//! `build.rs` generates from `guest_service.proto` (messages, sync ttrpc client and server, and
//! with the `async` feature async ones on Unix), and the constants both sides share.

/// The messages.
#[allow(warnings, clippy::all, clippy::pedantic)]
pub mod guest_service {
    include!(concat!(env!("OUT_DIR"), "/guest_service.rs"));
}

/// The ttrpc client and server.
#[allow(warnings, clippy::all, clippy::pedantic)]
pub mod guest_service_ttrpc {
    include!(concat!(env!("OUT_DIR"), "/guest_service_ttrpc.rs"));
}

/// The async ttrpc client and server, which ttrpc has no Windows support for.
#[cfg(all(unix, feature = "async"))]
#[allow(warnings, clippy::all, clippy::pedantic)]
pub mod guest_service_ttrpc_async {
    include!(concat!(env!("OUT_DIR"), "/async/guest_service_ttrpc.rs"));
}

/// The guest's vsock port on which the guest service serves ttrpc.
pub const GUEST_SERVICE_PORT: u32 = 1024;

/// Where the guest's file system holds the root file system of the container `id`, which the guest
/// service makes the root of the container's processes.
#[must_use]
pub fn container_root(id: &str) -> String {
    format!("/run/containers/{id}/rootfs")
}

/// Where the guest's file system holds the image of the container `id`, for a container without a
/// root (see [`container_root`]): a tar archive of its root file system, which the guest service
/// unpacks.
#[must_use]
pub fn container_image(id: &str) -> String {
    format!("{IMAGES}/{id}.tar")
}

/// Where the guest's file system holds the containers' images (see [`container_image`]).
pub const IMAGES: &str = "/run/images";

/// Where the guest's file system holds the directory of the container `id` that its
/// `CreateContainerRequest`'s `index`th volume binds, for a container made from its image.
#[must_use]
pub fn container_volume(id: &str, index: usize) -> String {
    format!("{VOLUMES}/{id}/{index}")
}

/// Where the guest's file system holds the containers' volumes (see [`container_volume`]).
pub const VOLUMES: &str = "/run/volumes";

/// A container ID that names a directory, on the host and in the guest, as a single path
/// component: containerd's identifier grammar (ASCII letters and digits, joined by single `.`, `_`
/// or `-`, at most 76 bytes), which containerd enforces before the containerd shim sees an ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContainerId<'a>(&'a str);

impl<'a> ContainerId<'a> {
    /// The longest ID containerd accepts.
    pub const MAX_LENGTH: usize = 76;

    /// `id`, if it is a valid container ID.
    #[must_use]
    pub fn new(id: &'a str) -> Option<Self> {
        let valid = id.len() <= Self::MAX_LENGTH
            && id
                .split(['.', '_', '-'])
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()));
        valid.then_some(Self(id))
    }

    #[must_use]
    pub fn as_str(self) -> &'a str {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::ContainerId;

    #[test]
    fn container_ids_are_containerd_s_identifiers() {
        let longest = "a".repeat(ContainerId::MAX_LENGTH);
        for valid in ["c", "a.b", "a_b-c.d", "Con1", "CON", "aux", &longest] {
            assert!(ContainerId::new(valid).is_some(), "{valid:?}");
        }
        let long = "a".repeat(ContainerId::MAX_LENGTH + 1);
        let invalid = [
            "", ".", "..", "...", "a/b", "/a", "../a", "a\0b", "a b", "a..b", ".a", "a-", &long,
            "a\\b", "..\\a", "C:", "a:stream", "a*", "a?", "a\"",
        ];
        for invalid in invalid {
            assert!(ContainerId::new(invalid).is_none(), "{invalid:?}");
        }
    }
}
