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

/// Whether `id` can name a container: a single path component, as it names directories on the host
/// and in the guest (see [`container_root`]).
#[must_use]
pub fn is_valid_container_id(id: &str) -> bool {
    !(id.is_empty() || id == "." || id == ".." || id.contains(['/', '\0']))
}

#[cfg(test)]
mod tests {
    use super::is_valid_container_id;

    #[test]
    fn container_ids_are_single_path_components() {
        for valid in ["c", "a.b", "...", "a b"] {
            assert!(is_valid_container_id(valid), "{valid:?}");
        }
        for invalid in ["", ".", "..", "a/b", "/a", "../a", "a\0b"] {
            assert!(!is_valid_container_id(invalid), "{invalid:?}");
        }
    }
}
