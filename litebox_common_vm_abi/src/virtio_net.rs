// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A single mailbox for network queue completions and external socket I/O.

pub mod network;

/// Modern virtio-net header, including num_buffers. No offloads or merging.
pub const HEADER: usize = 12;
