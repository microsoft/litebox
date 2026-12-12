// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::fs::{FileMode, FileOpenFlags, FileSeals};

wire_flags!(FileMode: u16);
wire_flags!(FileSeals: u32);
wire_flags!(FileOpenFlags: u16);
