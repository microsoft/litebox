// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::fs::{FileMode, FileOpenFlags, Rights};

wire_flags!(FileMode: u16);
wire_flags!(FileOpenFlags: u16);
wire_flags!(Rights: u32);
