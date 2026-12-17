// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! NUL-terminated Windows strings, both caller-supplied and returned by the system.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt as _;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::core::PWSTR;

pub(super) fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

/// An output slot that owns the returned string, including on error paths.
pub(super) struct WideOutput {
    text: PWSTR,
    allocator: Allocator,
}

enum Allocator {
    Local,
    Com,
}

impl WideOutput {
    /// HCS and Win32 security APIs return strings freed with `LocalFree`.
    pub(super) fn local() -> Self {
        Self {
            text: null_mut(),
            allocator: Allocator::Local,
        }
    }

    /// HCN returns strings freed with `CoTaskMemFree`.
    pub(super) fn com() -> Self {
        Self {
            text: null_mut(),
            allocator: Allocator::Com,
        }
    }

    /// Only pass this to a call that returns a new NUL-terminated string from this allocator
    /// or null, and does not retain the slot.
    pub(super) fn as_mut_ptr(&mut self) -> *mut PWSTR {
        &raw mut self.text
    }

    pub(super) fn into_string(self) -> String {
        if self.text.is_null() {
            return String::new();
        }
        let mut length = 0;
        // SAFETY: the output slot owns a NUL-terminated string until `self` drops.
        unsafe {
            while *self.text.add(length) != 0 {
                length += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(self.text, length))
        }
    }
}

impl Drop for WideOutput {
    fn drop(&mut self) {
        if self.text.is_null() {
            return;
        }
        // SAFETY: the producing API transferred ownership to this slot, with the selected allocator.
        unsafe {
            match self.allocator {
                Allocator::Local => {
                    LocalFree(self.text.cast());
                }
                Allocator::Com => CoTaskMemFree(self.text.cast()),
            }
        }
    }
}

#[test]
fn an_absent_result_document_is_empty() {
    assert_eq!(WideOutput::local().into_string(), "");
    assert_eq!(WideOutput::com().into_string(), "");
}
