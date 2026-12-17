// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Overlapped output lets deletion cancel a write that containerd has not read.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsRawHandle as _, OwnedHandle};
use std::path::Path;
use std::ptr::null_mut;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, SECURITY_IDENTIFICATION};
use windows_sys::Win32::System::Pipes::PeekNamedPipe;

use super::{INPUT_POLL, WRITE_POLL};
use crate::overlapped::Event;
use crate::{Result, unsupported};

/// go-winio reserves the first instance; containerd's asynchronous `Accept` opens the next.
const PIPE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// As go-winio's own dialer.
const PIPE_BUSY_POLL: Duration = Duration::from_millis(10);

/// Unlike a Unix FIFO, stdin also gets EOF when containerd closes its end.
pub fn open_fifo(path: &Path, input: bool) -> io::Result<File> {
    let mut options = options(input);
    options.read(input).write(!input);
    let deadline = Instant::now() + PIPE_BUSY_TIMEOUT;
    loop {
        match options.open(path) {
            Err(error)
                if error.raw_os_error() == i32::try_from(ERROR_PIPE_BUSY).ok()
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(PIPE_BUSY_POLL);
            }
            opened => return opened,
        }
    }
}

pub fn open_file(path: &Path) -> io::Result<File> {
    options(false).append(true).create(true).open(path)
}

pub fn create_dirs(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)
}

/// No pipe server can impersonate the shim; an output is open for [`Output::new`].
fn options(input: bool) -> OpenOptions {
    let mut options = OpenOptions::new();
    options.security_qos_flags(SECURITY_IDENTIFICATION);
    if !input {
        options.custom_flags(FILE_FLAG_OVERLAPPED);
    }
    options
}

/// Not a [`File`]: std aborts the process when a synchronous write on an overlapped handle pends.
pub struct Output {
    handle: OwnedHandle,
    event: Event,
}

impl Output {
    /// `file` must be open for overlapped I/O.
    pub fn new(file: File) -> io::Result<Self> {
        Ok(Self {
            handle: file.into(),
            event: Event::new()?,
        })
    }

    /// A pending write is cancelled on deletion, not on a deadline.
    pub fn write_all(&mut self, data: &[u8], deleted: &AtomicBool) -> io::Result<()> {
        self.event
            .append_all(&self.handle, data, deleted, WRITE_POLL)
    }
}

pub fn pending(pipe: &File) -> usize {
    peek(pipe).unwrap_or(0)
}

/// Peek before reading so blocked stdin can still observe `CloseIO`.
pub fn wait_readable(pipe: &File) -> bool {
    if peek(pipe).is_ok_and(|available| available == 0) {
        std::thread::sleep(INPUT_POLL);
        return false;
    }
    true
}

fn peek(pipe: &File) -> io::Result<usize> {
    let mut available = 0;
    // SAFETY: the handle is open for as long as `pipe` is borrowed; with no buffer, only
    // `available` is written, which outlives the call.
    let peeked = unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &raw mut available,
            null_mut(),
        )
    };
    if peeked == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(usize::try_from(available).unwrap_or(usize::MAX))
}

/// Not supported on Windows yet.
pub enum Logger {}

impl Logger {
    pub fn spawn(uri: &str, _id: &str, _namespace: &str) -> Result<(Self, Output, Output)> {
        Err(unsupported(format!(
            "the I/O URI {uri:?}: logging programs are not supported on Windows"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successive_writes_append_to_an_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("output");
        std::fs::write(&path, b"first").unwrap();
        let mut output = Output::new(open_file(&path).unwrap()).unwrap();
        let deleted = AtomicBool::new(false);
        output.write_all(b" second", &deleted).unwrap();
        output.write_all(b" third", &deleted).unwrap();
        drop(output);
        assert_eq!(std::fs::read(path).unwrap(), b"first second third");
    }
}
