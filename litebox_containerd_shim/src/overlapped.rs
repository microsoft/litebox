// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Blocking operations on Windows overlapped handles. Even after cancellation the system may
//! still use the buffer and `OVERLAPPED`, so every started operation is waited for here.

use std::io;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, OVERLAPPED, OVERLAPPED_0, OVERLAPPED_0_0,
};
use windows_sys::Win32::System::Pipes::ConnectNamedPipe;
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

/// A manual-reset event for one operation at a time. A duplex pipe uses one per direction.
pub(crate) struct Event(OwnedHandle);

enum Operation<'a> {
    Connect,
    TryConnect,
    Read(&'a mut [u8]),
    Write(&'a [u8], WriteMode<'a>),
}

#[derive(Clone, Copy)]
enum WriteMode<'a> {
    Pipe,
    Append {
        deleted: &'a AtomicBool,
        poll_ms: u32,
    },
}

impl Event {
    pub(crate) fn new() -> io::Result<Self> {
        // SAFETY: unnamed, initially unsignalled, with default security attributes.
        let handle = unsafe { CreateEventW(null(), 1, 0, null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateEventW returned a new handle owned by the caller.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }

    pub(crate) fn connect(&mut self, pipe: &OwnedHandle) -> io::Result<()> {
        self.run(pipe, Operation::Connect).map(drop)
    }

    /// Only accept an already-open client. Cancel and drain a pending connection.
    pub(crate) fn try_connect(&mut self, pipe: &OwnedHandle) -> io::Result<()> {
        self.run(pipe, Operation::TryConnect).map(drop)
    }

    pub(crate) fn read(&mut self, pipe: &OwnedHandle, buffer: &mut [u8]) -> io::Result<usize> {
        self.run(pipe, Operation::Read(buffer))
    }

    pub(crate) fn write_all(&mut self, pipe: &OwnedHandle, data: &[u8]) -> io::Result<()> {
        self.write_all_with(pipe, data, WriteMode::Pipe)
    }

    /// Append to a file or write to a pipe, cancelling a pending write only on deletion.
    pub(crate) fn append_all(
        &mut self,
        file: &OwnedHandle,
        data: &[u8],
        deleted: &AtomicBool,
        poll: Duration,
    ) -> io::Result<()> {
        let poll_ms = u32::try_from(poll.as_millis()).expect("the poll fits in a u32");
        self.write_all_with(file, data, WriteMode::Append { deleted, poll_ms })
    }

    fn write_all_with(
        &mut self,
        file: &OwnedHandle,
        mut data: &[u8],
        mode: WriteMode<'_>,
    ) -> io::Result<()> {
        while !data.is_empty() {
            match self.run(file, Operation::Write(data, mode))? {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                written => data = &data[written..],
            }
        }
        Ok(())
    }

    fn run(&mut self, file: &OwnedHandle, mut operation: Operation<'_>) -> io::Result<usize> {
        let handle = file.as_raw_handle();
        let event = self.0.as_raw_handle();
        let mut state = OVERLAPPED {
            hEvent: event,
            ..OVERLAPPED::default()
        };
        if matches!(operation, Operation::Write(_, WriteMode::Append { .. })) {
            // An appending write's offset; a pipe ignores it.
            state.Anonymous = OVERLAPPED_0 {
                Anonymous: OVERLAPPED_0_0 {
                    Offset: u32::MAX,
                    OffsetHigh: u32::MAX,
                },
            };
        }
        let overlapped = &raw mut state;
        let connecting = matches!(operation, Operation::Connect | Operation::TryConnect);
        // SAFETY: the handles stay open, lengths fit the borrowed buffers, and neither the
        // buffers nor `state` move or go out of scope until the operation has finished below.
        let started = unsafe {
            match &mut operation {
                Operation::Connect | Operation::TryConnect => ConnectNamedPipe(handle, overlapped),
                Operation::Read(buffer) => ReadFile(
                    handle,
                    buffer.as_mut_ptr(),
                    u32::try_from(buffer.len()).unwrap_or(u32::MAX),
                    null_mut(),
                    overlapped,
                ),
                Operation::Write(data, _) => WriteFile(
                    handle,
                    data.as_ptr(),
                    u32::try_from(data.len()).unwrap_or(u32::MAX),
                    null_mut(),
                    overlapped,
                ),
            }
        };
        if started == 0 {
            let error = io::Error::last_os_error();
            if connecting && error.raw_os_error() == i32::try_from(ERROR_PIPE_CONNECTED).ok() {
                return Ok(0);
            }
            if error.raw_os_error() != i32::try_from(ERROR_IO_PENDING).ok() {
                return Err(error);
            }
            let cancel = match operation {
                Operation::Connect | Operation::Read(_) | Operation::Write(_, WriteMode::Pipe) => {
                    false
                }
                Operation::TryConnect => true,
                Operation::Write(_, WriteMode::Append { deleted, poll_ms }) => loop {
                    // SAFETY: this operation has exclusive use of the open event.
                    match unsafe { WaitForSingleObject(event, poll_ms) } {
                        WAIT_OBJECT_0 => break false,
                        WAIT_TIMEOUT if !deleted.load(Ordering::SeqCst) => {}
                        _ => break true,
                    }
                },
            };
            if cancel {
                // SAFETY: this targets only our pending operation. Still wait if it raced completion.
                unsafe { CancelIoEx(handle, overlapped) };
            }
        } else if connecting {
            return Ok(0);
        }
        let mut moved = 0;
        // SAFETY: the operation started on `handle` with this exact `OVERLAPPED`. Wait for it
        // before releasing the buffer and reusing the event, even if cancellation failed.
        let finished = unsafe { GetOverlappedResult(handle, overlapped, &raw mut moved, 1) };
        if matches!(operation, Operation::TryConnect) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if finished == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(moved as usize)
    }
}
