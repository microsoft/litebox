// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use std::io::{Error, ErrorKind, Result as IoResult};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

pub(crate) fn with_read_deadline<Output>(
    stream: &UnixStream,
    deadline: Instant,
    operation: impl FnOnce(&UnixStream, Instant) -> IoResult<Output>,
) -> IoResult<Output> {
    let previous = stream.read_timeout()?;
    let result = operation(stream, deadline);
    combine_result_with_restore(result, stream.set_read_timeout(previous))
}

pub(crate) fn refresh_read_deadline(stream: &UnixStream, deadline: Instant) -> IoResult<()> {
    stream.set_read_timeout(Some(io_timeout_for_deadline(deadline)?))
}

fn combine_result_with_restore<Output>(
    result: IoResult<Output>,
    restore: IoResult<()>,
) -> IoResult<Output> {
    match (result, restore) {
        (Ok(output), Ok(())) => Ok(output),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(operation), Err(restore)) => Err(Error::new(
            operation.kind(),
            format!("{operation}; additionally failed to restore socket timeout: {restore}"),
        )),
    }
}

fn io_timeout_for_deadline(deadline: Instant) -> IoResult<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|timeout| !timeout.is_zero())
        .ok_or_else(|| {
            Error::new(
                ErrorKind::TimedOut,
                "Unix socket peer sent nothing before the deadline",
            )
        })
}
