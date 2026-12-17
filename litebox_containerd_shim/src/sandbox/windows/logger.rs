// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Replaces containerd-shim's Windows logger: `File::write` can abort on a pending overlapped write.

use std::io;
use std::os::windows::io::{AsRawHandle as _, OwnedHandle};
use std::str::FromStr as _;
use std::sync::{Arc, Mutex};

use log::{LevelFilter, Log, Metadata, Record};
use time::UtcDateTime;
use windows_sys::Win32::Foundation::ERROR_NO_DATA;
use windows_sys::Win32::System::Pipes::DisconnectNamedPipe;

use super::bridge::owner_only_pipe;
use super::is;
use crate::overlapped::Event;

pub fn init_log(namespace: &str, id: &str, debug: bool) -> io::Result<()> {
    let level = std::env::var("RUST_LOG")
        .ok()
        .and_then(|level| LevelFilter::from_str(&level).ok())
        .unwrap_or(LevelFilter::Info);
    let level = if debug {
        level.max(LevelFilter::Debug)
    } else {
        level
    };
    let log = PipeLog::new(
        &format!(r"\\.\pipe\containerd-shim-{namespace}-{id}-log"),
        level,
    )?;
    log::set_boxed_logger(Box::new(log)).map_err(io::Error::other)?;
    log::set_max_level(level);
    Ok(())
}

struct PipeLog {
    level: LevelFilter,
    pipe: Arc<OwnedHandle>,
    /// Serialize whole lines, including partial writes.
    event: Mutex<Event>,
}

impl PipeLog {
    fn new(name: &str, level: LevelFilter) -> io::Result<Self> {
        let pipe = Arc::new(owner_only_pipe(name)?);
        let event = Mutex::new(Event::new()?);
        std::thread::spawn({
            let pipe = Arc::clone(&pipe);
            move || {
                if let Err(error) = serve(&pipe) {
                    eprintln!("the log's pipe failed: {error}");
                }
            }
        });
        Ok(Self { level, pipe, event })
    }

    /// Waits while a connected client does not read, as a full FIFO does on Linux.
    fn write_all(&self, line: &[u8]) -> io::Result<()> {
        let mut event = self.event.lock().expect("lock poisoned");
        event.write_all(&self.pipe, line)
    }
}

impl Log for PipeLog {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= self.level
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format!(
            "time=\"{}\" level={} msg=\"{}\"\n",
            timestamp(UtcDateTime::now()),
            record.level().as_str().to_lowercase(),
            record.args()
        );
        // With no client, the line is lost.
        let _ = self.write_all(line.as_bytes());
    }

    fn flush(&self) {}
}

fn serve(pipe: &OwnedHandle) -> io::Result<()> {
    let mut event = Event::new()?;
    let mut buffer = [0; 512];
    loop {
        if let Err(error) = event.connect(pipe)
            && !is(&error, ERROR_NO_DATA)
        {
            return Err(error);
        }
        while event.read(pipe, &mut buffer).is_ok() {}
        // SAFETY: `pipe` is open.
        unsafe { DisconnectNamedPipe(pipe.as_raw_handle()) };
    }
}

fn timestamp(time: UtcDateTime) -> String {
    let (hour, minute, second, millis) = time.as_hms_milli();
    format!(
        "{}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z",
        time.date()
    )
}

#[test]
fn timestamps_are_truncated_to_milliseconds() {
    let time = UtcDateTime::from_unix_timestamp_nanos(3_723_004_999_999).unwrap();
    assert_eq!(timestamp(time), "1970-01-01T01:02:03.004Z");
    assert_eq!(
        timestamp(UtcDateTime::UNIX_EPOCH),
        "1970-01-01T00:00:00.000Z"
    );
}
