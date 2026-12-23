// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::fs::{Mode, OFlags, openat};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};

use super::{STOP_TIMEOUT, StateDir, vm};
use crate::spec::Plan;
use crate::{Result, internal};

const ROOT: &str = "/sys/fs/cgroup";

pub(super) fn check() -> io::Result<()> {
    if !rustix::fs::statfs(ROOT).is_ok_and(|fs| fs.f_type == libc::CGROUP2_SUPER_MAGIC) {
        return Err(io::Error::other(format!(
            "linux.cgroupsPath needs cgroup v2 mounted at {ROOT}"
        )));
    }
    Ok(())
}

pub(super) fn create(state: &StateDir, plan: &Plan, ram: Option<u64>) -> Result<Option<File>> {
    let Some(config) = &plan.cgroup else {
        return Ok(None);
    };
    let files = &config.files;
    let path = &config.path;
    let dir = Path::new(ROOT).join(path);
    let parent = dir.parent().expect("a cgroup leaf");
    let failed = |err| internal(format!("cannot create cgroup {}: {err}", dir.display()));
    fs::create_dir_all(parent).map_err(failed)?;
    fs::create_dir(&dir).map_err(failed)?;

    // A crash before publication can leave an empty leaf, not tasks.
    let daemon = state.daemon_dir();
    let temporary = daemon.join("cgroup.new");
    dir.metadata()
        .and_then(|meta| fs::write(&temporary, serde_json::to_vec(&(path, meta.ino()))?))
        .and_then(|()| fs::rename(&temporary, daemon.join("cgroup")))
        .map_err(|err| {
            let _ = fs::remove_dir(&dir);
            let _ = fs::remove_file(temporary);
            failed(err)
        })?;

    let controllers: HashSet<_> = files
        .iter()
        .filter_map(|(name, _)| name.split('.').next())
        .collect();
    let mut ancestor = PathBuf::from(ROOT);
    for name in path {
        // Another Create may have made this parent without enabling our controllers.
        if !controllers.is_empty()
            && let Ok(available) = fs::read_to_string(ancestor.join("cgroup.controllers"))
        {
            let needed: Vec<_> = available
                .split_whitespace()
                .filter(|c| controllers.contains(c))
                .map(|c| format!("+{c}"))
                .collect();
            if !needed.is_empty() {
                // One atomic write: don't turn a populated parent threaded if it also needs memory.
                let _ = fs::write(ancestor.join("cgroup.subtree_control"), needed.join(" "));
            }
        }
        ancestor.push(name);
        let kind = ancestor.join("cgroup.type");
        if fs::read_to_string(&kind).map_err(failed)?.trim() == "domain invalid" {
            if controllers
                .iter()
                .any(|&c| !matches!(c, "cpu" | "pids" | "cpuset" | "perf_event"))
            {
                return Err(internal(format!(
                    "{} needs a domain cgroup",
                    ancestor.display()
                )));
            }
            fs::write(kind, "threaded").map_err(failed)?;
        }
    }
    let vm_max = ram.map(|mib| ((mib + vm::VMM_OVERHEAD_MIB) << 20).to_string());
    for (name, value) in files {
        let value = if name == "memory.max" && plan.resources.memory.is_some() {
            vm_max.as_ref().unwrap_or(value)
        } else {
            value
        };
        let result = OpenOptions::new()
            .write(true)
            .open(dir.join(name))
            .and_then(|mut fd| fd.write_all(value.as_bytes()));
        if let Err(err) = result {
            if err.kind() == io::ErrorKind::NotFound {
                // Swap accounting is optional unless explicitly requested through unified.
                if name == "memory.swap.max"
                    && !config.explicit_swap
                    && matches!(value.as_str(), "max" | "0")
                {
                    continue;
                }
                let controller = name.split('.').next().expect("a controller");
                return Err(internal(format!(
                    "{name} unavailable: check kernel support and delegation of \
                    {controller} in {}/cgroup.subtree_control",
                    parent.display()
                )));
            }
            return Err(internal(format!(
                "cannot set {name} in {}: {err}",
                dir.display()
            )));
        }
    }
    OpenOptions::new()
        .write(true)
        .open(dir.join("cgroup.procs"))
        .map(Some)
        .map_err(failed)
}

impl StateDir {
    pub(crate) fn cleanup_cgroup(&self) -> io::Result<()> {
        self.private_roots()?;
        let record = self.daemon_dir().join("cgroup");
        let bytes = match fs::read(&record) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            other => other?,
        };
        check()?;
        let (path, ino): (PathBuf, u64) = serde_json::from_slice(&bytes)?;
        if path.as_os_str().is_empty()
            || path
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        destroy(&Path::new(ROOT).join(path), ino)?;
        fs::remove_file(record)
    }
}

// A stale Delete must not kill a successor's processes.
fn destroy(dir: &Path, ino: u64) -> io::Result<()> {
    let handle = match File::open(dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    if handle.metadata()?.ino() != ino {
        return Ok(());
    }
    let open = |name: &str, flags| {
        openat(&handle, name, flags | OFlags::CLOEXEC, Mode::empty()).map(File::from)
    };
    let events = open("cgroup.events", OFlags::RDONLY)?;
    let fallback =
        match open("cgroup.kill", OFlags::WRONLY).and_then(|fd| rustix::io::write(fd, b"1")) {
            Ok(_) => false,
            Err(Errno::NOENT | Errno::OPNOTSUPP) => true,
            Err(err) => return Err(err.into()),
        };
    let deadline = Instant::now() + STOP_TIMEOUT;
    let mut content = [0; 256];
    loop {
        // Reading the polled descriptor acknowledges all changes before the read.
        let read = events.read_at(&mut content, 0)?;
        if content[..read]
            .split(|byte| *byte == b'\n')
            .any(|line| line == b"populated 0")
        {
            break;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "processes are left in it",
            ));
        }
        let mut pinned = Vec::new();
        if fallback {
            // Threaded leaves support neither cgroup.kill nor reading cgroup.procs.
            let members = || -> io::Result<HashSet<Pid>> {
                std::io::read_to_string(open("cgroup.threads", OFlags::RDONLY)?)?
                    .lines()
                    .map(|line| {
                        line.parse()
                            .ok()
                            .and_then(Pid::from_raw)
                            .ok_or_else(|| io::ErrorKind::InvalidData.into())
                    })
                    .collect()
            };
            let snapshot = members()?;
            for &tid in &snapshot {
                let mut fd = pidfd_open(tid, PidfdFlags::from_bits_retain(libc::PIDFD_THREAD));
                // Whole processes join, so process leaders suffice without thread pidfds.
                if matches!(fd, Err(Errno::INVAL)) {
                    fd = pidfd_open(tid, PidfdFlags::empty());
                }
                match fd {
                    Ok(fd) => pinned.push((tid, fd)),
                    Err(Errno::SRCH | Errno::NOENT | Errno::INVAL) => (),
                    Err(err) => return Err(err.into()),
                }
            }
            // A TID may have been reused between enumeration and pidfd_open.
            let current = members()?;
            for (tid, fd) in &pinned {
                if current.contains(tid)
                    && let Err(err) = pidfd_send_signal(fd, Signal::KILL)
                    && err != Errno::SRCH
                {
                    return Err(err.into());
                }
            }
            if !current.is_subset(&snapshot) {
                continue;
            }
        }
        // A fork can keep `populated` set across the parent's exit. Rescan on that exit too.
        let mut fds = vec![PollFd::new(&events, PollFlags::PRI)];
        fds.extend(pinned.iter().map(|(_, fd)| PollFd::new(fd, PollFlags::IN)));
        let left = Timespec::try_from(deadline.saturating_duration_since(Instant::now())).ok();
        match rustix::event::poll(&mut fds, left.as_ref()) {
            Ok(_) | Err(Errno::INTR) => (),
            Err(err) => return Err(err.into()),
        }
    }
    match dir.metadata() {
        Ok(meta) if meta.ino() == ino => fs::remove_dir(dir),
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

#[test]
fn stale_cleanup_leaves_a_successor_alone() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("leaf");
    fs::create_dir(&dir).unwrap();
    let ino = dir.metadata().unwrap().ino();
    fs::rename(&dir, root.path().join("old")).unwrap();
    fs::create_dir(&dir).unwrap();
    destroy(&dir, ino).unwrap();
    assert!(dir.exists());
}
