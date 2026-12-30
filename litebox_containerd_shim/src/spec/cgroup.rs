// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use std::path::{Component, PathBuf};

use oci_spec::runtime::{LinuxMemory, LinuxResources, Spec};

use super::SANDBOX_MEMORY;
use crate::{Backend, Result, invalid, unsupported};

#[derive(Debug)]
pub enum Target {
    Path(PathBuf),
    Scope { slice: String, unit: String },
}

#[derive(Debug)]
pub struct Cgroup {
    pub target: Target,
    pub files: Vec<(String, String)>,
    pub explicit_swap: bool,
}

pub fn plan(spec: &Spec, backend: Backend, cpu_max: Option<&str>) -> Result<Option<Cgroup>> {
    let Some(linux) = spec.linux() else {
        return Ok(None);
    };
    let Some(path) = linux.cgroups_path() else {
        return Ok(None);
    };
    let target = if let Ok(below) = path.strip_prefix("/") {
        if below.as_os_str().is_empty()
            || below
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(invalid("linux.cgroupsPath must be below / without .."));
        }
        Target::Path(below.to_owned())
    } else if let Some(value) = path
        .to_str()
        .filter(|s| s.contains(':') && !s.contains('/'))
    {
        let bad = || invalid("expected linux.cgroupsPath <slice>.slice:<prefix>:<name>");
        let [slice, prefix, name] = value.split(':').collect::<Vec<_>>()[..] else {
            return Err(bad());
        };
        if slice.strip_suffix(".slice").is_none_or(str::is_empty)
            || prefix.is_empty()
            || name.is_empty()
        {
            return Err(bad());
        }
        Target::Scope {
            slice: slice.to_owned(),
            unit: format!("{prefix}-{name}.scope"),
        }
    } else {
        if !path.as_os_str().is_empty() {
            log::warn!("ignoring relative cgroupsPath {}", path.display());
        }
        return Ok(None);
    };

    let empty = LinuxResources::default();
    let resources = linux.resources().as_ref().unwrap_or(&empty);
    let number = |key| spec.annotations().as_ref()?.get(key)?.parse::<i64>().ok();
    let unified = resources.unified().as_ref();
    let raw = |name: &str| unified?.get(name);
    let mut files = Vec::new();
    let mut file = |name: &str, value: String| {
        if raw(name).is_none() {
            files.push((name.to_owned(), value));
        }
    };
    let limit = |n: i64| {
        if n == -1 {
            "max".to_owned()
        } else {
            n.to_string()
        }
    };

    let memory = resources.memory().as_ref();
    let original = memory.and_then(LinuxMemory::limit).unwrap_or(0);
    let max = number(SANDBOX_MEMORY).unwrap_or(original);
    let explicit_swap = raw("memory.swap.max").is_some();
    if !explicit_swap {
        // The swap allowance is independent of the pod total and `memory.max` overrides.
        let base = if original > 0 { original } else { max };
        match memory.and_then(LinuxMemory::swap).unwrap_or(0) {
            -1 => file("memory.swap.max", "max".into()),
            0 if max == -1 => file("memory.swap.max", "max".into()),
            0 => (),
            total if total < 0 => return Err(invalid("invalid memory.swap limit")),
            total if base == -1 => file("memory.swap.max", total.to_string()),
            _ if base <= 0 => {
                return Err(invalid(
                    "positive memory.swap requires memory.limit (positive or -1)",
                ));
            }
            total if total < base => {
                return Err(invalid("memory.swap must be at least memory.limit"));
            }
            total => {
                let allowance = total - base;
                if max.checked_add(allowance).is_none() {
                    return Err(invalid("pod swap limit overflows"));
                }
                file("memory.swap.max", allowance.to_string());
            }
        }
    }
    if max != 0 {
        file("memory.max", limit(max));
    }
    if let Some(low) = memory
        .and_then(LinuxMemory::reservation)
        .filter(|n| *n != 0)
    {
        file("memory.low", limit(low));
    }

    let cpu = resources.cpu().as_ref();
    let shares = number("io.kubernetes.cri.sandbox-cpu-shares")
        .and_then(|n| u64::try_from(n).ok())
        .or_else(|| cpu?.shares());
    if let Some(shares) = shares.filter(|n| *n > 0)
        && raw("cpu.idle").is_none_or(|v| v.trim() != "1")
    {
        // Preserve the default: 1024 shares map to weight 100.
        let shares = u32::try_from(shares.clamp(2, 262_144)).expect("clamped");
        let log = f64::from(shares).log2();
        let exponent = (log * log + 125.0 * log) / 612.0 - 7.0 / 34.0;
        file("cpu.weight", 10f64.powf(exponent).ceil().to_string());
    }
    if let Some(cpu) = cpu {
        if let Some(idle) = cpu.idle() {
            file("cpu.idle", idle.to_string());
        }
        if let Some(burst) = cpu.burst() {
            file("cpu.max.burst", burst.to_string());
        }
        for (name, set) in [("cpuset.cpus", cpu.cpus()), ("cpuset.mems", cpu.mems())] {
            if let Some(set) = set.as_ref().filter(|s| !s.is_empty()) {
                file(name, set.clone());
            }
        }
    }
    if let Some(pids) = resources.pids() {
        file("pids.max", limit(pids.limit().max(-1)));
    }
    if let Some(value) = cpu_max {
        files.push(("cpu.max".into(), value.to_owned()));
    }
    let mut overrides: Vec<_> = unified.into_iter().flatten().collect();
    overrides.sort_unstable();
    for (key, value) in overrides {
        if key == "cpu.max" {
            continue;
        }
        let valid = !key.contains('/')
            && key.split_once('.').is_some_and(|(controller, name)| {
                !controller.is_empty() && controller != "cgroup" && !name.is_empty()
            });
        if !valid {
            return Err(invalid(format!(
                "linux.resources.unified has the invalid key {key:?}"
            )));
        }
        // These only count among siblings, and the scope has no simple property for them.
        if matches!(target, Target::Scope { .. })
            && (matches!(key.as_str(), "io.bfq.weight" | "io.latency")
                || key == "io.weight" && value.contains(':'))
        {
            return Err(unsupported(format!("{key} {value:?} in a systemd scope")));
        }
        if key == "memory.max" {
            if matches!(backend, Backend::Vm(_)) {
                return Err(unsupported(
                    "use memory.limit instead of unified memory.max so the shim can size the VM",
                ));
            }
            if value.lines().count() > 1 {
                return Err(invalid("expected a single memory.max limit"));
            }
        }
        // An empty cpuset inherits from its parent. A zero-byte write never reaches the kernel.
        let value = if value.is_empty() { "\n" } else { value };
        for line in value.lines() {
            let line = match (key.as_str(), line) {
                ("cpuset.cpus" | "cpuset.mems", "") => "\n",
                (_, "") => return Err(invalid(format!("empty value for {key}"))),
                _ => line,
            };
            files.push((key.clone(), line.to_owned()));
        }
    }
    // Setting idle resets the weight; setting the weight on an idle group fails.
    if files
        .iter()
        .any(|(name, value)| name == "cpu.idle" && value.trim().parse::<u64>() != Ok(0))
        && files
            .iter()
            .any(|(name, _)| matches!(name.as_str(), "cpu.weight" | "cpu.weight.nice"))
    {
        return Err(invalid("CPU weight requires cpu.idle to be unset or 0"));
    }
    // Linux checks the burst against the quota at write time.
    files.sort_by_key(|(name, _)| name == "cpu.max.burst");
    Ok(Some(Cgroup {
        target,
        files,
        explicit_swap,
    }))
}
