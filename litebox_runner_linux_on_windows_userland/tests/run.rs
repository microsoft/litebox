// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

#![cfg(all(target_os = "windows", target_arch = "x86_64"))]

use std::{
    hash::{DefaultHasher, Hash, Hasher},
    path::{Path, PathBuf},
    process::Command,
};

/// python:3.12-slim-bookworm, pinned for reproducible guest files.
const PYTHON_IMAGE: &str = "docker.io/library/python@sha256:34386ef0cb081344d7ec1c103ba398e6e9f64e9ab3a1509accc92a4e24a07258";

/// The runner arguments that set up the environment for [`PYTHON_IMAGE`]'s Python; they go after
/// the broker's own options.
const PYTHON_ENVIRONMENT: [&str; 8] = [
    "--env",
    "LD_LIBRARY_PATH=/usr/local/lib:/lib64:/lib/x86_64-linux-gnu:/usr/lib/x86_64-linux-gnu:/lib",
    "--env",
    "PYTHONHOME=/usr/local",
    "--env",
    "PYTHONDONTWRITEBYTECODE=1",
    "--env",
    "HOME=/",
];

fn checked_output(command: &mut Command) -> String {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("Failed to run {command:?}: {error}"));
    assert!(
        output.status.success(),
        "{command:?} failed with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8(output.stdout).unwrap()
}

fn brokered_runner_command(initial_files: &Path) -> Command {
    let runner = std::env::var_os("NEXTEST_BIN_EXE_litebox_runner_linux_on_windows_userland")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_litebox_runner_linux_on_windows_userland").into());
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(cargo)
        .args([
            "build",
            "-p",
            "litebox_broker_userland",
            "--bin",
            "litebox-broker-userland",
        ])
        .status()
        .expect("failed to build litebox-broker-userland");
    assert!(status.success(), "failed to build litebox-broker-userland");

    let broker = PathBuf::from(&runner).with_file_name("litebox-broker-userland.exe");
    assert!(
        broker.is_file(),
        "broker executable not found at {}",
        broker.display()
    );
    let mut command = Command::new(broker);
    command
        .arg("--fs-initial-files")
        .arg(initial_files)
        .arg("--runner")
        .arg(runner);
    command
}

fn rootfs_fingerprint(root: &Path, args: &[&str]) -> u64 {
    fn hash_input(root: &Path, path: &Path, hasher: &mut DefaultHasher) {
        path.strip_prefix(root).unwrap().hash(hasher);
        if path.is_dir() {
            let mut children: Vec<_> = std::fs::read_dir(path)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            children.sort();
            for child in children {
                hash_input(root, &child, hasher);
            }
        } else {
            std::fs::read(path).unwrap().hash(hasher);
        }
    }

    let mut hasher = DefaultHasher::new();
    "windows-oci-rootfs-v1".hash(&mut hasher);
    args.hash(&mut hasher);
    for input in ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml"] {
        hash_input(root, &root.join(input), &mut hasher);
    }
    for package in [
        "litebox_packager",
        "litebox_syscall_rewriter",
        "litebox_trampoline",
        "litebox_common_windows",
    ] {
        for input in ["Cargo.toml", "src", "build.rs"] {
            let path = root.join(package).join(input);
            if path.exists() {
                hash_input(root, &path, &mut hasher);
            }
        }
    }
    hasher.finish()
}

fn packaged_rootfs(test_directory: &str, image: &str) -> PathBuf {
    let test_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test_directory);
    std::fs::create_dir_all(&test_dir).unwrap();
    let tar_path = test_dir.join("rootfs.tar");
    let fingerprint_path = test_dir.join("rootfs.tar.fingerprint");
    let args = [
        "run",
        "-p",
        "litebox_packager",
        "--",
        "--oci-image",
        image,
        "--target-arch",
        "x86-64",
        "--target-host",
        "windows",
        "--output",
    ];
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let fingerprint = rootfs_fingerprint(root, &args);
    // Tests sharing `test_directory` run in parallel; the lock lets one package the image while
    // the others wait.
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(test_dir.join("rootfs.tar.lock"))
        .unwrap();
    lock.lock().unwrap();
    // Length survives archive restores even when the filesystem rounds mtimes.
    if let Ok(metadata) = std::fs::metadata(&tar_path)
        && metadata.is_file()
        && std::fs::read_to_string(&fingerprint_path).ok()
            == Some(format!("{fingerprint:016x}:{}", metadata.len()))
    {
        println!("Using cached rootfs: {}", tar_path.display());
        return tar_path;
    }

    if fingerprint_path.exists() {
        std::fs::remove_file(&fingerprint_path).unwrap();
    }
    println!("Packaging rootfs: {}", tar_path.display());
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    checked_output(
        Command::new(cargo)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(args)
            .arg(&tar_path),
    );
    std::fs::write(
        fingerprint_path,
        format!(
            "{fingerprint:016x}:{}",
            std::fs::metadata(&tar_path).unwrap().len()
        ),
    )
    .unwrap();
    tar_path
}

#[test]
fn test_runner_with_python() {
    let tar_path = packaged_rootfs("windows_python_rewriter", PYTHON_IMAGE);
    let output = checked_output(
        brokered_runner_command(&tar_path)
            .args(PYTHON_ENVIRONMENT)
            .args([
                "/usr/local/bin/python3",
                "-c",
                "import math; print('Hello, World from litebox!'); assert math.sqrt(81) == 9",
            ]),
    );
    print!("{output}");
    assert!(
        output
            .lines()
            .any(|line| line.trim() == "Hello, World from litebox!"),
        "Unexpected Python output:\n{output}",
    );
}

#[test]
fn test_managed_egress_proxy_with_python() {
    managed_egress_proxy_with_python(&[]);
}

/// Like [`test_managed_egress_proxy_with_python`], but on a broker with `--network host`. The guest
/// shares the host's loopback, so it reaches the proxy there.
#[test]
fn test_managed_egress_proxy_with_python_on_a_host_network_broker() {
    managed_egress_proxy_with_python(&["--network", "host"]);
}

/// Runs Python's `urllib` through the managed egress proxy of a broker started with
/// `broker_args`: a request to an `--allow-host` host reaches a host server, and the proxy answers
/// one to any other host with 403.
fn managed_egress_proxy_with_python(broker_args: &[&str]) {
    use std::io::{BufRead as _, BufReader, Write as _};

    const BODY: &str = "hello from the host";

    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(cargo)
        .args(["build", "-p", "litebox_egress_proxy"])
        .status()
        .expect("failed to build litebox_egress_proxy");
    assert!(status.success(), "failed to build litebox_egress_proxy");

    let server = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = server.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in server.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = BufReader::new(&stream);
            let mut line = String::new();
            while request.read_line(&mut line).is_ok_and(|read| read > 2) {
                line.clear();
            }
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
                BODY.len()
            );
        }
    });

    let tar_path = packaged_rootfs("windows_python_rewriter", PYTHON_IMAGE);
    let script = format!(
        "import urllib.error, urllib.request\n\
         print(urllib.request.urlopen('http://localhost:{port}/', timeout=30).read().decode())\n\
         try: urllib.request.urlopen('http://denied.invalid:{port}/', timeout=30)\n\
         except urllib.error.HTTPError as error: print('denied', error.code)\n"
    );
    let output = checked_output(
        brokered_runner_command(&tar_path)
            .args(broker_args)
            .arg("--allow-host")
            .arg(format!("localhost:{port}"))
            .args(PYTHON_ENVIRONMENT)
            .args(["/usr/local/bin/python3", "-c", &script]),
    );
    print!("{output}");
    let lines: Vec<_> = output.lines().map(str::trim).collect();
    assert!(
        lines.contains(&BODY) && lines.contains(&"denied 403"),
        "Unexpected Python output:\n{output}",
    );
}

#[test]
fn test_node_with_rewriter() {
    let tar_path = packaged_rootfs(
        "windows_node_rewriter",
        // node:22-bookworm-slim, pinned for reproducible guest files.
        "docker.io/library/node@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392",
    );
    let output = checked_output(
        brokered_runner_command(&tar_path)
            .args([
                "--env",
                "LD_LIBRARY_PATH=/lib64:/lib/x86_64-linux-gnu:/usr/lib/x86_64-linux-gnu:/lib",
                "--env",
                "HOME=/",
            ])
            .args([
                "/usr/local/bin/node",
                "-e",
                "require('node:assert').strictEqual(process.arch, 'x64'); const fs = require('node:fs'); const content = 'Hello World!'; console.log(content);",
            ]),
    );
    print!("{output}");
    assert!(
        output.lines().any(|line| line.trim() == "Hello World!"),
        "Unexpected Node output:\n{output}",
    );
}
