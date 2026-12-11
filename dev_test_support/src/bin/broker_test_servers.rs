// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Usage: `broker_test_servers ADDRESS PROGRAM FIRST_PORT [PROGRAM FIRST_PORT]...`
//!
//! Serves one run of each PROGRAM (see `dev_test_support::broker_servers`) and prints `ready`.
//! Once standard input ends, exits 0 if every run's servers finished and passed, else 1.

#[cfg(target_os = "linux")]
fn main() {
    use std::io::{Read as _, Write as _};
    use std::time::{Duration, Instant};

    use dev_test_support::broker_servers::{self, Binding};

    const GRACE: Duration = Duration::from_secs(10);

    let usage = || -> ! {
        eprintln!("usage: broker_test_servers ADDRESS PROGRAM FIRST_PORT [PROGRAM FIRST_PORT]...");
        std::process::exit(2);
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((address, programs)) = args.split_first() else {
        usage();
    };
    if programs.is_empty() || programs.len() % 2 != 0 {
        usage();
    }
    let Ok(address) = address.parse() else {
        usage();
    };
    let runs: Vec<(&str, broker_servers::Servers)> = programs
        .chunks(2)
        .map(|program| {
            let Ok(first_port) = program[1].parse() else {
                usage();
            };
            let mut binding = Binding::ports_from(address, first_port);
            let servers = match program[0].as_str() {
                "udp_broker" => broker_servers::udp_broker(&mut binding),
                "tcp_broker" => broker_servers::tcp_broker(&mut binding),
                "tcp_broker_states" => broker_servers::tcp_broker_states(&mut binding),
                _ => usage(),
            };
            (program[0].as_str(), servers)
        })
        .collect();
    let mut stdout = std::io::stdout().lock();
    for (name, servers) in &runs {
        writeln!(stdout, "{name} {}", servers.args().join(" ")).unwrap();
    }
    writeln!(stdout, "ready").unwrap();
    stdout.flush().unwrap();

    std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
    let deadline = Instant::now() + GRACE;
    let mut failed = false;
    for (name, servers) in runs {
        while !servers.finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        if !servers.finished() {
            writeln!(stdout, "FAIL  {name}: its servers did not finish").unwrap();
            failed = true;
            continue;
        }
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| servers.join())).is_ok() {
            writeln!(stdout, "ok    {name}").unwrap();
        } else {
            writeln!(stdout, "FAIL  {name}: a check failed").unwrap();
            failed = true;
        }
    }
    stdout.flush().unwrap();
    std::process::exit(i32::from(failed));
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("broker_test_servers: Linux only");
    std::process::exit(2);
}
