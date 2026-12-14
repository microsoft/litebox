// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The environment variables that point a Linux program's HTTP and HTTPS requests at the broker's
//! managed egress proxy.

use alloc::borrow::ToOwned as _;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// The proxy variables, matched whatever their case, removed before the managed proxy's are set.
const PROXY_KEYS: [&str; 5] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "FTP_PROXY",
    "NO_PROXY",
];

/// Changes `environment`, a list of `KEY=VALUE` entries, so that a program that follows the proxy
/// variables sends its HTTP and HTTPS requests through the proxy at `proxy_url`. It removes the
/// proxy variables already there, whatever their case, so that none bypasses the proxy, then sets
/// `HTTP_PROXY` and `HTTPS_PROXY`, in upper and lower case, to `proxy_url`, and `NO_PROXY` to
/// empty.
pub fn apply_broker_proxy_environment(environment: &mut Vec<String>, proxy_url: &str) {
    environment.retain(|entry| {
        let key = entry
            .split_once('=')
            .map_or(entry.as_str(), |(key, _value)| key);
        !PROXY_KEYS
            .iter()
            .any(|proxy| proxy.eq_ignore_ascii_case(key))
    });
    for key in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"] {
        environment.push(format!("{key}={proxy_url}"));
    }
    environment.push("NO_PROXY=".to_owned());
    environment.push("no_proxy=".to_owned());
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn broker_proxy_replaces_proxy_environment() {
        let mut environment = vec![
            "PATH=/bin".to_owned(),
            "HTTPS_PROXY=http://wrong.example:8080".to_owned(),
            "No_Proxy=*".to_owned(),
            "ALL_PROXY=http://wrong.example:8080".to_owned(),
        ];

        apply_broker_proxy_environment(&mut environment, "http://10.0.2.1:49152");

        assert_eq!(
            environment,
            [
                "PATH=/bin",
                "HTTP_PROXY=http://10.0.2.1:49152",
                "http_proxy=http://10.0.2.1:49152",
                "HTTPS_PROXY=http://10.0.2.1:49152",
                "https_proxy=http://10.0.2.1:49152",
                "NO_PROXY=",
                "no_proxy=",
            ]
        );
    }
}
