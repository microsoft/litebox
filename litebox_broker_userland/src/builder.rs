// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Structured configuration for constructing a userland broker core.
//!
//! [`BrokerCoreBuilder`] selects the platform socket provider, the
//! cross-platform getrandom-backed random provider, the thread-backed timer
//! provider, the platform's host shared memory for keyed shared segments, and,
//! if given, the vsock provider, and applies whatever platform
//! setup a deployment needs before its first association is served (for
//! example, Linux lock-tracing initialization). This is what lets an
//! in-process caller construct the same [`BrokerCore`] the userland broker
//! binary does, from a structured configuration rather than from `CliArgs`.

use std::fmt;
use std::net::Ipv4Addr;
use std::sync::Arc;

use litebox_broker_core::socket::{SocketAddressing, SocketProvider};
use litebox_broker_core::vsock_socket::VsockProvider;
use litebox_broker_core::{BrokerCore, BrokerCoreLimits, BrokerError, PolicyEngine};

use crate::publish::Publishing;
use crate::random::UserlandRandomProvider;
use crate::timer::UserlandTimerProvider;

/// Failure constructing a userland [`BrokerCore`].
///
/// Platform setup, such as creating a socket provider or spawning timer
/// threads, fails with [`std::io::Error`]. A rejected core configuration, such
/// as attempting to construct a second broker core in one process, fails with
/// [`BrokerError`]. Keeping these distinct lets a caller decide whether a
/// failure is retryable platform trouble or a fixed configuration mistake.
#[derive(Debug)]
#[non_exhaustive]
pub enum BrokerBuildError {
    /// Platform-level setup failed.
    Io(std::io::Error),
    /// The broker core rejected the requested configuration.
    Broker(BrokerError),
}

impl fmt::Display for BrokerBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "broker platform setup failed: {error}"),
            Self::Broker(error) => write!(formatter, "broker core rejected: {error}"),
        }
    }
}

impl std::error::Error for BrokerBuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Broker(error) => Some(error),
        }
    }
}

impl From<std::io::Error> for BrokerBuildError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<BrokerError> for BrokerBuildError {
    fn from(error: BrokerError) -> Self {
        Self::Broker(error)
    }
}

/// Structured configuration for building a userland [`BrokerCore`].
///
/// This is the in-process equivalent of the userland broker binary's platform
/// setup: it selects the same platform providers and applies the same
/// process-wide platform initialization, so a caller that hosts a broker core
/// directly gets the same behavior a deployment launched through the binary
/// would.
pub struct BrokerCoreBuilder {
    policy: PolicyEngine,
    limits: BrokerCoreLimits,
    vsock: Option<Arc<dyn VsockProvider>>,
    addressing: SocketAddressing,
    guest_ipv4: Option<Ipv4Addr>,
    publishing: Publishing,
}

impl BrokerCoreBuilder {
    /// Creates a builder with the given policy and default authority-state
    /// limits.
    #[must_use]
    pub fn new(policy: PolicyEngine) -> Self {
        Self {
            policy,
            limits: BrokerCoreLimits::DEFAULT,
            vsock: None,
            addressing: SocketAddressing::Isolated,
            guest_ipv4: None,
            publishing: Publishing::default(),
        }
    }

    /// Publishes guest ports on host ports as `publishing` says.
    #[must_use]
    pub fn with_publishing(mut self, publishing: Publishing) -> Self {
        self.publishing = publishing;
        self
    }

    /// Sets how guest sockets are addressed, as
    /// [`UserlandSocketProvider::with_addressing`](crate::socket::UserlandSocketProvider::with_addressing)
    /// describes.
    #[must_use]
    pub fn with_addressing(mut self, addressing: SocketAddressing) -> Self {
        self.addressing = addressing;
        self
    }

    /// Overrides the isolated network's guest IP. Host addressing has no separate guest IP.
    #[must_use]
    pub fn with_guest_ipv4(mut self, ip: Ipv4Addr) -> Self {
        self.guest_ipv4 = Some(ip);
        self
    }

    /// Overrides the default authority-state limits.
    #[must_use]
    pub const fn with_limits(mut self, limits: BrokerCoreLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Backs the guest's vsock sockets with `provider` (e.g., a hybrid-vsock
    /// bridge's). The policy must also allow them
    /// ([`PolicyEngine::with_vsock_policy`]).
    #[must_use]
    pub fn with_vsock_provider(mut self, provider: Arc<dyn VsockProvider>) -> Self {
        self.vsock = Some(provider);
        self
    }

    /// Applies platform setup and constructs the [`BrokerCore`].
    ///
    /// A broker process may construct only one broker core for its process
    /// lifetime; see [`BrokerCore::new`].
    pub fn build(self) -> Result<Arc<BrokerCore>, BrokerBuildError> {
        #[cfg(all(target_os = "linux", feature = "lock_tracing"))]
        {
            static LOCK_TRACING_PLATFORM:
                litebox_broker_platform_linux_userland::LinuxTimeProvider =
                litebox_broker_platform_linux_userland::LinuxTimeProvider;
            litebox_platform::sync::init_lock_tracing(&LOCK_TRACING_PLATFORM);
        }

        let socket_provider = platform_socket_provider(
            &self.limits,
            self.addressing,
            self.guest_ipv4,
            self.publishing,
        )?;
        Ok(BrokerCore::new(
            self.policy,
            self.limits,
            socket_provider,
            self.vsock,
            Arc::new(UserlandRandomProvider),
            Arc::new(UserlandTimerProvider::new()?),
            crate::shared_objects::host_memory_provider(),
        )?)
    }
}

#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
fn platform_socket_provider(
    limits: &BrokerCoreLimits,
    addressing: SocketAddressing,
    guest_ipv4: Option<Ipv4Addr>,
    publishing: Publishing,
) -> Result<Arc<dyn SocketProvider>, BrokerBuildError> {
    let provider = crate::socket::UserlandSocketProvider::configured(
        limits.max_sockets,
        limits.max_sockets_per_process,
        addressing,
        guest_ipv4,
        publishing,
    )?;
    Ok(Arc::new(provider))
}

#[cfg(not(any(target_os = "linux", all(windows, target_arch = "x86_64"))))]
fn platform_socket_provider(
    _limits: &BrokerCoreLimits,
    addressing: SocketAddressing,
    guest_ipv4: Option<Ipv4Addr>,
    _publishing: Publishing,
) -> Result<Arc<dyn SocketProvider>, BrokerBuildError> {
    if addressing == SocketAddressing::Host || guest_ipv4.is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "this host does not support custom socket addressing",
        )
        .into());
    }
    Ok(Arc::new(
        litebox_broker_core::socket::UnsupportedSocketProvider,
    ))
}
