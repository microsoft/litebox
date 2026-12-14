// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A broker that runs in the same image as LiteBox, for single-image platforms
//! without a host, such as a unikernel or a zero-knowledge virtual machine.
//!
//! [`InProcessBrokerBuilder`] builds broker-core with a read-only tar root file
//! system at `/` and devices at `/dev`, whose standard streams and randomness
//! the embedder provides. [`InProcessBroker::create_root_process`] then
//! connects a [`LiteBox`] to a new root process through a direct-call channel:
//! each broker request executes on the calling thread, and readiness
//! notifications are dispatched synchronously, so the embedder needs no
//! threads, asynchronous timers, or blocking waits for the broker to make
//! progress.
//!
//! Transfers go through the protocol's shared-buffer pool, but its memory, an
//! [`OnDemandSharedMemory`], allocates each 64 KiB slot only when it is first
//! written or mapped. Since transfers lease the lowest free slots, a process
//! that makes one transfer at a time holds only as many slots as its largest
//! transfer needs, rather than the whole pool.

#![no_std]

extern crate alloc;

use alloc::borrow::Cow;
use alloc::sync::Arc;
use core::convert::Infallible;

use litebox::LiteBox;
use litebox::thread::Thread;
use litebox_broker_core::{
    BrokerCore, BrokerCoreLimits, BrokerError, CallerCredential, DeploymentSetting, PolicyEngine,
    fs::{
        FileService,
        composer::{BuildError, Composer},
        devices::Devices,
        resolver::Resolver,
        tar_ro::TarRo,
    },
    job::Job,
    pid_namespace::PidNamespace,
    random::RandomProvider,
    socket::UnsupportedSocketProvider,
    stdio::StdioProvider,
    timer::{TimerProvider, UnsupportedTimerProvider},
};
use litebox_broker_host::{BrokerHostError, in_process::InProcessBrokerSetup};
use litebox_broker_local::{BrokerLocal, BrokerLocalError};
use litebox_broker_protocol::{ProcessId, process::HostNames};
use litebox_broker_transport::shared_memory::OnDemandSharedMemory;
use litebox_platform::time::TimeProvider;
use thiserror::Error;

/// Errors building an in-process broker or connecting a process to it.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum InProcessBrokerError {
    /// The file system's mounts are invalid.
    #[error("broker file system is invalid: {0}")]
    FileSystem(#[source] BuildError),
    /// Broker-core refused the operation, for example because a broker core
    /// was already created.
    #[error("broker failed: {0}")]
    Broker(#[from] BrokerError),
    /// Connecting LiteBox to the root process failed.
    #[error("broker association failed: {0}")]
    Association(#[source] BrokerLocalError<BrokerHostError<Infallible>>),
}

/// Builder for an [`InProcessBroker`].
///
/// The broker serves the tar archive `rootfs` read-only at `/`, and devices at
/// `/dev`. It has no host network: its socket provider supports no sockets, so
/// creating a network socket fails, while Unix sockets, which the broker
/// implements itself, remain available as the policy allows. It has no
/// segment memory provider, so creating a keyed shared segment fails. Unless a
/// timer provider is given, timers are unsupported too.
pub struct InProcessBrokerBuilder {
    policy: PolicyEngine,
    deployment: DeploymentSetting,
    limits: BrokerCoreLimits,
    rootfs: &'static [u8],
    stdio: Arc<dyn StdioProvider>,
    random: Arc<dyn RandomProvider>,
    timer: Arc<dyn TimerProvider>,
    host_names: HostNames,
}

impl InProcessBrokerBuilder {
    /// Creates a builder for a broker that serves the tar archive `rootfs` at
    /// `/`, standard streams from `stdio` at `/dev/stdin`, `/dev/stdout` and
    /// `/dev/stderr`, and randomness from `random`, both at `/dev/urandom` and
    /// to the broker itself.
    ///
    /// Root processes authenticate as
    /// [`CallerCredential::HostGuaranteed`], since the embedder binds them by
    /// construction, so `policy` must grant them rights with
    /// [`PolicyEngine::with_host_guaranteed_rights`], such as
    /// `PolicyEngine::with_host_guaranteed_rights(ObjectRights::all())` for
    /// every right.
    ///
    /// `deployment` sets the authority root processes start with and how the
    /// file system maps the archive's numeric owners and groups to principals.
    #[must_use]
    pub fn new(
        policy: PolicyEngine,
        deployment: DeploymentSetting,
        rootfs: &'static [u8],
        stdio: Arc<dyn StdioProvider>,
        random: Arc<dyn RandomProvider>,
    ) -> Self {
        Self {
            policy,
            deployment,
            limits: BrokerCoreLimits::DEFAULT,
            rootfs,
            stdio,
            random,
            timer: Arc::new(UnsupportedTimerProvider),
            host_names: litebox_broker_host::default_host_names(),
        }
    }

    /// Overrides the default broker-core limits.
    #[must_use]
    pub fn with_limits(mut self, limits: BrokerCoreLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Provides broker timers, which are unsupported by default.
    #[must_use]
    pub fn with_timer_provider(mut self, timer: Arc<dyn TimerProvider>) -> Self {
        self.timer = timer;
        self
    }

    /// Overrides the host names root processes start with, by default those
    /// of [`litebox_broker_host::default_host_names`].
    #[must_use]
    pub fn with_host_names(mut self, host_names: HostNames) -> Self {
        self.host_names = host_names;
        self
    }

    /// Builds the broker, whose processes run on `platform`.
    ///
    /// Fails with [`BrokerError::BrokerCoreAlreadyExists`] if a broker core
    /// was already created, since a program has at most one.
    ///
    /// # Panics
    ///
    /// Panics if the root file system archive is malformed (see
    /// [`TarRo::new`]).
    pub fn build<Platform>(
        self,
        platform: &'static Platform,
    ) -> Result<InProcessBroker<Platform>, InProcessBrokerError>
    where
        Platform: litebox::sync::RawSyncPrimitivesProvider + TimeProvider,
    {
        let Self {
            policy,
            deployment,
            limits,
            rootfs,
            stdio,
            random,
            timer,
            host_names,
        } = self;
        let devices_random = Arc::clone(&random);
        let composer = Composer::<Platform>::builder(deployment.file_service)
            .mount("/", |allocator| {
                TarRo::new(Cow::Borrowed(rootfs), allocator)
            })
            .mount("/dev", |allocator| {
                Devices::new(allocator, stdio, devices_random)
            })
            .build()
            .map_err(InProcessBrokerError::FileSystem)?;
        let fs: Arc<dyn FileService> = Arc::new(Resolver::<Platform, _>::new(composer));
        let core = BrokerCore::new(
            policy,
            deployment,
            limits,
            Arc::new(UnsupportedSocketProvider),
            None,
            random,
            timer,
            None,
        )?;
        let pid_namespace = Arc::new(PidNamespace::new(&core)?);
        Ok(InProcessBroker {
            platform,
            core,
            pid_namespace,
            fs,
            job: Job::new(None),
            host_names,
        })
    }
}

/// A broker running in the same image as the LiteBox processes it serves.
pub struct InProcessBroker<Platform: 'static> {
    platform: &'static Platform,
    core: Arc<BrokerCore>,
    pid_namespace: Arc<PidNamespace>,
    fs: Arc<dyn FileService>,
    job: Arc<Job>,
    host_names: HostNames,
}

impl<Platform> InProcessBroker<Platform>
where
    Platform: litebox::sync::RawSyncPrimitivesProvider + TimeProvider,
{
    /// Creates a root process without a controlling terminal, and returns a
    /// [`LiteBox`] connected to it, with its process ID and initial thread.
    ///
    /// The process starts in the root PID namespace, with the root file system
    /// and the configured host names. Requests execute on the calling thread
    /// and readiness is dispatched to the LiteBox synchronously.
    pub fn create_root_process(
        &self,
    ) -> Result<(LiteBox<Platform>, ProcessId, Thread), InProcessBrokerError> {
        let process = self.core.create_process(
            CallerCredential::HostGuaranteed,
            &self.pid_namespace,
            &self.fs,
            &self.job,
            self.host_names.clone(),
            None,
        )?;
        let setup = InProcessBrokerSetup::with_shared_memory(
            process,
            Arc::new(OnDemandSharedMemory::new()),
        );
        let readiness = setup.readiness_sink();
        let (local, _startup, ()) = BrokerLocal::negotiate(setup, |setup| {
            let memory = setup.shared_memory();
            Ok((setup.activate()?, memory, ()))
        })
        .map_err(InProcessBrokerError::Association)?;
        let (litebox, process_id, thread) =
            LiteBox::new_process_with_broker_local(self.platform, local);
        readiness.attach(litebox.broker_notification_dispatcher());
        Ok((litebox, process_id, thread))
    }
}
