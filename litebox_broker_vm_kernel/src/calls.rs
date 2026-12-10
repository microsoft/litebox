// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Associations served by calls ([`CallAssociation`]): for a kernel that runs
//! no broker thread (e.g., in VTL1, which runs only in its callers' calls), its
//! runner's `BrokerCall`s (see `litebox_common_vm_abi`, Broker), each served at
//! once, on the calling thread, with no control ring and no notifications.
//! The broker's sources (e.g., timers) are polled as its processes poll for
//! events ([`CallAssociation::poll_events`]).
//!
//! Its process starts no children, and holds no request across calls: the
//! broker core answers every request at once (a request that would block
//! fails as it would without blocking).

use crate::memory::UserSharedMemory;
use crate::readiness::KernelReadiness;
use crate::{
    BrokerHandle, Enforcement, EnterError, KernelHostSetup, connect, frame, install_enforcement,
    serving,
};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::convert::Infallible;
use core::sync::atomic::Ordering;
use litebox_broker_core::{
    BrokerError, BrokerProcess, ChildImage, ProcessImage, ProcessKey, ReleasedExit,
};
use litebox_broker_host::{
    BrokerHostAssociation, BrokerHostError, ProcessLauncher, handle_process_operation,
};
use litebox_broker_protocol::message::BrokerHandshakeResponse;
use litebox_broker_protocol::process::{CpuTime, ProcessExitStatus, ProcessStartupData};
use litebox_broker_protocol::wire;
use litebox_common_vm_abi::{Status, WireFrame};
use litebox_platform_vm_kernel::preempt::KernelMutex;
use litebox_platform_vm_kernel::{Instant, PinnedUserPages};

/// A process's association with a broker, served by its calls (see the module
/// docs). Dropping it ends it, as its process's exit does.
pub struct CallAssociation {
    broker: BrokerHandle,
    readiness: Arc<KernelReadiness>,
    enforcement: Arc<Enforcement>,
    stage: KernelMutex<Stage>,
}

enum Stage {
    /// Before the handshake.
    New(UserSharedMemory),
    Serving(Box<Serving>),
    /// The handshake made no association; with the process, if it made one,
    /// to end as the runner exits.
    Unserved(Option<Arc<BrokerProcess>>),
    /// The process exited, its resources released, until its CPU time comes
    /// (see [`CallAssociation::used`]).
    Exiting(Arc<BrokerProcess>, ReleasedExit),
    Ended,
}

struct Serving {
    process: Arc<BrokerProcess>,
    association: BrokerHostAssociation<UserSharedMemory>,
}

impl BrokerHandle {
    /// An association served by its process's calls (see `calls`), its shared
    /// buffers in `shared_memory`.
    pub fn associate_calls(&self, shared_memory: PinnedUserPages) -> CallAssociation {
        CallAssociation {
            broker: self.clone(),
            readiness: Arc::new(KernelReadiness::new()),
            enforcement: Arc::default(),
            stage: KernelMutex::new(Stage::New(UserSharedMemory::new(shared_memory))),
        }
    }
}

impl CallAssociation {
    /// Answers the handshake `request`, as an association's thread would: the
    /// reply. Its process is a root.
    ///
    /// # Errors
    ///
    /// After the first, [`Status::Denied`], as on a malformed request or a
    /// broker shut down. A handshake that fails otherwise replies so.
    pub fn handshake(&self, request: &WireFrame) -> Result<WireFrame, Status> {
        let broker = self.broker.state()?;
        let mut stage = self.stage.lock();
        let Stage::New(shared_memory) = core::mem::replace(&mut *stage, Stage::Unserved(None))
        else {
            return Err(Status::Denied);
        };
        let request = request
            .as_slice()
            .and_then(|request| wire::decode_handshake_request(request).ok())
            .ok_or(Status::InvalidArgument)?;
        let process = match broker.create_root() {
            Ok(process) => process,
            Err(error) => {
                let response = BrokerHandshakeResponse::Error(error.into());
                return frame(&wire::encode_handshake_response(&response));
            }
        };
        install_enforcement(&process, &self.enforcement);
        let mut setup = KernelHostSetup {
            request: Some(request),
            response: None,
        };
        let association = connect(&process, None, shared_memory, &self.readiness, &mut setup);
        let reply = association.and_then(|association| {
            let reply = setup
                .response
                .ok_or(Status::Denied)
                .and_then(|response| frame(&wire::encode_handshake_response(&response)))?;
            Ok((association, reply))
        });
        let reply = match reply {
            Ok((Some(association), reply)) => {
                *stage = Stage::Serving(Box::new(Serving {
                    process,
                    association,
                }));
                Ok(reply)
            }
            Ok((None, reply)) => {
                let _ = process.fail_start(BrokerError::PeerClosed, false, true);
                process.retire(true);
                *stage = Stage::Unserved(Some(process));
                Ok(reply)
            }
            Err(status) => {
                let _ = process.fail_start(BrokerError::PeerClosed, false, true);
                process.retire(true);
                *stage = Stage::Unserved(Some(process));
                Err(status)
            }
        };
        drop(stage);
        broker.publish_deadline(false);
        reply
    }

    /// Serves `request`, a request frame: its response frame.
    ///
    /// # Errors
    ///
    /// Before the handshake, or after a failed one, [`Status::Denied`]; a
    /// malformed request fails the association ([`EnterError::Failed`]).
    pub fn call(&self, request: &WireFrame) -> Result<WireFrame, EnterError> {
        let broker = self.broker.state().map_err(EnterError::Status)?;
        let failure = &self.readiness.failure_coordinator;
        if failure.failed() {
            return Err(EnterError::Failed);
        }
        let stage = self.stage.lock();
        let Stage::Serving(serving) = &*stage else {
            return Err(EnterError::Status(Status::Denied));
        };
        let Some(request) = request
            .as_slice()
            .and_then(|request| wire::decode_request(request).ok())
        else {
            failure.report(format_args!("a malformed request"));
            return Err(EnterError::Failed);
        };
        let mut response = None;
        let executed = serving::serve(&self.readiness, || {
            serving.association.execute_request_with(
                request,
                |process, operation, shared_buffers| {
                    handle_process_operation(
                        &Arc::new(NoChildren),
                        process,
                        operation,
                        shared_buffers,
                    )
                },
                |r| {
                    response = Some(wire::encode_response(r));
                    Ok::<(), Infallible>(())
                },
            )
        });
        drop(stage);
        // A request may have changed the timers' deadlines.
        broker.publish_deadline(false);
        match executed {
            Ok(()) | Err(BrokerHostError::AssociationFailed | BrokerHostError::Channel(_)) => {}
            Err(error) => failure.report(format_args!("request execution: {error:?}")),
        }
        if failure.failed() {
            return Err(EnterError::Failed);
        }
        response
            .ok_or(EnterError::Failed)
            .and_then(|response| frame(&response).map_err(|_| EnterError::Failed))
    }

    /// Polls the devices, and, if one interrupted or their deadline passed,
    /// the broker's sources (see the module docs).
    pub fn poll_events(&self) {
        self.broker.poll_devices();
    }

    pub fn next_timer_deadline(&self) -> Option<Instant> {
        self.broker.next_deadline()
    }

    pub fn has_failed(&self) -> bool {
        self.readiness.failure_coordinator.failed()
    }

    pub fn shutdown_requested(&self) -> bool {
        self.enforcement.shutdown.load(Ordering::SeqCst)
    }

    /// The process's hard `RLIMIT_CPU`, in seconds; `u64::MAX` if none.
    pub fn cpu_time_limit(&self) -> u64 {
        self.enforcement.cpu_time_limit.load(Ordering::Relaxed)
    }

    /// Ends the association, and releases its process's resources, as its
    /// thread would once its process `status` ended. Only the first call
    /// counts.
    pub fn exited(&self, status: ProcessExitStatus) {
        let mut stage = self.stage.lock();
        let process = match core::mem::replace(&mut *stage, Stage::Ended) {
            Stage::Serving(serving) => {
                let Serving {
                    process,
                    association,
                } = *serving;
                association.request_cancellation();
                association.association_ending();
                self.readiness.close();
                drop(association);
                Some(process)
            }
            Stage::Unserved(process) => process,
            Stage::New(_) | Stage::Ended => None,
            exiting @ Stage::Exiting(..) => {
                *stage = exiting;
                return;
            }
        };
        if let Some(process) = process {
            let _ = process.fail_start(BrokerError::PeerClosed, false, false);
            process.retire(true);
            if let Ok(Some(released)) = process.release_exit(status) {
                *stage = Stage::Exiting(process, released);
            }
        }
        drop(stage);
        // Releasing the process's objects may have changed the deadlines.
        if let Ok(broker) = self.broker.state() {
            broker.publish_deadline(false);
        }
    }

    /// Whether the exit waits for the process's CPU time ([`Self::used`]).
    pub fn awaits_usage(&self) -> bool {
        matches!(*self.stage.lock(), Stage::Exiting(..))
    }

    /// Completes the exit with the process's CPU time. Only the first call
    /// counts.
    pub fn used(&self, cpu_time: CpuTime) {
        let mut stage = self.stage.lock();
        let Stage::Exiting(process, released) = core::mem::replace(&mut *stage, Stage::Ended)
        else {
            return;
        };
        drop(stage);
        let _ = process.publish_exit(released, cpu_time);
        if let Ok(broker) = self.broker.state() {
            broker.publish_deadline(false);
        }
    }
}

impl Drop for CallAssociation {
    fn drop(&mut self) {
        self.exited(ProcessExitStatus::Unknown);
        self.used(CpuTime::default());
    }
}

/// A call association's process starts no children.
struct NoChildren;

impl ProcessLauncher for NoChildren {
    type ChildConnection = Infallible;

    fn launch(
        self: Arc<Self>,
        process: Arc<BrokerProcess>,
        _startup: ProcessStartupData,
        _image: Option<ChildImage>,
    ) -> Result<(), BrokerError> {
        // The launcher retires the process, whatever happens.
        let _ = process.fail_start(BrokerError::UnsupportedOperation, false, true);
        process.retire(true);
        Err(BrokerError::UnsupportedOperation)
    }

    fn launch_existing(
        self: Arc<Self>,
        _parent: ProcessKey,
        process: Arc<BrokerProcess>,
        startup: ProcessStartupData,
        _runner_descriptor: Vec<u8>,
        _connection: Option<Infallible>,
    ) -> Result<(), BrokerError> {
        self.launch(process, startup, None)
    }

    fn create_image(&self, _capacity: u64) -> Result<Box<dyn ProcessImage>, BrokerError> {
        Err(BrokerError::UnsupportedOperation)
    }
}
