// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The demand observer runs in a runner's demand Wake, not a separate
//! thread: stacks must be allocated outside a kernel thread. Lane zero
//! retains the setup, adoption, shutdown and process-exit responsibilities.

use super::{Association, AssociationThread, EnterError, KernelCallLane, serve, serving};
use crate::memory::{PinnedControlRing, UserSharedMemory};
use alloc::{boxed::Box, sync::Arc, vec::IntoIter};
use litebox_broker_host::BrokerHostAssociation;
use litebox_broker_transport::control_ring::{
    ControlRingDemandStatus, HostControlRingLane, HostLaneDemand,
};
use litebox_common_vm_abi::Status;
use litebox_platform_vm_kernel::{
    kthread::{Kthread, Stack},
    preempt::KernelMutex,
};

pub(super) type PendingLanes = Arc<KernelMutex<Option<FurtherLanes>>>;

pub(super) struct FurtherLanes {
    pub(super) demand: HostLaneDemand<PinnedControlRing>,
    pub(super) lanes: IntoIter<HostControlRingLane<PinnedControlRing>>,
    pub(super) association: Arc<BrokerHostAssociation<UserSharedMemory>>,
}

impl Association {
    /// Only after a successful, nonzero Wake of the demand counter, under
    /// the process claim. The lane demand clamps counts to the layout.
    ///
    /// # Errors
    ///
    /// [`EnterError::Failed`], which ends the process, if the association has
    /// ended; [`Status::NoMemory`] if a lane's stack cannot be allocated. That
    /// lane is then never served: its demand is already consumed.
    ///
    /// # Panics
    ///
    /// In a kernel thread (stacks are allocated outside one), or after broker
    /// shutdown.
    pub fn demand_lanes(&self) -> Result<(), EnterError> {
        loop {
            // A lane's number and endpoints are taken together, so that
            // overlapping calls cannot swap them.
            let (index, lane) = {
                let mut pending = self.pending_lanes.lock();
                let pending = pending.as_mut().ok_or(EnterError::Failed)?;
                match pending
                    .demand
                    .try_next_lane()
                    .map_err(|_| EnterError::Failed)?
                {
                    ControlRingDemandStatus::Satisfied { .. } => return Ok(()),
                    ControlRingDemandStatus::Lane(index) => (
                        index,
                        pending
                            .lanes
                            .next()
                            .expect("one endpoint per demanded lane"),
                    ),
                }
            };
            // Lane zero may close the pending lanes meanwhile. Do not hold their
            // lock over allocation.
            let stack = Stack::allocate().ok_or_else(|| {
                log::warn!("cannot allocate a stack for broker lane {index}");
                EnterError::Status(Status::NoMemory)
            })?;
            let (host, ring) = {
                let mut pending = self.pending_lanes.lock();
                let pending = pending.as_mut().ok_or(EnterError::Failed)?;
                // Join sees this worker before the pending lanes close.
                let ring = self.ring.start_lane(index, self.broker.runtime.clone());
                (pending.association.clone(), ring)
            };
            let words = ring.clone();
            let readiness = self.readiness.clone();
            let launcher = self.launcher.clone();
            let broker = self.broker.state.upgrade().expect("the broker runs");
            let thread = Kthread::new(
                stack,
                Box::new(move || {
                    let lane = KernelCallLane {
                        lane,
                        words,
                        broker: &broker,
                        readiness: &readiness,
                        adoption_response: None,
                        served: false,
                    };
                    serving::serve(&readiness, || {
                        serve(
                            &host,
                            &readiness.failure_coordinator,
                            &launcher,
                            &broker,
                            lane,
                        );
                    });
                }),
            );
            self.broker
                .runtime
                .run_queue()
                .push(AssociationThread { ring, thread });
        }
    }
}
