// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A process's broker association (see `litebox_common_vm_abi`, Broker):
//! served by the broker's threads, over the control ring ([`Broker::Ring`]),
//! or, for a broker whose threads never start, by the process's
//! `BrokerCall`s, at once ([`Broker::Calls`]), which has no ring, no
//! notifications, and no children. The rest of the shim asks either the
//! same; the ring's questions have trivial answers for calls.

use alloc::vec::Vec;
use litebox_broker_protocol::process::{CpuTime, ProcessExitStatus};
use litebox_broker_vm_kernel::calls::CallAssociation;
use litebox_broker_vm_kernel::{
    Association, AssociationThread, BrokerHandle, EnterError, PendingRunnerAssociation, Ticket,
    Wait, WaitState,
};
use litebox_common_vm_abi::{Status, WireFrame};
use litebox_platform_vm_kernel::Instant;

pub(crate) enum Broker {
    Ring(Association),
    Calls(CallAssociation),
}

impl Broker {
    /// The ring association, if it is one.
    pub(crate) fn ring(&self) -> Option<&Association> {
        match self {
            Self::Ring(association) => Some(association),
            Self::Calls(_) => None,
        }
    }

    /// The call association, if it is one.
    pub(crate) fn calls(&self) -> Option<&CallAssociation> {
        match self {
            Self::Ring(_) => None,
            Self::Calls(association) => Some(association),
        }
    }

    pub(crate) fn next_timer_deadline(&self) -> Option<Instant> {
        match self {
            Self::Ring(association) => association.next_timer_deadline(),
            Self::Calls(association) => association.next_timer_deadline(),
        }
    }

    pub(crate) fn poll_events(&self) {
        match self {
            Self::Ring(association) => association.poll_events(),
            Self::Calls(association) => association.poll_events(),
        }
    }

    pub(crate) fn has_failed(&self) -> bool {
        match self {
            Self::Ring(association) => association.has_failed(),
            Self::Calls(association) => association.has_failed(),
        }
    }

    pub(crate) fn shutdown_requested(&self) -> bool {
        match self {
            Self::Ring(association) => association.shutdown_requested(),
            Self::Calls(association) => association.shutdown_requested(),
        }
    }

    pub(crate) fn cpu_time_limit(&self) -> u64 {
        match self {
            Self::Ring(association) => association.cpu_time_limit(),
            Self::Calls(association) => association.cpu_time_limit(),
        }
    }

    pub(crate) fn exited(&self, status: ProcessExitStatus) {
        match self {
            Self::Ring(association) => association.exited(status),
            Self::Calls(association) => association.exited(status),
        }
    }

    pub(crate) fn awaits_usage(&self) -> bool {
        match self {
            Self::Ring(association) => association.awaits_usage(),
            Self::Calls(association) => association.awaits_usage(),
        }
    }

    pub(crate) fn used(&self, cpu_time: CpuTime) {
        match self {
            Self::Ring(association) => association.used(cpu_time),
            Self::Calls(association) => association.used(cpu_time),
        }
    }

    // The ring's; calls have no notifications, no ring words, no thread, and
    // no children.

    pub(crate) fn take_published(&self) -> bool {
        self.ring().is_some_and(Association::take_published)
    }

    pub(crate) fn has_notifications(&self) -> bool {
        self.ring().is_some_and(Association::has_notifications)
    }

    pub(crate) fn handshake(&self, request: &WireFrame) -> Result<(), Status> {
        self.ring()
            .ok_or(Status::Denied)
            .and_then(|association| association.handshake(request))
    }

    pub(crate) fn post_handshake(&self) -> Option<AssociationThread> {
        self.ring().and_then(Association::post_handshake)
    }

    pub(crate) fn take_handshake_reply(&self) -> Option<Result<WireFrame, Status>> {
        self.ring().and_then(Association::take_handshake_reply)
    }

    pub(crate) fn has_handshake_reply(&self) -> bool {
        self.ring().is_some_and(Association::has_handshake_reply)
    }

    pub(crate) fn adoption_pending(&self) -> bool {
        self.ring().is_some_and(Association::adoption_pending)
    }

    pub(crate) fn wake(&self, offset: usize, count: u64) -> Result<Option<Ticket>, EnterError> {
        self.ring()
            .ok_or(EnterError::Status(Status::InvalidArgument))
            .and_then(|association| association.wake(offset, count))
    }

    pub(crate) fn wait(
        &self,
        offset: usize,
        expected: u32,
        deadline: Option<Instant>,
    ) -> Result<Wait, EnterError> {
        self.ring()
            .ok_or(EnterError::Status(Status::InvalidArgument))
            .and_then(|association| association.wait(offset, expected, deadline))
    }

    pub(crate) fn poll_wait(&self, wait: &Wait, alone: bool) -> WaitState {
        self.ring().map_or(
            WaitState::Ended(Err(EnterError::Status(Status::InvalidArgument))),
            |association| association.poll_wait(wait, alone),
        )
    }

    pub(crate) fn abandon_wait(&self) {
        if let Some(association) = self.ring() {
            association.abandon_wait();
        }
    }

    pub(crate) fn set_notification_waiter(&self, waiting: bool) {
        if let Some(association) = self.ring() {
            association.set_notification_waiter(waiting);
        }
    }

    pub(crate) fn wake_broker(&self, ticket: Ticket) -> Option<AssociationThread> {
        self.ring()
            .and_then(|association| association.wake_broker(ticket))
    }

    pub(crate) fn handed_off(&self, ticket: Ticket) -> bool {
        self.ring()
            .is_none_or(|association| association.handed_off(ticket))
    }

    pub(crate) fn take_pending_associations(&self) -> Vec<PendingRunnerAssociation> {
        self.ring()
            .map_or_else(Vec::new, Association::take_pending_associations)
    }

    /// The broker, which a ring association's children's associate with.
    pub(crate) fn broker(&self) -> Option<&BrokerHandle> {
        self.ring().map(Association::broker)
    }

    pub(crate) fn is_launched(&self) -> bool {
        self.ring().is_some_and(Association::is_launched)
    }

    pub(crate) fn adopt(&self, launch: PendingRunnerAssociation) {
        match self.ring() {
            Some(association) => association.adopt(launch),
            None => launch.fail(litebox_broker_core::BrokerError::PolicyDenied),
        }
    }

    pub(crate) fn is_idle(&self) -> bool {
        self.ring().is_none_or(Association::is_idle)
    }

    pub(crate) fn owns(&self, thread: &AssociationThread) -> bool {
        self.ring()
            .is_some_and(|association| association.owns(thread))
    }

    pub(crate) fn set_stopped(&self, stopped: bool) {
        if let Some(association) = self.ring() {
            association.set_stopped(stopped);
        }
    }

    pub(crate) fn set_unpolled(&self, unpolled: bool) {
        if let Some(association) = self.ring() {
            association.set_unpolled(unpolled);
        }
    }

    pub(crate) fn is_unpolled(&self) -> bool {
        self.ring().is_some_and(Association::is_unpolled)
    }
}
