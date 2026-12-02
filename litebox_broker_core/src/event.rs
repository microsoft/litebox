// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker-owned event object operations.

#[cfg(test)]
use crate::object::ObjectRights;
use crate::object::{ObjectEntry, StatusFlags};
use crate::readiness::{ReadinessRegistration, ReadinessWatchers};
use crate::{BrokerError, BrokerProcess, Result};
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::fs::{FileAccessMode, FileOpenFlags, FileStatusFlags};
use litebox_broker_protocol::readiness::ReadinessFlags;
use spin::Mutex;

pub(crate) const MAX_EVENT_COUNT: u64 = u64::MAX - 1;

#[cfg(test)]
pub(crate) fn create(
    process: &BrokerProcess,
    initial_count: u64,
    flags: FileOpenFlags,
) -> Result<ObjectHandle> {
    create_with_mode(process, initial_count, flags, false)
}

/// Creates a broker-owned event with initial readiness credits and a shared semaphore mode.
///
/// The event starts with the status flags `flags`, which must be within
/// [`FileOpenFlags::STATUS`].
pub fn create_with_mode(
    process: &BrokerProcess,
    initial_count: u64,
    flags: FileOpenFlags,
    semaphore: bool,
) -> Result<ObjectHandle> {
    let status = StatusFlags::new(flags)?;
    if initial_count > MAX_EVENT_COUNT {
        return Err(BrokerError::ResourceExhausted);
    }

    process.create_object_reference(ObjectEntry::Event(EventObject::new(
        initial_count,
        status,
        semaphore,
    )))
}

#[cfg(test)]
pub(crate) fn add(
    process: &BrokerProcess,
    handle: ObjectHandle,
    value: u64,
) -> Result<ReadinessFlags> {
    let object = process.authorized_object(handle, ObjectRights::WRITE)?;
    let mut object = object.write();
    let event = object.as_event_mut()?;
    event.add(value)?;
    Ok(event.readiness())
}

#[cfg(test)]
pub(crate) fn consume(process: &BrokerProcess, handle: ObjectHandle) -> Result<u64> {
    let object = process.authorized_object(handle, ObjectRights::WAIT)?;
    let mut object = object.write();
    object.as_event_mut()?.consume()
}

#[cfg(test)]
impl ObjectEntry {
    fn as_event_mut(&mut self) -> Result<&mut EventObject> {
        match self {
            Self::Event(event) => Ok(event),
            _ => Err(BrokerError::InvalidRights),
        }
    }
}

/// An event counter, whose references share its count, status flags, and semaphore mode.
pub(crate) struct EventObject {
    count: u64,
    status: StatusFlags,
    semaphore: bool,
    /// Registrations of references that other processes can change the
    /// count under.
    watchers: Mutex<ReadinessWatchers>,
}

impl EventObject {
    fn new(count: u64, status: StatusFlags, semaphore: bool) -> Self {
        Self {
            count,
            status,
            semaphore,
            watchers: Mutex::new(ReadinessWatchers::default()),
        }
    }

    pub(crate) fn add(&mut self, value: u64) -> Result<()> {
        if value == u64::MAX {
            return Err(BrokerError::InvalidArgument);
        }
        self.count = self
            .count
            .checked_add(value)
            .filter(|count| *count <= MAX_EVENT_COUNT)
            .ok_or(BrokerError::would_block(self.status.nonblocking()))?;
        if value != 0 {
            let readiness = self.readiness();
            self.watchers.get_mut().publish(readiness);
        }
        Ok(())
    }

    pub(crate) fn consume(&mut self) -> Result<u64> {
        if self.count == 0 {
            return Err(BrokerError::would_block(self.status.nonblocking()));
        }

        let value = if self.semaphore { 1 } else { self.count };
        self.count -= value;
        let readiness = self.readiness();
        self.watchers.get_mut().publish(readiness);
        Ok(value)
    }

    pub(crate) fn readiness(&self) -> ReadinessFlags {
        let mut readiness = ReadinessFlags::default();
        if self.count > 0 {
            readiness = readiness | ReadinessFlags::READ;
        }
        if self.count < MAX_EVENT_COUNT {
            readiness = readiness | ReadinessFlags::WRITE;
        }
        readiness
    }

    /// Publishes this event's later readiness changes through `registration`
    /// until every clone of `registration` drops.
    pub(crate) fn watch(&self, registration: &ReadinessRegistration) -> Result<()> {
        self.watchers.lock().watch(registration)
    }

    /// Returns the event's access mode and status flags.
    pub(crate) fn get_status_flags(&self) -> FileStatusFlags {
        self.status.get(FileAccessMode::ReadWrite)
    }

    /// Changes the status flags in `mask` to their values in `flags`.
    pub(crate) fn set_status_flags(&mut self, mask: FileOpenFlags, flags: FileOpenFlags) {
        self.status.set(mask, flags);
    }
}
