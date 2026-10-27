// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::{Admission, CallFrameError, Claim, Pool};
use crate::control_ring::{
    ControlRingReadError, ControlRingReadStatus, ControlRingWriteStatus, LocalControlRingLane,
    LocalLaneDemand, WaitableSharedMemory,
};
use litebox_broker_protocol::message::{BrokerRequest, BrokerResponse};
use litebox_broker_protocol::wire::{decode_response, encode_request};

impl<Memory, A> Pool<LocalControlRingLane<Memory>, A>
where
    A: Admission,
    A::Error: From<CallFrameError>,
    Memory: WaitableSharedMemory<Error = A::Error>,
{
    /// Runs one request on the lowest free lane. `fail` must record the
    /// association failure and interrupt its outstanding waits before returning.
    pub fn call(
        &self,
        request: BrokerRequest,
        demand: &LocalLaneDemand<Memory>,
        fail: impl FnOnce(A::Error),
    ) -> Result<BrokerResponse, A::Error> {
        let mut lane = match self.claim(|count| {
            demand.request(count).map_err(CallFrameError::Ring)?;
            demand.wake_host()
        }) {
            Ok(lane) => lane,
            Err(error) => {
                let report = A::copy_error(&error);
                fail(error);
                return Err(report);
            }
        };
        let result = self.call_on_lane(&mut lane, request);
        // A failed call can leave its lane mid-exchange: fail the association
        // before freeing the lane, so no other call uses it.
        if let Err(error) = &result {
            fail(A::copy_error(error));
        }
        result
    }

    fn call_on_lane(
        &self,
        lane: &mut Claim<'_, LocalControlRingLane<Memory>, A>,
        request: BrokerRequest,
    ) -> Result<BrokerResponse, A::Error> {
        let request_id = request.request_id;
        let frame = encode_request(&request);
        let producer = &mut lane.request_producer;
        loop {
            match self.run_if_live(|| {
                producer
                    .try_write(&frame)
                    .map_err(|e| CallFrameError::Ring(e).into())
            })? {
                ControlRingWriteStatus::Written => break,
                ControlRingWriteStatus::Full { wake_count } => {
                    producer.wait_for_capacity(wake_count)?;
                }
            }
        }
        producer.wake_consumer()?;
        let consumer = &mut lane.response_consumer;
        let response = loop {
            match consumer.try_read(decode_response) {
                Ok(ControlRingReadStatus::Message(response)) => break response,
                Ok(ControlRingReadStatus::Empty { wake_count }) => {
                    if let Some(error) = self.current_failure() {
                        return Err(error);
                    }
                    consumer.wait_for_message(wake_count)?;
                }
                Err(ControlRingReadError::Ring(error)) => {
                    return Err(CallFrameError::Ring(error).into());
                }
                Err(ControlRingReadError::Decode(error)) => {
                    return Err(CallFrameError::Wire(error).into());
                }
            }
        };
        if response.request_id != request_id {
            return Err(CallFrameError::UnexpectedResponse.into());
        }
        // Accepting the response with the lane's release excludes failure recording.
        lane.release_if_live(|lane| {
            let consumer = &mut lane.response_consumer;
            consumer.publish_head().map_err(CallFrameError::Ring)?;
            consumer.wake_producer()
        })?;
        Ok(response)
    }
}
