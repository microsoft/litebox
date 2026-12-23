// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_broker_core::CallerCredential;
use litebox_broker_protocol::fs::FileOpenFlags;
use litebox_broker_protocol::message::{BrokerOperation, BrokerResult};
use litebox_broker_protocol::shared_buffer::SharedBufferSlotIndex;
use litebox_broker_protocol::timer::{CreateTimerRequest, TimerClock, TimerSetting, TimerSpec};
use std::time::Duration;

use crate::tests::fd::io_target;
use crate::tests::{
    handle_test_request_with_buffers, single_slot_sequence, test_broker, test_shared_buffers,
};

#[test]
fn active_requests_operate_timers() {
    use litebox_broker_protocol::fd::{
        FdCreate, FdIoMode, FdIoTarget, FdOperation, FdRequest, FdResponse,
    };

    let (broker, clock) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();

    let buffers = test_shared_buffers();
    let request = |operation| {
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::Fd(FdRequest {
                io: litebox_broker_protocol::fd::IoTarget::Caller,
                operation,
            }),
            &buffers,
        )
    };
    let response = request(FdOperation::Create {
        object: FdCreate::Timer(CreateTimerRequest {
            flags: FileOpenFlags::NONE,
            clock: TimerClock::RealTime,
        }),
        cloexec: false,
    });
    let BrokerResult::Fd(FdResponse::Installed { first, .. }) = response else {
        panic!("unexpected create response: {response:?}");
    };
    let fd = first;
    let setting = TimerSetting::Absolute {
        deadline: Duration::new(1, 10),
        interval_ns: 5,
        realtime_now: Duration::from_secs(1),
        monotonic_now: Duration::ZERO,
    };

    assert_eq!(
        request(FdOperation::TimerSet { fd, setting }),
        BrokerResult::Fd(FdResponse::Timer(TimerSpec::default()))
    );
    let read = |file| {
        request(FdOperation::Io {
            file,
            buffer: single_slot_sequence(0, 8),
            mode: FdIoMode::Read,
            more: false,
        })
    };
    let BrokerResult::Fd(FdResponse::WouldBlock {
        object,
        retry,
        transferred: 0,
    }) = read(io_target(first))
    else {
        panic!("expected a blocked timerfd read");
    };
    assert_eq!(Ok(object), process.fd_handle(fd));
    clock.advance(Duration::from_nanos(12));
    assert_eq!(
        request(FdOperation::TimerGet(fd)),
        BrokerResult::Fd(FdResponse::Timer(TimerSpec {
            value_ns: 3,
            interval_ns: 5,
        }))
    );
    assert_eq!(
        read(FdIoTarget::Retry(retry)),
        BrokerResult::Fd(FdResponse::Io(8))
    );
    let mut bytes = [0; 8];
    buffers.read(SharedBufferSlotIndex(0), &mut bytes).unwrap();
    assert_eq!(u64::from_ne_bytes(bytes), 1);
    assert!(matches!(
        request(FdOperation::Close(fd)),
        BrokerResult::Fd(FdResponse::Closed { retired: Some(_) })
    ));
    assert_eq!(clock.alarm_count(), 0);
}
