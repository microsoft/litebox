// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Linux readiness masks and transient poll/select sets.

use alloc::vec::Vec;
use litebox::{
    event::{
        Events,
        wait::{WaitContext, WaitError},
    },
    guest_fd::{FdIoError, readiness_events},
};
use litebox_broker_protocol::{
    ObjectHandle,
    fd::{FD_POLL_BITMAP_SIZE, FdInfo, FdKind, GuestFd},
    readiness::ReadinessFlags,
    readiness_queue::{ReadinessQueueEntryFlags, ReadinessQueueInterest},
};
use litebox_common_linux::{EpollEvent, EpollOp, errno::Errno};

use super::fd_cache::{Fd, fd_errno};
use super::signal::SignalFileReadiness;
use crate::{ShimPlatform, Task};

bitflags::bitflags! {
    /// Linux's epoll flags.
    #[derive(Clone, Copy, Debug)]
    struct EpollFlags: u32 {
        const EXCLUSIVE      = (1 << 28);
        const WAKE_UP        = (1 << 29);
        const ONE_SHOT       = (1 << 30);
        const EDGE_TRIGGER   = (1 << 31);
    }
}

/// Converts the event of an `EPOLL_CTL_ADD` or `EPOLL_CTL_MOD` into a readiness queue interest.
pub(super) fn readiness_interest(
    op: EpollOp,
    event: EpollEvent,
) -> Result<ReadinessQueueInterest, Errno> {
    let flags = EpollFlags::from_bits_retain(event.events);
    if flags.contains(EpollFlags::EXCLUSIVE) {
        // Like Linux, `EPOLLEXCLUSIVE` is allowed only when adding, and only together with
        // `EPOLLIN`, `EPOLLOUT`, `EPOLLERR`, `EPOLLHUP`, `EPOLLWAKEUP`, and `EPOLLET`.
        let allowed = (Events::IN | Events::OUT | Events::ERR | Events::HUP).bits()
            | (EpollFlags::EXCLUSIVE | EpollFlags::WAKE_UP | EpollFlags::EDGE_TRIGGER).bits();
        if op != EpollOp::EpollCtlAdd || event.events & !allowed != 0 {
            return Err(Errno::EINVAL);
        }
    }
    let mut entry_flags = ReadinessQueueEntryFlags::empty();
    entry_flags.set(
        ReadinessQueueEntryFlags::EDGE_TRIGGERED,
        flags.contains(EpollFlags::EDGE_TRIGGER),
    );
    entry_flags.set(
        ReadinessQueueEntryFlags::ONE_SHOT,
        flags.contains(EpollFlags::ONE_SHOT),
    );
    // Like Linux, errors and hangups are always reported.
    let events = Events::from_bits_truncate(event.events);
    let mut readiness = ReadinessFlags::ERROR | ReadinessFlags::CLOSED;
    for (event, flag) in [
        (Events::IN, ReadinessFlags::READ),
        (Events::OUT, ReadinessFlags::WRITE),
        (Events::RDHUP, ReadinessFlags::HANGUP),
    ] {
        if events.contains(event) {
            readiness = readiness | flag;
        }
    }
    Ok(ReadinessQueueInterest {
        readiness,
        flags: entry_flags,
        token: event.data,
    })
}

pub(super) struct PollSet {
    entries: Vec<PollEntry>,
    bitmap: Vec<u8>,
    distinct: usize,
}

struct PollEntry {
    fd: Option<GuestFd>,
    mask: Events,
    revents: Events,
    object: Option<ObjectHandle>,
    /// The descriptor `fd` referred to at the last scan, if part of its readiness is the guest's.
    guest: Option<GuestPolled>,
}

/// A polled descriptor whose readiness depends on the polling thread's pending signals, which
/// the broker cannot see.
#[derive(Clone, Copy)]
enum GuestPolled {
    /// A signal file, whose readiness is entirely the thread's.
    Signal(FdInfo),
    /// An epoll instance, which may watch signal files.
    Epoll(FdInfo),
}

impl GuestPolled {
    /// Returns the guest's part of the descriptor's readiness, among `mask`.
    fn poll<P: ShimPlatform>(self, task: &Task<P>, mask: Events) -> Events {
        match self {
            Self::Signal(info) => task.signalfd_poll(info) & mask,
            // The broker queues none of the guest's entries, so they are checked here for this
            // thread, like a wait checks them.
            Self::Epoll(info) if mask.contains(Events::IN) => {
                match task.global.litebox.fd_epoll_guest_ready(
                    task.pending_fd_child(),
                    info.number,
                    Some(info.handle),
                    &mut SignalFileReadiness::new(task),
                ) {
                    Ok(true) => Events::IN,
                    Ok(false) => Events::empty(),
                    Err(_) => Events::ERR & mask,
                }
            }
            Self::Epoll(_) => Events::empty(),
        }
    }
}

impl PollSet {
    pub(super) fn with_capacity(capacity: usize) -> Result<Self, Errno> {
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(capacity)
            .map_err(|_| Errno::ENOMEM)?;
        Ok(Self {
            entries,
            bitmap: Vec::new(),
            distinct: 0,
        })
    }

    pub(super) fn add_fd(&mut self, fd: Option<GuestFd>, mask: Events) -> Result<(), Errno> {
        if let Some(fd) = fd {
            let index = fd.0 as usize / 8;
            if index < FD_POLL_BITMAP_SIZE {
                if index >= self.bitmap.len() {
                    self.bitmap
                        .try_reserve(index + 1 - self.bitmap.len())
                        .map_err(|_| Errno::ENOMEM)?;
                    self.bitmap.resize(index + 1, 0);
                }
                let bit = 1 << (fd.0 % 8);
                let byte = &mut self.bitmap[index];
                self.distinct += usize::from(*byte & bit == 0);
                *byte |= bit;
            }
        }
        self.entries.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        self.entries.push(PollEntry {
            fd,
            mask: mask | Events::ALWAYS_POLLED,
            revents: Events::empty(),
            object: None,
            guest: None,
        });
        Ok(())
    }

    pub(super) fn wait<P: ShimPlatform>(
        &mut self,
        cx: &WaitContext<'_, P>,
        task: &Task<P>,
        nfds: u32,
    ) -> Result<(), Errno> {
        let litebox = &task.global.litebox;
        let mut wait = litebox.fd_readiness_wait(cx);
        let pending_child = task.pending_fd_child();
        let mut samples = Vec::new();
        loop {
            let sequence = wait.begin_scan();
            litebox
                .poll_fds(
                    pending_child,
                    nfds,
                    &self.bitmap,
                    self.distinct,
                    &mut samples,
                )
                .map_err(|error| fd_errno(error, Errno::ENOMEM))?;
            let mut ready = false;
            let mut guest = false;
            for entry in &mut self.entries {
                entry.object = None;
                entry.guest = None;
                entry.revents = match entry.fd {
                    None => Events::empty(),
                    Some(fd) => match samples.binary_search_by_key(&fd, |sample| sample.fd) {
                        Ok(index) => {
                            let sample = samples[index];
                            entry.object = Some(sample.object);
                            let broker = match task.files.borrow().fd(fd) {
                                // A signal file's readiness is the polling thread's pending
                                // signals, which the broker cannot see.
                                Ok(Fd::Broker(info))
                                    if info.kind == FdKind::SignalMask
                                        && info.handle == sample.object =>
                                {
                                    entry.guest = Some(GuestPolled::Signal(info));
                                    Events::empty()
                                }
                                Ok(Fd::Broker(info))
                                    if info.kind == FdKind::Epoll
                                        && info.handle == sample.object =>
                                {
                                    entry.guest = Some(GuestPolled::Epoll(info));
                                    readiness_events(sample.readiness) & entry.mask
                                }
                                _ => readiness_events(sample.readiness) & entry.mask,
                            };
                            match entry.guest {
                                Some(polled) if !broker.contains(Events::IN) => {
                                    guest = true;
                                    broker | polled.poll(task, entry.mask)
                                }
                                Some(_) => {
                                    guest = true;
                                    broker
                                }
                                None => broker,
                            }
                        }
                        Err(_) => Events::NVAL,
                    },
                };
                ready |= !entry.revents.is_empty();
            }
            if ready {
                return Ok(());
            }
            let interests = self
                .entries
                .iter()
                .filter(|entry| !matches!(entry.guest, Some(GuestPolled::Signal(_))))
                .filter_map(|entry| Some((entry.object?, entry.mask)));
            // A signal, even a blocked one, or a replaced mask wakes this thread without ending
            // the wait, so check the guest's readiness again on each wakeup.
            let entries = &self.entries;
            let retry = || {
                guest
                    && entries.iter().any(|entry| {
                        entry
                            .guest
                            .is_some_and(|polled| !polled.poll(task, entry.mask).is_empty())
                    })
            };
            match wait.wait_or(cx, sequence, interests, retry) {
                Ok(()) => {}
                Err(FdIoError::Wait(WaitError::TimedOut)) => return Ok(()),
                Err(FdIoError::Wait(WaitError::Interrupted)) => return Err(Errno::ERESTARTNOHAND),
                Err(FdIoError::Broker(error)) => return Err(fd_errno(error, Errno::ENOMEM)),
                Err(_) => return Err(Errno::EIO),
            }
        }
    }

    pub(super) fn revents(&self) -> impl Iterator<Item = (Option<GuestFd>, Events)> + '_ {
        self.entries.iter().map(|entry| (entry.fd, entry.revents))
    }
}

#[cfg(test)]
mod test {
    use crate::syscalls::tests::TestPlatform;
    use crate::{Task, UserPtr, UserPtrMut};
    use litebox::event::Events;
    use litebox_broker_protocol::fd::GuestFd;
    use litebox_common_linux::{
        EpollCreateFlags, EpollEvent, EpollOp, OFlags, Pollfd, TimeParam, errno::Errno,
    };

    extern crate std;

    fn epoll_create(task: &Task<TestPlatform>) -> i32 {
        i32::try_from(task.sys_epoll_create(EpollCreateFlags::empty()).unwrap()).unwrap()
    }

    fn epoll_ctl(
        task: &Task<TestPlatform>,
        epfd: i32,
        op: EpollOp,
        fd: i32,
        events: u32,
    ) -> Result<(), Errno> {
        let event = EpollEvent::new(events, u64::try_from(fd).unwrap());
        task.sys_epoll_ctl(epfd, op, fd, UserPtr::from_usize(&raw const event as usize))
    }

    /// Returns the `(data, events)` of each event an `epoll_wait` with `timeout` reports.
    fn epoll_wait(task: &Task<TestPlatform>, epfd: i32, timeout: i32) -> std::vec::Vec<(u64, u32)> {
        let mut events = [EpollEvent::new(0, 0); 4];
        let ready = task
            .sys_epoll_pwait(
                epfd,
                UserPtrMut::from_usize(events.as_mut_ptr() as usize),
                4,
                timeout,
                None,
                0,
            )
            .unwrap();
        events[..ready]
            .iter()
            .map(|event| (event.data, event.events))
            .collect()
    }

    #[test]
    fn test_epoll_with_pipe() {
        let task = crate::syscalls::tests::init_platform();
        let epfd = epoll_create(&task);
        let (rfd, wfd) = task.do_pipe2(OFlags::empty(), |_, _| Ok(())).unwrap();
        let rfd = i32::try_from(rfd.0).unwrap();
        let wfd = i32::try_from(wfd.0).unwrap();
        epoll_ctl(&task, epfd, EpollOp::EpollCtlAdd, rfd, Events::IN.bits()).unwrap();
        assert_eq!(epoll_wait(&task, epfd, 0), []);

        let writer = task.spawn_clone_for_test(move |task| {
            std::thread::sleep(core::time::Duration::from_millis(100));
            assert_eq!(task.sys_write(wfd, [1, 2], None).unwrap(), 2);
        });
        assert_eq!(
            epoll_wait(&task, epfd, -1),
            [(u64::try_from(rfd).unwrap(), Events::IN.bits())]
        );
        let mut buf = [0; 2];
        assert_eq!(task.sys_read(rfd, &mut buf, None).unwrap(), 2);
        assert_eq!(buf, [1, 2]);
        writer.join().unwrap();
        assert_eq!(epoll_wait(&task, epfd, 0), []);

        // Closing the write end hangs up the read end, which is always reported.
        task.sys_close(wfd).unwrap();
        assert_eq!(
            epoll_wait(&task, epfd, 0),
            [(u64::try_from(rfd).unwrap(), Events::HUP.bits())]
        );
    }

    #[test]
    fn test_poll() {
        let task = crate::syscalls::tests::init_platform();
        let (rfd_u, wfd_u) = task
            .do_pipe2(OFlags::empty(), |_, _| Ok(()))
            .expect("pipe2 failed");
        let rfd = i32::try_from(rfd_u.0).unwrap();
        let wfd = i32::try_from(wfd_u.0).unwrap();
        let poll = |fds: &mut [Pollfd], timeout| {
            task.sys_poll(
                UserPtrMut::from_ptr(fds.as_mut_ptr()),
                fds.len(),
                TimeParam::Milliseconds(timeout),
            )
            .unwrap()
        };
        let mut fds = [
            Pollfd {
                fd: rfd,
                events: 1,
                revents: 0,
            },
            Pollfd {
                fd: rfd,
                events: 4,
                revents: 0,
            },
            Pollfd {
                fd: -1,
                events: 1,
                revents: 99,
            },
            Pollfd {
                fd: i32::MAX,
                events: 1,
                revents: 0,
            },
        ];
        assert_eq!(poll(&mut fds, 0), 1);
        assert_eq!(fds.map(|fd| fd.revents), [0, 0, 0, 32]);
        assert_eq!(poll(&mut fds[..3], 10), 0);

        let writer = task.spawn_clone_for_test(move |task| {
            std::thread::sleep(core::time::Duration::from_millis(100));
            assert_eq!(task.sys_write(wfd, [1], None).unwrap(), 1);
        });
        assert_eq!(poll(&mut fds[..3], 1000), 1);
        assert_eq!(fds.map(|fd| fd.revents), [1, 0, 0, 32]);
        let mut buf = [0; 1];
        assert_eq!(task.sys_read(rfd, &mut buf, None).unwrap(), 1);
        assert_eq!(buf, [1]);
        writer.join().unwrap();
    }

    #[test]
    fn test_pselect() {
        let task = crate::syscalls::tests::init_platform();

        let (GuestFd(rfd_u), GuestFd(wfd_u)) = task
            .do_pipe2(litebox_common_linux::OFlags::empty(), |_, _| Ok(()))
            .expect("pipe2 failed");
        let rfd = i32::try_from(rfd_u).unwrap();
        let wfd = i32::try_from(wfd_u).unwrap();

        let writer = task.spawn_clone_for_test(move |task| {
            std::thread::sleep(core::time::Duration::from_millis(100));
            // write a byte
            let buf = [0x41u8];
            let written = task.sys_write(wfd, buf, None).expect("write failed");
            assert_eq!(written, 1);
        });

        // prepare fd_set for read
        let mut rfds = bitvec::bitvec![0; rfd_u.next_multiple_of(64) as usize];
        rfds.set(rfd_u as usize, true);

        // Call pselect
        let ret = task
            .do_pselect(rfd_u + 1, Some(&mut rfds), None, None, None)
            .expect("pselect failed");
        assert!(ret > 0, "pselect should report ready");
        assert!(rfds.iter_ones().all(|fd| fd == rfd_u as usize));

        // read
        let mut out = [0u8; 8];
        let n = task.sys_read(rfd, &mut out, None).expect("read failed");
        assert_eq!(n, 1);
        assert_eq!(out[0], 0x41);

        let _ = task.sys_close(rfd);
        let _ = task.sys_close(wfd);
        writer.join().unwrap();
    }

    #[test]
    fn test_pselect_read_hup() {
        let task = crate::syscalls::tests::init_platform();

        let (GuestFd(rfd_u), GuestFd(wfd_u)) = task
            .do_pipe2(litebox_common_linux::OFlags::empty(), |_, _| Ok(()))
            .expect("pipe2 failed");
        let rfd = i32::try_from(rfd_u).unwrap();
        let wfd = i32::try_from(wfd_u).unwrap();

        let closer = task.spawn_clone_for_test(move |task| {
            std::thread::sleep(core::time::Duration::from_millis(100));
            task.sys_close(wfd).expect("close writer failed");
        });

        // prepare fd_set for read
        let mut rfds = bitvec::bitvec![0; rfd_u.next_multiple_of(64) as usize];
        rfds.set(rfd_u as usize, true);

        let ret = task
            .do_pselect(
                rfd_u + 1,
                Some(&mut rfds),
                None,
                None,
                Some(task.relative_deadline(core::time::Duration::from_mins(1))),
            )
            .expect("pselect failed");

        // Expect pselect to indicate readiness (HUP should cause revents)
        assert!(ret > 0, "pselect should report ready for EOF/HUP");
        assert!(rfds.iter_ones().all(|fd| fd == rfd_u as usize));

        // read should return 0 (EOF)
        let mut out = [0u8; 8];
        let n = task.sys_read(rfd, &mut out, None).expect("read failed");
        assert_eq!(n, 0, "read should return 0 on EOF");

        let _ = task.sys_close(rfd);
        closer.join().unwrap();
    }

    #[test]
    fn test_pselect_invalid_fd() {
        let task = crate::syscalls::tests::init_platform();

        let invalid_fd_u = 100u32;

        // prepare fd_set for read
        let mut rfds = bitvec::bitvec![0; invalid_fd_u.next_multiple_of(64) as usize];
        rfds.set(invalid_fd_u as usize, true);

        let ret = task.do_pselect(
            invalid_fd_u + 1,
            Some(&mut rfds),
            None,
            None,
            Some(task.relative_deadline(core::time::Duration::from_secs(1))),
        );

        // Expect pselect to return EBADF
        assert!(ret.is_err(), "pselect should fail for invalid fd");
        assert_eq!(
            ret.err().unwrap(),
            litebox_common_linux::errno::Errno::EBADF
        );
    }

    #[test]
    fn test_poll_checks_the_soft_descriptor_limit() {
        use litebox_common_linux::{Rlimit, RlimitResource, Timespec};
        let task = crate::syscalls::tests::init_platform();
        task.do_prlimit(
            RlimitResource::NOFILE,
            Some(Rlimit {
                rlim_cur: 3,
                rlim_max: 64,
            }),
        )
        .unwrap();
        let mut pollfds = [Pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        }; 4];
        for (nfds, expected) in [(3, Ok(0)), (4, Err(Errno::EINVAL))] {
            assert_eq!(
                task.sys_poll(
                    UserPtrMut::from_ptr(pollfds.as_mut_ptr()),
                    nfds,
                    TimeParam::Milliseconds(0)
                ),
                expected
            );
        }

        // Like Linux, `select` accepts sets larger than the descriptor limit, up to `INT_MAX` fds.
        let mut readfds = [0usize];
        let mut timeout = Timespec::from(core::time::Duration::ZERO);
        for (nfds, readfds) in [
            (4, None),
            (
                usize::BITS,
                Some(UserPtrMut::from_ptr(readfds.as_mut_ptr())),
            ),
            (i32::MAX as u32, None),
        ] {
            assert_eq!(
                task.sys_pselect(
                    nfds,
                    readfds,
                    None,
                    None,
                    TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut timeout)),
                    None,
                ),
                Ok(0)
            );
        }
    }

    #[test]
    fn test_pselect_with_bad_arguments_restores_its_mask() {
        use litebox::platform::ThreadProvider;
        use litebox_common_linux::signal::{SigSet, Signal};
        use litebox_common_linux::{SigSetPack, TimeParam, Timespec};

        let task = crate::syscalls::tests::init_platform();
        // The faulting read below is recovered only on a LiteBox-managed thread.
        TestPlatform::run_test_thread(|| {
            let blocked = SigSet::empty().with(Signal::SIGCHLD);
            crate::syscalls::tests::sigprocmask(
                &task,
                litebox_common_linux::signal::SigmaskHow::SIG_BLOCK,
                blocked,
            );
            let empty = SigSet::empty();
            let sigsetpack = SigSetPack {
                sigset: UserPtr::from_ptr(&raw const empty),
                size: core::mem::size_of::<SigSet>(),
            };
            let mut timeout = Timespec::from(core::time::Duration::from_secs(5));
            // A negative `int` count of fds, or one whose sets cannot be read.
            for (nfds, readfds, errno) in [
                (u32::MAX, None, Errno::EINVAL),
                (1, Some(UserPtrMut::from_usize(8)), Errno::EFAULT),
            ] {
                assert_eq!(
                    task.sys_pselect(
                        nfds,
                        readfds,
                        None,
                        None,
                        TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut timeout)),
                        Some(UserPtr::from_ptr(&raw const sigsetpack)),
                    ),
                    Err(errno)
                );
                assert_eq!(task.signals.blocked(), blocked);
            }
        });
    }
}
