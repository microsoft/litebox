// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Client sessions to TA instances, one process per instance, with the
//! LVBS runner's (OP-TEE's) lifecycle:
//!
//! - Single-instance TA: at most one instance, shared; without multi-session,
//!   a second session is `BUSY`. Other TAs: an instance per session.
//! - An instance ends when its last session closes (unless single-instance
//!   and keep-alive), when its first open fails, or when it dies
//!   (`TARGET_DEAD` from the TEE, or the process dies), even while closing a
//!   session. A dead instance's sessions answer `TARGET_DEAD` until closed.
//! - Closing a session always succeeds (GlobalPlatform). As in OP-TEE OS, an
//!   unknown TA is `ITEM_NOT_FOUND` and an unknown session `BAD_PARAMETERS`.
//! - Client-visible session IDs are the manager's; runners see their own.
//!
//! Calls may come on several CPUs at once, each running its instance's
//! process on its own: a lock keeps the manager's records, never held as a
//! process runs or spawns, and each instance's process has its own, which a
//! call only tries to take. A call that finds its instance busy (running
//! another call) fails with [`Busy`], for its caller to retry (as OP-TEE's
//! Linux driver does `OPTEE_SMC_RETURN_ETHREAD_LIMIT`), rather than wait in
//! the secure world, as the legacy LVBS runner.

use super::{Completion, EntryFunc, Invocation};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use litebox_common_optee::{TeeOrigin, TeeUuid};
use spin::mutex::SpinMutex;

/// `TEE_Result` values, as the manager compares and produces them.
mod tee {
    use litebox_common_optee::TeeResult;

    pub const SUCCESS: u32 = TeeResult::Success as u32;
    pub const ERROR_GENERIC: u32 = TeeResult::GenericError as u32;
    pub const ERROR_BAD_PARAMETERS: u32 = TeeResult::BadParameters as u32;
    pub const ERROR_ITEM_NOT_FOUND: u32 = TeeResult::ItemNotFound as u32;
    pub const ERROR_OUT_OF_MEMORY: u32 = TeeResult::OutOfMemory as u32;
    pub const ERROR_BUSY: u32 = TeeResult::Busy as u32;
    pub const ERROR_TARGET_DEAD: u32 = TeeResult::TargetDead as u32;
}

/// As in the LVBS runner.
pub const MAX_INSTANCES: usize = 16;

/// From the TA header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InstancePolicy {
    pub single_instance: bool,
    /// Only meaningful with `single_instance`.
    pub multi_session: bool,
    /// Only meaningful with `single_instance`.
    pub keep_alive: bool,
}

/// A TA instance, e.g., a [`crate::TaProcess`].
pub trait InstanceProcess {
    /// Why the instance is gone.
    type Dead: core::fmt::Debug;

    /// # Errors
    ///
    /// The instance is dead.
    fn call(&mut self, invocation: Invocation) -> Result<Completion, Self::Dead>;
}

/// A call found its instance running another call: retry it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Busy;

type InstanceId = u64;

struct Instance<P> {
    /// Tried by each call, held as it runs.
    process: SpinMutex<P>,
    uuid: TeeUuid,
    policy: InstancePolicy,
    /// Changed under the manager's lock.
    sessions: AtomicUsize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Session {
    /// Its open runs: its ID is taken, but it is not open yet.
    Opening,
    Live {
        instance: InstanceId,
        local: u32,
    },
    /// Its instance died; not yet closed.
    Dead,
}

pub struct TaManager<P> {
    records: SpinMutex<Records<P>>,
}

struct Records<P> {
    tas: BTreeMap<TeeUuid, InstancePolicy>,
    instances: BTreeMap<InstanceId, Arc<Instance<P>>>,
    single_instances: BTreeMap<TeeUuid, InstanceId>,
    sessions: BTreeMap<u32, Session>,
    /// Instances being spawned, which count against [`MAX_INSTANCES`].
    spawning: usize,
    next_instance: InstanceId,
    next_session: u32,
}

/// A `TARGET_DEAD` the TA returns itself is not a death.
fn is_death(completion: &Completion) -> bool {
    completion.result == tee::ERROR_TARGET_DEAD && completion.origin == *TeeOrigin::Tee.value()
}

/// Produced without running the TA.
fn tee_error(result: u32) -> Completion {
    Completion {
        result,
        origin: *TeeOrigin::Tee.value(),
        session: 0,
        params: Default::default(),
    }
}

impl<P: InstanceProcess> Default for TaManager<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: InstanceProcess> TaManager<P> {
    pub fn new() -> Self {
        Self {
            records: SpinMutex::new(Records {
                tas: BTreeMap::new(),
                instances: BTreeMap::new(),
                single_instances: BTreeMap::new(),
                sessions: BTreeMap::new(),
                spawning: 0,
                next_instance: 1,
                next_session: 1,
            }),
        }
    }

    /// Replaces the policy of a registered TA.
    pub fn register(&self, uuid: TeeUuid, policy: InstancePolicy) {
        self.records.lock().tas.insert(uuid, policy);
    }

    pub fn instance_count(&self) -> usize {
        self.records.lock().instances.len()
    }

    /// Whether opening a session to `uuid` would spawn an instance: unless a
    /// single-instance TA's is live.
    pub fn would_spawn(&self, uuid: &TeeUuid) -> bool {
        !self.records.lock().single_instances.contains_key(uuid)
    }

    /// `uuid` is used only for [`EntryFunc::OpenSession`], whose completion
    /// carries the new session; otherwise `invocation.session` names it. An
    /// open that needs a new instance spawns it with `spawn`, which must
    /// return a started process, or log why not.
    ///
    /// # Errors
    ///
    /// [`Busy`]: the instance runs another call (see the module docs).
    pub fn call<E>(
        &self,
        uuid: &TeeUuid,
        invocation: Invocation,
        spawn: impl FnOnce(&TeeUuid) -> Result<P, E>,
    ) -> Result<Completion, Busy> {
        match invocation.func {
            EntryFunc::OpenSession => self.open_session(uuid, invocation, spawn),
            EntryFunc::InvokeCommand | EntryFunc::CloseSession => self.call_session(invocation),
        }
    }

    fn open_session<E>(
        &self,
        uuid: &TeeUuid,
        invocation: Invocation,
        spawn: impl FnOnce(&TeeUuid) -> Result<P, E>,
    ) -> Result<Completion, Busy> {
        let mut records = self.records.lock();
        let Some(&policy) = records.tas.get(uuid) else {
            return Ok(tee_error(tee::ERROR_ITEM_NOT_FOUND));
        };
        let cached = records.single_instances.get(uuid).copied();
        let instance = if let Some(id) = cached {
            let instance = records.instances[&id].clone();
            if !policy.multi_session && instance.sessions.load(Ordering::Relaxed) > 0 {
                return Ok(tee_error(tee::ERROR_BUSY));
            }
            Some((id, instance))
        } else {
            if records.instances.len() + records.spawning >= MAX_INSTANCES {
                return Ok(tee_error(tee::ERROR_OUT_OF_MEMORY));
            }
            None
        };
        let Some(session) = records.allocate_session() else {
            return Ok(tee_error(tee::ERROR_BUSY));
        };
        let (id, instance, is_new) = if let Some((id, instance)) = instance {
            (id, instance, false)
        } else {
            records.spawning += 1;
            drop(records);
            let spawned = spawn(uuid);
            records = self.records.lock();
            records.spawning -= 1;
            let Ok(process) = spawned else {
                records.sessions.remove(&session);
                return Ok(tee_error(tee::ERROR_GENERIC));
            };
            // Another CPU's single instance, made meanwhile, wins.
            if let Some(&id) = policy
                .single_instance
                .then(|| records.single_instances.get(uuid))
                .flatten()
            {
                let instance = records.instances[&id].clone();
                drop(records);
                drop(process);
                records = self.records.lock();
                if !policy.multi_session && instance.sessions.load(Ordering::Relaxed) > 0 {
                    records.sessions.remove(&session);
                    return Ok(tee_error(tee::ERROR_BUSY));
                }
                (id, instance, false)
            } else {
                let id = records.next_instance;
                records.next_instance += 1;
                let instance = Arc::new(Instance {
                    process: SpinMutex::new(process),
                    uuid: *uuid,
                    policy,
                    sessions: AtomicUsize::new(0),
                });
                records.instances.insert(id, instance.clone());
                if policy.single_instance {
                    records.single_instances.insert(*uuid, id);
                }
                log::info!(
                    "started TA instance {id} ({} live)",
                    records.instances.len()
                );
                (id, instance, true)
            }
        };
        drop(records);
        let Some(mut process) = instance.process.try_lock() else {
            let ended = self.records.lock().forget_opening(session, id, is_new);
            drop(ended);
            return Err(Busy);
        };
        let result = process.call(invocation);
        drop(process);
        let mut records = self.records.lock();
        let mut ended = Vec::new();
        let completion = match result {
            Ok(mut completion) if completion.result == tee::SUCCESS => {
                instance.sessions.fetch_add(1, Ordering::Relaxed);
                records.sessions.insert(
                    session,
                    Session::Live {
                        instance: id,
                        local: completion.session,
                    },
                );
                completion.session = session;
                completion
            }
            Ok(mut completion) => {
                records.sessions.remove(&session);
                if is_death(&completion) {
                    records.end_dead_instance(id, &mut ended);
                } else if is_new {
                    records.end_instance(id, &mut ended);
                }
                completion.session = 0;
                completion
            }
            Err(dead) => {
                log::warn!("TA instance {id} died: {dead:?}");
                records.sessions.remove(&session);
                records.end_dead_instance(id, &mut ended);
                tee_error(tee::ERROR_TARGET_DEAD)
            }
        };
        drop(records);
        drop(ended);
        Ok(completion)
    }

    fn call_session(&self, mut invocation: Invocation) -> Result<Completion, Busy> {
        let session = invocation.session;
        let closing = invocation.func == EntryFunc::CloseSession;
        let mut records = self.records.lock();
        let (id, local) = match records.sessions.get(&session) {
            None | Some(Session::Opening) => return Ok(tee_error(tee::ERROR_BAD_PARAMETERS)),
            Some(Session::Dead) => {
                if closing {
                    records.sessions.remove(&session);
                    return Ok(Completion {
                        session,
                        ..tee_error(tee::SUCCESS)
                    });
                }
                return Ok(Completion {
                    session,
                    ..tee_error(tee::ERROR_TARGET_DEAD)
                });
            }
            Some(&Session::Live { instance, local }) => (instance, local),
        };
        let instance = records.instances[&id].clone();
        drop(records);
        let Some(mut process) = instance.process.try_lock() else {
            return Err(Busy);
        };
        invocation.session = local;
        let result = process.call(invocation);
        drop(process);
        let mut records = self.records.lock();
        let mut ended = Vec::new();
        // Unless it ended meanwhile (e.g., died in another session's call).
        let live = records.sessions.get(&session)
            == Some(&Session::Live {
                instance: id,
                local,
            });
        if closing {
            records.sessions.remove(&session);
            if live {
                let keep_alive = instance.policy.single_instance && instance.policy.keep_alive;
                if instance.sessions.fetch_sub(1, Ordering::Relaxed) == 1 && !keep_alive {
                    records.end_instance(id, &mut ended);
                }
            }
        }
        let mut completion = match result {
            Ok(completion) if is_death(&completion) => {
                records.end_dead_instance(id, &mut ended);
                if closing {
                    tee_error(tee::SUCCESS)
                } else {
                    completion
                }
            }
            Ok(completion) if closing && completion.result != tee::SUCCESS => {
                tee_error(tee::SUCCESS)
            }
            Ok(completion) => completion,
            Err(dead) => {
                log::warn!("TA instance {id} died: {dead:?}");
                records.end_dead_instance(id, &mut ended);
                if closing {
                    tee_error(tee::SUCCESS)
                } else {
                    tee_error(tee::ERROR_TARGET_DEAD)
                }
            }
        };
        drop(records);
        drop(ended);
        completion.session = session;
        Ok(completion)
    }
}

impl<P> Records<P> {
    /// An open that found its instance busy: its session is forgotten, and
    /// its instance too, if new. What ended, to drop unlocked.
    fn forget_opening(
        &mut self,
        session: u32,
        id: InstanceId,
        is_new: bool,
    ) -> Vec<Arc<Instance<P>>> {
        self.sessions.remove(&session);
        let mut ended = Vec::new();
        if is_new {
            self.end_instance(id, &mut ended);
        }
        ended
    }

    /// Adds what ended to `ended`, to drop once the records are unlocked.
    fn end_dead_instance(&mut self, id: InstanceId, ended: &mut Vec<Arc<Instance<P>>>) {
        for session in self.sessions.values_mut() {
            if matches!(session, Session::Live { instance, .. } if *instance == id) {
                *session = Session::Dead;
            }
        }
        self.end_instance(id, ended);
    }

    /// As [`Self::end_dead_instance`].
    fn end_instance(&mut self, id: InstanceId, ended: &mut Vec<Arc<Instance<P>>>) {
        if let Some(instance) = self.instances.remove(&id) {
            if self.single_instances.get(&instance.uuid) == Some(&id) {
                self.single_instances.remove(&instance.uuid);
            }
            log::info!("ended TA instance {id} ({} live)", self.instances.len());
            ended.push(instance);
        }
    }

    /// Nonzero, and reserved ([`Session::Opening`]). Closed sessions' IDs come
    /// back only after the counter wraps.
    fn allocate_session(&mut self) -> Option<u32> {
        for _ in 0..=self.sessions.len() {
            let candidate = self.next_session;
            self.next_session = self.next_session.checked_add(1).unwrap_or(1);
            if let alloc::collections::btree_map::Entry::Vacant(entry) =
                self.sessions.entry(candidate)
            {
                entry.insert(Session::Opening);
                return Some(candidate);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::super::InParam;
    use super::*;
    use alloc::rc::Rc;
    use alloc::vec::Vec;
    use core::cell::RefCell;
    use litebox_common_optee::TeeLogin;

    /// What the mock TA does with the next entry.
    #[derive(Clone, Copy)]
    enum Behavior {
        Succeed,
        Fail,
        /// Returns `TARGET_DEAD` itself.
        ReturnDead,
        Panic,
        Crash,
    }

    #[derive(Default)]
    struct Log {
        /// (process, func, runner session) per call.
        calls: Vec<(u32, EntryFunc, u32)>,
        dropped: Vec<u32>,
        next: Option<Behavior>,
    }

    struct MockProcess {
        id: u32,
        next_local: u32,
        log: Rc<RefCell<Log>>,
    }

    /// A crash.
    #[derive(Debug)]
    struct Dead;

    impl InstanceProcess for MockProcess {
        type Dead = Dead;

        fn call(&mut self, invocation: Invocation) -> Result<Completion, Dead> {
            let mut log = self.log.borrow_mut();
            log.calls
                .push((self.id, invocation.func, invocation.session));
            let (result, origin) = match log.next.take().unwrap_or(Behavior::Succeed) {
                Behavior::Succeed => (tee::SUCCESS, TeeOrigin::TrustedApp),
                Behavior::Fail => (tee::ERROR_GENERIC, TeeOrigin::TrustedApp),
                Behavior::ReturnDead => (tee::ERROR_TARGET_DEAD, TeeOrigin::TrustedApp),
                Behavior::Panic => (tee::ERROR_TARGET_DEAD, TeeOrigin::Tee),
                Behavior::Crash => return Err(Dead),
            };
            let session = if invocation.func == EntryFunc::OpenSession {
                self.next_local += 1;
                self.next_local
            } else {
                invocation.session
            };
            Ok(Completion {
                result,
                origin: *origin.value(),
                session,
                params: Default::default(),
            })
        }
    }

    impl Drop for MockProcess {
        fn drop(&mut self) {
            self.log.borrow_mut().dropped.push(self.id);
        }
    }

    const fn uuid(n: u32) -> TeeUuid {
        TeeUuid {
            time_low: n,
            ..TeeUuid::NIL
        }
    }
    const MULTI: TeeUuid = uuid(1);
    const SHARED: TeeUuid = uuid(2);
    const EXCLUSIVE: TeeUuid = uuid(3);
    const KEPT: TeeUuid = uuid(4);

    /// The manager, spawning mock processes numbered from 1.
    struct Manager {
        inner: TaManager<MockProcess>,
        log: Rc<RefCell<Log>>,
        next_id: core::cell::Cell<u32>,
    }

    impl Manager {
        fn call(&self, uuid: &TeeUuid, invocation: Invocation) -> Completion {
            self.try_call(uuid, invocation).expect("not busy")
        }

        fn try_call(&self, uuid: &TeeUuid, invocation: Invocation) -> Result<Completion, Busy> {
            self.inner.call(uuid, invocation, |_| {
                self.next_id.set(self.next_id.get() + 1);
                Ok::<_, ()>(MockProcess {
                    id: self.next_id.get(),
                    next_local: 0,
                    log: self.log.clone(),
                })
            })
        }

        fn instance_count(&self) -> usize {
            self.inner.instance_count()
        }
    }

    fn manager() -> (Manager, Rc<RefCell<Log>>) {
        let log = Rc::new(RefCell::new(Log::default()));
        let manager = TaManager::new();
        manager.register(MULTI, InstancePolicy::default());
        manager.register(
            SHARED,
            InstancePolicy {
                single_instance: true,
                multi_session: true,
                keep_alive: false,
            },
        );
        manager.register(
            EXCLUSIVE,
            InstancePolicy {
                single_instance: true,
                multi_session: false,
                keep_alive: false,
            },
        );
        manager.register(
            KEPT,
            InstancePolicy {
                single_instance: true,
                multi_session: true,
                keep_alive: true,
            },
        );
        let manager = Manager {
            inner: manager,
            log: log.clone(),
            next_id: core::cell::Cell::new(0),
        };
        (manager, log)
    }

    fn invocation(func: EntryFunc, session: u32) -> Invocation {
        Invocation {
            func,
            session,
            cmd_id: 0,
            login: TeeLogin::Public,
            client_uuid: TeeUuid::NIL,
            params: [InParam::None, InParam::None, InParam::None, InParam::None],
        }
    }

    fn open(manager: &mut Manager, uuid: &TeeUuid) -> Completion {
        manager.call(uuid, invocation(EntryFunc::OpenSession, 0))
    }

    fn invoke(manager: &mut Manager, session: u32) -> Completion {
        manager.call(&TeeUuid::NIL, invocation(EntryFunc::InvokeCommand, session))
    }

    fn close(manager: &mut Manager, session: u32) -> Completion {
        manager.call(&TeeUuid::NIL, invocation(EntryFunc::CloseSession, session))
    }

    #[test]
    fn closing_succeeds_whatever_the_runner_says() {
        let (mut m, log) = manager();
        let a = open(&mut m, &MULTI);
        log.borrow_mut().next = Some(Behavior::Fail);
        let closed = close(&mut m, a.session);
        assert_eq!(closed.result, tee::SUCCESS);
        assert_eq!(closed.origin, *TeeOrigin::Tee.value());
        assert_eq!(log.borrow().dropped, [1]);
        // A runner's own success passes through.
        let b = open(&mut m, &MULTI);
        assert_eq!(
            close(&mut m, b.session).origin,
            *TeeOrigin::TrustedApp.value()
        );
    }

    #[test]
    fn single_session_tas_refuse_a_second_session() {
        let (mut m, _log) = manager();
        let c = open(&mut m, &EXCLUSIVE);
        assert_eq!(c.result, tee::SUCCESS);
        assert_eq!(open(&mut m, &EXCLUSIVE).result, tee::ERROR_BUSY);
        close(&mut m, c.session);
        assert_eq!(open(&mut m, &EXCLUSIVE).result, tee::SUCCESS);
    }

    #[test]
    fn failed_open_ends_only_new_instances() {
        let (mut m, log) = manager();
        log.borrow_mut().next = Some(Behavior::Fail);
        assert_eq!(open(&mut m, &SHARED).result, tee::ERROR_GENERIC);
        assert_eq!(m.instance_count(), 0);

        let a = open(&mut m, &SHARED);
        log.borrow_mut().next = Some(Behavior::Fail);
        assert_eq!(open(&mut m, &SHARED).result, tee::ERROR_GENERIC);
        assert_eq!(m.instance_count(), 1);
        assert_eq!(invoke(&mut m, a.session).result, tee::SUCCESS);
    }

    #[test]
    fn a_ta_returning_target_dead_itself_is_alive() {
        let (mut m, log) = manager();
        let a = open(&mut m, &MULTI);
        log.borrow_mut().next = Some(Behavior::ReturnDead);
        assert_eq!(invoke(&mut m, a.session).result, tee::ERROR_TARGET_DEAD);
        assert_eq!(invoke(&mut m, a.session).result, tee::SUCCESS);
        assert_eq!(log.borrow().dropped, []);
    }

    #[test]
    fn a_dead_ta_takes_its_sessions_with_it() {
        for death in [Behavior::Panic, Behavior::Crash] {
            let (mut m, log) = manager();
            let a = open(&mut m, &SHARED);
            let b = open(&mut m, &SHARED);
            log.borrow_mut().next = Some(death);
            assert_eq!(invoke(&mut m, a.session).result, tee::ERROR_TARGET_DEAD);
            assert_eq!(m.instance_count(), 0);
            // Both sessions are dead until closed.
            for session in [a.session, b.session] {
                assert_eq!(invoke(&mut m, session).result, tee::ERROR_TARGET_DEAD);
                assert_eq!(close(&mut m, session).result, tee::SUCCESS);
                assert_eq!(close(&mut m, session).result, tee::ERROR_BAD_PARAMETERS);
            }
            // A fresh instance replaces the dead one.
            assert_eq!(open(&mut m, &SHARED).result, tee::SUCCESS);
            assert_eq!(m.instance_count(), 1);
        }
    }

    #[test]
    fn a_ta_dying_on_close_is_ended_even_if_kept_alive() {
        for death in [Behavior::Panic, Behavior::Crash] {
            let (mut m, log) = manager();
            let a = open(&mut m, &KEPT);
            log.borrow_mut().next = Some(death);
            assert_eq!(close(&mut m, a.session).result, tee::SUCCESS);
            assert_eq!(m.instance_count(), 0);
            assert_eq!(log.borrow().dropped, [1]);
            // A fresh instance replaces the dead one.
            assert_eq!(open(&mut m, &KEPT).result, tee::SUCCESS);
            assert_eq!(log.borrow().calls.last().map(|c| c.0), Some(2));
        }
    }

    #[test]
    fn a_ta_dying_on_close_takes_its_siblings_with_it() {
        let (mut m, log) = manager();
        let a = open(&mut m, &SHARED);
        let b = open(&mut m, &SHARED);
        log.borrow_mut().next = Some(Behavior::Panic);
        assert_eq!(close(&mut m, a.session).result, tee::SUCCESS);
        assert_eq!(m.instance_count(), 0);
        assert_eq!(invoke(&mut m, b.session).result, tee::ERROR_TARGET_DEAD);
        assert_eq!(close(&mut m, b.session).result, tee::SUCCESS);
        assert_eq!(open(&mut m, &SHARED).result, tee::SUCCESS);
    }

    #[test]
    fn instances_are_capped_and_unknown_tas_refused() {
        let (mut m, _log) = manager();
        for _ in 0..MAX_INSTANCES {
            assert_eq!(open(&mut m, &MULTI).result, tee::SUCCESS);
        }
        assert_eq!(open(&mut m, &MULTI).result, tee::ERROR_OUT_OF_MEMORY);
        // A shared instance would also need a new process.
        assert_eq!(open(&mut m, &SHARED).result, tee::ERROR_OUT_OF_MEMORY);
        assert_eq!(open(&mut m, &uuid(9)).result, tee::ERROR_ITEM_NOT_FOUND);
    }

    #[test]
    fn a_busy_instance_is_retried() {
        let (mut m, log) = manager();
        let a = open(&mut m, &SHARED);
        let instance = m.inner.records.lock().instances[&1].clone();
        let running = instance.process.lock();
        let busy =
            |m: &Manager, func, session| m.try_call(&SHARED, invocation(func, session)).map(|_| ());
        assert_eq!(busy(&m, EntryFunc::InvokeCommand, a.session), Err(Busy));
        assert_eq!(busy(&m, EntryFunc::CloseSession, a.session), Err(Busy));
        assert_eq!(busy(&m, EntryFunc::OpenSession, 0), Err(Busy));
        drop(running);
        // Nothing changed: the busy open's session was not kept.
        assert_eq!(log.borrow().calls.len(), 1);
        assert_eq!(invoke(&mut m, a.session).result, tee::SUCCESS);
        assert_eq!(close(&mut m, a.session).result, tee::SUCCESS);
        assert_eq!(m.instance_count(), 0);
    }
}
