// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Process groups and sessions.
//!
//! Every process belongs to one process group, and every process group to one
//! session, each identified by the IDs of the process that created it, its
//! leader. A process sees a group or session by its leader's ID in the
//! process's namespace, or as 0 if that namespace doesn't see the leader.
//! Groups and sessions can span nested namespaces, so they are matched by
//! leader, never by ID. A child process starts in its creator's group and
//! session, while a root process leads its own. A group or session exists
//! while any process, including an exited one whose exit is not yet collected,
//! belongs to it, and its IDs are not reused until then, nor while a terminal
//! can still signal the group.
//!
//! A terminal can control one session, signalling its foreground group and
//! serving its members as `/dev/tty`. A session leader acquires a terminal
//! when it is created with one as a root process (see
//! [`crate::BrokerCore::create_process`]). If its session has none, it can
//! acquire one by opening it for reading or requesting it with
//! [`fd_set_controlling_terminal`]. A terminal is assigned to the top-level PID
//! namespace of the session that first acquires it, and no session under
//! another top-level namespace can acquire it. The foreground group starts as the leader's group, and
//! processes in the session can change it. The session loses its terminal
//! when the terminal hangs up, which tells the leader, or when the leader
//! exits, which tells the foreground group.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

#[cfg(test)]
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::fd::GuestFd;
use litebox_broker_protocol::process_group::{ProcessGroupError, ProcessGroupMembership};
use litebox_broker_protocol::terminal::TerminalEvents;
use litebox_broker_protocol::{ProcessGroupId, ProcessId, SessionId};
use spin::Mutex;

use crate::pid_namespace::PerNamespaceIds;
use crate::terminal::{TerminalEndpoint, TerminalEventSink};
use crate::{BrokerError, BrokerProcess, PidNamespace, Result};

/// Result of a process group operation that can fail in a way the guest ABI
/// reports.
pub type ProcessGroupResult<T> = core::result::Result<T, ProcessGroupError>;

/// A process group and the session it is in, each identified by its
/// leader's IDs.
///
/// It names the group rather than holding its members: each process's tree
/// node holds the group it is in.
#[derive(Clone)]
pub(crate) struct ProcessGroup {
    /// The IDs of the group's leader.
    leader: Arc<PerNamespaceIds>,
    /// The IDs of the leader of the session the group is in.
    session: Arc<PerNamespaceIds>,
}

impl PartialEq for ProcessGroup {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.leader, &other.leader) && Arc::ptr_eq(&self.session, &other.session)
    }
}

impl ProcessGroup {
    /// Creates a new process group led by the process whose IDs are `leader`,
    /// in a new session that it also leads.
    pub(crate) fn new(leader: &Arc<PerNamespaceIds>) -> Self {
        Self {
            leader: Arc::clone(leader),
            session: Arc::clone(leader),
        }
    }

    /// Returns whether this group and `other` are in the same session.
    fn is_in_same_session(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.session, &other.session)
    }

    /// Returns whether the process whose IDs are `leader_ids` leads this
    /// group's session.
    fn is_session_led_by(&self, leader_ids: &Arc<PerNamespaceIds>) -> bool {
        Arc::ptr_eq(&self.session, leader_ids)
    }

    /// Returns whether this group has the ID `id` as a caller sees it: its
    /// leader's ID in the caller's namespace, `caller_namespace`, or 0 for the
    /// caller's own group, `caller_group`.
    pub(crate) fn has_id(
        &self,
        id: ProcessGroupId,
        caller_namespace: &PidNamespace,
        caller_group: &Self,
    ) -> bool {
        if id.0 == 0 {
            Arc::ptr_eq(&self.leader, &caller_group.leader)
        } else {
            self.leader.id_in_namespace(caller_namespace) == Some(id.0)
        }
    }

    /// Returns this group's and its session's IDs in `pid_namespace`, each 0
    /// if that namespace doesn't see its leader.
    pub(crate) fn group_and_session_ids_in_namespace(
        &self,
        pid_namespace: &PidNamespace,
    ) -> ProcessGroupMembership {
        ProcessGroupMembership {
            process_group: ProcessGroupId(self.leader.id_in_namespace(pid_namespace).unwrap_or(0)),
            session: SessionId(self.session.id_in_namespace(pid_namespace).unwrap_or(0)),
        }
    }

    /// Keeps the group's and session's IDs from being reused until a
    /// matching [`Self::release`].
    pub(crate) fn retain(&self) {
        self.leader.retain();
        self.session.retain();
    }

    /// Releases what [`Self::retain`] retained.
    pub(crate) fn release(&self) {
        self.leader.release();
        self.session.release();
    }
}

/// Moves the process `target` into `process_group`, creating the group if it
/// is `target`'s ID.
///
/// `target` must be the caller or one of its children, or this returns
/// `UnknownObject`. Returns `PolicyDenied` if `target` is in another session
/// than the caller or leads a session, or if `process_group` is neither
/// `target`'s ID nor an existing group in the caller's session.
pub fn set(
    process: &BrokerProcess,
    target: ProcessId,
    process_group: ProcessGroupId,
) -> Result<()> {
    let _tree = process.core.process_tree_lock.lock();
    let target = process.pid_namespace().registered_process(target)?;
    if !core::ptr::eq(Arc::as_ptr(&target), process) && !target.is_child_of(process) {
        return Err(BrokerError::UnknownObject);
    }
    let caller_group = process.process_group();
    let target_group = target.process_group();
    if !target_group.is_in_same_session(&caller_group)
        || target_group.is_session_led_by(&target.ids)
    {
        return Err(BrokerError::PolicyDenied);
    }
    let leader = if target.process_id_in_namespace(process.pid_namespace())
        == Some(ProcessId(process_group.0))
    {
        Arc::clone(&target.ids)
    } else {
        // Groups can span nested namespaces, so look in the top-level one.
        process
            .pid_namespace()
            .top_level()
            .registered_processes()
            .iter()
            .map(|other| other.process_group())
            .find(|group| {
                group.is_in_same_session(&caller_group)
                    && group.leader.id_in_namespace(process.pid_namespace())
                        == Some(process_group.0)
            })
            .ok_or(BrokerError::PolicyDenied)?
            .leader
    };
    target.set_process_group(ProcessGroup {
        leader,
        session: caller_group.session,
    });
    Ok(())
}

/// Makes the process `target` the leader of a new session and of a new process
/// group in it.
///
/// `target` must be the caller or its pending child, or this returns
/// `UnknownObject`. Returns `PolicyDenied` if a process group already has
/// `target`'s ID.
pub fn create_session(process: &BrokerProcess, target: ProcessId) -> Result<()> {
    let _tree = process.core.process_tree_lock.lock();
    // Groups can span nested namespaces, so look in the top-level one.
    let processes = process.pid_namespace().top_level().registered_processes();
    let create = |target: &BrokerProcess| {
        if processes
            .iter()
            .any(|other| Arc::ptr_eq(&other.process_group().leader, &target.ids))
        {
            return Err(BrokerError::PolicyDenied);
        }
        target.set_process_group(ProcessGroup::new(&target.ids));
        Ok(())
    };
    if target == process.id() {
        create(process)
    } else {
        // The child cannot start, and so gain children in its old session,
        // before it moves.
        process.with_pending_child(target, |child| create(child))?
    }
}

/// Which terminal controls which session.
///
/// Associating a terminal or changing a foreground group also holds the
/// process tree lock, which orders it against membership changes. Lock order:
/// the process tree lock and process state locks, then this table, then the
/// process registry and the ID allocator. No process or terminal endpoint is
/// dropped while this table is locked, since either can lead to a terminal
/// hanging up, which locks it.
#[derive(Default)]
pub(crate) struct ControllingTerminals(Mutex<Vec<Association>>);

/// A terminal controlling a session, or that controlled it until hanging up.
///
/// Retains the IDs of the session and of its foreground group, so they cannot
/// name another session or group while the terminal can still signal these.
/// Like Linux, a session whose terminal hung up keeps its foreground group,
/// which hears the session's leader leave, until the session acquires another
/// terminal.
struct Association {
    /// The terminal, or `None` once it hung up.
    terminal: Option<Arc<dyn TerminalEndpoint>>,
    session: Arc<PerNamespaceIds>,
    foreground: Arc<PerNamespaceIds>,
}

impl Association {
    fn is(&self, terminal: *const dyn TerminalEndpoint) -> bool {
        self.terminal
            .as_ref()
            .is_some_and(|this| core::ptr::addr_eq(Arc::as_ptr(this), terminal))
    }

    fn foreground_group(&self) -> ProcessGroup {
        ProcessGroup {
            leader: Arc::clone(&self.foreground),
            session: Arc::clone(&self.session),
        }
    }

    /// Releases the IDs that this association retained, returning its
    /// terminal, if it has not hung up.
    fn release(self) -> Option<Arc<dyn TerminalEndpoint>> {
        self.foreground.release();
        self.session.release();
        self.terminal
    }
}

/// Returns the controlling terminal of `process`'s session, if any.
pub(crate) fn controlling_terminal(process: &BrokerProcess) -> Option<Arc<dyn TerminalEndpoint>> {
    let _tree = process.core.process_tree_lock.lock();
    let session = process.process_group().session;
    process
        .pid_namespace()
        .top_level()
        .controlling_terminals
        .0
        .lock()
        .iter()
        .find(|association| Arc::ptr_eq(&association.session, &session))
        .and_then(|association| association.terminal.clone())
}

/// Makes `terminal` the controlling terminal of the session that `process`
/// leads, with `process`'s group in the foreground, returning whether it was
/// not already.
///
/// Fails with `PolicyDenied` unless `process` leads a session that has no
/// other controlling terminal, has neither exited nor failed to start, and
/// `terminal` controls no other session, is `readable`, and is assigned to no
/// other top-level PID namespace. A newly associated `terminal` is assigned to
/// `process`'s top-level namespace (see [`TerminalEndpoint::assign_to`]). Callers hold
/// the process tree lock, and then attach a sink to a newly associated
/// `terminal` (see [`attach`]).
fn associate(
    process: &BrokerProcess,
    terminal: &Arc<dyn TerminalEndpoint>,
    readable: bool,
) -> Result<bool> {
    let group = process.process_group();
    // A leader that left its session no longer ends its terminal's control.
    let leads = group.is_session_led_by(&process.ids) && !process.has_left();
    let top_level = process.pid_namespace().top_level();
    let mut associations = top_level.controlling_terminals.0.lock();
    let session_association = associations
        .iter()
        .position(|association| Arc::ptr_eq(&association.session, &group.session));
    let session_terminal =
        session_association.and_then(|index| associations[index].terminal.as_ref());
    if leads
        && session_terminal.is_some_and(|session_terminal| {
            core::ptr::addr_eq(Arc::as_ptr(session_terminal), Arc::as_ptr(terminal))
        })
    {
        return Ok(false);
    }
    if !leads
        || session_terminal.is_some()
        || associations
            .iter()
            .any(|association| association.is(Arc::as_ptr(terminal)))
        || !readable
    {
        return Err(BrokerError::PolicyDenied);
    }
    if session_association.is_none() {
        associations
            .try_reserve(1)
            .map_err(|_| BrokerError::OutOfMemory)?;
    }
    // Assign the terminal only once nothing else can fail, since the
    // assignment is permanent: a failed acquisition must not keep other
    // namespaces from the terminal.
    if !terminal.assign_to(top_level.id()) {
        return Err(BrokerError::PolicyDenied);
    }
    group.retain();
    let association = Association {
        terminal: Some(Arc::clone(terminal)),
        session: group.session,
        foreground: group.leader,
    };
    match session_association {
        // The session's hung-up terminal no longer has a foreground group to
        // hang up.
        Some(index) => {
            core::mem::replace(&mut associations[index], association).release();
        }
        None => associations.push(association),
    }
    Ok(true)
}

/// Attaches a sink that delivers `terminal`'s events to the session it
/// controls, if `terminal` has none yet, and ends that control if `terminal`
/// has already hung up.
///
/// Endpoints may post events while attaching, which takes the process tree
/// lock, so callers do not hold it.
fn attach(process: &BrokerProcess, terminal: &Arc<dyn TerminalEndpoint>) {
    terminal.attach(Arc::new(TerminalSink {
        tree_lock: Arc::clone(&process.core.process_tree_lock),
        pid_namespace: Arc::downgrade(process.pid_namespace().top_level()),
        terminal: Arc::downgrade(terminal),
    }));
}

/// Makes `terminal` the controlling terminal of the session that `process`
/// leads, as when a root process is created with it or a session leader opens
/// a terminal for reading.
///
/// Fails as [`associate`] does, and with `PolicyDenied` if `terminal` is a
/// pseudo-terminal manager.
pub(crate) fn acquire(process: &BrokerProcess, terminal: &Arc<dyn TerminalEndpoint>) -> Result<()> {
    if terminal.subsidiary().is_some() {
        return Err(BrokerError::PolicyDenied);
    }
    let associated = {
        let _tree = process.core.process_tree_lock.lock();
        associate(process, terminal, true)?
    };
    if associated {
        attach(process, terminal);
    }
    Ok(())
}

/// Makes the terminal that the open handle `terminal` refers to the
/// controlling terminal of the session that the process `target` leads, with
/// `target`'s group in the foreground. A pseudo-terminal manager's handle
/// refers to its subsidiary.
///
/// `target` must be the caller or its pending child, or this returns
/// `UnknownObject`. Does nothing if the terminal already controls `target`'s
/// session. Otherwise returns `PolicyDenied` if `target` leads no session, its
/// session already has a controlling terminal, the terminal controls another
/// session or is assigned to another top-level PID namespace (see
/// [`TerminalEndpoint::assign_to`]), or `terminal` is not open for
/// reading. A session whose terminal hung up can acquire another. Fails with
/// [`ProcessGroupError::NotControllingTerminal`] if `terminal` refers to no
/// terminal.
#[cfg(test)]
fn set_controlling_terminal(
    process: &BrokerProcess,
    target: ProcessId,
    terminal: ObjectHandle,
) -> Result<ProcessGroupResult<()>> {
    let Some((terminal, readable)) = crate::fs::handle_terminal_access(process, terminal)? else {
        return Ok(Err(ProcessGroupError::NotControllingTerminal));
    };
    let terminal = terminal.subsidiary().unwrap_or(terminal);
    let associated = {
        let _tree = process.core.process_tree_lock.lock();
        if target == process.id() {
            associate(process, &terminal, readable)
        } else {
            // The child cannot start, and so leave its session, before the
            // terminal controls it.
            process.with_pending_child(target, |child| associate(child, &terminal, readable))?
        }
    }?;
    if associated {
        attach(process, &terminal);
    }
    Ok(Ok(()))
}

fn fd_terminal(
    process: &BrokerProcess,
    fd: GuestFd,
) -> Result<Option<(Arc<dyn TerminalEndpoint>, bool)>> {
    match process.fd_file(fd)? {
        Some(file) => file.terminal_access(),
        None => Ok(None),
    }
}

/// Acquires the terminal opened at `fd` for the calling session.
pub fn fd_set_controlling_terminal(
    process: &BrokerProcess,
    fd: GuestFd,
) -> Result<ProcessGroupResult<()>> {
    let Some((terminal, readable)) = fd_terminal(process, fd)? else {
        return Ok(Err(ProcessGroupError::NotControllingTerminal));
    };
    let terminal = terminal.subsidiary().unwrap_or(terminal);
    let associated = {
        let _tree = process.core.process_tree_lock.lock();
        associate(process, &terminal, readable)?
    };
    if associated {
        attach(process, &terminal);
    }
    Ok(Ok(()))
}

/// Delivers a terminal's events to the session it controls, if any.
struct TerminalSink {
    tree_lock: Arc<Mutex<()>>,
    /// The top-level namespace of the session the terminal controls.
    pid_namespace: Weak<PidNamespace>,
    /// The terminal, which holds this sink.
    terminal: Weak<dyn TerminalEndpoint>,
}

impl TerminalEventSink for TerminalSink {
    fn post(&self, events: TerminalEvents) {
        let Some(pid_namespace) = self.pid_namespace.upgrade() else {
            return;
        };
        let targets = {
            // The foreground group and its members cannot change while they
            // are selected.
            let _tree = self.tree_lock.lock();
            let Some(foreground) = pid_namespace
                .controlling_terminals
                .0
                .lock()
                .iter()
                .find(|association| association.is(self.terminal.as_ptr()))
                .map(Association::foreground_group)
            else {
                return;
            };
            let mut targets = pid_namespace.registered_processes();
            targets.retain(|target| target.process_group() == foreground);
            targets
        };
        for target in targets {
            target.signals.post_terminal_events(events);
        }
    }

    /// Ends the terminal's control of its session, if any, and tells the
    /// session's leader. The session keeps its foreground group until its
    /// leader leaves (see [`leader_left`]).
    ///
    /// Like process exit, which can close a manager, this never takes the
    /// process tree lock.
    fn hang_up(&self) {
        let Some(pid_namespace) = self.pid_namespace.upgrade() else {
            return;
        };
        let (_terminal, leader) = {
            let mut associations = pid_namespace.controlling_terminals.0.lock();
            let Some(association) = associations
                .iter_mut()
                .find(|association| association.is(self.terminal.as_ptr()))
            else {
                return;
            };
            // The session's retained IDs cannot yet name another process.
            let leader = association
                .session
                .namespace()
                .processes
                .read()
                .get(&ProcessId(association.session.own_id()))
                .and_then(Weak::upgrade);
            (association.terminal.take(), leader)
        };
        if let Some(leader) = leader {
            leader.signals.post_terminal_events(TerminalEvents::HANGUP);
        }
    }
}

/// Ends the control of the session that `process` leads by its terminal, as
/// `process` exits or fails to start, hanging up the session's foreground
/// group, even if the terminal already hung up.
///
/// Callers hold the process tree lock.
pub(crate) fn leader_left(process: &BrokerProcess) {
    if !process.process_group().is_session_led_by(&process.ids) {
        return;
    }
    let top_level = process.pid_namespace().top_level();
    let association = {
        let mut associations = top_level.controlling_terminals.0.lock();
        let Some(index) = associations
            .iter()
            .position(|association| Arc::ptr_eq(&association.session, &process.ids))
        else {
            return;
        };
        associations.swap_remove(index)
    };
    let foreground = association.foreground_group();
    drop(association.release());
    for target in top_level.registered_processes() {
        if target.process_group() == foreground {
            target.signals.post_terminal_events(TerminalEvents::HANGUP);
        }
    }
}

/// Ends the control of the session that `process` led by its terminal, if it
/// still has one as `process` is cleaned up, which happens when `process` never
/// left through [`leader_left`], as when a root process's connection fails
/// before it starts.
///
/// Signals nobody, since only a started session can have other members, and
/// takes no process tree lock, so a process can be cleaned up under it.
pub(crate) fn leader_cleaned_up(process: &BrokerProcess) {
    let association = {
        let mut associations = process
            .pid_namespace()
            .top_level()
            .controlling_terminals
            .0
            .lock();
        let Some(index) = associations
            .iter()
            .position(|association| Arc::ptr_eq(&association.session, &process.ids))
        else {
            return;
        };
        associations.swap_remove(index)
    };
    drop(association.release());
}

/// Returns the foreground process group of the caller's controlling terminal,
/// given an open handle `terminal` to it, or of any session's controlling
/// terminal, given its pseudo-terminal manager.
#[cfg(test)]
fn get_foreground_group(
    process: &BrokerProcess,
    terminal: ObjectHandle,
) -> Result<ProcessGroupResult<ProcessGroupMembership>> {
    Ok(foreground_group(
        process,
        crate::fs::handle_terminal(process, terminal)?,
    ))
}

/// Reads foreground group membership using the terminal descriptor at `fd`.
pub fn fd_get_foreground_group(
    process: &BrokerProcess,
    fd: GuestFd,
) -> Result<ProcessGroupResult<ProcessGroupMembership>> {
    Ok(foreground_group(
        process,
        fd_terminal(process, fd)?.map(|(terminal, _)| terminal),
    ))
}

fn foreground_group(
    process: &BrokerProcess,
    terminal: Option<Arc<dyn TerminalEndpoint>>,
) -> ProcessGroupResult<ProcessGroupMembership> {
    let Some(terminal) = terminal else {
        return Err(ProcessGroupError::NotControllingTerminal);
    };
    let (terminal, manager) = match terminal.subsidiary() {
        Some(subsidiary) => (subsidiary, true),
        None => (terminal, false),
    };
    let _tree = process.core.process_tree_lock.lock();
    let session = process.process_group().session;
    process
        .pid_namespace()
        .top_level()
        .controlling_terminals
        .0
        .lock()
        .iter()
        .find(|association| {
            association.is(Arc::as_ptr(&terminal))
                && (manager || Arc::ptr_eq(&association.session, &session))
        })
        .map(|association| {
            association
                .foreground_group()
                .group_and_session_ids_in_namespace(process.pid_namespace())
        })
        .ok_or(ProcessGroupError::NotControllingTerminal)
}

/// Makes `process_group` the foreground group of the caller's controlling
/// terminal, given an open handle `terminal` to it or to its pseudo-terminal
/// manager.
///
/// Fails with [`ProcessGroupError::NotControllingTerminal`] if `terminal` does
/// not refer to the caller's controlling terminal, then with
/// [`ProcessGroupError::NoSuchProcessGroup`] if no process is in
/// `process_group`, and then with [`ProcessGroupError::NotInSession`] if
/// `process_group` is in another session.
#[cfg(test)]
fn set_foreground_group(
    process: &BrokerProcess,
    terminal: ObjectHandle,
    process_group: ProcessGroupId,
) -> Result<ProcessGroupResult<()>> {
    Ok(change_foreground_group(
        process,
        crate::fs::handle_terminal(process, terminal)?,
        process_group,
    ))
}

/// Changes foreground group membership using the terminal descriptor at `fd`.
pub fn fd_set_foreground_group(
    process: &BrokerProcess,
    fd: GuestFd,
    process_group: ProcessGroupId,
) -> Result<ProcessGroupResult<()>> {
    Ok(change_foreground_group(
        process,
        fd_terminal(process, fd)?.map(|(terminal, _)| terminal),
        process_group,
    ))
}

fn change_foreground_group(
    process: &BrokerProcess,
    terminal: Option<Arc<dyn TerminalEndpoint>>,
    process_group: ProcessGroupId,
) -> ProcessGroupResult<()> {
    let Some(terminal) = terminal else {
        return Err(ProcessGroupError::NotControllingTerminal);
    };
    let terminal = terminal.subsidiary().unwrap_or(terminal);
    let _tree = process.core.process_tree_lock.lock();
    let caller_group = process.process_group();
    let top_level = process.pid_namespace().top_level();
    // Groups can span nested namespaces, so look in the top-level one. Unlike
    // a signal's, this group is never 0.
    let group = top_level
        .registered_processes()
        .iter()
        .map(|other| other.process_group())
        .find(|group| {
            group.leader.id_in_namespace(process.pid_namespace()) == Some(process_group.0)
        });
    let mut associations = top_level.controlling_terminals.0.lock();
    let Some(association) = associations.iter_mut().find(|association| {
        association.is(Arc::as_ptr(&terminal))
            && Arc::ptr_eq(&association.session, &caller_group.session)
    }) else {
        return Err(ProcessGroupError::NotControllingTerminal);
    };
    let leader = match group {
        None => return Err(ProcessGroupError::NoSuchProcessGroup),
        Some(group) if !group.is_in_same_session(&caller_group) => {
            return Err(ProcessGroupError::NotInSession);
        }
        Some(group) => group.leader,
    };
    leader.retain();
    let previous = core::mem::replace(&mut association.foreground, leader);
    previous.release();
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use litebox_broker_protocol::process::AllocateChildRequest;

    use litebox_broker_protocol::fs::{FileAccessMode, FileError, FileMode, FileOpenFlags};
    use litebox_broker_protocol::process::{ChildSelector, CpuTime, ProcessExitStatus};
    use litebox_broker_protocol::process_group::{ProcessGroupError, ProcessGroupMembership};
    use litebox_broker_protocol::readiness::ReadinessFlags;
    use litebox_broker_protocol::signal::SignalEvent;
    use litebox_broker_protocol::terminal::{TerminalEvents, TerminalOperation, TerminalResponse};
    use litebox_broker_protocol::{ObjectHandle, ProcessGroupId, ProcessId};

    use crate::fs::FileResult;
    use crate::fs::composer::Composer;
    use crate::fs::devices::Devices;
    use crate::fs::resolver::Resolver;
    use crate::id::IdAllocator;
    use crate::random::TestRandomProvider;
    use crate::readiness::ReadinessSink;
    use crate::readiness::tests::TestReadinessSink;
    use crate::stdio::{StdioProvider as _, StdioStream};
    use crate::terminal::TerminalEndpoint;
    use crate::test_platform::TestPlatform;
    use crate::test_support::{
        TestBroker, TestBrokerBuilder, TestStdioProvider, deployment_setting, privileged_subject,
    };
    use crate::{
        BrokerError, BrokerProcess, CallerCredential, ObjectRights, PidNamespace, PolicyEngine,
        Result,
    };

    fn broker() -> TestBroker {
        TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
            deployment_setting(),
        )
        .build()
        .unwrap()
    }

    /// Creates a child of `parent` if given, and otherwise a root of
    /// `broker`.
    fn process(broker: &TestBroker, parent: Option<&BrokerProcess>) -> Arc<BrokerProcess> {
        match parent {
            Some(parent) => parent.create_child(parent.pid_namespace(), false),
            None => broker.create_process(CallerCredential::Unauthenticated),
        }
        .unwrap()
    }

    /// Creates a root of `broker` whose session acquires `terminal`.
    fn root_with_terminal(
        broker: &TestBroker,
        terminal: Option<Arc<dyn TerminalEndpoint>>,
    ) -> Arc<BrokerProcess> {
        broker
            .create_process_with_terminal(CallerCredential::Unauthenticated, terminal)
            .unwrap()
    }

    fn get(process: &BrokerProcess, target: ProcessId) -> Result<ProcessGroupMembership> {
        process.process_info(target).map(|info| info.membership)
    }

    fn membership(
        process_group: &BrokerProcess,
        session: &BrokerProcess,
    ) -> ProcessGroupMembership {
        ProcessGroupMembership {
            process_group: process_group.id().into(),
            session: session.id().into(),
        }
    }

    #[test]
    fn setting_groups_follows_the_session_rules() {
        let broker = broker();
        let root = process(&broker, None);
        let first = process(&broker, Some(&root));
        let second = process(&broker, Some(&root));
        let grandchild = process(&broker, Some(&first));
        let other = process(&broker, None);

        // Only the caller and its children can move, and not session leaders.
        assert_eq!(
            super::set(&root, root.id(), root.id().into()),
            Err(BrokerError::PolicyDenied)
        );
        assert_eq!(
            super::set(&root, grandchild.id(), grandchild.id().into()),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            super::set(&root, other.id(), other.id().into()),
            Err(BrokerError::UnknownObject)
        );

        // A process creates its own group or joins one in its session.
        super::set(&root, first.id(), first.id().into()).unwrap();
        super::set(&root, second.id(), first.id().into()).unwrap();
        assert_eq!(get(&root, second.id()), Ok(membership(&first, &root)));
        super::set(&second, second.id(), root.id().into()).unwrap();
        assert_eq!(get(&root, second.id()), Ok(membership(&root, &root)));
        assert_eq!(
            super::set(&second, second.id(), ProcessGroupId(u32::MAX)),
            Err(BrokerError::PolicyDenied)
        );
        assert_eq!(
            super::set(&second, second.id(), other.id().into()),
            Err(BrokerError::PolicyDenied)
        );
        super::set(&first, grandchild.id(), root.id().into()).unwrap();

        // A child in another session cannot move.
        super::create_session(&grandchild, grandchild.id()).unwrap();
        assert_eq!(
            super::set(&first, grandchild.id(), first.id().into()),
            Err(BrokerError::PolicyDenied)
        );
    }

    #[test]
    fn sessions_are_created_by_processes_not_leading_a_group() {
        let broker = broker();
        let root = process(&broker, None);
        root.complete_start().unwrap();
        let child = process(&broker, Some(&root));

        assert_eq!(
            super::create_session(&root, root.id()),
            Err(BrokerError::PolicyDenied)
        );
        // Only the caller and its pending child can be targeted.
        assert_eq!(
            super::create_session(&root, child.id()),
            Err(BrokerError::UnknownObject)
        );
        let pending = root
            .allocate_child_process(AllocateChildRequest::default())
            .unwrap()
            .process_id;
        super::create_session(&root, pending).unwrap();
        assert_eq!(
            get(&root, pending),
            Ok(ProcessGroupMembership {
                process_group: pending.into(),
                session: pending.into(),
            })
        );

        // A group keeps its ID while another process is in it.
        super::set(&root, child.id(), child.id().into()).unwrap();
        let grandchild = process(&broker, Some(&child));
        super::set(&child, child.id(), root.id().into()).unwrap();
        assert_eq!(
            super::create_session(&child, child.id()),
            Err(BrokerError::PolicyDenied)
        );
        super::set(&child, grandchild.id(), root.id().into()).unwrap();
        super::create_session(&child, child.id()).unwrap();
        assert_eq!(get(&root, child.id()), Ok(membership(&child, &child)));
    }

    #[test]
    fn group_and_session_ids_are_not_reused_while_in_use() {
        let broker = broker();
        *broker.pid_namespace.id_allocator.lock() = IdAllocator::new(6).unwrap();
        let allocate = |parent: Option<&BrokerProcess>| match parent {
            Some(parent) => parent.create_child(parent.pid_namespace(), false),
            None => broker.create_process(CallerCredential::Unauthenticated),
        };
        let leader = allocate(None).unwrap();
        leader.complete_start().unwrap();
        let member = allocate(Some(&leader)).unwrap();
        member.complete_start().unwrap();
        let leader_id = leader.id();
        leader.retire(true);
        leader
            .complete_exit(ProcessExitStatus::Exited { code: 0 }, CpuTime::default())
            .unwrap();
        drop(leader);
        let other = allocate(None).unwrap();

        // The leader's ID stays allocated while its group and session exist.
        assert_eq!(
            allocate(None).map(|process| process.id()),
            Err(BrokerError::ResourceExhausted)
        );
        assert_eq!(
            get(&other, member.id()),
            Ok(ProcessGroupMembership {
                process_group: leader_id.into(),
                session: leader_id.into(),
            })
        );
        super::create_session(&member, member.id()).unwrap();
        assert_eq!(allocate(None).unwrap().id(), leader_id);
    }

    #[test]
    fn terminal_events_reach_only_the_foreground_group_and_coalesce() {
        let stdio = TestStdioProvider::default().with_controlling_terminal();
        let broker = broker();
        let root = root_with_terminal(&broker, stdio.terminal());
        let child = process(&broker, Some(&root));
        let background = process(&broker, Some(&root));
        super::set(&root, background.id(), background.id().into()).unwrap();
        let other_root = process(&broker, None);
        let handles = [&root, &child, &background, &other_root].map(|process| {
            crate::signal::open(process, Arc::new(TestReadinessSink::default())).unwrap()
        });
        stdio.post_terminal_events(TerminalEvents::INTERRUPT);
        stdio.post_terminal_events(TerminalEvents::INTERRUPT);
        stdio.post_terminal_events(TerminalEvents::RESIZE);
        for (process, handle) in [(&root, handles[0]), (&child, handles[1])] {
            assert_eq!(process.check_readiness(handle), Ok(ReadinessFlags::READ));
            assert_eq!(
                crate::signal::take(process, handle),
                Ok(SignalEvent::Terminal(
                    TerminalEvents::INTERRUPT | TerminalEvents::RESIZE
                ))
            );
            assert_eq!(
                crate::signal::take(process, handle),
                Err(BrokerError::WouldBlock)
            );
        }
        for (process, handle) in [(&background, handles[2]), (&other_root, handles[3])] {
            assert_eq!(
                crate::signal::take(process, handle),
                Err(BrokerError::WouldBlock)
            );
        }
    }

    /// Returns a broker whose `/dev/tty` is the terminal that the returned
    /// provider serves, for a session that acquires it, and where
    /// `/other/stdout` is another terminal.
    fn terminal_broker() -> (TestBroker, Arc<TestStdioProvider>) {
        let (broker, stdio, _other) = terminal_broker_with_other();
        (broker, stdio)
    }

    fn terminal_broker_with_other() -> (TestBroker, Arc<TestStdioProvider>, Arc<TestStdioProvider>)
    {
        let stdio = Arc::new(TestStdioProvider::default().with_controlling_terminal());
        let devices = |stdio: Arc<TestStdioProvider>| {
            move |allocator| Devices::new(allocator, stdio, Arc::new(TestRandomProvider))
        };
        let other = Arc::new(TestStdioProvider::default().with_terminal(StdioStream::Stdout));
        let fs = Composer::<TestPlatform>::builder(crate::test_support::FILE_SERVICE)
            .mount("/dev", devices(Arc::clone(&stdio)))
            .mount("/other", devices(Arc::clone(&other)))
            .build()
            .unwrap();
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
            deployment_setting(),
        )
        .with_file_service(Arc::new(Resolver::<TestPlatform, _>::new(fs)))
        .build()
        .unwrap();
        (broker, stdio, other)
    }

    fn open(process: &BrokerProcess, path: &str, flags: FileOpenFlags) -> ObjectHandle {
        open_for(process, path, FileAccessMode::ReadWrite, flags).unwrap()
    }

    fn open_for(
        process: &BrokerProcess,
        path: &str,
        access: FileAccessMode,
        flags: FileOpenFlags,
    ) -> FileResult<ObjectHandle> {
        let sink: Arc<dyn ReadinessSink> = Arc::new(TestReadinessSink::default());
        let subject = privileged_subject(process);
        let handle = crate::fs::open(
            process,
            None,
            path,
            subject,
            access,
            flags,
            FileMode::empty(),
            &sink,
        )
        .unwrap();
        process.close_object_reference(subject).unwrap();
        handle
    }

    fn signals(process: &BrokerProcess) -> ObjectHandle {
        crate::signal::open(process, Arc::new(TestReadinessSink::default())).unwrap()
    }

    fn assert_signalled(process: &BrokerProcess, handle: ObjectHandle, events: TerminalEvents) {
        assert_eq!(
            crate::signal::take(process, handle),
            Ok(SignalEvent::Terminal(events))
        );
        assert_eq!(
            crate::signal::take(process, handle),
            Err(BrokerError::WouldBlock)
        );
    }

    fn assert_not_signalled(process: &BrokerProcess, handle: ObjectHandle) {
        assert_eq!(
            crate::signal::take(process, handle),
            Err(BrokerError::WouldBlock)
        );
    }

    #[test]
    fn the_session_moves_terminal_events_to_its_foreground_group() {
        let (broker, stdio) = terminal_broker();
        let root = root_with_terminal(&broker, stdio.terminal());
        let job = process(&broker, Some(&root));
        super::set(&root, job.id(), job.id().into()).unwrap();
        let detached = process(&broker, Some(&root));
        super::create_session(&detached, detached.id()).unwrap();
        let other_root = process(&broker, None);
        let [root_tty, job_tty] =
            [&root, &job].map(|process| open(process, "/dev/tty", FileOpenFlags::NONE));

        // The first root's group starts in the foreground.
        assert_eq!(
            super::get_foreground_group(&job, job_tty),
            Ok(Ok(membership(&root, &root)))
        );
        // A terminal controls only its session, which alone can open it as
        // `/dev/tty`.
        for process in [&detached, &other_root] {
            assert_eq!(
                open_for(
                    process,
                    "/dev/tty",
                    FileAccessMode::ReadWrite,
                    FileOpenFlags::NONE
                ),
                Err(FileError::NoSuchDevice)
            );
        }
        let other = |process| {
            open(
                process,
                "/other/stdout",
                FileOpenFlags::NO_CONTROLLING_TERMINAL,
            )
        };
        for (process, terminal) in [
            (&detached, other(&detached)),
            (&other_root, other(&other_root)),
            (&root, other(&root)),
            (&root, open(&root, "/dev/stdout", FileOpenFlags::NONE)),
            (&root, open(&root, "/dev/tty", FileOpenFlags::PATH)),
        ] {
            assert_eq!(
                super::get_foreground_group(process, terminal),
                Ok(Err(ProcessGroupError::NotControllingTerminal))
            );
            assert_eq!(
                super::set_foreground_group(process, terminal, root.id().into()),
                Ok(Err(ProcessGroupError::NotControllingTerminal))
            );
        }
        // Only an existing group in the session can be in the foreground.
        for (process_group, error) in [
            (detached.id().into(), ProcessGroupError::NotInSession),
            (other_root.id().into(), ProcessGroupError::NotInSession),
            (
                ProcessGroupId(u32::MAX),
                ProcessGroupError::NoSuchProcessGroup,
            ),
            (ProcessGroupId(0), ProcessGroupError::NoSuchProcessGroup),
        ] {
            assert_eq!(
                super::set_foreground_group(&root, root_tty, process_group),
                Ok(Err(error))
            );
        }
        assert_eq!(
            super::set_foreground_group(&job, job_tty, job.id().into()),
            Ok(Ok(()))
        );
        assert_eq!(
            super::get_foreground_group(&root, root_tty),
            Ok(Ok(membership(&job, &root)))
        );

        let handles = [&root, &job].map(|process| {
            crate::signal::open(process, Arc::new(TestReadinessSink::default())).unwrap()
        });
        stdio.post_terminal_events(TerminalEvents::INTERRUPT);
        assert_eq!(
            crate::signal::take(&job, handles[1]),
            Ok(SignalEvent::Terminal(TerminalEvents::INTERRUPT))
        );
        assert_eq!(
            crate::signal::take(&root, handles[0]),
            Err(BrokerError::WouldBlock)
        );
    }

    #[test]
    fn the_foreground_group_keeps_its_id_while_in_the_foreground() {
        let (broker, stdio) = terminal_broker();
        *broker.pid_namespace.id_allocator.lock() = IdAllocator::new(6).unwrap();
        let allocate = |parent: Option<&BrokerProcess>| match parent {
            Some(parent) => parent.create_child(parent.pid_namespace(), false),
            None => broker.create_process(CallerCredential::Unauthenticated),
        };
        let root = allocate(None).unwrap();
        root.complete_start().unwrap();
        super::acquire(&root, &stdio.terminal().unwrap()).unwrap();
        let tty = open(&root, "/dev/tty", FileOpenFlags::NONE);
        let job = allocate(Some(&root)).unwrap();
        job.complete_start().unwrap();
        let job_id = job.id();
        super::set(&root, job_id, job_id.into()).unwrap();
        assert_eq!(
            super::set_foreground_group(&root, tty, job_id.into()),
            Ok(Ok(()))
        );
        job.retire(true);
        job.complete_exit(ProcessExitStatus::Exited { code: 0 }, CpuTime::default())
            .unwrap();
        drop(job);
        root.collect_child_exit(ChildSelector::Process(job_id))
            .unwrap();
        let other = allocate(None).unwrap();

        // The exited job's group stays in the foreground until the session
        // moves another group there.
        assert_eq!(
            allocate(None).map(|process| process.id()),
            Err(BrokerError::ResourceExhausted)
        );
        assert_eq!(
            super::set_foreground_group(&root, tty, root.id().into()),
            Ok(Ok(()))
        );
        assert_eq!(allocate(None).unwrap().id(), job_id);
        drop(other);
    }

    #[test]
    fn a_session_leader_acquires_a_terminal_it_opens_for_reading() {
        let (broker, stdio, other) = terminal_broker_with_other();
        let root = root_with_terminal(&broker, stdio.terminal());
        let leader = process(&broker, None);
        let member = process(&broker, Some(&leader));
        let second = process(&broker, None);
        let open_other =
            |process, access, flags| open_for(process, "/other/stdout", access, flags).unwrap();
        let no_tty = |process: &BrokerProcess| {
            open_for(
                process,
                "/dev/tty",
                FileAccessMode::ReadWrite,
                FileOpenFlags::NONE,
            )
        };

        // Only a session leader without a terminal acquires one, by opening it
        // for reading without `NO_CONTROLLING_TERMINAL`.
        let member_terminal = open_other(&member, FileAccessMode::ReadWrite, FileOpenFlags::NONE);
        open_other(&leader, FileAccessMode::WriteOnly, FileOpenFlags::NONE);
        open_other(
            &leader,
            FileAccessMode::ReadWrite,
            FileOpenFlags::NO_CONTROLLING_TERMINAL,
        );
        open_other(&root, FileAccessMode::ReadWrite, FileOpenFlags::NONE);
        assert_eq!(no_tty(&member), Err(FileError::NoSuchDevice));
        assert_eq!(
            super::get_foreground_group(&member, member_terminal),
            Ok(Err(ProcessGroupError::NotControllingTerminal))
        );
        open_other(&leader, FileAccessMode::ReadOnly, FileOpenFlags::NONE);
        assert_eq!(
            super::get_foreground_group(&member, member_terminal),
            Ok(Ok(membership(&leader, &leader)))
        );
        // A terminal controls one session at a time.
        open_other(&second, FileAccessMode::ReadWrite, FileOpenFlags::NONE);
        assert_eq!(no_tty(&second), Err(FileError::NoSuchDevice));

        // The session's members reach it as `/dev/tty`, and it signals the
        // session's foreground group.
        let tty = open(&member, "/dev/tty", FileOpenFlags::NONE);
        assert_eq!(crate::fs::write(&member, tty, b"tty", None), Ok(Ok(3)));
        assert_eq!(other.terminal_writes(), [b"tty".to_vec()]);
        let handles = [&leader, &member, &root, &second].map(|process| signals(process));
        other.post_terminal_events(TerminalEvents::INTERRUPT);
        assert_signalled(&leader, handles[0], TerminalEvents::INTERRUPT);
        assert_signalled(&member, handles[1], TerminalEvents::INTERRUPT);
        assert_not_signalled(&root, handles[2]);
        assert_not_signalled(&second, handles[3]);
    }

    #[test]
    fn setting_the_controlling_terminal_follows_the_session_rules() {
        let (broker, stdio) = terminal_broker();
        let root = root_with_terminal(&broker, stdio.terminal());
        root.complete_start().unwrap();
        let leader = process(&broker, None);
        leader.complete_start().unwrap();
        let member = process(&broker, Some(&leader));
        let second = process(&broker, None);
        let other = |process| {
            open(
                process,
                "/other/stdout",
                FileOpenFlags::NO_CONTROLLING_TERMINAL,
            )
        };

        // Only a session leader without a terminal can acquire one that
        // controls no other session, through a handle open for reading.
        for (process, target, terminal) in [
            (&member, member.id(), other(&member)),
            (&root, root.id(), other(&root)),
            (
                &leader,
                leader.id(),
                open_for(
                    &leader,
                    "/other/stdout",
                    FileAccessMode::WriteOnly,
                    FileOpenFlags::NONE,
                )
                .unwrap(),
            ),
        ] {
            assert_eq!(
                super::set_controlling_terminal(process, target, terminal),
                Err(BrokerError::PolicyDenied)
            );
        }
        assert_eq!(
            super::set_controlling_terminal(&leader, member.id(), other(&leader)),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            super::set_controlling_terminal(
                &leader,
                leader.id(),
                open(&leader, "/dev/stdout", FileOpenFlags::NONE)
            ),
            Ok(Err(ProcessGroupError::NotControllingTerminal))
        );
        let terminal = other(&leader);
        for _ in 0..2 {
            assert_eq!(
                super::set_controlling_terminal(&leader, leader.id(), terminal),
                Ok(Ok(()))
            );
        }
        assert_eq!(
            super::get_foreground_group(&member, other(&member)),
            Ok(Ok(membership(&leader, &leader)))
        );
        assert_eq!(
            super::set_controlling_terminal(&second, second.id(), other(&second)),
            Err(BrokerError::PolicyDenied)
        );

        // A pending child that leads a session can acquire a terminal before
        // it starts, here through a pseudo-terminal manager.
        let manager = open(&root, "/dev/ptmx", FileOpenFlags::NONE);
        let pending = root
            .allocate_child_process(AllocateChildRequest::default())
            .unwrap()
            .process_id;
        assert_eq!(
            super::set_controlling_terminal(&root, pending, manager),
            Err(BrokerError::PolicyDenied)
        );
        super::create_session(&root, pending).unwrap();
        assert_eq!(
            super::set_controlling_terminal(&root, pending, manager),
            Ok(Ok(()))
        );
        assert_eq!(
            super::get_foreground_group(&root, manager),
            Ok(Ok(ProcessGroupMembership {
                process_group: pending.into(),
                session: pending.into(),
            }))
        );
    }

    #[test]
    fn a_pseudo_terminal_controls_a_session_until_its_manager_closes() {
        let (broker, stdio) = terminal_broker();
        let root = root_with_terminal(&broker, stdio.terminal());
        let leader = process(&broker, Some(&root));
        leader.complete_start().unwrap();
        super::create_session(&leader, leader.id()).unwrap();
        let job = process(&broker, Some(&leader));
        job.complete_start().unwrap();
        super::set(&leader, job.id(), job.id().into()).unwrap();
        let manager = open(&root, "/dev/ptmx", FileOpenFlags::NONE);
        assert_eq!(
            crate::fs::terminal_control(
                &root,
                manager,
                TerminalOperation::SetSubsidiaryLock(false)
            ),
            Ok(Ok(TerminalResponse::Done))
        );

        // Opening a manager never acquires it, while opening its subsidiary
        // does.
        let leader_manager = open(&leader, "/dev/ptmx", FileOpenFlags::NONE);
        assert_eq!(
            super::get_foreground_group(&leader, leader_manager),
            Ok(Err(ProcessGroupError::NotControllingTerminal))
        );
        let subsidiary = open(&leader, "/dev/pts/0", FileOpenFlags::NONE);
        // Through the manager, any process can see the foreground group, but
        // only the session's processes can change it.
        assert_eq!(
            super::get_foreground_group(&root, manager),
            Ok(Ok(membership(&leader, &leader)))
        );
        assert_eq!(
            super::set_foreground_group(&root, manager, job.id().into()),
            Ok(Err(ProcessGroupError::NotControllingTerminal))
        );
        let job_manager = root
            .duplicate_object_references_to(&[manager], &job)
            .unwrap()[0];
        assert_eq!(
            super::set_foreground_group(&job, job_manager, job.id().into()),
            Ok(Ok(()))
        );
        assert_eq!(
            super::get_foreground_group(&leader, subsidiary),
            Ok(Ok(membership(&job, &leader)))
        );

        // `/dev/tty` reaches the subsidiary, and the manager's input signals
        // the foreground group.
        let tty = open(&job, "/dev/tty", FileOpenFlags::NONE);
        assert_eq!(crate::fs::write(&job, tty, b"out", None), Ok(Ok(3)));
        let mut output = [0; 8];
        assert_eq!(
            crate::fs::read(&root, manager, &mut output, None),
            Ok(Ok(3))
        );
        assert_eq!(&output[..3], b"out");
        let handles = [&leader, &job].map(|process| signals(process));
        assert_eq!(crate::fs::write(&root, manager, b"\x03", None), Ok(Ok(1)));
        assert_not_signalled(&leader, handles[0]);
        assert_signalled(&job, handles[1], TerminalEvents::INTERRUPT);

        // Closing the manager hangs up the subsidiary, which tells the leader
        // and stops controlling the session.
        root.close_object_reference(manager).unwrap();
        job.close_object_reference(job_manager).unwrap();
        assert_signalled(&leader, handles[0], TerminalEvents::HANGUP);
        assert_not_signalled(&job, handles[1]);
        assert_eq!(
            super::get_foreground_group(&leader, subsidiary),
            Ok(Err(ProcessGroupError::NotControllingTerminal))
        );
        assert_eq!(
            open_for(
                &job,
                "/dev/tty",
                FileAccessMode::ReadWrite,
                FileOpenFlags::NONE
            ),
            Err(FileError::NoSuchDevice)
        );

        // Like Linux, the session keeps its foreground group, which hears the
        // leader leave.
        leader.retire(true);
        leader
            .complete_exit(ProcessExitStatus::Exited { code: 0 }, CpuTime::default())
            .unwrap();
        assert_signalled(&job, handles[1], TerminalEvents::HANGUP);
    }

    #[test]
    fn a_root_terminal_belongs_to_the_roots_pid_namespace() {
        let (broker, stdio, other) = terminal_broker_with_other();
        let [bare, sibling] = [(); 2].map(|()| {
            broker.with_pid_namespace(Arc::new(PidNamespace::new(&broker.core).unwrap()))
        });
        let tty = |process| {
            open_for(
                process,
                "/dev/tty",
                FileAccessMode::ReadWrite,
                FileOpenFlags::NONE,
            )
        };

        // A root's session acquires only the terminal it is given.
        let bare_root = process(&bare, None);
        assert_eq!(tty(&bare_root), Err(FileError::NoSuchDevice));
        let sibling_root = root_with_terminal(&sibling, other.terminal());
        let root = root_with_terminal(&broker, stdio.terminal());
        for root in [&sibling_root, &root] {
            let terminal = tty(root).unwrap();
            assert_eq!(
                super::get_foreground_group(root, terminal),
                Ok(Ok(membership(root, root)))
            );
        }

        // No session in another namespace acquires that terminal.
        let leader = process(&broker, None);
        let terminal = open(&leader, "/other/stdout", FileOpenFlags::NONE);
        assert_eq!(
            super::get_foreground_group(&leader, terminal),
            Ok(Err(ProcessGroupError::NotControllingTerminal))
        );
        assert_eq!(
            super::set_controlling_terminal(&leader, leader.id(), terminal),
            Err(BrokerError::PolicyDenied)
        );
    }

    #[test]
    fn creating_a_root_fails_if_its_session_cannot_acquire_its_terminal() {
        let (broker, stdio, other) = terminal_broker_with_other();
        let pid_namespace = Arc::new(PidNamespace::new(&broker.core).unwrap());
        let sibling = broker.with_pid_namespace(Arc::clone(&pid_namespace));
        let root = root_with_terminal(&broker, stdio.terminal());
        let manager = open(&root, "/dev/ptmx", FileOpenFlags::NONE);
        let manager = crate::fs::handle_terminal(&root, manager).unwrap().unwrap();

        // The terminal is assigned to another PID namespace, or is a
        // pseudo-terminal manager.
        for terminal in [stdio.terminal(), Some(manager)] {
            assert_eq!(
                sibling
                    .create_process_with_terminal(CallerCredential::Unauthenticated, terminal)
                    .map(|process| process.id()),
                Err(BrokerError::PolicyDenied)
            );
        }

        // A root doesn't become the first process if it can't acquire its terminal.
        let first_process = root_with_terminal(&sibling, other.terminal());
        assert!(pid_namespace.is_first_process(&first_process));
    }

    #[test]
    fn a_pseudo_terminal_belongs_to_the_pid_namespace_that_first_acquires_it() {
        let fs = Composer::<TestPlatform>::builder(crate::test_support::FILE_SERVICE)
            .mount("/dev", |allocator| {
                Devices::new(
                    allocator,
                    Arc::new(TestStdioProvider::default()),
                    Arc::new(TestRandomProvider),
                )
            })
            .build()
            .unwrap();
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all()),
            deployment_setting(),
        )
        .with_file_service(Arc::new(Resolver::<TestPlatform, _>::new(fs)))
        .build()
        .unwrap();
        let sibling = broker.with_pid_namespace(Arc::new(PidNamespace::new(&broker.core).unwrap()));
        let outsider = process(&broker, None);
        let leader = process(&sibling, None);
        let manager = open(&outsider, "/dev/ptmx", FileOpenFlags::NONE);
        assert_eq!(
            crate::fs::terminal_control(
                &outsider,
                manager,
                TerminalOperation::SetSubsidiaryLock(false)
            ),
            Ok(Ok(TerminalResponse::Done))
        );

        // A failed acquisition leaves the subsidiary to whichever namespace
        // acquires it first.
        let write_only = open_for(
            &outsider,
            "/dev/pts/0",
            FileAccessMode::WriteOnly,
            FileOpenFlags::NONE,
        )
        .unwrap();
        assert_eq!(
            super::set_controlling_terminal(&outsider, outsider.id(), write_only),
            Err(BrokerError::PolicyDenied)
        );
        let subsidiary = open(&leader, "/dev/pts/0", FileOpenFlags::NONE);
        assert_eq!(
            super::get_foreground_group(&leader, subsidiary),
            Ok(Ok(membership(&leader, &leader)))
        );

        // A session leader in another namespace can use the subsidiary but
        // never acquires it, even through its manager.
        let outsider_subsidiary = open(&outsider, "/dev/pts/0", FileOpenFlags::NONE);
        assert_eq!(
            super::get_foreground_group(&outsider, outsider_subsidiary),
            Ok(Err(ProcessGroupError::NotControllingTerminal))
        );
        for handle in [outsider_subsidiary, manager] {
            assert_eq!(
                super::set_controlling_terminal(&outsider, outsider.id(), handle),
                Err(BrokerError::PolicyDenied)
            );
        }
    }

    #[test]
    fn dev_tty_holds_a_pseudo_terminal_open_and_hangs_up_late_sessions() {
        let (broker, stdio) = terminal_broker();
        let root = root_with_terminal(&broker, stdio.terminal());
        let [leader, late] = [(); 2].map(|()| {
            let leader = process(&broker, Some(&root));
            super::create_session(&leader, leader.id()).unwrap();
            leader
        });
        let manager = open(&root, "/dev/ptmx", FileOpenFlags::NONE);
        assert_eq!(
            crate::fs::terminal_control(
                &root,
                manager,
                TerminalOperation::SetSubsidiaryLock(false)
            ),
            Ok(Ok(TerminalResponse::Done))
        );
        let subsidiary = open(&leader, "/dev/pts/0", FileOpenFlags::NONE);

        // `/dev/tty` keeps the subsidiary open after its other files close.
        let tty = open(&leader, "/dev/tty", FileOpenFlags::NONE);
        leader.close_object_reference(subsidiary).unwrap();
        let mut output = [0; 8];
        assert_eq!(
            crate::fs::read(&root, manager, &mut output, None),
            Err(BrokerError::WouldBlock)
        );
        leader.close_object_reference(tty).unwrap();
        assert_eq!(
            crate::fs::read(&root, manager, &mut output, None),
            Ok(Err(FileError::Io))
        );

        // A subsidiary that starts controlling a session after hanging up
        // hangs up that session too.
        let late_subsidiary = open(&late, "/dev/pts/0", FileOpenFlags::NO_CONTROLLING_TERMINAL);
        let handles = [&leader, &late].map(|process| signals(process));
        root.close_object_reference(manager).unwrap();
        assert_signalled(&leader, handles[0], TerminalEvents::HANGUP);
        assert_not_signalled(&late, handles[1]);
        assert_eq!(
            super::set_controlling_terminal(&late, late.id(), late_subsidiary),
            Ok(Ok(()))
        );
        assert_signalled(&late, handles[1], TerminalEvents::HANGUP);
        assert_eq!(
            super::get_foreground_group(&late, late_subsidiary),
            Ok(Err(ProcessGroupError::NotControllingTerminal))
        );

        // The session can then acquire another terminal.
        let manager = open(&root, "/dev/ptmx", FileOpenFlags::NONE);
        assert_eq!(
            crate::fs::terminal_control(
                &root,
                manager,
                TerminalOperation::SetSubsidiaryLock(false)
            ),
            Ok(Ok(TerminalResponse::Done))
        );
        let next = open(&late, "/dev/pts/1", FileOpenFlags::NONE);
        assert_eq!(
            super::get_foreground_group(&late, next),
            Ok(Ok(membership(&late, &late)))
        );
    }

    #[test]
    fn a_root_dropped_before_starting_releases_its_terminal() {
        let (broker, _stdio, other) = terminal_broker_with_other();
        // As when the root's connection fails before it starts.
        let root = root_with_terminal(&broker, other.terminal());
        root.retire(true);
        drop(root);
        let next = process(&broker, None);
        open(&next, "/other/stdout", FileOpenFlags::NONE);
        let tty = open(&next, "/dev/tty", FileOpenFlags::NONE);
        assert_eq!(
            super::get_foreground_group(&next, tty),
            Ok(Ok(membership(&next, &next)))
        );
    }

    #[test]
    fn the_foreground_group_hears_its_session_leader_exit() {
        let (broker, stdio) = terminal_broker();
        let _root = root_with_terminal(&broker, stdio.terminal());
        let leader = process(&broker, None);
        leader.complete_start().unwrap();
        let [member, background] = [(); 2].map(|()| {
            let child = process(&broker, Some(&leader));
            child.complete_start().unwrap();
            child
        });
        super::set(&leader, background.id(), background.id().into()).unwrap();
        let member_terminal = open(&member, "/other/stdout", FileOpenFlags::NONE);
        let leader_terminal = open(&leader, "/other/stdout", FileOpenFlags::NONE);
        let terminal = crate::fs::handle_terminal(&leader, leader_terminal)
            .unwrap()
            .unwrap();
        let handles = [&member, &background].map(|process| signals(process));

        leader.retire(true);
        leader
            .complete_exit(ProcessExitStatus::Exited { code: 0 }, CpuTime::default())
            .unwrap();
        assert_signalled(&member, handles[0], TerminalEvents::HANGUP);
        assert_not_signalled(&background, handles[1]);
        // A leader that left cannot acquire it again, as when an open races
        // its exit, so the session lost its terminal, which another session
        // can acquire.
        assert_eq!(
            super::acquire(&leader, &terminal),
            Err(BrokerError::PolicyDenied)
        );
        assert_eq!(
            super::get_foreground_group(&member, member_terminal),
            Ok(Err(ProcessGroupError::NotControllingTerminal))
        );
        let next = process(&broker, None);
        open(&next, "/other/stdout", FileOpenFlags::NONE);
        let tty = open(&next, "/dev/tty", FileOpenFlags::NONE);
        assert_eq!(
            super::get_foreground_group(&next, tty),
            Ok(Ok(membership(&next, &next)))
        );
    }
}
