// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Path management, permission checks, and open-state operations above [`super::backend`].

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::marker::PhantomData;
use core::sync::atomic::AtomicUsize;

use litebox_broker_protocol::authority::{Privileges, Subject};
use litebox_broker_protocol::fs::{FileLockOperation, MAX_FILE_POSITION, Rights};

use super::flock::LockKey;
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use litebox_platform::sync::RawSyncPrimitivesProvider;

use super::composer::Composer;
use super::errors::{
    FileStatusError, MapSharedError, MkdirError, OpenError, PathError, ReadDirError, ReadError,
    RenameError, ResolutionError, RmdirError, SeekError, SetSecurityError, SetTimesError,
    SymlinkError, SyncError, TruncateError, UnlinkError, WalkError, WriteError,
    open_object_walk_error, open_to_walk_error, walk_error_or,
};
use super::identity::Ownership;
use super::service::HeldObject;
use super::{FileService, SeekWhence};
use super::{
    FileTimeUpdate, FileType, Mode, OFlags, SetFileTimes,
    backend::{
        Caller, DirHandle, Enforcer, FileTerminal, Handle, HandleRef, LinkTarget, PermissionCheck,
        Resolution, ResolvedDir, ResolvedTarget, SeekBehavior,
    },
};
use crate::descriptor::{
    Access, AccessError, CheckedOwnership, FileKind, SecurityChange, SecurityDescriptor,
};
use crate::readiness::ReadinessSource;
use crate::terminal::TerminalEndpoint;

/// Maximum number of symbolic links followed while resolving a single path; following more fails
/// with [`PathError::TooManySymlinks`].
const MAX_SYMLINKS: usize = 40;

/// How many times a security change is authorized and attempted before failing with `Io` when
/// its object's ownership keeps changing under it.
const METADATA_CHANGE_ATTEMPTS: usize = 8;

/// Runs `attempt`, an authorized security change, until it does not fail with
/// [`SetSecurityError::Stale`], at most [`METADATA_CHANGE_ATTEMPTS`] times, then fails with `Io`.
fn retry_stale(
    mut attempt: impl FnMut() -> Result<(), SetSecurityError>,
) -> Result<(), SetSecurityError> {
    for _ in 0..METADATA_CHANGE_ATTEMPTS {
        match attempt() {
            Err(SetSecurityError::Stale) => {}
            result => return result,
        }
    }
    Err(SetSecurityError::Io)
}

/// The broker-core filesystem resolver, generic over its synchronization platform and
/// [`Backend`](super::backend::Backend).
pub struct Resolver<Platform: RawSyncPrimitivesProvider, Backend: super::backend::Backend + 'static>
{
    backend: Backend,
    flocks: Arc<super::flock::FlockTable<Platform>>,
    /// Processes whose mount namespace this view is.
    pub(super) members: AtomicUsize,
    _sync: PhantomData<fn() -> Platform>,
}

impl<Platform: RawSyncPrimitivesProvider, Backend: super::backend::Backend + 'static>
    Resolver<Platform, Backend>
{
    /// Construct a filesystem resolver over `backend`.
    #[must_use]
    pub fn new(backend: Backend) -> Self {
        Self {
            backend,
            flocks: Arc::new(super::flock::FlockTable::new()),
            members: AtomicUsize::new(0),
            _sync: PhantomData,
        }
    }

    fn composer(&self) -> Option<&Composer<Platform>> {
        (&self.backend as &dyn core::any::Any).downcast_ref()
    }

    /// Returns a resolver over a private copy of the mount layout, or `None` if the backend isn't
    /// a [`Composer`]. Advisory locks still conflict across views, and files already open keep
    /// this resolver.
    #[must_use]
    pub(super) fn copy_mount_view(&self) -> Option<Resolver<Platform, Composer<Platform>>> {
        // XXX: An open file keeps the whole view it was opened in, so mounts made there later, with
        // their pins and slots in the shared mount budget, outlive the view's last process until
        // the file closes. Fixing this needs files that hold only their own mount.
        Some(Resolver {
            backend: self.composer()?.copy_mount_view(),
            flocks: Arc::clone(&self.flocks),
            members: AtomicUsize::new(0),
            _sync: PhantomData,
        })
    }

    /// Whether this view contains the object `entry` refers to, where `opener`, a resolver over a
    /// related mount view, opened it, so this resolver may look up from, list, and name it with its
    /// own mounts.
    pub(super) fn shares_object(&self, opener: &Self, entry: &ResolverEntry<Backend>) -> bool {
        self.shares_handle(opener, entry.handle.as_ref())
    }

    /// Whether this view also contains the directory `entry` was opened from, if any, so this
    /// resolver may name the entry under that directory's current name (see
    /// [`Self::shares_object`]).
    pub(super) fn shares_anchor(&self, opener: &Self, entry: &ResolverEntry<Backend>) -> bool {
        entry
            .name
            .anchor
            .as_ref()
            .is_none_or(|anchor| self.shares_handle(opener, HandleRef::Dir(&anchor.dir)))
    }

    fn shares_handle(&self, opener: &Self, handle: HandleRef<'_>) -> bool {
        self.composer()
            .zip(opener.composer())
            .is_some_and(|(this, opener)| this.shares_handle(opener, handle))
    }
}

/// The subject and caller of a pathname operation. Standalone resolvers may use a [`Subject`]
/// alone when there is no broker process. The subject must be canonical (see
/// [`canonicalize_subject`](crate::authority::canonicalize_subject)), as registered subjects are.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    subject: &'a Subject,
    caller: Caller<'a>,
    service: Option<&'a dyn FileService>,
}

impl<'a> Context<'a> {
    pub(super) fn new(subject: &'a Subject, caller: Caller<'a>) -> Self {
        Self {
            subject,
            caller,
            service: None,
        }
    }

    pub(super) fn with_service(self, service: &'a dyn FileService) -> Self {
        Self {
            service: Some(service),
            ..self
        }
    }

    fn object_anchor(&self, object: &HeldObject) -> Result<WalkAnchor, WalkError> {
        let held = object
            .directory()
            .ok_or(PathError::ComponentNotADirectory)?;
        if held.rights.is_empty() {
            return Err(WalkError::Io);
        }
        // XXX: Walking a directory not shared with this mount view is not supported.
        let DirAnchor(anchor) = self
            .service
            .ok_or(WalkError::Io)?
            .object_anchor(&held.file)
            .map_err(|_| WalkError::Io)?;
        anchor.ok_or_else(|| PathError::ComponentNotADirectory.into())
    }

    pub(super) const fn caller(&self) -> Caller<'a> {
        self.caller
    }

    /// Whether the subject holds `privilege`.
    fn has_privilege(&self, privilege: Privileges) -> bool {
        self.subject.privileges.contains(privilege)
    }

    /// Checks `rights` on a component the resolver enforces; `Backend` components pass.
    fn check(&self, permissions: &PermissionCheck, rights: Rights) -> Result<(), AccessError> {
        match &permissions.enforcer {
            Enforcer::Resolver(descriptor) => {
                descriptor.check(self.subject, rights, permissions.read_only)
            }
            Enforcer::Backend => Ok(()),
        }
    }
}

impl<'a> From<&'a Subject> for Context<'a> {
    fn from(subject: &'a Subject) -> Self {
        Self::new(subject, Caller::default())
    }
}

#[derive(Clone)]
struct WalkAnchor {
    dir: DirHandle,
    /// Name recorded when `dir` was opened, used only when the backend cannot name `dir` or
    /// reports it removed (see [`Resolver::handle_path`]). It may be stale after a rename.
    hint: String,
}

/// An open entry captured as the starting point of a relative lookup (see
/// `ResolverEntry::anchor`). Path operations resolve a relative path from their anchor, or from the
/// root without one.
///
/// The inner `None` anchors a non-directory, from which relative lookups fail. It is unrelated to
/// an absent `Option<DirAnchor>`, which resolves from the root.
#[derive(Clone)]
pub struct DirAnchor(Option<WalkAnchor>);

impl DirAnchor {
    pub(super) const NON_DIRECTORY: Self = Self(None);
}

type Walked<'a> = PathOutcome<Option<Resolution<'a>>>;

/// Where a directory entry is, which tells entries apart as far as can be without their statuses
/// (see `Resolver::entry_place`).
#[derive(Clone, Copy, PartialEq)]
enum EntryPlace {
    /// A node of this file type in the mount with this [`Composer::target_mount`]. Binds of one
    /// directory share its nodes, so it takes the node and the mount to identify an entry.
    Node {
        mount: Option<usize>,
        file_type: FileType,
    },
    /// The root of the mount with this index, reached through its one mountpoint in the view.
    MountRoot(usize),
}

pub(super) enum PathOutcome<T> {
    Value(T),
    Object(HeldObject),
}

/// Normalized components relative to a held directory, or to root if unanchored.
#[derive(Clone)]
struct ResolvedPath {
    anchor: Option<WalkAnchor>,
    components: Vec<String>,
}

impl ResolvedPath {
    /// The path as an absolute string, naming any anchor by its recorded hint.
    fn to_absolute(&self) -> String {
        let base = self
            .anchor
            .as_ref()
            .map_or("", |anchor| anchor.hint.trim_end_matches('/'));
        Self::join(String::from(base), &self.components)
    }

    fn join(mut path: String, components: &[String]) -> String {
        for component in components {
            path.push('/');
            path.push_str(component);
        }
        if path.is_empty() {
            return String::from("/");
        }
        path
    }

    fn parent_and_name(&self) -> Option<(Vec<&str>, &str)> {
        let (name, parent) = self.components.split_last()?;
        Some((parent.iter().map(String::as_str).collect(), name.as_str()))
    }
}

impl<Platform: RawSyncPrimitivesProvider, Backend: super::backend::Backend + 'static>
    Resolver<Platform, Backend>
{
    /// Mount a fresh in-memory filesystem on an existing directory, owned by the subject with
    /// mode 1777.
    ///
    /// Without [`Privileges::ACT_AS_OWNER`], the target and every ancestor must be enforced by the
    /// resolver, and the subject must own the target and every restricted-deletion ancestor.
    /// Mounting on the root also needs [`Privileges::CHANGE_ROOT`].
    // XXX(jayb): Once guests can request other mount kinds, replace this with a mount taking the
    // requested kind; the permission checks here are backend-independent.
    pub fn mount_in_mem<'a>(
        &self,
        context: impl Into<Context<'a>>,
        path: &str,
    ) -> Result<(), litebox_broker_protocol::fs::FileError> {
        use super::composer::MountError;
        use super::in_mem::{InMem, InitialNode};
        use super::service::file_walk_error;
        use litebox_broker_protocol::fs::FileError;

        let composer = self.composer();
        let _mount_lock = composer.map(|c| c.mount_lock.lock());
        let context = context.into();
        let subject = context.subject;
        let (path, walked) = self
            .resolve_path(&context, None, path, true, false)
            .map_err(file_walk_error)?;
        if matches!(walked, Walked::Object(_)) || path.anchor.is_some() {
            // XXX: Mount insertion still uses an absolute path, not a held mountpoint.
            return Err(FileError::NotSupported);
        }
        let ResolvedTarget::Dir(target) = self
            .resolve_target(&context, &path, walked)
            .map_err(file_walk_error)?
        else {
            return Err(FileError::NotDirectory);
        };
        if path.components.is_empty() && !context.has_privilege(Privileges::CHANGE_ROOT) {
            return Err(FileError::NotOwner);
        }
        if !context.has_privilege(Privileges::ACT_AS_OWNER) {
            // XXX(jayb): Linux requires CAP_SYS_ADMIN; we let subjects mount over directories
            // they own.
            if !matches!(&target.permissions.enforcer, Enforcer::Resolver(descriptor) if descriptor.is_owned_by(subject))
            {
                return Err(FileError::NotOwner);
            }
            // Overlay walking handles hold its namespace lock; release it before rewalking.
            drop(target);
            // XXX(jayb): Path-based mount can race renames; refusing foreign sticky ancestors is a
            // stopgap.
            for len in 0..path.components.len() {
                let components: Vec<_> =
                    path.components[..len].iter().map(String::as_str).collect();
                let Resolution::Found(ResolvedTarget::Dir(ancestor)) = self
                    .resolve_components(&context, path.anchor.as_ref(), &components)
                    .map_err(|error| file_walk_error(error.error))?
                else {
                    return Err(FileError::NotOwner);
                };
                match &ancestor.permissions.enforcer {
                    Enforcer::Resolver(descriptor)
                        if !descriptor.restricted_deletion() || descriptor.is_owned_by(subject) => {
                    }
                    _ => return Err(FileError::NotOwner),
                }
            }
        }
        let composer = composer.ok_or(FileError::NotSupported)?;
        let shared_memory = composer.runtime_shared_memory();
        composer
            .mount(&path.to_absolute(), |allocator| {
                let in_mem = InMem::<Platform>::new_initialized(
                    [(
                        "/",
                        InitialNode::Directory {
                            mode: Mode::RWXU | Mode::RWXG | Mode::RWXO | Mode::SVTX,
                            owner: Ownership {
                                owner: subject.owner,
                                group: subject.group,
                            },
                        },
                    )],
                    allocator,
                );
                match shared_memory {
                    Some((provider, limit)) => in_mem.with_shared_memory(provider, limit),
                    None => in_mem,
                }
            })
            .map_err(|error| match error {
                MountError::InvalidMountPath => FileError::InvalidPathname,
                MountError::Busy => FileError::Busy,
                MountError::NoSpace => FileError::NoSpace,
            })
    }

    /// Mounts the directory at the absolute path `source` on the directory at the absolute path
    /// `target`, as Linux's `mount(source, target, NULL, MS_BIND, NULL)`, if `source`'s backend
    /// supports it (see [`super::backend::Backend::subtree`]). As on Linux, its files keep their
    /// device and inode numbers. Unlike Linux, the bind is a backend of its own, so a mount made
    /// inside it doesn't keep the directory it covers from being removed or renamed through
    /// `source`.
    ///
    /// Needs [`Privileges::ACT_AS_OWNER`], and [`Privileges::CHANGE_ROOT`] to mount on the root.
    pub fn bind_mount<'a>(
        &self,
        context: impl Into<Context<'a>>,
        source: &str,
        target: &str,
    ) -> Result<(), litebox_broker_protocol::fs::FileError> {
        use super::service::{file_open_error, file_walk_error};
        use litebox_broker_protocol::fs::FileError;

        let composer = self.composer().ok_or(FileError::NotSupported)?;
        let context = context.into();
        // Bind sources are host subtrees, so the Mount owner rule would let non-root graft them.
        if !context.has_privilege(Privileges::ACT_AS_OWNER) {
            return Err(FileError::NotOwner);
        }
        let _mount_lock = composer.mount_lock.lock();
        let (source_path, walked) = self
            .resolve_path(&context, None, source, true, false)
            .map_err(file_walk_error)?;
        if let Walked::Object(object) = &walked
            && object.directory().is_none()
        {
            return Err(FileError::NotDirectory);
        }
        let ResolvedTarget::Dir(dir) = self
            .resolve_target(&context, &source_path, walked)
            .map_err(file_walk_error)?
        else {
            return Err(FileError::NotDirectory);
        };
        let dir = self
            .backend
            .open_dir(dir, OFlags::PATH)
            .map_err(file_open_error)?;
        let (target, walked) = self
            .resolve_path(&context, None, target, true, false)
            .map_err(file_walk_error)?;
        match &walked {
            Walked::Object(object) if object.directory().is_none() => {
                return Err(FileError::NotDirectory);
            }
            Walked::Object(_) => return Err(FileError::NotSupported),
            Walked::Value(_) if target.anchor.is_some() => return Err(FileError::NotSupported),
            Walked::Value(_) => {}
        }
        let ResolvedTarget::Dir(_) = self
            .resolve_target(&context, &target, walked)
            .map_err(file_walk_error)?
        else {
            return Err(FileError::NotDirectory);
        };
        if target.components.is_empty() && !context.has_privilege(Privileges::CHANGE_ROOT) {
            return Err(FileError::NotOwner);
        }
        let backend = composer.bind_source(&dir).map_err(file_open_error)?;
        composer
            .mount_subtree(&target.to_absolute(), backend)
            .map_err(|error| match error {
                super::composer::MountError::InvalidMountPath => FileError::InvalidPathname,
                super::composer::MountError::Busy => FileError::Busy,
                super::composer::MountError::NoSpace => FileError::NoSpace,
            })
    }

    /// Calls `install` with a new view rooted at the mount whose root the absolute path `source`
    /// names (see [`Composer::rerooted_view`]) if the absolute path `target` names the root, with
    /// `/proc` and `/dev` mounted on its directories of those names (see
    /// [`Composer::mount_proc_and_dev`]). The mount lock is held throughout, so no mount, `mkdir`,
    /// `rmdir`, or `rename` in a related view interleaves.
    ///
    /// Needs [`Privileges::CHANGE_ROOT`]. Fails with `NoSpace` if those mounts exhaust the runtime
    /// mount budget, and with the error of a failed lookup of those directories other than a
    /// missing one.
    pub(super) fn with_rerooted_view<'a, T>(
        &self,
        context: impl Into<Context<'a>>,
        source: &str,
        target: &str,
        install: impl FnOnce(Resolver<Platform, Composer<Platform>>) -> T,
    ) -> Result<T, litebox_broker_protocol::fs::FileError> {
        use super::service::{file_open_error, file_walk_error};
        use litebox_broker_protocol::fs::FileError;

        let composer = self.composer().ok_or(FileError::NotSupported)?;
        let context = context.into();
        if !context.has_privilege(Privileges::CHANGE_ROOT) {
            return Err(FileError::NotOwner);
        }
        let _mount_lock = composer.mount_lock.lock();
        // Walked from the root, so that the routes the handles record identify them.
        let open = |path: &str| {
            let (path, walked) = self
                .resolve_path(&context, None, path, true, false)
                .map_err(file_walk_error)?;
            let ResolvedTarget::Dir(dir) = self
                .resolve_target(&context, &path, walked)
                .map_err(file_walk_error)?
            else {
                return Err(FileError::NotDirectory);
            };
            self.backend
                .open_dir(dir, OFlags::PATH)
                .map_err(file_open_error)
        };
        if !Composer::<Platform>::is_root(&open(target)?) {
            return Err(FileError::NotSupported);
        }
        let backend = composer
            .rerooted_view(&open(source)?)
            .ok_or(FileError::InvalidArgument)?;
        let view = Resolver {
            backend,
            flocks: Arc::clone(&self.flocks),
            members: AtomicUsize::new(0),
            _sync: PhantomData,
        };
        // Any other failure fails the move: the root could not get these later.
        let is_dir = |path: &str| match view.file_status(context, None, path, false) {
            Ok(status) => Ok(status.file_type == super::FileType::Directory),
            Err(FileStatusError::PathError(
                PathError::NoSuchFileOrDirectory | PathError::MissingComponent,
            )) => Ok(false),
            Err(error) => Err(super::service::file_status_error(error)),
        };
        view.backend
            .mount_proc_and_dev(is_dir)?
            .map_err(|error| match error {
                super::composer::MountError::NoSpace => FileError::NoSpace,
                _ => FileError::InvalidArgument,
            })?;
        Ok(install(view))
    }

    /// Resolve `path` from `anchor` (or the root) to normalized components, following symbolic
    /// links.
    ///
    /// Also returns the final resolution of the path when its last step was a walk, so callers
    /// need not walk again; a bare `.` resolves to the search-checked walk start. A path ending
    /// in `..`, or in `.` after other components, or with no components at all (`/`), has none;
    /// [`Self::final_resolution`] rewalks those.
    // XXX(jayb): if/when we support chroot, we might need to tweak this to not allow "escaping"
    // outside the chrooted part.
    fn resolve_path(
        &self,
        context: &Context,
        anchor: Option<DirAnchor>,
        path: &str,
        follow_final: bool,
        allow_missing: bool,
    ) -> Result<(ResolvedPath, Walked<'_>), WalkError> {
        if path.is_empty() {
            return Err(PathError::NoSuchFileOrDirectory.into());
        }
        let mut anchor = match anchor.filter(|_| !path.starts_with('/')) {
            Some(DirAnchor(Some(anchor))) => Some(anchor),
            Some(DirAnchor(None)) => return Err(PathError::ComponentNotADirectory.into()),
            None => None,
        };
        let mut pending: VecDeque<String> = path
            .split('/')
            .filter(|part| !part.is_empty())
            .map(String::from)
            .collect();
        let mut require_directory = path.ends_with('/');
        let mut resolved: Vec<String> = Vec::new();
        let mut links = 0;
        // Kept only once nothing is pending, so no walking handle (which may hold a backend
        // lock) outlives its run while another walk starts.
        let mut walked = None;
        // Each run re-resolves from the current walk start (anchor or root), since
        // `Backend::resolve` consumes its starting directory and does not report symlinks
        // mid-walk.
        while let Some(name) = pending.front() {
            match name.as_str() {
                "." => {
                    pending.pop_front();
                    // Any later component checks search permission on the start itself. A
                    // resolution of no components is the start itself, so keep it rather than
                    // walking it again.
                    if resolved.is_empty() && pending.is_empty() {
                        let start = self.walk_start(context, anchor.as_ref())?;
                        self.check_dir_search(context, &start)?;
                        walked = Some(Resolution::Found(ResolvedTarget::Dir(start)));
                    }
                    continue;
                }
                ".." => {
                    pending.pop_front();
                    // The remaining prefix was already resolved (and search-checked) above.
                    if resolved.pop().is_none() {
                        self.check_start_search(context, anchor.as_ref())?;
                        if let Some(base) = &mut anchor {
                            // TODO: on backends that reach directories by path (the overlay
                            // re-resolves the parent through every layer, and each 9P step is a
                            // server round trip), a run of leading `..` re-walks once per step.
                            // Consider caching parents per namespace generation.
                            match self.backend.parent_dir(context.caller, &base.dir)? {
                                Some(parent) => {
                                    base.dir = parent;
                                    base.hint.truncate(base.hint.rfind('/').unwrap_or(0));
                                }
                                None => anchor = None,
                            }
                        }
                    }
                    continue;
                }
                _ => {}
            }
            let run_len = pending
                .iter()
                .take_while(|part| !matches!(part.as_str(), "." | ".."))
                .count();
            let run_start = resolved.len();
            resolved.extend(pending.drain(..run_len));
            let mut end = resolved.len();
            let resolution = loop {
                let components: Vec<_> = resolved[..end].iter().map(String::as_str).collect();
                match self.resolve_components(context, anchor.as_ref(), &components) {
                    // Retry from the failing child's parent so a mid-run symlink gets followed.
                    Err(ResolutionError {
                        component,
                        error: WalkError::PathError(PathError::ComponentNotADirectory),
                    }) if end > run_start + 1 => {
                        end = component
                            .filter(|&index| run_start < index && index < end)
                            .unwrap_or(end - 1);
                    }
                    result => break result.map_err(|error| error.error)?,
                }
            };
            for part in resolved.drain(end..).rev() {
                pending.push_front(part);
            }
            let final_component = pending.is_empty();
            match resolution {
                Resolution::Found(ResolvedTarget::Dir(dir)) => {
                    if final_component {
                        walked = Some(Resolution::Found(ResolvedTarget::Dir(dir)));
                    } else {
                        // `sub/../f` must still require search permission on `sub`.
                        self.check_dir_search(context, &dir)?;
                    }
                }
                Resolution::Found(ResolvedTarget::File(file))
                    if file.file_type() == FileType::SymbolicLink =>
                {
                    if final_component && !follow_final && !require_directory {
                        walked = Some(Resolution::Found(ResolvedTarget::File(file)));
                        break;
                    }
                    // TODO(jayb): add a resolved-file read_link to avoid re-resolving the parent.
                    drop(file);
                    links += 1;
                    if links > MAX_SYMLINKS {
                        return Err(PathError::TooManySymlinks.into());
                    }
                    let name = resolved
                        .pop()
                        .expect("symlink is the last resolved component");
                    let parent_components: Vec<_> = resolved.iter().map(String::as_str).collect();
                    let Resolution::Found(ResolvedTarget::Dir(parent)) = self
                        .resolve_components(context, anchor.as_ref(), &parent_components)
                        .map_err(|error| error.error)?
                    else {
                        return Err(PathError::MissingComponent.into());
                    };
                    let target = self
                        .backend
                        .follow_link_at(context.caller, &parent, &name)?;
                    // The link's parent may hold a backend lock also needed by the destination.
                    drop(parent);
                    let target = match target {
                        LinkTarget::Path(target) => target,
                        LinkTarget::Object(object) => {
                            if final_component {
                                if require_directory && object.directory().is_none() {
                                    return Err(PathError::ComponentNotADirectory.into());
                                }
                                return Ok((
                                    ResolvedPath {
                                        anchor,
                                        components: resolved,
                                    },
                                    Walked::Object(object),
                                ));
                            }
                            anchor = Some(context.object_anchor(&object)?);
                            resolved.clear();
                            continue;
                        }
                    };
                    if target.starts_with('/') {
                        resolved.clear();
                        anchor = None;
                    }
                    if final_component && target.ends_with('/') {
                        // XXX(jayb): O_CREAT should reject an ordinary final name with EISDIR
                        // even when the trailing slash comes from the link target.
                        require_directory = true;
                    }
                    for part in target.split('/').filter(|part| !part.is_empty()).rev() {
                        pending.push_front(String::from(part));
                    }
                }
                Resolution::Found(ResolvedTarget::File(file)) => {
                    if !final_component || require_directory {
                        return Err(PathError::ComponentNotADirectory.into());
                    }
                    walked = Some(Resolution::Found(ResolvedTarget::File(file)));
                }
                Resolution::MissingFinal { parent } => {
                    if final_component && allow_missing && !require_directory {
                        walked = Some(Resolution::MissingFinal { parent });
                        break;
                    }
                    return Err(if final_component {
                        PathError::NoSuchFileOrDirectory
                    } else {
                        PathError::MissingComponent
                    }
                    .into());
                }
            }
        }
        Ok((
            ResolvedPath {
                anchor,
                components: resolved,
            },
            Walked::Value(walked),
        ))
    }

    /// The resolution of `path`, reusing `walked` from [`Self::resolve_path`] when present.
    fn final_resolution<'a>(
        &'a self,
        context: &Context,
        path: &ResolvedPath,
        walked: Walked<'a>,
    ) -> Result<Resolution<'a>, WalkError> {
        match walked {
            Walked::Value(Some(resolution)) => return Ok(resolution),
            Walked::Value(None) => {}
            Walked::Object(object) => {
                // XXX: Metadata changes on held non-directories need object-addressed operations.
                if object.directory().is_none() {
                    return Err(PathError::NotSupported.into());
                }
                let anchor = context.object_anchor(&object)?;
                return Ok(Resolution::Found(ResolvedTarget::Dir(
                    self.backend.walking_dir_at(&anchor.dir)?,
                )));
            }
        }
        let components: Vec<_> = path.components.iter().map(String::as_str).collect();
        self.resolve_components(context, path.anchor.as_ref(), &components)
            .map_err(|error| error.error)
    }

    fn parent_dir_and_name(
        &self,
        context: &Context,
        anchor: Option<DirAnchor>,
        path: &str,
    ) -> Result<Option<(ResolvedDir<'_>, String)>, WalkError> {
        if path.is_empty() {
            return Err(PathError::NoSuchFileOrDirectory.into());
        }
        // Keep scoped resolution state alive across the mutation so backend locks stay held.
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() {
            return Ok(None);
        }
        let (parent_path, name) = match trimmed.rsplit_once('/') {
            Some(("", name)) => ("/", name),
            Some(parts) => parts,
            None => (".", trimmed),
        };
        // Entry mutations resolve the parent but retain the final name, so neither a link nor
        // a final `.`/`..` can redirect a removal to an ordinary target directory.
        let (parent_path, walked) = self.resolve_path(context, anchor, parent_path, true, false)?;
        if let Walked::Object(object) = &walked
            && object.directory().is_none()
        {
            return Err(PathError::ComponentNotADirectory.into());
        }
        let parent = match self.final_resolution(context, &parent_path, walked)? {
            Resolution::Found(ResolvedTarget::Dir(parent)) => parent,
            Resolution::Found(ResolvedTarget::File(_)) => {
                return Err(PathError::ComponentNotADirectory.into());
            }
            Resolution::MissingFinal { .. } => return Err(PathError::MissingComponent.into()),
        };
        if let Enforcer::Resolver(descriptor) = &parent.permissions.enforcer {
            Self::check_search_permission(context, descriptor)?;
        }
        Ok(Some((parent, String::from(name))))
    }

    fn name_exists<'a>(
        &'a self,
        context: &Context,
        parent: ResolvedDir<'a>,
        name: &str,
    ) -> Result<bool, WalkError> {
        let resolution = self
            .backend
            .resolve(context.caller, parent, &[name], &|permissions| {
                Self::check_search_permission(context, permissions)
            })
            .map_err(|error| error.error)?;
        Ok(matches!(resolution, Resolution::Found(_)))
    }

    /// Read a symbolic link's stored target, without following the final link.
    pub fn read_link<'a>(
        &self,
        context: impl Into<Context<'a>>,
        anchor: Option<DirAnchor>,
        path: &str,
    ) -> Result<String, WalkError> {
        let context = context.into();
        let (path, walked) = self.resolve_path(&context, anchor, path, false, false)?;
        let Some((components, name)) = path.parent_and_name() else {
            return Err(PathError::InvalidPathname.into());
        };
        // Released before walking to the parent.
        let is_link = matches!(
            self.final_resolution(&context, &path, walked)?,
            Resolution::Found(ResolvedTarget::File(file))
                if file.file_type() == FileType::SymbolicLink
        );
        if !is_link {
            return Err(PathError::InvalidPathname.into());
        }
        let Resolution::Found(ResolvedTarget::Dir(parent)) = self
            .resolve_components(&context, path.anchor.as_ref(), &components)
            .map_err(|error| error.error)?
        else {
            return Err(PathError::MissingComponent.into());
        };
        self.backend.read_link_at(context.caller, &parent, name)
    }

    fn resolve_target<'a>(
        &'a self,
        context: &Context,
        path: &ResolvedPath,
        walked: Walked<'a>,
    ) -> Result<ResolvedTarget<'a>, WalkError> {
        match self.final_resolution(context, path, walked)? {
            Resolution::Found(target) => Ok(target),
            Resolution::MissingFinal { .. } => Err(PathError::NoSuchFileOrDirectory.into()),
        }
    }

    fn check_search_permission(
        context: &Context,
        descriptor: &SecurityDescriptor,
    ) -> Result<(), WalkError> {
        if descriptor
            .check(context.subject, Rights::TRAVERSE, false)
            .is_err()
        {
            litebox_util_log::debug!(mode:? = descriptor.mode(); "no search permission");
            return Err(PathError::NoSearchPerms.into());
        }
        Ok(())
    }

    /// Whether a directory the resolver enforces is read-only, which Linux reports before
    /// looking up names or checking permissions.
    fn read_only_resolver_dir(dir: &ResolvedDir<'_>) -> bool {
        dir.permissions.read_only && matches!(dir.permissions.enforcer, Enforcer::Resolver(_))
    }

    /// The descriptor a decision on `target`, found in `dir`, evaluates: the stored one on
    /// `Resolver` nodes, otherwise the reported one, from `status` if given. It is `None` for a
    /// mount's root (or synthesized directory) reached through its mountpoint
    /// ([`Composer::enters_mount`]): the entry it covers, which Linux evaluates, isn't visible,
    /// and the composer refuses to remove, replace or move it. Only a `Backend` node's status is
    /// fetched.
    fn entry_descriptor(
        &self,
        caller: Caller<'_>,
        dir: &DirHandle,
        target: &ResolvedTarget<'_>,
        status: Option<&super::FileStatus>,
    ) -> Result<Option<SecurityDescriptor>, WalkError> {
        if self.composer().is_some() && Composer::<Platform>::enters_mount(dir, target) {
            return Ok(None);
        }
        Ok(Some(match (&target.permissions().enforcer, status) {
            (Enforcer::Resolver(descriptor), _) => descriptor.clone(),
            (Enforcer::Backend, Some(status)) => status.into(),
            (Enforcer::Backend, None) => (&self
                .backend
                .resolved_status(caller, target)
                .map_err(|_| WalkError::Io)?)
                .into(),
        }))
    }

    /// The [`EntryPlace`] of `target`, found in `dir`; nothing is fetched.
    fn entry_place(&self, dir: &DirHandle, target: &ResolvedTarget<'_>) -> EntryPlace {
        match self
            .composer()
            .and_then(|_| Composer::<Platform>::target_mount(target))
        {
            Some(mount) if Composer::<Platform>::enters_mount(dir, target) => {
                EntryPlace::MountRoot(mount)
            }
            mount => EntryPlace::Node {
                mount,
                file_type: match target {
                    ResolvedTarget::Dir(_) => FileType::Directory,
                    ResolvedTarget::File(file) => file.file_type(),
                },
            },
        }
    }

    /// Looks up `name` in `dir` and calls `inspect` with what it finds, releasing the lookup
    /// (which may hold backend locks) before returning.
    fn inspect_entry<T>(
        &self,
        context: &Context,
        dir: &DirHandle,
        name: &str,
        inspect: impl FnOnce(Option<&ResolvedTarget<'_>>) -> Result<T, WalkError>,
    ) -> Result<T, WalkError> {
        let walking = self.backend.walking_dir_at(dir)?;
        match self
            .backend
            .resolve(context.caller, walking, &[name], &|descriptor| {
                Self::check_search_permission(context, descriptor)
            })
            .map_err(|error| error.error)?
        {
            Resolution::Found(target) => inspect(Some(&target)),
            Resolution::MissingFinal { .. } => inspect(None),
        }
    }

    fn walk_start(
        &self,
        context: &Context<'_>,
        anchor: Option<&WalkAnchor>,
    ) -> Result<ResolvedDir<'_>, WalkError> {
        match anchor {
            None => self.backend.root(context.caller),
            Some(anchor) => self.backend.walking_dir_at(&anchor.dir),
        }
    }

    fn check_start_search(
        &self,
        context: &Context,
        anchor: Option<&WalkAnchor>,
    ) -> Result<(), WalkError> {
        self.check_dir_search(context, &self.walk_start(context, anchor)?)
    }

    fn check_dir_search(&self, context: &Context, dir: &ResolvedDir<'_>) -> Result<(), WalkError> {
        match &dir.permissions.enforcer {
            Enforcer::Resolver(descriptor) => Self::check_search_permission(context, descriptor),
            Enforcer::Backend => self.backend.check_search_permission(dir),
        }
    }

    fn resolve_components(
        &self,
        context: &Context,
        anchor: Option<&WalkAnchor>,
        components: &[&str],
    ) -> Result<Resolution<'_>, ResolutionError> {
        let start = self
            .walk_start(context, anchor)
            .map_err(|error| ResolutionError {
                component: None,
                error,
            })?;
        self.backend
            .resolve(context.caller, start, components, &|permissions| {
                Self::check_search_permission(context, permissions)
            })
            .map_err(|mut error| {
                if let Some(index) = error.component
                    && let WalkError::PathError(PathError::NoSearchPerms) = &error.error
                {
                    litebox_util_log::debug!(
                        dir:% = alloc::format!("/{}", components[..index].join("/"));
                        "no search permission"
                    );
                }
                if matches!(
                    error.error,
                    WalkError::PathError(PathError::NoSuchFileOrDirectory)
                ) && error
                    .component
                    .is_none_or(|index| index < components.len().saturating_sub(1))
                {
                    // TODO(jayb): keeps ENOENT for a final name hidden by Composer (see composer
                    // shadowed-file handling).
                    error.error = PathError::MissingComponent.into();
                }
                error
            })
    }
}

impl<Platform: RawSyncPrimitivesProvider, Backend: super::backend::Backend + 'static>
    Resolver<Platform, Backend>
{
    /// Opens a file. A relative `path` is resolved from `anchor`, or from the root without one.
    ///
    /// The `mode` is only significant when creating a file. Opening a file
    /// that refers to the opener's controlling terminal for I/O fails with
    /// [`OpenError::NoSuchDevice`], as if the opener had none (see
    /// [`open_with_controlling_terminal`](Self::open_with_controlling_terminal)).
    pub fn open<'a>(
        &self,
        context: impl Into<Context<'a>>,
        anchor: Option<DirAnchor>,
        path: &str,
        flags: OFlags,
        mode: Mode,
    ) -> Result<ResolverEntry<Backend>, OpenError> {
        self.open_with_controlling_terminal(context, anchor, path, flags, mode, &|| None)
    }

    /// Opens a file like [`open`](Self::open), binding a file that refers to
    /// the opener's controlling terminal to `controlling_terminal()`, which it
    /// holds open (see [`TerminalEndpoint::reopen`]) and through which its I/O
    /// then goes.
    ///
    /// Like Linux, opening such a file for I/O fails with
    /// [`OpenError::NoSuchDevice`] if the opener has no controlling terminal,
    /// while opening it only for path-based operations does not.
    pub fn open_with_controlling_terminal<'a>(
        &self,
        context: impl Into<Context<'a>>,
        anchor: Option<DirAnchor>,
        path: &str,
        flags: OFlags,
        mode: Mode,
        controlling_terminal: &dyn Fn() -> Option<Arc<dyn TerminalEndpoint>>,
    ) -> Result<ResolverEntry<Backend>, OpenError> {
        match self.open_entry(context.into(), anchor, path, flags, mode)? {
            PathOutcome::Value(entry) => self.bind_terminal(entry, controlling_terminal),
            PathOutcome::Object(_) => Err(OpenError::NotSupported),
        }
    }

    pub(super) fn bind_terminal(
        &self,
        mut entry: ResolverEntry<Backend>,
        controlling_terminal: &dyn Fn() -> Option<Arc<dyn TerminalEndpoint>>,
    ) -> Result<ResolverEntry<Backend>, OpenError> {
        if let Handle::File(file) = &entry.handle
            && !entry.path_only
            && matches!(
                self.backend.terminal(file),
                Some(FileTerminal::OpenersControlling)
            )
        {
            let terminal = controlling_terminal().ok_or(OpenError::NoSuchDevice)?;
            entry.controlling_terminal = Some(ReopenedTerminal {
                _file: Arc::clone(&terminal).reopen()?,
                terminal,
            });
        }
        Ok(entry)
    }

    pub(super) fn open_entry(
        &self,
        context: Context<'_>,
        anchor: Option<DirAnchor>,
        path: &str,
        flags: OFlags,
        mode: Mode,
    ) -> Result<PathOutcome<ResolverEntry<Backend>>, OpenError> {
        const CURRENTLY_SUPPORTED_OFLAGS: OFlags = OFlags::CREAT
            .union(OFlags::RDONLY)
            .union(OFlags::WRONLY)
            .union(OFlags::RDWR)
            .union(OFlags::TRUNC)
            .union(OFlags::NOCTTY)
            .union(OFlags::EXCL)
            .union(OFlags::DIRECTORY)
            .union(OFlags::NONBLOCK)
            .union(OFlags::LARGEFILE)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::APPEND)
            .union(OFlags::PATH);

        if flags.intersects(CURRENTLY_SUPPORTED_OFLAGS.complement()) {
            unimplemented!("{flags:?}")
        }
        let flags = path_open_flags(flags);
        let path_only = flags.contains(OFlags::PATH);
        let trailing_create = flags.contains(OFlags::CREAT) && path.ends_with('/');
        if trailing_create
            && !matches!(
                path.trim_end_matches('/').rsplit('/').next(),
                Some("" | "." | "..")
            )
        {
            // Linux resolves the parent but rejects O_CREAT with a trailing slash before
            // looking up an ordinary final name (even when it is missing or a symlink).
            self.parent_dir_and_name(&context, anchor, path)
                .map_err(OpenError::from)?;
            return Err(OpenError::IsDirectory);
        }
        let (path, walked) = self
            .resolve_path(
                &context,
                anchor,
                path,
                !flags.contains(OFlags::NOFOLLOW) && !flags.contains(OFlags::CREAT | OFlags::EXCL),
                flags.contains(OFlags::CREAT),
            )
            .map_err(OpenError::from)?;
        if trailing_create && !flags.contains(OFlags::EXCL) {
            return Err(OpenError::IsDirectory);
        }
        let (read_allowed, write_allowed) = open_access(flags);
        if let Walked::Object(object) = walked {
            return Ok(PathOutcome::Object(object));
        }
        let entry = |handle, permission_check, seek_behavior, path| {
            PathOutcome::Value(ResolverEntry::new(
                handle,
                permission_check,
                seek_behavior,
                path,
                flags,
            ))
        };
        let resolution = self
            .final_resolution(&context, &path, walked)
            .map_err(OpenError::from)?;
        match resolution {
            Resolution::Found(_) if flags.contains(OFlags::CREAT | OFlags::EXCL) => {
                Err(OpenError::AlreadyExists)
            }
            Resolution::Found(ResolvedTarget::Dir(dir)) => {
                let permission_check = OpenPermissionCheck::from(&dir.permissions);
                // XXX(jayb): non-read, non-PATH dir opens check search instead of read (#884/#888
                // workaround); Linux returns EISDIR for write opens.
                if !path_only {
                    let rights = if read_allowed {
                        Rights::LIST
                    } else {
                        Rights::TRAVERSE
                    };
                    context
                        .check(&dir.permissions, rights)
                        .map_err(open_refusal)?;
                }
                Ok(entry(
                    Handle::Dir(self.backend.open_dir(dir, flags)?),
                    permission_check,
                    SeekBehavior::NonSeekable,
                    path,
                ))
            }
            Resolution::Found(ResolvedTarget::File(file)) => {
                if file.file_type() == FileType::SymbolicLink
                    && !flags.contains(OFlags::PATH | OFlags::NOFOLLOW)
                {
                    return Err(if flags.contains(OFlags::DIRECTORY) {
                        PathError::ComponentNotADirectory
                    } else {
                        PathError::TooManySymlinks
                    }
                    .into());
                }
                // O_TRUNC needs write permission even with O_RDONLY.
                if flags.contains(OFlags::DIRECTORY) {
                    return Err(PathError::ComponentNotADirectory.into());
                }
                let wants_write = write_allowed || flags.contains(OFlags::TRUNC);
                if !path_only {
                    context
                        .check(&file.permissions, file_rights(read_allowed, wants_write))
                        .map_err(open_refusal)?;
                }
                let permission_check = OpenPermissionCheck::from(&file.permissions);
                let file = self.backend.open_file(file, flags)?;
                let seek_behavior = self.backend.seek_behavior(&file);
                Ok(entry(
                    Handle::File(file),
                    permission_check,
                    seek_behavior,
                    path,
                ))
            }
            Resolution::MissingFinal { parent } if flags.contains(OFlags::CREAT) => {
                let Some(name) = path.components.last() else {
                    // Empty components name the walk start (root or anchor), which always exists.
                    unreachable!()
                };
                // A backend-checked parent was already searched by the backend's own walk.
                if let Enforcer::Resolver(descriptor) = &parent.permissions.enforcer {
                    Self::check_search_permission(&context, descriptor)?;
                }
                let descriptor = Self::creation_descriptor(&context, &parent, FileKind::File, mode)
                    .map_err(|error| match error {
                        AccessError::ReadOnly => OpenError::ReadOnlyFileSystem,
                        AccessError::Denied | AccessError::NotOwner => OpenError::NoWritePerms,
                    })?;
                let permission_check = OpenPermissionCheck::from(&parent.permissions);
                let file = self.backend.create_file_at(parent, name, descriptor)?;
                let seek_behavior = self.backend.seek_behavior(&file);
                Ok(entry(
                    Handle::File(file),
                    permission_check,
                    seek_behavior,
                    path,
                ))
            }
            Resolution::MissingFinal { .. } => Err(PathError::NoSuchFileOrDirectory.into()),
        }
    }

    /// The descriptor of a new `kind` entry with `mode` in `parent`: on `Resolver` parents,
    /// checked and computed by [`SecurityDescriptor::create_child`]; on `Backend` parents, which
    /// decide the new object's owner and mode themselves, the subject's owner and group with
    /// `mode`, unchecked.
    fn creation_descriptor(
        context: &Context,
        parent: &ResolvedDir<'_>,
        kind: FileKind,
        mode: Mode,
    ) -> Result<SecurityDescriptor, AccessError> {
        match &parent.permissions.enforcer {
            Enforcer::Resolver(descriptor) => descriptor.create_child(
                context.subject,
                kind,
                Access::Mode(mode),
                parent.permissions.read_only,
            ),
            Enforcer::Backend => Ok(Ownership {
                owner: context.subject.owner,
                group: context.subject.group,
            }
            .descriptor(kind, mode)),
        }
    }

    /// Reopen by identity. The old access mode is not an authorization for the new open.
    pub(super) fn reopen(
        &self,
        context: Context<'_>,
        entry: &ResolverEntry<Backend>,
        flags: OFlags,
    ) -> Result<ResolverEntry<Backend>, OpenError> {
        let flags = path_open_flags(flags);
        let (read, write) = open_access(flags);
        let write = write || flags.contains(OFlags::TRUNC);
        if entry.is_directory() {
            if write || flags.contains(OFlags::CREAT) {
                return Err(OpenError::IsDirectory);
            }
        } else if flags.contains(OFlags::DIRECTORY) {
            return Err(PathError::ComponentNotADirectory.into());
        }
        if !flags.contains(OFlags::PATH) {
            let check = entry.permission_check;
            if write && check.read_only && check.by_resolver {
                return Err(OpenError::ReadOnlyFileSystem);
            }
            // A directory's walk below carries its descriptor.
            if !entry.is_directory() && (check.by_resolver || entry.path_only) {
                let status = self
                    .handle_status(context.caller, entry)
                    .map_err(|_| OpenError::Io)?;
                if status.file_type == FileType::SymbolicLink {
                    return Err(PathError::TooManySymlinks.into());
                }
                if check.by_resolver {
                    SecurityDescriptor::from(&status)
                        .check(context.subject, file_rights(read, write), false)
                        .map_err(open_refusal)?;
                }
            }
        }
        let flags = flags - (OFlags::CREAT | OFlags::EXCL | OFlags::NOFOLLOW);
        let (handle, seek_behavior) = match &entry.handle {
            Handle::Dir(dir) => {
                // XXX: A backend that cannot walk a detached directory cannot reopen it yet.
                let dir = self
                    .backend
                    .walking_dir_at(dir)
                    .map_err(open_object_walk_error(OpenError::NotSupported))?;
                if read
                    && !flags.contains(OFlags::PATH)
                    && let Enforcer::Resolver(descriptor) = &dir.permissions.enforcer
                {
                    descriptor
                        .check(context.subject, Rights::LIST, false)
                        .map_err(open_refusal)?;
                }
                (
                    Handle::Dir(self.backend.open_dir(dir, flags)?),
                    SeekBehavior::NonSeekable,
                )
            }
            Handle::File(file) => {
                if entry.controlling_terminal.is_some() && !flags.contains(OFlags::PATH) {
                    // XXX: Reopen the held terminal rather than binding a different session's tty.
                    return Err(OpenError::NotSupported);
                }
                let file = self.backend.reopen_file(file.clone(), flags)?;
                let seek = self.backend.seek_behavior(&file);
                (Handle::File(file), seek)
            }
        };
        Ok(ResolverEntry::new(
            handle,
            entry.permission_check,
            seek_behavior,
            entry.name.clone(),
            flags,
        ))
    }

    pub(crate) fn read_without_position_update(
        &self,
        entry: &ResolverEntry<Backend>,
        buf: &mut dyn ReadBuffer,
        offset: Option<usize>,
    ) -> Result<(usize, usize), ReadError> {
        if entry.path_only {
            return Err(ReadError::NotForReading);
        }
        let file = match &entry.handle {
            Handle::File(file) => file,
            Handle::Dir(_) => return Err(ReadError::NotAFile),
        };
        let seek_behavior = entry.seek_behavior;
        if !entry.read_allowed {
            return Err(ReadError::NotForReading);
        }
        if let Some(controlling) = &entry.controlling_terminal {
            return Ok((controlling.terminal.read(buf)?, 0));
        }

        let read_offset = match seek_behavior {
            SeekBehavior::NonSeekable | SeekBehavior::ZeroPosition => 0,
            SeekBehavior::PositionBased | SeekBehavior::PositionBasedNonSeekable => {
                offset.unwrap_or(entry.position)
            }
        };
        let read = self.backend.read(file, buf, read_offset)?;
        Ok((read, read_offset))
    }

    /// Read from a file descriptor at `offset` into a buffer
    ///
    /// If `offset` is None, the read will start at the current file offset and update the file
    /// offset to the end of the read.
    /// If `offset` is Some, the file offset is not changed.
    ///
    /// # Panics
    ///
    /// Panics if the updated file offset would overflow `usize`.
    pub fn read(
        &self,
        entry: &mut ResolverEntry<Backend>,
        buf: &mut dyn ReadBuffer,
        offset: Option<usize>,
    ) -> Result<usize, ReadError> {
        let (read, read_offset) = self.read_without_position_update(entry, buf, offset)?;
        if entry.uses_position() && offset.is_none() {
            entry.position = read_offset.checked_add(read).unwrap();
        }
        Ok(read)
    }

    pub(crate) fn write_without_position_update(
        &self,
        entry: &ResolverEntry<Backend>,
        buf: &dyn WriteBuffer,
        offset: Option<usize>,
    ) -> Result<(usize, usize), WriteError> {
        if entry.path_only {
            return Err(WriteError::NotForWriting);
        }
        let file = match &entry.handle {
            Handle::File(file) => file,
            Handle::Dir(_) => return Err(WriteError::NotAFile),
        };
        let seek_behavior = entry.seek_behavior;
        if !entry.write_allowed {
            return Err(WriteError::NotForWriting);
        }
        if let Some(controlling) = &entry.controlling_terminal {
            return Ok((controlling.terminal.write(buf)?, 0));
        }

        let write_offset = match seek_behavior {
            SeekBehavior::NonSeekable | SeekBehavior::ZeroPosition => 0,
            SeekBehavior::PositionBased | SeekBehavior::PositionBasedNonSeekable
                if entry.append_mode && offset.is_none() =>
            {
                usize::try_from(
                    self.backend
                        .status(Caller::default(), HandleRef::File(file))
                        .map_err(|_| WriteError::Io)?
                        .size,
                )
                .map_err(|_| WriteError::Io)?
            }
            SeekBehavior::PositionBased | SeekBehavior::PositionBasedNonSeekable => {
                offset.unwrap_or(entry.position)
            }
        };
        let written = self.backend.write(file, buf, write_offset)?;
        Ok((written, write_offset))
    }

    /// Write from a buffer to a file descriptor at `offset`
    ///
    /// If `offset` is None, the write will start at the current file offset and update the file
    /// offset to the end of the write.
    /// If `offset` is Some, the file offset is not changed.
    ///
    /// # Panics
    ///
    /// Panics if the updated file offset would overflow `usize`.
    pub fn write(
        &self,
        entry: &mut ResolverEntry<Backend>,
        buf: &dyn WriteBuffer,
        offset: Option<usize>,
    ) -> Result<usize, WriteError> {
        let (written, write_offset) = self.write_without_position_update(entry, buf, offset)?;
        if entry.uses_position() && offset.is_none() {
            entry.position = write_offset.checked_add(written).unwrap();
        }
        Ok(written)
    }

    /// Reposition read/write file offset, by changing it to `offset` relative to `whence`.
    ///
    /// Returns the resulting offset (in bytes from start of file) on success.
    pub fn seek(
        &self,
        entry: &mut ResolverEntry<Backend>,
        offset: isize,
        whence: SeekWhence,
    ) -> Result<usize, SeekError> {
        if entry.path_only {
            return Err(SeekError::NotOpenForSeeking);
        }
        let Handle::File(file) = &entry.handle else {
            let base = match whence {
                SeekWhence::RelativeToBeginning => 0,
                SeekWhence::RelativeToCurrentOffset => entry.position,
                SeekWhence::RelativeToEnd => return Err(SeekError::InvalidOffset),
            };
            let position = base
                .checked_add_signed(offset)
                .ok_or(SeekError::InvalidOffset)?;
            // XXX: A seek to a different position uses an ordinal in the current listing.
            // After deletions, even a newly returned d_off may no longer match that ordinal.
            if position != entry.position || position == 0 {
                entry.directory_after_name = None;
            }
            entry.position = position;
            return Ok(position);
        };

        match entry.seek_behavior {
            SeekBehavior::NonSeekable | SeekBehavior::PositionBasedNonSeekable => {
                Err(SeekError::NonSeekable)
            }
            SeekBehavior::ZeroPosition => Ok(0),
            SeekBehavior::PositionBased => {
                let base = match whence {
                    SeekWhence::RelativeToBeginning => 0,
                    SeekWhence::RelativeToCurrentOffset => entry.position,
                    SeekWhence::RelativeToEnd => {
                        let file_len = self
                            .backend
                            .status(Caller::default(), HandleRef::File(file))
                            .map_err(|_| SeekError::Io)?
                            .size;
                        usize::try_from(file_len).map_err(|_| SeekError::InvalidOffset)?
                    }
                };
                let new_position = base
                    .checked_add_signed(offset)
                    .ok_or(SeekError::InvalidOffset)?;
                if u64::try_from(new_position).map_or(true, |position| position > MAX_FILE_POSITION)
                {
                    return Err(SeekError::InvalidOffset);
                }
                entry.position = new_position;
                Ok(new_position)
            }
        }
    }

    pub(crate) fn seek_without_position_update(
        entry: &ResolverEntry<Backend>,
    ) -> Result<usize, SeekError> {
        if entry.path_only {
            return Err(SeekError::NotOpenForSeeking);
        }

        match entry.seek_behavior {
            SeekBehavior::NonSeekable | SeekBehavior::PositionBasedNonSeekable => {
                Err(SeekError::NonSeekable)
            }
            SeekBehavior::ZeroPosition => Ok(0),
            SeekBehavior::PositionBased => {
                unreachable!("position-based seeks require exclusive resolver-entry access")
            }
        }
    }

    /// Truncate the file to the specified length.
    ///
    /// If shorter than existing size, extra data is lost. If longer than existing size, resize by
    /// adding `\0`s.
    ///
    /// If `reset_offset` is true, the offset is reset to zero; otherwise, it remains unchanged.
    pub fn truncate(
        &self,
        entry: &mut ResolverEntry<Backend>,
        length: usize,
        reset_offset: bool,
    ) -> Result<(), TruncateError> {
        self.truncate_without_position_update(entry, length)?;
        if reset_offset {
            entry.position = 0;
        }
        Ok(())
    }

    pub(crate) fn truncate_without_position_update(
        &self,
        entry: &ResolverEntry<Backend>,
        length: usize,
    ) -> Result<(), TruncateError> {
        let file = match &entry.handle {
            Handle::File(file) => file,
            Handle::Dir(_) => return Err(TruncateError::IsDirectory),
        };
        if entry.path_only {
            return Err(TruncateError::NotOpenForWriting);
        }
        if !entry.write_allowed {
            return Err(TruncateError::NotForWriting);
        }

        self.backend.truncate(file, length)?;
        Ok(())
    }

    /// Flush the open object to stable storage.
    pub(super) fn sync(
        &self,
        entry: &ResolverEntry<Backend>,
        data_only: bool,
    ) -> Result<(), SyncError> {
        if entry.path_only {
            return Err(SyncError::PathOnly);
        }
        self.backend.sync(entry.handle.as_ref(), data_only)
    }

    /// Changes the security of the object an open entry holds: directly where the backend can,
    /// otherwise on the object found again (a directory by its handle, a file by its recorded
    /// name).
    ///
    /// A path-only entry cannot change access. On `Resolver` nodes `change` is authorized with
    /// [`SecurityDescriptor::set_security`] from the held object's descriptor, and again from the
    /// found object's; on `Backend` nodes the backend decides.
    pub fn set_security_handle<'a>(
        &self,
        context: impl Into<Context<'a>>,
        entry: &ResolverEntry<Backend>,
        change: SecurityChange,
    ) -> Result<(), SetSecurityError> {
        let context = context.into();
        if entry.path_only && change.access.is_some() {
            return Err(SetSecurityError::PathOnly);
        }
        let check = entry.permission_check;
        if check.read_only {
            return Err(SetSecurityError::ReadOnlyFileSystem);
        }
        retry_stale(|| {
            let opened = check
                .by_resolver
                .then(|| self.backend.status(context.caller, entry.handle.as_ref()))
                .transpose()
                .map_err(|error| match error {
                    FileStatusError::PathError(error) => error.into(),
                    FileStatusError::ClosedFd | FileStatusError::Io => SetSecurityError::Io,
                })?;
            let (authorized, checked) = match &opened {
                Some(status) => Self::authorize_security(&context, &status.into(), change.clone())?,
                None => (change.clone(), CheckedOwnership::default()),
            };
            if self
                .backend
                .try_set_security_handle(entry.handle.as_ref(), &authorized, checked)?
            {
                return Ok(());
            }
            // The remembered name is already link-expanded, so a path-only handle on a symbolic
            // link walks to the link itself.
            let target = self
                .walk_to_open_object(&context, entry, opened.map(|status| status.node_info))
                .map_err(open_object_walk_error(SetSecurityError::Io))?;
            self.set_security_target(&context, target, change.clone())
        })
    }

    /// Authorizes and applies `change` to `target`, once: the caller retries if the target's
    /// ownership changed meanwhile.
    fn set_security_target(
        &self,
        context: &Context,
        target: ResolvedTarget<'_>,
        change: SecurityChange,
    ) -> Result<(), SetSecurityError> {
        let permissions = target.permissions();
        if permissions.read_only {
            return Err(SetSecurityError::ReadOnlyFileSystem);
        }
        let (change, checked) = match &permissions.enforcer {
            Enforcer::Resolver(descriptor) => {
                Self::authorize_security(context, descriptor, change)?
            }
            Enforcer::Backend => (change, CheckedOwnership::default()),
        };
        self.backend.set_security(target, &change, checked)
    }

    /// Authorizes `change` on a `Resolver` node with `descriptor`, returning the change to store
    /// and the ownership the authorization relied on, which the backend confirms as it stores it.
    ///
    /// Every supplied part is authorized, but an owner or group equal to the descriptor's is not
    /// stored, so it cannot overwrite a concurrent change to that id.
    fn authorize_security(
        context: &Context,
        descriptor: &SecurityDescriptor,
        change: SecurityChange,
    ) -> Result<(SecurityChange, CheckedOwnership), SetSecurityError> {
        let (changed, checked) = descriptor
            .set_security(context.subject, change.clone(), false)
            .map_err(|error| match error {
                AccessError::ReadOnly => SetSecurityError::ReadOnlyFileSystem,
                AccessError::Denied | AccessError::NotOwner => SetSecurityError::NotTheOwner,
            })?;
        let change = SecurityChange {
            owner: change.owner.filter(|&owner| owner != descriptor.owner),
            group: change.group.filter(|&group| group != descriptor.group),
            access: change.access.map(|_| changed.access),
        };
        Ok((change, checked))
    }

    fn authorize_set_times(
        context: &Context,
        target: &ResolvedTarget<'_>,
        times: &SetFileTimes,
    ) -> Result<(), SetTimesError> {
        let to_now = match (times.access, times.modify) {
            (FileTimeUpdate::Omit, FileTimeUpdate::Omit) => return Ok(()),
            (FileTimeUpdate::Now, FileTimeUpdate::Now) => true,
            _ => false,
        };
        let permissions = target.permissions();
        let Enforcer::Resolver(descriptor) = &permissions.enforcer else {
            return Ok(());
        };
        descriptor
            .set_times(context.subject, to_now, permissions.read_only)
            .map_err(|error| match error {
                AccessError::ReadOnly => SetTimesError::ReadOnlyFileSystem,
                AccessError::Denied => SetTimesError::AccessNotAllowed,
                AccessError::NotOwner => SetTimesError::NotTheOwner,
            })
    }

    /// Change timestamps of the object identified by an open entry.
    pub fn set_times<'a>(
        &self,
        context: impl Into<Context<'a>>,
        entry: &ResolverEntry<Backend>,
        times: &SetFileTimes,
    ) -> Result<(), SetTimesError> {
        let context = context.into();
        let target = self
            .walk_to_open_object(&context, entry, None)
            .map_err(open_object_walk_error(SetTimesError::Io))?;
        Self::authorize_set_times(&context, &target, times)?;
        if matches!(
            (times.access, times.modify),
            (FileTimeUpdate::Omit, FileTimeUpdate::Omit)
        ) {
            return Ok(());
        }
        self.backend.set_times(target, times)
    }

    /// Walks to the object an open entry holds: a directory by its identity, which renames
    /// cannot redirect, and a file through [`Self::rewalk_open_file`].
    ///
    /// XXX: a removed directory that the backend cannot walk by its identity fails like a stale
    /// file, where Linux updates the open inode.
    fn walk_to_open_object(
        &self,
        context: &Context,
        entry: &ResolverEntry<Backend>,
        opened: Option<super::NodeInfo>,
    ) -> Result<ResolvedTarget<'_>, WalkError> {
        match &entry.handle {
            Handle::Dir(dir) => Ok(ResolvedTarget::Dir(self.backend.walking_dir_at(dir)?)),
            Handle::File(_) => self.rewalk_open_file(context, entry, opened),
        }
    }

    /// The backend accepts a resolved target rather than an open handle, so rewalk a file from
    /// its original resolution base and verify its identity before updating anything, failing
    /// with `Io` when that name now leads to a different object.
    ///
    /// `opened` is the open file's node, if the caller already fetched its status.
    ///
    /// XXX: callers therefore fail on a renamed, unlinked, or replaced open file, and on losing
    /// search permission on the walk, where Linux updates the open inode.
    fn rewalk_open_file(
        &self,
        context: &Context,
        entry: &ResolverEntry<Backend>,
        opened: Option<super::NodeInfo>,
    ) -> Result<ResolvedTarget<'_>, WalkError> {
        // Before resolving: the resolved target can hold a backend lock (e.g. the overlay's
        // namespace) that querying the open handle would take again.
        let opened = match opened {
            Some(opened) => opened,
            None => {
                self.backend
                    .status(context.caller, entry.handle.as_ref())
                    .map_err(|_| WalkError::Io)?
                    .node_info
            }
        };
        let target = self.resolve_target(context, &entry.name, Walked::Value(None))?;
        let resolved = self
            .backend
            .resolved_status(context.caller, &target)
            .map_err(|_| WalkError::Io)?;
        let identity = |info: super::NodeInfo| (info.dev, info.ino);
        if identity(opened) != identity(resolved.node_info) {
            return Err(WalkError::Io);
        }
        Ok(target)
    }

    /// Changes the security of the object at `path` (see [`Self::set_security_handle`]); unless
    /// `follow_symlinks`, a final symbolic link is changed itself.
    pub fn set_security<'a>(
        &self,
        context: impl Into<Context<'a>>,
        anchor: Option<DirAnchor>,
        path: &str,
        follow_symlinks: bool,
        change: SecurityChange,
    ) -> Result<(), SetSecurityError> {
        let context = context.into();
        retry_stale(|| {
            let (path, walked) = self
                .resolve_path(&context, anchor.clone(), path, follow_symlinks, false)
                .map_err(walk_error_or(SetSecurityError::Io))?;
            let target = self
                .resolve_target(&context, &path, walked)
                .map_err(walk_error_or(SetSecurityError::Io))?;
            self.set_security_target(&context, target, change.clone())
        })
    }

    /// Unlink a file.
    pub fn unlink<'a>(
        &self,
        context: impl Into<Context<'a>>,
        anchor: Option<DirAnchor>,
        path: &str,
    ) -> Result<(), UnlinkError> {
        let context = context.into();
        let trailing_slash = path.ends_with('/');
        let Some((parent, name)) = self
            .parent_dir_and_name(&context, anchor, path)
            .map_err(walk_error_or(UnlinkError::Io))?
        else {
            return Err(UnlinkError::IsADirectory);
        };
        if matches!(name.as_str(), "." | "..") {
            return Err(UnlinkError::IsADirectory);
        }
        // Linux checks for a read-only mount before looking up the name.
        if Self::read_only_resolver_dir(&parent) {
            return Err(UnlinkError::ReadOnlyFileSystem);
        }
        if trailing_slash {
            // Only a directory may be named with a trailing slash, and unlink cannot remove one.
            return Err(
                match self
                    .backend
                    .resolve(context.caller, parent, &[&name], &|permissions| {
                        Self::check_search_permission(&context, permissions)
                    }) {
                    Ok(Resolution::Found(ResolvedTarget::Dir(_))) => UnlinkError::IsADirectory,
                    Ok(Resolution::Found(ResolvedTarget::File(_))) => {
                        PathError::ComponentNotADirectory.into()
                    }
                    Ok(Resolution::MissingFinal { .. }) => PathError::NoSuchFileOrDirectory.into(),
                    Err(error) => walk_error_or(UnlinkError::Io)(error.error),
                },
            );
        }
        let parent = self
            .authorize_removal(&context, parent, &name)
            .map_err(walk_error_or(UnlinkError::Io))?
            .map_err(|error| match error {
                AccessError::ReadOnly => UnlinkError::ReadOnlyFileSystem,
                AccessError::NotOwner => UnlinkError::NotTheOwner,
                AccessError::Denied => UnlinkError::NoWritePerms,
            })?;
        self.backend.unlink_at(parent, &name)
    }

    /// If the resolver enforces `parent`, looks up `name` there and checks that `context` may
    /// remove it ([`SecurityDescriptor::check_remove`]) unless it is a mountpoint, which the
    /// composer refuses to remove (see `entry_descriptor`), failing with `NoSuchFileOrDirectory`
    /// if it is missing. Returns `parent` again to remove the entry from.
    // XXX(jayb): the entry check isn't atomic with the removal; for the broader atomicity work.
    fn authorize_removal<'a>(
        &'a self,
        context: &Context,
        parent: ResolvedDir<'a>,
        name: &str,
    ) -> Result<Result<ResolvedDir<'a>, AccessError>, WalkError> {
        let Enforcer::Resolver(descriptor) = &parent.permissions.enforcer else {
            return Ok(Ok(parent));
        };
        let (descriptor, read_only) = (descriptor.clone(), parent.permissions.read_only);
        let dir = self
            .backend
            .open_dir(parent, OFlags::PATH)
            .map_err(open_to_walk_error)?;
        let entry = self.inspect_entry(context, &dir, name, |target| {
            let target = target.ok_or(PathError::NoSuchFileOrDirectory)?;
            self.entry_descriptor(context.caller, &dir, target, None)
        })?;
        if let Some(entry) = entry
            && let Err(error) = descriptor.check_remove(context.subject, &entry, read_only)
        {
            return Ok(Err(error));
        }
        Ok(Ok(self.backend.walking_dir_at(&dir)?))
    }

    /// Create a symbolic link at `linkpath`; `target` is stored verbatim, without resolving it.
    /// A relative `linkpath` is resolved from `anchor`, or from the root without one.
    pub fn symlink<'a>(
        &self,
        context: impl Into<Context<'a>>,
        target: &str,
        anchor: Option<DirAnchor>,
        linkpath: &str,
    ) -> Result<(), SymlinkError> {
        if target.is_empty() {
            return Err(PathError::NoSuchFileOrDirectory.into());
        }
        if target.as_bytes().contains(&0) || linkpath.as_bytes().contains(&0) {
            return Err(PathError::InvalidPathname.into());
        }
        let context = context.into();
        let Some((parent, name)) = self
            .parent_dir_and_name(&context, anchor.clone(), linkpath)
            .map_err(walk_error_or(SymlinkError::Io))?
        else {
            return Err(SymlinkError::AlreadyExists);
        };
        if matches!(name.as_str(), "." | "..") {
            return Err(SymlinkError::AlreadyExists);
        }
        if linkpath.ends_with('/') {
            return Err(
                if self
                    .name_exists(&context, parent, &name)
                    .map_err(walk_error_or(SymlinkError::Io))?
                {
                    SymlinkError::AlreadyExists
                } else {
                    PathError::NoSuchFileOrDirectory.into()
                },
            );
        }
        let descriptor = match Self::creation_descriptor(
            &context,
            &parent,
            FileKind::File,
            Mode::RWXU | Mode::RWXG | Mode::RWXO,
        ) {
            Ok(descriptor) => descriptor,
            Err(error) => {
                return Err(
                    if matches!(self.name_exists(&context, parent, &name), Ok(true)) {
                        SymlinkError::AlreadyExists
                    } else {
                        match error {
                            AccessError::ReadOnly => SymlinkError::ReadOnlyFileSystem,
                            AccessError::Denied | AccessError::NotOwner => {
                                SymlinkError::NoWritePerms
                            }
                        }
                    },
                );
            }
        };
        let result = self.backend.symlink_at(parent, &name, target, descriptor);
        // Backends refuse writes without checking the name.
        if let Err(SymlinkError::ReadOnlyFileSystem) = result
            && let Ok(Some((parent, name))) = self.parent_dir_and_name(&context, anchor, linkpath)
            && let Ok(true) = self.name_exists(&context, parent, &name)
        {
            return Err(SymlinkError::AlreadyExists);
        }
        result
    }

    /// Atomically move an entry to a new name, replacing a compatible destination.
    ///
    /// Parent symbolic links are resolved, but final symbolic links are moved themselves.
    /// Each path is resolved from its own anchor.
    pub fn rename<'a>(
        &self,
        context: impl Into<Context<'a>>,
        old_anchor: Option<DirAnchor>,
        old_path: &str,
        new_anchor: Option<DirAnchor>,
        new_path: &str,
    ) -> Result<(), RenameError> {
        let _mount_lock = self.composer().map(|c| c.mount_lock.lock());
        let context = context.into();
        let map_walk_error = |error| walk_error_or(RenameError::Io)(error);
        let parent = |anchor, path: &str| {
            if path.is_empty() {
                return Err(PathError::NoSuchFileOrDirectory.into());
            }
            if path.contains('\0') {
                return Err(PathError::InvalidPathname.into());
            }
            let Some((parent, name)) = self
                .parent_dir_and_name(&context, anchor, path)
                .map_err(map_walk_error)?
            else {
                return Err(RenameError::Busy);
            };
            if matches!(name.as_str(), "." | "..") {
                return Err(RenameError::Busy);
            }
            let permissions = parent.permissions.clone();
            // Own this directory before walking the other parent: walking handles may retain locks.
            let dir = self
                .backend
                .open_dir(parent, OFlags::PATH)
                .map_err(|error| match error {
                    OpenError::PathError(error) => RenameError::PathError(error),
                    OpenError::ReadOnlyFileSystem => RenameError::ReadOnlyFileSystem,
                    OpenError::NoWritePerms | OpenError::AccessNotAllowed => {
                        RenameError::NoWritePerms
                    }
                    _ => RenameError::Io,
                })?;
            Ok((dir, name, permissions))
        };
        let (old_dir, old_name, old_permissions) = parent(old_anchor, old_path)?;
        let (new_dir, new_name, new_permissions) = parent(new_anchor, new_path)?;
        let resolver_descriptor = |permissions: PermissionCheck| match permissions.enforcer {
            Enforcer::Resolver(descriptor) => Some((descriptor, permissions.read_only)),
            Enforcer::Backend => None,
        };
        let old_parent = resolver_descriptor(old_permissions);
        let new_parent = resolver_descriptor(new_permissions);
        // Linux checks for a cross-mount rename, then for a read-only mount, before looking up
        // either name.
        if self.composer().is_some() && Composer::<Platform>::crosses_mounts(&old_dir, &new_dir) {
            return Err(RenameError::CrossDevice);
        }
        // Otherwise only the backend knows whether the directories are on different mounts;
        // asking it relies on every backend that marks nodes `read_only` (TarRo, ReadOnly,
        // Composer virtual directories) refusing the rename without mutating anything.
        if [&old_parent, &new_parent]
            .into_iter()
            .any(|parent| matches!(parent, Some((_, true))))
        {
            return match self
                .backend
                .rename_at(old_dir, &old_name, new_dir, &new_name)
            {
                Err(RenameError::CrossDevice) => Err(RenameError::CrossDevice),
                _ => Err(RenameError::ReadOnlyFileSystem),
            };
        }
        // A trailing slash on either path requires the source to be a directory; backends already
        // require a directory source to replace only a directory.
        let require_directory = old_path.ends_with('/') || new_path.ends_with('/');
        // XXX(jayb): entry checks aren't atomic with the rename; for the broader atomicity work.
        if require_directory || old_parent.is_some() || new_parent.is_some() {
            let enforced = old_parent.is_some() || new_parent.is_some();
            let source = self
                .inspect_entry(&context, &old_dir, &old_name, |target| {
                    let target = target.ok_or(PathError::NoSuchFileOrDirectory)?;
                    if require_directory && matches!(target, ResolvedTarget::File(_)) {
                        return Err(PathError::ComponentNotADirectory.into());
                    }
                    enforced
                        .then(|| {
                            let descriptor =
                                self.entry_descriptor(context.caller, &old_dir, target, None)?;
                            Ok((descriptor, self.entry_place(&old_dir, target)))
                        })
                        .transpose()
                })
                .map_err(map_walk_error)?;
            if let Some((source, place)) = source {
                // Linux renames an entry onto itself (or another link to it) without checks, but
                // a bind of the same directory is another entry (a busy mountpoint). Entries in
                // different places differ, and a mount's root is in one place, so only nodes in
                // one place need their statuses to tell them apart; only then are they fetched.
                let replaced = self
                    .inspect_entry(&context, &new_dir, &new_name, |target| {
                        target
                            .map(|target| {
                                let same_place = self.entry_place(&new_dir, target) == place;
                                let status = (same_place
                                    && matches!(place, EntryPlace::Node { .. }))
                                .then(|| self.backend.resolved_status(context.caller, target))
                                .transpose()
                                .map_err(|_| WalkError::Io)?;
                                let descriptor = self.entry_descriptor(
                                    context.caller,
                                    &new_dir,
                                    target,
                                    status.as_ref(),
                                )?;
                                Ok((descriptor, same_place, status.map(|s| s.node_info)))
                            })
                            .transpose()
                    })
                    .map_err(map_walk_error)?;
                if let Some((_, true, node)) = &replaced {
                    let same = match node {
                        None => true,
                        Some(node) => self
                            .inspect_entry(&context, &old_dir, &old_name, |target| {
                                let target = target.ok_or(PathError::NoSuchFileOrDirectory)?;
                                let status = self
                                    .backend
                                    .resolved_status(context.caller, target)
                                    .map_err(|_| WalkError::Io)?;
                                Ok(status.node_info == *node)
                            })
                            .map_err(map_walk_error)?,
                    };
                    if same {
                        return Ok(());
                    }
                }
                let replaced = replaced
                    .as_ref()
                    .and_then(|(descriptor, ..)| descriptor.as_ref());
                let subject = context.subject;
                // Only the target directory is checked for a source the composer refuses.
                let old_parent = old_parent.as_ref().zip(source.as_ref());
                match (old_parent, &new_parent) {
                    (Some(((old, _), source)), Some((new, _))) => {
                        let node = |dir| {
                            self.backend
                                .status(context.caller, HandleRef::Dir(dir))
                                .map(|status| status.node_info)
                                .map_err(|_| RenameError::Io)
                        };
                        let moves_away =
                            || Ok::<_, RenameError>(node(&old_dir)? != node(&new_dir)?);
                        old.check_rename(subject, source, new, moves_away, replaced, false)?
                    }
                    (Some(((old, _), source)), None) => old.check_remove(subject, source, false),
                    (None, Some((new, _))) => new
                        .check(subject, Rights::TRAVERSE | Rights::ADD_ENTRY, false)
                        .and_then(|()| {
                            replaced.map_or(Ok(()), |replaced| {
                                new.check_remove(subject, replaced, false)
                            })
                        }),
                    (None, None) => Ok(()),
                }
                .map_err(|error| match error {
                    AccessError::ReadOnly => RenameError::ReadOnlyFileSystem,
                    AccessError::NotOwner => RenameError::NotTheOwner,
                    AccessError::Denied => RenameError::NoWritePerms,
                })?;
            }
        }
        self.backend
            .rename_at(old_dir, &old_name, new_dir, &new_name)
    }

    /// Create a new directory.
    pub fn mkdir<'a>(
        &self,
        context: impl Into<Context<'a>>,
        anchor: Option<DirAnchor>,
        path: &str,
        mode: Mode,
    ) -> Result<(), MkdirError> {
        // A failed mkdir may roll back a temporarily visible directory. Neither this resolver nor
        // a copy of it may mount on that directory between creation and rollback.
        let _mount_lock = self.composer().map(|c| c.mount_lock.lock());
        let context = context.into();
        let Some((parent, name)) = self
            .parent_dir_and_name(&context, anchor.clone(), path)
            .map_err(walk_error_or(MkdirError::Io))?
        else {
            return Err(MkdirError::AlreadyExists);
        };
        if matches!(name.as_str(), "." | "..") {
            return Err(MkdirError::AlreadyExists);
        }
        let descriptor =
            match Self::creation_descriptor(&context, &parent, FileKind::Directory, mode) {
                Ok(descriptor) => descriptor,
                Err(error) => {
                    return Err(
                        if matches!(self.name_exists(&context, parent, &name), Ok(true)) {
                            MkdirError::AlreadyExists
                        } else if error == AccessError::ReadOnly {
                            MkdirError::ReadOnlyFileSystem
                        } else {
                            MkdirError::NoWritePerms
                        },
                    );
                }
            };
        let result = self.backend.mkdir_at(parent, &name, descriptor).map(|_| ());
        // Backends refuse writes without checking the name.
        if let Err(MkdirError::ReadOnlyFileSystem) = result
            && let Ok(Some((parent, name))) = self.parent_dir_and_name(&context, anchor, path)
            && let Ok(true) = self.name_exists(&context, parent, &name)
        {
            return Err(MkdirError::AlreadyExists);
        }
        result
    }

    /// Remove a directory.
    pub fn rmdir<'a>(
        &self,
        context: impl Into<Context<'a>>,
        anchor: Option<DirAnchor>,
        path: &str,
    ) -> Result<(), RmdirError> {
        let _mount_lock = self.composer().map(|c| c.mount_lock.lock());
        let context = context.into();
        let Some((parent, name)) = self
            .parent_dir_and_name(&context, anchor, path)
            .map_err(walk_error_or(RmdirError::Io))?
        else {
            return Err(RmdirError::Busy);
        };
        match name.as_str() {
            "." => return Err(PathError::InvalidPathname.into()),
            ".." => return Err(RmdirError::NotEmpty),
            _ => {}
        }
        // Linux checks for a read-only mount before looking up the name.
        if Self::read_only_resolver_dir(&parent) {
            return Err(RmdirError::ReadOnlyFileSystem);
        }
        let parent = self
            .authorize_removal(&context, parent, &name)
            .map_err(walk_error_or(RmdirError::Io))?
            .map_err(|error| match error {
                AccessError::ReadOnly => RmdirError::ReadOnlyFileSystem,
                AccessError::NotOwner => RmdirError::NotTheOwner,
                AccessError::Denied => RmdirError::NoWritePerms,
            })?;
        self.backend.rmdir_at(parent, &name)
    }

    /// Read directory entries from a directory file descriptor.
    ///
    /// Returns a list of file/directory names including synthesized `.` and `..` entries.
    pub fn read_dir(
        &self,
        caller: Caller<'_>,
        entry: &ResolverEntry<Backend>,
    ) -> Result<Vec<super::DirEntry>, ReadDirError> {
        if entry.path_only {
            return Err(ReadDirError::NotOpenForReading);
        }
        let dir = match &entry.handle {
            Handle::File(_) => return Err(ReadDirError::NotADirectory),
            Handle::Dir(dir) => dir,
        };

        let mut entries = Vec::new();
        // TODO(jayb): Fill in inode info for synthesized dot entries.
        entries.push(super::DirEntry {
            name: String::from("."),
            file_type: FileType::Directory,
            ino_info: None,
        });
        entries.push(super::DirEntry {
            name: String::from(".."),
            file_type: FileType::Directory,
            ino_info: None,
        });
        entries.extend(self.backend.list_dir_at(caller, dir.clone())?);
        Ok(entries)
    }

    /// Obtain the status of a file/directory/... on the file-system.
    ///
    /// If `follow_symlinks` is false, a final symbolic link is described itself.
    pub fn file_status<'a>(
        &self,
        context: impl Into<Context<'a>>,
        anchor: Option<DirAnchor>,
        path: &str,
        follow_symlinks: bool,
    ) -> Result<super::FileStatus, FileStatusError> {
        match self.status_or_held(context.into(), anchor, path, follow_symlinks)? {
            PathOutcome::Value((status, _)) => Ok(status),
            PathOutcome::Object(_) => Err(FileStatusError::Io),
        }
    }

    /// The status of the object `path` names, with whether it is on a read-only filesystem, or
    /// the held object a process link names.
    pub(super) fn status_or_held(
        &self,
        context: Context<'_>,
        anchor: Option<DirAnchor>,
        path: &str,
        follow_symlinks: bool,
    ) -> Result<PathOutcome<(super::FileStatus, bool)>, FileStatusError> {
        let (path, walked) = self
            .resolve_path(&context, anchor, path, follow_symlinks, false)
            .map_err(walk_error_or(FileStatusError::Io))?;
        if let Walked::Object(object) = walked {
            return Ok(PathOutcome::Object(object));
        }
        let target = self
            .resolve_target(&context, &path, walked)
            .map_err(walk_error_or(FileStatusError::Io))?;
        let read_only = target.permissions().read_only;
        // Unlike an O_PATH open, this must not trigger backend open hooks.
        self.backend
            .resolved_status(context.caller, &target)
            .map(|status| PathOutcome::Value((status, read_only)))
    }

    /// Returns the current physical name of a directory (or, where the backend cannot name it,
    /// the name it was opened by), or the name a file was opened by.
    ///
    /// A file opened relative to a directory is named under that directory's current name in
    /// `anchor_view`, a view containing that directory (see [`Self::shares_anchor`]). An
    /// unlinked directory has no name.
    pub(super) fn handle_path(
        &self,
        caller: Caller<'_>,
        entry: &ResolverEntry<Backend>,
        anchor_view: &Self,
    ) -> Result<String, WalkError> {
        match &entry.handle {
            Handle::Dir(dir) => match self.backend.dir_path(caller, dir)? {
                Some(components) => Ok(ResolvedPath::join(String::new(), &components)),
                None => anchor_view.name_under_current_anchor(caller, entry),
            },
            Handle::File(_) => anchor_view.name_under_current_anchor(caller, entry),
        }
    }

    /// The name an entry was opened by, following renames of the directory it was opened from.
    fn name_under_current_anchor(
        &self,
        caller: Caller<'_>,
        entry: &ResolverEntry<Backend>,
    ) -> Result<String, WalkError> {
        let Some(anchor) = &entry.name.anchor else {
            return Ok(entry.name.to_absolute());
        };
        match self.backend.dir_path(caller, &anchor.dir) {
            Ok(Some(mut components)) => {
                components.extend(entry.name.components.iter().cloned());
                Ok(ResolvedPath::join(String::new(), &components))
            }
            Ok(None) | Err(WalkError::PathError(PathError::NoSuchFileOrDirectory)) => {
                Ok(entry.name.to_absolute())
            }
            Err(error) => Err(error),
        }
    }

    /// Equivalent to [`Self::file_status`], but on an open entry instead.
    pub fn handle_status(
        &self,
        caller: Caller<'_>,
        entry: &ResolverEntry<Backend>,
    ) -> Result<super::FileStatus, FileStatusError> {
        self.backend.status(caller, entry.handle.as_ref())
    }

    /// Applies, or fails without blocking, an advisory whole-file lock held by the open
    /// description `owner`.
    ///
    /// Conflicts fail with [`BrokerError::NonBlockingWouldBlock`](crate::BrokerError), since
    /// waiting in the broker could block the request that unlocks.
    pub(super) fn lock(
        &self,
        entry: &ResolverEntry<Backend>,
        owner: Weak<dyn Send + Sync>,
        operation: FileLockOperation,
    ) -> crate::Result<Result<(), FileStatusError>> {
        let request = match operation {
            FileLockOperation::Shared | FileLockOperation::Exclusive => {
                let key = match self.backend.lock_key(entry.handle.as_ref()) {
                    Some((space, id)) => LockKey::Backend(space, id),
                    None => match self.handle_status(Caller::default(), entry) {
                        Ok(status) => LockKey::Node(status.node_info.dev, status.node_info.ino),
                        Err(error) => return Ok(Err(error)),
                    },
                };
                Some((key, operation))
            }
            FileLockOperation::Unlock => None,
        };
        if !self.flocks.set(owner, request)? {
            return Err(crate::BrokerError::NonBlockingWouldBlock);
        }
        Ok(Ok(()))
    }

    /// Shared terminal backing a non-path-only entry.
    pub fn terminal(&self, entry: &ResolverEntry<Backend>) -> Option<Arc<dyn TerminalEndpoint>> {
        match &entry.handle {
            Handle::File(file) if !entry.path_only => match self.backend.terminal(file)? {
                FileTerminal::Fixed(terminal) => Some(terminal),
                FileTerminal::OpenersControlling => entry
                    .controlling_terminal
                    .as_ref()
                    .map(|controlling| Arc::clone(&controlling.terminal)),
            },
            Handle::File(_) | Handle::Dir(_) => None,
        }
    }

    /// Readiness of an open entry whose reads or writes can fail with `WouldBlock`, or `None` if
    /// they always make progress. Path-only entries never read or write.
    pub fn readiness_source(
        &self,
        entry: &ResolverEntry<Backend>,
    ) -> Option<Arc<dyn ReadinessSource>> {
        if let Some(controlling) = &entry.controlling_terminal {
            return Some(Arc::clone(&controlling.terminal) as Arc<dyn ReadinessSource>);
        }
        match &entry.handle {
            Handle::File(file) if !entry.path_only => self.backend.readiness_source(file),
            Handle::File(_) | Handle::Dir(_) => None,
        }
    }

    /// Get static backing data for a file, if available and supported.
    ///
    /// This method returns the (entire) underlying static byte slice if the file's contents are
    /// backed by borrowed static data (e.g., set up via [`super::in_mem::InitialNode::File`]).
    ///
    /// Returns `None` if no static backing data is available/supported.
    pub fn get_static_backing_data(&self, entry: &ResolverEntry<Backend>) -> Option<&'static [u8]> {
        match &entry.handle {
            Handle::File(file) => self.backend.get_static_backing_data(file),
            Handle::Dir(_) => None,
        }
    }

    /// Returns the host shared object holding an open file's contents, for a `MAP_SHARED`
    /// mapping, and whether it may be mapped writable.
    ///
    /// The file must be open for reading, and the object may be mapped writable exactly when the
    /// file is open for writing too, as Linux allows of a shared mapping that `mprotect` may
    /// later make writable.
    pub fn map_shared(
        &self,
        entry: &ResolverEntry<Backend>,
    ) -> Result<super::shared_storage::SharedMapping, MapSharedError> {
        // An `O_PATH` descriptor cannot be mapped whatever it names, as Linux fails `mmap` of
        // one with `EBADF`.
        if entry.path_only {
            return Err(MapSharedError::PathOnly);
        }
        let file = match &entry.handle {
            Handle::File(file) => file,
            Handle::Dir(_) => return Err(MapSharedError::IsDirectory),
        };
        if !entry.read_allowed {
            return Err(MapSharedError::NotForReading);
        }
        let file = self.backend.map_shared(file)?;
        Ok(super::shared_storage::SharedMapping {
            file,
            writable: entry.write_allowed,
        })
    }
}

fn path_open_flags(flags: OFlags) -> OFlags {
    if flags.contains(OFlags::PATH) {
        flags & (OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC)
    } else {
        flags
    }
}

fn open_access(flags: OFlags) -> (bool, bool) {
    let access = flags & (OFlags::WRONLY | OFlags::RDWR);
    (
        access == OFlags::RDONLY || access == OFlags::RDWR,
        access == OFlags::WRONLY || access == OFlags::RDWR,
    )
}

/// The data rights a file open with read and/or write access needs.
fn file_rights(read: bool, write: bool) -> Rights {
    let mut rights = Rights::empty();
    rights.set(Rights::READ, read);
    rights.set(Rights::WRITE, write);
    rights
}

fn open_refusal(error: AccessError) -> OpenError {
    match error {
        AccessError::ReadOnly => OpenError::ReadOnlyFileSystem,
        AccessError::Denied | AccessError::NotOwner => OpenError::AccessNotAllowed,
    }
}

/// How an open entry's object is authorized, recorded at open with no status request.
#[derive(Clone, Copy)]
struct OpenPermissionCheck {
    /// Whether the resolver checks the object's descriptor ([`Enforcer::Resolver`]).
    by_resolver: bool,
    /// Whether the object is on a read-only filesystem.
    read_only: bool,
}

impl From<&PermissionCheck> for OpenPermissionCheck {
    fn from(check: &PermissionCheck) -> Self {
        Self {
            by_resolver: matches!(check.enforcer, Enforcer::Resolver(_)),
            read_only: check.read_only,
        }
    }
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "resolver fd entries carry independent descriptor flags"
)]
/// Authoritative resolver-owned state for one open filesystem entry.
pub struct ResolverEntry<Backend: super::backend::Backend> {
    handle: Handle,
    _backend: core::marker::PhantomData<Backend>,
    read_allowed: bool,
    write_allowed: bool,
    pub(super) position: usize,
    /// A sequential directory read resumes after this name even if it has been removed.
    pub(super) directory_after_name: Option<String>,
    append_mode: bool,
    /// Whether reads and writes that would block fail instead of waiting.
    nonblocking: bool,
    path_only: bool,
    permission_check: OpenPermissionCheck,
    seek_behavior: SeekBehavior,
    /// Symlink-expanded location of the opened object, relative to the directory it was opened
    /// from (or to the root), as resolved when it was opened. Backend operations that need a
    /// path rewalk it; later renames or removals of the object are not reflected.
    name: ResolvedPath,
    /// The controlling terminal that the file referred to when it was opened,
    /// if it refers to the opener's (see [`FileTerminal::OpenersControlling`]).
    controlling_terminal: Option<ReopenedTerminal>,
}

/// A terminal reopened by [`TerminalEndpoint::reopen`], which stays open
/// until this drops.
struct ReopenedTerminal {
    terminal: Arc<dyn TerminalEndpoint>,
    _file: Box<dyn Send + Sync>,
}

impl<Backend: super::backend::Backend> ResolverEntry<Backend> {
    /// Whether the open object is on a read-only filesystem.
    pub(super) const fn read_only(&self) -> bool {
        self.permission_check.read_only
    }

    fn new(
        handle: Handle,
        permission_check: OpenPermissionCheck,
        seek_behavior: SeekBehavior,
        name: ResolvedPath,
        flags: OFlags,
    ) -> Self {
        let (read_allowed, write_allowed) = open_access(flags);
        Self {
            handle,
            _backend: PhantomData,
            read_allowed,
            write_allowed,
            position: 0,
            directory_after_name: None,
            append_mode: flags.contains(OFlags::APPEND),
            nonblocking: flags.contains(OFlags::NONBLOCK),
            path_only: flags.contains(OFlags::PATH),
            permission_check,
            seek_behavior,
            name,
            controlling_terminal: None,
        }
    }

    /// Captures this entry as the starting point of relative lookups. Relative lookups from the
    /// anchor of a non-directory fail with [`PathError::ComponentNotADirectory`].
    // TODO: this formats the recorded name on every relative lookup although the hint is only
    // read as a fallback. Store it once (e.g. as `Arc<str>` with a length) when the entry opens.
    #[must_use]
    pub(crate) fn anchor(&self) -> DirAnchor {
        DirAnchor(match &self.handle {
            Handle::Dir(dir) => Some(WalkAnchor {
                dir: dir.clone(),
                hint: self.name.to_absolute(),
            }),
            Handle::File(_) => None,
        })
    }

    pub(crate) const fn is_path_only(&self) -> bool {
        self.path_only
    }

    pub(super) const fn is_directory(&self) -> bool {
        matches!(self.handle, Handle::Dir(_))
    }

    /// Absolute name of the opened object as recorded when it was opened, naming the directory
    /// it was opened from by that directory's recorded name.
    #[cfg(test)]
    pub(super) fn recorded_name(&self) -> String {
        self.name.to_absolute()
    }

    pub(crate) const fn allows_read(&self) -> bool {
        self.read_allowed
    }

    pub(crate) const fn allows_write(&self) -> bool {
        self.write_allowed
    }

    pub(crate) const fn is_append(&self) -> bool {
        self.append_mode
    }

    pub(crate) fn set_append(&mut self, append: bool) {
        self.append_mode = append;
    }

    pub(crate) const fn is_nonblocking(&self) -> bool {
        self.nonblocking
    }

    pub(crate) fn set_nonblocking(&mut self, nonblocking: bool) {
        self.nonblocking = nonblocking;
    }

    pub(crate) const fn uses_position(&self) -> bool {
        matches!(
            self.seek_behavior,
            SeekBehavior::PositionBased | SeekBehavior::PositionBasedNonSeekable
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::{in_mem::InMem, inode_allocator::InodeAllocators};
    use crate::test_platform::TestPlatform;
    use crate::test_support::subject;

    #[test]
    fn authorized_security_changes_drop_unchanged_ids() {
        use crate::test_support::IDENTITIES;
        let (owner, group) = (IDENTITIES.owner(1), IDENTITIES.group(1));
        let (new_owner, new_group) = (IDENTITIES.owner(2), IDENTITIES.group(2));
        let access = Some(Access::Mode(Mode::RWXU));
        let descriptor = SecurityDescriptor {
            kind: FileKind::File,
            owner,
            group,
            access: Access::Mode(Mode::RWXU),
        };
        let authorize = |user: &Subject, owner, group| {
            Resolver::<TestPlatform, InMem<TestPlatform>>::authorize_security(
                &user.into(),
                &descriptor,
                SecurityChange {
                    owner,
                    group,
                    access: access.clone(),
                },
            )
            .map(|(change, _)| change)
        };
        let user = &subject(1, 1, Privileges::all());
        // Unchanged ids are dropped, but the access part is kept as supplied.
        assert_eq!(
            authorize(user, Some(owner), Some(new_group)).unwrap(),
            SecurityChange {
                owner: None,
                group: Some(new_group),
                access: access.clone(),
            }
        );
        assert_eq!(
            authorize(user, Some(new_owner), Some(group)).unwrap(),
            SecurityChange {
                owner: Some(new_owner),
                group: None,
                access: access.clone(),
            }
        );
        // An unchanged part is still authorized as supplied.
        assert!(matches!(
            authorize(&subject(2, 2, Privileges::empty()), Some(owner), None),
            Err(SetSecurityError::NotTheOwner)
        ));
    }

    #[test]
    fn directory_paths_follow_identity_across_rename_removal_and_mounts() {
        use crate::fs::composer::Composer;
        let fs = Resolver::<TestPlatform, _>::new(
            Composer::<TestPlatform>::builder(crate::test_support::FILE_SERVICE)
                .mount("/bridge/fs", InMem::<TestPlatform>::new)
                .mount("/bridge/fs/nested", InMem::<TestPlatform>::new)
                .build()
                .unwrap(),
        );
        let user = &subject(0, 0, Privileges::all());
        let mode = Mode::RWXU;
        let open = |path| fs.open(user, None, path, OFlags::PATH, mode).unwrap();
        for path in ["/", "/bridge", "/bridge/fs", "/bridge/fs/nested"] {
            assert_eq!(
                fs.handle_path(Caller::default(), &open(path), &fs).unwrap(),
                path
            );
        }
        fs.mkdir(user, None, "/bridge/fs/old", mode).unwrap();
        fs.mkdir(user, None, "/bridge/fs/old/child", mode).unwrap();
        let dir = open("/bridge/fs/old/child");
        let anchored = fs
            .open(
                user,
                Some(open("/bridge/fs/old").anchor()),
                "anchored",
                OFlags::CREAT,
                mode,
            )
            .unwrap();
        fs.rename(user, None, "/bridge/fs/old", None, "/bridge/fs/moved")
            .unwrap();
        fs.mkdir(user, None, "/bridge/fs/old", mode).unwrap();
        assert_eq!(
            fs.handle_path(Caller::default(), &dir, &fs).unwrap(),
            "/bridge/fs/moved/child"
        );
        // A file opened relative to a directory is named under the directory's current name.
        assert_eq!(
            fs.handle_path(Caller::default(), &anchored, &fs).unwrap(),
            "/bridge/fs/moved/anchored"
        );

        fs.rename(
            user,
            None,
            "/bridge/fs/moved/child",
            None,
            "/bridge/fs/promoted",
        )
        .unwrap();
        let nested = fs
            .open(user, Some(dir.anchor()), "../nested", OFlags::PATH, mode)
            .unwrap();
        assert_eq!(
            fs.handle_status(Caller::default(), &nested)
                .unwrap()
                .node_info,
            fs.handle_status(Caller::default(), &open("/bridge/fs/nested"))
                .unwrap()
                .node_info
        );
        fs.rmdir(user, None, "/bridge/fs/promoted").unwrap();
        fs.mkdir(user, None, "/bridge/fs/promoted", mode).unwrap();
        assert!(matches!(
            fs.handle_path(Caller::default(), &dir, &fs),
            Err(WalkError::PathError(PathError::NoSuchFileOrDirectory))
        ));
    }

    #[test]
    fn directory_covered_by_a_later_mount_is_not_reported_removed() {
        use crate::fs::composer::Composer;
        let fs = Resolver::<TestPlatform, _>::new(
            Composer::<TestPlatform>::builder(crate::test_support::FILE_SERVICE)
                .mount("/", InMem::<TestPlatform>::new)
                .build()
                .unwrap(),
        );
        let user = &subject(0, 0, Privileges::all());
        let mode = Mode::RWXU;
        fs.mkdir(user, None, "/mnt", mode).unwrap();
        fs.mkdir(user, None, "/mnt/dir", mode).unwrap();
        let dir = fs.open(user, None, "/mnt/dir", OFlags::PATH, mode).unwrap();
        fs.mount_in_mem(user, "/mnt").unwrap();
        // The shadowed directory is still linked, so it must not be reported as removed.
        assert_eq!(
            fs.handle_path(Caller::default(), &dir, &fs).unwrap(),
            "/mnt/dir"
        );
    }

    #[test]
    fn dotdot_onto_a_covered_directory_reaches_the_covering_mount() {
        use crate::fs::composer::Composer;
        let fs = Resolver::<TestPlatform, _>::new(
            Composer::<TestPlatform>::builder(crate::test_support::FILE_SERVICE)
                .mount("/", InMem::<TestPlatform>::new)
                .build()
                .unwrap(),
        );
        let user = &subject(0, 0, Privileges::all());
        let mode = Mode::RWXU;
        fs.mkdir(user, None, "/dir", mode).unwrap();
        fs.mkdir(user, None, "/dir/sub", mode).unwrap();
        let sub = fs.open(user, None, "/dir/sub", OFlags::PATH, mode).unwrap();
        fs.mount_in_mem(user, "/dir").unwrap();
        // Linux: `handle_dots` steps into whatever is mounted on the parent (fs/namei.c).
        let parent = fs
            .open(user, Some(sub.anchor()), "..", OFlags::PATH, mode)
            .unwrap();
        assert_eq!(
            fs.handle_status(Caller::default(), &parent)
                .unwrap()
                .node_info,
            fs.file_status(user, None, "/dir", true).unwrap().node_info
        );
        assert!(
            fs.file_status(user, Some(sub.anchor()), "../sub", true)
                .is_err()
        );
    }

    #[test]
    fn unnamed_mounted_parent_still_supports_dotdot() {
        use crate::fs::composer::Composer;
        let fs = Resolver::<TestPlatform, _>::new(
            Composer::<TestPlatform>::builder(crate::test_support::FILE_SERVICE)
                .mount("/", InMem::<TestPlatform>::new)
                .mount("/nested", InMem::<TestPlatform>::new)
                .build()
                .unwrap(),
        );
        let user = &subject(0, 0, Privileges::all());
        let mode = Mode::RWXU;
        fs.mkdir(user, None, "/parent", mode).unwrap();
        fs.mkdir(user, None, "/parent/child", mode).unwrap();
        let child = fs
            .open(user, None, "/parent/child", OFlags::PATH, mode)
            .unwrap();
        fs.rmdir(user, None, "/parent/child").unwrap();
        fs.rmdir(user, None, "/parent").unwrap();
        let parent = fs
            .open(user, Some(child.anchor()), "..", OFlags::PATH, mode)
            .unwrap();
        assert!(matches!(
            fs.handle_path(Caller::default(), &parent, &fs),
            Err(WalkError::PathError(PathError::NoSuchFileOrDirectory))
        ));
        assert!(
            fs.open(user, Some(parent.anchor()), "nested", OFlags::PATH, mode)
                .is_err()
        );
        let nested = fs
            .open(user, Some(parent.anchor()), "../nested", OFlags::PATH, mode)
            .unwrap();
        assert_eq!(
            fs.handle_path(Caller::default(), &nested, &fs).unwrap(),
            "/nested"
        );
    }

    #[test]
    fn set_times_uses_held_directory_after_rename() {
        let fs = Resolver::<TestPlatform, _>::new(InMem::<TestPlatform>::new(
            InodeAllocators::new(crate::test_support::FILE_SERVICE).next(),
        ));
        let user = &subject(0, 0, Privileges::all());
        fs.mkdir(user, None, "/dir", Mode::RWXU).unwrap();
        let dir = fs
            .open(user, None, "/dir", OFlags::PATH, Mode::empty())
            .unwrap();
        let child = fs
            .open(user, Some(dir.anchor()), "child", OFlags::CREAT, Mode::RWXU)
            .unwrap();
        fs.rename(user, None, "/dir", None, "/moved").unwrap();
        fs.mkdir(user, None, "/dir", Mode::RWXU).unwrap();
        let decoy = fs
            .open(user, None, "/dir/child", OFlags::CREAT, Mode::RWXU)
            .unwrap();
        let before = fs.handle_status(Caller::default(), &decoy).unwrap().times;
        let mtime = crate::fs::FileTimestamp {
            seconds: 123,
            nanoseconds: 456,
        };
        let change = SetFileTimes {
            access: FileTimeUpdate::Omit,
            modify: FileTimeUpdate::Set(mtime),
        };
        fs.set_times(user, &child, &change).unwrap();
        assert_eq!(
            fs.handle_status(Caller::default(), &child)
                .unwrap()
                .times
                .unwrap()
                .modified,
            mtime
        );
        assert_eq!(
            fs.handle_status(Caller::default(), &decoy).unwrap().times,
            before
        );
    }

    #[test]
    fn relative_operations_follow_held_directories_after_rename() {
        let fs = Resolver::<TestPlatform, _>::new(InMem::<TestPlatform>::new(
            InodeAllocators::new(crate::test_support::FILE_SERVICE).next(),
        ));
        let user = &subject(0, 0, Privileges::all());
        let mode = Mode::RWXU;
        let open_dir = |path| {
            fs.open(user, None, path, OFlags::PATH | OFlags::DIRECTORY, mode)
                .unwrap()
        };
        fs.mkdir(user, None, "/old", mode).unwrap();
        fs.mkdir(user, None, "/dst", mode).unwrap();
        let src = open_dir("/old");
        let dst = open_dir("/dst");
        fs.rename(user, None, "/old", None, "/dst/moved").unwrap();
        fs.mkdir(user, None, "/old", mode).unwrap();

        fs.mkdir(user, Some(src.anchor()), "sub", mode).unwrap();
        let file = fs
            .open(user, Some(src.anchor()), "sub/f", OFlags::CREAT, mode)
            .unwrap();
        let ino = fs
            .handle_status(Caller::default(), &file)
            .unwrap()
            .node_info
            .ino;
        fs.symlink(user, "sub/../sub/f", Some(src.anchor()), "relative")
            .unwrap();
        assert_eq!(
            fs.read_link(user, Some(src.anchor()), "relative").unwrap(),
            "sub/../sub/f"
        );
        fs.symlink(user, "/dst/moved/sub/f", Some(dst.anchor()), "absolute")
            .unwrap();
        for path in ["relative", "../absolute"] {
            assert_eq!(
                fs.file_status(user, Some(src.anchor()), path, true)
                    .unwrap()
                    .node_info
                    .ino,
                ino,
                "wrong inode for {path}"
            );
        }
        fs.chmod(user, Some(src.anchor()), "relative", Mode::RUSR)
            .unwrap();
        fs.chown(user, Some(src.anchor()), "relative", true, Some(42), None)
            .unwrap();
        fs.rename(
            user,
            Some(src.anchor()),
            "sub/f",
            Some(dst.anchor()),
            "received",
        )
        .unwrap();
        assert_eq!(
            fs.file_status(user, None, "/dst/received", true)
                .unwrap()
                .node_info
                .ino,
            ino
        );
        assert!(fs.file_status(user, None, "/old/sub", true).is_err());
        fs.unlink(user, Some(dst.anchor()), "received").unwrap();
        fs.rmdir(user, Some(src.anchor()), "sub").unwrap();

        assert!(matches!(
            fs.file_status(user, Some(file.anchor()), "child", true),
            Err(FileStatusError::PathError(
                PathError::ComponentNotADirectory
            ))
        ));
        assert!(
            fs.file_status(user, Some(file.anchor()), "/dst", true)
                .is_ok()
        );
        // Search checks apply to held directories as of now, not as of when they were opened.
        let owner = &subject(1000, 1000, Privileges::empty());
        fs.chmod(user, None, "/dst", Mode::RWXU | Mode::XOTH)
            .unwrap();
        fs.chown(user, None, "/dst/moved", true, Some(1000), Some(1000))
            .unwrap();
        fs.chmod(user, None, "/dst/moved", Mode::WUSR).unwrap();
        assert!(matches!(
            fs.open(owner, Some(src.anchor()), "new", OFlags::CREAT, mode),
            Err(OpenError::PathError(PathError::NoSearchPerms))
        ));
        assert!(matches!(
            fs.mkdir(owner, Some(dst.anchor()), "moved/new", mode),
            Err(MkdirError::PathError(PathError::NoSearchPerms))
        ));
        for path in [".", "..", "relative"] {
            assert!(matches!(
                fs.file_status(owner, Some(src.anchor()), path, true),
                Err(FileStatusError::PathError(PathError::NoSearchPerms))
            ));
        }
    }

    #[test]
    fn handles_cross_mounts_added_after_they_were_opened() {
        use crate::fs::composer::Composer;
        let fs = Resolver::<TestPlatform, _>::new(
            Composer::<TestPlatform>::builder(crate::test_support::FILE_SERVICE)
                .mount("/", InMem::<TestPlatform>::new)
                .build()
                .unwrap(),
        );
        let user = &subject(0, 0, Privileges::all());
        let mode = Mode::RWXU;
        fs.mkdir(user, None, "/a", mode).unwrap();
        fs.mkdir(user, None, "/a/b", mode).unwrap();
        fs.mkdir(user, None, "/a/t", mode).unwrap();
        let b = fs.open(user, None, "/a/b", OFlags::PATH, mode).unwrap();
        let a = fs
            .open(user, Some(b.anchor()), "..", OFlags::PATH, mode)
            .unwrap();
        // Both handles now record locations under `/a`.
        fs.rename(user, None, "/a", None, "/z").unwrap();
        fs.mount_in_mem(user, "/z/t").unwrap();
        let created = fs
            .open(user, Some(a.anchor()), "t/x", OFlags::CREAT, mode)
            .unwrap();
        let mounted = fs.open(user, None, "/z/t", OFlags::PATH, mode).unwrap();
        assert_eq!(
            fs.handle_status(Caller::default(), &created)
                .unwrap()
                .node_info
                .dev,
            fs.handle_status(Caller::default(), &mounted)
                .unwrap()
                .node_info
                .dev
        );
        assert!(fs.file_status(user, None, "/z/t/x", true).is_ok());
    }

    #[test]
    fn dotdot_from_a_mount_root_reaches_the_outer_namespace() {
        use crate::fs::composer::Composer;
        let fs = Resolver::<TestPlatform, _>::new(
            Composer::<TestPlatform>::builder(crate::test_support::FILE_SERVICE)
                .mount("/", InMem::<TestPlatform>::new)
                .mount("/m", InMem::<TestPlatform>::new)
                .build()
                .unwrap(),
        );
        let user = &subject(0, 0, Privileges::all());
        let mode = Mode::RWXU;
        fs.mkdir(user, None, "/outer", mode).unwrap();
        let m = fs.open(user, None, "/m", OFlags::PATH, mode).unwrap();
        let up = fs
            .open(user, Some(m.anchor()), "..", OFlags::PATH, mode)
            .unwrap();
        assert_eq!(fs.handle_path(Caller::default(), &up, &fs).unwrap(), "/");
        let outer = fs
            .open(user, Some(m.anchor()), "../outer", OFlags::PATH, mode)
            .unwrap();
        assert_eq!(
            fs.handle_status(Caller::default(), &outer)
                .unwrap()
                .node_info,
            fs.file_status(user, None, "/outer", true)
                .unwrap()
                .node_info
        );
        let top = fs
            .open(user, Some(m.anchor()), "../../..", OFlags::PATH, mode)
            .unwrap();
        assert_eq!(fs.handle_path(Caller::default(), &top, &fs).unwrap(), "/");
    }

    #[test]
    fn removed_directories_accept_no_new_entries() {
        let fs = Resolver::<TestPlatform, _>::new(InMem::<TestPlatform>::new(
            InodeAllocators::new(crate::test_support::FILE_SERVICE).next(),
        ));
        let user = &subject(0, 0, Privileges::all());
        let mode = Mode::RWXU;
        fs.mkdir(user, None, "/d", mode).unwrap();
        fs.mkdir(user, None, "/e", mode).unwrap();
        let d = fs
            .open(user, None, "/d", OFlags::RDONLY | OFlags::DIRECTORY, mode)
            .unwrap();
        fs.rmdir(user, None, "/d").unwrap();
        assert!(matches!(
            fs.mkdir(user, Some(d.anchor()), "x", mode),
            Err(MkdirError::PathError(PathError::NoSuchFileOrDirectory))
        ));
        assert!(matches!(
            fs.open(user, Some(d.anchor()), "x", OFlags::CREAT, mode),
            Err(OpenError::PathError(PathError::NoSuchFileOrDirectory))
        ));
        assert!(matches!(
            fs.symlink(user, "target", Some(d.anchor()), "x"),
            Err(SymlinkError::PathError(PathError::NoSuchFileOrDirectory))
        ));
        assert!(matches!(
            fs.rename(user, None, "/e", Some(d.anchor()), "e"),
            Err(RenameError::PathError(PathError::NoSuchFileOrDirectory))
        ));
        assert!(matches!(
            fs.read_dir(Caller::default(), &d),
            Err(ReadDirError::Removed)
        ));
        assert!(fs.file_status(user, None, "/e", true).is_ok());
    }
}
