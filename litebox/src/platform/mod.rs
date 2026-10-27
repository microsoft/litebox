// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The underlying platform upon which LiteBox resides.
//!
//! The top-level trait that denotes something is a valid LiteBox platform is [`Provider`]. This
//! trait is merely a collection of subtraits that could be composed independently from various
//! other crates that implement them upon various types.

mod arch;
pub mod common_providers;
pub mod page_mgmt;
pub mod trivial_providers;
mod vector;

#[cfg(test)]
pub(crate) mod mock;

use thiserror::Error;
use zerocopy::{FromBytes, IntoBytes};

use litebox_platform::sync::{RawMutexProvider, WaitWakerProvider};
use litebox_platform::time::TimeProvider;

pub use arch::{ArchSpecificError, ArchSpecificProvider, ArchSpecificRegister};
pub use page_mgmt::{PageManagementProvider, SharedObjectProvider};
pub use vector::GuestVectorStateProvider;

/// A provider of a platform upon which LiteBox can execute.
///
/// Ideally, a [`Provider`] is zero-sized, and only exists to provide access to functionality
/// provided by it. _However_, most of the provided APIs within the provider act upon an `&self` to
/// allow storage of any useful "globals" within it necessary.
pub trait Provider:
    RawMutexProvider + WaitWakerProvider + TimeProvider + ArchSpecificProvider + RawPointerProvider
{
}

/// Thread management provider.
pub trait ThreadProvider: RawPointerProvider {
    /// Execution context for the current thread of the guest program.
    type ExecutionContext;
    /// Error type for [`ThreadProvider::spawn_thread`].
    type ThreadSpawnError: core::error::Error;
    type ThreadHandle: 'static + Send + Sync;

    /// Spawn a new thread with the given entry point.
    ///
    /// `ctx` contains the initial register state, including the entry point and stack pointer.
    ///
    /// `init_thread` provides an object used to initialize the shim on the new thread.
    ///
    /// # Safety
    ///
    /// The context must be valid.
    unsafe fn spawn_thread(
        &self,
        ctx: &Self::ExecutionContext,
        init_thread: alloc::boxed::Box<
            dyn crate::shim::InitThread<ExecutionContext = Self::ExecutionContext>,
        >,
    ) -> Result<(), Self::ThreadSpawnError>;

    /// Waits for exited guests' host teardown that must finish before cloning the process.
    fn wait_for_thread_teardown(&self) {}

    /// Returns a handle to the current thread, which can be used to interrupt
    /// it later.
    ///
    /// # Panics
    /// May panic if called outside the platform's call to one of the
    /// [`EnterShim`] methods.
    ///
    /// [`EnterShim`]: crate::shim::EnterShim
    fn current_thread(&self) -> Self::ThreadHandle;

    /// Interrupt the given thread from running guest code.
    ///
    /// Ensures that one of the [`EnterShim`] methods ([`EnterShim::interrupt`]
    /// if no other guest exit is concurrently in progress) is called on the
    /// thread as soon as possible, interrupting currently running guest code if
    /// needed.
    ///
    /// [`EnterShim`]: crate::shim::EnterShim
    /// [`EnterShim::interrupt`]: crate::shim::EnterShim::interrupt
    fn interrupt_thread(&self, thread: &Self::ThreadHandle);

    /// Moves `ctx`, the current thread's return from the syscall the platform
    /// passed to [`EnterShim::syscall`], back to the guest instruction that
    /// made the syscall, so that resuming `ctx` makes it again.
    ///
    /// Only the program counter changes: restoring the registers the syscall
    /// was made with is up to the caller. How the guest makes a syscall (e.g.,
    /// with the architecture's syscall instruction, or a jump the syscall
    /// rewriter put in its place) is the platform's own, and may differ from
    /// one syscall to the next.
    ///
    /// # Panics
    /// May panic if called outside the platform's call to
    /// [`EnterShim::syscall`].
    ///
    /// [`EnterShim::syscall`]: crate::shim::EnterShim::syscall
    fn rewind_syscall(&self, ctx: &mut Self::ExecutionContext);

    /// Runs `f` on the current thread after performing any platform-specific
    /// thread registration needed for [`current_thread`](Self::current_thread)
    /// and related functionality to work.
    ///
    /// This is intended for test threads that do not go through the normal
    /// [`spawn_thread`](Self::spawn_thread) / guest entry path. The platform
    /// sets up thread state before calling `f` and tears it down afterward.
    ///
    /// The default implementation simply calls `f()` with no additional setup.
    /// Platforms that require explicit thread registration should override this.
    #[cfg(debug_assertions)]
    fn run_test_thread<R>(f: impl FnOnce() -> R) -> R {
        f()
    }
}

/// Result returned by [`ProcessProvider::fork_process`].
pub enum ForkResult<Handle> {
    /// The parent owns a handle to the new process.
    Parent(Handle),
    /// The child resumes on the calling thread.
    Child,
}

/// Error returned by [`ProcessProvider::fork_process`].
#[derive(Debug, Error)]
pub enum ForkError<E> {
    #[error("native process cloning is unsupported")]
    Unsupported,
    /// Native cloning or startup failed.
    #[error(transparent)]
    Failed(E),
}

/// Process management provider.
pub trait ProcessProvider {
    /// The process handle type.
    type ProcessHandle: ProcessHandle<Error = Self::ProcessError>;
    /// Error type for process operations.
    type ProcessError: core::error::Error;

    /// Duplicates the caller's address space with only the calling thread.
    ///
    /// Depending on the host, the child starts either suspended or already running. A suspended
    /// child runs nothing until the parent calls [`ProcessHandle::resume`], so the parent must
    /// resume it before anything that waits on the child.
    ///
    /// # Safety
    ///
    /// All other relevant threads must be quiescent. The child must immediately enter a
    /// clone-safe bootstrap path, prepare its platform state, and never return through or
    /// destroy the copied runtime. Inherited locks may belong to threads that no longer exist.
    ///
    /// Implementations hold the guard from [`crate::sync::hold_for_fork`] across the clone
    /// itself, taking it after any tracked locks of their own and dropping it before taking or
    /// releasing a tracked lock again.
    unsafe fn fork_process()
    -> Result<ForkResult<Self::ProcessHandle>, ForkError<Self::ProcessError>> {
        Err(ForkError::Unsupported)
    }

    /// Prepares platform state in the child created by [`Self::fork_process`].
    ///
    /// # Safety
    ///
    /// The caller must be the sole thread in a newly cloned process and must never return
    /// through the copied guest-thread stack, including on failure.
    unsafe fn prepare_fork_child() -> Result<(), Self::ProcessError>;
}

/// A handle to a process created by [`ProcessProvider::fork_process`].
pub trait ProcessHandle {
    /// Error type for process operations.
    type Error: core::error::Error;

    /// Returns the host process ID of the clone.
    fn process_id(&self) -> Result<u32, Self::Error>;

    /// Releases the clone's initial suspension, or succeeds if it was created running.
    /// See [`ProcessProvider::fork_process`].
    fn resume(&self) -> Result<(), Self::Error>;

    /// Terminates the clone after startup fails.
    fn terminate(&self) -> Result<(), Self::Error>;
}

#[non_exhaustive]
#[derive(Error, Debug)]
pub enum TimerCreationError {
    #[error("The platform does not support timers at all.")]
    Unsupported,
}

/// Timer support for proactive signal delivery.
pub trait TimerProvider {
    /// The timer handle type.
    type TimerHandle: TimerHandle;
    /// The signal type delivered by timers.
    type Signal;

    /// Create a new one-shot timer that delivers `signal` when it fires.
    ///
    /// By default, this returns an error indicating that timers are not supported.
    /// Platforms that support it should overwrite this.
    #[expect(unused_variables, reason = "returns an error by default")]
    fn create_timer(&self, signal: Self::Signal) -> Result<Self::TimerHandle, TimerCreationError> {
        Err(TimerCreationError::Unsupported)
    }
}

/// A handle to a platform timer created by [`TimerProvider::create_timer`].
pub trait TimerHandle: Sized {
    /// Arm (or re-arm) the timer to fire after `duration` elapses.
    ///
    /// If the timer is already armed, the previous deadline is replaced.
    /// A zero duration cancels the timer without firing.
    fn set_timer(&self, duration: core::time::Duration);

    /// Delete the timer.
    fn delete_timer(self) {}
}

/// Provider for consuming platform-originating signals.
///
/// Platforms can record signals (e.g., `SIGINT`) and the shim should call
/// [`SignalProvider::take_pending_signals`] to consume them.
pub trait SignalProvider {
    /// The signal type produced by this platform.
    type Signal;

    /// Atomically take all pending asynchronous signals (e.g., SIGINT and SIGALRM)
    /// for the current thread, passing each one to `f`.
    ///
    /// Platforms that support asynchronous signals should override this method.
    #[expect(unused_variables, reason = "no-op by default")]
    fn take_pending_signals(&self, f: impl FnMut(Self::Signal)) {}
}

/// A common interface for raw pointers, aimed at usage in shims _above_ LiteBox.
///
/// Essentially, these types indicate "user" pointers (which are allowed to be null). Platforms with
/// no meaningful user-kernel separation can use [`trivial_providers::TransparentConstPtr`] and
/// [`trivial_providers::TransparentMutPtr`]. Platforms with meaningful user-kernel separation
/// should define their own `repr(C)` newtype wrappers that perform relevant copying between user
/// and kernel.
pub trait RawPointerProvider {
    type RawConstPointer<T: FromBytes>: RawConstPointer<T>;
    type RawMutPointer<T: FromBytes + IntoBytes>: RawMutPointer<T>;
}

/// A read-only raw pointer, morally equivalent to `*const T`.
///
/// See [`RawPointerProvider`] for details.
pub trait RawConstPointer<T>: Copy + core::fmt::Debug + FromBytes + IntoBytes
where
    T: FromBytes,
{
    /// Get the address of the pointer as a `usize`.
    fn as_usize(&self) -> usize;

    /// Convert a `usize` to a pointer with that address.
    ///
    /// Note: this can have tricky implications on exotic hardware. Implementors of this trait are
    /// encouraged to read about [Exposed
    /// Provenance](https://doc.rust-lang.org/std/ptr/index.html#exposed-provenance).
    fn from_usize(addr: usize) -> Self;

    /// Read the value of the pointer at signed offset from it.
    ///
    /// Returns `None` if the provided pointer is invalid, or such an offset is known (in advance)
    /// to be invalid.
    ///
    /// If `T` is of size 1, 2, 4, or (on 64-bit platforms) 8 bytes, and the pointer is aligned,
    /// then this function will perform a relaxed atomic load of the value. Otherwise, the
    /// access pattern is unspecified.
    fn read_at_offset(self, count: isize) -> Option<T>;

    /// Read the pointer as an owned slice of memory.
    ///
    /// Returns `None` if the provided pointer is invalid, or such a slice is known (in advance) to
    /// be invalid.
    fn to_owned_slice(self, len: usize) -> Option<alloc::boxed::Box<[T]>>;

    /// Copy the `len` values `offset` values past the pointer to `dst`.
    ///
    /// Returns `None` if the provided pointer is invalid, or such a range is known (in advance) to
    /// be invalid; in that case there are no guarantees about how many values — if any — have
    /// been copied.
    ///
    /// # Safety
    ///
    /// `dst` must be valid for writes of `len` values, and must not be referenced during the
    /// copy. It may be memory that another party accesses concurrently, such as memory shared
    /// with another process, so implementations must copy without forming references to it.
    #[must_use]
    unsafe fn copy_to_raw(self, offset: usize, dst: *mut T, len: usize) -> Option<()>;

    /// Read the pointer as an owned C string.
    ///
    /// Returns `None` if the provided pointer is invalid, or such a string is known (in advance) to
    /// be invalid.
    fn to_cstring(self) -> Option<alloc::ffi::CString>
    where
        T: core::cmp::PartialEq<core::ffi::c_char>,
        Self: RawConstPointer<core::ffi::c_char>,
    {
        use alloc::boxed::Box;
        use alloc::vec::Vec;
        use core::ffi::c_char;
        let nul_position = {
            let mut i = 0isize;
            while <Self as RawConstPointer<c_char>>::read_at_offset(self, i)? != 0 {
                i = i.checked_add(1)?;
            }
            i
        };
        let len = nul_position.checked_add(1)?.try_into().ok()?;
        let bytes: Box<[c_char]> = self.to_owned_slice(len)?;
        // Doing a direct transmute of `Box<[c_char]>` to `Box<[u8]>` may not be guaranteed to be
        // safe (it probably is fine, but the following sequence of steps ensures we are
        // staying in a very safe subset).
        let bytes: *mut [c_char] = Box::into_raw(bytes);
        // SAFETY: c_char and u8 have the same size and alignment. The cast is a no-op on
        // targets where c_char is u8 (e.g. aarch64), hence the `unnecessary_cast` allow.
        #[allow(clippy::unnecessary_cast)]
        let bytes: *mut [u8] = bytes as *mut [u8];
        let bytes: Box<[u8]> = unsafe { Box::from_raw(bytes) };
        let bytes: Vec<u8> = Vec::from(bytes);
        alloc::ffi::CString::from_vec_with_nul(bytes).ok()
    }
}

/// A writable raw pointer, morally equivalent to `*mut T`.
///
/// See [`RawPointerProvider`] for details.
///
/// This is a sub-trait of [`RawConstPointer`] in order to support the reading-related functionality
/// on the pointer in addition to the writing-related functionality defined by this trait.
pub trait RawMutPointer<T>: Copy + RawConstPointer<T>
where
    T: FromBytes + IntoBytes,
{
    /// Write the value of the pointer at signed offset from it.
    ///
    /// Returns `None` if the provided pointer is invalid, or such an offset is known (in advance)
    /// to be invalid.
    #[must_use]
    fn write_at_offset(self, count: isize, value: T) -> Option<()>;

    /// Write a slice of values at the given offset.
    ///
    /// Returns `None` if the provided pointer is invalid, or if the specified offset is known (in
    /// advance) to be invalid; in that case there are no guarantees about how many values — if any —
    /// have been written.
    #[must_use]
    fn write_slice_at_offset(self, count: isize, values: &[T]) -> Option<()>
    where
        T: Clone,
    {
        for (offset, v) in (count..).zip(values) {
            self.write_at_offset(offset, v.clone())?;
        }
        Some(())
    }

    /// Obtain a mutable (sub)slice of memory at the pointer, and run `f` upon it.
    ///
    /// Returns `None` (and does not invoke `f`) if the provided pointer is invalid, or such a slice
    /// is known (in advance) to be invalid.
    ///
    /// This function may be a direct access to the underlying slice, or may be a newly allocated
    /// slice that is "flushed" at the end of the execution, depending on the platform. Thus, for
    /// performance reasons, a user of this function ideally invokes with the shortest subslice that
    /// they wish to mutate.
    ///
    /// Note: if `f` panics, there is no guarantee that the memory is left unchanged.
    #[must_use]
    #[deprecated = "will be removed in the future, do not use this"]
    fn mutate_subslice_with<R>(
        self,
        range: impl core::ops::RangeBounds<isize>,
        f: impl FnOnce(&mut [T]) -> R,
    ) -> Option<R>;

    /// Copy in a slice at the pointer offset.
    ///
    /// Returns `None` without copying if the provided pointer is invalid, or such a slice is known
    /// (in advance) to be invalid.
    ///
    /// This is essentially just a convenience wrapper around [`Self::mutate_subslice_with`], that
    /// makes it easier to notice and prevent some hazards that can come from
    /// `mutate_subslice_with`, by making sure kernel buffers are used before copying things in.
    #[must_use]
    fn copy_from_slice(self, start_offset: usize, buf: &[T]) -> Option<()>
    where
        T: Copy,
    {
        let start: isize = start_offset.try_into().ok()?;
        let end = start.checked_add_unsigned(buf.len())?;
        #[allow(deprecated)]
        self.mutate_subslice_with(start..end, |x| {
            debug_assert_eq!(x.len(), buf.len());
            x.copy_from_slice(buf);
        })
    }

    /// Copy `len` values from `src` to `offset` values past the pointer.
    ///
    /// Returns `None` if the provided pointer is invalid, or such a range is known (in advance) to
    /// be invalid; in that case there are no guarantees about how many values — if any — have
    /// been copied.
    ///
    /// # Safety
    ///
    /// `src` must be valid for reads of `len` values, and must not be referenced during the
    /// copy. It may be memory that another party accesses concurrently, such as memory shared
    /// with another process, so implementations must copy without forming references to it.
    #[must_use]
    unsafe fn copy_from_raw(self, offset: usize, src: *const T, len: usize) -> Option<()>;
}

/// A provider for system information.
pub trait SystemInfoProvider {
    /// Returns the address of the syscall entry point for the platform.
    ///
    /// The entry point address is typically used by the runtime or kernel to save/restore
    /// execution context and transfer control to the syscall handler.
    fn get_syscall_entry_point(&self) -> usize;

    /// Whether the syscalls of code not rewritten ahead of time are rewritten
    /// as the code is mapped, to reach the entry point. A platform whose other
    /// `syscall`s reach the shim anyway (e.g., a kernel reflects them) may
    /// decline; code rewritten ahead of time gets its trampoline either way.
    /// (`Self: Sized` keeps the trait dyn-compatible.)
    fn patches_syscalls_at_load() -> bool
    where
        Self: Sized,
    {
        true
    }

    /// Get the address of the VDSO (Virtual Dynamic Shared Object).
    ///
    /// Return `Some(address)` if the VDSO is available on the platform, or `None`
    /// if the platform does not support or provide a VDSO.
    fn get_vdso_address(&self) -> Option<usize>;

    /// The byte offset from the host thread-pointer anchor at which this
    /// platform keeps each thread's *guest* thread pointer.
    ///
    /// Which register anchors the thread pointer is a property of the host, not
    /// of this trait; only the offset from it is reported here. Returns `None`
    /// when the platform does not virtualize the guest thread pointer, which is
    /// the default.
    fn guest_thread_pointer_offset(&self) -> Option<usize> {
        None
    }
}

/// A provider for thread-local storage.
///
/// Currently, this provides just a single thread-local storage pointer. Shims
/// should use [`shim_thread_local!`](crate::shim_thread_local) macro for a safe
/// and ergonomic interface to TLS.
///
/// # Safety
/// The implementation must ensure that the TLS pointer that is set for the
/// thread (via `replace_thread_local_storage`) is the one that is returned, and
/// that [`null_mut()`](core::ptr::null_mut) is returned if no TLS pointer has
/// been set.
pub unsafe trait ThreadLocalStorageProvider {
    /// Gets the current thread-local storage pointer that was set with the most
    /// recent call to `replace_thread_local_storage`. If
    /// `replace_thread_local_storage` was never called, this function must
    /// return [`null_mut()`](core::ptr::null_mut).
    ///
    // DEVNOTE: note that this does not take `&self`. So far, this has not been
    // a problem for platform implementations, and allowing this does improve
    // performance by avoiding a platform lookup on every TLS access. But we
    // could consider changing this in the future if needed.
    fn get_thread_local_storage() -> *mut ();

    /// Replaces the current thread-local storage pointer with `value`,
    /// returning the previous value.
    ///
    /// The initial value for a thread is [`null_mut()`](core::ptr::null_mut).
    ///
    /// # Safety
    /// The caller must cooperate with other users of this function to ensure
    /// that the TLS pointer is not replaced with an invalid pointer.
    ///
    /// This can be achieved by using
    /// [`shim_thread_local!`](crate::shim_thread_local).
    unsafe fn replace_thread_local_storage(value: *mut ()) -> *mut ();
}

/// Provider of derived device-specific keys.
///
/// Some shims need support for deriving keys that survives past reboots (for example, to support
/// secure storage). Such keys are derived from some device-specific secret (called `root_key`) and
/// some `context`, and a key derivation function (KDF).
///
/// Platforms might differ drastically on their own notion of device-specific secrets, and what
/// "reboot-surviving" means. Some platforms might have a real never-revealed never-modified root
/// key (e.g., TPMs), while others might maintain a persistent key across LiteBox invocations,
/// but that persistent-key might be re-initialized to a new value every "real" reboot, etc.
///
/// Concretely, no shim can depend _directly_ on the existence of a device-specific secret. However,
/// interestingly, for cryptographically strong KDFs where you do not know the root key,
/// `KDF(root_key, context)` is indistinguishable from `KDF(KDF'(root_key, context'), context)`, etc.
/// Thus, while some shims might be particular about their choice of KDF, and platforms might be
/// particular about their choice of KDFs, they can mutually-distrustingly just simply run two KDFs
/// if needed. For performance reasons however, this is not ideal to be forced always, and thus this
/// specific provider supports a model that allows for more pragmatic choices, while making sure
/// that the platform has final say on the total strictness of the root key (since it is what
/// finally owns the root key).
#[expect(
    clippy::type_complexity,
    reason = "separating the KDF fn into its own type makes it harder to read"
)]
pub trait DerivedKeyProvider {
    /// Derive a new key using the `shim_kdf` (if provided) and the current context
    /// (`params.context`), and place it into `params.output`.
    ///
    /// The platform is allowed to completely ignore the provided `shim_kdf` and use its own KDF
    /// instead if it chooses to; alternatively, some platforms might not have their own KDFs, and
    /// only run if the shim provides a KDF.
    ///
    /// The `shim_kdf` is a `fn` not a `Fn`/`FnMut`/`FnOnce` in order to incentivize usage of pure
    /// functions.
    ///
    /// Platforms may run `shim_kdf` in a restricted context (e.g., a separate address space with
    /// interrupts disabled), so it must be a pure computation over its arguments: no locks, no
    /// allocation, no access to other memory, and no panics (which may be fatal there). Since the
    /// platform cannot hide its timing, it should also avoid secret-dependent branches and memory
    /// accesses.
    fn derive_key<E>(
        &self,
        shim_kdf: Option<fn(&[u8], KDFParams) -> Result<(), E>>,
        params: KDFParams,
    ) -> Result<(), DerivedKeyError<E>>;

    /// Derive a `KEY_LEN`-byte key from the `root` key and `key_context` with `shim_kdf`, then
    /// run `op(key, params)` and place its result into `params.output`.
    ///
    /// A platform may support only some root keys, returning
    /// [`DerivedKeyError::UnsupportedRebootPersistentKey`] or
    /// [`DerivedKeyError::UnsupportedPerBootKey`] for the others.
    ///
    /// The derived key is never returned: `op` receives only the output of `shim_kdf` as its
    /// key. Only `params.output` and error values (`E`) leave the platform, so neither may carry
    /// key material. Errors from both `shim_kdf` and `op` are returned as
    /// [`DerivedKeyError::ShimKDFError`].
    ///
    /// Callers share the root key, so `key_context` should start with a label unique to its use.
    ///
    /// `shim_kdf` and `op` have the same restrictions as `shim_kdf` in [`Self::derive_key`].
    fn compute_with_derived_key<E, const KEY_LEN: usize>(
        &self,
        root: RootKey,
        shim_kdf: fn(&[u8], KDFParams) -> Result<(), E>,
        key_context: &[u8],
        op: fn(&[u8], ComputeParams) -> Result<(), E>,
        params: ComputeParams,
    ) -> Result<(), DerivedKeyError<E>>;
}

/// Root key from which [`DerivedKeyProvider::compute_with_derived_key`] derives keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootKey {
    /// A reboot-persistent device-specific secret: derived keys survive reboots.
    Persistent,
    /// A secret that is new every boot and reveals nothing about the device-specific secret:
    /// derived keys change every boot, and the same context yields the same key within a boot.
    PerBoot,
}

/// Input and output parameters to a KDF other than the secret itself.
pub struct KDFParams<'a> {
    /// The input context provided to the KDF. The output is guaranteed to be the same if the same
    /// input context is provided.
    pub context: &'a [u8],
    /// The output of the KDF produces a key of the exact length of the buffer provided as a
    /// parameter.
    pub output: &'a mut [u8],
}

/// Input and output parameters to a computation other than its key.
pub struct ComputeParams<'a> {
    /// The input data to the computation.
    pub input: &'a [u8],
    /// The output of the computation, of the exact length of the buffer provided.
    pub output: &'a mut [u8],
}

#[derive(Debug, Error)]
/// Errors that might be returned upon attempting to derive a key.
pub enum DerivedKeyError<ShimKDFError> {
    #[error("platform does not support purely-platform KDFs")]
    ShimKDFRequired,
    #[error(transparent)]
    ShimKDFError(#[from] ShimKDFError),
    #[error("this platform does not support reboot-persistent keys")]
    UnsupportedRebootPersistentKey,
    #[error("this platform does not support per-boot keys")]
    UnsupportedPerBootKey,
    #[error("the requested key is not available (yet)")]
    KeyUnavailable,
}
