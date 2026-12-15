//! RAII Win32 manual-reset events, single/multi-handle waits, and synchronize-handle duplication.
//!
//! Provides an injectable thread-safe [`SyncBackend`] trait with a zero-overhead native Win32
//! implementation ([`NativeSyncBackend`]) and a thread-local test mock seam matching the existing
//! `nt` modules. [`OwnedEvent`] and [`OwnedSyncHandle`] are `Send + Sync` so they can be shared
//! with or transferred to background monitor threads without busy polling.

use core::fmt;
use core::mem::{align_of, size_of};
use std::sync::Arc;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, HANDLE, INVALID_HANDLE_VALUE, STILL_ACTIVE, WAIT_ABANDONED_0, WAIT_FAILED,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
#[cfg(any(not(test), not(miri)))]
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, ERROR_ALREADY_EXISTS, GetLastError,
};
pub use windows_sys::Win32::System::Threading::INFINITE;
use windows_sys::Win32::System::Threading::{
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};
#[cfg(any(not(test), not(miri)))]
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetExitCodeProcess, ResetEvent, SetEvent,
    WaitForMultipleObjects, WaitForSingleObject,
};
use windows_sys::core::BOOL;

/// Win32 upper limit on handles passed to a single `WaitForMultipleObjects` call.
pub const MAXIMUM_WAIT_OBJECTS: usize = 64;

/// Minimal process access rights for waiting on process termination (`SYNCHRONIZE`).
pub const PROCESS_SYNC_ACCESS: u32 = PROCESS_SYNCHRONIZE;

/// Process access rights for waiting on process termination AND querying its exit code.
pub const PROCESS_MONITOR_ACCESS: u32 = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;

// Compile-time x64 ABI and Win32 wait-constant assertions.
const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(cfg!(target_endian = "little"));
    assert!(size_of::<HANDLE>() == 8);
    assert!(align_of::<HANDLE>() == 8);
    assert!(WAIT_OBJECT_0 == 0);
    assert!(WAIT_ABANDONED_0 == 128);
    assert!(WAIT_TIMEOUT == 258);
    assert!(STILL_ACTIVE as u32 == 259);
    assert!(MAXIMUM_WAIT_OBJECTS == 64);
};

/// Outcome of a Win32 single-object or multi-object wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    /// Handle at `index` (always `0` for single-handle waits or `wait_all = true`) was signaled.
    Signaled(usize),
    /// Wait timeout elapsed before the wait condition was satisfied.
    Timeout,
    /// Waitable mutex/object at `index` was abandoned by a terminating owner thread.
    Abandoned(usize),
}

impl WaitOutcome {
    /// Returns `true` if the wait satisfied with a signaled object.
    #[inline]
    pub const fn is_signaled(self) -> bool {
        matches!(self, Self::Signaled(_))
    }

    /// Returns the zero-based handle index if the outcome was [`Self::Signaled`].
    #[inline]
    pub const fn signaled_index(self) -> Option<usize> {
        match self {
            Self::Signaled(idx) => Some(idx),
            Self::Timeout | Self::Abandoned(_) => None,
        }
    }

    /// Returns `true` if the wait timed out.
    #[inline]
    pub const fn is_timeout(self) -> bool {
        matches!(self, Self::Timeout)
    }

    /// Returns `true` if the wait returned an abandoned object.
    #[inline]
    pub const fn is_abandoned(self) -> bool {
        matches!(self, Self::Abandoned(_))
    }
}

/// Errors produced by event, wait, and handle-duplication operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    /// Provided Win32 handle is null or `INVALID_HANDLE_VALUE`.
    InvalidHandle,
    /// Provided kernel object name was empty or contained an interior NUL character.
    InvalidName { name: String },
    /// Multi-handle wait was invoked with an empty handle slice.
    EmptyWaitSet,
    /// Multi-handle wait exceeded [`MAXIMUM_WAIT_OBJECTS`] (`64`).
    TooManyWaitHandles { count: usize, max: usize },
    /// `CreateEventW` failed or returned an invalid handle.
    CreateEventFailed {
        name: Option<String>,
        win32_error: u32,
    },
    /// `SetEvent` failed.
    SetEventFailed { win32_error: u32 },
    /// `ResetEvent` failed.
    ResetEventFailed { win32_error: u32 },
    /// `WaitForSingleObject` or `WaitForMultipleObjects` returned `WAIT_FAILED`.
    WaitFailed { win32_error: u32 },
    /// Wait API returned an unexpected status value outside the valid range.
    UnexpectedWaitStatus(u32),
    /// `DuplicateHandle` failed or returned an invalid handle.
    DuplicateHandleFailed { win32_error: u32 },
    /// `GetExitCodeProcess` failed on a duplicated process handle.
    QueryExitCodeFailed { win32_error: u32 },
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHandle => write!(f, "invalid Win32 handle"),
            Self::InvalidName { name } => write!(f, "invalid Win32 event name: {name:?}"),
            Self::EmptyWaitSet => write!(f, "wait_multiple requires at least one handle"),
            Self::TooManyWaitHandles { count, max } => {
                write!(f, "wait handle count {count} exceeds Win32 maximum {max}")
            }
            Self::CreateEventFailed { name, win32_error } => match name {
                Some(n) => write!(f, "CreateEventW(name={n:?}) failed: win32_error={win32_error}"),
                None => write!(f, "CreateEventW(unnamed) failed: win32_error={win32_error}"),
            },
            Self::SetEventFailed { win32_error } => {
                write!(f, "SetEvent failed: win32_error={win32_error}")
            }
            Self::ResetEventFailed { win32_error } => {
                write!(f, "ResetEvent failed: win32_error={win32_error}")
            }
            Self::WaitFailed { win32_error } => {
                write!(f, "Win32 wait failed: win32_error={win32_error}")
            }
            Self::UnexpectedWaitStatus(status) => {
                write!(f, "Win32 wait returned unexpected status 0x{status:08x}")
            }
            Self::DuplicateHandleFailed { win32_error } => {
                write!(f, "DuplicateHandle failed: win32_error={win32_error}")
            }
            Self::QueryExitCodeFailed { win32_error } => {
                write!(f, "GetExitCodeProcess failed: win32_error={win32_error}")
            }
        }
    }
}

impl std::error::Error for SyncError {}

/// Injectable thread-safe Win32 backend for manual-reset events, waits, and handle duplication.
///
/// Methods return `Ok(value)` on Win32 success or `Err(win32_error)` on failure.
pub trait SyncBackend: Send + Sync {
    /// Creates or opens a Win32 event (`CreateEventW`), returning `(handle, already_existed)`.
    fn create_event(
        &self,
        manual_reset: bool,
        initial_state: bool,
        name: Option<&str>,
    ) -> Result<(HANDLE, bool), u32>;

    /// Signals an event (`SetEvent`).
    ///
    /// # Safety
    /// `handle` must be a valid event handle acquired from this backend.
    unsafe fn set_event(&self, handle: HANDLE) -> Result<(), u32>;

    /// Resets an event (`ResetEvent`).
    ///
    /// # Safety
    /// `handle` must be a valid event handle acquired from this backend.
    unsafe fn reset_event(&self, handle: HANDLE) -> Result<(), u32>;

    /// Waits on a single waitable handle (`WaitForSingleObject`).
    ///
    /// # Safety
    /// `handle` must be a valid waitable handle with `SYNCHRONIZE` access.
    unsafe fn wait_for_single_object(&self, handle: HANDLE, timeout_ms: u32) -> Result<u32, u32>;

    /// Waits on 1..=[`MAXIMUM_WAIT_OBJECTS`] handles (`WaitForMultipleObjects`).
    ///
    /// # Safety
    /// Every handle in `handles` must be a valid waitable handle with `SYNCHRONIZE` access.
    unsafe fn wait_for_multiple_objects(
        &self,
        handles: &[HANDLE],
        wait_all: bool,
        timeout_ms: u32,
    ) -> Result<u32, u32>;

    /// Duplicates `source_handle` within the current process (`DuplicateHandle`).
    ///
    /// # Safety
    /// `source_handle` must be a valid open handle in the current process.
    unsafe fn duplicate_handle(
        &self,
        source_handle: HANDLE,
        desired_access: u32,
        inherit_handle: bool,
        options: u32,
    ) -> Result<HANDLE, u32>;

    /// Queries the exit code of a process handle (`GetExitCodeProcess`).
    ///
    /// # Safety
    /// `handle` must be a valid process handle with query rights.
    unsafe fn get_exit_code_process(&self, handle: HANDLE) -> Result<u32, u32>;

    /// Closes an owned OS handle (`CloseHandle`).
    ///
    /// # Safety
    /// `handle` must be an owned, closeable OS handle returned by this backend.
    unsafe fn close_handle(&self, handle: HANDLE) -> BOOL;
}

/// Zero-overhead native Win32 implementation of [`SyncBackend`] backed by `kernel32.dll`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NativeSyncBackend;

#[cfg(any(not(test), not(miri)))]
impl SyncBackend for NativeSyncBackend {
    fn create_event(
        &self,
        manual_reset: bool,
        initial_state: bool,
        name: Option<&str>,
    ) -> Result<(HANDLE, bool), u32> {
        let wide_name: Option<Vec<u16>> = name.map(|n| {
            let mut v: Vec<u16> = n.encode_utf16().collect();
            v.push(0);
            v
        });
        let name_ptr = wide_name
            .as_ref()
            .map_or(core::ptr::null(), |buf| buf.as_ptr());

        // SAFETY: `name_ptr` is either null or a valid NUL-terminated UTF-16 buffer for the call.
        let handle = unsafe {
            CreateEventW(
                core::ptr::null(),
                BOOL::from(manual_reset),
                BOOL::from(initial_state),
                name_ptr,
            )
        };
        if !is_valid_os_handle(handle) {
            // SAFETY: Reads the calling thread's last-error slot.
            return Err(unsafe { GetLastError() });
        }
        // SAFETY: Reads the calling thread's last-error slot (`ERROR_ALREADY_EXISTS` if opened).
        let already_existed = name.is_some() && unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        Ok((handle, already_existed))
    }

    #[inline]
    unsafe fn set_event(&self, handle: HANDLE) -> Result<(), u32> {
        // SAFETY: Caller passes an owned valid event handle.
        if unsafe { SetEvent(handle) } == 0 {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(())
        }
    }

    #[inline]
    unsafe fn reset_event(&self, handle: HANDLE) -> Result<(), u32> {
        // SAFETY: Caller passes an owned valid event handle.
        if unsafe { ResetEvent(handle) } == 0 {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(())
        }
    }

    #[inline]
    unsafe fn wait_for_single_object(&self, handle: HANDLE, timeout_ms: u32) -> Result<u32, u32> {
        // SAFETY: Caller passes a valid waitable handle.
        let status = unsafe { WaitForSingleObject(handle, timeout_ms) };
        if status == WAIT_FAILED {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(status)
        }
    }

    #[inline]
    unsafe fn wait_for_multiple_objects(
        &self,
        handles: &[HANDLE],
        wait_all: bool,
        timeout_ms: u32,
    ) -> Result<u32, u32> {
        let count = u32::try_from(handles.len()).unwrap_or(u32::MAX);
        // SAFETY: `handles.as_ptr()` points to `count` valid waitable `HANDLE` entries.
        let status = unsafe {
            WaitForMultipleObjects(count, handles.as_ptr(), BOOL::from(wait_all), timeout_ms)
        };
        if status == WAIT_FAILED {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(status)
        }
    }

    #[inline]
    unsafe fn duplicate_handle(
        &self,
        source_handle: HANDLE,
        desired_access: u32,
        inherit_handle: bool,
        options: u32,
    ) -> Result<HANDLE, u32> {
        // SAFETY: `GetCurrentProcess` returns the pseudo-handle for the current process.
        let current = unsafe { GetCurrentProcess() };
        let mut target: HANDLE = core::ptr::null_mut();
        // SAFETY: `source_handle` is a valid handle in the current process and `&raw mut target`
        // is a valid aligned writable `*mut HANDLE`.
        let ok = unsafe {
            DuplicateHandle(
                current,
                source_handle,
                current,
                &raw mut target,
                desired_access,
                BOOL::from(inherit_handle),
                options,
            )
        };
        if ok == 0 || !is_valid_os_handle(target) {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(target)
        }
    }

    #[inline]
    unsafe fn get_exit_code_process(&self, handle: HANDLE) -> Result<u32, u32> {
        let mut code: u32 = 0;
        // SAFETY: `handle` is a valid process handle and `&raw mut code` is a valid `*mut u32`.
        if unsafe { GetExitCodeProcess(handle, &raw mut code) } == 0 {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(code)
        }
    }

    #[inline]
    unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
        // SAFETY: Caller passes an owned closeable handle acquired from Win32.
        unsafe { CloseHandle(handle) }
    }
}

#[inline]
fn is_valid_os_handle(handle: HANDLE) -> bool {
    !handle.is_null() && handle != INVALID_HANDLE_VALUE
}

fn validate_event_name(name: Option<&str>) -> Result<(), SyncError> {
    if let Some(n) = name
        && (n.is_empty() || n.contains('\0'))
    {
        return Err(SyncError::InvalidName { name: n.to_owned() });
    }
    Ok(())
}

fn classify_wait_status(status: u32, count: usize) -> Result<WaitOutcome, SyncError> {
    if status == WAIT_TIMEOUT {
        return Ok(WaitOutcome::Timeout);
    }
    let count_u32 = count as u32;
    if status >= WAIT_OBJECT_0 && (status - WAIT_OBJECT_0) < count_u32 {
        return Ok(WaitOutcome::Signaled((status - WAIT_OBJECT_0) as usize));
    }
    if status >= WAIT_ABANDONED_0 && (status - WAIT_ABANDONED_0) < count_u32 {
        return Ok(WaitOutcome::Abandoned((status - WAIT_ABANDONED_0) as usize));
    }
    Err(SyncError::UnexpectedWaitStatus(status))
}

#[derive(Clone)]
enum BackendRef {
    #[cfg(any(not(test), not(miri)))]
    Native,
    Custom(Arc<dyn SyncBackend>),
}

impl BackendRef {
    #[inline]
    fn as_dyn(&self) -> &dyn SyncBackend {
        match self {
            #[cfg(any(not(test), not(miri)))]
            Self::Native => &NativeSyncBackend,
            Self::Custom(b) => b.as_ref(),
        }
    }
}

#[cfg(not(test))]
#[inline]
fn acquire_backend() -> BackendRef {
    BackendRef::Native
}

#[cfg(test)]
#[inline]
fn acquire_backend() -> BackendRef {
    BackendRef::Custom(test_backend::active_backend())
}

// ============================================================================
// OwnedEvent (RAII manual-reset event)
// ============================================================================

/// Move-only RAII wrapper for a Win32 manual-reset event (named or unnamed).
///
/// Closes the underlying event handle exactly once on `Drop` (including during panic unwind).
/// Win32 kernel event handles are process-wide thread-safe kernel objects; [`OwnedEvent`] is
/// `Send + Sync` so it can be shared via `Arc` between a controller and background monitor thread.
pub struct OwnedEvent {
    handle: HANDLE,
    name: Option<String>,
    already_existed: bool,
    backend: BackendRef,
}

// SAFETY: Win32 event handles are thread-safe kernel object references; `SetEvent`, `ResetEvent`,
// and `WaitForSingleObject` are thread-safe, `Drop` requires `&mut self` (exclusive ownership),
// and `BackendRef` is `Send + Sync`.
unsafe impl Send for OwnedEvent {}
// SAFETY: Shared `&OwnedEvent` only reads immutable metadata and invokes thread-safe wait/signal/
// reset operations on the kernel handle through `SyncBackend: Send + Sync`.
unsafe impl Sync for OwnedEvent {}

impl fmt::Debug for OwnedEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedEvent")
            .field("handle", &self.handle)
            .field("name", &self.name)
            .field("already_existed", &self.already_existed)
            .finish()
    }
}

impl OwnedEvent {
    /// Creates an unnamed manual-reset Win32 event using the active backend.
    pub fn new_manual_reset(initial_state: bool) -> Result<Self, SyncError> {
        Self::create_manual_reset_in(acquire_backend(), None, initial_state)
    }

    /// Creates or opens a named manual-reset Win32 event using the active backend.
    pub fn new_named_manual_reset(name: &str, initial_state: bool) -> Result<Self, SyncError> {
        Self::create_manual_reset_in(acquire_backend(), Some(name), initial_state)
    }

    /// Creates an optionally named manual-reset Win32 event using the active backend.
    pub fn create_manual_reset(
        name: Option<&str>,
        initial_state: bool,
    ) -> Result<Self, SyncError> {
        Self::create_manual_reset_in(acquire_backend(), name, initial_state)
    }

    /// Creates an optionally named manual-reset Win32 event backed by an explicit [`SyncBackend`].
    pub fn create_manual_reset_with(
        backend: Arc<dyn SyncBackend>,
        name: Option<&str>,
        initial_state: bool,
    ) -> Result<Self, SyncError> {
        Self::create_manual_reset_in(BackendRef::Custom(backend), name, initial_state)
    }

    fn create_manual_reset_in(
        backend: BackendRef,
        name: Option<&str>,
        initial_state: bool,
    ) -> Result<Self, SyncError> {
        validate_event_name(name)?;
        let (handle, already_existed) = backend
            .as_dyn()
            .create_event(true, initial_state, name)
            .map_err(|win32_error| SyncError::CreateEventFailed {
                name: name.map(str::to_owned),
                win32_error,
            })?;
        if !is_valid_os_handle(handle) {
            return Err(SyncError::CreateEventFailed {
                name: name.map(str::to_owned),
                win32_error: 0,
            });
        }
        Ok(Self {
            handle,
            name: name.map(str::to_owned),
            already_existed,
            backend,
        })
    }

    /// Returns the event's name if it was created as a named event.
    #[inline]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Returns `true` if `CreateEventW` opened a pre-existing named event (`ERROR_ALREADY_EXISTS`).
    #[inline]
    pub fn already_existed(&self) -> bool {
        self.already_existed
    }

    /// Returns the raw underlying Win32 `HANDLE` without transferring ownership.
    #[inline]
    pub fn as_raw(&self) -> HANDLE {
        self.handle
    }

    /// Sets the event to the signaled state (`SetEvent`).
    pub fn signal(&self) -> Result<(), SyncError> {
        // SAFETY: `self.handle` is an owned live event handle from `self.backend`.
        unsafe { self.backend.as_dyn().set_event(self.handle) }
            .map_err(|win32_error| SyncError::SetEventFailed { win32_error })
    }

    /// Resets the event to the nonsignaled state (`ResetEvent`).
    pub fn reset(&self) -> Result<(), SyncError> {
        // SAFETY: `self.handle` is an owned live event handle from `self.backend`.
        unsafe { self.backend.as_dyn().reset_event(self.handle) }
            .map_err(|win32_error| SyncError::ResetEventFailed { win32_error })
    }

    /// Waits up to `timeout_ms` milliseconds for this event to become signaled.
    pub fn wait(&self, timeout_ms: u32) -> Result<WaitOutcome, SyncError> {
        // SAFETY: `self.handle` is an owned live waitable event handle from `self.backend`.
        unsafe { wait_one_with(self.backend.as_dyn(), self.handle, timeout_ms) }
    }
}

impl Drop for OwnedEvent {
    fn drop(&mut self) {
        if is_valid_os_handle(self.handle) {
            let handle = self.handle;
            self.handle = core::ptr::null_mut();
            // SAFETY: `handle` is uniquely owned by `self` and closed exactly once here.
            unsafe {
                let _ = self.backend.as_dyn().close_handle(handle);
            }
        }
    }
}

// ============================================================================
// OwnedSyncHandle (RAII duplicated process synchronize/monitor handle)
// ============================================================================

/// Move-only RAII wrapper for a duplicated Win32 handle (typically a target process handle
/// duplicated with `SYNCHRONIZE` / `PROCESS_QUERY_LIMITED_INFORMATION` for wait/exit monitoring).
///
/// Closes the duplicated handle exactly once on `Drop` and is `Send + Sync` so it can be moved
/// onto a dedicated exit-monitor thread.
pub struct OwnedSyncHandle {
    handle: HANDLE,
    access: u32,
    backend: BackendRef,
}

// SAFETY: Duplicated Win32 handles are process-wide thread-safe kernel handles; `Drop` requires
// `&mut self` and `BackendRef` is `Send + Sync`.
unsafe impl Send for OwnedSyncHandle {}
// SAFETY: Shared `&OwnedSyncHandle` only invokes thread-safe wait/query operations through
// `SyncBackend: Send + Sync`.
unsafe impl Sync for OwnedSyncHandle {}

impl fmt::Debug for OwnedSyncHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedSyncHandle")
            .field("handle", &self.handle)
            .field("access", &format_args!("0x{:08x}", self.access))
            .finish()
    }
}

impl OwnedSyncHandle {
    /// Duplicates `process_handle` with [`PROCESS_MONITOR_ACCESS`] (`SYNCHRONIZE |
    /// PROCESS_QUERY_LIMITED_INFORMATION`), falling back to [`PROCESS_SYNC_ACCESS`] if the
    /// source handle only grants `SYNCHRONIZE`.
    ///
    /// # Safety
    /// `process_handle` must be a valid open process handle in the current process.
    pub unsafe fn duplicate_process_sync(process_handle: HANDLE) -> Result<Self, SyncError> {
        // SAFETY: Forwarded to caller's `process_handle` contract.
        unsafe { Self::duplicate_process_sync_in(acquire_backend(), process_handle) }
    }

    /// Same as [`Self::duplicate_process_sync`] using an explicit [`SyncBackend`].
    ///
    /// # Safety
    /// `process_handle` must be a valid open process handle compatible with `backend`.
    pub unsafe fn duplicate_process_sync_with(
        backend: Arc<dyn SyncBackend>,
        process_handle: HANDLE,
    ) -> Result<Self, SyncError> {
        // SAFETY: Forwarded to caller's `process_handle` contract.
        unsafe { Self::duplicate_process_sync_in(BackendRef::Custom(backend), process_handle) }
    }

    /// Duplicates `process_handle` with explicit `desired_access` (`bInheritHandle = FALSE`).
    ///
    /// # Safety
    /// `process_handle` must be a valid open process handle in the current process.
    pub unsafe fn duplicate_process(
        process_handle: HANDLE,
        desired_access: u32,
    ) -> Result<Self, SyncError> {
        // SAFETY: Forwarded to caller's `process_handle` contract.
        unsafe { Self::duplicate_in(acquire_backend(), process_handle, desired_access) }
    }

    /// Duplicates `process_handle` with explicit `desired_access` using an explicit [`SyncBackend`].
    ///
    /// # Safety
    /// `process_handle` must be a valid open process handle compatible with `backend`.
    pub unsafe fn duplicate_process_with(
        backend: Arc<dyn SyncBackend>,
        process_handle: HANDLE,
        desired_access: u32,
    ) -> Result<Self, SyncError> {
        // SAFETY: Forwarded to caller's `process_handle` contract.
        unsafe { Self::duplicate_in(BackendRef::Custom(backend), process_handle, desired_access) }
    }

    unsafe fn duplicate_process_sync_in(
        backend: BackendRef,
        process_handle: HANDLE,
    ) -> Result<Self, SyncError> {
        // SAFETY: Forwarded to caller's `process_handle` contract.
        match unsafe {
            Self::duplicate_in(backend.clone(), process_handle, PROCESS_MONITOR_ACCESS)
        } {
            Ok(dup) => Ok(dup),
            Err(SyncError::DuplicateHandleFailed {
                win32_error: ERROR_ACCESS_DENIED,
            }) => {
                // SAFETY: Fallback to pure `PROCESS_SYNCHRONIZE` when source handle lacks query rights.
                unsafe { Self::duplicate_in(backend, process_handle, PROCESS_SYNC_ACCESS) }
            }
            Err(err) => Err(err),
        }
    }

    unsafe fn duplicate_in(
        backend: BackendRef,
        source_handle: HANDLE,
        desired_access: u32,
    ) -> Result<Self, SyncError> {
        if !is_valid_os_handle(source_handle) {
            return Err(SyncError::InvalidHandle);
        }
        // SAFETY: `source_handle` was validated non-null/non-INVALID_HANDLE_VALUE and caller
        // upholds handle validity.
        let handle = unsafe {
            backend
                .as_dyn()
                .duplicate_handle(source_handle, desired_access, false, 0)
        }
        .map_err(|win32_error| SyncError::DuplicateHandleFailed { win32_error })?;
        if !is_valid_os_handle(handle) {
            return Err(SyncError::DuplicateHandleFailed { win32_error: 0 });
        }
        Ok(Self {
            handle,
            access: desired_access,
            backend,
        })
    }

    /// Returns the raw duplicated Win32 `HANDLE` without transferring ownership.
    #[inline]
    pub fn as_raw(&self) -> HANDLE {
        self.handle
    }

    /// Returns the Win32 access mask requested when duplicating this handle.
    #[inline]
    pub fn access(&self) -> u32 {
        self.access
    }

    /// Waits up to `timeout_ms` milliseconds for this duplicated handle to become signaled.
    pub fn wait(&self, timeout_ms: u32) -> Result<WaitOutcome, SyncError> {
        // SAFETY: `self.handle` is an owned live waitable handle from `self.backend`.
        unsafe { wait_one_with(self.backend.as_dyn(), self.handle, timeout_ms) }
    }

    /// Waits up to `timeout_ms` milliseconds for either `self` (index `0`) or `event` (index `1`)
    /// to become signaled (`WaitForMultipleObjects(..., bWaitAll = FALSE, timeout_ms)`).
    pub fn wait_with_event(
        &self,
        event: &OwnedEvent,
        timeout_ms: u32,
    ) -> Result<WaitOutcome, SyncError> {
        let handles = [self.handle, event.as_raw()];
        // SAFETY: Both handles are owned live waitable handles for the duration of the call.
        unsafe { wait_multiple_with(self.backend.as_dyn(), &handles, false, timeout_ms) }
    }

    /// Queries the duplicated process handle's exit code, disambiguating `STILL_ACTIVE` (`259`)
    /// via a zero-timeout wait check.
    ///
    /// Returns `Ok(None)` if the process is still running, or `Ok(Some(code))` if it has exited.
    pub fn exit_code(&self) -> Result<Option<u32>, SyncError> {
        let backend = self.backend.as_dyn();
        // SAFETY: `self.handle` is an owned live process handle from `self.backend`.
        let code = unsafe { backend.get_exit_code_process(self.handle) }
            .map_err(|win32_error| SyncError::QueryExitCodeFailed { win32_error })?;
        if code != STILL_ACTIVE as u32 {
            return Ok(Some(code));
        }

        // SAFETY: Zero-timeout wait disambiguates a live process from exit code `259`.
        let status = unsafe { backend.wait_for_single_object(self.handle, 0) }
            .map_err(|win32_error| SyncError::WaitFailed { win32_error })?;
        match classify_wait_status(status, 1)? {
            WaitOutcome::Timeout => Ok(None),
            WaitOutcome::Signaled(0) => Ok(Some(code)),
            WaitOutcome::Abandoned(_) => Ok(Some(code)),
            WaitOutcome::Signaled(_) => Ok(None),
        }
    }
}

impl Drop for OwnedSyncHandle {
    fn drop(&mut self) {
        if is_valid_os_handle(self.handle) {
            let handle = self.handle;
            self.handle = core::ptr::null_mut();
            // SAFETY: `handle` is uniquely owned by `self` and closed exactly once here.
            unsafe {
                let _ = self.backend.as_dyn().close_handle(handle);
            }
        }
    }
}

// ============================================================================
// Standalone wait and duplication helpers
// ============================================================================

/// Waits up to `timeout_ms` milliseconds on a single waitable handle using the active backend.
///
/// # Safety
/// `handle` must be a valid waitable handle with `SYNCHRONIZE` access.
pub unsafe fn wait_one(handle: HANDLE, timeout_ms: u32) -> Result<WaitOutcome, SyncError> {
    let backend = acquire_backend();
    // SAFETY: Forwarded to caller's `handle` contract.
    unsafe { wait_one_with(backend.as_dyn(), handle, timeout_ms) }
}

/// Waits up to `timeout_ms` milliseconds on a single waitable handle against an explicit backend.
///
/// # Safety
/// `handle` must be a valid waitable handle compatible with `backend`.
pub unsafe fn wait_one_with<B: SyncBackend + ?Sized>(
    backend: &B,
    handle: HANDLE,
    timeout_ms: u32,
) -> Result<WaitOutcome, SyncError> {
    if !is_valid_os_handle(handle) {
        return Err(SyncError::InvalidHandle);
    }
    // SAFETY: `handle` was checked non-null/non-INVALID_HANDLE_VALUE; caller guarantees validity.
    let status = unsafe { backend.wait_for_single_object(handle, timeout_ms) }
        .map_err(|win32_error| SyncError::WaitFailed { win32_error })?;
    classify_wait_status(status, 1)
}

/// Waits up to `timeout_ms` milliseconds on `handles` (`1..=64`) using the active backend.
///
/// # Safety
/// Every handle in `handles` must be a valid waitable handle with `SYNCHRONIZE` access.
pub unsafe fn wait_multiple(
    handles: &[HANDLE],
    wait_all: bool,
    timeout_ms: u32,
) -> Result<WaitOutcome, SyncError> {
    let backend = acquire_backend();
    // SAFETY: Forwarded to caller's `handles` contract.
    unsafe { wait_multiple_with(backend.as_dyn(), handles, wait_all, timeout_ms) }
}

/// Waits up to `timeout_ms` milliseconds on `handles` (`1..=64`) against an explicit backend.
///
/// # Safety
/// Every handle in `handles` must be a valid waitable handle compatible with `backend`.
pub unsafe fn wait_multiple_with<B: SyncBackend + ?Sized>(
    backend: &B,
    handles: &[HANDLE],
    wait_all: bool,
    timeout_ms: u32,
) -> Result<WaitOutcome, SyncError> {
    if handles.is_empty() {
        return Err(SyncError::EmptyWaitSet);
    }
    if handles.len() > MAXIMUM_WAIT_OBJECTS {
        return Err(SyncError::TooManyWaitHandles {
            count: handles.len(),
            max: MAXIMUM_WAIT_OBJECTS,
        });
    }
    if handles.iter().any(|&h| !is_valid_os_handle(h)) {
        return Err(SyncError::InvalidHandle);
    }
    // SAFETY: Non-empty slice within `MAXIMUM_WAIT_OBJECTS`, all entries valid OS handles.
    let status = unsafe { backend.wait_for_multiple_objects(handles, wait_all, timeout_ms) }
        .map_err(|win32_error| SyncError::WaitFailed { win32_error })?;
    classify_wait_status(status, handles.len())
}

/// Waits for any handle in `handles` to become signaled (`bWaitAll = FALSE`).
///
/// # Safety
/// Every handle in `handles` must be a valid waitable handle with `SYNCHRONIZE` access.
pub unsafe fn wait_any(handles: &[HANDLE], timeout_ms: u32) -> Result<WaitOutcome, SyncError> {
    // SAFETY: Forwarded to `wait_multiple`.
    unsafe { wait_multiple(handles, false, timeout_ms) }
}

/// Waits for any handle in `handles` to become signaled against an explicit backend.
///
/// # Safety
/// Every handle in `handles` must be a valid waitable handle compatible with `backend`.
pub unsafe fn wait_any_with<B: SyncBackend + ?Sized>(
    backend: &B,
    handles: &[HANDLE],
    timeout_ms: u32,
) -> Result<WaitOutcome, SyncError> {
    // SAFETY: Forwarded to `wait_multiple_with`.
    unsafe { wait_multiple_with(backend, handles, false, timeout_ms) }
}

/// Waits for all handles in `handles` to become signaled (`bWaitAll = TRUE`).
///
/// # Safety
/// Every handle in `handles` must be a valid waitable handle with `SYNCHRONIZE` access.
pub unsafe fn wait_all(handles: &[HANDLE], timeout_ms: u32) -> Result<WaitOutcome, SyncError> {
    // SAFETY: Forwarded to `wait_multiple`.
    unsafe { wait_multiple(handles, true, timeout_ms) }
}

/// Waits for all handles in `handles` to become signaled against an explicit backend.
///
/// # Safety
/// Every handle in `handles` must be a valid waitable handle compatible with `backend`.
pub unsafe fn wait_all_with<B: SyncBackend + ?Sized>(
    backend: &B,
    handles: &[HANDLE],
    timeout_ms: u32,
) -> Result<WaitOutcome, SyncError> {
    // SAFETY: Forwarded to `wait_multiple_with`.
    unsafe { wait_multiple_with(backend, handles, true, timeout_ms) }
}

/// Duplicates `process_handle` with synchronize + limited query access (falling back to
/// `PROCESS_SYNCHRONIZE` on `ERROR_ACCESS_DENIED`).
///
/// # Safety
/// `process_handle` must be a valid open process handle in the current process.
pub unsafe fn duplicate_process_sync_handle(
    process_handle: HANDLE,
) -> Result<OwnedSyncHandle, SyncError> {
    // SAFETY: Forwarded to `OwnedSyncHandle::duplicate_process_sync`.
    unsafe { OwnedSyncHandle::duplicate_process_sync(process_handle) }
}

/// Duplicates `process_handle` with explicit `desired_access`.
///
/// # Safety
/// `process_handle` must be a valid open process handle in the current process.
pub unsafe fn duplicate_process_handle(
    process_handle: HANDLE,
    desired_access: u32,
) -> Result<OwnedSyncHandle, SyncError> {
    // SAFETY: Forwarded to `OwnedSyncHandle::duplicate_process`.
    unsafe { OwnedSyncHandle::duplicate_process(process_handle, desired_access) }
}

// ============================================================================
// Thread-local test backend seam
// ============================================================================

#[cfg(test)]
pub(crate) mod test_backend {
    use core::cell::RefCell;
    use std::sync::Arc;

    #[cfg(not(miri))]
    use super::NativeSyncBackend;
    use super::SyncBackend;

    pub(super) const ABSENT_BACKEND_PANIC: &str =
        "nt::sync test backend is not installed; select an explicit mock scope";

    pub(crate) type BackendHandle = Arc<dyn SyncBackend>;

    thread_local! {
        static ACTIVE_BACKEND: RefCell<Option<BackendHandle>> = const { RefCell::new(None) };
    }

    struct BackendScopeGuard {
        prev: Option<BackendHandle>,
    }

    impl Drop for BackendScopeGuard {
        fn drop(&mut self) {
            let prev = self.prev.take();
            let old = ACTIVE_BACKEND.with(|slot| slot.replace(prev));
            drop(old);
        }
    }

    pub(crate) fn active_backend() -> BackendHandle {
        ACTIVE_BACKEND.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(Arc::clone)
                .expect(ABSENT_BACKEND_PANIC)
        })
    }

    /// Installs `backend` on the current thread for the dynamic extent of `f`,
    /// restoring any previous backend on normal return and panic unwind.
    pub(crate) fn with_backend<R>(backend: BackendHandle, f: impl FnOnce() -> R) -> R {
        let prev = ACTIVE_BACKEND.with(|slot| slot.replace(Some(backend)));
        let _guard = BackendScopeGuard { prev };
        f()
    }

    /// Convenience wrapper around [`with_backend`] for owned mock implementations.
    pub(crate) fn with_mock<B: SyncBackend + 'static, R>(
        backend: B,
        f: impl FnOnce() -> R,
    ) -> R {
        with_backend(Arc::new(backend), f)
    }

    #[cfg(not(miri))]
    #[allow(dead_code)]
    pub(crate) fn with_native_backend<R>(f: impl FnOnce() -> R) -> R {
        with_backend(Arc::new(NativeSyncBackend), f)
    }
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, VecDeque};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE, HANDLE, INVALID_HANDLE_VALUE, STILL_ACTIVE,
        WAIT_ABANDONED_0, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::core::BOOL;

    use super::test_backend::{ABSENT_BACKEND_PANIC, with_backend, with_mock};
    use super::{
        INFINITE, MAXIMUM_WAIT_OBJECTS, OwnedEvent, OwnedSyncHandle, PROCESS_MONITOR_ACCESS,
        PROCESS_SYNC_ACCESS, SyncBackend, SyncError, WaitOutcome, duplicate_process_sync_handle,
        wait_all, wait_any, wait_multiple, wait_one,
    };

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum SyncCall {
        CreateEvent {
            manual_reset: bool,
            initial_state: bool,
            name: Option<String>,
            handle: usize,
        },
        SetEvent(usize),
        ResetEvent(usize),
        Duplicate {
            source: usize,
            access: u32,
            result: Result<usize, u32>,
        },
        Close(usize),
    }

    struct MockSyncState {
        next_handle: usize,
        signaled: HashMap<usize, bool>,
        named_events: HashMap<String, usize>,
        process_exit_codes: HashMap<usize, u32>,
        duplicate_overrides: VecDeque<Result<usize, u32>>,
        wait_overrides: VecDeque<Result<u32, u32>>,
        calls: Vec<SyncCall>,
    }

    struct MockSyncBackend {
        inner: Mutex<MockSyncState>,
        cv: Condvar,
    }

    impl MockSyncBackend {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                inner: Mutex::new(MockSyncState {
                    next_handle: 0x1000,
                    signaled: HashMap::new(),
                    named_events: HashMap::new(),
                    process_exit_codes: HashMap::new(),
                    duplicate_overrides: VecDeque::new(),
                    wait_overrides: VecDeque::new(),
                    calls: Vec::new(),
                }),
                cv: Condvar::new(),
            })
        }

        fn set_signaled(&self, handle: HANDLE, signaled: bool) {
            let mut st = self.inner.lock().expect("lock");
            st.signaled.insert(handle.addr(), signaled);
            if signaled {
                self.cv.notify_all();
            }
        }

        fn set_process_exit(&self, handle: HANDLE, exit_code: u32) {
            let mut st = self.inner.lock().expect("lock");
            st.process_exit_codes.insert(handle.addr(), exit_code);
            st.signaled.insert(handle.addr(), true);
            self.cv.notify_all();
        }
    }

    impl SyncBackend for MockSyncBackend {
        fn create_event(
            &self,
            manual_reset: bool,
            initial_state: bool,
            name: Option<&str>,
        ) -> Result<(HANDLE, bool), u32> {
            let mut st = self.inner.lock().expect("lock");
            if let Some(n) = name
                && let Some(&existing) = st.named_events.get(n)
            {
                let h = st.next_handle;
                st.next_handle += 0x10;
                let state = st.signaled.get(&existing).copied().unwrap_or(false);
                st.signaled.insert(h, state);
                st.calls.push(SyncCall::CreateEvent {
                    manual_reset,
                    initial_state,
                    name: Some(n.to_owned()),
                    handle: h,
                });
                return Ok((core::ptr::without_provenance_mut(h), true));
            }

            let h = st.next_handle;
            st.next_handle += 0x10;
            st.signaled.insert(h, initial_state);
            if let Some(n) = name {
                st.named_events.insert(n.to_owned(), h);
            }
            st.calls.push(SyncCall::CreateEvent {
                manual_reset,
                initial_state,
                name: name.map(str::to_owned),
                handle: h,
            });
            Ok((core::ptr::without_provenance_mut(h), false))
        }

        unsafe fn set_event(&self, handle: HANDLE) -> Result<(), u32> {
            let mut st = self.inner.lock().expect("lock");
            let key = handle.addr();
            if !st.signaled.contains_key(&key) {
                return Err(ERROR_INVALID_HANDLE);
            }
            st.signaled.insert(key, true);
            st.calls.push(SyncCall::SetEvent(key));
            self.cv.notify_all();
            Ok(())
        }

        unsafe fn reset_event(&self, handle: HANDLE) -> Result<(), u32> {
            let mut st = self.inner.lock().expect("lock");
            let key = handle.addr();
            if !st.signaled.contains_key(&key) {
                return Err(ERROR_INVALID_HANDLE);
            }
            st.signaled.insert(key, false);
            st.calls.push(SyncCall::ResetEvent(key));
            Ok(())
        }

        unsafe fn wait_for_single_object(&self, handle: HANDLE, timeout_ms: u32) -> Result<u32, u32> {
            // SAFETY: Delegate to `wait_for_multiple_objects` on 1-element slice.
            unsafe { self.wait_for_multiple_objects(&[handle], false, timeout_ms) }
        }

        unsafe fn wait_for_multiple_objects(
            &self,
            handles: &[HANDLE],
            wait_all: bool,
            timeout_ms: u32,
        ) -> Result<u32, u32> {
            let mut st = self.inner.lock().expect("lock");
            if let Some(override_res) = st.wait_overrides.pop_front() {
                return override_res;
            }

            let check_ready = |st: &MockSyncState| -> Option<u32> {
                if wait_all {
                    if handles
                        .iter()
                        .all(|h| st.signaled.get(&h.addr()).copied().unwrap_or(false))
                    {
                        Some(WAIT_OBJECT_0)
                    } else {
                        None
                    }
                } else {
                    handles.iter().enumerate().find_map(|(idx, h)| {
                        st.signaled
                            .get(&h.addr())
                            .copied()
                            .unwrap_or(false)
                            .then_some(WAIT_OBJECT_0 + idx as u32)
                    })
                }
            };

            if let Some(status) = check_ready(&st) {
                return Ok(status);
            }
            if timeout_ms == 0 {
                return Ok(WAIT_TIMEOUT);
            }

            if timeout_ms == INFINITE {
                loop {
                    st = self.cv.wait(st).expect("cv wait");
                    if let Some(status) = check_ready(&st) {
                        return Ok(status);
                    }
                }
            } else {
                let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
                loop {
                    let now = Instant::now();
                    if now >= deadline {
                        return Ok(WAIT_TIMEOUT);
                    }
                    let (guard, wait_res) = self
                        .cv
                        .wait_timeout(st, deadline.saturating_duration_since(now))
                        .expect("cv wait_timeout");
                    st = guard;
                    if let Some(status) = check_ready(&st) {
                        return Ok(status);
                    }
                    if wait_res.timed_out() {
                        return Ok(WAIT_TIMEOUT);
                    }
                }
            }
        }

        unsafe fn duplicate_handle(
            &self,
            source_handle: HANDLE,
            desired_access: u32,
            _inherit_handle: bool,
            _options: u32,
        ) -> Result<HANDLE, u32> {
            let mut st = self.inner.lock().expect("lock");
            if let Some(res) = st.duplicate_overrides.pop_front() {
                st.calls.push(SyncCall::Duplicate {
                    source: source_handle.addr(),
                    access: desired_access,
                    result: res,
                });
                if let Ok(h) = res {
                    let src_sig = st
                        .signaled
                        .get(&source_handle.addr())
                        .copied()
                        .unwrap_or(false);
                    st.signaled.insert(h, src_sig);
                    if let Some(&code) = st.process_exit_codes.get(&source_handle.addr()) {
                        st.process_exit_codes.insert(h, code);
                    }
                }
                return res.map(core::ptr::without_provenance_mut);
            }
            let h = st.next_handle;
            st.next_handle += 0x10;
            let src_sig = st
                .signaled
                .get(&source_handle.addr())
                .copied()
                .unwrap_or(false);
            st.signaled.insert(h, src_sig);
            if let Some(&code) = st.process_exit_codes.get(&source_handle.addr()) {
                st.process_exit_codes.insert(h, code);
            }
            st.calls.push(SyncCall::Duplicate {
                source: source_handle.addr(),
                access: desired_access,
                result: Ok(h),
            });
            Ok(core::ptr::without_provenance_mut(h))
        }

        unsafe fn get_exit_code_process(&self, handle: HANDLE) -> Result<u32, u32> {
            let st = self.inner.lock().expect("lock");
            Ok(st
                .process_exit_codes
                .get(&handle.addr())
                .copied()
                .unwrap_or(STILL_ACTIVE as u32))
        }

        unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
            let mut st = self.inner.lock().expect("lock");
            let key = handle.addr();
            st.signaled.remove(&key);
            st.calls.push(SyncCall::Close(key));
            1
        }
    }

    #[test]
    fn manual_reset_event_named_unnamed_signal_reset_and_drop() {
        let mock = MockSyncBackend::new();

        with_backend(mock.clone(), || {
            // Reject invalid names before calling backend.
            assert_eq!(
                OwnedEvent::new_named_manual_reset("", false).unwrap_err(),
                SyncError::InvalidName {
                    name: String::new(),
                }
            );
            assert_eq!(
                OwnedEvent::new_named_manual_reset("Local\\bad\0name", false).unwrap_err(),
                SyncError::InvalidName {
                    name: "Local\\bad\0name".to_owned(),
                }
            );

            // Unnamed manual-reset event: unsignaled -> timeout -> signal -> signaled -> reset -> timeout.
            let ev = OwnedEvent::new_manual_reset(false).expect("create unnamed event");
            assert_eq!(ev.name(), None);
            assert!(!ev.already_existed());
            assert_eq!(ev.wait(0), Ok(WaitOutcome::Timeout));

            ev.signal().expect("signal");
            assert_eq!(ev.wait(0), Ok(WaitOutcome::Signaled(0)));
            // Manual-reset stays signaled across repeated waits until reset.
            assert_eq!(ev.wait(0), Ok(WaitOutcome::Signaled(0)));

            ev.reset().expect("reset");
            assert_eq!(ev.wait(0), Ok(WaitOutcome::Timeout));

            // Named event detects already_existed on second open.
            let named1 = OwnedEvent::new_named_manual_reset("Local\\test_ready", true)
                .expect("create named event");
            assert_eq!(named1.name(), Some("Local\\test_ready"));
            assert!(!named1.already_existed());
            assert_eq!(named1.wait(0), Ok(WaitOutcome::Signaled(0)));

            let named2 = OwnedEvent::new_named_manual_reset("Local\\test_ready", false)
                .expect("open existing named event");
            assert!(named2.already_existed());
            assert_eq!(named2.wait(0), Ok(WaitOutcome::Signaled(0)));
        });

        let closes: Vec<usize> = mock
            .inner
            .lock()
            .expect("lock")
            .calls
            .iter()
            .filter_map(|c| match c {
                SyncCall::Close(h) => Some(*h),
                _ => None,
            })
            .collect();
        assert_eq!(closes.len(), 3);
    }

    #[test]
    fn wait_multiple_validation_cross_thread_wakeup_and_status_classification() {
        let mock = MockSyncBackend::new();

        with_backend(mock.clone(), || {
            // Validation guards.
            // SAFETY: Exercising pre-OS validation guards on mock backend.
            unsafe {
                assert_eq!(
                    wait_one(core::ptr::null_mut(), 0).unwrap_err(),
                    SyncError::InvalidHandle
                );
                assert_eq!(
                    wait_one(INVALID_HANDLE_VALUE, 0).unwrap_err(),
                    SyncError::InvalidHandle
                );
                assert_eq!(wait_multiple(&[], false, 0).unwrap_err(), SyncError::EmptyWaitSet);
                let too_many = [core::ptr::without_provenance_mut::<core::ffi::c_void>(0x10);
                    MAXIMUM_WAIT_OBJECTS + 1];
                assert_eq!(
                    wait_multiple(&too_many, false, 0).unwrap_err(),
                    SyncError::TooManyWaitHandles {
                        count: MAXIMUM_WAIT_OBJECTS + 1,
                        max: MAXIMUM_WAIT_OBJECTS,
                    }
                );
                assert_eq!(
                    wait_any(&[core::ptr::without_provenance_mut(0x10), INVALID_HANDLE_VALUE], 0)
                        .unwrap_err(),
                    SyncError::InvalidHandle
                );
            }

            // Cross-thread blocking wait_any without busy polling.
            let ev_a = Arc::new(OwnedEvent::new_manual_reset(false).expect("ev_a"));
            let ev_b = Arc::new(OwnedEvent::new_manual_reset(false).expect("ev_b"));
            let ev_a_bg = Arc::clone(&ev_a);
            let ev_b_bg = Arc::clone(&ev_b);
            let mock_bg = Arc::clone(&mock);

            let join = std::thread::spawn(move || {
                let handles = [ev_a_bg.as_raw(), ev_b_bg.as_raw()];
                // SAFETY: Both `Arc<OwnedEvent>` remain alive across the wait.
                unsafe { super::wait_any_with(mock_bg.as_ref(), &handles, INFINITE) }
            });

            std::thread::sleep(Duration::from_millis(15));
            ev_b.signal().expect("signal ev_b");
            let outcome = join.join().expect("join waiter").expect("wait_any result");
            assert_eq!(outcome, WaitOutcome::Signaled(1));
            assert!(outcome.is_signaled());
            assert_eq!(outcome.signaled_index(), Some(1));

            // wait_all waits until both are signaled.
            // SAFETY: Both events are valid live handles.
            unsafe {
                assert_eq!(
                    wait_all(&[ev_a.as_raw(), ev_b.as_raw()], 0),
                    Ok(WaitOutcome::Timeout)
                );
                ev_a.signal().expect("signal ev_a");
                assert_eq!(
                    wait_all(&[ev_a.as_raw(), ev_b.as_raw()], 0),
                    Ok(WaitOutcome::Signaled(0))
                );
            }

            // Abandoned, WaitFailed, and UnexpectedWaitStatus classification.
            {
                let mut st = mock.inner.lock().expect("lock");
                st.wait_overrides.push_back(Ok(WAIT_ABANDONED_0 + 1));
                st.wait_overrides.push_back(Err(ERROR_INVALID_HANDLE));
                st.wait_overrides.push_back(Ok(WAIT_OBJECT_0 + 5));
            }
            // SAFETY: Handles are live mock handles.
            unsafe {
                let handles = [ev_a.as_raw(), ev_b.as_raw()];
                assert_eq!(wait_any(&handles, 10), Ok(WaitOutcome::Abandoned(1)));
                assert_eq!(
                    wait_any(&handles, 10).unwrap_err(),
                    SyncError::WaitFailed {
                        win32_error: ERROR_INVALID_HANDLE,
                    }
                );
                assert_eq!(
                    wait_any(&handles, 10).unwrap_err(),
                    SyncError::UnexpectedWaitStatus(WAIT_OBJECT_0 + 5)
                );
            }
        });
    }

    #[test]
    fn duplicate_process_sync_handle_fallback_exit_code_and_close() {
        let mock = MockSyncBackend::new();
        let src_proc: HANDLE = core::ptr::without_provenance_mut(0x5550);
        let dup_handle: HANDLE = core::ptr::without_provenance_mut(0x6660);

        mock.set_signaled(src_proc, false);
        {
            let mut st = mock.inner.lock().expect("lock");
            // First attempt with MONITOR_ACCESS gets ACCESS_DENIED -> falls back to SYNC_ACCESS.
            st.duplicate_overrides.push_back(Err(ERROR_ACCESS_DENIED));
            st.duplicate_overrides.push_back(Ok(dup_handle.addr()));
        }

        with_backend(mock.clone(), || {
            // Reject invalid source handle.
            // SAFETY: Testing invalid-handle guard.
            assert_eq!(
                unsafe { duplicate_process_sync_handle(core::ptr::null_mut()) }.unwrap_err(),
                SyncError::InvalidHandle
            );

            // Fallback path succeeds with PROCESS_SYNC_ACCESS.
            // SAFETY: Mock source handle.
            let dup = unsafe { duplicate_process_sync_handle(src_proc) }.expect("duplicate fallback");
            assert_eq!(dup.as_raw(), dup_handle);
            assert_eq!(dup.access(), PROCESS_SYNC_ACCESS);
            assert_eq!(dup.exit_code(), Ok(None));

            // Disambiguate exit code 259 (STILL_ACTIVE) once signaled!
            mock.set_process_exit(dup_handle, STILL_ACTIVE as u32);
            assert_eq!(dup.exit_code(), Ok(Some(STILL_ACTIVE as u32)));

            // Normal exit code.
            mock.set_process_exit(dup_handle, 0xC000_0005);
            assert_eq!(dup.exit_code(), Ok(Some(0xC000_0005)));
            drop(dup);

            // Standard path without ACCESS_DENIED acquires PROCESS_MONITOR_ACCESS directly.
            // SAFETY: Mock source handle.
            let dup2 = unsafe { OwnedSyncHandle::duplicate_process_sync(src_proc) }
                .expect("duplicate monitor");
            assert_eq!(dup2.access(), PROCESS_MONITOR_ACCESS);
        });

        let calls = mock.inner.lock().expect("lock").calls.clone();
        assert!(calls.iter().any(|c| matches!(
            c,
            SyncCall::Duplicate {
                access,
                result: Err(ERROR_ACCESS_DENIED),
                ..
            } if *access == PROCESS_MONITOR_ACCESS
        )));
        assert!(calls.iter().any(|c| matches!(
            c,
            SyncCall::Duplicate {
                access,
                result: Ok(h),
                ..
            } if *access == PROCESS_SYNC_ACCESS && *h == dup_handle.addr()
        )));
        assert!(calls.contains(&SyncCall::Close(dup_handle.addr())));
    }

    #[test]
    fn tls_scope_fails_closed_restores_on_unwind_and_retains_native_backend() {
        let absent = catch_unwind(|| {
            let _ = OwnedEvent::new_manual_reset(false);
        });
        let payload = absent.expect_err("must panic without backend");
        let text = payload
            .downcast_ref::<&'static str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("");
        assert!(text.contains(ABSENT_BACKEND_PANIC), "got: {text}");

        // Panic unwind closes owned event and restores TLS scope.
        struct SimpleMock(Arc<MockSyncBackend>);
        impl SyncBackend for SimpleMock {
            fn create_event(
                &self,
                manual_reset: bool,
                initial_state: bool,
                name: Option<&str>,
            ) -> Result<(HANDLE, bool), u32> {
                self.0.create_event(manual_reset, initial_state, name)
            }
            unsafe fn set_event(&self, handle: HANDLE) -> Result<(), u32> {
                unsafe { self.0.set_event(handle) }
            }
            unsafe fn reset_event(&self, handle: HANDLE) -> Result<(), u32> {
                unsafe { self.0.reset_event(handle) }
            }
            unsafe fn wait_for_single_object(
                &self,
                handle: HANDLE,
                timeout_ms: u32,
            ) -> Result<u32, u32> {
                unsafe { self.0.wait_for_single_object(handle, timeout_ms) }
            }
            unsafe fn wait_for_multiple_objects(
                &self,
                handles: &[HANDLE],
                wait_all: bool,
                timeout_ms: u32,
            ) -> Result<u32, u32> {
                unsafe { self.0.wait_for_multiple_objects(handles, wait_all, timeout_ms) }
            }
            unsafe fn duplicate_handle(
                &self,
                source_handle: HANDLE,
                desired_access: u32,
                inherit_handle: bool,
                options: u32,
            ) -> Result<HANDLE, u32> {
                unsafe {
                    self.0
                        .duplicate_handle(source_handle, desired_access, inherit_handle, options)
                }
            }
            unsafe fn get_exit_code_process(&self, handle: HANDLE) -> Result<u32, u32> {
                unsafe { self.0.get_exit_code_process(handle) }
            }
            unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
                unsafe { self.0.close_handle(handle) }
            }
        }

        let inner = MockSyncBackend::new();
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            with_mock(SimpleMock(Arc::clone(&inner)), || {
                let _ev = OwnedEvent::new_manual_reset(false).expect("event");
                panic!("simulated unwind");
            });
        }));
        assert!(unwound.is_err());
        assert!(
            inner
                .inner
                .lock()
                .expect("lock")
                .calls
                .iter()
                .any(|c| matches!(c, SyncCall::Close(_)))
        );

        assert!(catch_unwind(|| {
            let _ = OwnedEvent::new_manual_reset(false);
        })
        .is_err());

        #[cfg(not(miri))]
        {
            fn assert_sync_backend<B: SyncBackend>() {}
            assert_sync_backend::<super::NativeSyncBackend>();
        }
    }
}
