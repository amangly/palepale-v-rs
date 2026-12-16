//! Owned Win32 process handle wrapper, process metadata/liveness queries, and
//! bounded-retry Toolhelp module enumeration.
//!
//! Provides an injectable [`ProcessBackend`] trait with a zero-overhead native Win32
//! implementation ([`NativeProcessBackend`]) and a thread-local test mock seam matching
//! the existing `nt` modules (`nt/query.rs`, `nt/alloc.rs`).

use core::fmt;
use core::mem::{align_of, size_of};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BAD_LENGTH, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER,
    ERROR_NO_MORE_FILES, FILETIME, HANDLE, INVALID_HANDLE_VALUE, STILL_ACTIVE, WAIT_FAILED,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    PROCESS_CREATE_THREAD, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
};
#[cfg(any(not(test), not(miri)))]
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
#[cfg(any(not(test), not(miri)))]
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
};
#[cfg(any(not(test), not(miri)))]
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetExitCodeProcess, GetProcessTimes, IsWow64Process, OpenProcess,
    WaitForSingleObject,
};
use windows_sys::core::BOOL;

/// Process access rights required for a full target-process session
/// (metadata/liveness queries, remote memory operations, remote thread creation, and waits).
pub const TARGET_SESSION_ACCESS: u32 = PROCESS_QUERY_INFORMATION
    | PROCESS_VM_OPERATION
    | PROCESS_VM_READ
    | PROCESS_VM_WRITE
    | PROCESS_CREATE_THREAD
    | PROCESS_SYNCHRONIZE;

/// Minimal process access rights for read-only metadata, creation-time, WOW64, and liveness checks.
pub const TARGET_QUERY_ACCESS: u32 = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;

/// Default Toolhelp snapshot flags for enumerating modules from a 64-bit host process
/// (includes both 64-bit and 32-bit module lists).
pub const DEFAULT_MODULE_SNAPSHOT_FLAGS: u32 = TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32;

/// Maximum number of `CreateToolhelp32Snapshot` attempts when retrying `ERROR_BAD_LENGTH`.
pub const MAX_SNAPSHOT_ATTEMPTS: usize = 16;

/// Upper bound on modules read from a single Toolhelp snapshot to guard against runaway iteration.
pub const MAX_ENUMERATED_MODULES: usize = 65_536;

/// Upper bound on processes read from a single Toolhelp snapshot to guard against runaway iteration.
pub const MAX_ENUMERATED_PROCESSES: usize = 65_536;

// Compile-time x64 ABI and layout assertions.
const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(cfg!(target_endian = "little"));
    assert!(size_of::<HANDLE>() == 8);
    assert!(align_of::<HANDLE>() == 8);
    assert!(size_of::<FILETIME>() == 8);
    assert!(size_of::<MODULEENTRY32W>() == 1080);
    assert!(align_of::<MODULEENTRY32W>() == 8);
    assert!(size_of::<PROCESSENTRY32W>() == 568);
    assert!(align_of::<PROCESSENTRY32W>() == 8);
    assert!(ERROR_BAD_LENGTH == 24);
    assert!(ERROR_NO_MORE_FILES == 18);
    assert!(STILL_ACTIVE as u32 == 259);
};

/// Errors produced by process handle, query, and module-enumeration operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessError {
    /// Rejects PID `0` (System Idle Process / implicit self-snapshot sentinel).
    InvalidPid(u32),
    /// `OpenProcess` failed or returned an invalid handle.
    OpenFailed {
        pid: u32,
        access: u32,
        win32_error: u32,
    },
    /// `GetExitCodeProcess` failed.
    QueryExitCodeFailed { win32_error: u32 },
    /// `GetProcessTimes` failed.
    QueryTimesFailed { win32_error: u32 },
    /// `IsWow64Process` failed.
    QueryWow64Failed { win32_error: u32 },
    /// `CreateToolhelp32Snapshot` failed with a non-retryable error.
    SnapshotFailed { pid: u32, win32_error: u32 },
    /// `CreateToolhelp32Snapshot` returned `ERROR_BAD_LENGTH` across all bounded attempts.
    SnapshotRetryExhausted { pid: u32, attempts: usize },
    /// `Module32FirstW` or `Module32NextW` failed with an unexpected error.
    ModuleEnumerationFailed { pid: u32, win32_error: u32 },
    /// Toolhelp iteration exceeded [`MAX_ENUMERATED_MODULES`].
    ModuleLimitExceeded { pid: u32, limit: usize },
    /// `Process32FirstW` or `Process32NextW` failed with an unexpected error.
    ProcessEnumerationFailed { win32_error: u32 },
    /// Toolhelp process iteration exceeded [`MAX_ENUMERATED_PROCESSES`].
    ProcessLimitExceeded { limit: usize },
    /// No running process matched the requested executable name.
    ProcessNotFoundByName { name: String },
    /// Multiple running processes matched the requested executable name.
    AmbiguousProcessName { name: String, pids: Vec<u32> },
}

impl fmt::Display for ProcessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPid(pid) => write!(f, "invalid target process id: {pid}"),
            Self::OpenFailed {
                pid,
                access,
                win32_error,
            } => write!(
                f,
                "OpenProcess(pid={pid}, access=0x{access:08x}) failed: win32_error={win32_error}"
            ),
            Self::QueryExitCodeFailed { win32_error } => {
                write!(f, "GetExitCodeProcess failed: win32_error={win32_error}")
            }
            Self::QueryTimesFailed { win32_error } => {
                write!(f, "GetProcessTimes failed: win32_error={win32_error}")
            }
            Self::QueryWow64Failed { win32_error } => {
                write!(f, "IsWow64Process failed: win32_error={win32_error}")
            }
            Self::SnapshotFailed { pid, win32_error } => write!(
                f,
                "CreateToolhelp32Snapshot(pid={pid}) failed: win32_error={win32_error}"
            ),
            Self::SnapshotRetryExhausted { pid, attempts } => write!(
                f,
                "CreateToolhelp32Snapshot(pid={pid}) returned ERROR_BAD_LENGTH across {attempts} attempts"
            ),
            Self::ModuleEnumerationFailed { pid, win32_error } => write!(
                f,
                "Toolhelp module enumeration for pid={pid} failed: win32_error={win32_error}"
            ),
            Self::ModuleLimitExceeded { pid, limit } => write!(
                f,
                "Toolhelp module enumeration for pid={pid} exceeded {limit} entries"
            ),
            Self::ProcessEnumerationFailed { win32_error } => write!(
                f,
                "Toolhelp process enumeration failed: win32_error={win32_error}"
            ),
            Self::ProcessLimitExceeded { limit } => write!(
                f,
                "Toolhelp process enumeration exceeded {limit} entries"
            ),
            Self::ProcessNotFoundByName { name } => {
                write!(f, "no running process found matching '{name}'")
            }
            Self::AmbiguousProcessName { name, pids } => {
                write!(f, "ambiguous process name '{name}': matched pids ")?;
                for (idx, pid) in pids.iter().enumerate() {
                    if idx > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{pid}")?;
                }
                write!(f, "; pass an explicit pid")
            }
        }
    }
}

impl std::error::Error for ProcessError {}

/// Owned metadata for a single running process returned by Toolhelp enumeration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    /// Process ID (`PROCESSENTRY32W::th32ProcessID`).
    pub pid: u32,
    /// Parent process ID (`PROCESSENTRY32W::th32ParentProcessID`).
    pub parent_pid: u32,
    /// Executable file name (`PROCESSENTRY32W::szExeFile`).
    pub name: String,
}

/// Observed execution architecture for an enumerated or inspected process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessArchitecture {
    /// Native 64-bit x64 process (`IsWow64Process == FALSE`).
    X64,
    /// 32-bit process running under WOW64 (`IsWow64Process == TRUE`).
    Wow64,
    /// Architecture could not be queried (for example, query access was denied).
    Unknown,
}

impl ProcessArchitecture {
    /// Stable lowercase token for CLI/bridge output.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::Wow64 => "wow64",
            Self::Unknown => "unknown",
        }
    }
}

/// Session-access probe hint for an enumerated or inspected process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessAccessHint {
    /// `OpenProcess(TARGET_SESSION_ACCESS)` succeeded.
    Ok,
    /// `OpenProcess(TARGET_SESSION_ACCESS)` failed with `ERROR_ACCESS_DENIED`.
    Denied { win32_error: u32 },
    /// `OpenProcess(TARGET_SESSION_ACCESS)` failed with another Win32 error.
    Error { win32_error: u32 },
}

impl ProcessAccessHint {
    /// Stable lowercase token for CLI/bridge output.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied { .. } => "denied",
            Self::Error { .. } => "error",
        }
    }

    /// Returns the underlying Win32 error code when access was not `Ok`.
    #[inline]
    pub const fn win32_error(self) -> Option<u32> {
        match self {
            Self::Ok => None,
            Self::Denied { win32_error } | Self::Error { win32_error } => Some(win32_error),
        }
    }
}

/// Read-only inspected metadata for a running process suitable for GUI attach pickers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedProcess {
    /// Process ID (`PROCESSENTRY32W::th32ProcessID`).
    pub pid: u32,
    /// Parent process ID (`PROCESSENTRY32W::th32ParentProcessID`).
    pub parent_pid: u32,
    /// Executable file name (`PROCESSENTRY32W::szExeFile`).
    pub name: String,
    /// Observed process architecture (`x64`, `wow64`, or `unknown`).
    pub arch: ProcessArchitecture,
    /// Session-access probe hint (`ok`, `denied`, or `error`).
    pub access: ProcessAccessHint,
}

/// Owned metadata for a single module loaded in a target process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessModule {
    /// Base virtual address of the module in the target process address space.
    pub base: u64,
    /// Mapped image size in bytes (`MODULEENTRY32W::modBaseSize`).
    pub size: u32,
    /// Module file name (`MODULEENTRY32W::szModule`).
    pub name: String,
    /// Full module path (`MODULEENTRY32W::szExePath`).
    pub path: String,
}

/// Injectable Win32 backend for process handle, liveness/metadata, and Toolhelp calls.
pub trait ProcessBackend {
    fn open_process(&self, desired_access: u32, inherit_handle: bool, pid: u32) -> HANDLE;

    /// # Safety
    /// `handle` must be an owned, closeable OS handle returned by this backend.
    unsafe fn close_handle(&self, handle: HANDLE) -> BOOL;

    /// # Safety
    /// `handle` must be a valid process handle acquired from this backend.
    unsafe fn get_exit_code_process(&self, handle: HANDLE, exit_code: &mut u32) -> BOOL;

    /// # Safety
    /// `handle` must be a valid waitable handle acquired from this backend.
    unsafe fn wait_for_single_object(&self, handle: HANDLE, timeout_ms: u32) -> u32;

    /// # Safety
    /// `handle` must be a valid process handle acquired from this backend.
    unsafe fn get_process_times(
        &self,
        handle: HANDLE,
        creation: &mut FILETIME,
        exit: &mut FILETIME,
        kernel: &mut FILETIME,
        user: &mut FILETIME,
    ) -> BOOL;

    /// # Safety
    /// `handle` must be a valid process handle acquired from this backend.
    unsafe fn is_wow64_process(&self, handle: HANDLE, is_wow64: &mut BOOL) -> BOOL;

    fn get_current_process_id(&self) -> u32;

    fn create_toolhelp32_snapshot(&self, flags: u32, pid: u32) -> HANDLE;

    /// # Safety
    /// `snapshot` must be a valid Toolhelp snapshot handle acquired from this backend.
    unsafe fn module32_first_w(&self, snapshot: HANDLE, entry: &mut MODULEENTRY32W) -> BOOL;

    /// # Safety
    /// `snapshot` must be a valid Toolhelp snapshot handle acquired from this backend.
    unsafe fn module32_next_w(&self, snapshot: HANDLE, entry: &mut MODULEENTRY32W) -> BOOL;

    /// # Safety
    /// `snapshot` must be a valid Toolhelp snapshot handle acquired from this backend.
    unsafe fn process32_first_w(&self, _snapshot: HANDLE, _entry: &mut PROCESSENTRY32W) -> BOOL {
        0
    }

    /// # Safety
    /// `snapshot` must be a valid Toolhelp snapshot handle acquired from this backend.
    unsafe fn process32_next_w(&self, _snapshot: HANDLE, _entry: &mut PROCESSENTRY32W) -> BOOL {
        0
    }

    fn get_last_error(&self) -> u32;
}

/// Native Win32 implementation of [`ProcessBackend`] backed by `kernel32.dll`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NativeProcessBackend;

#[cfg(any(not(test), not(miri)))]
impl ProcessBackend for NativeProcessBackend {
    #[inline]
    fn open_process(&self, desired_access: u32, inherit_handle: bool, pid: u32) -> HANDLE {
        // SAFETY: `OpenProcess` takes plain integer arguments and returns either null
        // or a new process handle owned by the caller.
        unsafe { OpenProcess(desired_access, BOOL::from(inherit_handle), pid) }
    }

    #[inline]
    unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
        // SAFETY: Caller passes an owned closeable handle acquired from Win32.
        unsafe { CloseHandle(handle) }
    }

    #[inline]
    unsafe fn get_exit_code_process(&self, handle: HANDLE, exit_code: &mut u32) -> BOOL {
        // SAFETY: `exit_code` is a valid aligned writable `*mut u32` for the call duration.
        unsafe { GetExitCodeProcess(handle, exit_code) }
    }

    #[inline]
    unsafe fn wait_for_single_object(&self, handle: HANDLE, timeout_ms: u32) -> u32 {
        // SAFETY: `handle` is an owned process handle and `timeout_ms` is a plain value.
        unsafe { WaitForSingleObject(handle, timeout_ms) }
    }

    #[inline]
    unsafe fn get_process_times(
        &self,
        handle: HANDLE,
        creation: &mut FILETIME,
        exit: &mut FILETIME,
        kernel: &mut FILETIME,
        user: &mut FILETIME,
    ) -> BOOL {
        // SAFETY: All four `FILETIME` out-pointers are valid, aligned, and disjoint.
        unsafe { GetProcessTimes(handle, creation, exit, kernel, user) }
    }

    #[inline]
    unsafe fn is_wow64_process(&self, handle: HANDLE, is_wow64: &mut BOOL) -> BOOL {
        // SAFETY: `is_wow64` is a valid aligned writable `*mut BOOL`.
        unsafe { IsWow64Process(handle, is_wow64) }
    }

    #[inline]
    fn get_current_process_id(&self) -> u32 {
        // SAFETY: `GetCurrentProcessId` takes no parameters and always succeeds.
        unsafe { GetCurrentProcessId() }
    }

    #[inline]
    fn create_toolhelp32_snapshot(&self, flags: u32, pid: u32) -> HANDLE {
        // SAFETY: `CreateToolhelp32Snapshot` takes plain integer arguments and returns
        // either `INVALID_HANDLE_VALUE` or a new owned snapshot handle.
        unsafe { CreateToolhelp32Snapshot(flags, pid) }
    }

    #[inline]
    unsafe fn module32_first_w(&self, snapshot: HANDLE, entry: &mut MODULEENTRY32W) -> BOOL {
        // SAFETY: `entry` is a valid initialized aligned `*mut MODULEENTRY32W` with `dwSize` set.
        unsafe { Module32FirstW(snapshot, entry) }
    }

    #[inline]
    unsafe fn module32_next_w(&self, snapshot: HANDLE, entry: &mut MODULEENTRY32W) -> BOOL {
        // SAFETY: `entry` is a valid initialized aligned `*mut MODULEENTRY32W` with `dwSize` set.
        unsafe { Module32NextW(snapshot, entry) }
    }

    #[inline]
    unsafe fn process32_first_w(&self, snapshot: HANDLE, entry: &mut PROCESSENTRY32W) -> BOOL {
        // SAFETY: `entry` is a valid initialized aligned `*mut PROCESSENTRY32W` with `dwSize` set.
        unsafe { Process32FirstW(snapshot, entry) }
    }

    #[inline]
    unsafe fn process32_next_w(&self, snapshot: HANDLE, entry: &mut PROCESSENTRY32W) -> BOOL {
        // SAFETY: `entry` is a valid initialized aligned `*mut PROCESSENTRY32W` with `dwSize` set.
        unsafe { Process32NextW(snapshot, entry) }
    }

    #[inline]
    fn get_last_error(&self) -> u32 {
        // SAFETY: `GetLastError` reads the calling thread's last-error slot.
        unsafe { GetLastError() }
    }
}

#[inline]
fn is_valid_os_handle(handle: HANDLE) -> bool {
    !handle.is_null() && handle != INVALID_HANDLE_VALUE
}

fn utf16_cstr_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

#[inline]
const fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

#[cfg(not(test))]
type ActiveBackendHandle = NativeProcessBackend;

#[cfg(test)]
type ActiveBackendHandle = test_backend::BackendHandle;

#[cfg(not(test))]
#[inline]
fn acquire_backend() -> ActiveBackendHandle {
    NativeProcessBackend
}

#[cfg(test)]
#[inline]
fn acquire_backend() -> ActiveBackendHandle {
    test_backend::active_backend()
}

/// Move-only RAII owner for a Win32 process handle acquired via `OpenProcess`.
///
/// Closes the handle exactly once via `CloseHandle` on `Drop` (including during panic unwind).
pub struct OwnedProcessHandle {
    handle: HANDLE,
    pid: u32,
    #[cfg(test)]
    backend: ActiveBackendHandle,
}

impl fmt::Debug for OwnedProcessHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedProcessHandle")
            .field("handle", &self.handle)
            .field("pid", &self.pid)
            .finish()
    }
}

impl OwnedProcessHandle {
    #[cfg(not(test))]
    #[inline]
    fn backend(&self) -> &NativeProcessBackend {
        &NativeProcessBackend
    }

    #[cfg(test)]
    #[inline]
    fn backend(&self) -> &dyn ProcessBackend {
        self.backend.as_ref()
    }

    /// Opens the target process `pid` with `desired_access` (`bInheritHandle = FALSE`).
    ///
    /// Rejects `pid == 0` before calling the OS.
    pub fn open(pid: u32, desired_access: u32) -> Result<Self, ProcessError> {
        if pid == 0 {
            return Err(ProcessError::InvalidPid(pid));
        }

        let backend = acquire_backend();
        #[cfg(not(test))]
        let handle = backend.open_process(desired_access, false, pid);
        #[cfg(test)]
        let handle = backend.as_ref().open_process(desired_access, false, pid);

        if !is_valid_os_handle(handle) {
            #[cfg(not(test))]
            let win32_error = backend.get_last_error();
            #[cfg(test)]
            let win32_error = backend.as_ref().get_last_error();
            return Err(ProcessError::OpenFailed {
                pid,
                access: desired_access,
                win32_error,
            });
        }

        Ok(Self {
            handle,
            pid,
            #[cfg(test)]
            backend,
        })
    }

    /// Opens `pid` with [`TARGET_SESSION_ACCESS`].
    pub fn open_session(pid: u32) -> Result<Self, ProcessError> {
        Self::open(pid, TARGET_SESSION_ACCESS)
    }

    /// Opens `pid` with [`TARGET_QUERY_ACCESS`].
    pub fn open_query(pid: u32) -> Result<Self, ProcessError> {
        Self::open(pid, TARGET_QUERY_ACCESS)
    }

    /// Wraps an already-open owned Win32 process handle for `pid` without calling `OpenProcess`.
    ///
    /// Rejects `pid == 0` and null / `INVALID_HANDLE_VALUE` handles.
    ///
    /// # Safety
    /// `handle` must be an owned, closeable Win32 process handle corresponding to `pid` (for
    /// example acquired via `CreateProcessW` or `DuplicateHandle`) that is compatible with the
    /// active backend and grants the access rights required by subsequent operations. Ownership
    /// transfers to the returned [`OwnedProcessHandle`], which closes `handle` once on `Drop`.
    pub unsafe fn from_raw(pid: u32, handle: HANDLE) -> Result<Self, ProcessError> {
        if pid == 0 {
            return Err(ProcessError::InvalidPid(pid));
        }
        if !is_valid_os_handle(handle) {
            return Err(ProcessError::OpenFailed {
                pid,
                access: 0,
                win32_error: ERROR_INVALID_HANDLE,
            });
        }
        #[cfg(test)]
        let backend = acquire_backend();
        Ok(Self {
            handle,
            pid,
            #[cfg(test)]
            backend,
        })
    }

    /// Returns the PID passed when opening this handle.
    #[inline]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Returns the raw underlying Win32 `HANDLE` without transferring ownership.
    #[inline]
    pub fn as_raw(&self) -> HANDLE {
        self.handle
    }

    /// Queries the process exit status.
    ///
    /// Returns `Ok(None)` while the process is still running, or `Ok(Some(code))` once it has
    /// terminated. Disambiguates exit code `259` (`STILL_ACTIVE`) via a zero-timeout
    /// `WaitForSingleObject` check when `SYNCHRONIZE` access is present.
    pub fn exit_code(&self) -> Result<Option<u32>, ProcessError> {
        let backend = self.backend();
        let mut code: u32 = 0;
        // SAFETY: `self.handle` is an owned live process handle from this backend.
        let ok = unsafe { backend.get_exit_code_process(self.handle, &mut code) };
        if ok == 0 {
            return Err(ProcessError::QueryExitCodeFailed {
                win32_error: backend.get_last_error(),
            });
        }

        if code != STILL_ACTIVE as u32 {
            return Ok(Some(code));
        }

        // SAFETY: `self.handle` is an owned live process handle from this backend.
        match unsafe { backend.wait_for_single_object(self.handle, 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => Ok(Some(code)),
            WAIT_FAILED => {
                // If the handle was opened without `SYNCHRONIZE`, fall back to `STILL_ACTIVE`.
                let err = backend.get_last_error();
                if err == ERROR_ACCESS_DENIED {
                    Ok(None)
                } else {
                    Err(ProcessError::QueryExitCodeFailed { win32_error: err })
                }
            }
            _ => Ok(None),
        }
    }

    /// Returns `Ok(true)` if the process is still running, or `Ok(false)` if it has exited.
    pub fn is_alive(&self) -> Result<bool, ProcessError> {
        Ok(self.exit_code()?.is_none())
    }

    /// Queries the process creation timestamp as a 64-bit Windows `FILETIME` value
    /// (100-nanosecond intervals since 1601-01-01 UTC), suitable for PID-reuse detection.
    pub fn creation_time(&self) -> Result<u64, ProcessError> {
        let backend = self.backend();
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();

        // SAFETY: `self.handle` is an owned live process handle from this backend.
        let ok = unsafe {
            backend.get_process_times(
                self.handle,
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        };
        if ok == 0 {
            return Err(ProcessError::QueryTimesFailed {
                win32_error: backend.get_last_error(),
            });
        }

        Ok(filetime_to_u64(creation))
    }

    /// Returns `Ok(true)` if the target process is a native 64-bit process on x64 Windows,
    /// or `Ok(false)` if it is running under 32-bit WOW64.
    pub fn is_64bit(&self) -> Result<bool, ProcessError> {
        let backend = self.backend();
        let mut is_wow64: BOOL = 0;
        // SAFETY: `self.handle` is an owned live process handle from this backend.
        let ok = unsafe { backend.is_wow64_process(self.handle, &mut is_wow64) };
        if ok == 0 {
            return Err(ProcessError::QueryWow64Failed {
                win32_error: backend.get_last_error(),
            });
        }
        Ok(is_wow64 == 0)
    }

    /// Enumerates loaded modules for this process via Toolhelp snapshot with bounded retries.
    pub fn enumerate_modules(&self) -> Result<Vec<ProcessModule>, ProcessError> {
        enumerate_modules_with(self.backend(), self.pid)
    }
}

impl Drop for OwnedProcessHandle {
    fn drop(&mut self) {
        if is_valid_os_handle(self.handle) {
            let handle = self.handle;
            self.handle = core::ptr::null_mut();
            // SAFETY: `handle` is uniquely owned by `self` and closed once here.
            unsafe {
                let _ = self.backend().close_handle(handle);
            }
        }
    }
}

/// Scoped RAII guard for a Toolhelp snapshot handle.
struct OwnedSnapshotHandle<'a, B: ProcessBackend + ?Sized> {
    handle: HANDLE,
    backend: &'a B,
}

impl<'a, B: ProcessBackend + ?Sized> OwnedSnapshotHandle<'a, B> {
    fn as_raw(&self) -> HANDLE {
        self.handle
    }
}

impl<B: ProcessBackend + ?Sized> Drop for OwnedSnapshotHandle<'_, B> {
    fn drop(&mut self) {
        if is_valid_os_handle(self.handle) {
            let handle = self.handle;
            self.handle = core::ptr::null_mut();
            // SAFETY: `handle` is uniquely owned by this snapshot guard and closed once here.
            unsafe {
                let _ = self.backend.close_handle(handle);
            }
        }
    }
}

/// Returns the current process ID via the active backend (`GetCurrentProcessId`).
pub fn current_pid() -> u32 {
    let backend = acquire_backend();
    #[cfg(not(test))]
    {
        backend.get_current_process_id()
    }
    #[cfg(test)]
    {
        backend.as_ref().get_current_process_id()
    }
}

/// Enumerates loaded modules in `pid` using the active backend and a bounded retry on
/// `ERROR_BAD_LENGTH`.
pub fn enumerate_modules(pid: u32) -> Result<Vec<ProcessModule>, ProcessError> {
    let backend = acquire_backend();
    #[cfg(not(test))]
    {
        enumerate_modules_with(&backend, pid)
    }
    #[cfg(test)]
    {
        enumerate_modules_with(backend.as_ref(), pid)
    }
}

/// Enumerates loaded modules in `pid` against an explicit [`ProcessBackend`].
///
/// Retries `CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)` up to
/// [`MAX_SNAPSHOT_ATTEMPTS`] times when Windows reports `ERROR_BAD_LENGTH`, and guarantees
/// the acquired snapshot handle is closed on every success, error, or unwind path.
pub fn enumerate_modules_with<B: ProcessBackend + ?Sized>(
    backend: &B,
    pid: u32,
) -> Result<Vec<ProcessModule>, ProcessError> {
    if pid == 0 {
        return Err(ProcessError::InvalidPid(pid));
    }

    let mut snap_handle: HANDLE = INVALID_HANDLE_VALUE;
    for attempt in 0..MAX_SNAPSHOT_ATTEMPTS {
        let candidate = backend.create_toolhelp32_snapshot(DEFAULT_MODULE_SNAPSHOT_FLAGS, pid);
        if is_valid_os_handle(candidate) {
            snap_handle = candidate;
            break;
        }
        let err = backend.get_last_error();
        if err == ERROR_BAD_LENGTH {
            if attempt + 1 == MAX_SNAPSHOT_ATTEMPTS {
                return Err(ProcessError::SnapshotRetryExhausted {
                    pid,
                    attempts: MAX_SNAPSHOT_ATTEMPTS,
                });
            }
            continue;
        }
        return Err(ProcessError::SnapshotFailed {
            pid,
            win32_error: err,
        });
    }

    let snapshot = OwnedSnapshotHandle {
        handle: snap_handle,
        backend,
    };

    let mut entry = MODULEENTRY32W {
        dwSize: size_of::<MODULEENTRY32W>() as u32,
        ..Default::default()
    };

    // SAFETY: `snapshot` is a live Toolhelp snapshot handle from `backend` and `entry.dwSize` is set.
    if unsafe { backend.module32_first_w(snapshot.as_raw(), &mut entry) } == 0 {
        let err = backend.get_last_error();
        if err == ERROR_NO_MORE_FILES {
            return Ok(Vec::new());
        }
        return Err(ProcessError::ModuleEnumerationFailed {
            pid,
            win32_error: err,
        });
    }

    let mut modules = Vec::new();
    loop {
        if modules.len() >= MAX_ENUMERATED_MODULES {
            return Err(ProcessError::ModuleLimitExceeded {
                pid,
                limit: MAX_ENUMERATED_MODULES,
            });
        }

        modules.push(ProcessModule {
            base: entry.modBaseAddr.addr() as u64,
            size: entry.modBaseSize,
            name: utf16_cstr_to_string(&entry.szModule),
            path: utf16_cstr_to_string(&entry.szExePath),
        });

        entry = MODULEENTRY32W {
            dwSize: size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };

        // SAFETY: `snapshot` is a live Toolhelp snapshot handle from `backend` and `entry.dwSize` is set.
        if unsafe { backend.module32_next_w(snapshot.as_raw(), &mut entry) } == 0 {
            let err = backend.get_last_error();
            if err == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(ProcessError::ModuleEnumerationFailed {
                pid,
                win32_error: err,
            });
        }
    }

    Ok(modules)
}

/// Finds a module by case-insensitive ASCII file name (e.g. `"kernel32.dll"`).
pub fn find_module<'a>(modules: &'a [ProcessModule], name: &str) -> Option<&'a ProcessModule> {
    modules.iter().find(|m| m.name.eq_ignore_ascii_case(name))
}

/// Enumerates running processes via Toolhelp (`TH32CS_SNAPPROCESS`) using the active backend.
pub fn enumerate_processes() -> Result<Vec<ProcessEntry>, ProcessError> {
    let backend = acquire_backend();
    #[cfg(not(test))]
    {
        enumerate_processes_with(&backend)
    }
    #[cfg(test)]
    {
        enumerate_processes_with(backend.as_ref())
    }
}

/// Enumerates running processes via Toolhelp (`TH32CS_SNAPPROCESS`) against an explicit
/// [`ProcessBackend`].
pub fn enumerate_processes_with<B: ProcessBackend + ?Sized>(
    backend: &B,
) -> Result<Vec<ProcessEntry>, ProcessError> {
    let mut snap_handle: HANDLE = INVALID_HANDLE_VALUE;
    for attempt in 0..MAX_SNAPSHOT_ATTEMPTS {
        let candidate = backend.create_toolhelp32_snapshot(TH32CS_SNAPPROCESS, 0);
        if is_valid_os_handle(candidate) {
            snap_handle = candidate;
            break;
        }
        let err = backend.get_last_error();
        if err == ERROR_BAD_LENGTH {
            if attempt + 1 == MAX_SNAPSHOT_ATTEMPTS {
                return Err(ProcessError::SnapshotRetryExhausted {
                    pid: 0,
                    attempts: MAX_SNAPSHOT_ATTEMPTS,
                });
            }
            continue;
        }
        return Err(ProcessError::SnapshotFailed {
            pid: 0,
            win32_error: err,
        });
    }

    let snapshot = OwnedSnapshotHandle {
        handle: snap_handle,
        backend,
    };

    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    // SAFETY: `snapshot` is a live Toolhelp snapshot handle from `backend` and `entry.dwSize` is set.
    if unsafe { backend.process32_first_w(snapshot.as_raw(), &mut entry) } == 0 {
        let err = backend.get_last_error();
        if err == ERROR_NO_MORE_FILES {
            return Ok(Vec::new());
        }
        return Err(ProcessError::ProcessEnumerationFailed { win32_error: err });
    }

    let mut processes = Vec::new();
    loop {
        if processes.len() >= MAX_ENUMERATED_PROCESSES {
            return Err(ProcessError::ProcessLimitExceeded {
                limit: MAX_ENUMERATED_PROCESSES,
            });
        }

        processes.push(ProcessEntry {
            pid: entry.th32ProcessID,
            parent_pid: entry.th32ParentProcessID,
            name: utf16_cstr_to_string(&entry.szExeFile),
        });

        entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        // SAFETY: `snapshot` is a live Toolhelp snapshot handle from `backend` and `entry.dwSize` is set.
        if unsafe { backend.process32_next_w(snapshot.as_raw(), &mut entry) } == 0 {
            let err = backend.get_last_error();
            if err == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(ProcessError::ProcessEnumerationFailed { win32_error: err });
        }
    }

    Ok(processes)
}

/// Probes read-only session access and x64/WOW64 architecture for `pid` against `backend`,
/// closing any temporary handle immediately before returning.
pub fn inspect_process_access_and_arch_with<B: ProcessBackend + ?Sized>(
    backend: &B,
    pid: u32,
) -> (ProcessArchitecture, ProcessAccessHint) {
    if pid == 0 {
        return (
            ProcessArchitecture::Unknown,
            ProcessAccessHint::Error {
                win32_error: ERROR_INVALID_PARAMETER,
            },
        );
    }

    let session_raw = backend.open_process(TARGET_SESSION_ACCESS, false, pid);
    if is_valid_os_handle(session_raw) {
        let guard = OwnedSnapshotHandle {
            handle: session_raw,
            backend,
        };
        let mut is_wow64: BOOL = 0;
        // SAFETY: `guard.as_raw()` is an open process handle acquired from `backend`.
        let ok = unsafe { backend.is_wow64_process(guard.as_raw(), &mut is_wow64) };
        let arch = if ok == 0 {
            ProcessArchitecture::Unknown
        } else if is_wow64 == 0 {
            ProcessArchitecture::X64
        } else {
            ProcessArchitecture::Wow64
        };
        return (arch, ProcessAccessHint::Ok);
    }

    let err = backend.get_last_error();
    let access = if err == ERROR_ACCESS_DENIED {
        ProcessAccessHint::Denied { win32_error: err }
    } else {
        ProcessAccessHint::Error { win32_error: err }
    };
    if err == ERROR_INVALID_PARAMETER {
        return (ProcessArchitecture::Unknown, access);
    }

    let query_raw = backend.open_process(TARGET_QUERY_ACCESS, false, pid);
    if is_valid_os_handle(query_raw) {
        let guard = OwnedSnapshotHandle {
            handle: query_raw,
            backend,
        };
        let mut is_wow64: BOOL = 0;
        // SAFETY: `guard.as_raw()` is an open process handle acquired from `backend`.
        let ok = unsafe { backend.is_wow64_process(guard.as_raw(), &mut is_wow64) };
        let arch = if ok == 0 {
            ProcessArchitecture::Unknown
        } else if is_wow64 == 0 {
            ProcessArchitecture::X64
        } else {
            ProcessArchitecture::Wow64
        };
        return (arch, access);
    }

    (ProcessArchitecture::Unknown, access)
}

/// Enumerates running processes via Toolhelp (`TH32CS_SNAPPROCESS`), optionally filtering by
/// case-insensitive name substring or exact decimal PID, and probes architecture (`x64`/`wow64`/
/// `unknown`) and session-access hints (`ok`/`denied`/`error`) using the active backend.
///
/// When `include_wow64` is `false`, confirmed 32-bit WOW64 processes are excluded so the output
/// focuses on native x64 attach candidates (while still retaining processes whose architecture
/// could not be queried due to `ERROR_ACCESS_DENIED` so pickers can surface denied hints).
pub fn enumerate_inspected_processes(
    filter: Option<&str>,
    include_wow64: bool,
) -> Result<Vec<InspectedProcess>, ProcessError> {
    let backend = acquire_backend();
    #[cfg(not(test))]
    {
        enumerate_inspected_processes_with(&backend, filter, include_wow64)
    }
    #[cfg(test)]
    {
        enumerate_inspected_processes_with(backend.as_ref(), filter, include_wow64)
    }
}

/// Enumerates and inspects running processes against an explicit [`ProcessBackend`].
pub fn enumerate_inspected_processes_with<B: ProcessBackend + ?Sized>(
    backend: &B,
    filter: Option<&str>,
    include_wow64: bool,
) -> Result<Vec<InspectedProcess>, ProcessError> {
    let entries = enumerate_processes_with(backend)?;
    let filter_lc = filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let mut results = Vec::new();
    for entry in entries {
        if entry.pid == 0 {
            continue;
        }
        if let Some(ref pat) = filter_lc {
            let name_match = entry.name.to_ascii_lowercase().contains(pat);
            let pid_match = entry.pid.to_string() == *pat;
            if !name_match && !pid_match {
                continue;
            }
        }

        let (arch, access) = inspect_process_access_and_arch_with(backend, entry.pid);
        if matches!(
            access,
            ProcessAccessHint::Error {
                win32_error: ERROR_INVALID_PARAMETER,
            }
        ) {
            // Process exited between snapshot capture and handle probe.
            continue;
        }
        if !include_wow64 && arch == ProcessArchitecture::Wow64 {
            continue;
        }

        results.push(InspectedProcess {
            pid: entry.pid,
            parent_pid: entry.parent_pid,
            name: entry.name,
            arch,
            access,
        });
    }

    results.sort_by_key(|p| p.pid);
    Ok(results)
}

/// Resolves a unique running process PID by case-insensitive executable name (accepting either
/// `"foo.exe"` or `"foo"` when no dot is present) using the active backend.
pub fn find_pid_by_name(name: &str) -> Result<u32, ProcessError> {
    let backend = acquire_backend();
    #[cfg(not(test))]
    {
        find_pid_by_name_with(&backend, name)
    }
    #[cfg(test)]
    {
        find_pid_by_name_with(backend.as_ref(), name)
    }
}

/// Resolves a unique running process PID by case-insensitive executable name against an explicit
/// [`ProcessBackend`].
pub fn find_pid_by_name_with<B: ProcessBackend + ?Sized>(
    backend: &B,
    name: &str,
) -> Result<u32, ProcessError> {
    if name.is_empty() || name.contains('\0') {
        return Err(ProcessError::ProcessNotFoundByName {
            name: name.to_owned(),
        });
    }

    let processes = enumerate_processes_with(backend)?;
    let mut matches: Vec<u32> = processes
        .iter()
        .filter(|p| p.pid != 0 && p.name.eq_ignore_ascii_case(name))
        .map(|p| p.pid)
        .collect();

    if matches.is_empty() && !name.contains('.') {
        let with_exe = format!("{name}.exe");
        matches = processes
            .iter()
            .filter(|p| p.pid != 0 && p.name.eq_ignore_ascii_case(&with_exe))
            .map(|p| p.pid)
            .collect();
    }

    match matches.len() {
        0 => Err(ProcessError::ProcessNotFoundByName {
            name: name.to_owned(),
        }),
        1 => Ok(matches[0]),
        _ => {
            matches.sort_unstable();
            matches.dedup();
            if matches.len() == 1 {
                Ok(matches[0])
            } else {
                Err(ProcessError::AmbiguousProcessName {
                    name: name.to_owned(),
                    pids: matches,
                })
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod test_backend {
    use core::cell::RefCell;
    use std::rc::Rc;

    #[cfg(not(miri))]
    use super::NativeProcessBackend;
    use super::ProcessBackend;

    pub(super) const ABSENT_BACKEND_PANIC: &str =
        "nt::process test backend is not installed; select an explicit mock scope";

    pub(crate) type BackendHandle = Rc<dyn ProcessBackend>;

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

    pub(super) fn active_backend() -> BackendHandle {
        ACTIVE_BACKEND.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(Rc::clone)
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
    pub(crate) fn with_mock<B: ProcessBackend + 'static, R>(
        backend: B,
        f: impl FnOnce() -> R,
    ) -> R {
        with_backend(Rc::new(backend), f)
    }

    #[cfg(not(miri))]
    #[allow(dead_code)]
    pub(crate) fn with_native_backend<R>(f: impl FnOnce() -> R) -> R {
        with_backend(Rc::new(NativeProcessBackend), f)
    }
}

#[cfg(test)]
mod tests {
    use core::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_BAD_LENGTH, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES,
        FILETIME, HANDLE, INVALID_HANDLE_VALUE, STILL_ACTIVE, WAIT_FAILED, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    use windows_sys::core::BOOL;

    use super::test_backend::{ABSENT_BACKEND_PANIC, with_backend, with_mock};
    use super::{
        DEFAULT_MODULE_SNAPSHOT_FLAGS, InspectedProcess, MAX_SNAPSHOT_ATTEMPTS, OwnedProcessHandle,
        ProcessAccessHint, ProcessArchitecture, ProcessBackend, ProcessEntry, ProcessError,
        ProcessModule, TARGET_QUERY_ACCESS, TARGET_SESSION_ACCESS, current_pid,
        enumerate_inspected_processes, enumerate_modules, enumerate_processes, find_module,
        find_pid_by_name,
    };

    const FAKE_PROC_HANDLE: HANDLE = core::ptr::without_provenance_mut(0x1004);
    const FAKE_SNAP_HANDLE: HANDLE = core::ptr::without_provenance_mut(0x2008);

    #[derive(Default)]
    struct MockProcessState {
        last_error: u32,
        current_pid: u32,
        open_calls: Vec<(u32, bool, u32)>,
        open_results: VecDeque<(HANDLE, u32)>,
        closed_handles: Vec<usize>,
        exit_code_results: VecDeque<(BOOL, u32, u32)>,
        wait_results: VecDeque<(u32, u32)>,
        times_result: Option<(BOOL, FILETIME, u32)>,
        wow64_results: VecDeque<(BOOL, BOOL, u32)>,
        snapshot_calls: Vec<(u32, u32)>,
        snapshot_results: VecDeque<(HANDLE, u32)>,
        modules: VecDeque<Result<MockModuleRow, u32>>,
        processes: VecDeque<Result<MockProcessRow, u32>>,
        first_called: usize,
        next_called: usize,
    }

    #[derive(Clone)]
    struct MockProcessRow {
        pid: u32,
        parent_pid: u32,
        name: String,
    }

    #[derive(Clone)]
    struct MockModuleRow {
        base: u64,
        size: u32,
        name: String,
        path: String,
        omit_nul: bool,
    }

    #[derive(Clone, Default)]
    struct MockProcessBackend {
        state: Rc<RefCell<MockProcessState>>,
    }

    impl MockProcessBackend {
        fn new() -> Self {
            Self::default()
        }

        fn fill_wide(dst: &mut [u16], s: &str, omit_nul: bool) {
            dst.fill(if omit_nul { b'X' as u16 } else { 0 });
            for (i, unit) in s.encode_utf16().take(dst.len()).enumerate() {
                dst[i] = unit;
            }
            if !omit_nul {
                let len = s.encode_utf16().count().min(dst.len().saturating_sub(1));
                dst[len] = 0;
            }
        }
    }

    impl ProcessBackend for MockProcessBackend {
        fn open_process(&self, desired_access: u32, inherit_handle: bool, pid: u32) -> HANDLE {
            let mut st = self.state.borrow_mut();
            st.open_calls.push((desired_access, inherit_handle, pid));
            let (handle, err) = st
                .open_results
                .pop_front()
                .unwrap_or((core::ptr::null_mut(), ERROR_ACCESS_DENIED));
            st.last_error = err;
            handle
        }

        unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
            self.state.borrow_mut().closed_handles.push(handle.addr());
            1
        }

        unsafe fn get_exit_code_process(&self, _handle: HANDLE, exit_code: &mut u32) -> BOOL {
            let mut st = self.state.borrow_mut();
            let (ok, code, err) = st
                .exit_code_results
                .pop_front()
                .expect("unexpected get_exit_code_process");
            *exit_code = code;
            st.last_error = err;
            ok
        }

        unsafe fn wait_for_single_object(&self, _handle: HANDLE, timeout_ms: u32) -> u32 {
            assert_eq!(timeout_ms, 0);
            let mut st = self.state.borrow_mut();
            let (res, err) = st
                .wait_results
                .pop_front()
                .expect("unexpected wait_for_single_object");
            st.last_error = err;
            res
        }

        unsafe fn get_process_times(
            &self,
            _handle: HANDLE,
            creation: &mut FILETIME,
            exit: &mut FILETIME,
            kernel: &mut FILETIME,
            user: &mut FILETIME,
        ) -> BOOL {
            let mut st = self.state.borrow_mut();
            let (ok, ft, err) = st.times_result.expect("unexpected get_process_times");
            *creation = ft;
            *exit = FILETIME::default();
            *kernel = FILETIME::default();
            *user = FILETIME::default();
            st.last_error = err;
            ok
        }

        unsafe fn is_wow64_process(&self, _handle: HANDLE, is_wow64: &mut BOOL) -> BOOL {
            let mut st = self.state.borrow_mut();
            let (ok, wow, err) = st
                .wow64_results
                .pop_front()
                .expect("unexpected is_wow64_process");
            *is_wow64 = wow;
            st.last_error = err;
            ok
        }

        fn get_current_process_id(&self) -> u32 {
            self.state.borrow().current_pid
        }

        fn create_toolhelp32_snapshot(&self, flags: u32, pid: u32) -> HANDLE {
            let mut st = self.state.borrow_mut();
            st.snapshot_calls.push((flags, pid));
            let (handle, err) = st
                .snapshot_results
                .pop_front()
                .unwrap_or((INVALID_HANDLE_VALUE, ERROR_INVALID_PARAMETER));
            st.last_error = err;
            handle
        }

        unsafe fn module32_first_w(&self, _snapshot: HANDLE, entry: &mut MODULEENTRY32W) -> BOOL {
            assert_eq!(entry.dwSize as usize, core::mem::size_of::<MODULEENTRY32W>());
            let mut st = self.state.borrow_mut();
            st.first_called += 1;
            match st.modules.pop_front() {
                Some(Ok(row)) => {
                    entry.modBaseAddr = core::ptr::without_provenance_mut(row.base as usize);
                    entry.modBaseSize = row.size;
                    Self::fill_wide(&mut entry.szModule, &row.name, row.omit_nul);
                    Self::fill_wide(&mut entry.szExePath, &row.path, row.omit_nul);
                    st.last_error = 0;
                    1
                }
                Some(Err(err)) => {
                    st.last_error = err;
                    0
                }
                None => {
                    st.last_error = ERROR_NO_MORE_FILES;
                    0
                }
            }
        }

        unsafe fn module32_next_w(&self, _snapshot: HANDLE, entry: &mut MODULEENTRY32W) -> BOOL {
            assert_eq!(entry.dwSize as usize, core::mem::size_of::<MODULEENTRY32W>());
            let mut st = self.state.borrow_mut();
            st.next_called += 1;
            match st.modules.pop_front() {
                Some(Ok(row)) => {
                    entry.modBaseAddr = core::ptr::without_provenance_mut(row.base as usize);
                    entry.modBaseSize = row.size;
                    Self::fill_wide(&mut entry.szModule, &row.name, row.omit_nul);
                    Self::fill_wide(&mut entry.szExePath, &row.path, row.omit_nul);
                    st.last_error = 0;
                    1
                }
                Some(Err(err)) => {
                    st.last_error = err;
                    0
                }
                None => {
                    st.last_error = ERROR_NO_MORE_FILES;
                    0
                }
            }
        }

        unsafe fn process32_first_w(&self, _snapshot: HANDLE, entry: &mut PROCESSENTRY32W) -> BOOL {
            assert_eq!(
                entry.dwSize as usize,
                core::mem::size_of::<PROCESSENTRY32W>()
            );
            let mut st = self.state.borrow_mut();
            match st.processes.pop_front() {
                Some(Ok(row)) => {
                    entry.th32ProcessID = row.pid;
                    entry.th32ParentProcessID = row.parent_pid;
                    Self::fill_wide(&mut entry.szExeFile, &row.name, false);
                    st.last_error = 0;
                    1
                }
                Some(Err(err)) => {
                    st.last_error = err;
                    0
                }
                None => {
                    st.last_error = ERROR_NO_MORE_FILES;
                    0
                }
            }
        }

        unsafe fn process32_next_w(&self, _snapshot: HANDLE, entry: &mut PROCESSENTRY32W) -> BOOL {
            assert_eq!(
                entry.dwSize as usize,
                core::mem::size_of::<PROCESSENTRY32W>()
            );
            let mut st = self.state.borrow_mut();
            match st.processes.pop_front() {
                Some(Ok(row)) => {
                    entry.th32ProcessID = row.pid;
                    entry.th32ParentProcessID = row.parent_pid;
                    Self::fill_wide(&mut entry.szExeFile, &row.name, false);
                    st.last_error = 0;
                    1
                }
                Some(Err(err)) => {
                    st.last_error = err;
                    0
                }
                None => {
                    st.last_error = ERROR_NO_MORE_FILES;
                    0
                }
            }
        }

        fn get_last_error(&self) -> u32 {
            self.state.borrow().last_error
        }
    }

    #[test]
    fn handle_open_failure_invalid_pid_and_drop_closes_once() {
        let mock = MockProcessBackend::new();
        {
            let mut st = mock.state.borrow_mut();
            st.current_pid = 4242;
            st.open_results
                .push_back((core::ptr::null_mut(), ERROR_ACCESS_DENIED));
            st.open_results
                .push_back((INVALID_HANDLE_VALUE, ERROR_INVALID_PARAMETER));
            st.open_results.push_back((FAKE_PROC_HANDLE, 0));
        }

        with_backend(Rc::new(mock.clone()), || {
            assert_eq!(current_pid(), 4242);

            // PID 0 is rejected before calling OpenProcess.
            assert_eq!(
                OwnedProcessHandle::open_session(0).unwrap_err(),
                ProcessError::InvalidPid(0)
            );
            assert!(mock.state.borrow().open_calls.is_empty());

            // OpenProcess returning null fails without closing any handle.
            assert_eq!(
                OwnedProcessHandle::open_session(1234).unwrap_err(),
                ProcessError::OpenFailed {
                    pid: 1234,
                    access: TARGET_SESSION_ACCESS,
                    win32_error: ERROR_ACCESS_DENIED,
                }
            );

            // Malformed INVALID_HANDLE_VALUE return is rejected without closing.
            assert_eq!(
                OwnedProcessHandle::open_query(5678).unwrap_err(),
                ProcessError::OpenFailed {
                    pid: 5678,
                    access: TARGET_QUERY_ACCESS,
                    win32_error: ERROR_INVALID_PARAMETER,
                }
            );
            assert!(mock.state.borrow().closed_handles.is_empty());

            // Successful open transfers ownership and closes exactly once on Drop.
            let handle = OwnedProcessHandle::open_session(9999).expect("valid open");
            assert_eq!(handle.pid(), 9999);
            assert_eq!(handle.as_raw(), FAKE_PROC_HANDLE);
            assert!(mock.state.borrow().closed_handles.is_empty());
            drop(handle);
            assert_eq!(mock.state.borrow().closed_handles, vec![FAKE_PROC_HANDLE.addr()]);
        });

        assert_eq!(
            mock.state.borrow().open_calls,
            vec![
                (TARGET_SESSION_ACCESS, false, 1234),
                (TARGET_QUERY_ACCESS, false, 5678),
                (TARGET_SESSION_ACCESS, false, 9999),
            ]
        );
    }

    #[test]
    fn liveness_distinguishes_alive_exited_still_active_collision_and_errors() {
        let mock = MockProcessBackend::new();
        {
            let mut st = mock.state.borrow_mut();
            st.open_results.push_back((FAKE_PROC_HANDLE, 0));
            // 1. Alive: GetExitCodeProcess == STILL_ACTIVE + WaitForSingleObject == WAIT_TIMEOUT.
            st.exit_code_results.push_back((1, STILL_ACTIVE as u32, 0));
            st.wait_results.push_back((WAIT_TIMEOUT, 0));
            // 2. Exited normally with code 0.
            st.exit_code_results.push_back((1, 0, 0));
            // 3. Exited with code 259 (STILL_ACTIVE collision!): WaitForSingleObject == WAIT_OBJECT_0.
            st.exit_code_results.push_back((1, STILL_ACTIVE as u32, 0));
            st.wait_results.push_back((WAIT_OBJECT_0, 0));
            // 4. Handle without SYNCHRONIZE: WAIT_FAILED + ERROR_ACCESS_DENIED falls back to alive.
            st.exit_code_results.push_back((1, STILL_ACTIVE as u32, 0));
            st.wait_results
                .push_back((WAIT_FAILED, ERROR_ACCESS_DENIED));
            // 5. GetExitCodeProcess failure propagates Win32 error.
            st.exit_code_results.push_back((0, 0, ERROR_ACCESS_DENIED));
        }

        with_backend(Rc::new(mock.clone()), || {
            let proc = OwnedProcessHandle::open_session(1000).expect("open");

            assert_eq!(proc.is_alive(), Ok(true));
            assert_eq!(proc.exit_code(), Ok(Some(0)));
            assert_eq!(proc.is_alive(), Ok(false));
            assert_eq!(proc.is_alive(), Ok(true));
            assert_eq!(
                proc.is_alive(),
                Err(ProcessError::QueryExitCodeFailed {
                    win32_error: ERROR_ACCESS_DENIED,
                })
            );
        });

        assert_eq!(
            mock.state.borrow().closed_handles,
            vec![FAKE_PROC_HANDLE.addr()]
        );
    }

    #[test]
    fn creation_time_and_64bit_checks() {
        let mock = MockProcessBackend::new();
        {
            let mut st = mock.state.borrow_mut();
            st.open_results.push_back((FAKE_PROC_HANDLE, 0));
            st.times_result = Some((
                1,
                FILETIME {
                    dwLowDateTime: 0x89AB_CDEF,
                    dwHighDateTime: 0x01DB_1234,
                },
                0,
            ));
            // Native 64-bit: IsWow64Process writes FALSE (0).
            st.wow64_results.push_back((1, 0, 0));
            // 32-bit WOW64: IsWow64Process writes TRUE (1).
            st.wow64_results.push_back((1, 1, 0));
            // Error path.
            st.wow64_results.push_back((0, 0, ERROR_ACCESS_DENIED));
        }

        with_backend(Rc::new(mock.clone()), || {
            let proc = OwnedProcessHandle::open_query(2000).expect("open");

            assert_eq!(proc.creation_time(), Ok(0x01DB_1234_89AB_CDEF));
            assert_eq!(proc.is_64bit(), Ok(true));
            assert_eq!(proc.is_64bit(), Ok(false));
            assert_eq!(
                proc.is_64bit(),
                Err(ProcessError::QueryWow64Failed {
                    win32_error: ERROR_ACCESS_DENIED,
                })
            );

            mock.state.borrow_mut().times_result =
                Some((0, FILETIME::default(), ERROR_ACCESS_DENIED));
            assert_eq!(
                proc.creation_time(),
                Err(ProcessError::QueryTimesFailed {
                    win32_error: ERROR_ACCESS_DENIED,
                })
            );
        });
    }

    #[test]
    fn module_enumeration_retries_on_error_bad_length_and_bounds_retries() {
        // Part A: 3 ERROR_BAD_LENGTH retries followed by success on attempt 4.
        let mock = MockProcessBackend::new();
        {
            let mut st = mock.state.borrow_mut();
            for _ in 0..3 {
                st.snapshot_results
                    .push_back((INVALID_HANDLE_VALUE, ERROR_BAD_LENGTH));
            }
            st.snapshot_results.push_back((FAKE_SNAP_HANDLE, 0));
            st.modules.push_back(Ok(MockModuleRow {
                base: 0x0000_7FF6_1000_0000,
                size: 0x0005_4000,
                name: "target.exe".to_owned(),
                path: "C:\\Games\\target.exe".to_owned(),
                omit_nul: false,
            }));
            st.modules.push_back(Ok(MockModuleRow {
                base: 0x0000_7FFE_8000_0000,
                size: 0x001F_0000,
                name: "KERNEL32.DLL".to_owned(),
                path: "C:\\Windows\\System32\\KERNEL32.DLL".to_owned(),
                omit_nul: false,
            }));
        }

        with_backend(Rc::new(mock.clone()), || {
            assert_eq!(enumerate_modules(0).unwrap_err(), ProcessError::InvalidPid(0));

            let mods = enumerate_modules(4444).expect("should succeed after 3 retries");
            assert_eq!(
                mods,
                vec![
                    ProcessModule {
                        base: 0x0000_7FF6_1000_0000,
                        size: 0x0005_4000,
                        name: "target.exe".to_owned(),
                        path: "C:\\Games\\target.exe".to_owned(),
                    },
                    ProcessModule {
                        base: 0x0000_7FFE_8000_0000,
                        size: 0x001F_0000,
                        name: "KERNEL32.DLL".to_owned(),
                        path: "C:\\Windows\\System32\\KERNEL32.DLL".to_owned(),
                    },
                ]
            );
            assert_eq!(
                find_module(&mods, "kernel32.dll").map(|m| m.base),
                Some(0x0000_7FFE_8000_0000)
            );
            assert!(find_module(&mods, "missing.dll").is_none());
        });

        {
            let st = mock.state.borrow();
            assert_eq!(st.snapshot_calls.len(), 4);
            assert!(
                st.snapshot_calls
                    .iter()
                    .all(|&(flags, pid)| flags == DEFAULT_MODULE_SNAPSHOT_FLAGS && pid == 4444)
            );
            assert_eq!(st.first_called, 1);
            assert_eq!(st.next_called, 2);
            assert_eq!(st.closed_handles, vec![FAKE_SNAP_HANDLE.addr()]);
        }

        // Part B: Exhausting MAX_SNAPSHOT_ATTEMPTS of ERROR_BAD_LENGTH stops deterministically.
        let exhausted = MockProcessBackend::new();
        {
            let mut st = exhausted.state.borrow_mut();
            for _ in 0..(MAX_SNAPSHOT_ATTEMPTS + 4) {
                st.snapshot_results
                    .push_back((INVALID_HANDLE_VALUE, ERROR_BAD_LENGTH));
            }
        }
        with_backend(Rc::new(exhausted.clone()), || {
            assert_eq!(
                enumerate_modules(5555).unwrap_err(),
                ProcessError::SnapshotRetryExhausted {
                    pid: 5555,
                    attempts: MAX_SNAPSHOT_ATTEMPTS,
                }
            );
        });
        assert_eq!(
            exhausted.state.borrow().snapshot_calls.len(),
            MAX_SNAPSHOT_ATTEMPTS
        );
        assert!(exhausted.state.borrow().closed_handles.is_empty());

        // Part C: Non-retryable snapshot failure stops immediately on attempt 1.
        let non_retry = MockProcessBackend::new();
        non_retry
            .state
            .borrow_mut()
            .snapshot_results
            .push_back((INVALID_HANDLE_VALUE, ERROR_ACCESS_DENIED));
        with_backend(Rc::new(non_retry.clone()), || {
            assert_eq!(
                enumerate_modules(6666).unwrap_err(),
                ProcessError::SnapshotFailed {
                    pid: 6666,
                    win32_error: ERROR_ACCESS_DENIED,
                }
            );
        });
        assert_eq!(non_retry.state.borrow().snapshot_calls.len(), 1);

        // Part D: Mid-enumeration failure closes snapshot handle and returns error.
        let mid_fail = MockProcessBackend::new();
        {
            let mut st = mid_fail.state.borrow_mut();
            st.snapshot_results.push_back((FAKE_SNAP_HANDLE, 0));
            st.modules.push_back(Ok(MockModuleRow {
                base: 0x1000,
                size: 0x2000,
                name: "one.dll".to_owned(),
                path: "C:\\one.dll".to_owned(),
                omit_nul: false,
            }));
            st.modules.push_back(Err(ERROR_ACCESS_DENIED));
        }
        with_backend(Rc::new(mid_fail.clone()), || {
            assert_eq!(
                enumerate_modules(7777).unwrap_err(),
                ProcessError::ModuleEnumerationFailed {
                    pid: 7777,
                    win32_error: ERROR_ACCESS_DENIED,
                }
            );
        });
        assert_eq!(
            mid_fail.state.borrow().closed_handles,
            vec![FAKE_SNAP_HANDLE.addr()]
        );

        // Part E: Empty snapshot (ERROR_NO_MORE_FILES on Module32FirstW) returns Ok(empty) and closes.
        let empty = MockProcessBackend::new();
        empty
            .state
            .borrow_mut()
            .snapshot_results
            .push_back((FAKE_SNAP_HANDLE, 0));
        with_backend(Rc::new(empty.clone()), || {
            assert_eq!(enumerate_modules(8888), Ok(Vec::new()));
        });
        assert_eq!(
            empty.state.borrow().closed_handles,
            vec![FAKE_SNAP_HANDLE.addr()]
        );
    }

    #[test]
    fn tls_scope_fails_closed_when_absent_and_restores_on_unwind() {
        let absent = catch_unwind(|| {
            let _ = OwnedProcessHandle::open_session(1234);
        });
        let msg = absent.expect_err("must panic without active mock backend");
        let text = msg
            .downcast_ref::<&'static str>()
            .copied()
            .or_else(|| msg.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("");
        assert!(text.contains(ABSENT_BACKEND_PANIC), "got: {text}");

        // Panic unwind inside mock scope closes any owned handle and restores TLS cleanly.
        let closed = Rc::new(Cell::new(false));
        let mock = MockProcessBackend::new();
        mock.state
            .borrow_mut()
            .open_results
            .push_back((FAKE_PROC_HANDLE, 0));

        let unwound = catch_unwind(AssertUnwindSafe(|| {
            with_mock(mock.clone(), || {
                let _proc = OwnedProcessHandle::open_session(3333).expect("open");
                panic!("simulated unwind");
            });
        }));
        assert!(unwound.is_err());
        closed.set(mock.state.borrow().closed_handles == vec![FAKE_PROC_HANDLE.addr()]);
        assert!(closed.get());

        // TLS is restored to absent after unwind.
        assert!(catch_unwind(|| {
            let _ = current_pid();
        })
        .is_err());
    }

    #[test]
    fn process_enumeration_and_name_resolution_handles_exact_exe_missing_and_ambiguous() {
        let seed_processes = |mock: &MockProcessBackend| {
            let mut st = mock.state.borrow_mut();
            st.snapshot_results.push_back((FAKE_SNAP_HANDLE, 0));
            st.processes.push_back(Ok(MockProcessRow {
                pid: 0,
                parent_pid: 0,
                name: "[System Process]".to_owned(),
            }));
            st.processes.push_back(Ok(MockProcessRow {
                pid: 4242,
                parent_pid: 1000,
                name: "TargetApp.exe".to_owned(),
            }));
            st.processes.push_back(Ok(MockProcessRow {
                pid: 900,
                parent_pid: 500,
                name: "svchost.exe".to_owned(),
            }));
            st.processes.push_back(Ok(MockProcessRow {
                pid: 700,
                parent_pid: 500,
                name: "SVCHOST.EXE".to_owned(),
            }));
        };

        let mock = MockProcessBackend::new();
        seed_processes(&mock);
        with_backend(Rc::new(mock.clone()), || {
            let entries = enumerate_processes().expect("enumerate processes");
            assert_eq!(
                entries,
                vec![
                    ProcessEntry {
                        pid: 0,
                        parent_pid: 0,
                        name: "[System Process]".to_owned(),
                    },
                    ProcessEntry {
                        pid: 4242,
                        parent_pid: 1000,
                        name: "TargetApp.exe".to_owned(),
                    },
                    ProcessEntry {
                        pid: 900,
                        parent_pid: 500,
                        name: "svchost.exe".to_owned(),
                    },
                    ProcessEntry {
                        pid: 700,
                        parent_pid: 500,
                        name: "SVCHOST.EXE".to_owned(),
                    },
                ]
            );
        });
        assert_eq!(
            mock.state.borrow().snapshot_calls,
            vec![(TH32CS_SNAPPROCESS, 0)]
        );
        assert_eq!(
            mock.state.borrow().closed_handles,
            vec![FAKE_SNAP_HANDLE.addr()]
        );

        // Exact case-insensitive match, `.exe` suffix fallback, ambiguous match, missing & empty.
        let mock2 = MockProcessBackend::new();
        with_backend(Rc::new(mock2.clone()), || {
            seed_processes(&mock2);
            assert_eq!(find_pid_by_name("targetapp.exe"), Ok(4242));

            seed_processes(&mock2);
            assert_eq!(find_pid_by_name("TARGETAPP"), Ok(4242));

            seed_processes(&mock2);
            assert_eq!(
                find_pid_by_name("svchost.exe"),
                Err(ProcessError::AmbiguousProcessName {
                    name: "svchost.exe".to_owned(),
                    pids: vec![700, 900],
                })
            );

            seed_processes(&mock2);
            assert_eq!(
                find_pid_by_name("missing.exe"),
                Err(ProcessError::ProcessNotFoundByName {
                    name: "missing.exe".to_owned(),
                })
            );

            assert_eq!(
                find_pid_by_name(""),
                Err(ProcessError::ProcessNotFoundByName {
                    name: String::new(),
                })
            );
        });
    }

    #[test]
    fn from_raw_validates_pid_and_handle_and_closes_without_open_process() {
        let mock = MockProcessBackend::new();
        with_backend(Rc::new(mock.clone()), || {
            // SAFETY: Testing pre-wrap validation guards on mock backend.
            unsafe {
                assert_eq!(
                    OwnedProcessHandle::from_raw(0, FAKE_PROC_HANDLE).unwrap_err(),
                    ProcessError::InvalidPid(0)
                );
                assert_eq!(
                    OwnedProcessHandle::from_raw(1234, core::ptr::null_mut()).unwrap_err(),
                    ProcessError::OpenFailed {
                        pid: 1234,
                        access: 0,
                        win32_error: windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE,
                    }
                );
                assert_eq!(
                    OwnedProcessHandle::from_raw(1234, INVALID_HANDLE_VALUE).unwrap_err(),
                    ProcessError::OpenFailed {
                        pid: 1234,
                        access: 0,
                        win32_error: windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE,
                    }
                );

                let owned = OwnedProcessHandle::from_raw(4242, FAKE_PROC_HANDLE).expect("from_raw");
                assert_eq!(owned.pid(), 4242);
                assert_eq!(owned.as_raw(), FAKE_PROC_HANDLE);
                drop(owned);
            }
        });

        assert!(mock.state.borrow().open_calls.is_empty());
        assert_eq!(
            mock.state.borrow().closed_handles,
            vec![FAKE_PROC_HANDLE.addr()]
        );
    }

    #[test]
    fn enumerate_inspected_processes_filters_wow64_and_reports_access_hints() {
        let seed_snapshot = |mock: &MockProcessBackend| {
            let mut st = mock.state.borrow_mut();
            st.snapshot_results.push_back((FAKE_SNAP_HANDLE, 0));
            st.processes.push_back(Ok(MockProcessRow {
                pid: 0,
                parent_pid: 0,
                name: "[System Process]".to_owned(),
            }));
            st.processes.push_back(Ok(MockProcessRow {
                pid: 5000,
                parent_pid: 4,
                name: "ProtectedX64.exe".to_owned(),
            }));
            st.processes.push_back(Ok(MockProcessRow {
                pid: 3000,
                parent_pid: 1000,
                name: "OldGame32.exe".to_owned(),
            }));
            st.processes.push_back(Ok(MockProcessRow {
                pid: 2000,
                parent_pid: 1000,
                name: "TargetApp.exe".to_owned(),
            }));
            st.processes.push_back(Ok(MockProcessRow {
                pid: 6000,
                parent_pid: 4,
                name: "OpaquePpl.exe".to_owned(),
            }));
            st.processes.push_back(Ok(MockProcessRow {
                pid: 7000,
                parent_pid: 1000,
                name: "Vanished.exe".to_owned(),
            }));
        };

        // 1. Default (`include_wow64 = false`) excludes PID 0, confirmed WOW64, and vanished PIDs,
        //    retains native x64 (ok & denied) and unknown-arch access-denied entries, sorted by PID.
        let mock = MockProcessBackend::new();
        seed_snapshot(&mock);
        {
            let mut st = mock.state.borrow_mut();
            // PID 5000: session denied (5), query ok -> IsWow64Process = FALSE (x64)
            st.open_results
                .push_back((core::ptr::null_mut(), ERROR_ACCESS_DENIED));
            st.open_results
                .push_back((core::ptr::without_provenance_mut(0x5000), 0));
            st.wow64_results.push_back((1, 0, 0));
            // PID 3000: session ok -> IsWow64Process = TRUE (wow64, excluded by default)
            st.open_results
                .push_back((core::ptr::without_provenance_mut(0x3000), 0));
            st.wow64_results.push_back((1, 1, 0));
            // PID 2000: session ok -> IsWow64Process = FALSE (x64)
            st.open_results
                .push_back((core::ptr::without_provenance_mut(0x2000), 0));
            st.wow64_results.push_back((1, 0, 0));
            // PID 6000: session denied (5), query denied (5) -> arch=Unknown, access=Denied
            st.open_results
                .push_back((core::ptr::null_mut(), ERROR_ACCESS_DENIED));
            st.open_results
                .push_back((core::ptr::null_mut(), ERROR_ACCESS_DENIED));
            // PID 7000: session ERROR_INVALID_PARAMETER (87) -> skipped as vanished
            st.open_results
                .push_back((core::ptr::null_mut(), ERROR_INVALID_PARAMETER));
        }

        with_backend(Rc::new(mock.clone()), || {
            let procs = enumerate_inspected_processes(None, false).expect("inspect procs");
            assert_eq!(
                procs,
                vec![
                    InspectedProcess {
                        pid: 2000,
                        parent_pid: 1000,
                        name: "TargetApp.exe".to_owned(),
                        arch: ProcessArchitecture::X64,
                        access: ProcessAccessHint::Ok,
                    },
                    InspectedProcess {
                        pid: 5000,
                        parent_pid: 4,
                        name: "ProtectedX64.exe".to_owned(),
                        arch: ProcessArchitecture::X64,
                        access: ProcessAccessHint::Denied {
                            win32_error: ERROR_ACCESS_DENIED,
                        },
                    },
                    InspectedProcess {
                        pid: 6000,
                        parent_pid: 4,
                        name: "OpaquePpl.exe".to_owned(),
                        arch: ProcessArchitecture::Unknown,
                        access: ProcessAccessHint::Denied {
                            win32_error: ERROR_ACCESS_DENIED,
                        },
                    },
                ]
            );
        });
        // Every opened handle (snapshot + 3 valid process handles) was closed deterministically.
        assert_eq!(
            mock.state.borrow().closed_handles,
            vec![FAKE_SNAP_HANDLE.addr(), 0x5000, 0x3000, 0x2000]
        );

        // 2. Substring filter runs before probing and `include_wow64 = true` includes WOW64 rows.
        let mock2 = MockProcessBackend::new();
        seed_snapshot(&mock2);
        {
            let mut st = mock2.state.borrow_mut();
            st.open_results
                .push_back((core::ptr::without_provenance_mut(0x3004), 0));
            st.wow64_results.push_back((1, 1, 0));
        }
        with_backend(Rc::new(mock2.clone()), || {
            let procs = enumerate_inspected_processes(Some("oldgame"), true).expect("filter");
            assert_eq!(
                procs,
                vec![InspectedProcess {
                    pid: 3000,
                    parent_pid: 1000,
                    name: "OldGame32.exe".to_owned(),
                    arch: ProcessArchitecture::Wow64,
                    access: ProcessAccessHint::Ok,
                }]
            );
        });
        assert_eq!(
            mock2.state.borrow().open_calls,
            vec![(TARGET_SESSION_ACCESS, false, 3000)]
        );
        assert_eq!(
            mock2.state.borrow().closed_handles,
            vec![FAKE_SNAP_HANDLE.addr(), 0x3004]
        );

        // 3. Exact PID filter matches numeric PIDs.
        let mock3 = MockProcessBackend::new();
        seed_snapshot(&mock3);
        {
            let mut st = mock3.state.borrow_mut();
            st.open_results
                .push_back((core::ptr::without_provenance_mut(0x2004), 0));
            st.wow64_results.push_back((1, 0, 0));
        }
        with_backend(Rc::new(mock3.clone()), || {
            let procs = enumerate_inspected_processes(Some("2000"), false).expect("pid filter");
            assert_eq!(procs.len(), 1);
            assert_eq!(procs[0].pid, 2000);
            assert_eq!(procs[0].name, "TargetApp.exe");
        });
    }
}
