//! Target-process launch helper with optional suspended startup and kill-on-close job objects.
//!
//! Provides an injectable [`LaunchBackend`] trait with a zero-overhead native Win32 implementation
//! ([`NativeLaunchBackend`]) and a thread-local test mock seam matching `nt/sync.rs`.
//!
//! # Job Assignment & Drop-Order Guarantees
//! - When [`LaunchSpec::kill_on_close_job`] is enabled, the anonymous job object is created and
//!   configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` before `CreateProcessW`, and the child
//!   is always created with `CREATE_SUSPENDED` internally so `AssignProcessToJobObject` completes
//!   before user code executes. If the caller did not request [`LaunchSpec::suspended`], the
//!   primary thread is resumed immediately after assignment.
//! - If any post-`CreateProcessW` step fails (creation-time query, job assignment, or internal
//!   resume), the newly created process is terminated before handles drop so no suspended child
//!   process is orphaned.
//! - [`LaunchedProcess`] declares fields in strict deterministic drop order:
//!   `primary_thread` -> `process` -> `job`.

use core::fmt;
use core::mem::{align_of, size_of};
use std::sync::Arc;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
#[cfg(any(not(test), not(miri)))]
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, GetLastError};
#[cfg(any(not(test), not(miri)))]
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
pub use windows_sys::Win32::System::Threading::{CREATE_NEW_CONSOLE, CREATE_SUSPENDED};
#[cfg(any(not(test), not(miri)))]
use windows_sys::Win32::System::Threading::{
    CreateProcessW, GetProcessTimes, PROCESS_INFORMATION, ResumeThread, STARTUPINFOW,
    TerminateProcess,
};
use windows_sys::core::BOOL;

use crate::nt::process::{OwnedProcessHandle, ProcessError};

// Compile-time x64 ABI and layout assertions.
const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(cfg!(target_endian = "little"));
    assert!(size_of::<HANDLE>() == 8);
    assert!(align_of::<HANDLE>() == 8);
    assert!(CREATE_SUSPENDED == 4);
};

#[cfg(any(not(test), not(miri)))]
const _: () = {
    assert!(size_of::<PROCESS_INFORMATION>() == 24);
    assert!(size_of::<STARTUPINFOW>() == 104);
    assert!(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() == 144);
    assert!(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE == 0x2000);
};

/// Parameters for launching a target process via [`launch_process`] / [`LaunchedProcess::launch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    /// Path to the executable image to start.
    pub executable: String,
    /// Command-line arguments passed after `argv[0]`.
    pub args: Vec<String>,
    /// Optional initial working directory.
    pub working_dir: Option<String>,
    /// Leave the primary thread suspended on return so the caller can perform setup before resume.
    pub suspended: bool,
    /// Create an anonymous job object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and assign the
    /// child process to it atomically prior to running user code.
    pub kill_on_close_job: bool,
    /// Optional extra `CreateProcessW` creation flags (e.g. [`CREATE_NEW_CONSOLE`]).
    pub extra_creation_flags: u32,
}

impl LaunchSpec {
    /// Creates a default launch specification for `executable` (unsuspended, no job object).
    pub fn new(executable: impl Into<String>) -> Self {
        Self {
            executable: executable.into(),
            args: Vec::new(),
            working_dir: None,
            suspended: false,
            kill_on_close_job: false,
            extra_creation_flags: 0,
        }
    }

    /// Appends command-line arguments to the launch specification.
    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the optional initial working directory.
    pub fn with_working_dir(mut self, dir: impl Into<String>) -> Self {
        self.working_dir = Some(dir.into());
        self
    }

    /// Controls whether the child process returns with its primary thread suspended.
    #[inline]
    pub const fn suspended(mut self, suspended: bool) -> Self {
        self.suspended = suspended;
        self
    }

    /// Controls whether the child process is assigned to a kill-on-close job object.
    #[inline]
    pub const fn with_kill_on_close_job(mut self, enabled: bool) -> Self {
        self.kill_on_close_job = enabled;
        self
    }

    /// Sets extra Win32 creation flags passed to `CreateProcessW`.
    #[inline]
    pub const fn with_extra_creation_flags(mut self, flags: u32) -> Self {
        self.extra_creation_flags = flags;
        self
    }
}

/// Raw process creation output returned by [`LaunchBackend::create_process`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreatedProcessInfo {
    pub process_handle: HANDLE,
    pub thread_handle: HANDLE,
    pub pid: u32,
    pub primary_tid: u32,
}

/// Errors produced by process launch, job assignment, resume, and termination operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchError {
    /// Executable path was empty.
    EmptyExecutablePath,
    /// Supplied path, argument, or working directory contained an interior NUL character.
    InteriorNul { field: &'static str },
    /// Provided raw handle was null or `INVALID_HANDLE_VALUE`.
    InvalidHandle,
    /// `CreateJobObjectW` failed or returned an invalid handle.
    CreateJobFailed { win32_error: u32 },
    /// `SetInformationJobObject(JobObjectExtendedLimitInformation)` failed.
    ConfigureJobFailed { win32_error: u32 },
    /// `CreateProcessW` failed or returned invalid process/thread metadata.
    CreateProcessFailed {
        executable: String,
        win32_error: u32,
    },
    /// `GetProcessTimes` failed while reading the newly launched process's creation time.
    QueryCreationTimeFailed { pid: u32, win32_error: u32 },
    /// `AssignProcessToJobObject` failed.
    AssignJobFailed { pid: u32, win32_error: u32 },
    /// `ResumeThread` returned `(DWORD)-1`.
    ResumeThreadFailed { tid: u32, win32_error: u32 },
    /// `TerminateProcess` failed.
    TerminateProcessFailed { pid: Option<u32>, win32_error: u32 },
    /// `TerminateJobObject` failed.
    TerminateJobFailed { win32_error: u32 },
    /// Requested handle was already transferred out of [`LaunchedProcess`] or absent.
    HandleUnavailable { kind: &'static str },
}

impl fmt::Display for LaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyExecutablePath => write!(f, "launch executable path cannot be empty"),
            Self::InteriorNul { field } => {
                write!(f, "launch parameter '{field}' contains an interior NUL")
            }
            Self::InvalidHandle => write!(f, "invalid Win32 handle"),
            Self::CreateJobFailed { win32_error } => {
                write!(f, "CreateJobObjectW failed: win32_error={win32_error}")
            }
            Self::ConfigureJobFailed { win32_error } => write!(
                f,
                "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed: win32_error={win32_error}"
            ),
            Self::CreateProcessFailed {
                executable,
                win32_error,
            } => write!(
                f,
                "CreateProcessW({executable:?}) failed: win32_error={win32_error}"
            ),
            Self::QueryCreationTimeFailed { pid, win32_error } => write!(
                f,
                "GetProcessTimes(pid={pid}) failed: win32_error={win32_error}"
            ),
            Self::AssignJobFailed { pid, win32_error } => write!(
                f,
                "AssignProcessToJobObject(pid={pid}) failed: win32_error={win32_error}"
            ),
            Self::ResumeThreadFailed { tid, win32_error } => {
                write!(f, "ResumeThread(tid={tid}) failed: win32_error={win32_error}")
            }
            Self::TerminateProcessFailed { pid, win32_error } => match pid {
                Some(p) => write!(f, "TerminateProcess(pid={p}) failed: win32_error={win32_error}"),
                None => write!(f, "TerminateProcess failed: win32_error={win32_error}"),
            },
            Self::TerminateJobFailed { win32_error } => {
                write!(f, "TerminateJobObject failed: win32_error={win32_error}")
            }
            Self::HandleUnavailable { kind } => {
                write!(f, "launched {kind} handle is unavailable or already transferred")
            }
        }
    }
}

impl std::error::Error for LaunchError {}

/// Injectable Win32 backend for process launch, job objects, thread resume, and termination.
///
/// Methods return `Ok(result)` on Win32 success or `Err(win32_error)` on failure.
pub trait LaunchBackend: Send + Sync {
    /// Creates a new process (`CreateProcessW`).
    fn create_process(
        &self,
        application_name: Option<&str>,
        command_line: &str,
        working_dir: Option<&str>,
        creation_flags: u32,
    ) -> Result<CreatedProcessInfo, u32>;

    /// Creates an anonymous Win32 job object (`CreateJobObjectW`).
    fn create_job_object(&self) -> Result<HANDLE, u32>;

    /// Configures `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` on `job` (`SetInformationJobObject`).
    ///
    /// # Safety
    /// `job` must be a valid job object handle acquired from this backend.
    unsafe fn set_job_kill_on_close(&self, job: HANDLE) -> Result<(), u32>;

    /// Assigns `process` to `job` (`AssignProcessToJobObject`).
    ///
    /// # Safety
    /// `job` and `process` must be valid handles acquired from this backend.
    unsafe fn assign_process_to_job(&self, job: HANDLE, process: HANDLE) -> Result<(), u32>;

    /// Queries the process creation time as a 64-bit `FILETIME` (`GetProcessTimes`).
    ///
    /// # Safety
    /// `process` must be a valid process handle acquired from this backend.
    unsafe fn get_process_creation_time(&self, process: HANDLE) -> Result<u64, u32>;

    /// Resumes a thread (`ResumeThread`), returning its previous suspend count.
    ///
    /// # Safety
    /// `thread` must be a valid thread handle with `THREAD_SUSPEND_RESUME`.
    unsafe fn resume_thread(&self, thread: HANDLE) -> Result<u32, u32>;

    /// Terminates a process (`TerminateProcess`).
    ///
    /// # Safety
    /// `process` must be a valid process handle with `PROCESS_TERMINATE`.
    unsafe fn terminate_process(&self, process: HANDLE, exit_code: u32) -> Result<(), u32>;

    /// Terminates all processes in a job object (`TerminateJobObject`).
    ///
    /// # Safety
    /// `job` must be a valid job handle with `JOB_OBJECT_TERMINATE`.
    unsafe fn terminate_job_object(&self, job: HANDLE, exit_code: u32) -> Result<(), u32>;

    /// Closes an owned OS handle (`CloseHandle`).
    ///
    /// # Safety
    /// `handle` must be an owned, closeable OS handle returned by this backend.
    unsafe fn close_handle(&self, handle: HANDLE) -> BOOL;
}

/// Zero-overhead native Win32 implementation of [`LaunchBackend`] backed by `kernel32.dll`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NativeLaunchBackend;

#[cfg(any(not(test), not(miri)))]
fn to_wide_nul(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

#[cfg(any(not(test), not(miri)))]
impl LaunchBackend for NativeLaunchBackend {
    fn create_process(
        &self,
        application_name: Option<&str>,
        command_line: &str,
        working_dir: Option<&str>,
        creation_flags: u32,
    ) -> Result<CreatedProcessInfo, u32> {
        let app_wide = application_name.map(to_wide_nul);
        let mut cmd_wide = to_wide_nul(command_line);
        let dir_wide = working_dir.map(to_wide_nul);

        let app_ptr = app_wide.as_ref().map_or(core::ptr::null(), |v| v.as_ptr());
        let dir_ptr = dir_wide.as_ref().map_or(core::ptr::null(), |v| v.as_ptr());

        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut proc_info = PROCESS_INFORMATION::default();

        // SAFETY: All wide string buffers remain alive and NUL-terminated for the call duration;
        // `cmd_wide` is mutable as required by `CreateProcessW`; `startup.cb` is initialized and
        // `proc_info` is a valid writable `PROCESS_INFORMATION`.
        let ok = unsafe {
            CreateProcessW(
                app_ptr,
                cmd_wide.as_mut_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                0,
                creation_flags,
                core::ptr::null(),
                dir_ptr,
                &raw const startup,
                &raw mut proc_info,
            )
        };
        if ok == 0 {
            // SAFETY: Reads the calling thread's last-error slot.
            return Err(unsafe { GetLastError() });
        }

        Ok(CreatedProcessInfo {
            process_handle: proc_info.hProcess,
            thread_handle: proc_info.hThread,
            pid: proc_info.dwProcessId,
            primary_tid: proc_info.dwThreadId,
        })
    }

    #[inline]
    fn create_job_object(&self) -> Result<HANDLE, u32> {
        // SAFETY: Creating an anonymous job object with default security descriptor.
        let handle = unsafe { CreateJobObjectW(core::ptr::null(), core::ptr::null()) };
        if !is_valid_os_handle(handle) {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(handle)
        }
    }

    #[inline]
    unsafe fn set_job_kill_on_close(&self, job: HANDLE) -> Result<(), u32> {
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `job` is a valid job object handle and `&raw const info` points to an
        // initialized `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` matching `size_of`.
        let ok = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast::<core::ffi::c_void>(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(())
        }
    }

    #[inline]
    unsafe fn assign_process_to_job(&self, job: HANDLE, process: HANDLE) -> Result<(), u32> {
        // SAFETY: Caller passes valid job and process handles.
        if unsafe { AssignProcessToJobObject(job, process) } == 0 {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(())
        }
    }

    #[inline]
    unsafe fn get_process_creation_time(&self, process: HANDLE) -> Result<u64, u32> {
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: All four `FILETIME` out-pointers are valid, aligned, and disjoint.
        let ok = unsafe {
            GetProcessTimes(
                process,
                &raw mut creation,
                &raw mut exit,
                &raw mut kernel,
                &raw mut user,
            )
        };
        if ok == 0 {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64))
        }
    }

    #[inline]
    unsafe fn resume_thread(&self, thread: HANDLE) -> Result<u32, u32> {
        // SAFETY: Caller passes a valid thread handle with `THREAD_SUSPEND_RESUME`.
        let prev = unsafe { ResumeThread(thread) };
        if prev == u32::MAX {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(prev)
        }
    }

    #[inline]
    unsafe fn terminate_process(&self, process: HANDLE, exit_code: u32) -> Result<(), u32> {
        // SAFETY: Caller passes a valid process handle with `PROCESS_TERMINATE`.
        if unsafe { TerminateProcess(process, exit_code) } == 0 {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(())
        }
    }

    #[inline]
    unsafe fn terminate_job_object(&self, job: HANDLE, exit_code: u32) -> Result<(), u32> {
        // SAFETY: Caller passes a valid job handle with `JOB_OBJECT_TERMINATE`.
        if unsafe { TerminateJobObject(job, exit_code) } == 0 {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(())
        }
    }

    #[inline]
    unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
        // SAFETY: Caller passes an owned closeable OS handle acquired from Win32.
        unsafe { CloseHandle(handle) }
    }
}

#[inline]
fn is_valid_os_handle(handle: HANDLE) -> bool {
    !handle.is_null() && handle != INVALID_HANDLE_VALUE
}

/// Appends a single Windows `CommandLineToArgvW`-compatible quoted token to `out`.
fn push_windows_arg(out: &mut String, arg: &str, force_quote: bool) {
    let needs_quotes = force_quote
        || arg.is_empty()
        || arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0B' | '"'));
    if !needs_quotes {
        out.push_str(arg);
        return;
    }

    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

/// Builds a `CreateProcessW` command line from `executable` and `args` following Windows
/// `CommandLineToArgvW` / MSVCRT escaping rules.
pub fn build_command_line(executable: &str, args: &[String]) -> Result<String, LaunchError> {
    if executable.is_empty() {
        return Err(LaunchError::EmptyExecutablePath);
    }
    if executable.contains('\0') {
        return Err(LaunchError::InteriorNul {
            field: "executable",
        });
    }

    let mut cmd = String::new();
    push_windows_arg(&mut cmd, executable, true);
    for arg in args {
        if arg.contains('\0') {
            return Err(LaunchError::InteriorNul { field: "args" });
        }
        cmd.push(' ');
        push_windows_arg(&mut cmd, arg, false);
    }
    Ok(cmd)
}

#[derive(Clone)]
enum BackendRef {
    #[cfg(any(not(test), not(miri)))]
    Native,
    Custom(Arc<dyn LaunchBackend>),
}

impl BackendRef {
    #[inline]
    fn as_dyn(&self) -> &dyn LaunchBackend {
        match self {
            #[cfg(any(not(test), not(miri)))]
            Self::Native => &NativeLaunchBackend,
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

/// Internal move-only RAII wrapper for a single handle closed via [`LaunchBackend::close_handle`].
struct OwnedLaunchHandle {
    handle: HANDLE,
    backend: BackendRef,
}

// SAFETY: Win32 process/thread handles are thread-safe kernel object handles and `Drop` requires `&mut self`.
unsafe impl Send for OwnedLaunchHandle {}

impl fmt::Debug for OwnedLaunchHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OwnedLaunchHandle")
            .field(&self.handle)
            .finish()
    }
}

impl OwnedLaunchHandle {
    fn new(handle: HANDLE, backend: BackendRef) -> Self {
        Self { handle, backend }
    }

    #[inline]
    fn as_raw(&self) -> HANDLE {
        self.handle
    }

    /// Consumes this guard and returns the raw `HANDLE` without closing it.
    #[inline]
    fn into_raw(mut self) -> HANDLE {
        let h = self.handle;
        self.handle = core::ptr::null_mut();
        h
    }
}

impl Drop for OwnedLaunchHandle {
    fn drop(&mut self) {
        if is_valid_os_handle(self.handle) {
            let h = self.handle;
            self.handle = core::ptr::null_mut();
            // SAFETY: `h` is uniquely owned by this guard and closed exactly once here.
            unsafe {
                let _ = self.backend.as_dyn().close_handle(h);
            }
        }
    }
}

/// Move-only RAII wrapper for a Win32 job object handle.
///
/// When configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, dropping the final handle
/// terminates all processes assigned to the job.
pub struct OwnedJobHandle {
    handle: HANDLE,
    kill_on_close: bool,
    backend: BackendRef,
}

// SAFETY: Win32 job handles are thread-safe kernel object handles and `Drop` requires `&mut self`.
unsafe impl Send for OwnedJobHandle {}

impl fmt::Debug for OwnedJobHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedJobHandle")
            .field("handle", &self.handle)
            .field("kill_on_close", &self.kill_on_close)
            .finish()
    }
}

impl OwnedJobHandle {
    /// Returns the raw underlying Win32 job handle without transferring ownership.
    #[inline]
    pub fn as_raw(&self) -> HANDLE {
        self.handle
    }

    /// Returns `true` if `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` was configured on this job.
    #[inline]
    pub fn is_kill_on_close(&self) -> bool {
        self.kill_on_close
    }

    /// Terminates all processes currently associated with this job object (`TerminateJobObject`).
    pub fn terminate(&self, exit_code: u32) -> Result<(), LaunchError> {
        if !is_valid_os_handle(self.handle) {
            return Err(LaunchError::InvalidHandle);
        }
        // SAFETY: `self.handle` is an owned live job handle from `self.backend`.
        unsafe { self.backend.as_dyn().terminate_job_object(self.handle, exit_code) }
            .map_err(|win32_error| LaunchError::TerminateJobFailed { win32_error })
    }
}

impl Drop for OwnedJobHandle {
    fn drop(&mut self) {
        if is_valid_os_handle(self.handle) {
            let h = self.handle;
            self.handle = core::ptr::null_mut();
            // SAFETY: `h` is uniquely owned by `self` and closed exactly once here.
            unsafe {
                let _ = self.backend.as_dyn().close_handle(h);
            }
        }
    }
}

/// Move-only RAII bundle owning a newly launched target process's handles and identity metadata.
///
/// Field declaration order is load-bearing for deterministic cleanup on `Drop`:
/// 1. `primary_thread` closes first.
/// 2. `process` closes second (unless transferred out via [`Self::take_raw_process_handle`] /
///    [`Self::take_process_handle`]).
/// 3. `job` closes last (triggering `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` if configured).
pub struct LaunchedProcess {
    primary_thread: Option<OwnedLaunchHandle>,
    process: Option<OwnedLaunchHandle>,
    job: Option<OwnedJobHandle>,
    pid: u32,
    primary_tid: u32,
    creation_time: u64,
    suspended: bool,
    backend: BackendRef,
}

impl fmt::Debug for LaunchedProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LaunchedProcess")
            .field("pid", &self.pid)
            .field("primary_tid", &self.primary_tid)
            .field("creation_time", &self.creation_time)
            .field("suspended", &self.suspended)
            .field("has_process_handle", &self.process.is_some())
            .field("has_thread_handle", &self.primary_thread.is_some())
            .field("has_job_handle", &self.job.is_some())
            .finish()
    }
}

impl LaunchedProcess {
    /// Launches a process according to `spec` using the active backend.
    pub fn launch(spec: &LaunchSpec) -> Result<Self, LaunchError> {
        Self::launch_in(acquire_backend(), spec)
    }

    /// Launches a process according to `spec` using an explicit [`LaunchBackend`].
    pub fn launch_with(
        backend: Arc<dyn LaunchBackend>,
        spec: &LaunchSpec,
    ) -> Result<Self, LaunchError> {
        Self::launch_in(BackendRef::Custom(backend), spec)
    }

    fn launch_in(backend: BackendRef, spec: &LaunchSpec) -> Result<Self, LaunchError> {
        let cmd_line = build_command_line(&spec.executable, &spec.args)?;
        if let Some(dir) = spec.working_dir.as_deref()
            && dir.contains('\0')
        {
            return Err(LaunchError::InteriorNul {
                field: "working_dir",
            });
        }

        let b = backend.as_dyn();

        // Create and configure the kill-on-close job object BEFORE spawning the child so a job
        // failure never leaves an orphan process behind.
        let job = if spec.kill_on_close_job {
            let raw_job = b
                .create_job_object()
                .map_err(|win32_error| LaunchError::CreateJobFailed { win32_error })?;
            if !is_valid_os_handle(raw_job) {
                return Err(LaunchError::CreateJobFailed { win32_error: 0 });
            }
            let job_guard = OwnedJobHandle {
                handle: raw_job,
                kill_on_close: true,
                backend: backend.clone(),
            };
            // SAFETY: `raw_job` is an owned live job handle just acquired from `b`.
            unsafe { b.set_job_kill_on_close(job_guard.as_raw()) }
                .map_err(|win32_error| LaunchError::ConfigureJobFailed { win32_error })?;
            Some(job_guard)
        } else {
            None
        };

        // Always start suspended when assigning to a job so assignment is race-free.
        let need_internal_suspend = spec.suspended || spec.kill_on_close_job;
        let creation_flags = if need_internal_suspend {
            spec.extra_creation_flags | CREATE_SUSPENDED
        } else {
            spec.extra_creation_flags
        };

        let info = b
            .create_process(
                Some(&spec.executable),
                &cmd_line,
                spec.working_dir.as_deref(),
                creation_flags,
            )
            .map_err(|win32_error| LaunchError::CreateProcessFailed {
                executable: spec.executable.clone(),
                win32_error,
            })?;

        if info.pid == 0
            || !is_valid_os_handle(info.process_handle)
            || !is_valid_os_handle(info.thread_handle)
        {
            // Close any partially valid handles returned by a buggy/mock backend.
            if is_valid_os_handle(info.thread_handle) {
                // SAFETY: Valid handle returned by `b.create_process`.
                unsafe {
                    let _ = b.close_handle(info.thread_handle);
                }
            }
            if is_valid_os_handle(info.process_handle) {
                // SAFETY: Valid handle returned by `b.create_process`.
                unsafe {
                    let _ = b.close_handle(info.process_handle);
                }
            }
            return Err(LaunchError::CreateProcessFailed {
                executable: spec.executable.clone(),
                win32_error: 0,
            });
        }

        // Bind owned RAII guards in reverse-declaration teardown order (`primary_thread` drops
        // before `process`, which drops before `job`).
        let process = OwnedLaunchHandle::new(info.process_handle, backend.clone());
        let primary_thread = OwnedLaunchHandle::new(info.thread_handle, backend.clone());

        let cleanup_child = |proc_h: HANDLE| {
            // SAFETY: `proc_h` is the newly created child process handle owned by `process`.
            unsafe {
                let _ = b.terminate_process(proc_h, 1);
            }
        };

        // SAFETY: `process.as_raw()` is an owned live process handle just acquired from `b`.
        let creation_time = match unsafe { b.get_process_creation_time(process.as_raw()) } {
            Ok(ts) => ts,
            Err(win32_error) => {
                cleanup_child(process.as_raw());
                return Err(LaunchError::QueryCreationTimeFailed {
                    pid: info.pid,
                    win32_error,
                });
            }
        };

        if let Some(ref job_guard) = job {
            // SAFETY: Both `job_guard` and `process` are owned live handles from `b`.
            if let Err(win32_error) =
                unsafe { b.assign_process_to_job(job_guard.as_raw(), process.as_raw()) }
            {
                cleanup_child(process.as_raw());
                return Err(LaunchError::AssignJobFailed {
                    pid: info.pid,
                    win32_error,
                });
            }
        }

        // If the caller did not ask for suspended startup, release the internal suspend used for
        // race-free job assignment.
        if !spec.suspended && need_internal_suspend {
            // SAFETY: `primary_thread.as_raw()` is the child's primary thread handle from `b`.
            if let Err(win32_error) = unsafe { b.resume_thread(primary_thread.as_raw()) } {
                cleanup_child(process.as_raw());
                return Err(LaunchError::ResumeThreadFailed {
                    tid: info.primary_tid,
                    win32_error,
                });
            }
        }

        Ok(Self {
            primary_thread: Some(primary_thread),
            process: Some(process),
            job,
            pid: info.pid,
            primary_tid: info.primary_tid,
            creation_time,
            suspended: spec.suspended,
            backend,
        })
    }

    /// Launched target process ID.
    #[inline]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Launched target primary thread ID.
    #[inline]
    pub fn primary_tid(&self) -> u32 {
        self.primary_tid
    }

    /// Target process creation timestamp (`FILETIME` as `u64`).
    #[inline]
    pub fn creation_time(&self) -> u64 {
        self.creation_time
    }

    /// Returns `true` if the primary thread is still suspended from launch.
    #[inline]
    pub fn is_suspended(&self) -> bool {
        self.suspended
    }

    /// Returns the raw process handle if still owned by this bundle.
    #[inline]
    pub fn process_handle_raw(&self) -> Option<HANDLE> {
        self.process.as_ref().map(OwnedLaunchHandle::as_raw)
    }

    /// Returns the raw primary thread handle if still owned by this bundle.
    #[inline]
    pub fn primary_thread_handle_raw(&self) -> Option<HANDLE> {
        self.primary_thread.as_ref().map(OwnedLaunchHandle::as_raw)
    }

    /// Returns a reference to the owned job handle, if one was created.
    #[inline]
    pub fn job_handle(&self) -> Option<&OwnedJobHandle> {
        self.job.as_ref()
    }

    /// Transfers ownership of the raw Win32 process handle out of [`LaunchedProcess`] without
    /// closing it (for example to pass into [`OwnedProcessHandle::from_raw`]).
    pub fn take_raw_process_handle(&mut self) -> Option<HANDLE> {
        self.process.take().map(OwnedLaunchHandle::into_raw)
    }

    /// Transfers ownership of the launched process handle directly into an [`OwnedProcessHandle`]
    /// bound to the active `nt::process` backend.
    pub fn take_process_handle(&mut self) -> Result<OwnedProcessHandle, ProcessError> {
        let Some(raw) = self.take_raw_process_handle() else {
            return Err(ProcessError::OpenFailed {
                pid: self.pid,
                access: 0,
                win32_error: windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE,
            });
        };
        // SAFETY: `raw` is an owned Win32 process handle for `self.pid` transferred out of `self`
        // without closing it; `OwnedProcessHandle` now uniquely owns and closes it once.
        unsafe { OwnedProcessHandle::from_raw(self.pid, raw) }
    }

    /// Transfers ownership of the [`OwnedJobHandle`] out of [`LaunchedProcess`], if present.
    pub fn take_job(&mut self) -> Option<OwnedJobHandle> {
        self.job.take()
    }

    /// Explicitly drops the owned job handle (triggering kill-on-close if configured).
    pub fn close_job(&mut self) {
        let _ = self.job.take();
    }

    /// Resumes the launched process's primary thread via `ResumeThread`, returning the previous
    /// suspend count.
    pub fn resume_primary_thread(&mut self) -> Result<u32, LaunchError> {
        let Some(thread) = self.primary_thread.as_ref() else {
            return Err(LaunchError::HandleUnavailable {
                kind: "primary_thread",
            });
        };
        // SAFETY: `thread.as_raw()` is an owned live primary thread handle from `self.backend`.
        let prev = unsafe { self.backend.as_dyn().resume_thread(thread.as_raw()) }.map_err(
            |win32_error| LaunchError::ResumeThreadFailed {
                tid: self.primary_tid,
                win32_error,
            },
        )?;
        if prev <= 1 {
            self.suspended = false;
        }
        Ok(prev)
    }

    /// Terminates the launched process (preferring `TerminateJobObject` when a job is owned,
    /// otherwise `TerminateProcess` on the owned process handle).
    pub fn terminate(&mut self, exit_code: u32) -> Result<(), LaunchError> {
        if let Some(ref job) = self.job {
            return job.terminate(exit_code);
        }
        let Some(ref proc_h) = self.process else {
            return Err(LaunchError::HandleUnavailable { kind: "process" });
        };
        // SAFETY: `proc_h.as_raw()` is an owned live process handle from `self.backend`.
        unsafe {
            self.backend
                .as_dyn()
                .terminate_process(proc_h.as_raw(), exit_code)
        }
        .map_err(|win32_error| LaunchError::TerminateProcessFailed {
            pid: Some(self.pid),
            win32_error,
        })
    }
}

/// Launches a target process according to `spec` using the active backend.
pub fn launch_process(spec: &LaunchSpec) -> Result<LaunchedProcess, LaunchError> {
    LaunchedProcess::launch(spec)
}

/// Resumes a thread handle via the active [`LaunchBackend`].
///
/// # Safety
/// `thread_handle` must be a valid thread handle with `THREAD_SUSPEND_RESUME` access.
pub unsafe fn resume_thread_handle(thread_handle: HANDLE) -> Result<u32, LaunchError> {
    if !is_valid_os_handle(thread_handle) {
        return Err(LaunchError::InvalidHandle);
    }
    let backend = acquire_backend();
    // SAFETY: Caller upholds handle validity and access rights.
    unsafe { backend.as_dyn().resume_thread(thread_handle) }
        .map_err(|win32_error| LaunchError::ResumeThreadFailed { tid: 0, win32_error })
}

/// Terminates a process handle via the active [`LaunchBackend`].
///
/// # Safety
/// `process_handle` must be a valid process handle with `PROCESS_TERMINATE` access.
pub unsafe fn terminate_process_handle(
    process_handle: HANDLE,
    exit_code: u32,
) -> Result<(), LaunchError> {
    let backend = acquire_backend();
    // SAFETY: Forwarded to `terminate_process_handle_with`.
    unsafe { terminate_process_handle_with(backend.as_dyn(), process_handle, exit_code) }
}

/// Terminates a process handle against an explicit [`LaunchBackend`].
///
/// # Safety
/// `process_handle` must be a valid process handle compatible with `backend` and `PROCESS_TERMINATE`.
pub unsafe fn terminate_process_handle_with<B: LaunchBackend + ?Sized>(
    backend: &B,
    process_handle: HANDLE,
    exit_code: u32,
) -> Result<(), LaunchError> {
    if !is_valid_os_handle(process_handle) {
        return Err(LaunchError::InvalidHandle);
    }
    // SAFETY: Caller upholds handle validity and access rights.
    unsafe { backend.terminate_process(process_handle, exit_code) }.map_err(|win32_error| {
        LaunchError::TerminateProcessFailed {
            pid: None,
            win32_error,
        }
    })
}

// ============================================================================
// Thread-local test backend seam
// ============================================================================

#[cfg(test)]
pub(crate) mod test_backend {
    use core::cell::RefCell;
    use std::sync::Arc;

    use super::LaunchBackend;
    #[cfg(not(miri))]
    use super::NativeLaunchBackend;

    pub(super) const ABSENT_BACKEND_PANIC: &str =
        "nt::launch test backend is not installed; select an explicit mock scope";

    pub(crate) type BackendHandle = Arc<dyn LaunchBackend>;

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
    pub(crate) fn with_mock<B: LaunchBackend + 'static, R>(
        backend: B,
        f: impl FnOnce() -> R,
    ) -> R {
        with_backend(Arc::new(backend), f)
    }

    #[cfg(not(miri))]
    #[allow(dead_code)]
    pub(crate) fn with_native_backend<R>(f: impl FnOnce() -> R) -> R {
        with_backend(Arc::new(NativeLaunchBackend), f)
    }
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Arc, Mutex};

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::core::BOOL;

    use super::test_backend::{ABSENT_BACKEND_PANIC, with_backend};
    use super::{
        CREATE_NEW_CONSOLE, CREATE_SUSPENDED, CreatedProcessInfo, LaunchBackend, LaunchError,
        LaunchSpec, LaunchedProcess, build_command_line, launch_process, resume_thread_handle,
        terminate_process_handle,
    };

    const FAKE_PROC: HANDLE = core::ptr::without_provenance_mut(0x1100);
    const FAKE_THREAD: HANDLE = core::ptr::without_provenance_mut(0x2200);
    const FAKE_JOB: HANDLE = core::ptr::without_provenance_mut(0x3300);

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum LaunchEvent {
        CreateJob,
        SetJobKillOnClose(usize),
        CreateProcess {
            app: Option<String>,
            cmd: String,
            dir: Option<String>,
            flags: u32,
        },
        GetCreationTime(usize),
        AssignJob {
            job: usize,
            proc_h: usize,
        },
        ResumeThread(usize),
        TerminateProcess {
            proc_h: usize,
            exit_code: u32,
        },
        TerminateJob {
            job: usize,
            exit_code: u32,
        },
        CloseHandle(usize),
    }

    struct MockLaunchState {
        fail_create_job: Option<u32>,
        fail_set_job: Option<u32>,
        fail_create_process: Option<u32>,
        fail_creation_time: Option<u32>,
        fail_assign_job: Option<u32>,
        fail_resume: Option<u32>,
        fail_terminate_process: Option<u32>,
        fail_terminate_job: Option<u32>,
        pid: u32,
        primary_tid: u32,
        creation_time: u64,
        suspend_count: u32,
        events: Vec<LaunchEvent>,
    }

    struct MockLaunchBackend {
        inner: Mutex<MockLaunchState>,
    }

    impl MockLaunchBackend {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                inner: Mutex::new(MockLaunchState {
                    fail_create_job: None,
                    fail_set_job: None,
                    fail_create_process: None,
                    fail_creation_time: None,
                    fail_assign_job: None,
                    fail_resume: None,
                    fail_terminate_process: None,
                    fail_terminate_job: None,
                    pid: 5150,
                    primary_tid: 5151,
                    creation_time: 0x01DB_AAAA_BBBB_CCCC,
                    suspend_count: 1,
                    events: Vec::new(),
                }),
            })
        }

        fn events(&self) -> Vec<LaunchEvent> {
            self.inner.lock().expect("lock").events.clone()
        }
    }

    impl LaunchBackend for MockLaunchBackend {
        fn create_process(
            &self,
            application_name: Option<&str>,
            command_line: &str,
            working_dir: Option<&str>,
            creation_flags: u32,
        ) -> Result<CreatedProcessInfo, u32> {
            let mut st = self.inner.lock().expect("lock");
            st.events.push(LaunchEvent::CreateProcess {
                app: application_name.map(str::to_owned),
                cmd: command_line.to_owned(),
                dir: working_dir.map(str::to_owned),
                flags: creation_flags,
            });
            if let Some(err) = st.fail_create_process {
                return Err(err);
            }
            st.suspend_count = u32::from((creation_flags & CREATE_SUSPENDED) != 0);
            Ok(CreatedProcessInfo {
                process_handle: FAKE_PROC,
                thread_handle: FAKE_THREAD,
                pid: st.pid,
                primary_tid: st.primary_tid,
            })
        }

        fn create_job_object(&self) -> Result<HANDLE, u32> {
            let mut st = self.inner.lock().expect("lock");
            st.events.push(LaunchEvent::CreateJob);
            if let Some(err) = st.fail_create_job {
                return Err(err);
            }
            Ok(FAKE_JOB)
        }

        unsafe fn set_job_kill_on_close(&self, job: HANDLE) -> Result<(), u32> {
            let mut st = self.inner.lock().expect("lock");
            st.events.push(LaunchEvent::SetJobKillOnClose(job.addr()));
            if let Some(err) = st.fail_set_job {
                return Err(err);
            }
            Ok(())
        }

        unsafe fn assign_process_to_job(&self, job: HANDLE, process: HANDLE) -> Result<(), u32> {
            let mut st = self.inner.lock().expect("lock");
            st.events.push(LaunchEvent::AssignJob {
                job: job.addr(),
                proc_h: process.addr(),
            });
            if let Some(err) = st.fail_assign_job {
                return Err(err);
            }
            Ok(())
        }

        unsafe fn get_process_creation_time(&self, process: HANDLE) -> Result<u64, u32> {
            let mut st = self.inner.lock().expect("lock");
            st.events.push(LaunchEvent::GetCreationTime(process.addr()));
            if let Some(err) = st.fail_creation_time {
                return Err(err);
            }
            Ok(st.creation_time)
        }

        unsafe fn resume_thread(&self, thread: HANDLE) -> Result<u32, u32> {
            let mut st = self.inner.lock().expect("lock");
            st.events.push(LaunchEvent::ResumeThread(thread.addr()));
            if let Some(err) = st.fail_resume {
                return Err(err);
            }
            let prev = st.suspend_count;
            st.suspend_count = st.suspend_count.saturating_sub(1);
            Ok(prev)
        }

        unsafe fn terminate_process(&self, process: HANDLE, exit_code: u32) -> Result<(), u32> {
            let mut st = self.inner.lock().expect("lock");
            st.events.push(LaunchEvent::TerminateProcess {
                proc_h: process.addr(),
                exit_code,
            });
            if let Some(err) = st.fail_terminate_process {
                return Err(err);
            }
            Ok(())
        }

        unsafe fn terminate_job_object(&self, job: HANDLE, exit_code: u32) -> Result<(), u32> {
            let mut st = self.inner.lock().expect("lock");
            st.events.push(LaunchEvent::TerminateJob {
                job: job.addr(),
                exit_code,
            });
            if let Some(err) = st.fail_terminate_job {
                return Err(err);
            }
            Ok(())
        }

        unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
            self.inner
                .lock()
                .expect("lock")
                .events
                .push(LaunchEvent::CloseHandle(handle.addr()));
            1
        }
    }

    #[test]
    fn command_line_quoting_and_validation() {
        assert_eq!(
            build_command_line("", &[]).unwrap_err(),
            LaunchError::EmptyExecutablePath
        );
        assert_eq!(
            build_command_line("bad\0.exe", &[]).unwrap_err(),
            LaunchError::InteriorNul {
                field: "executable",
            }
        );
        assert_eq!(
            build_command_line("app.exe", &["ok".to_owned(), "a\0b".to_owned()]).unwrap_err(),
            LaunchError::InteriorNul { field: "args" }
        );

        let cmd = build_command_line(
            r"C:\Program Files\App\target.exe",
            &[
                "--flag".to_owned(),
                "hello world".to_owned(),
                "".to_owned(),
                r#"say "hi""#.to_owned(),
                r"C:\trailing\".to_owned(),
            ],
        )
        .expect("build command line");
        assert_eq!(
            cmd,
            r#""C:\Program Files\App\target.exe" --flag "hello world" "" "say \"hi\"" C:\trailing\"#
        );
    }

    #[test]
    fn launch_suspended_with_job_resume_terminate_and_exact_drop_order() {
        let mock = MockLaunchBackend::new();

        with_backend(mock.clone(), || {
            let spec = LaunchSpec::new(r"C:\Apps\target.exe")
                .with_args(["--mode", "diag test"])
                .with_working_dir(r"C:\Apps")
                .suspended(true)
                .with_kill_on_close_job(true)
                .with_extra_creation_flags(CREATE_NEW_CONSOLE);

            let mut launched = launch_process(&spec).expect("launch suspended with job");
            assert_eq!(launched.pid(), 5150);
            assert_eq!(launched.primary_tid(), 5151);
            assert_eq!(launched.creation_time(), 0x01DB_AAAA_BBBB_CCCC);
            assert!(launched.is_suspended());
            assert_eq!(launched.process_handle_raw(), Some(FAKE_PROC));
            assert_eq!(launched.primary_thread_handle_raw(), Some(FAKE_THREAD));
            assert!(launched.job_handle().is_some_and(|j| j.is_kill_on_close()));

            // Resume primary thread clears suspended flag.
            let prev = launched.resume_primary_thread().expect("resume");
            assert_eq!(prev, 1);
            assert!(!launched.is_suspended());

            // Terminate prefers job termination when job is present.
            launched.terminate(42).expect("terminate via job");

            // Drop order must be strictly: primary_thread -> process -> job!
            drop(launched);
        });

        assert_eq!(
            mock.events(),
            vec![
                LaunchEvent::CreateJob,
                LaunchEvent::SetJobKillOnClose(FAKE_JOB.addr()),
                LaunchEvent::CreateProcess {
                    app: Some(r"C:\Apps\target.exe".to_owned()),
                    cmd: r#""C:\Apps\target.exe" --mode "diag test""#.to_owned(),
                    dir: Some(r"C:\Apps".to_owned()),
                    flags: CREATE_NEW_CONSOLE | CREATE_SUSPENDED,
                },
                LaunchEvent::GetCreationTime(FAKE_PROC.addr()),
                LaunchEvent::AssignJob {
                    job: FAKE_JOB.addr(),
                    proc_h: FAKE_PROC.addr(),
                },
                LaunchEvent::ResumeThread(FAKE_THREAD.addr()),
                LaunchEvent::TerminateJob {
                    job: FAKE_JOB.addr(),
                    exit_code: 42,
                },
                // Deterministic drop order: primary_thread -> process -> job
                LaunchEvent::CloseHandle(FAKE_THREAD.addr()),
                LaunchEvent::CloseHandle(FAKE_PROC.addr()),
                LaunchEvent::CloseHandle(FAKE_JOB.addr()),
            ]
        );
    }

    #[test]
    fn launch_unsuspended_with_job_auto_resumes_and_take_handle_avoids_double_close() {
        let mock = MockLaunchBackend::new();

        with_backend(mock.clone(), || {
            let spec = LaunchSpec::new(r"C:\Apps\worker.exe").with_kill_on_close_job(true);
            let mut launched = LaunchedProcess::launch(&spec).expect("launch unsuspended with job");
            assert!(!launched.is_suspended());

            // Transfer process handle out; drop must only close primary_thread and job!
            let transferred = launched.take_raw_process_handle().expect("take proc");
            assert_eq!(transferred, FAKE_PROC);
            assert_eq!(launched.process_handle_raw(), None);
            assert!(launched.take_raw_process_handle().is_none());

            drop(launched);
        });

        let events = mock.events();
        // Internally used CREATE_SUSPENDED, assigned job, then auto-resumed primary thread.
        assert!(events.contains(&LaunchEvent::ResumeThread(FAKE_THREAD.addr())));
        let close_handles: Vec<usize> = events
            .iter()
            .filter_map(|e| match e {
                LaunchEvent::CloseHandle(h) => Some(*h),
                _ => None,
            })
            .collect();
        assert_eq!(close_handles, vec![FAKE_THREAD.addr(), FAKE_JOB.addr()]);
    }

    #[test]
    fn launch_failures_clean_up_handles_and_terminate_orphaned_child() {
        // Case 1: SetInformationJobObject fails -> closes job without calling CreateProcessW.
        let m1 = MockLaunchBackend::new();
        m1.inner.lock().expect("lock").fail_set_job = Some(ERROR_ACCESS_DENIED);
        with_backend(m1.clone(), || {
            let err = launch_process(&LaunchSpec::new("a.exe").with_kill_on_close_job(true))
                .unwrap_err();
            assert_eq!(
                err,
                LaunchError::ConfigureJobFailed {
                    win32_error: ERROR_ACCESS_DENIED,
                }
            );
        });
        assert_eq!(
            m1.events(),
            vec![
                LaunchEvent::CreateJob,
                LaunchEvent::SetJobKillOnClose(FAKE_JOB.addr()),
                LaunchEvent::CloseHandle(FAKE_JOB.addr()),
            ]
        );

        // Case 2: CreateProcessW fails -> closes job cleanly.
        let m2 = MockLaunchBackend::new();
        m2.inner.lock().expect("lock").fail_create_process = Some(ERROR_FILE_NOT_FOUND);
        with_backend(m2.clone(), || {
            let err = launch_process(&LaunchSpec::new("missing.exe").with_kill_on_close_job(true))
                .unwrap_err();
            assert_eq!(
                err,
                LaunchError::CreateProcessFailed {
                    executable: "missing.exe".to_owned(),
                    win32_error: ERROR_FILE_NOT_FOUND,
                }
            );
        });
        assert!(m2.events().contains(&LaunchEvent::CloseHandle(FAKE_JOB.addr())));

        // Case 3: AssignProcessToJobObject fails -> terminates child & closes thread -> proc -> job!
        let m3 = MockLaunchBackend::new();
        m3.inner.lock().expect("lock").fail_assign_job = Some(ERROR_ACCESS_DENIED);
        with_backend(m3.clone(), || {
            let err = launch_process(&LaunchSpec::new("a.exe").with_kill_on_close_job(true))
                .unwrap_err();
            assert_eq!(
                err,
                LaunchError::AssignJobFailed {
                    pid: 5150,
                    win32_error: ERROR_ACCESS_DENIED,
                }
            );
        });
        let e3 = m3.events();
        assert!(e3.contains(&LaunchEvent::TerminateProcess {
            proc_h: FAKE_PROC.addr(),
            exit_code: 1,
        }));
        let closes: Vec<usize> = e3
            .iter()
            .filter_map(|e| match e {
                LaunchEvent::CloseHandle(h) => Some(*h),
                _ => None,
            })
            .collect();
        assert_eq!(
            closes,
            vec![FAKE_THREAD.addr(), FAKE_PROC.addr(), FAKE_JOB.addr()]
        );

        // Case 4: Standalone helpers reject invalid handles and terminate valid handle.
        let m4 = MockLaunchBackend::new();
        with_backend(m4.clone(), || {
            // SAFETY: Testing validation guards and mock handles.
            unsafe {
                assert_eq!(
                    resume_thread_handle(core::ptr::null_mut()).unwrap_err(),
                    LaunchError::InvalidHandle
                );
                assert_eq!(
                    terminate_process_handle(INVALID_HANDLE_VALUE, 9).unwrap_err(),
                    LaunchError::InvalidHandle
                );
                terminate_process_handle(FAKE_PROC, 9).expect("terminate valid mock handle");
            }
        });
        assert_eq!(
            m4.events(),
            vec![LaunchEvent::TerminateProcess {
                proc_h: FAKE_PROC.addr(),
                exit_code: 9,
            }]
        );
    }

    #[test]
    fn tls_scope_fails_closed_restores_on_unwind_and_retains_native_backend() {
        let absent = catch_unwind(|| {
            let _ = launch_process(&LaunchSpec::new("a.exe"));
        });
        let payload = absent.expect_err("must panic without backend");
        let text = payload
            .downcast_ref::<&'static str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("");
        assert!(text.contains(ABSENT_BACKEND_PANIC), "got: {text}");

        let mock = MockLaunchBackend::new();
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            with_backend(mock.clone(), || {
                let _p = launch_process(&LaunchSpec::new("a.exe").with_kill_on_close_job(true))
                    .expect("launch");
                panic!("simulated unwind");
            });
        }));
        assert!(unwound.is_err());
        let closes: Vec<usize> = mock
            .events()
            .iter()
            .filter_map(|e| match e {
                LaunchEvent::CloseHandle(h) => Some(*h),
                _ => None,
            })
            .collect();
        assert_eq!(
            closes,
            vec![FAKE_THREAD.addr(), FAKE_PROC.addr(), FAKE_JOB.addr()]
        );

        #[cfg(not(miri))]
        {
            fn assert_launch_backend<B: LaunchBackend>() {}
            assert_launch_backend::<super::NativeLaunchBackend>();
        }
    }
}
