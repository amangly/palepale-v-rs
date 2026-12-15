//! 16-byte aligned x64 thread context, owned thread handle wrapper, scoped suspend/resume
//! guard, remote thread creation, and wait helpers.
//!
//! Provides an injectable [`ThreadBackend`] trait with a zero-overhead native Win32
//! implementation ([`NativeThreadBackend`]) and a thread-local test mock seam matching
//! the existing `nt` modules.

use core::fmt;
use core::mem::{align_of, offset_of, size_of};
use core::ops::{Deref, DerefMut};

use windows_sys::Win32::Foundation::{
    HANDLE, INVALID_HANDLE_VALUE, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
#[cfg(any(not(test), not(miri)))]
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, WAIT_FAILED};
pub use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_ALL_AMD64, CONTEXT_CONTROL_AMD64, CONTEXT_DEBUG_REGISTERS_AMD64,
    CONTEXT_FLOATING_POINT_AMD64, CONTEXT_FULL_AMD64, CONTEXT_INTEGER_AMD64,
    CONTEXT_SEGMENTS_AMD64,
};
#[cfg(any(not(test), not(miri)))]
use windows_sys::Win32::System::Diagnostics::Debug::{GetThreadContext, SetThreadContext};
pub use windows_sys::Win32::System::Threading::{CREATE_SUSPENDED, INFINITE};
use windows_sys::Win32::System::Threading::{
    THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION, THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
    THREAD_SYNCHRONIZE,
};
#[cfg(any(not(test), not(miri)))]
use windows_sys::Win32::System::Threading::{
    CreateRemoteThread, GetExitCodeThread, LPTHREAD_START_ROUTINE, OpenThread, ResumeThread,
    SuspendThread, WaitForSingleObject,
};
use windows_sys::core::BOOL;

/// Thread access rights required to suspend/resume, inspect/mutate context, query exit status,
/// and wait on a target thread.
pub const THREAD_CONTROL_ACCESS: u32 = THREAD_SUSPEND_RESUME
    | THREAD_GET_CONTEXT
    | THREAD_SET_CONTEXT
    | THREAD_QUERY_INFORMATION
    | THREAD_SYNCHRONIZE;

/// 16-byte aligned wrapper around Windows x86-64 [`CONTEXT`].
///
/// `windows-sys`'s `CONTEXT` only has 8-byte Rust alignment (because `M128A` is `{ u64, i64 }`),
/// whereas x86-64 Windows `GetThreadContext` and `SetThreadContext` require 16-byte alignment.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct AlignedContext {
    inner: CONTEXT,
}

// Compile-time x64 ABI and 16-byte alignment assertions.
const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(cfg!(target_endian = "little"));
    assert!(size_of::<HANDLE>() == 8);
    assert!(size_of::<CONTEXT>() == 1232);
    assert!(size_of::<AlignedContext>() == 1232);
    assert!(align_of::<AlignedContext>() == 16);
    assert!(offset_of!(AlignedContext, inner) == 0);
};

impl Default for AlignedContext {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

impl fmt::Debug for AlignedContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlignedContext")
            .field("ContextFlags", &format_args!("0x{:08x}", self.inner.ContextFlags))
            .field("Rip", &format_args!("0x{:016x}", self.inner.Rip))
            .field("Rsp", &format_args!("0x{:016x}", self.inner.Rsp))
            .field("Rbp", &format_args!("0x{:016x}", self.inner.Rbp))
            .field("Rax", &format_args!("0x{:016x}", self.inner.Rax))
            .field("Rbx", &format_args!("0x{:016x}", self.inner.Rbx))
            .field("Rcx", &format_args!("0x{:016x}", self.inner.Rcx))
            .field("Rdx", &format_args!("0x{:016x}", self.inner.Rdx))
            .field("Rsi", &format_args!("0x{:016x}", self.inner.Rsi))
            .field("Rdi", &format_args!("0x{:016x}", self.inner.Rdi))
            .field("R8", &format_args!("0x{:016x}", self.inner.R8))
            .field("R9", &format_args!("0x{:016x}", self.inner.R9))
            .field("R10", &format_args!("0x{:016x}", self.inner.R10))
            .field("R11", &format_args!("0x{:016x}", self.inner.R11))
            .field("R12", &format_args!("0x{:016x}", self.inner.R12))
            .field("R13", &format_args!("0x{:016x}", self.inner.R13))
            .field("R14", &format_args!("0x{:016x}", self.inner.R14))
            .field("R15", &format_args!("0x{:016x}", self.inner.R15))
            .field("EFlags", &format_args!("0x{:08x}", self.inner.EFlags))
            .finish()
    }
}

impl AlignedContext {
    /// Creates a zero-initialized, 16-byte aligned `CONTEXT`.
    #[inline]
    pub fn zeroed() -> Self {
        Self {
            inner: CONTEXT::default(),
        }
    }

    /// Creates a zero-initialized, 16-byte aligned `CONTEXT` with `ContextFlags = flags`.
    #[inline]
    pub fn with_flags(flags: u32) -> Self {
        let mut ctx = Self::zeroed();
        ctx.inner.ContextFlags = flags;
        ctx
    }

    /// Creates a 16-byte aligned `CONTEXT` configured with `CONTEXT_FULL_AMD64`.
    #[inline]
    pub fn full() -> Self {
        Self::with_flags(CONTEXT_FULL_AMD64)
    }

    /// Creates a 16-byte aligned `CONTEXT` configured with `CONTEXT_ALL_AMD64`.
    #[inline]
    pub fn all() -> Self {
        Self::with_flags(CONTEXT_ALL_AMD64)
    }

    /// Returns a shared reference to the inner `CONTEXT`.
    #[inline]
    pub fn as_raw(&self) -> &CONTEXT {
        &self.inner
    }

    /// Returns a mutable reference to the inner `CONTEXT`.
    #[inline]
    pub fn as_raw_mut(&mut self) -> &mut CONTEXT {
        &mut self.inner
    }

    /// Returns a 16-byte aligned `*const CONTEXT` pointer.
    #[inline]
    pub fn as_ptr(&self) -> *const CONTEXT {
        let ptr: *const CONTEXT = &raw const self.inner;
        debug_assert_eq!(ptr.addr() % 16, 0);
        ptr
    }

    /// Returns a 16-byte aligned `*mut CONTEXT` pointer.
    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut CONTEXT {
        let ptr: *mut CONTEXT = &raw mut self.inner;
        debug_assert_eq!(ptr.addr() % 16, 0);
        ptr
    }
}

impl Deref for AlignedContext {
    type Target = CONTEXT;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for AlignedContext {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

/// Outcome of a Win32 `WaitForSingleObject` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitResult {
    Signaled,
    Timeout,
    Abandoned,
}

/// Errors produced by thread handle, suspend/resume, context, remote-thread, and wait operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreadError {
    /// Rejects thread ID `0`.
    InvalidThreadId(u32),
    /// Provided Win32 handle is null or `INVALID_HANDLE_VALUE`.
    InvalidHandle,
    /// `CreateRemoteThread` called with a null remote start address.
    InvalidStartAddress,
    /// `OpenThread` failed or returned an invalid handle.
    OpenFailed {
        tid: u32,
        access: u32,
        win32_error: u32,
    },
    /// `SuspendThread` returned `(DWORD)-1`.
    SuspendFailed { win32_error: u32 },
    /// `ResumeThread` returned `(DWORD)-1`.
    ResumeFailed { win32_error: u32 },
    /// `GetThreadContext` failed.
    GetContextFailed { flags: u32, win32_error: u32 },
    /// `SetThreadContext` failed.
    SetContextFailed { flags: u32, win32_error: u32 },
    /// `CreateRemoteThread` failed or returned an invalid handle.
    CreateRemoteThreadFailed { start_address: u64, win32_error: u32 },
    /// `WaitForSingleObject` returned `WAIT_FAILED`.
    WaitFailed { win32_error: u32 },
    /// `WaitForSingleObject` returned an unexpected status code.
    UnexpectedWaitStatus(u32),
    /// `GetExitCodeThread` failed.
    GetExitCodeFailed { win32_error: u32 },
}

impl fmt::Display for ThreadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidThreadId(tid) => write!(f, "invalid thread id: {tid}"),
            Self::InvalidHandle => write!(f, "invalid Win32 handle"),
            Self::InvalidStartAddress => write!(f, "remote thread start address cannot be null"),
            Self::OpenFailed {
                tid,
                access,
                win32_error,
            } => write!(
                f,
                "OpenThread(tid={tid}, access=0x{access:08x}) failed: win32_error={win32_error}"
            ),
            Self::SuspendFailed { win32_error } => {
                write!(f, "SuspendThread failed: win32_error={win32_error}")
            }
            Self::ResumeFailed { win32_error } => {
                write!(f, "ResumeThread failed: win32_error={win32_error}")
            }
            Self::GetContextFailed { flags, win32_error } => write!(
                f,
                "GetThreadContext(flags=0x{flags:08x}) failed: win32_error={win32_error}"
            ),
            Self::SetContextFailed { flags, win32_error } => write!(
                f,
                "SetThreadContext(flags=0x{flags:08x}) failed: win32_error={win32_error}"
            ),
            Self::CreateRemoteThreadFailed {
                start_address,
                win32_error,
            } => write!(
                f,
                "CreateRemoteThread(start=0x{start_address:x}) failed: win32_error={win32_error}"
            ),
            Self::WaitFailed { win32_error } => {
                write!(f, "WaitForSingleObject failed: win32_error={win32_error}")
            }
            Self::UnexpectedWaitStatus(status) => {
                write!(f, "WaitForSingleObject returned unexpected status 0x{status:08x}")
            }
            Self::GetExitCodeFailed { win32_error } => {
                write!(f, "GetExitCodeThread failed: win32_error={win32_error}")
            }
        }
    }
}

impl std::error::Error for ThreadError {}

/// Injectable Win32 backend for thread control, x64 context, remote-thread, and wait calls.
///
/// Each fallible method returns `Ok(result)` on Win32 success or `Err(win32_error)` on failure.
pub trait ThreadBackend {
    fn open_thread(
        &self,
        desired_access: u32,
        inherit_handle: bool,
        tid: u32,
    ) -> Result<HANDLE, u32>;

    /// # Safety
    /// `handle` must be an owned, closeable OS handle returned by this backend.
    unsafe fn close_handle(&self, handle: HANDLE) -> BOOL;

    /// # Safety
    /// `handle` must be a valid thread handle with `THREAD_SUSPEND_RESUME`.
    unsafe fn suspend_thread(&self, handle: HANDLE) -> Result<u32, u32>;

    /// # Safety
    /// `handle` must be a valid thread handle with `THREAD_SUSPEND_RESUME`.
    unsafe fn resume_thread(&self, handle: HANDLE) -> Result<u32, u32>;

    /// # Safety
    /// `handle` must be a valid thread handle with `THREAD_GET_CONTEXT`.
    unsafe fn get_thread_context(&self, handle: HANDLE, ctx: &mut AlignedContext) -> Result<(), u32>;

    /// # Safety
    /// `handle` must be a valid thread handle with `THREAD_SET_CONTEXT`.
    unsafe fn set_thread_context(&self, handle: HANDLE, ctx: &AlignedContext) -> Result<(), u32>;

    /// # Safety
    /// `process` must be a valid process handle with remote-thread creation rights and
    /// `start_address` must be valid executable code in `process`.
    unsafe fn create_remote_thread(
        &self,
        process: HANDLE,
        stack_size: usize,
        start_address: u64,
        parameter: u64,
        creation_flags: u32,
    ) -> Result<(HANDLE, u32), u32>;

    /// # Safety
    /// `handle` must be a valid waitable handle with `SYNCHRONIZE`.
    unsafe fn wait_for_single_object(&self, handle: HANDLE, timeout_ms: u32) -> Result<u32, u32>;

    /// # Safety
    /// `handle` must be a valid thread handle with query rights.
    unsafe fn get_exit_code_thread(&self, handle: HANDLE) -> Result<u32, u32>;
}

/// Native Win32 implementation of [`ThreadBackend`] backed by `kernel32.dll`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NativeThreadBackend;

#[cfg(any(not(test), not(miri)))]
impl ThreadBackend for NativeThreadBackend {
    #[inline]
    fn open_thread(
        &self,
        desired_access: u32,
        inherit_handle: bool,
        tid: u32,
    ) -> Result<HANDLE, u32> {
        // SAFETY: `OpenThread` takes plain values and returns null or a new owned thread handle.
        let handle = unsafe { OpenThread(desired_access, BOOL::from(inherit_handle), tid) };
        if !is_valid_os_handle(handle) {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(handle)
        }
    }

    #[inline]
    unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
        // SAFETY: Caller passes an owned closeable handle acquired from Win32.
        unsafe { CloseHandle(handle) }
    }

    #[inline]
    unsafe fn suspend_thread(&self, handle: HANDLE) -> Result<u32, u32> {
        // SAFETY: `handle` is an owned thread handle with `THREAD_SUSPEND_RESUME`.
        let prev = unsafe { SuspendThread(handle) };
        if prev == u32::MAX {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(prev)
        }
    }

    #[inline]
    unsafe fn resume_thread(&self, handle: HANDLE) -> Result<u32, u32> {
        // SAFETY: `handle` is an owned thread handle with `THREAD_SUSPEND_RESUME`.
        let prev = unsafe { ResumeThread(handle) };
        if prev == u32::MAX {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(prev)
        }
    }

    #[inline]
    unsafe fn get_thread_context(&self, handle: HANDLE, ctx: &mut AlignedContext) -> Result<(), u32> {
        let ptr = ctx.as_mut_ptr();
        assert_eq!(ptr.addr() % 16, 0, "CONTEXT pointer must be 16-byte aligned");
        // SAFETY: `ptr` points to a valid, initialized, 16-byte aligned x64 `CONTEXT`.
        let ok = unsafe { GetThreadContext(handle, ptr) };
        if ok == 0 {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(())
        }
    }

    #[inline]
    unsafe fn set_thread_context(&self, handle: HANDLE, ctx: &AlignedContext) -> Result<(), u32> {
        let ptr = ctx.as_ptr();
        assert_eq!(ptr.addr() % 16, 0, "CONTEXT pointer must be 16-byte aligned");
        // SAFETY: `ptr` points to a valid, initialized, 16-byte aligned x64 `CONTEXT`.
        let ok = unsafe { SetThreadContext(handle, ptr) };
        if ok == 0 {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(())
        }
    }

    #[inline]
    unsafe fn create_remote_thread(
        &self,
        process: HANDLE,
        stack_size: usize,
        start_address: u64,
        parameter: u64,
        creation_flags: u32,
    ) -> Result<(HANDLE, u32), u32> {
        let start_ptr = core::ptr::without_provenance::<()>(start_address as usize);
        // SAFETY: `start_address` is a non-null target-process routine address transported
        // across the Win32 `CreateRemoteThread` ABI and is never invoked in this process.
        let start_routine: LPTHREAD_START_ROUTINE = Some(unsafe {
            core::mem::transmute::<*const (), unsafe extern "system" fn(*mut core::ffi::c_void) -> u32>(
                start_ptr,
            )
        });
        let param_ptr = core::ptr::without_provenance::<core::ffi::c_void>(parameter as usize);
        let mut tid: u32 = 0;
        // SAFETY: `&raw mut tid` is a valid aligned writable `*mut u32`; caller guarantees
        // `process` is a valid handle and `start_address`/`parameter` are valid in `process`.
        let handle = unsafe {
            CreateRemoteThread(
                process,
                core::ptr::null(),
                stack_size,
                start_routine,
                param_ptr,
                creation_flags,
                &raw mut tid,
            )
        };
        if !is_valid_os_handle(handle) {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok((handle, tid))
        }
    }

    #[inline]
    unsafe fn wait_for_single_object(&self, handle: HANDLE, timeout_ms: u32) -> Result<u32, u32> {
        // SAFETY: `handle` is a waitable Win32 handle.
        let status = unsafe { WaitForSingleObject(handle, timeout_ms) };
        if status == WAIT_FAILED {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(status)
        }
    }

    #[inline]
    unsafe fn get_exit_code_thread(&self, handle: HANDLE) -> Result<u32, u32> {
        let mut code: u32 = 0;
        // SAFETY: `&raw mut code` is a valid aligned writable `*mut u32`.
        let ok = unsafe { GetExitCodeThread(handle, &raw mut code) };
        if ok == 0 {
            // SAFETY: Reads the calling thread's last-error slot.
            Err(unsafe { GetLastError() })
        } else {
            Ok(code)
        }
    }
}

#[inline]
fn is_valid_os_handle(handle: HANDLE) -> bool {
    !handle.is_null() && handle != INVALID_HANDLE_VALUE
}

fn classify_wait_status(status: u32) -> Result<WaitResult, ThreadError> {
    match status {
        WAIT_OBJECT_0 => Ok(WaitResult::Signaled),
        WAIT_TIMEOUT => Ok(WaitResult::Timeout),
        WAIT_ABANDONED => Ok(WaitResult::Abandoned),
        other => Err(ThreadError::UnexpectedWaitStatus(other)),
    }
}

#[cfg(not(test))]
type ActiveBackendHandle = NativeThreadBackend;

#[cfg(test)]
type ActiveBackendHandle = test_backend::BackendHandle;

#[cfg(not(test))]
#[inline]
fn acquire_backend() -> ActiveBackendHandle {
    NativeThreadBackend
}

#[cfg(test)]
#[inline]
fn acquire_backend() -> ActiveBackendHandle {
    test_backend::active_backend()
}

/// Move-only RAII owner for a Win32 thread handle acquired via `OpenThread` or
/// `CreateRemoteThread`.
///
/// Closes the handle exactly once via `CloseHandle` on `Drop` (including during panic unwind).
pub struct OwnedThreadHandle {
    handle: HANDLE,
    tid: Option<u32>,
    #[cfg(test)]
    backend: ActiveBackendHandle,
}

impl fmt::Debug for OwnedThreadHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedThreadHandle")
            .field("handle", &self.handle)
            .field("tid", &self.tid)
            .finish()
    }
}

impl OwnedThreadHandle {
    #[cfg(not(test))]
    #[inline]
    fn backend(&self) -> &NativeThreadBackend {
        &NativeThreadBackend
    }

    #[cfg(test)]
    #[inline]
    fn backend(&self) -> &dyn ThreadBackend {
        self.backend.as_ref()
    }

    /// Opens an existing thread `tid` with `desired_access` (`bInheritHandle = FALSE`).
    pub fn open(tid: u32, desired_access: u32) -> Result<Self, ThreadError> {
        if tid == 0 {
            return Err(ThreadError::InvalidThreadId(tid));
        }

        let backend = acquire_backend();
        #[cfg(not(test))]
        let res = backend.open_thread(desired_access, false, tid);
        #[cfg(test)]
        let res = backend.as_ref().open_thread(desired_access, false, tid);

        let handle = match res {
            Ok(h) if is_valid_os_handle(h) => h,
            Ok(_) => {
                return Err(ThreadError::OpenFailed {
                    tid,
                    access: desired_access,
                    win32_error: 0,
                });
            }
            Err(win32_error) => {
                return Err(ThreadError::OpenFailed {
                    tid,
                    access: desired_access,
                    win32_error,
                });
            }
        };

        Ok(Self {
            handle,
            tid: Some(tid),
            #[cfg(test)]
            backend,
        })
    }

    /// Opens an existing thread `tid` with [`THREAD_CONTROL_ACCESS`].
    pub fn open_control(tid: u32) -> Result<Self, ThreadError> {
        Self::open(tid, THREAD_CONTROL_ACCESS)
    }

    /// Returns the raw underlying Win32 `HANDLE` without transferring ownership.
    #[inline]
    pub fn as_raw(&self) -> HANDLE {
        self.handle
    }

    /// Returns the thread ID if known (from `open` or `create_remote_thread`).
    #[inline]
    pub fn tid(&self) -> Option<u32> {
        self.tid
    }

    /// Suspends the thread via `SuspendThread`, returning the previous suspend count.
    pub fn suspend(&self) -> Result<u32, ThreadError> {
        // SAFETY: `self.handle` is an owned live thread handle from this backend.
        unsafe { self.backend().suspend_thread(self.handle) }
            .map_err(|win32_error| ThreadError::SuspendFailed { win32_error })
    }

    /// Decrements the thread's suspend count via `ResumeThread`, returning the previous suspend count.
    pub fn resume(&self) -> Result<u32, ThreadError> {
        // SAFETY: `self.handle` is an owned live thread handle from this backend.
        unsafe { self.backend().resume_thread(self.handle) }
            .map_err(|win32_error| ThreadError::ResumeFailed { win32_error })
    }

    /// Suspends the thread and returns a scoped [`SuspendGuard`] that always resumes it on drop.
    pub fn suspend_guard(&self) -> Result<SuspendGuard<'_>, ThreadError> {
        SuspendGuard::suspend(self)
    }

    /// Captures the thread's x64 context into a 16-byte aligned [`AlignedContext`] with
    /// `ContextFlags = flags`.
    ///
    /// Callers targeting another running thread should suspend it first (e.g. via
    /// [`Self::suspend_guard`]).
    pub fn get_context(&self, flags: u32) -> Result<AlignedContext, ThreadError> {
        let mut ctx = AlignedContext::with_flags(flags);
        assert_eq!(ctx.as_mut_ptr().addr() % 16, 0);
        // SAFETY: `self.handle` is an owned live thread handle and `ctx` is 16-byte aligned.
        unsafe { self.backend().get_thread_context(self.handle, &mut ctx) }
            .map_err(|win32_error| ThreadError::GetContextFailed { flags, win32_error })?;
        Ok(ctx)
    }

    /// Applies a 16-byte aligned [`AlignedContext`] to the thread via `SetThreadContext`.
    pub fn set_context(&self, ctx: &AlignedContext) -> Result<(), ThreadError> {
        assert_eq!(ctx.as_ptr().addr() % 16, 0);
        let flags = ctx.ContextFlags;
        // SAFETY: `self.handle` is an owned live thread handle and `ctx` is 16-byte aligned.
        unsafe { self.backend().set_thread_context(self.handle, ctx) }
            .map_err(|win32_error| ThreadError::SetContextFailed { flags, win32_error })
    }

    /// Waits up to `timeout_ms` milliseconds for the thread to terminate.
    pub fn wait(&self, timeout_ms: u32) -> Result<WaitResult, ThreadError> {
        // SAFETY: `self.handle` is an owned live thread handle from this backend.
        let status = unsafe { self.backend().wait_for_single_object(self.handle, timeout_ms) }
            .map_err(|win32_error| ThreadError::WaitFailed { win32_error })?;
        classify_wait_status(status)
    }

    /// Waits indefinitely (`INFINITE`) for the thread to terminate.
    pub fn wait_infinite(&self) -> Result<WaitResult, ThreadError> {
        self.wait(INFINITE)
    }

    /// Queries the thread's exit code via `GetExitCodeThread`.
    pub fn exit_code(&self) -> Result<u32, ThreadError> {
        // SAFETY: `self.handle` is an owned live thread handle from this backend.
        unsafe { self.backend().get_exit_code_thread(self.handle) }
            .map_err(|win32_error| ThreadError::GetExitCodeFailed { win32_error })
    }

    /// Waits up to `timeout_ms` for thread termination and returns `Ok(Some(exit_code))` if
    /// signaled, or `Ok(None)` on timeout.
    pub fn wait_and_exit_code(&self, timeout_ms: u32) -> Result<Option<u32>, ThreadError> {
        match self.wait(timeout_ms)? {
            WaitResult::Signaled => Ok(Some(self.exit_code()?)),
            WaitResult::Timeout => Ok(None),
            WaitResult::Abandoned => Err(ThreadError::UnexpectedWaitStatus(WAIT_ABANDONED)),
        }
    }
}

impl Drop for OwnedThreadHandle {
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

/// Scoped RAII guard that suspends a thread on creation and unconditionally resumes it on `Drop`
/// (including during panic unwinding) unless explicitly resumed via [`Self::resume`].
#[derive(Debug)]
pub struct SuspendGuard<'a> {
    thread: &'a OwnedThreadHandle,
    previous_suspend_count: u32,
    active: bool,
}

impl<'a> SuspendGuard<'a> {
    /// Suspends `thread` via `SuspendThread` and arms automatic resume on drop.
    pub fn suspend(thread: &'a OwnedThreadHandle) -> Result<Self, ThreadError> {
        let previous_suspend_count = thread.suspend()?;
        Ok(Self {
            thread,
            previous_suspend_count,
            active: true,
        })
    }

    /// Returns the suspend count reported by `SuspendThread` before this guard suspended it.
    #[inline]
    pub fn previous_suspend_count(&self) -> u32 {
        self.previous_suspend_count
    }

    /// Returns the guarded thread handle.
    #[inline]
    pub fn thread(&self) -> &'a OwnedThreadHandle {
        self.thread
    }

    /// Captures the suspended thread's x64 context.
    pub fn get_context(&self, flags: u32) -> Result<AlignedContext, ThreadError> {
        self.thread.get_context(flags)
    }

    /// Updates the suspended thread's x64 context.
    pub fn set_context(&self, ctx: &AlignedContext) -> Result<(), ThreadError> {
        self.thread.set_context(ctx)
    }

    /// Explicitly resumes the thread and propagates any `ResumeThread` failure.
    ///
    /// Disarms the drop guard before invoking `ResumeThread` so `Drop` never issues a duplicate
    /// resume even if `ResumeThread` fails.
    pub fn resume(mut self) -> Result<u32, ThreadError> {
        self.active = false;
        self.thread.resume()
    }
}

impl Drop for SuspendGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            let _ = self.thread.resume();
        }
    }
}

/// Creates a thread in remote process `process` starting at `start_address` with `parameter`
/// and `creation_flags` (default stack size `0`).
///
/// # Safety
/// `process` must be a valid open process handle with `PROCESS_CREATE_THREAD`,
/// `PROCESS_QUERY_INFORMATION`, `PROCESS_VM_OPERATION`, `PROCESS_VM_WRITE`, and
/// `PROCESS_VM_READ` access; `start_address` must be valid executable code in `process`.
pub unsafe fn create_remote_thread(
    process: HANDLE,
    start_address: u64,
    parameter: u64,
    creation_flags: u32,
) -> Result<OwnedThreadHandle, ThreadError> {
    // SAFETY: Forwarded to caller's `create_remote_thread` contract.
    unsafe { create_remote_thread_with_stack(process, 0, start_address, parameter, creation_flags) }
}

/// Creates a remote thread in `process` with an explicit initial stack size.
///
/// # Safety
/// Same preconditions as [`create_remote_thread`].
pub unsafe fn create_remote_thread_with_stack(
    process: HANDLE,
    stack_size: usize,
    start_address: u64,
    parameter: u64,
    creation_flags: u32,
) -> Result<OwnedThreadHandle, ThreadError> {
    if !is_valid_os_handle(process) {
        return Err(ThreadError::InvalidHandle);
    }
    if start_address == 0 {
        return Err(ThreadError::InvalidStartAddress);
    }

    let backend = acquire_backend();
    // SAFETY: Caller upholds `create_remote_thread_with_stack`'s contract.
    #[cfg(not(test))]
    let res = unsafe {
        backend.create_remote_thread(
            process,
            stack_size,
            start_address,
            parameter,
            creation_flags,
        )
    };
    // SAFETY: Caller upholds `create_remote_thread_with_stack`'s contract.
    #[cfg(test)]
    let res = unsafe {
        backend.as_ref().create_remote_thread(
            process,
            stack_size,
            start_address,
            parameter,
            creation_flags,
        )
    };

    let (handle, tid) = match res {
        Ok((h, tid)) if is_valid_os_handle(h) => (h, tid),
        Ok(_) => {
            return Err(ThreadError::CreateRemoteThreadFailed {
                start_address,
                win32_error: 0,
            });
        }
        Err(win32_error) => {
            return Err(ThreadError::CreateRemoteThreadFailed {
                start_address,
                win32_error,
            });
        }
    };

    Ok(OwnedThreadHandle {
        handle,
        tid: if tid != 0 { Some(tid) } else { None },
        #[cfg(test)]
        backend,
    })
}

/// Waits up to `timeout_ms` milliseconds on any waitable Win32 handle via `WaitForSingleObject`.
///
/// # Safety
/// `handle` must be a valid waitable Win32 handle with `SYNCHRONIZE` access.
pub unsafe fn wait_for_object(handle: HANDLE, timeout_ms: u32) -> Result<WaitResult, ThreadError> {
    if !is_valid_os_handle(handle) {
        return Err(ThreadError::InvalidHandle);
    }
    let backend = acquire_backend();
    // SAFETY: Caller upholds `wait_for_object`'s waitable handle contract.
    #[cfg(not(test))]
    let res = unsafe { backend.wait_for_single_object(handle, timeout_ms) };
    // SAFETY: Caller upholds `wait_for_object`'s waitable handle contract.
    #[cfg(test)]
    let res = unsafe { backend.as_ref().wait_for_single_object(handle, timeout_ms) };

    let status = res.map_err(|win32_error| ThreadError::WaitFailed { win32_error })?;
    classify_wait_status(status)
}

#[cfg(test)]
pub(crate) mod test_backend {
    use core::cell::RefCell;
    use std::rc::Rc;

    #[cfg(not(miri))]
    use super::NativeThreadBackend;
    use super::ThreadBackend;

    pub(super) const ABSENT_BACKEND_PANIC: &str =
        "nt::thread test backend is not installed; select an explicit mock scope";

    pub(crate) type BackendHandle = Rc<dyn ThreadBackend>;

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
    pub(crate) fn with_mock<B: ThreadBackend + 'static, R>(
        backend: B,
        f: impl FnOnce() -> R,
    ) -> R {
        with_backend(Rc::new(backend), f)
    }

    #[cfg(not(miri))]
    #[allow(dead_code)]
    pub(crate) fn with_native_backend<R>(f: impl FnOnce() -> R) -> R {
        with_backend(Rc::new(NativeThreadBackend), f)
    }
}

#[cfg(test)]
mod tests {
    use core::cell::RefCell;
    use std::collections::VecDeque;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE, HANDLE, INVALID_HANDLE_VALUE, WAIT_ABANDONED,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::core::BOOL;

    use super::test_backend::{ABSENT_BACKEND_PANIC, with_backend, with_mock};
    use super::{
        AlignedContext, CONTEXT_ALL_AMD64, CONTEXT_FULL_AMD64, CREATE_SUSPENDED, INFINITE,
        OwnedThreadHandle, SuspendGuard, THREAD_CONTROL_ACCESS, ThreadBackend, ThreadError,
        WaitResult, create_remote_thread, wait_for_object,
    };

    const FAKE_PROC: HANDLE = core::ptr::without_provenance_mut(0x4004);
    const FAKE_THREAD: HANDLE = core::ptr::without_provenance_mut(0x5008);
    const FAKE_REMOTE_THREAD: HANDLE = core::ptr::without_provenance_mut(0x600C);

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Event {
        Open {
            access: u32,
            tid: u32,
        },
        Suspend {
            handle: usize,
            prev_count: u32,
        },
        Resume {
            handle: usize,
            prev_count: u32,
        },
        GetContext {
            handle: usize,
            flags: u32,
        },
        SetContext {
            handle: usize,
            flags: u32,
            rip: u64,
            rsp: u64,
            rax: u64,
        },
        CreateRemoteThread {
            process: usize,
            stack_size: usize,
            start_address: u64,
            parameter: u64,
            creation_flags: u32,
            returned_tid: u32,
        },
        Wait {
            handle: usize,
            timeout_ms: u32,
        },
        GetExitCode {
            handle: usize,
        },
        Close {
            handle: usize,
        },
    }

    struct MockThreadState {
        suspend_count: u32,
        stored_context: AlignedContext,
        open_results: VecDeque<Result<HANDLE, u32>>,
        fail_suspend: Option<u32>,
        fail_resume: Option<u32>,
        fail_get_context: Option<u32>,
        fail_set_context: Option<u32>,
        create_results: VecDeque<Result<(HANDLE, u32), u32>>,
        wait_results: VecDeque<Result<u32, u32>>,
        exit_code_results: VecDeque<Result<u32, u32>>,
        events: Vec<Event>,
    }

    #[derive(Clone)]
    struct MockThreadBackend {
        state: Rc<RefCell<MockThreadState>>,
    }

    impl MockThreadBackend {
        fn new() -> Self {
            Self {
                state: Rc::new(RefCell::new(MockThreadState {
                    suspend_count: 0,
                    stored_context: AlignedContext::zeroed(),
                    open_results: VecDeque::new(),
                    fail_suspend: None,
                    fail_resume: None,
                    fail_get_context: None,
                    fail_set_context: None,
                    create_results: VecDeque::new(),
                    wait_results: VecDeque::new(),
                    exit_code_results: VecDeque::new(),
                    events: Vec::new(),
                })),
            }
        }
    }

    impl ThreadBackend for MockThreadBackend {
        fn open_thread(
            &self,
            desired_access: u32,
            _inherit_handle: bool,
            tid: u32,
        ) -> Result<HANDLE, u32> {
            let mut st = self.state.borrow_mut();
            st.events.push(Event::Open {
                access: desired_access,
                tid,
            });
            st.open_results
                .pop_front()
                .unwrap_or(Err(ERROR_ACCESS_DENIED))
        }

        unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
            self.state.borrow_mut().events.push(Event::Close {
                handle: handle.addr(),
            });
            1
        }

        unsafe fn suspend_thread(&self, handle: HANDLE) -> Result<u32, u32> {
            let mut st = self.state.borrow_mut();
            if let Some(err) = st.fail_suspend {
                return Err(err);
            }
            let prev = st.suspend_count;
            st.suspend_count += 1;
            st.events.push(Event::Suspend {
                handle: handle.addr(),
                prev_count: prev,
            });
            Ok(prev)
        }

        unsafe fn resume_thread(&self, handle: HANDLE) -> Result<u32, u32> {
            let mut st = self.state.borrow_mut();
            if let Some(err) = st.fail_resume {
                return Err(err);
            }
            let prev = st.suspend_count;
            st.suspend_count = st.suspend_count.saturating_sub(1);
            st.events.push(Event::Resume {
                handle: handle.addr(),
                prev_count: prev,
            });
            Ok(prev)
        }

        unsafe fn get_thread_context(&self, handle: HANDLE, ctx: &mut AlignedContext) -> Result<(), u32> {
            assert_eq!(
                ctx.as_mut_ptr().addr() % 16,
                0,
                "mock verified 16-byte alignment on GetThreadContext"
            );
            let mut st = self.state.borrow_mut();
            let flags = ctx.ContextFlags;
            st.events.push(Event::GetContext {
                handle: handle.addr(),
                flags,
            });
            if let Some(err) = st.fail_get_context {
                return Err(err);
            }
            *ctx = st.stored_context;
            ctx.ContextFlags = flags;
            Ok(())
        }

        unsafe fn set_thread_context(&self, handle: HANDLE, ctx: &AlignedContext) -> Result<(), u32> {
            assert_eq!(
                ctx.as_ptr().addr() % 16,
                0,
                "mock verified 16-byte alignment on SetThreadContext"
            );
            let mut st = self.state.borrow_mut();
            st.events.push(Event::SetContext {
                handle: handle.addr(),
                flags: ctx.ContextFlags,
                rip: ctx.Rip,
                rsp: ctx.Rsp,
                rax: ctx.Rax,
            });
            if let Some(err) = st.fail_set_context {
                return Err(err);
            }
            st.stored_context = *ctx;
            Ok(())
        }

        unsafe fn create_remote_thread(
            &self,
            process: HANDLE,
            stack_size: usize,
            start_address: u64,
            parameter: u64,
            creation_flags: u32,
        ) -> Result<(HANDLE, u32), u32> {
            let mut st = self.state.borrow_mut();
            let res = st
                .create_results
                .pop_front()
                .unwrap_or(Err(ERROR_ACCESS_DENIED));
            let returned_tid = res.as_ref().map_or(0, |&(_, tid)| tid);
            st.events.push(Event::CreateRemoteThread {
                process: process.addr(),
                stack_size,
                start_address,
                parameter,
                creation_flags,
                returned_tid,
            });
            res
        }

        unsafe fn wait_for_single_object(&self, handle: HANDLE, timeout_ms: u32) -> Result<u32, u32> {
            let mut st = self.state.borrow_mut();
            st.events.push(Event::Wait {
                handle: handle.addr(),
                timeout_ms,
            });
            st.wait_results
                .pop_front()
                .unwrap_or(Err(ERROR_INVALID_HANDLE))
        }

        unsafe fn get_exit_code_thread(&self, handle: HANDLE) -> Result<u32, u32> {
            let mut st = self.state.borrow_mut();
            st.events.push(Event::GetExitCode {
                handle: handle.addr(),
            });
            st.exit_code_results
                .pop_front()
                .unwrap_or(Err(ERROR_INVALID_HANDLE))
        }
    }

    #[test]
    fn aligned_context_layout_and_alignment() {
        let mut ctx = AlignedContext::full();
        assert_eq!(ctx.as_ptr().addr() % 16, 0);
        assert_eq!(ctx.as_mut_ptr().addr() % 16, 0);
        assert_eq!(ctx.ContextFlags, CONTEXT_FULL_AMD64);
        assert_eq!(ctx.Rip, 0);

        // Even inside an odd-sized stack tuple, AlignedContext stays 16-byte aligned.
        let pair: (u8, AlignedContext) = (0x7F, AlignedContext::all());
        assert_eq!(pair.1.as_ptr().addr() % 16, 0);
        assert_eq!(pair.1.ContextFlags, CONTEXT_ALL_AMD64);
        assert!(!format!("{:?}", pair.1).is_empty());
    }

    #[test]
    fn suspend_guard_always_resumes_on_normal_drop_unwind_and_explicit_resume() {
        let mock = MockThreadBackend::new();
        {
            let mut st = mock.state.borrow_mut();
            st.open_results.push_back(Ok(FAKE_THREAD));
            st.open_results.push_back(Ok(FAKE_THREAD));
            st.open_results.push_back(Ok(FAKE_THREAD));
        }

        // 1. Normal scope drop resumes thread before handle closes.
        with_backend(Rc::new(mock.clone()), || {
            let thread = OwnedThreadHandle::open_control(101).expect("open thread");
            {
                let guard = thread.suspend_guard().expect("suspend guard");
                assert_eq!(guard.previous_suspend_count(), 0);
                assert_eq!(mock.state.borrow().suspend_count, 1);
            }
            assert_eq!(mock.state.borrow().suspend_count, 0);
        });

        // 2. Panic unwind still resumes thread AND closes handle in exact order.
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            with_mock(mock.clone(), || {
                let thread = OwnedThreadHandle::open_control(102).expect("open thread");
                let _guard = SuspendGuard::suspend(&thread).expect("suspend guard");
                assert_eq!(mock.state.borrow().suspend_count, 1);
                panic!("simulated failure while suspended");
            });
        }));
        assert!(unwound.is_err());
        assert_eq!(mock.state.borrow().suspend_count, 0);

        // 3. Explicit resume disarms drop guard so thread is resumed only once.
        with_backend(Rc::new(mock.clone()), || {
            let thread = OwnedThreadHandle::open_control(103).expect("open thread");
            let guard = thread.suspend_guard().expect("suspend guard");
            let prev = guard.resume().expect("explicit resume");
            assert_eq!(prev, 1);
            assert_eq!(mock.state.borrow().suspend_count, 0);
        });

        let events = mock.state.borrow().events.clone();
        assert_eq!(
            events,
            vec![
                // Case 1
                Event::Open {
                    access: THREAD_CONTROL_ACCESS,
                    tid: 101,
                },
                Event::Suspend {
                    handle: FAKE_THREAD.addr(),
                    prev_count: 0,
                },
                Event::Resume {
                    handle: FAKE_THREAD.addr(),
                    prev_count: 1,
                },
                Event::Close {
                    handle: FAKE_THREAD.addr(),
                },
                // Case 2 (unwind)
                Event::Open {
                    access: THREAD_CONTROL_ACCESS,
                    tid: 102,
                },
                Event::Suspend {
                    handle: FAKE_THREAD.addr(),
                    prev_count: 0,
                },
                Event::Resume {
                    handle: FAKE_THREAD.addr(),
                    prev_count: 1,
                },
                Event::Close {
                    handle: FAKE_THREAD.addr(),
                },
                // Case 3 (explicit resume — no duplicate resume on drop)
                Event::Open {
                    access: THREAD_CONTROL_ACCESS,
                    tid: 103,
                },
                Event::Suspend {
                    handle: FAKE_THREAD.addr(),
                    prev_count: 0,
                },
                Event::Resume {
                    handle: FAKE_THREAD.addr(),
                    prev_count: 1,
                },
                Event::Close {
                    handle: FAKE_THREAD.addr(),
                },
            ]
        );
    }

    #[test]
    fn context_round_trip_under_suspend_guard() {
        let mock = MockThreadBackend::new();
        {
            let mut st = mock.state.borrow_mut();
            st.open_results.push_back(Ok(FAKE_THREAD));
            st.stored_context.Rip = 0x0000_7FF6_1234_5678;
            st.stored_context.Rsp = 0x0000_00A0_001F_F000;
            st.stored_context.Rax = 0x1111_2222_3333_4444;
            st.stored_context.Rcx = 0xAAAA_BBBB_CCCC_DDDD;
            st.stored_context.EFlags = 0x0000_0246;
        }

        with_backend(Rc::new(mock.clone()), || {
            let thread = OwnedThreadHandle::open_control(505).expect("open thread");
            let guard = thread.suspend_guard().expect("suspend");

            let mut ctx = guard
                .get_context(CONTEXT_FULL_AMD64)
                .expect("initial get_context");
            assert_eq!(ctx.ContextFlags, CONTEXT_FULL_AMD64);
            assert_eq!(ctx.Rip, 0x0000_7FF6_1234_5678);
            assert_eq!(ctx.Rsp, 0x0000_00A0_001F_F000);
            assert_eq!(ctx.Rax, 0x1111_2222_3333_4444);
            assert_eq!(ctx.Rcx, 0xAAAA_BBBB_CCCC_DDDD);

            // Modify registers and write back via SetThreadContext.
            ctx.Rip = 0x0000_0200_0001_0000;
            ctx.Rsp = 0x0000_00A0_001F_EFD8;
            ctx.Rax = 0xDEAD_BEEF_CAFE_BABE;
            guard.set_context(&ctx).expect("set_context");

            // Re-read and verify full round-trip persistence.
            let reread = guard
                .get_context(CONTEXT_FULL_AMD64)
                .expect("round-trip get_context");
            assert_eq!(reread.Rip, 0x0000_0200_0001_0000);
            assert_eq!(reread.Rsp, 0x0000_00A0_001F_EFD8);
            assert_eq!(reread.Rax, 0xDEAD_BEEF_CAFE_BABE);
            assert_eq!(reread.Rcx, 0xAAAA_BBBB_CCCC_DDDD);
            assert_eq!(reread.EFlags, 0x0000_0246);
        });

        assert_eq!(mock.state.borrow().suspend_count, 0);
        let events = mock.state.borrow().events.clone();
        assert_eq!(
            events,
            vec![
                Event::Open {
                    access: THREAD_CONTROL_ACCESS,
                    tid: 505,
                },
                Event::Suspend {
                    handle: FAKE_THREAD.addr(),
                    prev_count: 0,
                },
                Event::GetContext {
                    handle: FAKE_THREAD.addr(),
                    flags: CONTEXT_FULL_AMD64,
                },
                Event::SetContext {
                    handle: FAKE_THREAD.addr(),
                    flags: CONTEXT_FULL_AMD64,
                    rip: 0x0000_0200_0001_0000,
                    rsp: 0x0000_00A0_001F_EFD8,
                    rax: 0xDEAD_BEEF_CAFE_BABE,
                },
                Event::GetContext {
                    handle: FAKE_THREAD.addr(),
                    flags: CONTEXT_FULL_AMD64,
                },
                Event::Resume {
                    handle: FAKE_THREAD.addr(),
                    prev_count: 1,
                },
                Event::Close {
                    handle: FAKE_THREAD.addr(),
                },
            ]
        );
    }

    #[test]
    fn create_remote_thread_wait_and_error_paths() {
        let mock = MockThreadBackend::new();
        {
            let mut st = mock.state.borrow_mut();
            st.create_results
                .push_back(Ok((FAKE_REMOTE_THREAD, 7777)));
            st.wait_results.push_back(Ok(WAIT_TIMEOUT));
            st.wait_results.push_back(Ok(WAIT_OBJECT_0));
            st.exit_code_results.push_back(Ok(0x0000_0042));
            st.wait_results.push_back(Ok(WAIT_ABANDONED));
            st.wait_results.push_back(Err(ERROR_INVALID_HANDLE));
            st.open_results.push_back(Err(ERROR_ACCESS_DENIED));
        }

        with_backend(Rc::new(mock.clone()), || {
            // Validation guards before OS calls.
            assert_eq!(
                OwnedThreadHandle::open_control(0).unwrap_err(),
                ThreadError::InvalidThreadId(0)
            );
            // SAFETY: Exercising pre-OS validation guards on mock backend.
            unsafe {
                assert_eq!(
                    create_remote_thread(core::ptr::null_mut(), 0x1000, 0, 0).unwrap_err(),
                    ThreadError::InvalidHandle
                );
                assert_eq!(
                    create_remote_thread(INVALID_HANDLE_VALUE, 0x1000, 0, 0).unwrap_err(),
                    ThreadError::InvalidHandle
                );
                assert_eq!(
                    create_remote_thread(FAKE_PROC, 0, 0, 0).unwrap_err(),
                    ThreadError::InvalidStartAddress
                );
                assert_eq!(
                    wait_for_object(core::ptr::null_mut(), 0).unwrap_err(),
                    ThreadError::InvalidHandle
                );
            }

            // Create remote thread (suspended), wait timeout, then signaled + exit code.
            // SAFETY: Mock backend.
            let remote = unsafe {
                create_remote_thread(FAKE_PROC, 0x0000_0200_0001_0000, 0x1234, CREATE_SUSPENDED)
            }
            .expect("create_remote_thread");
            assert_eq!(remote.tid(), Some(7777));
            assert_eq!(remote.as_raw(), FAKE_REMOTE_THREAD);
            assert_eq!(remote.wait_and_exit_code(50), Ok(None));
            assert_eq!(remote.wait_and_exit_code(INFINITE), Ok(Some(0x42)));

            // Abandoned & wait failure cases via standalone helper.
            // SAFETY: Mock backend.
            unsafe {
                assert_eq!(
                    wait_for_object(FAKE_REMOTE_THREAD, 10),
                    Ok(WaitResult::Abandoned)
                );
                assert_eq!(
                    wait_for_object(FAKE_REMOTE_THREAD, 10),
                    Err(ThreadError::WaitFailed {
                        win32_error: ERROR_INVALID_HANDLE,
                    })
                );
            }

            // OpenThread failure does not close a handle.
            assert_eq!(
                OwnedThreadHandle::open_control(888).unwrap_err(),
                ThreadError::OpenFailed {
                    tid: 888,
                    access: THREAD_CONTROL_ACCESS,
                    win32_error: ERROR_ACCESS_DENIED,
                }
            );
        });

        let close_events: Vec<usize> = mock
            .state
            .borrow()
            .events
            .iter()
            .filter_map(|e| match e {
                Event::Close { handle } => Some(*handle),
                _ => None,
            })
            .collect();
        assert_eq!(close_events, vec![FAKE_REMOTE_THREAD.addr()]);

        // Absent backend fails closed.
        let absent = catch_unwind(|| {
            let _ = OwnedThreadHandle::open_control(1);
        });
        let msg = absent.expect_err("must panic without backend");
        let text = msg
            .downcast_ref::<&'static str>()
            .copied()
            .or_else(|| msg.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("");
        assert!(text.contains(ABSENT_BACKEND_PANIC), "got: {text}");
    }
}
