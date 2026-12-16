//! Target-process session state manager for host diagnostics.
//!
//! Coordinates owned target-process handles (`nt::process`), dynamic page-table root (CR3)
//! resolution (`sys::process`), page-aligned locked hypercall memory transfers (`hypercall`),
//! PE32+ export resolution (`sys::dump` + `pe`), tracked remote virtual-memory allocations
//! (`nt::remote_alloc`), bounded remote invocation / scoped thread-context control
//! (`nt::thread`), and LIFO module loading/unloading with deterministic, idempotent teardown.
//!
//! # Drop Order & Safety Invariants
//! - Zero global `static` owners with `Drop`; the active-session registry uses a plain atomic
//!   PID slot (thread-local in `#[cfg(test)]` to isolate parallel unit tests).
//! - [`TargetSession`] is move-only and declares fields in strict teardown order:
//!   `thread_guard` -> `loaded_modules` -> `regions` -> `process_handle` -> metadata/state.
//! - [`TargetSession::close`] is idempotent, restores any suspended/hijacked thread first,
//!   verifies process liveness, skips all remote operations if the target process has exited,
//!   and otherwise unloads recorded modules LIFO before releasing recorded regions LIFO and
//!   closing OS handles. `Drop` delegates to [`TargetSession::close`].

use core::fmt;
use core::mem::size_of;
#[cfg(not(test))]
use core::sync::atomic::{AtomicU32, Ordering};

use shared::hypercall::{HcMemStatus, MAX_MEM_OP_LEN};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Memory::{
    PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
    PAGE_NOCACHE, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOMBINE, PAGE_WRITECOPY,
};

use crate::arch::PAGE_SIZE;
use crate::hypercall::{MemOpError, MemOpErrorKind};
use crate::nt::alloc::VirtualAllocBuf;
use crate::nt::process::{
    OwnedProcessHandle, ProcessBackend, ProcessError, ProcessModule, find_module,
};
use crate::nt::remote_alloc::{RemoteAlloc, RemoteAllocBackend, RemoteAllocError};
use crate::nt::thread::{
    AlignedContext, CONTEXT_FULL_AMD64, INFINITE, OwnedThreadHandle, ThreadBackend, ThreadError,
    create_remote_thread,
};
use crate::sys::kernel::KernelState;
use crate::sys::process::{ProcessResolveError, ResolvedProcess, normalize_cr3};

#[cfg(any(not(test), not(miri)))]
use crate::nt::process::NativeProcessBackend;
#[cfg(any(not(test), not(miri)))]
use crate::nt::remote_alloc::NativeRemoteAllocBackend;
#[cfg(any(not(test), not(miri)))]
use crate::nt::thread::NativeThreadBackend;

/// Default bounded timeout (in milliseconds) for remote invocations.
pub const DEFAULT_INVOKE_TIMEOUT_MS: u32 = 5_000;

const PAGE_SIZE_USIZE: usize = PAGE_SIZE as usize;
const PAGE_MASK_U64: u64 = PAGE_SIZE - 1;
const MAX_MEM_OP_CHUNK: usize = MAX_MEM_OP_LEN as usize;
const MAX_EXPORT_FORWARD_DEPTH: usize = 8;
const HIJACK_STACK_MARGIN: u64 = 0x80;
const HIJACK_MIN_STACK_ADDR: u64 = 0x1000;
const HIJACK_POLL_INTERVAL_MS: u32 = 10;
const HIJACK_SCRATCH_PAGES: usize = 2;
const HIJACK_SCRATCH_SIZE: usize = HIJACK_SCRATCH_PAGES * PAGE_SIZE_USIZE;
const HIJACK_DATA_OFFSET: u64 = PAGE_SIZE;
const HIJACK_DONE_OFFSET: u64 = HIJACK_DATA_OFFSET;
const HIJACK_RETVAL_OFFSET: u64 = HIJACK_DATA_OFFSET + 8;
const EFLAGS_DIRECTION_FLAG: u32 = 1 << 10;

/// Position-independent x64 trampoline stub placed at `scratch_base + 0x0000` (Page 0, RX)
/// paired with the control block `{ done: u64, retval: u64 }` at `scratch_base + 0x1000`
/// (Page 1, RW).
///
/// Entry state established by `SetThreadContext`:
/// - `RIP = scratch_base`
/// - `RSP = aligned_rsp` (`RSP % 16 == 0`, strictly below saved `RSP`)
/// - `RCX = arg` (Win64 1st integer/pointer argument)
/// - `RAX = target_va` (callee address)
/// - `EFlags.DF = 0`
///
/// Instruction layout (33 bytes):
/// - `+0x00` `48 83 EC 20`          `sub rsp, 0x20`                       (32B Win64 shadow space; RSP % 16 == 0)
/// - `+0x04` `FF D0`                `call rax`                            (pushes 8B retaddr -> target sees RSP % 16 == 8)
/// - `+0x06` `48 83 C4 20`          `add rsp, 0x20`                       (release shadow space)
/// - `+0x0A` `48 89 05 F7 0F 00 00` `mov qword ptr [rip + 0x0FF7], rax`   (store 64-bit retval at `+0x1008`)
/// - `+0x11` `B8 01 00 00 00`       `mov eax, 1`                          (zero-extended `rax = 1`)
/// - `+0x16` `48 87 05 E3 0F 00 00` `xchg qword ptr [rip + 0x0FE3], rax`  (atomic barrier store `done = 1` at `+0x1000`)
/// - `+0x1D` `F3 90`                `pause`                               (park loop until controller re-suspends)
/// - `+0x1F` `EB FC`                `jmp short -4`                        (jump back to `+0x1D`)
const HIJACK_TRAMPOLINE_STUB: [u8; 33] = [
    0x48, 0x83, 0xEC, 0x20, // sub rsp, 0x20
    0xFF, 0xD0, // call rax
    0x48, 0x83, 0xC4, 0x20, // add rsp, 0x20
    0x48, 0x89, 0x05, 0xF7, 0x0F, 0x00, 0x00, // mov [rip + 0x0FF7], rax -> +0x1008
    0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
    0x48, 0x87, 0x05, 0xE3, 0x0F, 0x00, 0x00, // xchg [rip + 0x0FE3], rax -> +0x1000
    0xF3, 0x90, // pause
    0xEB, 0xFC, // jmp -4
];

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(cfg!(target_endian = "little"));
    assert!(PAGE_SIZE == 0x1000);
    assert!(PAGE_SIZE_USIZE == 4096);
    assert!(MAX_MEM_OP_CHUNK == 64 * 1024);
    assert!(MAX_MEM_OP_CHUNK.is_multiple_of(PAGE_SIZE_USIZE));
    assert!(HIJACK_TRAMPOLINE_STUB.len() == 33);
    assert!(HIJACK_DATA_OFFSET == 0x1000);
    assert!(HIJACK_DONE_OFFSET == 0x1000);
    assert!(HIJACK_RETVAL_OFFSET == 0x1008);
    // Verify RIP-relative displacements inside `HIJACK_TRAMPOLINE_STUB`.
    assert!(0x11u64 + 0x0FF7 == HIJACK_RETVAL_OFFSET);
    assert!(0x1Du64 + 0x0FE3 == HIJACK_DONE_OFFSET);
};

// ============================================================================
// Single-active-session registry (no static Drop)
// ============================================================================

#[cfg(not(test))]
static ACTIVE_SESSION_PID: AtomicU32 = AtomicU32::new(0);

#[cfg(test)]
thread_local! {
    static ACTIVE_SESSION_PID: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
}

fn try_acquire_session_slot(pid: u32) -> Result<(), u32> {
    debug_assert_ne!(pid, 0);
    #[cfg(not(test))]
    {
        match ACTIVE_SESSION_PID.compare_exchange(0, pid, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => Ok(()),
            Err(active) => Err(active),
        }
    }
    #[cfg(test)]
    {
        ACTIVE_SESSION_PID.with(|slot| {
            let current = slot.get();
            if current == 0 {
                slot.set(pid);
                Ok(())
            } else {
                Err(current)
            }
        })
    }
}

fn release_session_slot(pid: u32) {
    #[cfg(not(test))]
    {
        let _ = ACTIVE_SESSION_PID.compare_exchange(pid, 0, Ordering::AcqRel, Ordering::Acquire);
    }
    #[cfg(test)]
    {
        ACTIVE_SESSION_PID.with(|slot| {
            if slot.get() == pid {
                slot.set(0);
            }
        });
    }
}

/// Returns the PID of the currently active session, if any.
pub fn active_session_pid() -> Option<u32> {
    #[cfg(not(test))]
    let pid = ACTIVE_SESSION_PID.load(Ordering::Acquire);
    #[cfg(test)]
    let pid = ACTIVE_SESSION_PID.with(core::cell::Cell::get);
    (pid != 0).then_some(pid)
}

/// RAII guard holding the active-session slot during [`TargetSession::open`] so any early error
/// or unwind releases the slot automatically.
struct SessionSlotGuard {
    pid: u32,
    armed: bool,
}

impl SessionSlotGuard {
    fn acquire(pid: u32) -> Result<Self, SessionError> {
        try_acquire_session_slot(pid)
            .map(|()| Self { pid, armed: true })
            .map_err(|active_pid| SessionError::SessionAlreadyActive { active_pid })
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SessionSlotGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            release_session_slot(self.pid);
        }
    }
}

// ============================================================================
// Public session state, records, invocation types, teardown report, and errors
// ============================================================================

/// Lifecycle state of a [`TargetSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Session is open, validated, and ready for target operations.
    Active,
    /// Target process has exited (or failed handle-identity verification); remote operations are
    /// refused and [`TargetSession::close`] skips remote teardown while closing local handles.
    TargetExited,
    /// Deterministic teardown is currently executing.
    Closing,
    /// Teardown has completed; all handles are closed and remote operations are refused.
    Closed,
}

/// Observed liveness and process-identity status returned by [`TargetSession::poll_liveness`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLiveness {
    /// Target process is still running and matches the session's recorded creation timestamp.
    Alive,
    /// Target process has exited with `exit_code`.
    Exited { exit_code: u32 },
    /// Creation timestamp observed on the handle no longer matches the session's recorded timestamp.
    IdentityMismatch { expected: u64, observed: u64 },
}

/// Metadata record for a remote virtual-memory region created and owned by a [`TargetSession`].
#[derive(Debug)]
pub struct TrackedRegion {
    alloc: RemoteAlloc,
}

impl TrackedRegion {
    /// Remote virtual base address of this region.
    #[inline]
    pub fn base(&self) -> u64 {
        self.alloc.base()
    }

    /// Requested allocation size in bytes.
    #[inline]
    pub fn size(&self) -> usize {
        self.alloc.size()
    }

    /// Last whole-region Win32 protection flags recorded on this region.
    #[inline]
    pub fn protect(&self) -> u32 {
        self.alloc.protect()
    }

    /// Returns a cloneable metadata snapshot of this tracked region.
    #[inline]
    pub fn snapshot(&self) -> RegionSnapshot {
        RegionSnapshot {
            base: self.base(),
            size: self.size(),
            protect: self.protect(),
        }
    }
}

/// Cloneable metadata snapshot of a tracked remote virtual-memory region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegionSnapshot {
    /// Remote virtual base address of the region.
    pub base: u64,
    /// Requested allocation size in bytes.
    pub size: usize,
    /// Last whole-region Win32 protection flags recorded on this region.
    pub protect: u32,
}

/// Cloneable summary snapshot of an open [`TargetSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStatus {
    /// Target process ID.
    pub pid: u32,
    /// Target process creation timestamp (`FILETIME` as `u64`).
    pub creation_time: u64,
    /// Resolved normalized page-table root (CR3).
    pub cr3: u64,
    /// Kernel virtual address of the target `EPROCESS`.
    pub eprocess: u64,
    /// Main executable module snapshotted during `open`.
    pub main_module: ProcessModule,
    /// Number of modules in the current module snapshot.
    pub module_count: usize,
    /// Number of tracked remote allocations currently owned by the session.
    pub region_count: usize,
    /// Number of DLLs currently recorded as loaded by this session.
    pub loaded_module_count: usize,
    /// Suspended thread ID if a scoped thread-control guard is attached.
    pub suspended_tid: Option<u32>,
    /// Current lifecycle state.
    pub state: SessionState,
}

/// Record of a module loaded into the target process by a [`TargetSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedModuleRecord {
    /// Full or relative path supplied to [`TargetSession::load_module`].
    pub path: String,
    /// Case-insensitive basename component extracted from `path`.
    pub name: String,
    /// Remote `HMODULE` / image base address in the target process.
    pub handle: u64,
}

/// Execution strategy for [`TargetSession::invoke_in_session`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvokeMode {
    /// Default path: create a remote thread (`CreateRemoteThread`) with one argument and wait
    /// with a bounded timeout.
    RemoteThread,
    /// Alternate path: hijack an existing thread `tid` using a scoped suspend/context-restore
    /// guard, call `target_va(arg)` on a 16-byte-aligned stack, wait for completion,
    /// re-suspend, restore the exact saved [`AlignedContext`], and resume.
    ThreadHijack { tid: u32 },
}

/// Parameters for [`TargetSession::invoke_in_session`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvokeRequest {
    /// Entry-point virtual address in the target process.
    pub target_va: u64,
    /// Single 64-bit argument passed in `RCX` / `lpParameter`.
    pub arg: u64,
    /// Bounded timeout in milliseconds (must not be [`INFINITE`]).
    pub timeout_ms: u32,
    /// Execution path to use.
    pub mode: InvokeMode,
}

impl InvokeRequest {
    /// Builds a default remote-thread invocation with [`DEFAULT_INVOKE_TIMEOUT_MS`].
    #[inline]
    pub const fn new(target_va: u64, arg: u64) -> Self {
        Self::remote_thread(target_va, arg, DEFAULT_INVOKE_TIMEOUT_MS)
    }

    /// Builds a remote-thread invocation with an explicit bounded `timeout_ms`.
    #[inline]
    pub const fn remote_thread(target_va: u64, arg: u64, timeout_ms: u32) -> Self {
        Self {
            target_va,
            arg,
            timeout_ms,
            mode: InvokeMode::RemoteThread,
        }
    }

    /// Builds a thread-hijack invocation targeting `tid` with an explicit bounded `timeout_ms`.
    #[inline]
    pub const fn thread_hijack(tid: u32, target_va: u64, arg: u64, timeout_ms: u32) -> Self {
        Self {
            target_va,
            arg,
            timeout_ms,
            mode: InvokeMode::ThreadHijack { tid },
        }
    }
}

/// Result returned by a completed [`TargetSession::invoke_in_session`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvokeResult {
    /// Remote return value (32-bit exit code zero-extended for `RemoteThread`; full 64-bit
    /// `RAX` captured by the trampoline for `ThreadHijack`).
    pub return_value: u64,
    /// Thread ID that executed the invocation, when reported.
    pub tid: Option<u32>,
}

/// Summary report returned by [`TargetSession::close`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TeardownReport {
    /// `true` when the session was already closed (idempotent no-op).
    pub already_closed: bool,
    /// `true` when the target process was observed alive at teardown start.
    pub process_alive: bool,
    /// `true` when all remote teardown operations were skipped because the process had exited.
    pub skipped_remote_ops: bool,
    /// `true` when the session had been marked tainted prior to teardown.
    pub tainted: bool,
    /// `true` when remote module unloads and remote region frees were skipped due to taint.
    pub skipped_tainted: bool,
    /// `true` when an attached scoped thread-control guard was restored during teardown.
    pub thread_restored: bool,
    /// Recorded modules unloaded in LIFO order.
    pub unloaded_modules: Vec<LoadedModuleRecord>,
    /// Base addresses of recorded remote regions released in LIFO order.
    pub freed_regions: Vec<u64>,
    /// Non-fatal teardown errors encountered while completing best-effort cleanup.
    pub errors: Vec<String>,
}

/// Errors returned by [`TargetSession`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// No active [`TargetSession`] is currently open in [`SessionManager`].
    NoActiveSession,
    /// Another [`TargetSession`] is already active.
    SessionAlreadyActive { active_pid: u32 },
    /// Operation requested on a session that is not in [`SessionState::Active`].
    SessionNotActive { state: SessionState },
    /// Error from Win32 process handle/query/Toolhelp operations.
    Process(ProcessError),
    /// Target process is no longer alive.
    ProcessNotAlive { pid: u32 },
    /// Provided [`OwnedProcessHandle`] was bound to a different PID than requested.
    ProcessHandlePidMismatch { expected_pid: u32, handle_pid: u32 },
    /// Observed process creation timestamp did not match the expected creation timestamp.
    ProcessIdentityMismatch {
        pid: u32,
        expected_creation_time: u64,
        observed_creation_time: u64,
    },
    /// Target process is not native 64-bit (e.g. 32-bit WOW64).
    UnsupportedArchitecture { pid: u32 },
    /// Error resolving the target page-table root (CR3) from kernel structures.
    Cr3Resolve(ProcessResolveError),
    /// Resolved CR3 normalized to zero.
    InvalidCr3 { pid: u32, raw_cr3: u64 },
    /// Toolhelp snapshot contained no valid main module entry.
    MainModuleNotFound { pid: u32 },
    /// Main module header read through the resolved CR3 did not validate as x64 PE32+.
    InvalidMainModuleHeader { pid: u32, base: u64 },
    /// Target virtual address range overflowed `u64`.
    AddressOverflow { addr: u64, len: usize },
    /// Page-aligned local staging buffer allocation failed.
    LocalAllocFailed { size: usize },
    /// Page-aligned local staging buffer working-set lock (`VirtualLock`) failed.
    LocalLockFailed { size: usize },
    /// A target page required for a write was not mapped under the session page-table root.
    PageNotPresent { addr: u64, missing_page: u64 },
    /// Hypercall memory read failed.
    MemoryRead {
        addr: u64,
        len: usize,
        source: MemOpError,
    },
    /// Hypercall memory write failed (with `restored` indicating whether any partially written
    /// prefix was successfully rolled back to the pre-write snapshot).
    MemoryWrite {
        addr: u64,
        len: usize,
        source: MemOpError,
        restored: bool,
    },
    /// Requested module was not found in the session module snapshot.
    ModuleNotFound { name: String },
    /// Target module image could not be dumped or parsed as valid PE32+.
    InvalidPeImage { module: String, base: u64 },
    /// Export symbol was not found in the target module's PE export directory.
    ExportNotFound { module: String, symbol: String },
    /// Forwarded export target could not be resolved within the module snapshot / depth bound.
    ForwardedExportUnresolved {
        module: String,
        symbol: String,
        target: String,
    },
    /// Error from `nt::remote_alloc`.
    RemoteAlloc(RemoteAllocError),
    /// Remote region base address is not tracked by this session.
    RegionNotFound { base: u64 },
    /// Error from `nt::thread`.
    Thread(ThreadError),
    /// A scoped thread-control guard is already attached to this session.
    ThreadGuardActive { tid: u32 },
    /// Invocation target address was null.
    InvalidTargetAddress(u64),
    /// Invocation timeout was unbounded (`INFINITE`).
    InvalidTimeout(u32),
    /// Captured thread stack pointer could not safely hold an aligned hijack frame.
    InvalidStackPointer { rsp: u64 },
    /// Remote invocation did not finish within `timeout_ms`.
    InvokeTimeout {
        target_va: u64,
        timeout_ms: u32,
        context_restored: bool,
    },
    /// Module path was empty, lacked a filename component, or contained interior NULs.
    InvalidModulePath { path: String },
    /// Remote `LoadLibraryW` returned null and the module did not appear in the snapshot.
    ModuleLoadFailed { path: String },
    /// Requested module name is not in this session's recorded loaded-module list.
    LoadedModuleNotFound { name: String },
    /// Remote `FreeLibrary` returned `FALSE` (`0`).
    ModuleUnloadFailed { name: String, handle: u64 },
}

impl From<ProcessError> for SessionError {
    #[inline]
    fn from(err: ProcessError) -> Self {
        Self::Process(err)
    }
}

impl From<ProcessResolveError> for SessionError {
    #[inline]
    fn from(err: ProcessResolveError) -> Self {
        Self::Cr3Resolve(err)
    }
}

impl From<RemoteAllocError> for SessionError {
    #[inline]
    fn from(err: RemoteAllocError) -> Self {
        Self::RemoteAlloc(err)
    }
}

impl From<ThreadError> for SessionError {
    #[inline]
    fn from(err: ThreadError) -> Self {
        Self::Thread(err)
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoActiveSession => write!(f, "no active target session"),
            Self::SessionAlreadyActive { active_pid } => {
                write!(f, "target session already active for pid={active_pid}")
            }
            Self::SessionNotActive { state } => {
                write!(f, "target session is not active (state={state:?})")
            }
            Self::Process(err) => write!(f, "process error: {err}"),
            Self::ProcessNotAlive { pid } => write!(f, "target process pid={pid} is not alive"),
            Self::ProcessHandlePidMismatch {
                expected_pid,
                handle_pid,
            } => write!(
                f,
                "process handle PID mismatch: expected pid={expected_pid}, handle pid={handle_pid}"
            ),
            Self::ProcessIdentityMismatch {
                pid,
                expected_creation_time,
                observed_creation_time,
            } => write!(
                f,
                "process identity mismatch for pid={pid}: expected creation_time=0x{expected_creation_time:016x}, observed=0x{observed_creation_time:016x}"
            ),
            Self::UnsupportedArchitecture { pid } => {
                write!(f, "target process pid={pid} is not a native 64-bit process")
            }
            Self::Cr3Resolve(err) => write!(f, "CR3 resolution failed: {err}"),
            Self::InvalidCr3 { pid, raw_cr3 } => write!(
                f,
                "resolved CR3 for pid={pid} normalized to zero (raw=0x{raw_cr3:016x})"
            ),
            Self::MainModuleNotFound { pid } => {
                write!(f, "no valid main module found in snapshot for pid={pid}")
            }
            Self::InvalidMainModuleHeader { pid, base } => write!(
                f,
                "main module header validation failed for pid={pid} at base=0x{base:016x}"
            ),
            Self::AddressOverflow { addr, len } => {
                write!(f, "target address span overflow: addr=0x{addr:016x} len={len}")
            }
            Self::LocalAllocFailed { size } => {
                write!(f, "page-aligned local staging allocation failed (size={size})")
            }
            Self::LocalLockFailed { size } => {
                write!(f, "local staging buffer VirtualLock failed (size={size})")
            }
            Self::PageNotPresent { addr, missing_page } => write!(
                f,
                "target page 0x{missing_page:016x} not present for write at 0x{addr:016x}"
            ),
            Self::MemoryRead { addr, len, source } => {
                write!(f, "read_memory(0x{addr:016x}, len={len}) failed: {source}")
            }
            Self::MemoryWrite {
                addr,
                len,
                source,
                restored,
            } => write!(
                f,
                "write_memory(0x{addr:016x}, len={len}) failed (restored={restored}): {source}"
            ),
            Self::ModuleNotFound { name } => write!(f, "module not found in snapshot: {name}"),
            Self::InvalidPeImage { module, base } => {
                write!(f, "invalid PE32+ image for module {module} at 0x{base:016x}")
            }
            Self::ExportNotFound { module, symbol } => {
                write!(f, "export {symbol} not found in module {module}")
            }
            Self::ForwardedExportUnresolved {
                module,
                symbol,
                target,
            } => write!(
                f,
                "forwarded export {module}!{symbol} -> {target} could not be resolved"
            ),
            Self::RemoteAlloc(err) => write!(f, "remote allocation error: {err}"),
            Self::RegionNotFound { base } => {
                write!(f, "remote region 0x{base:016x} is not recorded in this session")
            }
            Self::Thread(err) => write!(f, "thread error: {err}"),
            Self::ThreadGuardActive { tid } => {
                write!(f, "scoped thread-control guard already active for tid={tid}")
            }
            Self::InvalidTargetAddress(va) => {
                write!(f, "invalid remote invocation target address: 0x{va:016x}")
            }
            Self::InvalidTimeout(ms) => {
                write!(f, "invalid unbounded invocation timeout: {ms} ms")
            }
            Self::InvalidStackPointer { rsp } => {
                write!(f, "invalid thread stack pointer for hijack frame: 0x{rsp:016x}")
            }
            Self::InvokeTimeout {
                target_va,
                timeout_ms,
                context_restored,
            } => write!(
                f,
                "invocation at 0x{target_va:016x} timed out after {timeout_ms} ms (context_restored={context_restored})"
            ),
            Self::InvalidModulePath { path } => write!(f, "invalid module path: {path:?}"),
            Self::ModuleLoadFailed { path } => {
                write!(f, "LoadLibraryW failed for module path: {path}")
            }
            Self::LoadedModuleNotFound { name } => {
                write!(f, "module {name} is not recorded as loaded by this session")
            }
            Self::ModuleUnloadFailed { name, handle } => {
                write!(f, "FreeLibrary failed for module {name} (handle=0x{handle:016x})")
            }
        }
    }
}

impl std::error::Error for SessionError {}

// ============================================================================
// Injectable OS + hypervisor backend trait
// ============================================================================

/// Injectable backend covering all OS (`ProcessBackend`, `RemoteAllocBackend`, `ThreadBackend`),
/// kernel CR3 resolution, hypercall memory-transfer, and polling-delay operations required by
/// [`TargetSession`].
pub trait SessionBackend: ProcessBackend + RemoteAllocBackend + ThreadBackend {
    /// Resolves `pid`'s page-table root (CR3) via `sys::process`.
    ///
    /// # Safety
    /// Caller must uphold the kernel/hypervisor contract of [`crate::sys::process::resolve_process_cr3`].
    unsafe fn resolve_process_cr3(
        &self,
        kernel: &KernelState,
        pid: u32,
    ) -> Result<ResolvedProcess, ProcessResolveError>;

    /// Translates virtual address `va` under page-table root `cr3`, returning `0` if unmapped.
    ///
    /// # Safety
    /// Caller must uphold the hypervisor contract of [`crate::hypercall::translate_va`].
    unsafe fn translate_va(&self, cr3: u64, va: u64) -> u64;

    /// Reads `out.len()` bytes from `(target_cr3, target_addr)` directly into caller-owned,
    /// page-aligned, working-set-locked staging buffer `out` via
    /// [`crate::hypercall::mem_read_locked`].
    ///
    /// # Safety
    /// Caller must uphold the hypervisor and locked-buffer contract of
    /// [`crate::hypercall::mem_read_locked`].
    unsafe fn mem_read(
        &self,
        writer_cr3: u64,
        target_cr3: u64,
        target_addr: u64,
        out: &mut [u8],
    ) -> Result<(), MemOpError>;

    /// Writes `data` directly from a caller-owned, page-aligned, working-set-locked staging
    /// buffer into `(target_cr3, target_addr)` via [`crate::hypercall::mem_write_locked`].
    ///
    /// # Safety
    /// Caller must uphold the hypervisor and locked-buffer contract of
    /// [`crate::hypercall::mem_write_locked`].
    unsafe fn mem_write(
        &self,
        writer_cr3: u64,
        target_cr3: u64,
        target_addr: u64,
        data: &[u8],
    ) -> Result<(), MemOpError>;

    /// Delays execution for up to `ms` milliseconds during bounded completion polling.
    fn sleep_ms(&self, ms: u32);
}

/// Zero-overhead native Windows + Ring -1 hypercall implementation of [`SessionBackend`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NativeSessionBackend;

impl NativeSessionBackend {
    /// Dispatches a read directly into the session's already-allocated, pre-touched,
    /// working-set-locked staging slice without allocating or locking a second buffer.
    ///
    /// # Safety
    /// Caller must uphold [`crate::hypercall::mem_read_locked`].
    #[inline]
    pub(crate) unsafe fn mem_read_staged(
        writer_cr3: u64,
        target_cr3: u64,
        target_addr: u64,
        out: &mut [u8],
    ) -> Result<(), MemOpError> {
        // SAFETY: Forwarded to caller contract (`TargetSession` supplies a locked staging slice).
        unsafe { crate::hypercall::mem_read_locked(writer_cr3, target_cr3, target_addr, out) }
    }

    /// Dispatches a write directly from the session's already-allocated, pre-touched,
    /// working-set-locked staging slice without allocating or locking a second buffer.
    ///
    /// # Safety
    /// Caller must uphold [`crate::hypercall::mem_write_locked`].
    #[inline]
    pub(crate) unsafe fn mem_write_staged(
        writer_cr3: u64,
        target_cr3: u64,
        target_addr: u64,
        data: &[u8],
    ) -> Result<(), MemOpError> {
        // SAFETY: Forwarded to caller contract (`TargetSession` supplies a locked staging slice).
        unsafe { crate::hypercall::mem_write_locked(writer_cr3, target_cr3, target_addr, data) }
    }
}

#[cfg(any(not(test), not(miri)))]
impl ProcessBackend for NativeSessionBackend {
    #[inline]
    fn open_process(&self, desired_access: u32, inherit_handle: bool, pid: u32) -> HANDLE {
        NativeProcessBackend.open_process(desired_access, inherit_handle, pid)
    }

    #[inline]
    unsafe fn close_handle(&self, handle: HANDLE) -> windows_sys::core::BOOL {
        // SAFETY: Forwarded to `NativeProcessBackend`.
        unsafe { NativeProcessBackend.close_handle(handle) }
    }

    #[inline]
    unsafe fn get_exit_code_process(
        &self,
        handle: HANDLE,
        exit_code: &mut u32,
    ) -> windows_sys::core::BOOL {
        // SAFETY: Forwarded to `NativeProcessBackend`.
        unsafe { NativeProcessBackend.get_exit_code_process(handle, exit_code) }
    }

    #[inline]
    unsafe fn wait_for_single_object(&self, handle: HANDLE, timeout_ms: u32) -> u32 {
        // SAFETY: Forwarded to `NativeProcessBackend`.
        unsafe { NativeProcessBackend.wait_for_single_object(handle, timeout_ms) }
    }

    #[inline]
    unsafe fn get_process_times(
        &self,
        handle: HANDLE,
        creation: &mut windows_sys::Win32::Foundation::FILETIME,
        exit: &mut windows_sys::Win32::Foundation::FILETIME,
        kernel: &mut windows_sys::Win32::Foundation::FILETIME,
        user: &mut windows_sys::Win32::Foundation::FILETIME,
    ) -> windows_sys::core::BOOL {
        // SAFETY: Forwarded to `NativeProcessBackend`.
        unsafe {
            NativeProcessBackend.get_process_times(handle, creation, exit, kernel, user)
        }
    }

    #[inline]
    unsafe fn is_wow64_process(
        &self,
        handle: HANDLE,
        is_wow64: &mut windows_sys::core::BOOL,
    ) -> windows_sys::core::BOOL {
        // SAFETY: Forwarded to `NativeProcessBackend`.
        unsafe { NativeProcessBackend.is_wow64_process(handle, is_wow64) }
    }

    #[inline]
    fn get_current_process_id(&self) -> u32 {
        NativeProcessBackend.get_current_process_id()
    }

    #[inline]
    fn create_toolhelp32_snapshot(&self, flags: u32, pid: u32) -> HANDLE {
        NativeProcessBackend.create_toolhelp32_snapshot(flags, pid)
    }

    #[inline]
    unsafe fn module32_first_w(
        &self,
        snapshot: HANDLE,
        entry: &mut windows_sys::Win32::System::Diagnostics::ToolHelp::MODULEENTRY32W,
    ) -> windows_sys::core::BOOL {
        // SAFETY: Forwarded to `NativeProcessBackend`.
        unsafe { NativeProcessBackend.module32_first_w(snapshot, entry) }
    }

    #[inline]
    unsafe fn module32_next_w(
        &self,
        snapshot: HANDLE,
        entry: &mut windows_sys::Win32::System::Diagnostics::ToolHelp::MODULEENTRY32W,
    ) -> windows_sys::core::BOOL {
        // SAFETY: Forwarded to `NativeProcessBackend`.
        unsafe { NativeProcessBackend.module32_next_w(snapshot, entry) }
    }

    #[inline]
    unsafe fn process32_first_w(
        &self,
        snapshot: HANDLE,
        entry: &mut windows_sys::Win32::System::Diagnostics::ToolHelp::PROCESSENTRY32W,
    ) -> windows_sys::core::BOOL {
        // SAFETY: Forwarded to `NativeProcessBackend`.
        unsafe { NativeProcessBackend.process32_first_w(snapshot, entry) }
    }

    #[inline]
    unsafe fn process32_next_w(
        &self,
        snapshot: HANDLE,
        entry: &mut windows_sys::Win32::System::Diagnostics::ToolHelp::PROCESSENTRY32W,
    ) -> windows_sys::core::BOOL {
        // SAFETY: Forwarded to `NativeProcessBackend`.
        unsafe { NativeProcessBackend.process32_next_w(snapshot, entry) }
    }

    #[inline]
    fn get_last_error(&self) -> u32 {
        NativeProcessBackend.get_last_error()
    }
}

#[cfg(any(not(test), not(miri)))]
impl RemoteAllocBackend for NativeSessionBackend {
    #[inline]
    unsafe fn virtual_alloc_ex(
        &self,
        process: HANDLE,
        address: u64,
        size: usize,
        alloc_type: u32,
        protect: u32,
    ) -> Result<u64, u32> {
        // SAFETY: Forwarded to `NativeRemoteAllocBackend`.
        unsafe {
            NativeRemoteAllocBackend.virtual_alloc_ex(process, address, size, alloc_type, protect)
        }
    }

    #[inline]
    unsafe fn virtual_protect_ex(
        &self,
        process: HANDLE,
        address: u64,
        size: usize,
        new_protect: u32,
    ) -> Result<u32, u32> {
        // SAFETY: Forwarded to `NativeRemoteAllocBackend`.
        unsafe { NativeRemoteAllocBackend.virtual_protect_ex(process, address, size, new_protect) }
    }

    #[inline]
    unsafe fn virtual_query_ex(
        &self,
        process: HANDLE,
        address: u64,
    ) -> Result<crate::nt::remote_alloc::RemoteMemoryInfo, u32> {
        // SAFETY: Forwarded to `NativeRemoteAllocBackend`.
        unsafe { NativeRemoteAllocBackend.virtual_query_ex(process, address) }
    }

    #[inline]
    unsafe fn virtual_free_ex(
        &self,
        process: HANDLE,
        address: u64,
        size: usize,
        free_type: u32,
    ) -> Result<(), u32> {
        // SAFETY: Forwarded to `NativeRemoteAllocBackend`.
        unsafe { NativeRemoteAllocBackend.virtual_free_ex(process, address, size, free_type) }
    }

    #[inline]
    unsafe fn read_process_memory(
        &self,
        process: HANDLE,
        address: u64,
        out: &mut [u8],
    ) -> Result<usize, u32> {
        // SAFETY: Forwarded to `NativeRemoteAllocBackend`.
        unsafe { NativeRemoteAllocBackend.read_process_memory(process, address, out) }
    }

    #[inline]
    unsafe fn write_process_memory(
        &self,
        process: HANDLE,
        address: u64,
        data: &[u8],
    ) -> Result<usize, u32> {
        // SAFETY: Forwarded to `NativeRemoteAllocBackend`.
        unsafe { NativeRemoteAllocBackend.write_process_memory(process, address, data) }
    }
}

#[cfg(any(not(test), not(miri)))]
impl ThreadBackend for NativeSessionBackend {
    #[inline]
    fn open_thread(
        &self,
        desired_access: u32,
        inherit_handle: bool,
        tid: u32,
    ) -> Result<HANDLE, u32> {
        NativeThreadBackend.open_thread(desired_access, inherit_handle, tid)
    }

    #[inline]
    unsafe fn close_handle(&self, handle: HANDLE) -> windows_sys::core::BOOL {
        // SAFETY: Forwarded to `NativeThreadBackend`.
        unsafe { NativeThreadBackend.close_handle(handle) }
    }

    #[inline]
    unsafe fn suspend_thread(&self, handle: HANDLE) -> Result<u32, u32> {
        // SAFETY: Forwarded to `NativeThreadBackend`.
        unsafe { NativeThreadBackend.suspend_thread(handle) }
    }

    #[inline]
    unsafe fn resume_thread(&self, handle: HANDLE) -> Result<u32, u32> {
        // SAFETY: Forwarded to `NativeThreadBackend`.
        unsafe { NativeThreadBackend.resume_thread(handle) }
    }

    #[inline]
    unsafe fn get_thread_context(
        &self,
        handle: HANDLE,
        ctx: &mut AlignedContext,
    ) -> Result<(), u32> {
        // SAFETY: Forwarded to `NativeThreadBackend`.
        unsafe { NativeThreadBackend.get_thread_context(handle, ctx) }
    }

    #[inline]
    unsafe fn set_thread_context(
        &self,
        handle: HANDLE,
        ctx: &AlignedContext,
    ) -> Result<(), u32> {
        // SAFETY: Forwarded to `NativeThreadBackend`.
        unsafe { NativeThreadBackend.set_thread_context(handle, ctx) }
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
        // SAFETY: Forwarded to `NativeThreadBackend`.
        unsafe {
            NativeThreadBackend.create_remote_thread(
                process,
                stack_size,
                start_address,
                parameter,
                creation_flags,
            )
        }
    }

    #[inline]
    unsafe fn wait_for_single_object(
        &self,
        handle: HANDLE,
        timeout_ms: u32,
    ) -> Result<u32, u32> {
        // SAFETY: Forwarded to `NativeThreadBackend`.
        unsafe { NativeThreadBackend.wait_for_single_object(handle, timeout_ms) }
    }

    #[inline]
    unsafe fn get_exit_code_thread(&self, handle: HANDLE) -> Result<u32, u32> {
        // SAFETY: Forwarded to `NativeThreadBackend`.
        unsafe { NativeThreadBackend.get_exit_code_thread(handle) }
    }
}

#[cfg(any(not(test), not(miri)))]
impl SessionBackend for NativeSessionBackend {
    #[inline]
    unsafe fn resolve_process_cr3(
        &self,
        kernel: &KernelState,
        pid: u32,
    ) -> Result<ResolvedProcess, ProcessResolveError> {
        // SAFETY: Caller upholds the hypervisor/kernel contract of `resolve_process_cr3`.
        unsafe { crate::sys::process::resolve_process_cr3(kernel, pid) }
    }

    #[inline]
    unsafe fn translate_va(&self, cr3: u64, va: u64) -> u64 {
        // SAFETY: Caller upholds the hypervisor contract of `hypercall::translate_va`.
        unsafe { crate::hypercall::translate_va(cr3, va) }
    }

    #[inline]
    unsafe fn mem_read(
        &self,
        writer_cr3: u64,
        target_cr3: u64,
        target_addr: u64,
        out: &mut [u8],
    ) -> Result<(), MemOpError> {
        // SAFETY: Caller supplies a page-aligned, pre-touched, working-set-locked staging buffer
        // and upholds the hypervisor contract of `hypercall::mem_read_locked`.
        unsafe { Self::mem_read_staged(writer_cr3, target_cr3, target_addr, out) }
    }

    #[inline]
    unsafe fn mem_write(
        &self,
        writer_cr3: u64,
        target_cr3: u64,
        target_addr: u64,
        data: &[u8],
    ) -> Result<(), MemOpError> {
        // SAFETY: Caller supplies a page-aligned, pre-touched, working-set-locked staging buffer
        // and upholds the hypervisor contract of `hypercall::mem_write_locked`.
        unsafe { Self::mem_write_staged(writer_cr3, target_cr3, target_addr, data) }
    }

    #[inline]
    fn sleep_ms(&self, ms: u32) {
        if ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(u64::from(ms)));
        }
    }
}

#[cfg(not(test))]
type ActiveBackendHandle = NativeSessionBackend;

#[cfg(test)]
type ActiveBackendHandle = test_backend::InstalledSessionBackend;

#[cfg(not(test))]
#[inline]
fn acquire_backend() -> ActiveBackendHandle {
    NativeSessionBackend
}

#[cfg(test)]
#[inline]
fn acquire_backend() -> ActiveBackendHandle {
    test_backend::active_backend()
}

// ============================================================================
// Scoped thread-control guard (owned by TargetSession)
// ============================================================================

/// Move-only RAII guard owning a target thread handle (`OwnedThreadHandle`), its suspend state,
/// and the exact `CONTEXT_FULL_AMD64` snapshot captured upon acquisition.
///
/// On [`Self::restore`] or `Drop` (including panic unwind), ensures any modified context is
/// restored via `SetThreadContext` while suspended and the thread is resumed before closing the
/// thread handle.
pub struct ThreadControlGuard {
    tid: u32,
    thread: OwnedThreadHandle,
    saved_context: AlignedContext,
    context_modified: bool,
    suspended: bool,
    active: bool,
}

impl fmt::Debug for ThreadControlGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ThreadControlGuard")
            .field("tid", &self.tid)
            .field("suspended", &self.suspended)
            .field("context_modified", &self.context_modified)
            .field("active", &self.active)
            .finish()
    }
}

impl ThreadControlGuard {
    /// Opens `tid` with control rights, suspends it, and captures its full x64 context.
    ///
    /// If capturing the context fails, the thread is immediately resumed before returning.
    fn acquire(tid: u32) -> Result<Self, SessionError> {
        let thread = OwnedThreadHandle::open_control(tid)?;
        let guard = thread.suspend_guard()?;
        let saved_context = guard.get_context(CONTEXT_FULL_AMD64)?;
        // Transfer suspend ownership from `SuspendGuard` to `ThreadControlGuard` without resuming.
        // We do this cleanly by leaking zero handles: `SuspendGuard` only holds a `&OwnedThreadHandle`
        // and a bool flag, so `mem::forget` leaves the OS suspend count at +1 now owned by `Self`.
        core::mem::forget(guard);
        Ok(Self {
            tid,
            thread,
            saved_context,
            context_modified: false,
            suspended: true,
            active: true,
        })
    }

    /// Thread ID controlled by this guard.
    #[inline]
    pub fn tid(&self) -> u32 {
        self.tid
    }

    /// Returns the original `CONTEXT_FULL_AMD64` captured when the thread was suspended.
    #[inline]
    pub fn saved_context(&self) -> &AlignedContext {
        &self.saved_context
    }

    /// Returns `true` if this guard currently holds the thread suspended.
    #[inline]
    pub fn is_suspended(&self) -> bool {
        self.suspended
    }

    /// Returns `true` if this guard has modified the thread's context since acquisition.
    #[inline]
    pub fn is_context_modified(&self) -> bool {
        self.context_modified
    }

    /// Applies `ctx` to the guarded suspended thread and records that the original saved context
    /// must be restored before resuming.
    pub fn set_context(&mut self, ctx: &AlignedContext) -> Result<(), SessionError> {
        if !self.suspended {
            let _ = self.thread.suspend()?;
            self.suspended = true;
        }
        self.thread.set_context(ctx)?;
        self.context_modified = true;
        Ok(())
    }

    /// Restores the saved context (if modified) and resumes the thread, propagating any OS error.
    pub fn restore(mut self) -> Result<(), SessionError> {
        if !self.active {
            return Ok(());
        }
        self.active = false;

        if self.context_modified {
            if !self.suspended {
                let _ = self.thread.suspend()?;
                self.suspended = true;
            }
            let set_res = self.thread.set_context(&self.saved_context);
            if set_res.is_ok() {
                self.context_modified = false;
            }
            let resume_res = if self.suspended {
                self.suspended = false;
                self.thread.resume()
            } else {
                Ok(0)
            };
            set_res?;
            resume_res?;
            return Ok(());
        }

        if self.suspended {
            self.suspended = false;
            let _ = self.thread.resume()?;
        }
        Ok(())
    }

    /// Disarms remote restoration so dropping this guard only closes the local OS thread handle
    /// (used when the target process has already terminated).
    fn disarm_without_remote_ops(&mut self) {
        self.active = false;
        self.suspended = false;
        self.context_modified = false;
    }
}

impl Drop for ThreadControlGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;

        if self.context_modified {
            if !self.suspended && self.thread.suspend().is_ok() {
                self.suspended = true;
            }
            if self.suspended {
                let _ = self.thread.set_context(&self.saved_context);
                self.context_modified = false;
            }
        }

        if self.suspended {
            self.suspended = false;
            let _ = self.thread.resume();
        }
    }
}

/// Scoped RAII guard used inside [`TargetSession::invoke_thread_hijack`] to guarantee that a
/// hijacked thread is re-suspended, restored to its exact saved [`AlignedContext`], and resumed
/// even on timeout or panic unwind, and that the remote trampoline scratch region is freed ONLY
/// after `SetThreadContext` has successfully redirected execution back to the saved context.
struct HijackRestoreGuard<'a> {
    thread: &'a OwnedThreadHandle,
    saved_ctx: AlignedContext,
    scratch: Option<RemoteAlloc>,
    context_live: bool,
    thread_suspended: bool,
}

impl HijackRestoreGuard<'_> {
    fn restore_and_cleanup(mut self) -> Result<(), SessionError> {
        if !self.context_live {
            return Ok(());
        }
        self.context_live = false;

        let restore_result: Result<(), ThreadError> = if self.thread_suspended {
            self.thread_suspended = false;
            let set_res = self.thread.set_context(&self.saved_ctx);
            let resume_res = self.thread.resume();
            set_res.and_then(|()| resume_res.map(|_| ()))
        } else {
            let re_guard = self.thread.suspend_guard()?;
            match re_guard.set_context(&self.saved_ctx) {
                Ok(()) => re_guard.resume().map(|_| ()),
                Err(err) => {
                    // `re_guard` drops here and resumes the thread; keep scratch intact so the
                    // thread does not fault on an unmapped `.park` loop.
                    drop(re_guard);
                    Err(err)
                }
            }
        };

        if let Some(mut scratch) = self.scratch.take() {
            if restore_result.is_ok() {
                let _ = scratch.free();
            } else {
                // Conservatively retain remote scratch pages if context restore failed so the
                // target thread cannot fault on unmapped trampoline code.
                let _ = scratch.release();
            }
        }

        restore_result.map_err(SessionError::from)
    }
}

impl Drop for HijackRestoreGuard<'_> {
    fn drop(&mut self) {
        if !self.context_live {
            return;
        }
        self.context_live = false;

        let restored = if self.thread_suspended {
            self.thread_suspended = false;
            let ok = self.thread.set_context(&self.saved_ctx).is_ok();
            let _ = self.thread.resume();
            ok
        } else {
            match self.thread.suspend_guard() {
                Ok(re_guard) => {
                    let ok = re_guard.set_context(&self.saved_ctx).is_ok();
                    let _ = re_guard.resume();
                    ok
                }
                Err(_) => false,
            }
        };

        if let Some(mut scratch) = self.scratch.take() {
            if restored {
                let _ = scratch.free();
            } else {
                let _ = scratch.release();
            }
        }
    }
}

// ============================================================================
// Pure helpers (page math, locked staging buffer, stack alignment, path parsing)
// ============================================================================

#[inline]
fn checked_last_byte(addr: u64, len: usize) -> Option<u64> {
    let last_off = (len as u64).checked_sub(1)?;
    addr.checked_add(last_off)
}

/// Policy controlling read-only OS `ReadProcessMemory` fallback when a hypercall memory read
/// encounters a non-present target page or returns a short byte count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadFallbackPolicy {
    /// Strict hypercall-only read with zero `ReadProcessMemory` fallback (used for pre-write
    /// snapshots inside `write_memory_core` so writes never weaken missing-page guarantees).
    HypercallOnly,
    /// Fault missing pages in via `ReadProcessMemory`, then retry the hypercall under `target_cr3`
    /// to verify that the candidate page-table root actually translates the target pages (used by
    /// CR3 validation during `open` and `refresh_cr3`).
    FaultAndRetryHypercall,
    /// Fall back to read-only `ReadProcessMemory` for the unread tail of a chunk on non-present /
    /// short-count hypercall reads so Windows faults paged-out pages into the working set and
    /// delivers the requested bytes.
    ReadProcessMemoryFallback,
}

/// Returns `true` when `err` indicates a hypercall read hit a non-present / paged-out target page
/// (`TargetTranslationFailed`) or returned a short `Ok` byte count (`actual < expected`).
///
/// Unacknowledged (`AttachmentNotPresent`), local staging, invalid-argument, unknown-status,
/// buffer-translation, and over-length errors are NOT eligible for OS fallback.
#[inline]
const fn is_non_present_read_error(err: &MemOpError) -> bool {
    matches!(
        err.kind,
        MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed)
    ) || matches!(
        err.kind,
        MemOpErrorKind::UnexpectedByteCount { expected, actual } if actual < expected
    )
}

/// Returns `true` when `protect` permits a valid (`P = 1`) hardware PTE on x86-64 Windows.
///
/// `PAGE_NOACCESS` and `PAGE_GUARD` intentionally keep hardware PTEs not-present (`P = 0`), and
/// touching a `PAGE_GUARD` page would consume its one-shot guard exception.
#[inline]
const fn is_presentable_protect(protect: u32) -> bool {
    if (protect & PAGE_GUARD) != 0 {
        return false;
    }
    matches!(
        protect & 0xFF,
        PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY
            | PAGE_EXECUTE
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY
    )
}

/// Returns `true` when `WriteProcessMemory` can directly fault and write to pages with `protect`
/// without temporarily switching protection to `PAGE_READWRITE`.
#[inline]
const fn is_directly_writable_protect(protect: u32) -> bool {
    if (protect & PAGE_GUARD) != 0 {
        return false;
    }
    matches!(protect & 0xFF, PAGE_READWRITE | PAGE_EXECUTE_READWRITE)
}

/// Builds a temporary writable protection preserving cacheability modifiers from `orig_protect`.
#[inline]
const fn temp_writable_protect(orig_protect: u32) -> u32 {
    PAGE_READWRITE | (orig_protect & (PAGE_NOCACHE | PAGE_WRITECOMBINE))
}

/// Faults every 4 KiB page of `buf` into hardware PTEs via volatile zero stores before locking
/// or passing the buffer to Ring -1 hypercalls.
fn touch_pages_zero(buf: &mut [u8]) {
    let base_ptr = buf.as_mut_ptr();
    for page_off in (0..buf.len()).step_by(PAGE_SIZE_USIZE) {
        // SAFETY: `page_off < buf.len()` lies strictly inside the uniquely borrowed slice.
        unsafe {
            core::ptr::write_volatile(base_ptr.add(page_off), 0u8);
        }
    }
}

/// Touches every 4 KiB page of `buf` via volatile read-modify-write preserving payload bytes
/// immediately before a Ring -1 write hypercall.
fn touch_pages_preserve(buf: &mut [u8]) {
    let base_ptr = buf.as_mut_ptr();
    for page_off in (0..buf.len()).step_by(PAGE_SIZE_USIZE) {
        // SAFETY: `page_off < buf.len()` lies strictly inside the uniquely borrowed slice.
        unsafe {
            let ptr = base_ptr.add(page_off);
            let byte = core::ptr::read_volatile(ptr);
            core::ptr::write_volatile(ptr, byte);
        }
    }
}

/// Allocates a page-aligned, page-rounded [`VirtualAllocBuf`], pre-touches every 4 KiB page,
/// and locks it into the process working set via `VirtualLock`.
fn prepare_locked_staging(chunk_len: usize) -> Result<VirtualAllocBuf, SessionError> {
    debug_assert!((1..=MAX_MEM_OP_CHUNK).contains(&chunk_len));
    let alloc_len = chunk_len.next_multiple_of(PAGE_SIZE_USIZE);
    let mut staging =
        VirtualAllocBuf::new(alloc_len).ok_or(SessionError::LocalAllocFailed { size: alloc_len })?;

    {
        let Some(dst) = staging.try_as_mut_slice() else {
            return Err(SessionError::LocalAllocFailed { size: alloc_len });
        };
        touch_pages_zero(dst);
    }

    if !staging.lock() {
        return Err(SessionError::LocalLockFailed { size: alloc_len });
    }

    debug_assert_eq!(staging.as_ptr().addr() % PAGE_SIZE_USIZE, 0);
    Ok(staging)
}

/// Computes a 16-byte-aligned stack pointer strictly below `orig_rsp` with a 128-byte safety
/// cushion so the trampoline's `sub rsp, 0x20; call rax` delivers Win64-compliant `RSP % 16 == 8`
/// on callee entry while leaving everything at and above `orig_rsp` untouched.
fn align_hijack_rsp(orig_rsp: u64) -> Result<u64, SessionError> {
    let below = orig_rsp
        .checked_sub(HIJACK_STACK_MARGIN)
        .ok_or(SessionError::InvalidStackPointer { rsp: orig_rsp })?;
    let aligned = below & !0xFu64;
    if aligned < HIJACK_MIN_STACK_ADDR {
        return Err(SessionError::InvalidStackPointer { rsp: orig_rsp });
    }
    debug_assert_eq!(aligned % 16, 0);
    debug_assert!(aligned < orig_rsp);
    Ok(aligned)
}

/// Extracts and validates the module filename component from a Windows path.
fn validate_and_extract_module_name(path: &str) -> Result<String, SessionError> {
    if path.is_empty() || path.contains('\0') {
        return Err(SessionError::InvalidModulePath {
            path: path.to_owned(),
        });
    }
    let name = path.rsplit(['\\', '/']).next().unwrap_or("");
    if name.is_empty() {
        return Err(SessionError::InvalidModulePath {
            path: path.to_owned(),
        });
    }
    Ok(name.to_owned())
}

/// Reads a NUL-terminated ASCII string from `image` starting at byte offset `rva`.
fn read_ascii_cstr(image: &[u8], rva: u32) -> Option<&str> {
    let start = usize::try_from(rva).ok()?;
    let tail = image.get(start..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    core::str::from_utf8(&tail[..nul]).ok()
}

/// Resolves a module name from a Toolhelp snapshot case-insensitively (matching basename first,
/// then full path when a path separator is present).
fn lookup_module_in_slice<'a>(
    modules: &'a [ProcessModule],
    name: &str,
) -> Option<&'a ProcessModule> {
    if name.is_empty() {
        return None;
    }
    if let Some(m) = find_module(modules, name) {
        return Some(m);
    }
    if name.contains(['\\', '/']) {
        return modules
            .iter()
            .find(|m| m.path.eq_ignore_ascii_case(name));
    }
    None
}

// ============================================================================
// TargetSession
// ============================================================================

/// Move-only target-process diagnostic session manager.
///
/// Field declaration order is load-bearing as defense-in-depth alongside [`Drop`]:
/// 1. `thread_guard` (restores any suspended thread first)
/// 2. `loaded_modules` (metadata of modules loaded through this session)
/// 3. `regions` (remote allocations released strictly before closing `process_handle`)
/// 4. `process_handle` (owned Win32 process handle)
/// 5. session identity, CR3, module snapshot, lifecycle state, and test backend handle.
pub struct TargetSession {
    thread_guard: Option<ThreadControlGuard>,
    loaded_modules: Vec<LoadedModuleRecord>,
    regions: Vec<TrackedRegion>,
    process_handle: Option<OwnedProcessHandle>,
    pid: u32,
    creation_time: u64,
    cr3: u64,
    writer_cr3: u64,
    eprocess: u64,
    main_module: ProcessModule,
    modules: Vec<ProcessModule>,
    state: SessionState,
    exit_code: Option<u32>,
    taint_reason: Option<String>,
    slot_held: bool,
    #[cfg(test)]
    backend: ActiveBackendHandle,
}

impl fmt::Debug for TargetSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TargetSession")
            .field("pid", &self.pid)
            .field("creation_time", &self.creation_time)
            .field("cr3", &format_args!("0x{:016x}", self.cr3))
            .field("eprocess", &format_args!("0x{:016x}", self.eprocess))
            .field("main_module", &self.main_module.name)
            .field("module_count", &self.modules.len())
            .field("region_count", &self.regions.len())
            .field("loaded_module_count", &self.loaded_modules.len())
            .field("thread_guard_active", &self.thread_guard.is_some())
            .field("tainted", &self.taint_reason.is_some())
            .field("exit_code", &self.exit_code)
            .field("state", &self.state)
            .finish()
    }
}

impl TargetSession {
    #[cfg(not(test))]
    #[inline]
    fn backend_ref(&self) -> &NativeSessionBackend {
        &NativeSessionBackend
    }

    #[cfg(test)]
    #[inline]
    fn backend_ref(&self) -> &dyn SessionBackend {
        self.backend.backend.as_ref()
    }

    #[cfg(not(test))]
    #[inline]
    fn with_backends<R>(&self, f: impl FnOnce() -> R) -> R {
        f()
    }

    #[cfg(test)]
    fn with_backends<R>(&self, f: impl FnOnce() -> R) -> R {
        test_backend::with_installed(self.backend.clone(), f)
    }

    #[cfg(not(test))]
    #[inline]
    fn with_backends_mut<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        f(self)
    }

    #[cfg(test)]
    fn with_backends_mut<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        let backend = self.backend.clone();
        test_backend::with_installed(backend, || f(self))
    }

    /// Opens and validates a diagnostic session targeting `pid`.
    ///
    /// Performs the full admission pipeline:
    /// 1. Refuses PID `0` and refuses a second session while another session is active.
    /// 2. Opens an owned process handle with [`crate::nt::process::TARGET_SESSION_ACCESS`].
    /// 3. Verifies the process is alive and native 64-bit (not WOW64), recording creation time.
    /// 4. Resolves the target page-table root (CR3) via `sys::process`.
    /// 5. Snapshots loaded modules and identifies the main executable module.
    /// 6. Validates the resolved CR3 by reading the main module's PE32+ header through the
    ///    session's own page-aligned locked read path and checking `pe::ImageRef::is_x64`.
    /// 7. Marks the session [`SessionState::Active`].
    pub fn open(kernel: &KernelState, pid: u32) -> Result<Self, SessionError> {
        if pid == 0 {
            return Err(SessionError::Process(ProcessError::InvalidPid(pid)));
        }

        let mut slot_guard = SessionSlotGuard::acquire(pid)?;
        let backend = acquire_backend();

        #[cfg(not(test))]
        let open_inner = || {
            let process_handle = OwnedProcessHandle::open_session(pid)?;
            Self::open_from_handle_with_backend(&backend, kernel, pid, process_handle, None)
        };
        #[cfg(test)]
        let open_inner = || {
            test_backend::with_installed(backend.clone(), || {
                let process_handle = OwnedProcessHandle::open_session(pid)?;
                Self::open_from_handle_with_backend(&backend, kernel, pid, process_handle, None)
            })
        };

        let mut session = open_inner()?;
        slot_guard.disarm();
        session.slot_held = true;
        session.state = SessionState::Active;
        Ok(session)
    }

    /// Opens and validates a diagnostic session from an already-owned [`OwnedProcessHandle`]
    /// without calling `OpenProcess` by PID.
    ///
    /// When `expected_creation_time` is `Some(expected)`, verifies that the handle's observed
    /// creation timestamp matches `expected` before resolving CR3 or admitting the session.
    pub fn open_with_handle(
        kernel: &KernelState,
        pid: u32,
        handle: OwnedProcessHandle,
        expected_creation_time: Option<u64>,
    ) -> Result<Self, SessionError> {
        if pid == 0 {
            return Err(SessionError::Process(ProcessError::InvalidPid(pid)));
        }
        if handle.pid() != pid {
            return Err(SessionError::ProcessHandlePidMismatch {
                expected_pid: pid,
                handle_pid: handle.pid(),
            });
        }

        let mut slot_guard = SessionSlotGuard::acquire(pid)?;
        let backend = acquire_backend();

        #[cfg(not(test))]
        let open_inner = || {
            Self::open_from_handle_with_backend(
                &backend,
                kernel,
                pid,
                handle,
                expected_creation_time,
            )
        };
        #[cfg(test)]
        let open_inner = || {
            test_backend::with_installed(backend.clone(), || {
                Self::open_from_handle_with_backend(
                    &backend,
                    kernel,
                    pid,
                    handle,
                    expected_creation_time,
                )
            })
        };

        let mut session = open_inner()?;
        slot_guard.disarm();
        session.slot_held = true;
        session.state = SessionState::Active;
        Ok(session)
    }

    fn open_from_handle_with_backend(
        backend: &ActiveBackendHandle,
        kernel: &KernelState,
        pid: u32,
        process_handle: OwnedProcessHandle,
        expected_creation_time: Option<u64>,
    ) -> Result<Self, SessionError> {
        #[cfg(not(test))]
        let backend_dyn: &NativeSessionBackend = backend;
        #[cfg(test)]
        let backend_dyn: &dyn SessionBackend = backend.backend.as_ref();

        if !process_handle.is_alive()? {
            return Err(SessionError::ProcessNotAlive { pid });
        }
        if !process_handle.is_64bit()? {
            return Err(SessionError::UnsupportedArchitecture { pid });
        }
        let creation_time = process_handle.creation_time()?;
        if let Some(expected) = expected_creation_time
            && creation_time != expected
        {
            return Err(SessionError::ProcessIdentityMismatch {
                pid,
                expected_creation_time: expected,
                observed_creation_time: creation_time,
            });
        }

        // SAFETY: Caller invokes `TargetSession::open` / `open_with_handle` against an initialized
        // `KernelState` under the active Ring -1 attachment (or installed host mock backend).
        let resolved = unsafe { backend_dyn.resolve_process_cr3(kernel, pid) }?;
        let cr3 = normalize_cr3(resolved.cr3);
        if cr3 == 0 {
            return Err(SessionError::InvalidCr3 {
                pid,
                raw_cr3: resolved.raw_directory_table_base,
            });
        }

        let modules = process_handle.enumerate_modules()?;
        let main_module = modules
            .first()
            .filter(|m| m.base != 0)
            .cloned()
            .ok_or(SessionError::MainModuleNotFound { pid })?;

        let writer_cr3 = normalize_cr3(kernel.user_cr3);

        // Construct in `Closed` (not yet `Active`, `slot_held = false`) so we can validate the
        // resolved page-table root through the session's own read path while ensuring any error
        // cleanly drops `OwnedProcessHandle` without running full remote teardown.
        let session = Self {
            thread_guard: None,
            loaded_modules: Vec::new(),
            regions: Vec::new(),
            process_handle: Some(process_handle),
            pid,
            creation_time,
            cr3,
            writer_cr3,
            eprocess: resolved.eprocess,
            main_module,
            modules,
            state: SessionState::Closed,
            exit_code: None,
            taint_reason: None,
            slot_held: false,
            #[cfg(test)]
            backend: backend.clone(),
        };

        let mut header_probe = [0u8; PAGE_SIZE_USIZE];
        session.read_memory_with_cr3_policy(
            session.writer_cr3,
            session.cr3,
            session.main_module.base,
            &mut header_probe,
            ReadFallbackPolicy::FaultAndRetryHypercall,
        )?;

        let Some(pe_hdr) = pe::ImageRef::from_bytes(&header_probe) else {
            return Err(SessionError::InvalidMainModuleHeader {
                pid,
                base: session.main_module.base,
            });
        };
        if !pe_hdr.is_x64() {
            return Err(SessionError::InvalidMainModuleHeader {
                pid,
                base: session.main_module.base,
            });
        }

        // Verify process is still alive after header validation before committing `Active`.
        if !session.is_process_alive()? {
            return Err(SessionError::ProcessNotAlive { pid });
        }

        Ok(session)
    }

    // ------------------------------------------------------------------------
    // Accessors
    // ------------------------------------------------------------------------

    /// Target process ID.
    #[inline]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Target process creation timestamp (`FILETIME` as `u64`), useful for PID-reuse detection.
    #[inline]
    pub fn creation_time(&self) -> u64 {
        self.creation_time
    }

    /// Resolved normalized page-table root (physical PML4 base address, CR3).
    #[inline]
    pub fn cr3(&self) -> u64 {
        self.cr3
    }

    /// Kernel virtual address of the target `EPROCESS` resolved during [`Self::open`].
    #[inline]
    pub fn eprocess(&self) -> u64 {
        self.eprocess
    }

    /// Current lifecycle state of this session.
    #[inline]
    pub fn state(&self) -> SessionState {
        self.state
    }

    /// Main executable module snapshotted during [`Self::open`].
    #[inline]
    pub fn main_module(&self) -> &ProcessModule {
        &self.main_module
    }

    /// Current snapshotted module table.
    #[inline]
    pub fn modules(&self) -> &[ProcessModule] {
        &self.modules
    }

    /// Remote virtual-memory regions currently recorded and owned by this session.
    #[inline]
    pub fn regions(&self) -> &[TrackedRegion] {
        &self.regions
    }

    /// Modules currently recorded as loaded by this session (in load order; teardown is LIFO).
    #[inline]
    pub fn loaded_modules(&self) -> &[LoadedModuleRecord] {
        &self.loaded_modules
    }

    /// Returns the attached scoped thread-control guard, if any.
    #[inline]
    pub fn thread_guard(&self) -> Option<&ThreadControlGuard> {
        self.thread_guard.as_ref()
    }

    /// Returns a mutable reference to the attached scoped thread-control guard, if any.
    #[inline]
    pub fn thread_guard_mut(&mut self) -> Option<&mut ThreadControlGuard> {
        self.thread_guard.as_mut()
    }

    /// Returns the owned process handle while the session has not closed it.
    #[inline]
    pub fn process_handle(&self) -> Option<&OwnedProcessHandle> {
        self.process_handle.as_ref()
    }

    /// Returns the recorded target process exit code once [`Self::poll_liveness`] observes exit.
    #[inline]
    pub fn exit_code(&self) -> Option<u32> {
        self.exit_code
    }

    /// Returns `true` if this session has been marked tainted (remote module unloads and remote
    /// memory frees will be skipped during [`Self::close`]).
    #[inline]
    pub fn is_tainted(&self) -> bool {
        self.taint_reason.is_some()
    }

    /// Returns the recorded root-cause taint reason, if this session is tainted.
    #[inline]
    pub fn taint_reason(&self) -> Option<&str> {
        self.taint_reason.as_deref()
    }

    /// Marks this session as tainted with `reason`.
    ///
    /// Preserves the first recorded root-cause reason if the session is already tainted.
    /// When tainted, [`Self::close`] will not invoke `FreeLibrary` or `VirtualFreeEx` on remote
    /// resources so wedged/in-flight target threads are never freed out from under them.
    pub fn mark_tainted(&mut self, reason: impl Into<String>) {
        if self.taint_reason.is_none() {
            self.taint_reason = Some(reason.into());
        }
    }

    /// Polls target process liveness and identity against the session's owned process handle.
    ///
    /// - Returns [`SessionLiveness::Alive`] when the process is still running and matches the
    ///   recorded creation timestamp.
    /// - Returns [`SessionLiveness::Exited`] and transitions state to [`SessionState::TargetExited`]
    ///   when the process has terminated.
    /// - Returns [`SessionLiveness::IdentityMismatch`] and transitions state to
    ///   [`SessionState::TargetExited`] when the observed creation timestamp no longer matches.
    pub fn poll_liveness(&mut self) -> Result<SessionLiveness, SessionError> {
        match self.state {
            SessionState::Closing | SessionState::Closed => {
                return Err(SessionError::SessionNotActive { state: self.state });
            }
            SessionState::TargetExited => {
                if let Some(exit_code) = self.exit_code {
                    return Ok(SessionLiveness::Exited { exit_code });
                }
            }
            SessionState::Active => {}
        }

        let probe = self.with_backends(|| {
            let Some(handle) = self.process_handle.as_ref() else {
                return Err(SessionError::SessionNotActive { state: self.state });
            };
            if let Some(exit_code) = handle.exit_code()? {
                return Ok(SessionLiveness::Exited { exit_code });
            }
            let observed = handle.creation_time()?;
            if self.creation_time != 0 && observed != self.creation_time {
                return Ok(SessionLiveness::IdentityMismatch {
                    expected: self.creation_time,
                    observed,
                });
            }
            Ok(SessionLiveness::Alive)
        })?;

        match probe {
            SessionLiveness::Alive => {}
            SessionLiveness::Exited { exit_code } => {
                self.state = SessionState::TargetExited;
                self.exit_code = Some(exit_code);
            }
            SessionLiveness::IdentityMismatch { .. } => {
                self.state = SessionState::TargetExited;
            }
        }

        Ok(probe)
    }

    /// Re-resolves the target process's page-table root (CR3) via `sys::process`, validates it
    /// transactionally against the main module's PE32+ x64 header, and commits the refreshed CR3.
    ///
    /// If resolution or validation fails, the existing `cr3` and `eprocess` remain unchanged.
    pub fn refresh_cr3(&mut self, kernel: &KernelState) -> Result<u64, SessionError> {
        self.ensure_active_and_alive()?;
        let (new_cr3, new_eprocess, new_writer_cr3) = self.with_backends(|| {
            // SAFETY: Caller invokes `refresh_cr3` against an initialized `KernelState` under
            // the active Ring -1 attachment (or installed host mock backend).
            let resolved = unsafe { self.backend_ref().resolve_process_cr3(kernel, self.pid) }?;
            let new_cr3 = normalize_cr3(resolved.cr3);
            if new_cr3 == 0 {
                return Err(SessionError::InvalidCr3 {
                    pid: self.pid,
                    raw_cr3: resolved.raw_directory_table_base,
                });
            }
            let new_writer_cr3 = {
                let w = normalize_cr3(kernel.user_cr3);
                if w != 0 { w } else { self.writer_cr3 }
            };

            let mut header_probe = [0u8; PAGE_SIZE_USIZE];
            self.read_memory_with_cr3_policy(
                new_writer_cr3,
                new_cr3,
                self.main_module.base,
                &mut header_probe,
                ReadFallbackPolicy::FaultAndRetryHypercall,
            )?;
            let Some(pe_hdr) = pe::ImageRef::from_bytes(&header_probe) else {
                return Err(SessionError::InvalidMainModuleHeader {
                    pid: self.pid,
                    base: self.main_module.base,
                });
            };
            if !pe_hdr.is_x64() {
                return Err(SessionError::InvalidMainModuleHeader {
                    pid: self.pid,
                    base: self.main_module.base,
                });
            }

            Ok((new_cr3, resolved.eprocess, new_writer_cr3))
        })?;

        self.cr3 = new_cr3;
        self.eprocess = new_eprocess;
        self.writer_cr3 = new_writer_cr3;
        Ok(new_cr3)
    }

    /// Returns a cloneable status snapshot of this session.
    pub fn status(&self) -> SessionStatus {
        SessionStatus {
            pid: self.pid,
            creation_time: self.creation_time,
            cr3: self.cr3,
            eprocess: self.eprocess,
            main_module: self.main_module.clone(),
            module_count: self.modules.len(),
            region_count: self.regions.len(),
            loaded_module_count: self.loaded_modules.len(),
            suspended_tid: self.thread_guard.as_ref().map(ThreadControlGuard::tid),
            state: self.state,
        }
    }

    /// Returns cloneable metadata snapshots for all tracked remote regions.
    pub fn region_snapshots(&self) -> Vec<RegionSnapshot> {
        self.regions.iter().map(TrackedRegion::snapshot).collect()
    }

    // ------------------------------------------------------------------------
    // Internal state & liveness checks
    // ------------------------------------------------------------------------

    fn ensure_active(&self) -> Result<(), SessionError> {
        if self.state != SessionState::Active {
            return Err(SessionError::SessionNotActive { state: self.state });
        }
        Ok(())
    }

    fn is_process_alive(&self) -> Result<bool, SessionError> {
        let Some(handle) = self.process_handle.as_ref() else {
            return Ok(false);
        };
        Ok(handle.is_alive()?)
    }

    fn ensure_active_and_alive(&self) -> Result<(), SessionError> {
        self.ensure_active()?;
        if !self.is_process_alive()? {
            return Err(SessionError::ProcessNotAlive { pid: self.pid });
        }
        Ok(())
    }

    fn process_handle_raw(&self) -> Result<HANDLE, SessionError> {
        self.process_handle
            .as_ref()
            .map(OwnedProcessHandle::as_raw)
            .ok_or(SessionError::SessionNotActive { state: self.state })
    }

    // ------------------------------------------------------------------------
    // Module snapshot & PE export resolution
    // ------------------------------------------------------------------------

    /// Looks up a module in the current snapshot by case-insensitive name.
    pub fn resolve_module(&self, name: &str) -> Option<&ProcessModule> {
        lookup_module_in_slice(&self.modules, name)
    }

    /// Refreshes the module snapshot from Toolhelp while the session is active and alive.
    pub fn refresh_modules(&mut self) -> Result<&[ProcessModule], SessionError> {
        self.ensure_active_and_alive()?;
        self.refresh_modules_internal()?;
        Ok(&self.modules)
    }

    fn refresh_modules_internal(&mut self) -> Result<(), SessionError> {
        let Some(handle) = self.process_handle.as_ref() else {
            return Err(SessionError::SessionNotActive { state: self.state });
        };
        self.modules = handle.enumerate_modules()?;
        Ok(())
    }

    /// Resolves `symbol` from `module` (case-insensitive over the snapshot) by dumping and
    /// parsing the target module's PE32+ image via [`crate::sys::dump::run`] and
    /// [`pe::ImageRef`] backed by this session's memory reader.
    ///
    /// Follows PE forwarded exports up to a fixed depth bound (`8`).
    pub fn resolve_export(&self, module: &str, symbol: &str) -> Result<u64, SessionError> {
        self.ensure_active_and_alive()?;
        self.with_backends(|| self.resolve_export_recursive(module, symbol, 0))
    }

    fn resolve_export_recursive(
        &self,
        module: &str,
        symbol: &str,
        depth: usize,
    ) -> Result<u64, SessionError> {
        let mod_info = self
            .resolve_module(module)
            .ok_or_else(|| SessionError::ModuleNotFound {
                name: module.to_owned(),
            })?;
        let base = mod_info.base;
        let mod_name = mod_info.name.clone();

        let mut header_err: Option<SessionError> = None;
        let dumped = crate::sys::dump::run(base, |va, out| match self.read_memory_core(va, out) {
            Ok(()) => true,
            Err(err) => {
                if va == base && header_err.is_none() {
                    header_err = Some(err);
                }
                false
            }
        });

        let Some(dumped) = dumped else {
            if let Some(err) = header_err {
                return Err(err);
            }
            return Err(SessionError::InvalidPeImage {
                module: mod_name,
                base,
            });
        };

        let image = dumped.image();
        let Some(export) = image.find_export_bytes(symbol.as_bytes()) else {
            return Err(SessionError::ExportNotFound {
                module: mod_name,
                symbol: symbol.to_owned(),
            });
        };

        if !export.forwarded {
            return base
                .checked_add(u64::from(export.rva))
                .ok_or(SessionError::AddressOverflow {
                    addr: base,
                    len: export.rva as usize,
                });
        }

        let target_str = read_ascii_cstr(dumped.as_bytes(), export.rva).ok_or_else(|| {
            SessionError::ForwardedExportUnresolved {
                module: mod_name.clone(),
                symbol: symbol.to_owned(),
                target: String::from("<unreadable>"),
            }
        })?;

        if depth >= MAX_EXPORT_FORWARD_DEPTH {
            return Err(SessionError::ForwardedExportUnresolved {
                module: mod_name,
                symbol: symbol.to_owned(),
                target: target_str.to_owned(),
            });
        }

        let Some((fwd_mod, fwd_sym)) = target_str.rsplit_once('.') else {
            return Err(SessionError::ForwardedExportUnresolved {
                module: mod_name,
                symbol: symbol.to_owned(),
                target: target_str.to_owned(),
            });
        };
        if fwd_mod.is_empty() || fwd_sym.is_empty() || fwd_sym.starts_with('#') {
            return Err(SessionError::ForwardedExportUnresolved {
                module: mod_name,
                symbol: symbol.to_owned(),
                target: target_str.to_owned(),
            });
        }

        let fwd_mod_name = if fwd_mod.contains('.') {
            fwd_mod.to_owned()
        } else {
            format!("{fwd_mod}.dll")
        };

        self.resolve_export_recursive(&fwd_mod_name, fwd_sym, depth + 1)
            .map_err(|_| SessionError::ForwardedExportUnresolved {
                module: mod_name,
                symbol: symbol.to_owned(),
                target: target_str.to_owned(),
            })
    }

    // ------------------------------------------------------------------------
    // Memory read / write (page-aligned locked local buffer + pre-write page
    // check + pre-write snapshot + partial-transfer rollback)
    // ------------------------------------------------------------------------

    /// Reads `out.len()` bytes from virtual address `addr` in the target process using the
    /// session page-table root and a page-aligned, working-set-locked local staging buffer.
    ///
    /// If a hypercall read chunk fails because a target page is non-present
    /// (`TargetTranslationFailed`) or returns a short byte count, falls back to read-only
    /// `ReadProcessMemory` for the unread tail of that chunk so the OS faults paged-out pages in.
    /// Genuinely unmapped or inaccessible pages still return [`SessionError::MemoryRead`].
    pub fn read_memory(&self, addr: u64, out: &mut [u8]) -> Result<(), SessionError> {
        self.ensure_active_and_alive()?;
        self.with_backends(|| self.read_memory_core(addr, out))
    }

    fn read_memory_core(&self, addr: u64, out: &mut [u8]) -> Result<(), SessionError> {
        self.read_memory_with_cr3_policy(
            self.writer_cr3,
            self.cr3,
            addr,
            out,
            ReadFallbackPolicy::ReadProcessMemoryFallback,
        )
    }

    fn read_memory_with_cr3_policy(
        &self,
        writer_cr3: u64,
        target_cr3: u64,
        addr: u64,
        out: &mut [u8],
        policy: ReadFallbackPolicy,
    ) -> Result<(), SessionError> {
        let total_len = out.len();
        if total_len == 0 {
            return Ok(());
        }
        if checked_last_byte(addr, total_len).is_none() {
            return Err(SessionError::AddressOverflow {
                addr,
                len: total_len,
            });
        }

        let staging_len = total_len.min(MAX_MEM_OP_CHUNK);
        let mut staging = prepare_locked_staging(staging_len)?;
        self.read_memory_with_staging(writer_cr3, target_cr3, addr, out, &mut staging, policy)
    }

    /// Reads `[rem_addr, rem_addr + dst.len())` via read-only `ReadProcessMemory` to fault
    /// paged-out / standby target pages into the OS working set after a hypercall read hit a
    /// non-present page or short count.
    ///
    /// Attempts a single `ReadProcessMemory` covering the unread tail first (one syscall on the
    /// common paged-out path). If that call fails across a multi-page span, falls back to
    /// ascending 4 KiB page-bounded reads up to the first genuinely missing/unreadable page so
    /// valid leading pages are still faulted in and copied into `dst` without disturbing bytes
    /// past the returned contiguous byte count.
    fn read_process_memory_fallback(
        &self,
        handle: HANDLE,
        rem_addr: u64,
        scratch: &mut [u8],
        dst: &mut [u8],
    ) -> usize {
        let total = dst.len();
        debug_assert!(scratch.len() >= total);
        let backend = self.backend_ref();
        let mut done = 0usize;
        let mut page_by_page = false;

        while done < total {
            let Some(sub_addr) = rem_addr.checked_add(done as u64) else {
                break;
            };
            let remaining = total - done;
            let bytes_in_page = (PAGE_SIZE - (sub_addr & PAGE_MASK_U64)) as usize;
            let step = if page_by_page {
                remaining.min(bytes_in_page)
            } else {
                remaining
            };
            debug_assert!(step > 0);

            let sub_buf = &mut scratch[..step];
            // SAFETY: `handle` is owned by `self.process_handle` (`TARGET_SESSION_ACCESS`
            // includes `PROCESS_VM_READ`) and `sub_buf` is a valid writable local slice.
            match unsafe { backend.read_process_memory(handle, sub_addr, sub_buf) } {
                Ok(0) => break,
                Ok(n) if n <= step => {
                    dst[done..done + n].copy_from_slice(&sub_buf[..n]);
                    done += n;
                }
                Ok(_) => break,
                Err(_) => {
                    if !page_by_page && remaining > bytes_in_page {
                        page_by_page = true;
                        continue;
                    }
                    break;
                }
            }
        }

        done
    }

    fn read_memory_with_staging(
        &self,
        writer_cr3: u64,
        target_cr3: u64,
        addr: u64,
        out: &mut [u8],
        staging: &mut VirtualAllocBuf,
        policy: ReadFallbackPolicy,
    ) -> Result<(), SessionError> {
        let total_len = out.len();
        let backend = self.backend_ref();

        let mut transferred = 0usize;
        for out_chunk in out.chunks_mut(MAX_MEM_OP_CHUNK) {
            let chunk_len = out_chunk.len();
            let chunk_addr = addr
                .checked_add(transferred as u64)
                .ok_or(SessionError::AddressOverflow {
                    addr,
                    len: total_len,
                })?;

            let staging_len = staging.len();
            let Some(staging_slice) = staging.try_as_mut_slice() else {
                return Err(SessionError::LocalAllocFailed { size: staging_len });
            };
            if staging_slice.len() < chunk_len {
                return Err(SessionError::LocalAllocFailed { size: staging_len });
            }
            touch_pages_zero(staging_slice);

            // SAFETY: `staging_slice[..chunk_len]` is page-aligned (`addr % 4096 == 0`),
            // pre-touched, and working-set-locked via `VirtualLock`; `target_cr3` is resolved
            // from `sys::process`.
            let res = unsafe {
                backend.mem_read(
                    writer_cr3,
                    target_cr3,
                    chunk_addr,
                    &mut staging_slice[..chunk_len],
                )
            };

            match res {
                Ok(()) => {
                    out_chunk.copy_from_slice(&staging_slice[..chunk_len]);
                    transferred += chunk_len;
                }
                Err(mut err) => {
                    let partial = err.bytes_transferred.min(chunk_len);
                    if partial > 0 {
                        out_chunk[..partial].copy_from_slice(&staging_slice[..partial]);
                    }

                    if policy != ReadFallbackPolicy::HypercallOnly
                        && is_non_present_read_error(&err)
                        && partial < chunk_len
                        && let Ok(handle) = self.process_handle_raw()
                        && let Some(rem_addr) = chunk_addr.checked_add(partial as u64)
                    {
                        let rem_len = chunk_len - partial;
                        let rpm_done = self.read_process_memory_fallback(
                            handle,
                            rem_addr,
                            &mut staging_slice[..rem_len],
                            &mut out_chunk[partial..],
                        );
                        if rpm_done == rem_len {
                            match policy {
                                ReadFallbackPolicy::ReadProcessMemoryFallback => {
                                    transferred += chunk_len;
                                    continue;
                                }
                                ReadFallbackPolicy::FaultAndRetryHypercall => {
                                    touch_pages_zero(staging_slice);
                                    // SAFETY: Same page-aligned, pre-touched, locked staging
                                    // slice; re-verify `target_cr3` after OS fault-in.
                                    match unsafe {
                                        backend.mem_read(
                                            writer_cr3,
                                            target_cr3,
                                            chunk_addr,
                                            &mut staging_slice[..chunk_len],
                                        )
                                    } {
                                        Ok(()) => {
                                            out_chunk
                                                .copy_from_slice(&staging_slice[..chunk_len]);
                                            transferred += chunk_len;
                                            continue;
                                        }
                                        Err(mut retry_err) => {
                                            let retry_partial =
                                                retry_err.bytes_transferred.min(chunk_len);
                                            if retry_partial > 0 {
                                                out_chunk[..retry_partial].copy_from_slice(
                                                    &staging_slice[..retry_partial],
                                                );
                                            }
                                            retry_err.bytes_transferred =
                                                transferred.saturating_add(retry_partial);
                                            return Err(SessionError::MemoryRead {
                                                addr,
                                                len: total_len,
                                                source: retry_err,
                                            });
                                        }
                                    }
                                }
                                ReadFallbackPolicy::HypercallOnly => unreachable!(),
                            }
                        }

                        err.bytes_transferred = transferred
                            .saturating_add(partial)
                            .saturating_add(rpm_done);
                        return Err(SessionError::MemoryRead {
                            addr,
                            len: total_len,
                            source: err,
                        });
                    }

                    err.bytes_transferred = transferred.saturating_add(partial);
                    return Err(SessionError::MemoryRead {
                        addr,
                        len: total_len,
                        source: err,
                    });
                }
            }
        }

        Ok(())
    }

    /// Writes `data` to virtual address `addr` in the target process using the session
    /// page-table root and a page-aligned, working-set-locked local staging buffer.
    ///
    /// Before writing any byte:
    /// 1. Checks that every 4 KiB page spanned by `[addr, addr + data.len())` translates under
    ///    the session CR3.
    /// 2. Snapshots the original target bytes via the session read path.
    ///
    /// If the transfer stops part-way, attempts to restore all previously modified bytes from the
    /// snapshot and reports `restored: bool` inside [`SessionError::MemoryWrite`].
    pub fn write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), SessionError> {
        self.ensure_active_and_alive()?;
        self.with_backends(|| self.write_memory_core(addr, data))
    }

    /// Finds the tracked session region covering 4 KiB-aligned `page_va`, if any.
    fn find_tracked_region_for_page(&self, page_va: u64) -> Option<&TrackedRegion> {
        debug_assert_eq!(page_va & PAGE_MASK_U64, 0);
        self.regions.iter().find(|r| {
            let base = r.base();
            let Some(last_byte) = checked_last_byte(base, r.size()) else {
                return false;
            };
            let first_page = base & !PAGE_MASK_U64;
            let last_page = last_byte & !PAGE_MASK_U64;
            page_va >= first_page && page_va <= last_page
        })
    }

    /// Strictly checks that every 4 KiB page spanned by `[addr, addr + len)` currently translates
    /// under `self.cr3`, without attempting any OS page fault-in.
    fn verify_pages_present_strict(&self, addr: u64, len: usize) -> Result<(), SessionError> {
        let Some(last_byte) = checked_last_byte(addr, len) else {
            return Err(SessionError::AddressOverflow { addr, len });
        };

        let first_page = addr & !PAGE_MASK_U64;
        let last_page = last_byte & !PAGE_MASK_U64;
        let backend = self.backend_ref();

        let mut page = first_page;
        loop {
            // SAFETY: `self.cr3` is the session's validated target page-table root.
            let gpa = unsafe { backend.translate_va(self.cr3, page) };
            if gpa == 0 {
                return Err(SessionError::PageNotPresent {
                    addr,
                    missing_page: page,
                });
            }
            if page == last_page {
                break;
            }
            page = page
                .checked_add(PAGE_SIZE)
                .ok_or(SessionError::AddressOverflow { addr, len })?;
        }
        Ok(())
    }

    /// Faults a single missing page belonging to a tracked session region into hardware PTEs via
    /// the OS while preserving its existing byte (reads 1 byte via `ReadProcessMemory` and writes
    /// that exact byte back via `WriteProcessMemory` so non-zero bytes are never clobbered and a
    /// private resident page frame is guaranteed).
    fn try_fault_owned_page(&self, region: &TrackedRegion, page_va: u64) -> bool {
        let Ok(handle) = self.process_handle_raw() else {
            return false;
        };
        let touch_addr = page_va.max(region.base());
        let backend = self.backend_ref();
        let mut byte = [0u8; 1];
        // SAFETY: `handle` is owned by `self.process_handle` (`TARGET_SESSION_ACCESS` includes
        // `PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION`) and `touch_addr` lies inside
        // a tracked region owned by this session.
        if unsafe { backend.read_process_memory(handle, touch_addr, &mut byte) } != Ok(1) {
            return false;
        }
        // SAFETY: Writes back the exact byte just read from the same session-owned address.
        matches!(
            unsafe { backend.write_process_memory(handle, touch_addr, &byte) },
            Ok(1)
        )
    }

    /// Pre-write page-presence verification for `[addr, addr + len)`.
    ///
    /// Fast path checks `translate_va(self.cr3, page)` once per spanned 4 KiB page. If a page is
    /// not present AND belongs to a region recorded in `self.regions` (for example a region
    /// originally allocated `PAGE_NOACCESS` and later protected writable, or a tracked page
    /// trimmed from the target's working set), faults it in once via the OS and re-checks
    /// translation. Foreign missing pages immediately error [`SessionError::PageNotPresent`] with
    /// zero OS I/O.
    fn verify_pages_present(&self, addr: u64, len: usize) -> Result<(), SessionError> {
        let Some(last_byte) = checked_last_byte(addr, len) else {
            return Err(SessionError::AddressOverflow { addr, len });
        };

        let first_page = addr & !PAGE_MASK_U64;
        let last_page = last_byte & !PAGE_MASK_U64;
        let backend = self.backend_ref();

        let mut page = first_page;
        loop {
            // SAFETY: `self.cr3` is the session's validated target page-table root.
            let gpa = unsafe { backend.translate_va(self.cr3, page) };
            if gpa == 0 {
                let recovered = if let Some(region) = self.find_tracked_region_for_page(page)
                    && self.try_fault_owned_page(region, page)
                {
                    // SAFETY: Re-check translation once after OS fault-in.
                    unsafe { backend.translate_va(self.cr3, page) != 0 }
                } else {
                    false
                };
                if !recovered {
                    return Err(SessionError::PageNotPresent {
                        addr,
                        missing_page: page,
                    });
                }
            }
            if page == last_page {
                break;
            }
            page = page
                .checked_add(PAGE_SIZE)
                .ok_or(SessionError::AddressOverflow { addr, len })?;
        }
        Ok(())
    }

    fn write_memory_chunks_with_staging(
        &self,
        addr: u64,
        data: &[u8],
        staging: &mut VirtualAllocBuf,
    ) -> Result<(), (usize, MemOpError)> {
        let backend = self.backend_ref();
        let mut written = 0usize;

        for in_chunk in data.chunks(MAX_MEM_OP_CHUNK) {
            let chunk_len = in_chunk.len();
            let Some(chunk_addr) = addr.checked_add(written as u64) else {
                return Err((
                    written,
                    MemOpError {
                        kind: MemOpErrorKind::AddressOverflow,
                        status: None,
                        raw_response: shared::hypercall::MemOpResponse(0),
                        bytes_transferred: written,
                    },
                ));
            };

            let Some(staging_slice) = staging.try_as_mut_slice() else {
                return Err((
                    written,
                    MemOpError {
                        kind: MemOpErrorKind::LocalAllocFailed,
                        status: None,
                        raw_response: shared::hypercall::MemOpResponse(0),
                        bytes_transferred: written,
                    },
                ));
            };
            if staging_slice.len() < chunk_len {
                return Err((
                    written,
                    MemOpError {
                        kind: MemOpErrorKind::LocalAllocFailed,
                        status: None,
                        raw_response: shared::hypercall::MemOpResponse(0),
                        bytes_transferred: written,
                    },
                ));
            }

            staging_slice[..chunk_len].copy_from_slice(in_chunk);
            touch_pages_preserve(staging_slice);

            // SAFETY: `staging_slice[..chunk_len]` is page-aligned, initialized, pre-touched,
            // and working-set-locked; `self.cr3` is the session's validated target CR3.
            let res = unsafe {
                backend.mem_write(
                    self.writer_cr3,
                    self.cr3,
                    chunk_addr,
                    &staging_slice[..chunk_len],
                )
            };

            match res {
                Ok(()) => {
                    written += chunk_len;
                }
                Err(mut err) => {
                    let partial = err.bytes_transferred.min(chunk_len);
                    let total_written = written.saturating_add(partial);
                    err.bytes_transferred = total_written;
                    return Err((total_written, err));
                }
            }
        }

        Ok(())
    }

    fn write_memory_core(&self, addr: u64, data: &[u8]) -> Result<(), SessionError> {
        if data.is_empty() {
            return Ok(());
        }
        if checked_last_byte(addr, data.len()).is_none() {
            return Err(SessionError::AddressOverflow {
                addr,
                len: data.len(),
            });
        }

        // 1. Check every spanned target page before touching target memory.
        self.verify_pages_present(addr, data.len())?;

        // 2. Reserve snapshot storage and prepare a single page-aligned locked staging buffer
        //    reused across the snapshot read, forward write chunks, and any partial rollback.
        let mut original = Vec::new();
        original
            .try_reserve_exact(data.len())
            .map_err(|_| SessionError::LocalAllocFailed { size: data.len() })?;
        original.resize(data.len(), 0);

        let staging_len = data.len().min(MAX_MEM_OP_CHUNK);
        let mut staging = prepare_locked_staging(staging_len)?;
        self.read_memory_with_staging(
            self.writer_cr3,
            self.cr3,
            addr,
            &mut original,
            &mut staging,
            ReadFallbackPolicy::HypercallOnly,
        )?;

        // 3. Perform chunked transfer through the same page-aligned locked staging buffer;
        //    restore on any partial transfer.
        match self.write_memory_chunks_with_staging(addr, data, &mut staging) {
            Ok(()) => Ok(()),
            Err((total_written, err)) => {
                let restored = if total_written > 0 {
                    self.write_memory_chunks_with_staging(
                        addr,
                        &original[..total_written],
                        &mut staging,
                    )
                    .is_ok()
                } else {
                    true
                };
                Err(SessionError::MemoryWrite {
                    addr,
                    len: data.len(),
                    source: err,
                    restored,
                })
            }
        }
    }

    // ------------------------------------------------------------------------
    // Tracked remote virtual-memory regions (nt::remote_alloc)
    // ------------------------------------------------------------------------

    /// Faults every 4 KiB page of a freshly committed remote allocation into hardware PTEs via
    /// `WriteProcessMemory` of a single zero byte per page, then verifies translation under
    /// `self.cr3`.
    ///
    /// Windows `VirtualAllocEx(..., MEM_COMMIT | MEM_RESERVE, ...)` creates demand-zero PTEs
    /// (`P = 0`) that Ring -1 hypercalls cannot fault; touching each freshly zeroed page through
    /// the OS ensures immediate subsequent reads and writes succeed on the fast path with zero
    /// per-write overhead. Regions allocated with `PAGE_NOACCESS` or `PAGE_GUARD` cannot hold
    /// valid hardware PTEs (`P = 1`) and are left untouched until made accessible.
    fn commit_fresh_remote_pages(
        &self,
        handle: HANDLE,
        alloc: &RemoteAlloc,
    ) -> Result<(), SessionError> {
        let orig_protect = alloc.protect();
        if !is_presentable_protect(orig_protect) {
            return Ok(());
        }

        let base = alloc.base();
        let size = alloc.size();
        let Some(last_byte) = checked_last_byte(base, size) else {
            return Err(SessionError::AddressOverflow { addr: base, len: size });
        };

        let first_page = base & !PAGE_MASK_U64;
        let last_page = last_byte & !PAGE_MASK_U64;

        let needs_temp_rw = !is_directly_writable_protect(orig_protect);
        if needs_temp_rw {
            let _ = alloc.set_subrange_protect(0, size, temp_writable_protect(orig_protect))?;
        }

        let backend = self.backend_ref();
        let zero = [0u8; 1];
        let mut fault_res: Result<(), SessionError> = Ok(());
        let mut page = first_page;
        loop {
            let touch_addr = page.max(base);
            // SAFETY: `handle` is owned by `self.process_handle` (`TARGET_SESSION_ACCESS`
            // includes `PROCESS_VM_WRITE | PROCESS_VM_OPERATION`) and `touch_addr` lies inside
            // freshly committed `alloc`, which is guaranteed all-zero and not yet exposed.
            match unsafe { backend.write_process_memory(handle, touch_addr, &zero) } {
                Ok(1) => {}
                Ok(_) => {
                    fault_res = Err(RemoteAllocError::WriteFailed {
                        address: touch_addr,
                        len: 1,
                        win32_error: 0,
                    }
                    .into());
                    break;
                }
                Err(win32_error) => {
                    fault_res = Err(RemoteAllocError::WriteFailed {
                        address: touch_addr,
                        len: 1,
                        win32_error,
                    }
                    .into());
                    break;
                }
            }

            if page == last_page {
                break;
            }
            match page.checked_add(PAGE_SIZE) {
                Some(next) => page = next,
                None => {
                    fault_res = Err(SessionError::AddressOverflow { addr: base, len: size });
                    break;
                }
            }
        }

        if needs_temp_rw {
            let restore_res = alloc.set_subrange_protect(0, size, orig_protect);
            if fault_res.is_ok() {
                restore_res?;
            }
        }
        fault_res?;

        self.verify_pages_present_strict(base, size)
    }

    fn alloc_and_commit_remote(
        &self,
        handle: HANDLE,
        preferred_base: u64,
        size: usize,
        protect: u32,
    ) -> Result<RemoteAlloc, SessionError> {
        // SAFETY: `handle` is owned by `self.process_handle` and was verified alive by the caller.
        let alloc = unsafe { RemoteAlloc::alloc_at(handle, preferred_base, size, protect) }?;
        if let Err(err) = self.commit_fresh_remote_pages(handle, &alloc) {
            let _ = alloc.free();
            return Err(err);
        }
        Ok(alloc)
    }

    /// Allocates a committed remote region (`MEM_COMMIT | MEM_RESERVE`) in the target process,
    /// faults its accessible pages into hardware PTEs, and records it for deterministic LIFO
    /// teardown.
    pub fn alloc_region(&mut self, size: usize, protect: u32) -> Result<u64, SessionError> {
        self.alloc_region_at(0, size, protect)
    }

    /// Allocates a committed remote region at optional `preferred_base` (`0` lets Windows choose),
    /// faults its accessible pages into hardware PTEs, and records it for deterministic LIFO
    /// teardown.
    pub fn alloc_region_at(
        &mut self,
        preferred_base: u64,
        size: usize,
        protect: u32,
    ) -> Result<u64, SessionError> {
        self.ensure_active_and_alive()?;
        let handle = self.process_handle_raw()?;
        let alloc = self.with_backends(|| {
            self.alloc_and_commit_remote(handle, preferred_base, size, protect)
        })?;
        let base = alloc.base();
        self.regions.push(TrackedRegion { alloc });
        Ok(base)
    }

    /// Updates page protection over `[base + offset, base + offset + len)` inside a region
    /// recorded by this session, returning the previous Win32 protection flags.
    pub fn protect_subrange(
        &mut self,
        base: u64,
        offset: usize,
        len: usize,
        new_protect: u32,
    ) -> Result<u32, SessionError> {
        self.ensure_active_and_alive()?;
        let Some(region) = self.regions.iter_mut().find(|r| r.base() == base) else {
            return Err(SessionError::RegionNotFound { base });
        };
        if offset == 0 && len == region.size() {
            Ok(region.alloc.set_protect(new_protect)?)
        } else {
            Ok(region.alloc.set_subrange_protect(offset, len, new_protect)?)
        }
    }

    /// Changes page protection on a tracked region (or subrange `[offset, offset + len)`).
    ///
    /// When `len` is `None`, protects from `offset` through the end of the tracked region
    /// (protecting the whole region when `offset == 0`).
    pub fn protect_region(
        &mut self,
        base: u64,
        offset: usize,
        len: Option<usize>,
        new_protect: u32,
    ) -> Result<u32, SessionError> {
        let region_size = self
            .regions
            .iter()
            .find(|r| r.base() == base)
            .map(TrackedRegion::size)
            .ok_or(SessionError::RegionNotFound { base })?;

        let eff_len = match len {
            Some(l) => l,
            None => {
                let rem = region_size.checked_sub(offset).ok_or(
                    RemoteAllocError::SubrangeOutOfBounds {
                        offset,
                        len: 0,
                        region_size,
                    },
                )?;
                if rem == 0 {
                    return Err(RemoteAllocError::SubrangeOutOfBounds {
                        offset,
                        len: 0,
                        region_size,
                    }
                    .into());
                }
                rem
            }
        };

        self.protect_subrange(base, offset, eff_len, new_protect)
    }

    /// Explicitly frees a remote region previously allocated by this session and removes it from
    /// the session's region table.
    pub fn free_region(&mut self, base: u64) -> Result<(), SessionError> {
        self.ensure_active_and_alive()?;
        let Some(pos) = self.regions.iter().position(|r| r.base() == base) else {
            return Err(SessionError::RegionNotFound { base });
        };
        let region = self.regions.remove(pos);
        self.with_backends(|| region.alloc.free())?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Scoped thread-control guard attachment on TargetSession
    // ------------------------------------------------------------------------

    /// Opens `tid`, suspends it, captures its full x64 context, and attaches the resulting
    /// [`ThreadControlGuard`] to this session so [`Self::restore_thread`] or [`Self::close`]
    /// restores it first.
    pub fn suspend_thread(&mut self, tid: u32) -> Result<&ThreadControlGuard, SessionError> {
        self.ensure_active_and_alive()?;
        if let Some(existing) = self.thread_guard.as_ref() {
            return Err(SessionError::ThreadGuardActive {
                tid: existing.tid(),
            });
        }
        let guard = self.with_backends(|| ThreadControlGuard::acquire(tid))?;
        self.thread_guard = Some(guard);
        Ok(self
            .thread_guard
            .as_ref()
            .expect("thread_guard just populated"))
    }

    /// Restores and detaches any attached [`ThreadControlGuard`], returning `Ok(true)` if a guard
    /// was active or `Ok(false)` if none was attached.
    pub fn restore_thread(&mut self) -> Result<bool, SessionError> {
        self.ensure_active_and_alive()?;
        let Some(guard) = self.thread_guard.take() else {
            return Ok(false);
        };
        self.with_backends(|| guard.restore())?;
        Ok(true)
    }

    // ------------------------------------------------------------------------
    // Remote invocation (RemoteThread default + ThreadHijack alternate)
    // ------------------------------------------------------------------------

    /// Invokes a function inside the target process with one 64-bit argument under a bounded
    /// timeout, using either [`InvokeMode::RemoteThread`] (default) or
    /// [`InvokeMode::ThreadHijack`].
    pub fn invoke_in_session(&mut self, req: InvokeRequest) -> Result<InvokeResult, SessionError> {
        self.ensure_active_and_alive()?;
        self.with_backends(|| self.invoke_in_session_internal(req))
    }

    fn invoke_in_session_internal(&self, req: InvokeRequest) -> Result<InvokeResult, SessionError> {
        if req.target_va == 0 {
            return Err(SessionError::InvalidTargetAddress(0));
        }
        if req.timeout_ms == INFINITE {
            return Err(SessionError::InvalidTimeout(req.timeout_ms));
        }

        match req.mode {
            InvokeMode::RemoteThread => {
                self.invoke_remote_thread_internal(req.target_va, req.arg, req.timeout_ms)
            }
            InvokeMode::ThreadHijack { tid } => {
                self.invoke_thread_hijack_internal(tid, req.target_va, req.arg, req.timeout_ms)
            }
        }
    }

    fn invoke_remote_thread_internal(
        &self,
        target_va: u64,
        arg: u64,
        timeout_ms: u32,
    ) -> Result<InvokeResult, SessionError> {
        let handle = self.process_handle_raw()?;
        // SAFETY: `handle` is an open live target process handle and `target_va != 0`.
        let remote_thread = unsafe { create_remote_thread(handle, target_va, arg, 0) }?;
        let tid = remote_thread.tid();
        match remote_thread.wait_and_exit_code(timeout_ms)? {
            Some(exit_code) => Ok(InvokeResult {
                return_value: u64::from(exit_code),
                tid,
            }),
            None => Err(SessionError::InvokeTimeout {
                target_va,
                timeout_ms,
                context_restored: false,
            }),
        }
    }

    fn invoke_thread_hijack_internal(
        &self,
        tid: u32,
        target_va: u64,
        arg: u64,
        timeout_ms: u32,
    ) -> Result<InvokeResult, SessionError> {
        if let Some(existing) = self.thread_guard.as_ref() {
            return Err(SessionError::ThreadGuardActive {
                tid: existing.tid(),
            });
        }

        // Open and validate the target thread BEFORE allocating or writing any remote scratch
        // memory so invalid `tid == 0` or `OpenThread` access errors leave target memory untouched.
        let thread = OwnedThreadHandle::open_control(tid)?;
        let handle = self.process_handle_raw()?;

        // Allocate a 2-page scratch region (Page 0 = RX trampoline stub, Page 1 = RW control
        // block) and fault both pages into hardware PTEs before hypercall writes.
        let scratch = self.alloc_and_commit_remote(handle, 0, HIJACK_SCRATCH_SIZE, PAGE_READWRITE)?;
        let stub_va = scratch.base();
        let data_va = stub_va
            .checked_add(HIJACK_DATA_OFFSET)
            .ok_or(SessionError::AddressOverflow {
                addr: stub_va,
                len: HIJACK_SCRATCH_SIZE,
            })?;

        // Write trampoline code to Page 0 and zero control block `{ done: 0, retval: 0 }` on Page 1,
        // then tighten Page 0 from RW to RX (W^X).
        self.write_memory_core(stub_va, &HIJACK_TRAMPOLINE_STUB)?;
        self.write_memory_core(data_va, &[0u8; 16])?;
        scratch.set_subrange_protect(0, PAGE_SIZE_USIZE, PAGE_EXECUTE_READ)?;

        // Suspend the target thread via the scoped `SuspendGuard`, capture full context,
        // redirect RIP/RSP/RCX/RAX, and install `HijackRestoreGuard` before resuming.
        let setup_guard = thread.suspend_guard()?;
        let saved_ctx = setup_guard.get_context(CONTEXT_FULL_AMD64)?;
        let aligned_rsp = align_hijack_rsp(saved_ctx.Rsp)?;

        let mut call_ctx = saved_ctx;
        call_ctx.ContextFlags = CONTEXT_FULL_AMD64;
        call_ctx.Rip = stub_va;
        call_ctx.Rsp = aligned_rsp;
        call_ctx.Rcx = arg;
        call_ctx.Rax = target_va;
        call_ctx.EFlags &= !EFLAGS_DIRECTION_FLAG;

        setup_guard.set_context(&call_ctx)?;

        let mut restore_guard = HijackRestoreGuard {
            thread: &thread,
            saved_ctx,
            scratch: Some(scratch),
            context_live: true,
            thread_suspended: true,
        };

        // Resume thread to execute `stub_va`. If `resume` fails, `restore_guard` restores
        // `saved_ctx` while still suspended before returning the error.
        if let Err(err) = setup_guard.resume() {
            let _ = restore_guard.restore_and_cleanup();
            return Err(SessionError::from(err));
        }
        restore_guard.thread_suspended = false;

        // Bounded completion poll reading `{ done: u64, retval: u64 }` from Page 1.
        let mut elapsed_ms: u32 = 0;
        let mut completed: Option<u64> = None;
        let mut ctrl_bytes = [0u8; 16];
        loop {
            self.read_memory_core(data_va, &mut ctrl_bytes)?;
            let done = u64::from_le_bytes(ctrl_bytes[0..8].try_into().expect("8-byte slice"));
            if done != 0 {
                let retval =
                    u64::from_le_bytes(ctrl_bytes[8..16].try_into().expect("8-byte slice"));
                completed = Some(retval);
                break;
            }
            if elapsed_ms >= timeout_ms {
                break;
            }
            let step = HIJACK_POLL_INTERVAL_MS.min(timeout_ms - elapsed_ms);
            self.backend_ref().sleep_ms(step);
            elapsed_ms = elapsed_ms.saturating_add(step);
        }

        // Re-suspend, restore exact saved context, resume, and release scratch pages.
        restore_guard.restore_and_cleanup()?;

        match completed {
            Some(return_value) => Ok(InvokeResult {
                return_value,
                tid: Some(tid),
            }),
            None => Err(SessionError::InvokeTimeout {
                target_va,
                timeout_ms,
                context_restored: true,
            }),
        }
    }

    // ------------------------------------------------------------------------
    // Standard Windows loader module load / unload (LIFO recorded)
    // ------------------------------------------------------------------------

    /// Loads the DLL at `path` into the target process via `kernel32.dll!LoadLibraryW` through
    /// [`Self::invoke_in_session`] (default remote-thread path) and records it for LIFO teardown.
    pub fn load_module(&mut self, path: &str) -> Result<LoadedModuleRecord, SessionError> {
        self.load_module_with(path, InvokeMode::RemoteThread, DEFAULT_INVOKE_TIMEOUT_MS)
    }

    /// Loads the DLL at `path` via `kernel32.dll!LoadLibraryW` using an explicit [`InvokeMode`]
    /// and bounded `timeout_ms`, recording it LIFO in the session.
    pub fn load_module_with(
        &mut self,
        path: &str,
        mode: InvokeMode,
        timeout_ms: u32,
    ) -> Result<LoadedModuleRecord, SessionError> {
        self.ensure_active_and_alive()?;
        let name = validate_and_extract_module_name(path)?;
        let load_library_w = self.resolve_export("kernel32.dll", "LoadLibraryW")?;

        let utf16_bytes: Vec<u8> = path
            .encode_utf16()
            .chain(core::iter::once(0u16))
            .flat_map(u16::to_le_bytes)
            .collect();

        let handle = self.process_handle_raw()?;
        let mut path_buf = self.with_backends(|| {
            self.alloc_and_commit_remote(handle, 0, utf16_bytes.len(), PAGE_READWRITE)
        })?;
        let path_va = path_buf.base();

        if let Err(err) = self.write_memory(path_va, &utf16_bytes) {
            let _ = self.with_backends(|| path_buf.free());
            return Err(err);
        }

        let was_already_loaded = lookup_module_in_slice(&self.modules, path)
            .or_else(|| lookup_module_in_slice(&self.modules, &name))
            .is_some();

        let invoke_res = self.invoke_in_session(InvokeRequest {
            target_va: load_library_w,
            arg: path_va,
            timeout_ms,
            mode,
        });

        match invoke_res {
            Ok(res) => {
                let _ = self.with_backends(|| path_buf.free());

                // Refresh module snapshot to recover the exact full 64-bit `HMODULE` even when
                // `CreateRemoteThread` truncated the exit code to 32 bits.
                let _ = self.with_backends_mut(|s| s.refresh_modules_internal());
                let resolved_handle = match mode {
                    InvokeMode::ThreadHijack { .. } => {
                        if res.return_value == 0 {
                            return Err(SessionError::ModuleLoadFailed {
                                path: path.to_owned(),
                            });
                        }
                        res.return_value
                    }
                    InvokeMode::RemoteThread => {
                        let snap_base = lookup_module_in_slice(&self.modules, path)
                            .or_else(|| lookup_module_in_slice(&self.modules, &name))
                            .map(|m| m.base)
                            .filter(|&b| b != 0);
                        if res.return_value == 0 {
                            // Only treat `exit_code == 0` as success if a newly loaded module
                            // appeared at an exact 4 GiB-aligned 64-bit base (`low32 == 0`).
                            snap_base
                                .filter(|&b| !was_already_loaded && (b as u32) == 0)
                                .ok_or_else(|| SessionError::ModuleLoadFailed {
                                    path: path.to_owned(),
                                })?
                        } else {
                            snap_base
                                .filter(|&b| (b as u32) == (res.return_value as u32))
                                .unwrap_or(res.return_value)
                        }
                    }
                };

                let record = LoadedModuleRecord {
                    path: path.to_owned(),
                    name,
                    handle: resolved_handle,
                };
                self.loaded_modules.push(record.clone());
                Ok(record)
            }
            Err(err) => {
                // On a non-restored RemoteThread timeout, the remote thread may still be reading
                // `path_buf`; avoid freeing it out from under a running thread.
                if matches!(
                    err,
                    SessionError::InvokeTimeout {
                        context_restored: false,
                        ..
                    }
                ) {
                    let _ = path_buf.release();
                } else {
                    let _ = self.with_backends(|| path_buf.free());
                }
                Err(err)
            }
        }
    }

    /// Unloads the most recently loaded matching module recorded by this session via
    /// `kernel32.dll!FreeLibrary` through [`Self::invoke_in_session`].
    pub fn unload_module(&mut self, name: &str) -> Result<LoadedModuleRecord, SessionError> {
        self.unload_module_with(name, InvokeMode::RemoteThread, DEFAULT_INVOKE_TIMEOUT_MS)
    }

    /// Unloads the most recently loaded matching module using an explicit [`InvokeMode`] and
    /// bounded `timeout_ms`.
    pub fn unload_module_with(
        &mut self,
        name: &str,
        mode: InvokeMode,
        timeout_ms: u32,
    ) -> Result<LoadedModuleRecord, SessionError> {
        self.ensure_active_and_alive()?;
        let Some(pos) = self
            .loaded_modules
            .iter()
            .rposition(|m| m.name.eq_ignore_ascii_case(name) || m.path.eq_ignore_ascii_case(name))
        else {
            return Err(SessionError::LoadedModuleNotFound {
                name: name.to_owned(),
            });
        };

        let target_record = self.loaded_modules[pos].clone();
        let free_library = self.resolve_export("kernel32.dll", "FreeLibrary")?;
        let res = self.invoke_in_session(InvokeRequest {
            target_va: free_library,
            arg: target_record.handle,
            timeout_ms,
            mode,
        })?;
        if res.return_value == 0 {
            return Err(SessionError::ModuleUnloadFailed {
                name: target_record.name,
                handle: target_record.handle,
            });
        }

        let removed = self.loaded_modules.remove(pos);
        let _ = self.with_backends_mut(|s| s.refresh_modules_internal());
        Ok(removed)
    }

    // ------------------------------------------------------------------------
    // Deterministic idempotent teardown & Drop
    // ------------------------------------------------------------------------

    /// Deterministically closes the session and returns a [`TeardownReport`].
    ///
    /// Safe to call multiple times (idempotent): once closed, subsequent calls return
    /// `TeardownReport { already_closed: true, .. }` with zero OS or hypercall activity.
    ///
    /// Teardown order:
    /// 1. Check target process liveness.
    /// 2. If the process is gone, skip ALL remote operations, disarm owned guards/regions, close
    ///    local OS handles, and clear the active-session registry.
    /// 3. If the process is alive:
    ///    - Restore any attached scoped thread-control guard first.
    ///    - Re-check liveness if a thread was restored; if still alive, unload recorded modules
    ///      in strict LIFO order via `FreeLibrary`, then release recorded remote regions in
    ///      strict LIFO order via `VirtualFreeEx`.
    /// 4. Close the owned process handle and clear all session registries.
    pub fn close(&mut self) -> TeardownReport {
        if self.state == SessionState::Closed {
            return TeardownReport {
                already_closed: true,
                tainted: self.is_tainted(),
                ..TeardownReport::default()
            };
        }

        let was_target_exited = self.state == SessionState::TargetExited;
        self.state = SessionState::Closing;

        // Guarantee the active-session slot is released even if a backend panics mid-teardown.
        struct SlotReleaseGuard {
            pid: u32,
            armed: bool,
        }
        impl Drop for SlotReleaseGuard {
            fn drop(&mut self) {
                if self.armed {
                    self.armed = false;
                    release_session_slot(self.pid);
                }
            }
        }

        let mut report = TeardownReport {
            tainted: self.is_tainted(),
            ..TeardownReport::default()
        };

        // Execute teardown under the session's captured backend scope so `Drop` outside a test
        // `with_mock` closure still works cleanly.
        let pid = self.pid;
        let mut slot_unwind_guard = SlotReleaseGuard {
            pid,
            armed: self.slot_held,
        };
        let run_teardown = |session: &mut Self, report: &mut TeardownReport| {
            let alive = if was_target_exited {
                false
            } else {
                match session.is_process_alive() {
                    Ok(v) => v,
                    Err(err) => {
                        report.errors.push(format!("liveness check: {err}"));
                        false
                    }
                }
            };
            report.process_alive = alive;

            if !alive {
                report.skipped_remote_ops = true;
                if let Some(mut guard) = session.thread_guard.take() {
                    guard.disarm_without_remote_ops();
                }
                session.loaded_modules.clear();
                for mut region in session.regions.drain(..) {
                    let _ = region.alloc.release();
                }
            } else {
                // Step 1: Restore any suspended/controlled thread FIRST.
                let mut had_thread_guard = false;
                if let Some(guard) = session.thread_guard.take() {
                    had_thread_guard = true;
                    match guard.restore() {
                        Ok(()) => report.thread_restored = true,
                        Err(err) => report.errors.push(format!("restore thread: {err}")),
                    }
                }

                // Re-check liveness only if a thread restore ran (in case the process exited
                // immediately upon resuming the thread).
                let still_alive = if had_thread_guard {
                    match session.is_process_alive() {
                        Ok(v) => v,
                        Err(err) => {
                            report
                                .errors
                                .push(format!("post-restore liveness check: {err}"));
                            false
                        }
                    }
                } else {
                    true
                };

                if !still_alive {
                    report.process_alive = false;
                    report.skipped_remote_ops = true;
                    session.loaded_modules.clear();
                    for mut region in session.regions.drain(..) {
                        let _ = region.alloc.release();
                    }
                } else if session.is_tainted() {
                    // Tainted session: never invoke remote `FreeLibrary` or `VirtualFreeEx` while
                    // unknown/in-flight target execution may still reference those modules/pages.
                    report.skipped_tainted = true;
                    session.loaded_modules.clear();
                    for mut region in session.regions.drain(..) {
                        let _ = region.alloc.release();
                    }
                } else {
                    // Step 2: Unload recorded modules in strict LIFO order.
                    if !session.loaded_modules.is_empty() {
                        match session.resolve_export_recursive("kernel32.dll", "FreeLibrary", 0) {
                            Ok(free_library_va) => {
                                while let Some(rec) = session.loaded_modules.pop() {
                                    match session.invoke_remote_thread_internal(
                                        free_library_va,
                                        rec.handle,
                                        DEFAULT_INVOKE_TIMEOUT_MS,
                                    ) {
                                        Ok(res) if res.return_value != 0 => {
                                            report.unloaded_modules.push(rec);
                                        }
                                        Ok(_) => {
                                            report.errors.push(format!(
                                                "FreeLibrary returned FALSE for {} (0x{:x})",
                                                rec.name, rec.handle
                                            ));
                                        }
                                        Err(err) => {
                                            report.errors.push(format!(
                                                "unload {} (0x{:x}): {err}",
                                                rec.name, rec.handle
                                            ));
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                report
                                    .errors
                                    .push(format!("resolve kernel32.dll!FreeLibrary: {err}"));
                                session.loaded_modules.clear();
                            }
                        }
                    }

                    // Step 3: Release recorded remote regions in strict LIFO order.
                    while let Some(region) = session.regions.pop() {
                        let base = region.base();
                        match region.alloc.free() {
                            Ok(()) => report.freed_regions.push(base),
                            Err(err) => {
                                report
                                    .errors
                                    .push(format!("free region 0x{base:x}: {err}"));
                            }
                        }
                    }
                }
            }

            // Step 4: Close owned process handle and clear module snapshot registry.
            session.modules.clear();
            session.process_handle = None;
        };

        #[cfg(not(test))]
        {
            run_teardown(self, &mut report);
        }

        #[cfg(test)]
        {
            let backend = self.backend.clone();
            test_backend::with_installed(backend, || {
                run_teardown(self, &mut report);
            });
        }

        self.state = SessionState::Closed;
        if self.slot_held {
            self.slot_held = false;
            slot_unwind_guard.armed = false;
            release_session_slot(pid);
        }

        report
    }
}

impl Drop for TargetSession {
    fn drop(&mut self) {
        if self.state != SessionState::Closed {
            let _ = self.close();
        }
    }
}

// ============================================================================
// Owned SessionManager (for AppState & CLI integration)
// ============================================================================

/// Owned top-level target-process session manager stored in `AppState`.
///
/// Manages at most one active [`TargetSession`] with deterministic, idempotent teardown on
/// [`Self::close`] and [`Drop`]. Declared in `AppState` strictly after `hooks` and `arena`
/// and strictly before `kernel` (`hooks -> arena -> sessions -> kernel`).
#[derive(Debug, Default)]
pub struct SessionManager {
    active: Option<TargetSession>,
}

impl SessionManager {
    /// Creates an empty [`SessionManager`] with no active session and zero OS/hypercall work.
    #[must_use]
    pub const fn new() -> Self {
        Self { active: None }
    }

    /// Returns `true` when no active target session is open.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.active
            .as_ref()
            .is_none_or(|s| s.state() != SessionState::Active)
    }

    /// Returns `true` when an active target session is currently open.
    #[inline]
    pub fn is_open(&self) -> bool {
        !self.is_empty()
    }

    /// Returns the PID of the currently active session, if any.
    #[inline]
    pub fn active_pid(&self) -> Option<u32> {
        self.active().map(TargetSession::pid)
    }

    /// Returns a shared reference to the currently active [`TargetSession`], if any.
    #[inline]
    pub fn active(&self) -> Option<&TargetSession> {
        self.active
            .as_ref()
            .filter(|s| s.state() == SessionState::Active)
    }

    /// Returns a mutable reference to the currently active [`TargetSession`], if any.
    #[inline]
    pub fn active_mut(&mut self) -> Option<&mut TargetSession> {
        self.active
            .as_mut()
            .filter(|s| s.state() == SessionState::Active)
    }

    fn require_active(&self) -> Result<&TargetSession, SessionError> {
        self.active().ok_or(SessionError::NoActiveSession)
    }

    fn require_active_mut(&mut self) -> Result<&mut TargetSession, SessionError> {
        self.active_mut().ok_or(SessionError::NoActiveSession)
    }

    /// Opens a new target-process session for `pid`.
    ///
    /// Fails with [`SessionError::SessionAlreadyActive`] if a session is already open.
    pub fn open(&mut self, kernel: &KernelState, pid: u32) -> Result<SessionStatus, SessionError> {
        if let Some(existing) = self.active() {
            return Err(SessionError::SessionAlreadyActive {
                active_pid: existing.pid(),
            });
        }
        // Drop any previously closed/exited session wrapper before opening a fresh one.
        self.active = None;
        let session = TargetSession::open(kernel, pid)?;
        let status = session.status();
        self.active = Some(session);
        Ok(status)
    }

    /// Opens a new target-process session from an already-owned [`OwnedProcessHandle`] without
    /// reopening `pid` via `OpenProcess`.
    pub fn open_with_handle(
        &mut self,
        kernel: &KernelState,
        pid: u32,
        handle: OwnedProcessHandle,
        expected_creation_time: Option<u64>,
    ) -> Result<SessionStatus, SessionError> {
        if let Some(existing) = self.active() {
            return Err(SessionError::SessionAlreadyActive {
                active_pid: existing.pid(),
            });
        }
        self.active = None;
        let session = TargetSession::open_with_handle(kernel, pid, handle, expected_creation_time)?;
        let status = session.status();
        self.active = Some(session);
        Ok(status)
    }

    /// Polls liveness and identity on the currently held session (updating its state on exit).
    pub fn poll_liveness(&mut self) -> Result<SessionLiveness, SessionError> {
        let session = self
            .active
            .as_mut()
            .filter(|s| !matches!(s.state(), SessionState::Closing | SessionState::Closed))
            .ok_or(SessionError::NoActiveSession)?;
        session.poll_liveness()
    }

    /// Refreshes and transactionally validates the active session's page-table root (CR3).
    pub fn refresh_cr3(&mut self, kernel: &KernelState) -> Result<u64, SessionError> {
        self.require_active_mut()?.refresh_cr3(kernel)
    }

    /// Returns `true` if the held session has been marked tainted.
    pub fn is_tainted(&self) -> bool {
        self.active.as_ref().is_some_and(TargetSession::is_tainted)
    }

    /// Returns the taint reason recorded on the held session, if any.
    pub fn taint_reason(&self) -> Option<&str> {
        self.active.as_ref().and_then(TargetSession::taint_reason)
    }

    /// Marks the held session tainted with `reason`.
    pub fn mark_tainted(&mut self, reason: impl Into<String>) -> Result<(), SessionError> {
        let session = self
            .active
            .as_mut()
            .filter(|s| s.state() != SessionState::Closed)
            .ok_or(SessionError::NoActiveSession)?;
        session.mark_tainted(reason);
        Ok(())
    }

    /// Deterministically closes the active target session, if any.
    ///
    /// Idempotent: calling `close` when no session is open returns
    /// `TeardownReport { already_closed: true, .. }` with zero OS or hypercall activity.
    pub fn close(&mut self) -> TeardownReport {
        match self.active.take() {
            Some(mut session) => session.close(),
            None => TeardownReport {
                already_closed: true,
                ..TeardownReport::default()
            },
        }
    }

    /// Returns a status snapshot of the active session, or `None` if closed.
    pub fn status(&self) -> Option<SessionStatus> {
        self.active().map(TargetSession::status)
    }

    /// Returns the snapshotted module slice of the active session.
    pub fn modules(&self) -> Result<&[ProcessModule], SessionError> {
        Ok(self.require_active()?.modules())
    }

    /// Refreshes and returns the module snapshot of the active session.
    pub fn refresh_modules(&mut self) -> Result<&[ProcessModule], SessionError> {
        self.require_active_mut()?.refresh_modules()
    }

    /// Resolves a module by case-insensitive name in the active session snapshot.
    pub fn resolve_module(&self, name: &str) -> Result<&ProcessModule, SessionError> {
        let session = self.require_active()?;
        session
            .resolve_module(name)
            .ok_or_else(|| SessionError::ModuleNotFound {
                name: name.to_owned(),
            })
    }

    /// Resolves `symbol` from `module` in the active session via PE32+ parsing.
    pub fn resolve_export(&self, module: &str, symbol: &str) -> Result<u64, SessionError> {
        self.require_active()?.resolve_export(module, symbol)
    }

    /// Reads `out.len()` bytes from target virtual address `addr` in the active session.
    pub fn read_memory(&self, addr: u64, out: &mut [u8]) -> Result<(), SessionError> {
        self.require_active()?.read_memory(addr, out)
    }

    /// Writes `data` to target virtual address `addr` in the active session.
    pub fn write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), SessionError> {
        self.require_active_mut()?.write_memory(addr, data)
    }

    /// Allocates a tracked remote region in the active session.
    pub fn alloc_region(&mut self, size: usize, protect: u32) -> Result<u64, SessionError> {
        self.require_active_mut()?.alloc_region(size, protect)
    }

    /// Allocates a tracked remote region at `preferred_base` (`0` for OS choice) in the active session.
    pub fn alloc_region_at(
        &mut self,
        preferred_base: u64,
        size: usize,
        protect: u32,
    ) -> Result<u64, SessionError> {
        self.require_active_mut()?
            .alloc_region_at(preferred_base, size, protect)
    }

    /// Changes page protection on a tracked region (or subrange `[offset, offset + len)`).
    ///
    /// When `len` is `None`, protects from `offset` through the end of the tracked region
    /// (protecting the whole region when `offset == 0`).
    pub fn protect_region(
        &mut self,
        base: u64,
        offset: usize,
        len: Option<usize>,
        new_protect: u32,
    ) -> Result<u32, SessionError> {
        self.require_active_mut()?
            .protect_region(base, offset, len, new_protect)
    }

    /// Explicitly frees a tracked remote region in the active session.
    pub fn free_region(&mut self, base: u64) -> Result<(), SessionError> {
        self.require_active_mut()?.free_region(base)
    }

    /// Returns metadata snapshots for all tracked remote regions in the active session.
    pub fn regions(&self) -> Result<Vec<RegionSnapshot>, SessionError> {
        Ok(self.require_active()?.region_snapshots())
    }

    /// Loads a DLL into the active session via `LoadLibraryW` (default remote-thread mode).
    pub fn load_module(&mut self, path: &str) -> Result<LoadedModuleRecord, SessionError> {
        self.require_active_mut()?.load_module(path)
    }

    /// Loads a DLL into the active session using explicit `mode` and bounded `timeout_ms`.
    pub fn load_module_with(
        &mut self,
        path: &str,
        mode: InvokeMode,
        timeout_ms: u32,
    ) -> Result<LoadedModuleRecord, SessionError> {
        self.require_active_mut()?
            .load_module_with(path, mode, timeout_ms)
    }

    /// Unloads a session-loaded module via `FreeLibrary` (default remote-thread mode).
    pub fn unload_module(&mut self, name: &str) -> Result<LoadedModuleRecord, SessionError> {
        self.require_active_mut()?.unload_module(name)
    }

    /// Unloads a session-loaded module using explicit `mode` and bounded `timeout_ms`.
    pub fn unload_module_with(
        &mut self,
        name: &str,
        mode: InvokeMode,
        timeout_ms: u32,
    ) -> Result<LoadedModuleRecord, SessionError> {
        self.require_active_mut()?
            .unload_module_with(name, mode, timeout_ms)
    }

    /// Returns the slice of modules recorded as loaded by the active session.
    pub fn loaded_modules(&self) -> Result<&[LoadedModuleRecord], SessionError> {
        Ok(self.require_active()?.loaded_modules())
    }
}

impl Drop for SessionManager {
    fn drop(&mut self) {
        if let Some(mut session) = self.active.take() {
            let _ = session.close();
        }
    }
}

// ============================================================================
// Thread-local test backend seam
// ============================================================================

#[cfg(test)]
pub(crate) mod test_backend {
    use core::cell::RefCell;
    use std::rc::Rc;

    use windows_sys::Win32::Foundation::{FILETIME, HANDLE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{MODULEENTRY32W, PROCESSENTRY32W};
    use windows_sys::core::BOOL;

    use crate::nt::alloc::test_backend::{SyntheticModel, with_synthetic_backend};
    use crate::nt::process::{self, ProcessBackend};
    use crate::nt::remote_alloc::{self, RemoteAllocBackend, RemoteMemoryInfo};
    use crate::nt::thread::{self, AlignedContext, ThreadBackend};

    use super::SessionBackend;

    pub(super) const ABSENT_BACKEND_PANIC: &str =
        "sys::session test backend is not installed; select an explicit mock scope";

    pub(crate) type BackendHandle = Rc<dyn SessionBackend>;

    #[derive(Clone)]
    pub(super) struct InstalledSessionBackend {
        pub(super) backend: BackendHandle,
        pub(super) alloc_model: SyntheticModel,
    }

    thread_local! {
        static ACTIVE_BACKEND: RefCell<Option<InstalledSessionBackend>> =
            const { RefCell::new(None) };
    }

    struct BackendScopeGuard {
        prev: Option<InstalledSessionBackend>,
    }

    impl Drop for BackendScopeGuard {
        fn drop(&mut self) {
            let prev = self.prev.take();
            let old = ACTIVE_BACKEND.with(|slot| slot.replace(prev));
            drop(old);
        }
    }

    struct SessionProcessAdapter(BackendHandle);

    impl ProcessBackend for SessionProcessAdapter {
        fn open_process(&self, desired_access: u32, inherit_handle: bool, pid: u32) -> HANDLE {
            ProcessBackend::open_process(self.0.as_ref(), desired_access, inherit_handle, pid)
        }

        unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { ProcessBackend::close_handle(self.0.as_ref(), handle) }
        }

        unsafe fn get_exit_code_process(&self, handle: HANDLE, exit_code: &mut u32) -> BOOL {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { ProcessBackend::get_exit_code_process(self.0.as_ref(), handle, exit_code) }
        }

        unsafe fn wait_for_single_object(&self, handle: HANDLE, timeout_ms: u32) -> u32 {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { ProcessBackend::wait_for_single_object(self.0.as_ref(), handle, timeout_ms) }
        }

        unsafe fn get_process_times(
            &self,
            handle: HANDLE,
            creation: &mut FILETIME,
            exit: &mut FILETIME,
            kernel: &mut FILETIME,
            user: &mut FILETIME,
        ) -> BOOL {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe {
                ProcessBackend::get_process_times(
                    self.0.as_ref(),
                    handle,
                    creation,
                    exit,
                    kernel,
                    user,
                )
            }
        }

        unsafe fn is_wow64_process(&self, handle: HANDLE, is_wow64: &mut BOOL) -> BOOL {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { ProcessBackend::is_wow64_process(self.0.as_ref(), handle, is_wow64) }
        }

        fn get_current_process_id(&self) -> u32 {
            ProcessBackend::get_current_process_id(self.0.as_ref())
        }

        fn create_toolhelp32_snapshot(&self, flags: u32, pid: u32) -> HANDLE {
            ProcessBackend::create_toolhelp32_snapshot(self.0.as_ref(), flags, pid)
        }

        unsafe fn module32_first_w(&self, snapshot: HANDLE, entry: &mut MODULEENTRY32W) -> BOOL {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { ProcessBackend::module32_first_w(self.0.as_ref(), snapshot, entry) }
        }

        unsafe fn module32_next_w(&self, snapshot: HANDLE, entry: &mut MODULEENTRY32W) -> BOOL {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { ProcessBackend::module32_next_w(self.0.as_ref(), snapshot, entry) }
        }

        unsafe fn process32_first_w(&self, snapshot: HANDLE, entry: &mut PROCESSENTRY32W) -> BOOL {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { ProcessBackend::process32_first_w(self.0.as_ref(), snapshot, entry) }
        }

        unsafe fn process32_next_w(&self, snapshot: HANDLE, entry: &mut PROCESSENTRY32W) -> BOOL {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { ProcessBackend::process32_next_w(self.0.as_ref(), snapshot, entry) }
        }

        fn get_last_error(&self) -> u32 {
            ProcessBackend::get_last_error(self.0.as_ref())
        }
    }

    struct SessionRemoteAllocAdapter(BackendHandle);

    impl RemoteAllocBackend for SessionRemoteAllocAdapter {
        unsafe fn virtual_alloc_ex(
            &self,
            process: HANDLE,
            address: u64,
            size: usize,
            alloc_type: u32,
            protect: u32,
        ) -> Result<u64, u32> {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe {
                RemoteAllocBackend::virtual_alloc_ex(
                    self.0.as_ref(),
                    process,
                    address,
                    size,
                    alloc_type,
                    protect,
                )
            }
        }

        unsafe fn virtual_protect_ex(
            &self,
            process: HANDLE,
            address: u64,
            size: usize,
            new_protect: u32,
        ) -> Result<u32, u32> {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe {
                RemoteAllocBackend::virtual_protect_ex(
                    self.0.as_ref(),
                    process,
                    address,
                    size,
                    new_protect,
                )
            }
        }

        unsafe fn virtual_query_ex(
            &self,
            process: HANDLE,
            address: u64,
        ) -> Result<RemoteMemoryInfo, u32> {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { RemoteAllocBackend::virtual_query_ex(self.0.as_ref(), process, address) }
        }

        unsafe fn virtual_free_ex(
            &self,
            process: HANDLE,
            address: u64,
            size: usize,
            free_type: u32,
        ) -> Result<(), u32> {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe {
                RemoteAllocBackend::virtual_free_ex(
                    self.0.as_ref(),
                    process,
                    address,
                    size,
                    free_type,
                )
            }
        }

        unsafe fn read_process_memory(
            &self,
            process: HANDLE,
            address: u64,
            out: &mut [u8],
        ) -> Result<usize, u32> {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe {
                RemoteAllocBackend::read_process_memory(self.0.as_ref(), process, address, out)
            }
        }

        unsafe fn write_process_memory(
            &self,
            process: HANDLE,
            address: u64,
            data: &[u8],
        ) -> Result<usize, u32> {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe {
                RemoteAllocBackend::write_process_memory(self.0.as_ref(), process, address, data)
            }
        }
    }

    struct SessionThreadAdapter(BackendHandle);

    impl ThreadBackend for SessionThreadAdapter {
        fn open_thread(
            &self,
            desired_access: u32,
            inherit_handle: bool,
            tid: u32,
        ) -> Result<HANDLE, u32> {
            ThreadBackend::open_thread(self.0.as_ref(), desired_access, inherit_handle, tid)
        }

        unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { ThreadBackend::close_handle(self.0.as_ref(), handle) }
        }

        unsafe fn suspend_thread(&self, handle: HANDLE) -> Result<u32, u32> {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { ThreadBackend::suspend_thread(self.0.as_ref(), handle) }
        }

        unsafe fn resume_thread(&self, handle: HANDLE) -> Result<u32, u32> {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { ThreadBackend::resume_thread(self.0.as_ref(), handle) }
        }

        unsafe fn get_thread_context(
            &self,
            handle: HANDLE,
            ctx: &mut AlignedContext,
        ) -> Result<(), u32> {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { ThreadBackend::get_thread_context(self.0.as_ref(), handle, ctx) }
        }

        unsafe fn set_thread_context(
            &self,
            handle: HANDLE,
            ctx: &AlignedContext,
        ) -> Result<(), u32> {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { ThreadBackend::set_thread_context(self.0.as_ref(), handle, ctx) }
        }

        unsafe fn create_remote_thread(
            &self,
            process: HANDLE,
            stack_size: usize,
            start_address: u64,
            parameter: u64,
            creation_flags: u32,
        ) -> Result<(HANDLE, u32), u32> {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe {
                ThreadBackend::create_remote_thread(
                    self.0.as_ref(),
                    process,
                    stack_size,
                    start_address,
                    parameter,
                    creation_flags,
                )
            }
        }

        unsafe fn wait_for_single_object(
            &self,
            handle: HANDLE,
            timeout_ms: u32,
        ) -> Result<u32, u32> {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { ThreadBackend::wait_for_single_object(self.0.as_ref(), handle, timeout_ms) }
        }

        unsafe fn get_exit_code_thread(&self, handle: HANDLE) -> Result<u32, u32> {
            // SAFETY: Forwarded to underlying mock `SessionBackend`.
            unsafe { ThreadBackend::get_exit_code_thread(self.0.as_ref(), handle) }
        }
    }

    pub(super) fn active_backend() -> InstalledSessionBackend {
        ACTIVE_BACKEND.with(|slot| {
            slot.borrow()
                .as_ref()
                .cloned()
                .expect(ABSENT_BACKEND_PANIC)
        })
    }

    pub(super) fn with_installed<R>(
        installed: InstalledSessionBackend,
        f: impl FnOnce() -> R,
    ) -> R {
        let proc_adapter: Rc<dyn ProcessBackend> =
            Rc::new(SessionProcessAdapter(Rc::clone(&installed.backend)));
        let alloc_adapter: Rc<dyn RemoteAllocBackend> =
            Rc::new(SessionRemoteAllocAdapter(Rc::clone(&installed.backend)));
        let thread_adapter: Rc<dyn ThreadBackend> =
            Rc::new(SessionThreadAdapter(Rc::clone(&installed.backend)));
        let alloc_model = installed.alloc_model.clone();

        let prev = ACTIVE_BACKEND.with(|slot| slot.replace(Some(installed)));
        let _guard = BackendScopeGuard { prev };

        process::test_backend::with_backend(proc_adapter, || {
            remote_alloc::test_backend::with_backend(alloc_adapter, || {
                thread::test_backend::with_backend(thread_adapter, || {
                    with_synthetic_backend(1, None, &alloc_model, f)
                })
            })
        })
    }

    /// Installs `backend` and a caller-provided [`SyntheticModel`] on the current thread for the
    /// dynamic extent of `f`, restoring all previous TLS backends on normal return and unwind.
    pub(crate) fn with_backend_and_alloc<R>(
        backend: BackendHandle,
        alloc_model: SyntheticModel,
        f: impl FnOnce() -> R,
    ) -> R {
        with_installed(
            InstalledSessionBackend {
                backend,
                alloc_model,
            },
            f,
        )
    }

    /// Installs `backend` with a fresh synthetic local-buffer allocator on the current thread for
    /// the dynamic extent of `f`.
    pub(crate) fn with_backend<R>(backend: BackendHandle, f: impl FnOnce() -> R) -> R {
        with_backend_and_alloc(backend, SyntheticModel::new(), f)
    }

    /// Convenience wrapper around [`with_backend`] for owned mock implementations.
    pub(crate) fn with_mock<B: SessionBackend + 'static, R>(
        backend: B,
        f: impl FnOnce() -> R,
    ) -> R {
        with_backend(Rc::new(backend), f)
    }
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use core::cell::RefCell;
    use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;

    use iced_x86::{Decoder, DecoderOptions, Mnemonic};
    use shared::hypercall::{HcMemStatus, MemOpResponse};
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_NO_MORE_FILES, ERROR_NOACCESS, ERROR_PARTIAL_COPY, FILETIME,
        HANDLE, INVALID_HANDLE_VALUE, STILL_ACTIVE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::MODULEENTRY32W;
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE_READ, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY,
        PAGE_READWRITE,
    };
    use windows_sys::core::BOOL;

    use crate::hypercall::{MemOpError, MemOpErrorKind};
    use crate::nt::alloc::test_backend::{ModelEvent, SyntheticModel};
    use crate::nt::process::{
        OwnedProcessHandle, ProcessBackend, ProcessError, ProcessModule, TARGET_SESSION_ACCESS,
    };
    use crate::nt::remote_alloc::{RemoteAllocBackend, RemoteAllocError, RemoteMemoryInfo};
    use crate::nt::thread::{
        AlignedContext, CONTEXT_FULL_AMD64, INFINITE, THREAD_CONTROL_ACCESS, ThreadBackend,
        ThreadError,
    };
    use crate::sys::kernel::KernelState;
    use crate::sys::process::{ProcessResolveError, ResolvedProcess};

    use super::test_backend::{
        ABSENT_BACKEND_PANIC, with_backend, with_backend_and_alloc, with_mock,
    };
    use super::{
        HIJACK_DATA_OFFSET, HIJACK_DONE_OFFSET, HIJACK_RETVAL_OFFSET, HIJACK_TRAMPOLINE_STUB,
        InvokeMode, InvokeRequest, LoadedModuleRecord, PAGE_MASK_U64, PAGE_SIZE, PAGE_SIZE_USIZE,
        SessionBackend, SessionError, SessionLiveness, SessionManager, SessionState, TargetSession,
        TeardownReport, active_session_pid,
    };

    const TARGET_PID: u32 = 4242;
    const TARGET_CR3: u64 = 0x0000_0001_4242_0000;
    const WRITER_CR3: u64 = 0x0000_0001_1111_0000;
    const TARGET_EPROCESS: u64 = 0xFFFF_B400_1234_0000;
    const TARGET_CREATE_TIME: u64 = 0x01DB_1234_5678_9ABC;

    const MAIN_BASE: u64 = 0x0000_7FF6_1000_0000;
    const KERNEL32_BASE: u64 = 0x0000_7FF8_2000_0000;
    const NTDLL_BASE: u64 = 0x0000_7FF8_3000_0000;
    const LOAD_LIBRARY_W_RVA: u32 = 0x1200;
    const FREE_LIBRARY_RVA: u32 = 0x1300;
    const NTDLL_REAL_FN_RVA: u32 = 0x1500;

    const FAKE_PROC_HANDLE: HANDLE = core::ptr::without_provenance_mut(0x1010);
    const FAKE_SNAP_HANDLE: HANDLE = core::ptr::without_provenance_mut(0x2020);
    const FAKE_HIJACK_THREAD: HANDLE = core::ptr::without_provenance_mut(0x3030);

    // ------------------------------------------------------------------------
    // PE32+ image builder for realistic mock target modules
    // ------------------------------------------------------------------------

    enum ExportSpec<'a> {
        Direct(u32),
        Forwarded(&'a [u8]),
    }

    fn write_u16_le(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn write_u32_le(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn write_i32_le(buf: &mut [u8], off: usize, v: i32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// Builds a valid mapped PE32+ x64 image (`size_of_image = 0x3000`) with `.text` at `0x1000`
    /// and `.rdata` (containing the export directory) at `0x2000`.
    fn build_mapped_pe64(exports: &[(&[u8], ExportSpec<'_>)]) -> Vec<u8> {
        let image_size = 0x3000usize;
        let mut img = vec![0u8; image_size];

        // DOS header
        write_u16_le(&mut img, 0x00, 0x5A4D);
        let lfanew = 0x80usize;
        write_i32_le(&mut img, 0x3C, lfanew as i32);

        // NT headers
        write_u32_le(&mut img, lfanew, 0x0000_4550);
        write_u16_le(&mut img, lfanew + 0x04, 0x8664); // AMD64
        write_u16_le(&mut img, lfanew + 0x06, 2); // NumberOfSections (.text, .rdata)
        write_u16_le(&mut img, lfanew + 0x14, 0x00F0); // SizeOfOptionalHeader
        write_u16_le(&mut img, lfanew + 0x16, 0x0022); // Characteristics

        // OptionalHeader64
        let opt = lfanew + 0x18;
        write_u16_le(&mut img, opt, 0x020B); // PE32+
        write_u32_le(&mut img, opt + 0x38, image_size as u32); // SizeOfImage
        write_u32_le(&mut img, opt + 0x3C, 0x0400); // SizeOfHeaders
        write_u32_le(&mut img, opt + 0x6C, 16); // NumberOfRvaAndSizes

        // Section headers
        let sec0 = opt + 0x00F0;
        img[sec0..sec0 + 8].copy_from_slice(b".text\0\0\0");
        write_u32_le(&mut img, sec0 + 0x08, 0x1000); // VirtualSize
        write_u32_le(&mut img, sec0 + 0x0C, 0x1000); // VirtualAddress
        write_u32_le(&mut img, sec0 + 0x24, 0x6000_0020);

        let sec1 = sec0 + 40;
        img[sec1..sec1 + 8].copy_from_slice(b".rdata\0\0");
        write_u32_le(&mut img, sec1 + 0x08, 0x1000); // VirtualSize
        write_u32_le(&mut img, sec1 + 0x0C, 0x2000); // VirtualAddress
        write_u32_le(&mut img, sec1 + 0x24, 0x4000_0040);

        if !exports.is_empty() {
            let exp_dir_rva = 0x2000usize;
            let exp_dir_size = 0x0800usize;
            write_u32_le(&mut img, opt + 0x70, exp_dir_rva as u32);
            write_u32_le(&mut img, opt + 0x74, exp_dir_size as u32);

            let count = exports.len();
            let funcs_rva = exp_dir_rva + 0x40;
            let names_rva = funcs_rva + count * 4;
            let ords_rva = names_rva + count * 4;
            let mut str_cursor = ords_rva + count * 2;

            write_u32_le(&mut img, exp_dir_rva + 0x10, 1); // Base
            write_u32_le(&mut img, exp_dir_rva + 0x14, count as u32); // NumberOfFunctions
            write_u32_le(&mut img, exp_dir_rva + 0x18, count as u32); // NumberOfNames
            write_u32_le(&mut img, exp_dir_rva + 0x1C, funcs_rva as u32);
            write_u32_le(&mut img, exp_dir_rva + 0x20, names_rva as u32);
            write_u32_le(&mut img, exp_dir_rva + 0x24, ords_rva as u32);

            for (idx, (name, spec)) in exports.iter().enumerate() {
                let func_rva = match spec {
                    ExportSpec::Direct(rva) => *rva,
                    ExportSpec::Forwarded(fwd) => {
                        let rva = str_cursor as u32;
                        img[str_cursor..str_cursor + fwd.len()].copy_from_slice(fwd);
                        img[str_cursor + fwd.len()] = 0;
                        str_cursor += fwd.len() + 1;
                        rva
                    }
                };
                write_u32_le(&mut img, funcs_rva + idx * 4, func_rva);

                let name_rva = str_cursor as u32;
                img[str_cursor..str_cursor + name.len()].copy_from_slice(name);
                img[str_cursor + name.len()] = 0;
                str_cursor += name.len() + 1;

                write_u32_le(&mut img, names_rva + idx * 4, name_rva);
                write_u16_le(&mut img, ords_rva + idx * 2, idx as u16);
            }
        }

        img
    }

    // ------------------------------------------------------------------------
    // Unified host mock for SessionBackend
    // ------------------------------------------------------------------------

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum SessionEvent {
        OpenProcess {
            access: u32,
            pid: u32,
        },
        CloseProcessHandle(usize),
        ResolveCr3 {
            pid: u32,
        },
        TranslateVa {
            cr3: u64,
            va: u64,
            gpa: u64,
        },
        MemRead {
            cr3: u64,
            addr: u64,
            len: usize,
            buf_aligned: bool,
        },
        MemWrite {
            cr3: u64,
            addr: u64,
            len: usize,
            buf_aligned: bool,
        },
        RemoteAlloc {
            base: u64,
            size: usize,
            protect: u32,
        },
        RemoteProtect {
            addr: u64,
            size: usize,
            new_protect: u32,
        },
        RemoteFree {
            addr: u64,
        },
        ReadProcessMemory {
            addr: u64,
            len: usize,
        },
        WriteProcessMemory {
            addr: u64,
            len: usize,
        },
        OpenThread {
            tid: u32,
        },
        SuspendThread {
            handle: usize,
        },
        ResumeThread {
            handle: usize,
        },
        GetThreadContext {
            handle: usize,
            flags: u32,
        },
        SetThreadContext {
            handle: usize,
            rip: u64,
            rsp: u64,
            rcx: u64,
            rax: u64,
            eflags: u32,
        },
        CreateRemoteThread {
            start: u64,
            param: u64,
            tid: u32,
        },
        WaitThread {
            handle: usize,
            timeout_ms: u32,
        },
        CloseThreadHandle(usize),
        SleepMs(u32),
    }

    #[derive(Clone)]
    struct MockRegion {
        size: usize,
        protect: u32,
        page_protects: HashMap<u64, u32>,
    }

    impl MockRegion {
        fn protect_for_page(&self, page_va: u64) -> u32 {
            self.page_protects
                .get(&page_va)
                .copied()
                .unwrap_or(self.protect)
        }
    }

    #[derive(Clone)]
    enum ReadInjection {
        /// Copy only `actual_bytes` (< `out.len()`) from present pages and return
        /// `UnexpectedByteCount { expected, actual }`.
        ShortCount { actual_bytes: usize },
        /// Fail immediately with `kind` and zero bytes transferred.
        FailImmediate(MemOpErrorKind),
    }

    #[derive(Clone)]
    enum WriteInjection {
        /// Succeed normally.
        Pass,
        /// Write only `partial_bytes` into target memory, then fail with `status`.
        PartialFail {
            partial_bytes: usize,
            status: HcMemStatus,
        },
        /// Fail immediately without writing any bytes.
        FailImmediate(HcMemStatus),
    }

    struct MockSessionState {
        last_error: u32,
        alive: bool,
        exit_code: u32,
        is_wow64: bool,
        creation_time: u64,
        open_fail: Option<u32>,
        expected_cr3: u64,
        cr3_result: Result<ResolvedProcess, ProcessResolveError>,
        modules: Vec<ProcessModule>,
        snap_cursor: usize,
        /// Mapped 4 KiB target pages currently present in hardware page tables (`P = 1`), keyed
        /// by page-aligned VA.
        pages: BTreeMap<u64, [u8; PAGE_SIZE_USIZE]>,
        /// Committed target pages trimmed from the working set (standby / pagefile backing) so
        /// `translate_va` returns `0` until re-faulted via `ReadProcessMemory` /
        /// `WriteProcessMemory`.
        paged_out: BTreeMap<u64, [u8; PAGE_SIZE_USIZE]>,
        /// Optional set of page-aligned VAs forced to fail `translate_va` even when present.
        fail_translate_pages: HashSet<u64>,
        /// Optional queued read behavior overrides (popped per `mem_read` call).
        read_plan: VecDeque<ReadInjection>,
        /// Optional queued write behavior overrides (popped per `mem_write` call).
        write_plan: VecDeque<WriteInjection>,
        /// Optional Win32 error injected into `read_process_memory` / `write_process_memory`.
        fail_read_process_memory: Option<u32>,
        fail_write_process_memory: Option<u32>,
        /// Optional panic trigger on the Nth `mem_read` call (1-based countdown).
        panic_on_read_countdown: Option<usize>,
        /// Remote allocations managed by `VirtualAllocEx` / `VirtualFreeEx`.
        next_remote_base: u64,
        remote_regions: HashMap<u64, MockRegion>,
        /// Thread control state.
        suspend_count: u32,
        thread_context: AlignedContext,
        next_remote_tid: u32,
        next_remote_thread_handle: usize,
        remote_thread_wait_override: VecDeque<Result<u32, u32>>,
        remote_thread_exit_override: VecDeque<u32>,
        /// Simulated DLL loads keyed by lowercase basename -> assigned base address.
        load_library_next_base: u64,
        /// Whether `LoadLibraryW` should add the loaded DLL to `self.modules`.
        load_library_updates_snapshot: bool,
        load_library_force_null: bool,
        free_library_force_false: bool,
        /// Captured `CreateRemoteThread` invocations `(start_va, param)` and decoded wide strings.
        remote_thread_calls: Vec<(u64, u64)>,
        loaded_wide_paths: Vec<String>,
        /// Hijack simulation: when `ResumeThread` transitions `suspend_count` to 0 after
        /// `SetThreadContext` directed RIP at a scratch stub, optionally complete on poll N.
        hijack_complete_on_poll: Option<(usize, u64)>,
        hijack_poll_count: usize,
        hijack_active_data_va: Option<u64>,
        /// Full ordered event log across all subsystems.
        events: Vec<SessionEvent>,
        /// Captured `(op, writer_cr3)` pairs observed on `mem_read`/`mem_write`.
        observed_writer_cr3s: Vec<(&'static str, u64)>,
    }

    #[derive(Clone)]
    struct MockSessionBackend {
        state: Rc<RefCell<MockSessionState>>,
    }

    impl MockSessionBackend {
        fn new_default() -> Self {
            let mut st = MockSessionState {
                last_error: 0,
                alive: true,
                exit_code: STILL_ACTIVE as u32,
                is_wow64: false,
                creation_time: TARGET_CREATE_TIME,
                open_fail: None,
                expected_cr3: TARGET_CR3,
                cr3_result: Ok(ResolvedProcess {
                    pid: TARGET_PID,
                    eprocess: TARGET_EPROCESS,
                    cr3: TARGET_CR3,
                    raw_directory_table_base: TARGET_CR3 | 0x0018,
                }),
                modules: vec![
                    ProcessModule {
                        base: MAIN_BASE,
                        size: 0x3000,
                        name: "TargetApp.exe".to_owned(),
                        path: "C:\\Target\\TargetApp.exe".to_owned(),
                    },
                    ProcessModule {
                        base: KERNEL32_BASE,
                        size: 0x3000,
                        name: "KERNEL32.DLL".to_owned(),
                        path: "C:\\Windows\\System32\\kernel32.dll".to_owned(),
                    },
                    ProcessModule {
                        base: NTDLL_BASE,
                        size: 0x3000,
                        name: "ntdll.dll".to_owned(),
                        path: "C:\\Windows\\System32\\ntdll.dll".to_owned(),
                    },
                ],
                snap_cursor: 0,
                pages: BTreeMap::new(),
                paged_out: BTreeMap::new(),
                fail_translate_pages: HashSet::new(),
                read_plan: VecDeque::new(),
                write_plan: VecDeque::new(),
                fail_read_process_memory: None,
                fail_write_process_memory: None,
                panic_on_read_countdown: None,
                next_remote_base: 0x0000_0200_0010_0000,
                remote_regions: HashMap::new(),
                suspend_count: 0,
                thread_context: {
                    let mut ctx = AlignedContext::full();
                    ctx.Rip = 0x0000_7FF6_1000_1111;
                    ctx.Rsp = 0x0000_00A0_001F_F008; // intentionally 8-mod-16 to test alignment!
                    ctx.Rbp = 0x0000_00A0_001F_F100;
                    ctx.Rax = 0xAAAA_1111_2222_3333;
                    ctx.Rbx = 0xBBBB_4444_5555_6666;
                    ctx.Rcx = 0xCCCC_7777_8888_9999;
                    ctx.Rdx = 0xDDDD_0000_1111_2222;
                    ctx.R12 = 0x1212_1212_1212_1212;
                    ctx.R15 = 0x1515_1515_1515_1515;
                    ctx.EFlags = 0x0000_0646; // includes DF bit 10 set to verify DF clear & restore!
                    ctx
                },
                next_remote_tid: 9001,
                next_remote_thread_handle: 0x6000,
                remote_thread_wait_override: VecDeque::new(),
                remote_thread_exit_override: VecDeque::new(),
                load_library_next_base: 0x0000_7FF9_1000_0000,
                load_library_updates_snapshot: true,
                load_library_force_null: false,
                free_library_force_false: false,
                remote_thread_calls: Vec::new(),
                loaded_wide_paths: Vec::new(),
                hijack_complete_on_poll: None,
                hijack_poll_count: 0,
                hijack_active_data_va: None,
                events: Vec::new(),
                observed_writer_cr3s: Vec::new(),
            };

            // Map valid PE32+ images for TargetApp.exe, kernel32.dll, and ntdll.dll.
            let main_img = build_mapped_pe64(&[]);
            Self::map_bytes_into(&mut st.pages, MAIN_BASE, &main_img);

            let k32_img = build_mapped_pe64(&[
                (b"LoadLibraryW", ExportSpec::Direct(LOAD_LIBRARY_W_RVA)),
                (b"FreeLibrary", ExportSpec::Direct(FREE_LIBRARY_RVA)),
                (b"ForwardedFn", ExportSpec::Forwarded(b"NTDLL.RealFn")),
            ]);
            Self::map_bytes_into(&mut st.pages, KERNEL32_BASE, &k32_img);

            let ntdll_img = build_mapped_pe64(&[(b"RealFn", ExportSpec::Direct(NTDLL_REAL_FN_RVA))]);
            Self::map_bytes_into(&mut st.pages, NTDLL_BASE, &ntdll_img);

            Self {
                state: Rc::new(RefCell::new(st)),
            }
        }

        fn map_bytes_into(
            pages: &mut BTreeMap<u64, [u8; PAGE_SIZE_USIZE]>,
            base: u64,
            bytes: &[u8],
        ) {
            for (i, &b) in bytes.iter().enumerate() {
                let va = base + i as u64;
                let page_va = va & !PAGE_MASK_U64;
                let off = (va & PAGE_MASK_U64) as usize;
                let page = pages.entry(page_va).or_insert([0u8; PAGE_SIZE_USIZE]);
                page[off] = b;
            }
        }

        fn map_bytes(&self, base: u64, bytes: &[u8]) {
            let mut st = self.state.borrow_mut();
            Self::map_bytes_into(&mut st.pages, base, bytes);
        }

        /// Simulates Windows trimming a present page from the target working set into standby /
        /// pagefile backing: removes it from `pages` (so `translate_va` returns `0`) while
        /// preserving its contents in `paged_out`.
        fn evict_page_to_standby(&self, page_va: u64) {
            let page_va = page_va & !PAGE_MASK_U64;
            let mut st = self.state.borrow_mut();
            if let Some(bytes) = st.pages.remove(&page_va) {
                st.paged_out.insert(page_va, bytes);
            }
        }

        fn read_mock_bytes(&self, addr: u64, len: usize) -> Vec<u8> {
            let st = self.state.borrow();
            let mut out = vec![0u8; len];
            for (i, slot) in out.iter_mut().enumerate() {
                let va = addr + i as u64;
                let page_va = va & !PAGE_MASK_U64;
                let off = (va & PAGE_MASK_U64) as usize;
                *slot = st.pages.get(&page_va).map_or(0, |p| p[off]);
            }
            out
        }

        fn read_wide_string_from_pages(
            pages: &BTreeMap<u64, [u8; PAGE_SIZE_USIZE]>,
            va: u64,
        ) -> String {
            let mut units = Vec::new();
            let mut cursor = va;
            for _ in 0..512 {
                let p0 = cursor & !PAGE_MASK_U64;
                let o0 = (cursor & PAGE_MASK_U64) as usize;
                let p1 = (cursor + 1) & !PAGE_MASK_U64;
                let o1 = ((cursor + 1) & PAGE_MASK_U64) as usize;
                let lo = pages.get(&p0).map_or(0, |p| p[o0]);
                let hi = pages.get(&p1).map_or(0, |p| p[o1]);
                let unit = u16::from_le_bytes([lo, hi]);
                if unit == 0 {
                    break;
                }
                units.push(unit);
                cursor += 2;
            }
            String::from_utf16_lossy(&units)
        }

        fn fill_wide(dst: &mut [u16], s: &str) {
            dst.fill(0);
            for (i, unit) in s.encode_utf16().take(dst.len().saturating_sub(1)).enumerate() {
                dst[i] = unit;
            }
        }
    }

    impl ProcessBackend for MockSessionBackend {
        fn open_process(&self, desired_access: u32, _inherit_handle: bool, pid: u32) -> HANDLE {
            let mut st = self.state.borrow_mut();
            st.events.push(SessionEvent::OpenProcess {
                access: desired_access,
                pid,
            });
            if let Some(err) = st.open_fail {
                st.last_error = err;
                return core::ptr::null_mut();
            }
            FAKE_PROC_HANDLE
        }

        unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
            let mut st = self.state.borrow_mut();
            if handle != FAKE_SNAP_HANDLE {
                st.events
                    .push(SessionEvent::CloseProcessHandle(handle.addr()));
            }
            1
        }

        unsafe fn get_exit_code_process(&self, _handle: HANDLE, exit_code: &mut u32) -> BOOL {
            let st = self.state.borrow();
            *exit_code = if st.alive {
                STILL_ACTIVE as u32
            } else {
                st.exit_code
            };
            1
        }

        unsafe fn wait_for_single_object(&self, _handle: HANDLE, _timeout_ms: u32) -> u32 {
            let st = self.state.borrow();
            if st.alive {
                WAIT_TIMEOUT
            } else {
                WAIT_OBJECT_0
            }
        }

        unsafe fn get_process_times(
            &self,
            _handle: HANDLE,
            creation: &mut FILETIME,
            exit: &mut FILETIME,
            kernel: &mut FILETIME,
            user: &mut FILETIME,
        ) -> BOOL {
            let st = self.state.borrow();
            creation.dwLowDateTime = st.creation_time as u32;
            creation.dwHighDateTime = (st.creation_time >> 32) as u32;
            *exit = FILETIME::default();
            *kernel = FILETIME::default();
            *user = FILETIME::default();
            1
        }

        unsafe fn is_wow64_process(&self, _handle: HANDLE, is_wow64: &mut BOOL) -> BOOL {
            let st = self.state.borrow();
            *is_wow64 = BOOL::from(st.is_wow64);
            1
        }

        fn get_current_process_id(&self) -> u32 {
            1000
        }

        fn create_toolhelp32_snapshot(&self, _flags: u32, _pid: u32) -> HANDLE {
            let mut st = self.state.borrow_mut();
            st.snap_cursor = 0;
            FAKE_SNAP_HANDLE
        }

        unsafe fn module32_first_w(&self, _snapshot: HANDLE, entry: &mut MODULEENTRY32W) -> BOOL {
            let mut st = self.state.borrow_mut();
            if st.modules.is_empty() {
                st.last_error = ERROR_NO_MORE_FILES;
                return 0;
            }
            let m = st.modules[0].clone();
            st.snap_cursor = 1;
            entry.modBaseAddr = core::ptr::without_provenance_mut(m.base as usize);
            entry.modBaseSize = m.size;
            Self::fill_wide(&mut entry.szModule, &m.name);
            Self::fill_wide(&mut entry.szExePath, &m.path);
            1
        }

        unsafe fn module32_next_w(&self, _snapshot: HANDLE, entry: &mut MODULEENTRY32W) -> BOOL {
            let mut st = self.state.borrow_mut();
            if st.snap_cursor >= st.modules.len() {
                st.last_error = ERROR_NO_MORE_FILES;
                return 0;
            }
            let m = st.modules[st.snap_cursor].clone();
            st.snap_cursor += 1;
            entry.modBaseAddr = core::ptr::without_provenance_mut(m.base as usize);
            entry.modBaseSize = m.size;
            Self::fill_wide(&mut entry.szModule, &m.name);
            Self::fill_wide(&mut entry.szExePath, &m.path);
            1
        }

        fn get_last_error(&self) -> u32 {
            self.state.borrow().last_error
        }
    }

    impl RemoteAllocBackend for MockSessionBackend {
        unsafe fn virtual_alloc_ex(
            &self,
            _process: HANDLE,
            address: u64,
            size: usize,
            _alloc_type: u32,
            protect: u32,
        ) -> Result<u64, u32> {
            let mut st = self.state.borrow_mut();
            let rounded = size.next_multiple_of(PAGE_SIZE_USIZE);
            let base = if address != 0 {
                address & !PAGE_MASK_U64
            } else {
                let b = st.next_remote_base;
                st.next_remote_base = b.wrapping_add(rounded as u64 + 0x10000);
                b
            };
            // Faithfully model Windows `VirtualAllocEx(..., MEM_COMMIT | MEM_RESERVE, ...)`:
            // record the committed VAD region with demand-zero PTEs (NOT yet present in `st.pages`
            // until faulted via OS `ReadProcessMemory` / `WriteProcessMemory`).
            st.remote_regions.insert(
                base,
                MockRegion {
                    size,
                    protect,
                    page_protects: HashMap::new(),
                },
            );
            st.events.push(SessionEvent::RemoteAlloc {
                base,
                size,
                protect,
            });
            Ok(base)
        }

        unsafe fn virtual_protect_ex(
            &self,
            _process: HANDLE,
            address: u64,
            size: usize,
            new_protect: u32,
        ) -> Result<u32, u32> {
            let mut st = self.state.borrow_mut();
            st.events.push(SessionEvent::RemoteProtect {
                addr: address,
                size,
                new_protect,
            });
            // Locate owning region covering `address`.
            let found = st
                .remote_regions
                .iter()
                .find(|&(&b, r)| address >= b && address < b + r.size as u64)
                .map(|(&b, _)| b);
            let Some(base) = found else {
                return Err(ERROR_ACCESS_DENIED);
            };
            let first_page = address & !PAGE_MASK_U64;
            let last_byte = address.saturating_add((size.saturating_sub(1)) as u64);
            let last_page = last_byte & !PAGE_MASK_U64;

            let old = {
                let reg = st
                    .remote_regions
                    .get_mut(&base)
                    .expect("owning region just located");
                let old = reg.protect_for_page(first_page);
                if address == base && size == reg.size {
                    reg.protect = new_protect;
                    reg.page_protects.clear();
                } else {
                    let mut p = first_page;
                    loop {
                        reg.page_protects.insert(p, new_protect);
                        if p == last_page {
                            break;
                        }
                        p += PAGE_SIZE;
                    }
                }
                old
            };

            // `PAGE_NOACCESS` / `PAGE_GUARD` clear hardware PTE `P = 0` while preserving backing.
            if (new_protect & 0xFF) == PAGE_NOACCESS || (new_protect & PAGE_GUARD) != 0 {
                let mut p = first_page;
                loop {
                    if let Some(bytes) = st.pages.remove(&p) {
                        st.paged_out.insert(p, bytes);
                    }
                    if p == last_page {
                        break;
                    }
                    p += PAGE_SIZE;
                }
            }
            Ok(old)
        }

        unsafe fn virtual_query_ex(
            &self,
            _process: HANDLE,
            address: u64,
        ) -> Result<RemoteMemoryInfo, u32> {
            let st = self.state.borrow();
            let page_va = address & !PAGE_MASK_U64;
            for (&base, reg) in &st.remote_regions {
                if address >= base && address < base + reg.size as u64 {
                    let prot = reg.protect_for_page(page_va);
                    return Ok(RemoteMemoryInfo {
                        base_address: page_va,
                        allocation_base: base,
                        allocation_protect: reg.protect,
                        region_size: reg.size,
                        state: MEM_COMMIT,
                        protect: prot,
                        mem_type: MEM_PRIVATE,
                    });
                }
            }
            Err(ERROR_ACCESS_DENIED)
        }

        unsafe fn virtual_free_ex(
            &self,
            _process: HANDLE,
            address: u64,
            _size: usize,
            _free_type: u32,
        ) -> Result<(), u32> {
            let mut st = self.state.borrow_mut();
            st.events.push(SessionEvent::RemoteFree { addr: address });
            if let Some(reg) = st.remote_regions.remove(&address) {
                let page_count = reg.size.div_ceil(PAGE_SIZE_USIZE);
                for p in 0..page_count {
                    let page_va = address + (p as u64) * PAGE_SIZE;
                    st.pages.remove(&page_va);
                    st.paged_out.remove(&page_va);
                }
            }
            Ok(())
        }

        unsafe fn read_process_memory(
            &self,
            _process: HANDLE,
            address: u64,
            out: &mut [u8],
        ) -> Result<usize, u32> {
            let mut st = self.state.borrow_mut();
            st.events.push(SessionEvent::ReadProcessMemory {
                addr: address,
                len: out.len(),
            });
            if let Some(err) = st.fail_read_process_memory {
                return Err(err);
            }
            if out.is_empty() {
                return Ok(0);
            }

            for (i, slot) in out.iter_mut().enumerate() {
                let va = address + i as u64;
                let page_va = va & !PAGE_MASK_U64;
                let off = (va & PAGE_MASK_U64) as usize;

                if let Some(page) = st.pages.get(&page_va) {
                    *slot = page[off];
                    continue;
                }

                // Check committed demand-zero / standby remote region.
                let committed_prot = st.remote_regions.iter().find_map(|(&base, reg)| {
                    let rounded = reg.size.next_multiple_of(PAGE_SIZE_USIZE) as u64;
                    if va >= base && va < base + rounded {
                        Some(reg.protect_for_page(page_va))
                    } else {
                        None
                    }
                });
                if let Some(prot) = committed_prot {
                    if (prot & 0xFF) == PAGE_NOACCESS || (prot & PAGE_GUARD) != 0 {
                        return Err(ERROR_NOACCESS);
                    }
                    // Fault committed page from standby backing or demand-zero into `st.pages`.
                    let backing = st
                        .paged_out
                        .remove(&page_va)
                        .unwrap_or([0u8; PAGE_SIZE_USIZE]);
                    let page = st.pages.entry(page_va).or_insert(backing);
                    *slot = page[off];
                    continue;
                }

                // Fault paged-out / standby image or committed page (outside NOACCESS/GUARD
                // remote regions) back into `st.pages` so subsequent hypercalls see it present.
                if let Some(backing) = st.paged_out.remove(&page_va) {
                    let page = st.pages.entry(page_va).or_insert(backing);
                    *slot = page[off];
                    continue;
                }

                return Err(ERROR_PARTIAL_COPY);
            }
            Ok(out.len())
        }

        unsafe fn write_process_memory(
            &self,
            _process: HANDLE,
            address: u64,
            data: &[u8],
        ) -> Result<usize, u32> {
            let mut st = self.state.borrow_mut();
            st.events.push(SessionEvent::WriteProcessMemory {
                addr: address,
                len: data.len(),
            });
            if let Some(err) = st.fail_write_process_memory {
                return Err(err);
            }
            if data.is_empty() {
                return Ok(0);
            }

            for (i, &b) in data.iter().enumerate() {
                let va = address + i as u64;
                let page_va = va & !PAGE_MASK_U64;
                let off = (va & PAGE_MASK_U64) as usize;

                let committed_prot = st.remote_regions.iter().find_map(|(&base, reg)| {
                    let rounded = reg.size.next_multiple_of(PAGE_SIZE_USIZE) as u64;
                    if va >= base && va < base + rounded {
                        Some(reg.protect_for_page(page_va))
                    } else {
                        None
                    }
                });

                if let Some(prot) = committed_prot {
                    // Match real Windows `kernelbase!WriteProcessMemory`: reject `PAGE_NOACCESS`,
                    // `PAGE_GUARD`, and `PAGE_READONLY`.
                    if (prot & PAGE_GUARD) != 0
                        || matches!(prot & 0xFF, PAGE_NOACCESS | PAGE_READONLY)
                    {
                        return Err(ERROR_NOACCESS);
                    }
                    if !st.pages.contains_key(&page_va) {
                        let backing = st
                            .paged_out
                            .remove(&page_va)
                            .unwrap_or([0u8; PAGE_SIZE_USIZE]);
                        st.pages.insert(page_va, backing);
                    }
                    let page = st.pages.get_mut(&page_va).expect("page just faulted");
                    page[off] = b;
                } else if let Some(page) = st.pages.get_mut(&page_va) {
                    page[off] = b;
                } else {
                    return Err(ERROR_PARTIAL_COPY);
                }
            }
            Ok(data.len())
        }
    }

    impl ThreadBackend for MockSessionBackend {
        fn open_thread(
            &self,
            _desired_access: u32,
            _inherit_handle: bool,
            tid: u32,
        ) -> Result<HANDLE, u32> {
            let mut st = self.state.borrow_mut();
            st.events.push(SessionEvent::OpenThread { tid });
            Ok(FAKE_HIJACK_THREAD)
        }

        unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
            self.state
                .borrow_mut()
                .events
                .push(SessionEvent::CloseThreadHandle(handle.addr()));
            1
        }

        unsafe fn suspend_thread(&self, handle: HANDLE) -> Result<u32, u32> {
            let mut st = self.state.borrow_mut();
            let prev = st.suspend_count;
            st.suspend_count += 1;
            st.events.push(SessionEvent::SuspendThread {
                handle: handle.addr(),
            });
            Ok(prev)
        }

        unsafe fn resume_thread(&self, handle: HANDLE) -> Result<u32, u32> {
            let mut st = self.state.borrow_mut();
            let prev = st.suspend_count;
            st.suspend_count = st.suspend_count.saturating_sub(1);
            st.events.push(SessionEvent::ResumeThread {
                handle: handle.addr(),
            });
            Ok(prev)
        }

        unsafe fn get_thread_context(
            &self,
            handle: HANDLE,
            ctx: &mut AlignedContext,
        ) -> Result<(), u32> {
            let mut st = self.state.borrow_mut();
            let flags = ctx.ContextFlags;
            st.events.push(SessionEvent::GetThreadContext {
                handle: handle.addr(),
                flags,
            });
            *ctx = st.thread_context;
            ctx.ContextFlags = flags;
            Ok(())
        }

        unsafe fn set_thread_context(
            &self,
            handle: HANDLE,
            ctx: &AlignedContext,
        ) -> Result<(), u32> {
            let mut st = self.state.borrow_mut();
            st.events.push(SessionEvent::SetThreadContext {
                handle: handle.addr(),
                rip: ctx.Rip,
                rsp: ctx.Rsp,
                rcx: ctx.Rcx,
                rax: ctx.Rax,
                eflags: ctx.EFlags,
            });
            // Detect hijack trampoline launch so poll loop can simulate completion.
            if st.remote_regions.contains_key(&ctx.Rip) {
                st.hijack_active_data_va = Some(ctx.Rip + HIJACK_DATA_OFFSET);
                st.hijack_poll_count = 0;
            } else {
                st.hijack_active_data_va = None;
            }
            st.thread_context = *ctx;
            Ok(())
        }

        unsafe fn create_remote_thread(
            &self,
            _process: HANDLE,
            _stack_size: usize,
            start_address: u64,
            parameter: u64,
            _creation_flags: u32,
        ) -> Result<(HANDLE, u32), u32> {
            let mut st = self.state.borrow_mut();
            let tid = st.next_remote_tid;
            st.next_remote_tid += 1;
            let raw_handle = st.next_remote_thread_handle;
            st.next_remote_thread_handle += 0x10;
            let handle = core::ptr::without_provenance_mut(raw_handle);

            st.remote_thread_calls.push((start_address, parameter));
            st.events.push(SessionEvent::CreateRemoteThread {
                start: start_address,
                param: parameter,
                tid,
            });

            // Simulate standard loader entry points (`LoadLibraryW` and `FreeLibrary`).
            if start_address == KERNEL32_BASE + u64::from(LOAD_LIBRARY_W_RVA) {
                let path = Self::read_wide_string_from_pages(&st.pages, parameter);
                st.loaded_wide_paths.push(path.clone());
                if st.load_library_force_null {
                    st.remote_thread_exit_override.push_back(0);
                } else {
                    let base = st.load_library_next_base;
                    st.load_library_next_base += 0x10_0000;
                    let name = path
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or(&path)
                        .to_owned();
                    if st.load_library_updates_snapshot {
                        st.modules.push(ProcessModule {
                            base,
                            size: 0x2000,
                            name,
                            path,
                        });
                    }
                    // Real Windows 64-bit `GetExitCodeThread` truncates `HMODULE` to low 32 bits!
                    st.remote_thread_exit_override.push_back(base as u32);
                }
            } else if start_address == KERNEL32_BASE + u64::from(FREE_LIBRARY_RVA) {
                if st.free_library_force_false {
                    st.remote_thread_exit_override.push_back(0);
                } else {
                    st.modules.retain(|m| m.base != parameter);
                    st.remote_thread_exit_override.push_back(1);
                }
            }

            Ok((handle, tid))
        }

        unsafe fn wait_for_single_object(
            &self,
            handle: HANDLE,
            timeout_ms: u32,
        ) -> Result<u32, u32> {
            let mut st = self.state.borrow_mut();
            st.events.push(SessionEvent::WaitThread {
                handle: handle.addr(),
                timeout_ms,
            });
            st.remote_thread_wait_override
                .pop_front()
                .unwrap_or(Ok(WAIT_OBJECT_0))
        }

        unsafe fn get_exit_code_thread(&self, _handle: HANDLE) -> Result<u32, u32> {
            let mut st = self.state.borrow_mut();
            Ok(st.remote_thread_exit_override.pop_front().unwrap_or(0))
        }
    }

    impl SessionBackend for MockSessionBackend {
        unsafe fn resolve_process_cr3(
            &self,
            _kernel: &KernelState,
            pid: u32,
        ) -> Result<ResolvedProcess, ProcessResolveError> {
            let mut st = self.state.borrow_mut();
            st.events.push(SessionEvent::ResolveCr3 { pid });
            st.cr3_result.clone()
        }

        unsafe fn translate_va(&self, cr3: u64, va: u64) -> u64 {
            let mut st = self.state.borrow_mut();
            let page_va = va & !PAGE_MASK_U64;
            let gpa = if cr3 == st.expected_cr3
                && st.pages.contains_key(&page_va)
                && !st.fail_translate_pages.contains(&page_va)
            {
                0x0000_0002_0000_0000 | (page_va & 0x0FFF_FFFF)
            } else {
                0
            };
            st.events.push(SessionEvent::TranslateVa { cr3, va, gpa });
            gpa
        }

        unsafe fn mem_read(
            &self,
            writer_cr3: u64,
            target_cr3: u64,
            target_addr: u64,
            out: &mut [u8],
        ) -> Result<(), MemOpError> {
            let buf_aligned = out.as_ptr().addr().is_multiple_of(PAGE_SIZE_USIZE);
            assert!(
                buf_aligned,
                "TargetSession must pass a 4096-byte page-aligned staging buffer to mem_read"
            );

            let mut st = self.state.borrow_mut();
            st.observed_writer_cr3s.push(("read", writer_cr3));
            st.events.push(SessionEvent::MemRead {
                cr3: target_cr3,
                addr: target_addr,
                len: out.len(),
                buf_aligned,
            });

            if let Some(rem) = st.panic_on_read_countdown.as_mut() {
                if *rem <= 1 {
                    st.panic_on_read_countdown = None;
                    drop(st);
                    panic!("simulated panic during mem_read");
                }
                *rem -= 1;
            }

            // Simulate hijacked thread completion writing `{ done = 1, retval }` on poll N.
            if let Some(data_va) = st.hijack_active_data_va
                && target_addr == data_va
                && out.len() == 16
            {
                st.hijack_poll_count += 1;
                if let Some((trigger_poll, retval)) = st.hijack_complete_on_poll
                    && st.hijack_poll_count >= trigger_poll
                {
                    let mut block = [0u8; 16];
                    block[0..8].copy_from_slice(&1u64.to_le_bytes());
                    block[8..16].copy_from_slice(&retval.to_le_bytes());
                    Self::map_bytes_into(&mut st.pages, data_va, &block);
                }
            }

            if target_cr3 != st.expected_cr3 {
                return Err(MemOpError {
                    kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed),
                    status: Some(HcMemStatus::TargetTranslationFailed),
                    raw_response: MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0),
                    bytes_transferred: 0,
                });
            }

            if let Some(injection) = st.read_plan.pop_front() {
                match injection {
                    ReadInjection::ShortCount { actual_bytes } => {
                        let count = actual_bytes.min(out.len().saturating_sub(1));
                        for (i, slot) in out[..count].iter_mut().enumerate() {
                            let va = target_addr + i as u64;
                            let page_va = va & !PAGE_MASK_U64;
                            let off = (va & PAGE_MASK_U64) as usize;
                            if let Some(page) = st.pages.get(&page_va) {
                                *slot = page[off];
                            }
                        }
                        return Err(MemOpError {
                            kind: MemOpErrorKind::UnexpectedByteCount {
                                expected: out.len() as u32,
                                actual: count as u32,
                            },
                            status: Some(HcMemStatus::Ok),
                            raw_response: MemOpResponse::new(HcMemStatus::Ok, count as u32),
                            bytes_transferred: count,
                        });
                    }
                    ReadInjection::FailImmediate(kind) => {
                        let status = match kind {
                            MemOpErrorKind::HypervisorStatus(s) => Some(s),
                            MemOpErrorKind::UnexpectedByteCount { .. } => Some(HcMemStatus::Ok),
                            _ => None,
                        };
                        let raw_response = match kind {
                            MemOpErrorKind::AttachmentNotPresent => MemOpResponse::from_raw(0x20),
                            MemOpErrorKind::HypervisorStatus(s) => MemOpResponse::new(s, 0),
                            _ => MemOpResponse(0),
                        };
                        return Err(MemOpError {
                            kind,
                            status,
                            raw_response,
                            bytes_transferred: 0,
                        });
                    }
                }
            }

            for (i, slot) in out.iter_mut().enumerate() {
                let va = target_addr + i as u64;
                let page_va = va & !PAGE_MASK_U64;
                let off = (va & PAGE_MASK_U64) as usize;
                let Some(page) = st.pages.get(&page_va) else {
                    return Err(MemOpError {
                        kind: MemOpErrorKind::HypervisorStatus(
                            HcMemStatus::TargetTranslationFailed,
                        ),
                        status: Some(HcMemStatus::TargetTranslationFailed),
                        raw_response: MemOpResponse::new(
                            HcMemStatus::TargetTranslationFailed,
                            i as u32,
                        ),
                        bytes_transferred: i,
                    });
                };
                *slot = page[off];
            }
            Ok(())
        }

        unsafe fn mem_write(
            &self,
            writer_cr3: u64,
            target_cr3: u64,
            target_addr: u64,
            data: &[u8],
        ) -> Result<(), MemOpError> {
            let buf_aligned = data.as_ptr().addr().is_multiple_of(PAGE_SIZE_USIZE);
            assert!(
                buf_aligned,
                "TargetSession must pass a 4096-byte page-aligned staging buffer to mem_write"
            );

            let mut st = self.state.borrow_mut();
            st.observed_writer_cr3s.push(("write", writer_cr3));
            st.events.push(SessionEvent::MemWrite {
                cr3: target_cr3,
                addr: target_addr,
                len: data.len(),
                buf_aligned,
            });

            if target_cr3 != st.expected_cr3 {
                return Err(MemOpError {
                    kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed),
                    status: Some(HcMemStatus::TargetTranslationFailed),
                    raw_response: MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0),
                    bytes_transferred: 0,
                });
            }

            let injection = st.write_plan.pop_front().unwrap_or(WriteInjection::Pass);
            match injection {
                WriteInjection::FailImmediate(status) => {
                    return Err(MemOpError {
                        kind: MemOpErrorKind::HypervisorStatus(status),
                        status: Some(status),
                        raw_response: MemOpResponse::new(status, 0),
                        bytes_transferred: 0,
                    });
                }
                WriteInjection::PartialFail {
                    partial_bytes,
                    status,
                } => {
                    let count = partial_bytes.min(data.len());
                    for (i, &b) in data[..count].iter().enumerate() {
                        let va = target_addr + i as u64;
                        let page_va = va & !PAGE_MASK_U64;
                        let off = (va & PAGE_MASK_U64) as usize;
                        if let Some(page) = st.pages.get_mut(&page_va) {
                            page[off] = b;
                        }
                    }
                    return Err(MemOpError {
                        kind: MemOpErrorKind::HypervisorStatus(status),
                        status: Some(status),
                        raw_response: MemOpResponse::new(status, count as u32),
                        bytes_transferred: count,
                    });
                }
                WriteInjection::Pass => {}
            }

            for (i, &b) in data.iter().enumerate() {
                let va = target_addr + i as u64;
                let page_va = va & !PAGE_MASK_U64;
                let off = (va & PAGE_MASK_U64) as usize;
                let Some(page) = st.pages.get_mut(&page_va) else {
                    return Err(MemOpError {
                        kind: MemOpErrorKind::HypervisorStatus(
                            HcMemStatus::TargetTranslationFailed,
                        ),
                        status: Some(HcMemStatus::TargetTranslationFailed),
                        raw_response: MemOpResponse::new(
                            HcMemStatus::TargetTranslationFailed,
                            i as u32,
                        ),
                        bytes_transferred: i,
                    });
                };
                page[off] = b;
            }
            Ok(())
        }

        fn sleep_ms(&self, ms: u32) {
            self.state.borrow_mut().events.push(SessionEvent::SleepMs(ms));
        }
    }

    fn test_kernel() -> KernelState {
        KernelState {
            user_cr3: WRITER_CR3,
            kernel_cr3: WRITER_CR3,
            modules_list: HashMap::new(),
        }
    }

    // ------------------------------------------------------------------------
    // Tests
    // ------------------------------------------------------------------------

    #[test]
    fn open_validates_process_cr3_header_and_refuses_second_active_session() {
        let kernel = test_kernel();
        let alloc_model = SyntheticModel::new();
        let mock = MockSessionBackend::new_default();

        with_backend_and_alloc(Rc::new(mock.clone()), alloc_model.clone(), || {
            // PID 0 is rejected immediately without acquiring the session slot.
            assert_eq!(
                TargetSession::open(&kernel, 0).unwrap_err(),
                SessionError::Process(ProcessError::InvalidPid(0))
            );
            assert_eq!(active_session_pid(), None);

            // Failed open paths (WOW64, dead process, invalid header) must close handles and
            // release the active-session slot cleanly.
            mock.state.borrow_mut().is_wow64 = true;
            assert_eq!(
                TargetSession::open(&kernel, TARGET_PID).unwrap_err(),
                SessionError::UnsupportedArchitecture { pid: TARGET_PID }
            );
            assert_eq!(active_session_pid(), None);
            mock.state.borrow_mut().is_wow64 = false;

            mock.state.borrow_mut().alive = false;
            assert_eq!(
                TargetSession::open(&kernel, TARGET_PID).unwrap_err(),
                SessionError::ProcessNotAlive { pid: TARGET_PID }
            );
            assert_eq!(active_session_pid(), None);
            mock.state.borrow_mut().alive = true;

            // Corrupt MZ signature at MAIN_BASE to prove CR3 header validation rejects bad CR3.
            mock.map_bytes(MAIN_BASE, &[0x00, 0x00]);
            assert_eq!(
                TargetSession::open(&kernel, TARGET_PID).unwrap_err(),
                SessionError::InvalidMainModuleHeader {
                    pid: TARGET_PID,
                    base: MAIN_BASE,
                }
            );
            assert_eq!(active_session_pid(), None);

            // Restore valid PE32+ main module image and clear events.
            let main_img = build_mapped_pe64(&[]);
            mock.map_bytes(MAIN_BASE, &main_img);
            mock.state.borrow_mut().events.clear();

            // Valid open path.
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open session");
            assert_eq!(session.pid(), TARGET_PID);
            assert_eq!(session.creation_time(), TARGET_CREATE_TIME);
            assert_eq!(session.cr3(), TARGET_CR3);
            assert_eq!(session.eprocess(), TARGET_EPROCESS);
            assert_eq!(session.state(), SessionState::Active);
            assert_eq!(session.main_module().base, MAIN_BASE);
            assert_eq!(session.main_module().name, "TargetApp.exe");
            assert_eq!(session.modules().len(), 3);
            assert_eq!(active_session_pid(), Some(TARGET_PID));

            // Verify OpenProcess used TARGET_SESSION_ACCESS and header read used page-aligned staging.
            let events_after_open = mock.state.borrow().events.clone();
            assert!(events_after_open.contains(&SessionEvent::OpenProcess {
                access: TARGET_SESSION_ACCESS,
                pid: TARGET_PID,
            }));
            assert!(events_after_open.contains(&SessionEvent::ResolveCr3 { pid: TARGET_PID }));
            assert!(events_after_open.contains(&SessionEvent::MemRead {
                cr3: TARGET_CR3,
                addr: MAIN_BASE,
                len: PAGE_SIZE_USIZE,
                buf_aligned: true,
            }));

            // Second session must be refused immediately without issuing another OpenProcess.
            let open_calls_before = mock
                .state
                .borrow()
                .events
                .iter()
                .filter(|e| matches!(e, SessionEvent::OpenProcess { .. }))
                .count();
            assert_eq!(
                TargetSession::open(&kernel, 9999).unwrap_err(),
                SessionError::SessionAlreadyActive {
                    active_pid: TARGET_PID,
                }
            );
            let open_calls_after = mock
                .state
                .borrow()
                .events
                .iter()
                .filter(|e| matches!(e, SessionEvent::OpenProcess { .. }))
                .count();
            assert_eq!(open_calls_before, open_calls_after);

            // Closing clears the active slot so a subsequent session can open.
            let _ = session.close();
            assert_eq!(active_session_pid(), None);

            let second = TargetSession::open(&kernel, TARGET_PID).expect("reopen after close");
            assert_eq!(second.state(), SessionState::Active);
            drop(second);
            assert_eq!(active_session_pid(), None);
        });

        // Verify every local staging VirtualAllocBuf was locked and freed with zero leaks.
        assert_eq!(alloc_model.live_count(), 0);
        let alloc_events = alloc_model.events();
        assert!(alloc_events.iter().any(|e| matches!(e, ModelEvent::Lock { result: 1, .. })));
        assert!(alloc_events.iter().any(|e| matches!(e, ModelEvent::Free { result: 1, .. })));
    }

    #[test]
    fn resolve_module_case_insensitive_and_resolve_export_via_pe_parser() {
        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();

        with_mock(mock.clone(), || {
            let session = TargetSession::open(&kernel, TARGET_PID).expect("open session");

            // Case-insensitive module lookups over snapshot.
            assert_eq!(
                session.resolve_module("kernel32.dll").map(|m| m.base),
                Some(KERNEL32_BASE)
            );
            assert_eq!(
                session.resolve_module("KeRnEl32.DlL").map(|m| m.base),
                Some(KERNEL32_BASE)
            );
            assert_eq!(
                session.resolve_module("NTDLL.DLL").map(|m| m.base),
                Some(NTDLL_BASE)
            );
            assert_eq!(
                session.resolve_module("targetapp.exe").map(|m| m.base),
                Some(MAIN_BASE)
            );
            assert_eq!(
                session
                    .resolve_module("c:\\windows\\system32\\KERNEL32.DLL")
                    .map(|m| m.base),
                Some(KERNEL32_BASE)
            );
            assert_eq!(session.resolve_module("missing.dll"), None);
            assert_eq!(session.resolve_module(""), None);

            // Direct PE32+ exports resolved via `sys::dump::run` + `pe::ImageRef` using session reader.
            assert_eq!(
                session
                    .resolve_export("kernel32.dll", "LoadLibraryW")
                    .expect("LoadLibraryW"),
                KERNEL32_BASE + u64::from(LOAD_LIBRARY_W_RVA)
            );
            assert_eq!(
                session
                    .resolve_export("KERNEL32.DLL", "FreeLibrary")
                    .expect("FreeLibrary"),
                KERNEL32_BASE + u64::from(FREE_LIBRARY_RVA)
            );

            // Forwarded export: `kernel32.dll!ForwardedFn` -> `NTDLL.RealFn`.
            assert_eq!(
                session
                    .resolve_export("kernel32.dll", "ForwardedFn")
                    .expect("forwarded export"),
                NTDLL_BASE + u64::from(NTDLL_REAL_FN_RVA)
            );

            // Missing symbol and missing module errors.
            assert_eq!(
                session.resolve_export("kernel32.dll", "NoSuchSymbol").unwrap_err(),
                SessionError::ExportNotFound {
                    module: "KERNEL32.DLL".to_owned(),
                    symbol: "NoSuchSymbol".to_owned(),
                }
            );
            assert_eq!(
                session.resolve_export("ghost.dll", "Fn").unwrap_err(),
                SessionError::ModuleNotFound {
                    name: "ghost.dll".to_owned(),
                }
            );
        });
    }

    #[test]
    fn read_and_write_memory_handle_missing_pages_and_locked_staging_alignment() {
        let kernel = test_kernel();
        let alloc_model = SyntheticModel::new();
        let mock = MockSessionBackend::new_default();

        // Map page 0 (`0x5000_0000`) and page 2 (`0x5000_2000`), leaving page 1 (`0x5000_1000`) absent!
        let page0_va: u64 = 0x0000_0100_5000_0000;
        let page1_va: u64 = page0_va + PAGE_SIZE;
        let page2_va: u64 = page0_va + 2 * PAGE_SIZE;
        mock.map_bytes(page0_va, &[0xAAu8; PAGE_SIZE_USIZE]);
        mock.map_bytes(page2_va, &[0xCCu8; PAGE_SIZE_USIZE]);

        with_backend_and_alloc(Rc::new(mock.clone()), alloc_model.clone(), || {
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open session");

            // Successful read from mapped page 0.
            let mut buf = [0u8; 32];
            session.read_memory(page0_va + 0x10, &mut buf).expect("read mapped");
            assert_eq!(buf, [0xAAu8; 32]);

            // Read crossing into missing page 1 returns MemoryRead(TargetTranslationFailed) with
            // partial prefix transferred up to the page boundary.
            let mut cross_buf = [0u8; 64];
            let read_err = session
                .read_memory(page0_va + PAGE_SIZE - 16, &mut cross_buf)
                .unwrap_err();
            match read_err {
                SessionError::MemoryRead { source, .. } => {
                    assert_eq!(source.status, Some(HcMemStatus::TargetTranslationFailed));
                    assert_eq!(source.bytes_transferred, 16);
                }
                other => panic!("expected MemoryRead, got {other:?}"),
            }
            assert_eq!(&cross_buf[..16], &[0xAAu8; 16]);

            // Write spanning unaligned `[page0 + 0x800 .. page2 + 0x800)` touches page0, page1, page2.
            // Pre-write page check MUST fail on missing `page1_va` with ZERO mem_write calls!
            mock.state.borrow_mut().events.clear();
            let payload = vec![0x55u8; 2 * PAGE_SIZE_USIZE];
            let write_err = session
                .write_memory(page0_va + 0x800, &payload)
                .unwrap_err();
            assert_eq!(
                write_err,
                SessionError::PageNotPresent {
                    addr: page0_va + 0x800,
                    missing_page: page1_va,
                }
            );
            assert!(
                !mock
                    .state
                    .borrow()
                    .events
                    .iter()
                    .any(|e| matches!(e, SessionEvent::MemWrite { .. })),
                "write_memory must not issue mem_write when a spanned page is missing"
            );
            // Page 0 and Page 2 must remain completely untouched.
            assert_eq!(mock.read_mock_bytes(page0_va + 0x800, 16), vec![0xAAu8; 16]);
            assert_eq!(mock.read_mock_bytes(page2_va, 16), vec![0xCCu8; 16]);

            // Now map page 1 and verify full 3-page unaligned write + readback succeeds.
            mock.map_bytes(page1_va, &[0xBBu8; PAGE_SIZE_USIZE]);
            session
                .write_memory(page0_va + 0x800, &payload)
                .expect("write all mapped pages");
            let mut verify = vec![0u8; payload.len()];
            session
                .read_memory(page0_va + 0x800, &mut verify)
                .expect("readback");
            assert_eq!(verify, payload);
        });

        assert_eq!(alloc_model.live_count(), 0);
    }

    #[test]
    fn partial_write_restores_original_bytes_for_single_and_multi_chunk_failures() {
        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();

        // Map 24 contiguous pages (96 KiB) with unique deterministic original bytes.
        let base_va: u64 = 0x0000_0100_6000_0000;
        let total_len = 24 * PAGE_SIZE_USIZE; // 96 KiB (> 64 KiB single chunk)
        let original: Vec<u8> = (0..total_len)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xFF) as u8)
            .collect();
        mock.map_bytes(base_va, &original);

        with_mock(mock.clone(), || {
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open session");

            // Case 1: Single-chunk 8 KiB write stops part-way after 4096 bytes -> restored!
            let patch_8k = vec![0xEEu8; 2 * PAGE_SIZE_USIZE];
            mock.state
                .borrow_mut()
                .write_plan
                .push_back(WriteInjection::PartialFail {
                    partial_bytes: PAGE_SIZE_USIZE,
                    status: HcMemStatus::TargetTranslationFailed,
                });
            let err1 = session.write_memory(base_va, &patch_8k).unwrap_err();
            match err1 {
                SessionError::MemoryWrite {
                    addr,
                    len,
                    source,
                    restored,
                } => {
                    assert_eq!(addr, base_va);
                    assert_eq!(len, patch_8k.len());
                    assert_eq!(source.status, Some(HcMemStatus::TargetTranslationFailed));
                    assert_eq!(source.bytes_transferred, PAGE_SIZE_USIZE);
                    assert!(restored, "partial write prefix must be restored");
                }
                other => panic!("expected MemoryWrite, got {other:?}"),
            }
            assert_eq!(
                mock.read_mock_bytes(base_va, patch_8k.len()),
                original[..patch_8k.len()]
            );

            // Case 2: Multi-chunk 96 KiB write: chunk 0 (64 KiB) succeeds, chunk 1 fails after
            // 4096 bytes -> all 69,632 modified bytes must be rolled back to `original`!
            let patch_96k = vec![0x77u8; total_len];
            {
                let mut st = mock.state.borrow_mut();
                st.write_plan.push_back(WriteInjection::Pass); // chunk 0 (64 KiB)
                st.write_plan.push_back(WriteInjection::PartialFail {
                    partial_bytes: PAGE_SIZE_USIZE,
                    status: HcMemStatus::TargetTranslationFailed,
                }); // chunk 1 stops after 4 KiB
            }
            let err2 = session.write_memory(base_va, &patch_96k).unwrap_err();
            match err2 {
                SessionError::MemoryWrite {
                    source, restored, ..
                } => {
                    assert_eq!(source.bytes_transferred, 64 * 1024 + PAGE_SIZE_USIZE);
                    assert!(restored, "multi-chunk partial write must be restored");
                }
                other => panic!("expected MemoryWrite, got {other:?}"),
            }
            assert_eq!(mock.read_mock_bytes(base_va, total_len), original);

            // Case 3: Restore itself fails -> `restored == false` reported truthfully without panic.
            {
                let mut st = mock.state.borrow_mut();
                st.write_plan.push_back(WriteInjection::PartialFail {
                    partial_bytes: 512,
                    status: HcMemStatus::TargetTranslationFailed,
                });
                st.write_plan
                    .push_back(WriteInjection::FailImmediate(HcMemStatus::TargetTranslationFailed));
            }
            let err3 = session.write_memory(base_va, &patch_8k).unwrap_err();
            assert!(matches!(
                err3,
                SessionError::MemoryWrite { restored: false, .. }
            ));
        });
    }

    #[test]
    fn region_lifecycle_alloc_protect_subrange_free_and_liveness_guards() {
        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();

        with_mock(mock.clone(), || {
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open session");

            let r1 = session
                .alloc_region(0x2000, PAGE_READWRITE)
                .expect("alloc r1");
            let r2 = session
                .alloc_region(0x3000, PAGE_READWRITE)
                .expect("alloc r2");
            let r3 = session
                .alloc_region(0x1000, PAGE_READWRITE)
                .expect("alloc r3");

            assert_eq!(
                session.regions().iter().map(|r| r.base()).collect::<Vec<_>>(),
                vec![r1, r2, r3]
            );

            // Valid subrange protect on r2.
            let old = session
                .protect_subrange(r2, 0x1000, 0x1000, PAGE_EXECUTE_READ)
                .expect("protect subrange");
            assert_eq!(old, PAGE_READWRITE);

            // Out-of-bounds subrange is rejected by `nt::remote_alloc`.
            assert_eq!(
                session
                    .protect_subrange(r2, 0x2000, 0x2000, PAGE_READONLY)
                    .unwrap_err(),
                SessionError::RemoteAlloc(RemoteAllocError::SubrangeOutOfBounds {
                    offset: 0x2000,
                    len: 0x2000,
                    region_size: 0x3000,
                })
            );

            // Explicit free of middle region r2 preserves remaining order [r1, r3].
            session.free_region(r2).expect("free r2");
            assert_eq!(
                session.regions().iter().map(|r| r.base()).collect::<Vec<_>>(),
                vec![r1, r3]
            );
            // Second free of r2 fails with RegionNotFound.
            assert_eq!(
                session.free_region(r2).unwrap_err(),
                SessionError::RegionNotFound { base: r2 }
            );

            // Mark target process dead and verify EVERY remote operation refuses cleanly before
            // touching OS/hypervisor backends!
            mock.state.borrow_mut().alive = false;
            mock.state.borrow_mut().events.clear();

            assert_eq!(
                session.alloc_region(0x1000, PAGE_READWRITE).unwrap_err(),
                SessionError::ProcessNotAlive { pid: TARGET_PID }
            );
            assert_eq!(
                session
                    .protect_subrange(r1, 0, 0x1000, PAGE_READONLY)
                    .unwrap_err(),
                SessionError::ProcessNotAlive { pid: TARGET_PID }
            );
            assert_eq!(
                session.free_region(r1).unwrap_err(),
                SessionError::ProcessNotAlive { pid: TARGET_PID }
            );
            assert_eq!(
                session.read_memory(MAIN_BASE, &mut [0u8; 8]).unwrap_err(),
                SessionError::ProcessNotAlive { pid: TARGET_PID }
            );
            assert_eq!(
                session.write_memory(MAIN_BASE, &[1, 2, 3, 4]).unwrap_err(),
                SessionError::ProcessNotAlive { pid: TARGET_PID }
            );
            assert_eq!(
                session
                    .invoke_in_session(InvokeRequest::new(0x1234, 0))
                    .unwrap_err(),
                SessionError::ProcessNotAlive { pid: TARGET_PID }
            );
            assert!(
                mock.state.borrow().events.is_empty(),
                "dead process must short-circuit before any remote backend call"
            );
        });
    }

    #[test]
    fn invoke_in_session_remote_thread_and_hijack_success_timeout_and_unwind_restore() {
        // First verify the 33-byte x64 hijack trampoline disassembles to exact expected semantics.
        let stub_base: u64 = 0x0000_0200_0050_0000;
        let mut decoder = Decoder::with_ip(64, &HIJACK_TRAMPOLINE_STUB, stub_base, DecoderOptions::NONE);
        let mut mnemonics = Vec::new();
        let mut rip_targets = Vec::new();
        while decoder.can_decode() {
            let insn = decoder.decode();
            assert!(!insn.is_invalid());
            mnemonics.push(insn.mnemonic());
            if insn.is_ip_rel_memory_operand() {
                rip_targets.push(insn.ip_rel_memory_address());
            }
        }
        assert_eq!(
            mnemonics,
            vec![
                Mnemonic::Sub,
                Mnemonic::Call,
                Mnemonic::Add,
                Mnemonic::Mov,
                Mnemonic::Mov,
                Mnemonic::Xchg,
                Mnemonic::Pause,
                Mnemonic::Jmp,
            ]
        );
        assert_eq!(
            rip_targets,
            vec![
                stub_base + HIJACK_RETVAL_OFFSET,
                stub_base + HIJACK_DONE_OFFSET,
            ]
        );

        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();
        let orig_ctx = mock.state.borrow().thread_context;

        with_mock(mock.clone(), || {
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open session");

            // Unbounded timeout and null target rejected.
            assert_eq!(
                session
                    .invoke_in_session(InvokeRequest::remote_thread(0, 1, 100))
                    .unwrap_err(),
                SessionError::InvalidTargetAddress(0)
            );
            assert_eq!(
                session
                    .invoke_in_session(InvokeRequest::remote_thread(0x1000, 1, INFINITE))
                    .unwrap_err(),
                SessionError::InvalidTimeout(INFINITE)
            );

            // 1. Default RemoteThread success & bounded timeout.
            mock.state.borrow_mut().remote_thread_exit_override.push_back(0xCAFE);
            let rt_ok = session
                .invoke_in_session(InvokeRequest::remote_thread(0x0000_7FF8_0000_1234, 0xABCD, 250))
                .expect("remote thread invoke");
            assert_eq!(rt_ok.return_value, 0xCAFE);
            assert!(rt_ok.tid.is_some());

            mock.state
                .borrow_mut()
                .remote_thread_wait_override
                .push_back(Ok(WAIT_TIMEOUT));
            let rt_to = session
                .invoke_in_session(InvokeRequest::remote_thread(0x0000_7FF8_0000_1234, 0x1, 50))
                .unwrap_err();
            assert_eq!(
                rt_to,
                SessionError::InvokeTimeout {
                    target_va: 0x0000_7FF8_0000_1234,
                    timeout_ms: 50,
                    context_restored: false,
                }
            );

            // 2. Alternate ThreadHijack success: full 64-bit return value, aligned stack, DF cleared,
            //    exact original context restored, scratch region freed, suspend_count == 0.
            let target_fn = 0x0000_7FF8_2000_5555;
            let arg_val = 0x0000_0200_1234_5678;
            let expected_ret = 0x0000_7FF9_DEAD_BEEF;
            mock.state.borrow_mut().hijack_complete_on_poll = Some((2, expected_ret));
            mock.state.borrow_mut().events.clear();

            let hijack_ok = session
                .invoke_in_session(InvokeRequest::thread_hijack(777, target_fn, arg_val, 100))
                .expect("hijack invoke");
            assert_eq!(hijack_ok.return_value, expected_ret);
            assert_eq!(hijack_ok.tid, Some(777));
            assert_eq!(mock.state.borrow().suspend_count, 0);
            assert_eq!(mock.state.borrow().remote_regions.len(), 0);

            // Verify exact saved context was restored bit-for-bit.
            let restored = mock.state.borrow().thread_context;
            assert_eq!(restored.Rip, orig_ctx.Rip);
            assert_eq!(restored.Rsp, orig_ctx.Rsp);
            assert_eq!(restored.Rbp, orig_ctx.Rbp);
            assert_eq!(restored.Rax, orig_ctx.Rax);
            assert_eq!(restored.Rbx, orig_ctx.Rbx);
            assert_eq!(restored.Rcx, orig_ctx.Rcx);
            assert_eq!(restored.Rdx, orig_ctx.Rdx);
            assert_eq!(restored.R12, orig_ctx.R12);
            assert_eq!(restored.R15, orig_ctx.R15);
            assert_eq!(restored.EFlags, orig_ctx.EFlags);

            // Verify the intermediate SetThreadContext aligned RSP (% 16 == 0, < orig_rsp),
            // passed `arg_val` in RCX, `target_fn` in RAX, cleared DF, and protected code RX.
            let events = mock.state.borrow().events.clone();
            assert!(events.iter().any(|e| matches!(
                e,
                SessionEvent::GetThreadContext {
                    flags: CONTEXT_FULL_AMD64,
                    ..
                }
            )));
            assert!(events.iter().any(|e| matches!(
                e,
                SessionEvent::RemoteProtect {
                    size: PAGE_SIZE_USIZE,
                    new_protect: PAGE_EXECUTE_READ,
                    ..
                }
            )));
            // Reject tid == 0 via ThreadError::InvalidThreadId(0) on ThreadHijack.
            assert_eq!(
                session
                    .invoke_in_session(InvokeRequest {
                        target_va: target_fn,
                        arg: 0,
                        timeout_ms: 10,
                        mode: InvokeMode::ThreadHijack { tid: 0 },
                    })
                    .unwrap_err(),
                SessionError::Thread(ThreadError::InvalidThreadId(0))
            );
            let set_ctx_events: Vec<_> = events
                .iter()
                .filter_map(|e| match e {
                    SessionEvent::SetThreadContext {
                        rip,
                        rsp,
                        rcx,
                        rax,
                        eflags,
                        ..
                    } => Some((*rip, *rsp, *rcx, *rax, *eflags)),
                    _ => None,
                })
                .collect();
            assert_eq!(set_ctx_events.len(), 2);
            let (call_rip, call_rsp, call_rcx, call_rax, call_eflags) = set_ctx_events[0];
            assert_ne!(call_rip, orig_ctx.Rip);
            assert_eq!(call_rsp % 16, 0);
            assert!(call_rsp < orig_ctx.Rsp);
            assert_eq!(call_rcx, arg_val);
            assert_eq!(call_rax, target_fn);
            assert_eq!(call_eflags & (1 << 10), 0);
            // Second SetThreadContext restores exact original registers and EFlags (including DF).
            assert_eq!(
                set_ctx_events[1],
                (
                    orig_ctx.Rip,
                    orig_ctx.Rsp,
                    orig_ctx.Rcx,
                    orig_ctx.Rax,
                    orig_ctx.EFlags,
                )
            );

            // 3. Alternate ThreadHijack timeout: completion flag never sets -> timeout error with
            //    `context_restored == true`, original context restored, thread resumed, scratch freed.
            mock.state.borrow_mut().hijack_complete_on_poll = None;
            mock.state.borrow_mut().events.clear();
            let hijack_to = session
                .invoke_in_session(InvokeRequest::thread_hijack(778, target_fn, arg_val, 25))
                .unwrap_err();
            assert_eq!(
                hijack_to,
                SessionError::InvokeTimeout {
                    target_va: target_fn,
                    timeout_ms: 25,
                    context_restored: true,
                }
            );
            assert_eq!(mock.state.borrow().suspend_count, 0);
            assert_eq!(mock.state.borrow().thread_context.Rip, orig_ctx.Rip);
            assert_eq!(mock.state.borrow().thread_context.Rsp, orig_ctx.Rsp);
            assert_eq!(mock.state.borrow().thread_context.Rcx, orig_ctx.Rcx);
            assert_eq!(mock.state.borrow().thread_context.EFlags, orig_ctx.EFlags);
            assert_eq!(mock.state.borrow().remote_regions.len(), 0);
            let total_slept: u32 = mock
                .state
                .borrow()
                .events
                .iter()
                .filter_map(|e| match e {
                    SessionEvent::SleepMs(ms) => Some(*ms),
                    _ => None,
                })
                .sum();
            assert_eq!(total_slept, 25);

            // 4. Panic unwind mid-hijack: trigger a panic during the completion poll `mem_read`
            //    and verify the guard still re-suspends, restores exact context, resumes, and frees.
            //    Two snapshot reads occur for stub + control writes, so countdown = 3 hits poll #1!
            mock.state.borrow_mut().panic_on_read_countdown = Some(3);
            let unwound = catch_unwind(AssertUnwindSafe(|| {
                let _ = session.invoke_in_session(InvokeRequest::thread_hijack(
                    779, target_fn, arg_val, 50,
                ));
            }));
            assert!(unwound.is_err(), "expected simulated panic during poll");
            assert_eq!(mock.state.borrow().suspend_count, 0);
            assert_eq!(mock.state.borrow().thread_context.Rip, orig_ctx.Rip);
            assert_eq!(mock.state.borrow().thread_context.Rsp, orig_ctx.Rsp);
            assert_eq!(mock.state.borrow().thread_context.Rcx, orig_ctx.Rcx);
            assert_eq!(mock.state.borrow().thread_context.EFlags, orig_ctx.EFlags);
            assert_eq!(mock.state.borrow().remote_regions.len(), 0);
        });
    }

    #[test]
    fn load_unload_modules_and_idempotent_close_follow_strict_lifo_order() {
        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();

        with_mock(mock.clone(), || {
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open session");

            // Load three modules via `LoadLibraryW`; explicitly unload the middle one, leaving
            // `[alpha, gamma]` for LIFO teardown in `close()`.
            let alpha = session
                .load_module("C:\\diag\\alpha.dll")
                .expect("load alpha");
            let beta = session
                .load_module("C:\\diag\\beta.dll")
                .expect("load beta");
            let gamma = session
                .load_module("C:\\diag\\gamma.dll")
                .expect("load gamma");

            // Full 64-bit HMODULE bases recovered despite 32-bit `GetExitCodeThread` truncation.
            assert!(alpha.handle > u32::MAX as u64);
            assert!(beta.handle > u32::MAX as u64);
            assert!(gamma.handle > u32::MAX as u64);
            assert_eq!(
                mock.state.borrow().loaded_wide_paths,
                vec![
                    "C:\\diag\\alpha.dll",
                    "C:\\diag\\beta.dll",
                    "C:\\diag\\gamma.dll",
                ]
            );

            // Explicit case-insensitive unload of `BETA.DLL`.
            let unloaded_beta = session.unload_module("BETA.DLL").expect("unload beta");
            assert_eq!(unloaded_beta, beta);
            assert_eq!(
                session.loaded_modules(),
                &[alpha.clone(), gamma.clone()]
            );

            // Failed `LoadLibraryW` returning NULL must fail cleanly without recording the module
            // or leaking the temporary path buffer.
            mock.state.borrow_mut().load_library_force_null = true;
            assert_eq!(
                session.load_module("C:\\diag\\bad.dll").unwrap_err(),
                SessionError::ModuleLoadFailed {
                    path: "C:\\diag\\bad.dll".to_owned(),
                }
            );
            mock.state.borrow_mut().load_library_force_null = false;
            assert!(mock.state.borrow().remote_regions.is_empty());
            assert_eq!(
                session.loaded_modules(),
                &[alpha.clone(), gamma.clone()]
            );

            // Allocate two remote regions for LIFO teardown verification.
            let r1 = session
                .alloc_region(0x1000, PAGE_READWRITE)
                .expect("alloc r1");
            let r2 = session
                .alloc_region(0x2000, PAGE_READWRITE)
                .expect("alloc r2");

            // Attach a scoped thread-control guard, modify its context, and verify `close()`
            // restores the exact saved context and resumes the thread FIRST.
            let orig_thread_rip = mock.state.borrow().thread_context.Rip;
            let guard = session.suspend_thread(888).expect("suspend thread");
            assert_eq!(guard.tid(), 888);
            assert_eq!(mock.state.borrow().suspend_count, 1);
            let mut modified_ctx = *guard.saved_context();
            modified_ctx.Rip = 0x0000_7FF6_9999_0000;
            session
                .thread_guard_mut()
                .expect("attached guard")
                .set_context(&modified_ctx)
                .expect("set modified context");
            assert_eq!(mock.state.borrow().thread_context.Rip, 0x0000_7FF6_9999_0000);

            mock.state.borrow_mut().events.clear();
            let report = session.close();
            assert_eq!(mock.state.borrow().thread_context.Rip, orig_thread_rip);

            assert_eq!(
                report,
                TeardownReport {
                    already_closed: false,
                    process_alive: true,
                    skipped_remote_ops: false,
                    tainted: false,
                    skipped_tainted: false,
                    thread_restored: true,
                    unloaded_modules: vec![gamma.clone(), alpha.clone()],
                    freed_regions: vec![r2, r1],
                    errors: Vec::new(),
                }
            );
            assert_eq!(session.state(), SessionState::Closed);
            assert!(session.regions().is_empty());
            assert!(session.loaded_modules().is_empty());
            assert!(session.modules().is_empty());
            assert!(session.thread_guard().is_none());
            assert!(session.process_handle().is_none());
            assert_eq!(mock.state.borrow().suspend_count, 0);
            assert_eq!(active_session_pid(), None);

            // Verify strict causal ordering in backend event log:
            //   SetThreadContext(restore) -> ResumeThread -> CloseThreadHandle -> FreeLibrary(gamma)
            //   -> FreeLibrary(alpha) -> RemoteFree(r2) -> RemoteFree(r1) -> CloseProcessHandle
            let events = mock.state.borrow().events.clone();
            let free_lib_va = KERNEL32_BASE + u64::from(FREE_LIBRARY_RVA);
            let idx_restore_ctx = events
                .iter()
                .position(|e| matches!(e, SessionEvent::SetThreadContext { rip, .. } if *rip == orig_thread_rip))
                .expect("SetThreadContext restore event");
            let idx_resume = events
                .iter()
                .position(|e| matches!(e, SessionEvent::ResumeThread { .. }))
                .expect("ResumeThread event");
            assert!(idx_restore_ctx < idx_resume);
            let idx_unload_gamma = events
                .iter()
                .position(|e| {
                    matches!(
                        e,
                        SessionEvent::CreateRemoteThread { start, param, .. }
                            if *start == free_lib_va && *param == gamma.handle
                    )
                })
                .expect("FreeLibrary(gamma)");
            let idx_unload_alpha = events
                .iter()
                .position(|e| {
                    matches!(
                        e,
                        SessionEvent::CreateRemoteThread { start, param, .. }
                            if *start == free_lib_va && *param == alpha.handle
                    )
                })
                .expect("FreeLibrary(alpha)");
            let idx_free_r2 = events
                .iter()
                .position(|e| matches!(e, SessionEvent::RemoteFree { addr } if *addr == r2))
                .expect("RemoteFree(r2)");
            let idx_free_r1 = events
                .iter()
                .position(|e| matches!(e, SessionEvent::RemoteFree { addr } if *addr == r1))
                .expect("RemoteFree(r1)");
            let idx_close_proc = events
                .iter()
                .position(|e| matches!(e, SessionEvent::CloseProcessHandle(_)))
                .expect("CloseProcessHandle");

            assert!(idx_resume < idx_unload_gamma);
            assert!(idx_unload_gamma < idx_unload_alpha);
            assert!(idx_unload_alpha < idx_free_r2);
            assert!(idx_free_r2 < idx_free_r1);
            assert!(idx_free_r1 < idx_close_proc);

            // Second `close()` is an idempotent no-op producing zero backend events.
            mock.state.borrow_mut().events.clear();
            let second = session.close();
            assert_eq!(
                second,
                TeardownReport {
                    already_closed: true,
                    ..TeardownReport::default()
                }
            );
            assert!(mock.state.borrow().events.is_empty());

            // Operations on a closed session are refused immediately.
            assert_eq!(
                session.read_memory(MAIN_BASE, &mut [0u8; 4]).unwrap_err(),
                SessionError::SessionNotActive {
                    state: SessionState::Closed,
                }
            );
        });
    }

    #[test]
    fn gone_process_teardown_skips_all_remote_operations_and_closes_local_handles() {
        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();

        with_mock(mock.clone(), || {
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open session");
            let _ = session
                .load_module("C:\\diag\\m1.dll")
                .expect("load m1");
            let _ = session
                .load_module("C:\\diag\\m2.dll")
                .expect("load m2");
            let _ = session.alloc_region(0x1000, PAGE_READWRITE).expect("alloc r1");
            let _ = session.alloc_region(0x2000, PAGE_READWRITE).expect("alloc r2");
            let _ = session.suspend_thread(999).expect("suspend thread");

            // Target process exits abruptly.
            mock.state.borrow_mut().alive = false;
            mock.state.borrow_mut().exit_code = 0xC000_0005;
            mock.state.borrow_mut().events.clear();

            let report = session.close();
            assert_eq!(
                report,
                TeardownReport {
                    already_closed: false,
                    process_alive: false,
                    skipped_remote_ops: true,
                    tainted: false,
                    skipped_tainted: false,
                    thread_restored: false,
                    unloaded_modules: Vec::new(),
                    freed_regions: Vec::new(),
                    errors: Vec::new(),
                }
            );
            assert_eq!(session.state(), SessionState::Closed);
            assert_eq!(active_session_pid(), None);

            // Only local handle closes are allowed; ZERO remote thread/memory/alloc/hypercall ops!
            let events = mock.state.borrow().events.clone();
            assert_eq!(
                events,
                vec![
                    SessionEvent::CloseThreadHandle(FAKE_HIJACK_THREAD.addr()),
                    SessionEvent::CloseProcessHandle(FAKE_PROC_HANDLE.addr()),
                ]
            );
        });
    }

    #[test]
    fn drop_safety_cleans_up_on_normal_drop_panic_unwind_and_outside_tls_scope() {
        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();

        // 1. Normal scope drop without explicit `close()` runs full LIFO teardown.
        with_mock(mock.clone(), || {
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open 1");
            let m1 = session.load_module("C:\\diag\\d1.dll").expect("load d1");
            let r1 = session.alloc_region(0x1000, PAGE_READWRITE).expect("alloc r1");
            let r2 = session.alloc_region(0x1000, PAGE_READWRITE).expect("alloc r2");
            let _ = session.suspend_thread(555).expect("suspend");
            mock.state.borrow_mut().events.clear();
            drop(session);

            let events = mock.state.borrow().events.clone();
            let free_lib_va = KERNEL32_BASE + u64::from(FREE_LIBRARY_RVA);
            assert!(events.iter().any(|e| matches!(e, SessionEvent::ResumeThread { .. })));
            assert!(events.iter().any(|e| matches!(
                e,
                SessionEvent::CreateRemoteThread { start, param, .. }
                    if *start == free_lib_va && *param == m1.handle
            )));
            let p_r2 = events
                .iter()
                .position(|e| matches!(e, SessionEvent::RemoteFree { addr } if *addr == r2))
                .expect("free r2");
            let p_r1 = events
                .iter()
                .position(|e| matches!(e, SessionEvent::RemoteFree { addr } if *addr == r1))
                .expect("free r1");
            assert!(p_r2 < p_r1);
            assert!(events.iter().any(|e| matches!(e, SessionEvent::CloseProcessHandle(_))));
            assert_eq!(active_session_pid(), None);
        });

        // 2. Panic unwind cleans up and releases the active-session slot so reopening succeeds.
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            with_mock(mock.clone(), || {
                let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open 2");
                let _ = session.alloc_region(0x1000, PAGE_READWRITE).expect("alloc");
                panic!("simulated failure while session is active");
            });
        }));
        assert!(unwound.is_err());
        assert_eq!(active_session_pid(), None);
        assert!(mock.state.borrow().remote_regions.is_empty());

        // 3. Session moved OUT of `with_mock` scope still tears down cleanly via its captured
        //    backend when dropped outside the TLS scope!
        let escaped_session = with_mock(mock.clone(), || {
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open 3");
            let _ = session.load_module("C:\\diag\\escaped.dll").expect("load escaped");
            let _ = session.alloc_region(0x1000, PAGE_READWRITE).expect("alloc escaped");
            session
        });
        assert_eq!(active_session_pid(), Some(TARGET_PID));
        mock.state.borrow_mut().events.clear();
        drop(escaped_session);
        assert_eq!(active_session_pid(), None);
        assert!(mock.state.borrow().remote_regions.is_empty());
        assert!(
            mock.state
                .borrow()
                .events
                .iter()
                .any(|e| matches!(e, SessionEvent::CloseProcessHandle(_)))
        );

        // 4. Absent test backend fails closed on `TargetSession::open`.
        let absent = catch_unwind(|| {
            let _ = TargetSession::open(&kernel, TARGET_PID);
        });
        let payload = absent.expect_err("must panic without installed mock backend");
        let text = payload
            .downcast_ref::<&'static str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("");
        assert!(text.contains(ABSENT_BACKEND_PANIC), "got: {text}");
        // Panic during `open` must also leave active-session slot cleared.
        assert_eq!(active_session_pid(), None);
    }

    #[test]
    fn native_session_backend_symbols_remain_retained() {
        // Bounded non-invoked reference ensuring `NativeSessionBackend` compiles cleanly against
        // real `nt::*`, `sys::process`, and `hypercall::*` wrappers.
        #[cfg(not(miri))]
        {
            fn assert_session_backend<B: SessionBackend>() {}
            assert_session_backend::<super::NativeSessionBackend>();
        }
        // Keep `LoadedModuleRecord` and `THREAD_CONTROL_ACCESS` / `INVALID_HANDLE_VALUE` invariants.
        let rec = LoadedModuleRecord {
            path: "C:\\a.dll".to_owned(),
            name: "a.dll".to_owned(),
            handle: 0x1000,
        };
        assert_eq!(rec.name, "a.dll");
        assert_ne!(THREAD_CONTROL_ACCESS, 0);
        assert!(!INVALID_HANDLE_VALUE.is_null());
        assert_eq!(
            with_backend(Rc::new(MockSessionBackend::new_default()), || {
                active_session_pid()
            }),
            None
        );
    }

    #[test]
    fn open_with_handle_skips_open_process_and_validates_identity() {
        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();
        let preopened: HANDLE = core::ptr::without_provenance_mut(0x7770);

        with_mock(mock.clone(), || {
            // 1. Handle PID mismatch is rejected without calling OpenProcess.
            // SAFETY: Mock raw handle.
            let wrong_pid_handle =
                unsafe { OwnedProcessHandle::from_raw(TARGET_PID + 1, preopened) }.expect("raw");
            assert_eq!(
                TargetSession::open_with_handle(
                    &kernel,
                    TARGET_PID,
                    wrong_pid_handle,
                    Some(TARGET_CREATE_TIME),
                )
                .unwrap_err(),
                SessionError::ProcessHandlePidMismatch {
                    expected_pid: TARGET_PID,
                    handle_pid: TARGET_PID + 1,
                }
            );
            assert_eq!(active_session_pid(), None);

            // 2. Creation time mismatch is rejected and closes the passed handle cleanly.
            // SAFETY: Mock raw handle.
            let mismatch_handle =
                unsafe { OwnedProcessHandle::from_raw(TARGET_PID, preopened) }.expect("raw");
            assert_eq!(
                TargetSession::open_with_handle(
                    &kernel,
                    TARGET_PID,
                    mismatch_handle,
                    Some(TARGET_CREATE_TIME + 1),
                )
                .unwrap_err(),
                SessionError::ProcessIdentityMismatch {
                    pid: TARGET_PID,
                    expected_creation_time: TARGET_CREATE_TIME + 1,
                    observed_creation_time: TARGET_CREATE_TIME,
                }
            );
            assert_eq!(active_session_pid(), None);

            // 3. Matching handle + creation time succeeds with ZERO OpenProcess calls!
            mock.state.borrow_mut().events.clear();
            // SAFETY: Mock raw handle.
            let good_handle =
                unsafe { OwnedProcessHandle::from_raw(TARGET_PID, preopened) }.expect("raw");
            let mut mgr = SessionManager::new();
            let status = mgr
                .open_with_handle(&kernel, TARGET_PID, good_handle, Some(TARGET_CREATE_TIME))
                .expect("open_with_handle");
            assert_eq!(status.pid, TARGET_PID);
            assert_eq!(status.creation_time, TARGET_CREATE_TIME);
            assert_eq!(status.state, SessionState::Active);
            assert!(
                !mock
                    .state
                    .borrow()
                    .events
                    .iter()
                    .any(|e| matches!(e, SessionEvent::OpenProcess { .. })),
                "open_with_handle must not call OpenProcess"
            );

            let report = mgr.close();
            assert!(!report.already_closed);
            assert!(report.process_alive);
            assert!(
                mock.state
                    .borrow()
                    .events
                    .contains(&SessionEvent::CloseProcessHandle(preopened.addr()))
            );
        });
    }

    #[test]
    fn poll_liveness_reports_alive_exited_and_identity_mismatch_and_updates_state() {
        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();

        // Part A: Alive -> Exited updates state to TargetExited and skips remote ops on close.
        with_mock(mock.clone(), || {
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open");
            let _ = session.load_module("C:\\diag\\a.dll").expect("load");
            let _ = session.alloc_region(0x1000, PAGE_READWRITE).expect("alloc");

            assert_eq!(session.poll_liveness(), Ok(SessionLiveness::Alive));
            assert_eq!(session.state(), SessionState::Active);

            mock.state.borrow_mut().alive = false;
            mock.state.borrow_mut().exit_code = 77;
            assert_eq!(
                session.poll_liveness(),
                Ok(SessionLiveness::Exited { exit_code: 77 })
            );
            assert_eq!(session.state(), SessionState::TargetExited);
            assert_eq!(session.exit_code(), Some(77));

            // Subsequent remote operations are refused immediately.
            assert_eq!(
                session.read_memory(MAIN_BASE, &mut [0u8; 4]).unwrap_err(),
                SessionError::SessionNotActive {
                    state: SessionState::TargetExited,
                }
            );

            // Closing after TargetExited skips all remote ops.
            mock.state.borrow_mut().events.clear();
            let report = session.close();
            assert!(!report.process_alive);
            assert!(report.skipped_remote_ops);
            assert!(report.unloaded_modules.is_empty());
            assert!(report.freed_regions.is_empty());
            assert_eq!(
                mock.state.borrow().events,
                vec![SessionEvent::CloseProcessHandle(FAKE_PROC_HANDLE.addr())]
            );
        });

        // Part B: IdentityMismatch flips state to TargetExited and skips remote ops on close.
        let mock2 = MockSessionBackend::new_default();
        with_mock(mock2.clone(), || {
            let mut mgr = SessionManager::new();
            let _ = mgr.open(&kernel, TARGET_PID).expect("open");
            let _ = mgr.alloc_region(0x1000, PAGE_READWRITE).expect("alloc");
            assert_eq!(mgr.poll_liveness(), Ok(SessionLiveness::Alive));

            mock2.state.borrow_mut().creation_time = TARGET_CREATE_TIME + 0x999;
            assert_eq!(
                mgr.poll_liveness(),
                Ok(SessionLiveness::IdentityMismatch {
                    expected: TARGET_CREATE_TIME,
                    observed: TARGET_CREATE_TIME + 0x999,
                })
            );
            assert!(!mgr.is_open());

            mock2.state.borrow_mut().events.clear();
            let report = mgr.close();
            assert!(!report.process_alive);
            assert!(report.skipped_remote_ops);
            assert!(report.freed_regions.is_empty());
            assert_eq!(
                mock2.state.borrow().events,
                vec![SessionEvent::CloseProcessHandle(FAKE_PROC_HANDLE.addr())]
            );
        });
    }

    #[test]
    fn refresh_cr3_updates_transactional_and_rolls_back_on_error() {
        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();
        let refreshed_cr3 = 0x0000_0002_8888_0000;
        let refreshed_eprocess = 0xFFFF_B400_9999_0000;

        with_mock(mock.clone(), || {
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open");
            assert_eq!(session.cr3(), TARGET_CR3);

            // 1. Resolution returning zero CR3 fails without mutating session CR3.
            mock.state.borrow_mut().cr3_result = Ok(ResolvedProcess {
                pid: TARGET_PID,
                eprocess: refreshed_eprocess,
                cr3: 0,
                raw_directory_table_base: 0x0018,
            });
            assert_eq!(
                session.refresh_cr3(&kernel).unwrap_err(),
                SessionError::InvalidCr3 {
                    pid: TARGET_PID,
                    raw_cr3: 0x0018,
                }
            );
            assert_eq!(session.cr3(), TARGET_CR3);

            // 2. New CR3 whose translation fails does NOT commit.
            mock.state.borrow_mut().cr3_result = Ok(ResolvedProcess {
                pid: TARGET_PID,
                eprocess: refreshed_eprocess,
                cr3: refreshed_cr3,
                raw_directory_table_base: refreshed_cr3 | 0x0018,
            });
            assert!(matches!(
                session.refresh_cr3(&kernel),
                Err(SessionError::MemoryRead { .. })
            ));
            assert_eq!(session.cr3(), TARGET_CR3);

            // 3. Valid new CR3 updates session CR3 & EPROCESS and subsequent reads use it.
            mock.state.borrow_mut().expected_cr3 = refreshed_cr3;
            let updated = session.refresh_cr3(&kernel).expect("refresh_cr3");
            assert_eq!(updated, refreshed_cr3);
            assert_eq!(session.cr3(), refreshed_cr3);
            assert_eq!(session.eprocess(), refreshed_eprocess);

            let mut mz = [0u8; 2];
            session.read_memory(MAIN_BASE, &mut mz).expect("read with refreshed cr3");
            assert_eq!(&mz, b"MZ");
        });
    }

    #[test]
    fn tainted_session_close_skips_unload_and_remote_free_while_restoring_thread_guard() {
        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();

        with_mock(mock.clone(), || {
            let mut mgr = SessionManager::new();
            let _ = mgr.open(&kernel, TARGET_PID).expect("open");
            assert!(!mgr.is_tainted());
            assert_eq!(mgr.taint_reason(), None);

            let _ = mgr.load_module("C:\\diag\\t1.dll").expect("load t1");
            let _ = mgr.load_module("C:\\diag\\t2.dll").expect("load t2");
            let _ = mgr.alloc_region(0x1000, PAGE_READWRITE).expect("alloc r1");
            let _ = mgr.alloc_region(0x2000, PAGE_READWRITE).expect("alloc r2");
            let _ = mgr
                .active_mut()
                .expect("active")
                .suspend_thread(321)
                .expect("suspend");

            // First taint reason is preserved across subsequent mark_tainted calls.
            mgr.mark_tainted("ready wait timed out").expect("taint 1");
            mgr.mark_tainted("secondary fault").expect("taint 2");
            assert!(mgr.is_tainted());
            assert_eq!(mgr.taint_reason(), Some("ready wait timed out"));

            mock.state.borrow_mut().events.clear();
            let report = mgr.close();
            assert_eq!(
                report,
                TeardownReport {
                    already_closed: false,
                    process_alive: true,
                    skipped_remote_ops: false,
                    tainted: true,
                    skipped_tainted: true,
                    thread_restored: true,
                    unloaded_modules: Vec::new(),
                    freed_regions: Vec::new(),
                    errors: Vec::new(),
                }
            );
            assert_eq!(active_session_pid(), None);

            // Verify ZERO FreeLibrary (`CreateRemoteThread`) and ZERO `RemoteFree` calls occurred!
            let events = mock.state.borrow().events.clone();
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, SessionEvent::CreateRemoteThread { .. })),
                "tainted close must not call FreeLibrary"
            );
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, SessionEvent::RemoteFree { .. })),
                "tainted close must not call VirtualFreeEx"
            );
            assert!(events.iter().any(|e| matches!(e, SessionEvent::ResumeThread { .. })));
            assert!(events.iter().any(|e| matches!(e, SessionEvent::CloseProcessHandle(_))));
        });
    }

    #[test]
    fn read_and_write_memory_stage_once_through_native_hypercall_path() {
        use shared::hypercall::{HcType, MemOpRequest};

        /// Delegates OS/CR3/translate ops to `MockSessionBackend` while routing `mem_read` and
        /// `mem_write` through the real `NativeSessionBackend` -> `hypercall::mem_*_locked` ->
        /// `hypercall::mem_*_raw` path so `SyntheticModel` catches any duplicate local staging
        /// allocation or `VirtualLock`.
        #[derive(Clone)]
        struct HypercallRoutedSessionBackend(MockSessionBackend);

        impl ProcessBackend for HypercallRoutedSessionBackend {
            fn open_process(&self, desired_access: u32, inherit_handle: bool, pid: u32) -> HANDLE {
                self.0.open_process(desired_access, inherit_handle, pid)
            }
            unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { ProcessBackend::close_handle(&self.0, handle) }
            }
            unsafe fn get_exit_code_process(&self, handle: HANDLE, exit_code: &mut u32) -> BOOL {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.get_exit_code_process(handle, exit_code) }
            }
            unsafe fn wait_for_single_object(&self, handle: HANDLE, timeout_ms: u32) -> u32 {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { ProcessBackend::wait_for_single_object(&self.0, handle, timeout_ms) }
            }
            unsafe fn get_process_times(
                &self,
                handle: HANDLE,
                creation: &mut FILETIME,
                exit: &mut FILETIME,
                kernel: &mut FILETIME,
                user: &mut FILETIME,
            ) -> BOOL {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.get_process_times(handle, creation, exit, kernel, user) }
            }
            unsafe fn is_wow64_process(&self, handle: HANDLE, is_wow64: &mut BOOL) -> BOOL {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.is_wow64_process(handle, is_wow64) }
            }
            fn get_current_process_id(&self) -> u32 {
                self.0.get_current_process_id()
            }
            fn create_toolhelp32_snapshot(&self, flags: u32, pid: u32) -> HANDLE {
                self.0.create_toolhelp32_snapshot(flags, pid)
            }
            unsafe fn module32_first_w(
                &self,
                snapshot: HANDLE,
                entry: &mut MODULEENTRY32W,
            ) -> BOOL {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.module32_first_w(snapshot, entry) }
            }
            unsafe fn module32_next_w(
                &self,
                snapshot: HANDLE,
                entry: &mut MODULEENTRY32W,
            ) -> BOOL {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.module32_next_w(snapshot, entry) }
            }
            fn get_last_error(&self) -> u32 {
                self.0.get_last_error()
            }
        }

        impl RemoteAllocBackend for HypercallRoutedSessionBackend {
            unsafe fn virtual_alloc_ex(
                &self,
                process: HANDLE,
                address: u64,
                size: usize,
                alloc_type: u32,
                protect: u32,
            ) -> Result<u64, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe {
                    self.0
                        .virtual_alloc_ex(process, address, size, alloc_type, protect)
                }
            }
            unsafe fn virtual_protect_ex(
                &self,
                process: HANDLE,
                address: u64,
                size: usize,
                new_protect: u32,
            ) -> Result<u32, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe {
                    self.0
                        .virtual_protect_ex(process, address, size, new_protect)
                }
            }
            unsafe fn virtual_query_ex(
                &self,
                process: HANDLE,
                address: u64,
            ) -> Result<RemoteMemoryInfo, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.virtual_query_ex(process, address) }
            }
            unsafe fn virtual_free_ex(
                &self,
                process: HANDLE,
                address: u64,
                size: usize,
                free_type: u32,
            ) -> Result<(), u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.virtual_free_ex(process, address, size, free_type) }
            }
            unsafe fn read_process_memory(
                &self,
                process: HANDLE,
                address: u64,
                out: &mut [u8],
            ) -> Result<usize, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.read_process_memory(process, address, out) }
            }
            unsafe fn write_process_memory(
                &self,
                process: HANDLE,
                address: u64,
                data: &[u8],
            ) -> Result<usize, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.write_process_memory(process, address, data) }
            }
        }

        impl ThreadBackend for HypercallRoutedSessionBackend {
            fn open_thread(
                &self,
                desired_access: u32,
                inherit_handle: bool,
                tid: u32,
            ) -> Result<HANDLE, u32> {
                self.0.open_thread(desired_access, inherit_handle, tid)
            }
            unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { ThreadBackend::close_handle(&self.0, handle) }
            }
            unsafe fn suspend_thread(&self, handle: HANDLE) -> Result<u32, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.suspend_thread(handle) }
            }
            unsafe fn resume_thread(&self, handle: HANDLE) -> Result<u32, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.resume_thread(handle) }
            }
            unsafe fn get_thread_context(
                &self,
                handle: HANDLE,
                ctx: &mut AlignedContext,
            ) -> Result<(), u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.get_thread_context(handle, ctx) }
            }
            unsafe fn set_thread_context(
                &self,
                handle: HANDLE,
                ctx: &AlignedContext,
            ) -> Result<(), u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.set_thread_context(handle, ctx) }
            }
            unsafe fn create_remote_thread(
                &self,
                process: HANDLE,
                stack_size: usize,
                start_address: u64,
                parameter: u64,
                creation_flags: u32,
            ) -> Result<(HANDLE, u32), u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe {
                    self.0.create_remote_thread(
                        process,
                        stack_size,
                        start_address,
                        parameter,
                        creation_flags,
                    )
                }
            }
            unsafe fn wait_for_single_object(
                &self,
                handle: HANDLE,
                timeout_ms: u32,
            ) -> Result<u32, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { ThreadBackend::wait_for_single_object(&self.0, handle, timeout_ms) }
            }
            unsafe fn get_exit_code_thread(&self, handle: HANDLE) -> Result<u32, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.get_exit_code_thread(handle) }
            }
        }

        impl SessionBackend for HypercallRoutedSessionBackend {
            unsafe fn resolve_process_cr3(
                &self,
                kernel: &KernelState,
                pid: u32,
            ) -> Result<ResolvedProcess, ProcessResolveError> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.resolve_process_cr3(kernel, pid) }
            }

            unsafe fn translate_va(&self, cr3: u64, va: u64) -> u64 {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.translate_va(cr3, va) }
            }

            unsafe fn mem_read(
                &self,
                writer_cr3: u64,
                target_cr3: u64,
                target_addr: u64,
                out: &mut [u8],
            ) -> Result<(), MemOpError> {
                #[cfg(not(miri))]
                {
                    // SAFETY: Routes through production `NativeSessionBackend::mem_read` ->
                    // `hypercall::mem_read_locked` -> `test_transport`.
                    unsafe {
                        <super::NativeSessionBackend as SessionBackend>::mem_read(
                            &super::NativeSessionBackend,
                            writer_cr3,
                            target_cr3,
                            target_addr,
                            out,
                        )
                    }
                }
                #[cfg(miri)]
                {
                    // SAFETY: Routes through `NativeSessionBackend::mem_read_staged` ->
                    // `hypercall::mem_read_locked` -> `test_transport`.
                    unsafe {
                        super::NativeSessionBackend::mem_read_staged(
                            writer_cr3,
                            target_cr3,
                            target_addr,
                            out,
                        )
                    }
                }
            }

            unsafe fn mem_write(
                &self,
                writer_cr3: u64,
                target_cr3: u64,
                target_addr: u64,
                data: &[u8],
            ) -> Result<(), MemOpError> {
                #[cfg(not(miri))]
                {
                    // SAFETY: Routes through production `NativeSessionBackend::mem_write` ->
                    // `hypercall::mem_write_locked` -> `test_transport`.
                    unsafe {
                        <super::NativeSessionBackend as SessionBackend>::mem_write(
                            &super::NativeSessionBackend,
                            writer_cr3,
                            target_cr3,
                            target_addr,
                            data,
                        )
                    }
                }
                #[cfg(miri)]
                {
                    // SAFETY: Routes through `NativeSessionBackend::mem_write_staged` ->
                    // `hypercall::mem_write_locked` -> `test_transport`.
                    unsafe {
                        super::NativeSessionBackend::mem_write_staged(
                            writer_cr3,
                            target_cr3,
                            target_addr,
                            data,
                        )
                    }
                }
            }

            fn sleep_ms(&self, ms: u32) {
                self.0.sleep_ms(ms);
            }
        }

        fn count_alloc_lock_free(events: &[ModelEvent]) -> (usize, usize, usize, Vec<usize>) {
            let mut allocs = 0usize;
            let mut locks = 0usize;
            let mut frees = 0usize;
            let mut ptrs = Vec::new();
            for ev in events {
                match ev {
                    ModelEvent::Alloc { ptr_addr, .. } => {
                        allocs += 1;
                        if let Some(p) = ptr_addr {
                            ptrs.push(*p);
                        }
                    }
                    ModelEvent::Lock { .. } => locks += 1,
                    ModelEvent::Free { .. } => frees += 1,
                    ModelEvent::Marker(_) => {}
                }
            }
            (allocs, locks, frees, ptrs)
        }

        let kernel = test_kernel();
        let alloc_model = SyntheticModel::new();
        let mock = MockSessionBackend::new_default();
        let routed = HypercallRoutedSessionBackend(mock.clone());

        let base_va: u64 = 0x0000_0100_7000_0000;
        let total_3chunk = 2 * super::MAX_MEM_OP_CHUNK + PAGE_SIZE_USIZE; // 132 KiB (3 chunks)
        let original: Vec<u8> = (0..total_3chunk)
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 7) ^ 0x5A) & 0xFF) as u8)
            .collect();
        mock.map_bytes(base_va, &original);

        let recorded_reqs: RefCell<Vec<(HcType, MemOpRequest)>> = RefCell::new(Vec::new());
        let force_unacked = core::cell::Cell::new(false);

        const SESSION_TEST_KEY: u64 = 0x0000_B4E1_92D3_47A5;
        crate::hypercall::with_test_key(Some(SESSION_TEST_KEY), || {
        crate::hypercall::test_transport::with_mock_transport(
            |params| {
                // SAFETY: `hypercall::send` passes a valid, aligned, initialized `HcParams`.
                let p = unsafe { *params };
                assert_eq!(p.info.key(), SESSION_TEST_KEY);
                let hc_type = p.info.hc_type().expect("valid HcType");
                let req = MemOpRequest::from_args(p.args);
                assert_eq!(req.flags, 0);
                assert_eq!(
                    req.buf_va % (PAGE_SIZE_USIZE as u64),
                    0,
                    "session must hand Ring -1 a 4 KiB page-aligned staging buffer"
                );
                recorded_reqs.borrow_mut().push((hc_type, req));

                if force_unacked.get() {
                    return 0x0000_0000_0000_0020; // raw leaf-0 CPUID (bit 31 clear)
                }

                let len = usize::try_from(req.len).unwrap();
                let mut st = mock.state.borrow_mut();
                if req.target_cr3 != st.expected_cr3 {
                    return MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0).raw();
                }

                match hc_type {
                    HcType::MemRead => {
                        let dst: *mut u8 =
                            core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                        for i in 0..len {
                            let va = req.target_addr + i as u64;
                            let page_va = va & !PAGE_MASK_U64;
                            let off = (va & PAGE_MASK_U64) as usize;
                            let Some(page) = st.pages.get(&page_va) else {
                                return MemOpResponse::new(
                                    HcMemStatus::TargetTranslationFailed,
                                    i as u32,
                                )
                                .raw();
                            };
                            // SAFETY: `mem_read_locked` exposed writable provenance for `len` bytes.
                            unsafe { dst.add(i).write(page[off]) };
                        }
                        MemOpResponse::new(HcMemStatus::Ok, len as u32).raw()
                    }
                    HcType::MemWrite => {
                        let src: *const u8 = core::ptr::with_exposed_provenance(req.buf_va as usize);
                        // SAFETY: `mem_write_locked` exposed readable provenance for `len` bytes.
                        let bytes = unsafe { core::slice::from_raw_parts(src, len) };
                        let injection = st.write_plan.pop_front().unwrap_or(WriteInjection::Pass);
                        match injection {
                            WriteInjection::FailImmediate(status) => {
                                return MemOpResponse::new(status, 0).raw();
                            }
                            WriteInjection::PartialFail {
                                partial_bytes,
                                status,
                            } => {
                                let count = partial_bytes.min(len);
                                for (i, &b) in bytes[..count].iter().enumerate() {
                                    let va = req.target_addr + i as u64;
                                    let page_va = va & !PAGE_MASK_U64;
                                    let off = (va & PAGE_MASK_U64) as usize;
                                    if let Some(page) = st.pages.get_mut(&page_va) {
                                        page[off] = b;
                                    }
                                }
                                return MemOpResponse::new(status, count as u32).raw();
                            }
                            WriteInjection::Pass => {}
                        }

                        for (i, &b) in bytes.iter().enumerate() {
                            let va = req.target_addr + i as u64;
                            let page_va = va & !PAGE_MASK_U64;
                            let off = (va & PAGE_MASK_U64) as usize;
                            let Some(page) = st.pages.get_mut(&page_va) else {
                                return MemOpResponse::new(
                                    HcMemStatus::TargetTranslationFailed,
                                    i as u32,
                                )
                                .raw();
                            };
                            page[off] = b;
                        }
                        MemOpResponse::new(HcMemStatus::Ok, len as u32).raw()
                    }
                    other => panic!("unexpected hypercall type in routed session test: {other:?}"),
                }
            },
            || {
                with_backend_and_alloc(Rc::new(routed), alloc_model.clone(), || {
                    // Open performs 1 header-probe read -> exactly 1 alloc, 1 lock, 1 free.
                    let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open");
                    let open_events = alloc_model.events();
                    let (a, l, f, ptrs) = count_alloc_lock_free(&open_events);
                    assert_eq!((a, l, f), (1, 1, 1), "session open must stage once");
                    assert_eq!(recorded_reqs.borrow().len(), 1);
                    assert_eq!(recorded_reqs.borrow()[0].1.buf_va, ptrs[0] as u64);

                    // 1. Single-chunk read_memory (4 KiB): exactly 1 alloc, 1 lock, 1 free.
                    let ev_mark = alloc_model.events().len();
                    recorded_reqs.borrow_mut().clear();
                    let mut out_4k = vec![0u8; PAGE_SIZE_USIZE];
                    session.read_memory(base_va, &mut out_4k).expect("read 4k");
                    assert_eq!(out_4k, original[..PAGE_SIZE_USIZE]);
                    let all_ev = alloc_model.events();
                    let (a, l, f, ptrs) = count_alloc_lock_free(&all_ev[ev_mark..]);
                    assert_eq!((a, l, f), (1, 1, 1), "single-chunk read must alloc/lock once");
                    assert_eq!(recorded_reqs.borrow().len(), 1);
                    assert_eq!(recorded_reqs.borrow()[0].0, HcType::MemRead);
                    assert_eq!(recorded_reqs.borrow()[0].1.buf_va, ptrs[0] as u64);

                    // 2. Multi-chunk read_memory (132 KiB = 3 chunks): still exactly 1 alloc,
                    //    1 lock, 1 free total (<= 1 per chunk; zero secondary hypercall buffers).
                    let ev_mark = alloc_model.events().len();
                    recorded_reqs.borrow_mut().clear();
                    let mut out_3c = vec![0u8; total_3chunk];
                    session
                        .read_memory(base_va, &mut out_3c)
                        .expect("read 3 chunks");
                    assert_eq!(out_3c, original);
                    let all_ev = alloc_model.events();
                    let (a, l, f, ptrs) = count_alloc_lock_free(&all_ev[ev_mark..]);
                    assert_eq!(
                        (a, l, f),
                        (1, 1, 1),
                        "3-chunk read must reuse one locked staging buffer"
                    );
                    let reqs = recorded_reqs.borrow().clone();
                    assert_eq!(reqs.len(), 3);
                    assert_eq!(reqs[0].1.len, super::MAX_MEM_OP_CHUNK as u64);
                    assert_eq!(reqs[1].1.len, super::MAX_MEM_OP_CHUNK as u64);
                    assert_eq!(reqs[2].1.len, PAGE_SIZE_USIZE as u64);
                    assert!(
                        reqs.iter().all(|(t, r)| *t == HcType::MemRead && r.buf_va == ptrs[0] as u64),
                        "all 3 read chunks must write directly into the single locked buffer"
                    );

                    // 3. Multi-chunk write_memory (96 KiB = 2 chunks): snapshot read + 2 write
                    //    chunks all share exactly 1 alloc, 1 lock, 1 free.
                    let write_len = 24 * PAGE_SIZE_USIZE; // 96 KiB
                    let patch_96k: Vec<u8> = (0..write_len)
                        .map(|i| ((i.wrapping_mul(17) ^ 0xA5) & 0xFF) as u8)
                        .collect();
                    let ev_mark = alloc_model.events().len();
                    recorded_reqs.borrow_mut().clear();
                    session
                        .write_memory(base_va, &patch_96k)
                        .expect("write 96k");
                    assert_eq!(mock.read_mock_bytes(base_va, write_len), patch_96k);
                    let all_ev = alloc_model.events();
                    let (a, l, f, ptrs) = count_alloc_lock_free(&all_ev[ev_mark..]);
                    assert_eq!(
                        (a, l, f),
                        (1, 1, 1),
                        "multi-chunk write (snapshot + write) must alloc/lock once"
                    );
                    let reqs = recorded_reqs.borrow().clone();
                    assert_eq!(reqs.len(), 4); // 2 snapshot reads + 2 writes
                    assert!(
                        reqs.iter().all(|(_, r)| r.buf_va == ptrs[0] as u64),
                        "snapshot reads and write chunks must reuse the single locked buffer"
                    );

                    // 4. Multi-chunk partial-write failure & rollback: snapshot + 2 write attempts
                    //    + 2 rollback chunks still perform exactly 1 alloc, 1 lock, 1 free!
                    let bad_patch = vec![0xEEu8; write_len];
                    {
                        let mut st = mock.state.borrow_mut();
                        st.write_plan.push_back(WriteInjection::Pass);
                        st.write_plan.push_back(WriteInjection::PartialFail {
                            partial_bytes: PAGE_SIZE_USIZE,
                            status: HcMemStatus::TargetTranslationFailed,
                        });
                    }
                    let ev_mark = alloc_model.events().len();
                    recorded_reqs.borrow_mut().clear();
                    let err = session.write_memory(base_va, &bad_patch).unwrap_err();
                    match err {
                        SessionError::MemoryWrite {
                            source, restored, ..
                        } => {
                            assert!(restored);
                            assert_eq!(source.status, Some(HcMemStatus::TargetTranslationFailed));
                            assert_eq!(
                                source.bytes_transferred,
                                super::MAX_MEM_OP_CHUNK + PAGE_SIZE_USIZE
                            );
                        }
                        other => panic!("expected MemoryWrite, got {other:?}"),
                    }
                    assert_eq!(mock.read_mock_bytes(base_va, write_len), patch_96k);
                    let all_ev = alloc_model.events();
                    let (a, l, f, ptrs) = count_alloc_lock_free(&all_ev[ev_mark..]);
                    assert_eq!(
                        (a, l, f),
                        (1, 1, 1),
                        "failed write + rollback must still alloc/lock only once"
                    );
                    assert!(
                        recorded_reqs
                            .borrow()
                            .iter()
                            .all(|(_, r)| r.buf_va == ptrs[0] as u64)
                    );

                    // 5. Unacknowledged leaf-0 response propagates AttachmentNotPresent with 1 alloc/lock.
                    force_unacked.set(true);
                    let ev_mark = alloc_model.events().len();
                    let unacked_err = session
                        .read_memory(base_va, &mut [0u8; 64])
                        .unwrap_err();
                    force_unacked.set(false);
                    match unacked_err {
                        SessionError::MemoryRead { source, .. } => {
                            assert!(source.is_attachment_not_present());
                            assert_eq!(source.bytes_transferred, 0);
                        }
                        other => panic!("expected MemoryRead(AttachmentNotPresent), got {other:?}"),
                    }
                    let all_ev = alloc_model.events();
                    let (a, l, f, _) = count_alloc_lock_free(&all_ev[ev_mark..]);
                    assert_eq!((a, l, f), (1, 1, 1));

                    // 6. Local VirtualAlloc / VirtualLock failure stops before dispatching hypercalls.
                    alloc_model.set_force_alloc_null(true);
                    recorded_reqs.borrow_mut().clear();
                    assert!(matches!(
                        session.read_memory(base_va, &mut [0u8; 64]),
                        Err(SessionError::LocalAllocFailed { size: PAGE_SIZE_USIZE })
                    ));
                    assert!(recorded_reqs.borrow().is_empty());
                    alloc_model.set_force_alloc_null(false);

                    alloc_model.push_lock_result(0);
                    recorded_reqs.borrow_mut().clear();
                    assert!(matches!(
                        session.write_memory(base_va, &[1u8; 64]),
                        Err(SessionError::LocalLockFailed { size: PAGE_SIZE_USIZE })
                    ));
                    assert!(recorded_reqs.borrow().is_empty());
                });
            },
        );
        });
        assert_eq!(alloc_model.live_count(), 0);
    }

    #[test]
    fn fresh_session_allocation_faults_demand_zero_pages_for_write_and_readback() {
        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();

        with_mock(mock.clone(), || {
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open session");

            // 1. Fresh 2-page RW allocation faults both demand-zero pages once at alloc time and
            //    verifies hardware translation under `self.cr3`.
            mock.state.borrow_mut().events.clear();
            let rw_base = session
                .alloc_region(2 * PAGE_SIZE_USIZE, PAGE_READWRITE)
                .expect("alloc 2-page RW region");
            let alloc_events = mock.state.borrow().events.clone();
            assert!(alloc_events.contains(&SessionEvent::WriteProcessMemory {
                addr: rw_base,
                len: 1,
            }));
            assert!(alloc_events.contains(&SessionEvent::WriteProcessMemory {
                addr: rw_base + PAGE_SIZE,
                len: 1,
            }));
            assert!(alloc_events.iter().any(|e| matches!(
                e,
                SessionEvent::TranslateVa { va, gpa, .. } if *va == rw_base && *gpa != 0
            )));
            assert!(alloc_events.iter().any(|e| matches!(
                e,
                SessionEvent::TranslateVa { va, gpa, .. } if *va == rw_base + PAGE_SIZE && *gpa != 0
            )));

            // Fresh allocation is immediately readable as zeros even before any write.
            let mut zeros = [0xFFu8; 32];
            session
                .read_memory(rw_base + 0x10, &mut zeros)
                .expect("read zeros from fresh alloc");
            assert_eq!(zeros, [0u8; 32]);

            // Cross-page write to fresh allocation succeeds on the fast path with ZERO extra
            // `ReadProcessMemory` / `WriteProcessMemory` syscalls, and reads back identically.
            mock.state.borrow_mut().events.clear();
            let payload: Vec<u8> = (0usize..0x300)
                .map(|i| ((i.wrapping_mul(29) ^ 0xA5) & 0xFF) as u8)
                .collect();
            let write_va = rw_base + PAGE_SIZE - 0x100;
            session
                .write_memory(write_va, &payload)
                .expect("write across freshly allocated pages");
            let write_events = mock.state.borrow().events.clone();
            assert!(
                !write_events.iter().any(|e| matches!(
                    e,
                    SessionEvent::ReadProcessMemory { .. }
                        | SessionEvent::WriteProcessMemory { .. }
                )),
                "fast-path write to already-faulted region must not issue extra OS memory calls"
            );
            let mut readback = vec![0u8; payload.len()];
            session
                .read_memory(write_va, &mut readback)
                .expect("readback from fresh alloc");
            assert_eq!(readback, payload);

            // 2. Fresh RO allocation temporarily switches to RW to fault demand-zero pages,
            //    restores `PAGE_READONLY`, and still allows hypercall write + readback.
            let ro_base = session
                .alloc_region(2 * PAGE_SIZE_USIZE, PAGE_READONLY)
                .expect("alloc 2-page RO region");
            let ro_snap = session
                .region_snapshots()
                .into_iter()
                .find(|r| r.base == ro_base)
                .expect("ro region tracked");
            assert_eq!(ro_snap.protect, PAGE_READONLY);
            assert_eq!(
                mock.state
                    .borrow()
                    .remote_regions
                    .get(&ro_base)
                    .expect("mock ro region")
                    .protect,
                PAGE_READONLY
            );
            let ro_patch = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
            session
                .write_memory(ro_base + PAGE_SIZE - 4, &ro_patch)
                .expect("hypercall write into faulted RO region");
            let mut ro_out = [0u8; 8];
            session
                .read_memory(ro_base + PAGE_SIZE - 4, &mut ro_out)
                .expect("readback from RO region");
            assert_eq!(ro_out, ro_patch);

            // 3. `PAGE_NOACCESS` allocation skips faulting at alloc time, errors `PageNotPresent`
            //    while inaccessible, and faults in on first write once protected `PAGE_READWRITE`.
            let na_base = session
                .alloc_region(PAGE_SIZE_USIZE, PAGE_NOACCESS)
                .expect("alloc PAGE_NOACCESS region");
            assert_eq!(
                session.write_memory(na_base, &[0x90, 0xC3]).unwrap_err(),
                SessionError::PageNotPresent {
                    addr: na_base,
                    missing_page: na_base,
                }
            );
            session
                .protect_region(na_base, 0, None, PAGE_READWRITE)
                .expect("protect NOACCESS -> RW");
            session
                .write_memory(na_base, &[0x90, 0xC3])
                .expect("write after protecting RW faults owned demand-zero page");
            let mut na_out = [0u8; 2];
            session
                .read_memory(na_base, &mut na_out)
                .expect("readback from previously NOACCESS region");
            assert_eq!(na_out, [0x90, 0xC3]);

            // 4. Evicted / trimmed session-owned page is faulted back in by `write_memory`
            //    WITHOUT clobbering existing non-zero bytes at offset 0.
            session
                .write_memory(rw_base, &[0xDE, 0xAD, 0xBE, 0xEF])
                .expect("seed non-zero header at page offset 0");
            mock.evict_page_to_standby(rw_base);
            assert!(!mock.state.borrow().pages.contains_key(&rw_base));
            session
                .write_memory(rw_base + 0x20, &[0x11, 0x22, 0x33, 0x44])
                .expect("write to trimmed owned page must recover without clobbering byte 0");
            let mut head = [0u8; 4];
            let mut tail = [0u8; 4];
            session.read_memory(rw_base, &mut head).expect("read head");
            session
                .read_memory(rw_base + 0x20, &mut tail)
                .expect("read tail");
            assert_eq!(head, [0xDE, 0xAD, 0xBE, 0xEF]);
            assert_eq!(tail, [0x11, 0x22, 0x33, 0x44]);

            // 5. Commit failures during `alloc_region` (`WriteProcessMemory` error or failed
            //    post-fault translation) release remote memory cleanly and leave `regions` intact.
            let regions_before = session.regions().len();
            mock.state.borrow_mut().fail_write_process_memory = Some(ERROR_ACCESS_DENIED);
            let write_fail_err = session
                .alloc_region(PAGE_SIZE_USIZE, PAGE_READWRITE)
                .unwrap_err();
            mock.state.borrow_mut().fail_write_process_memory = None;
            assert!(matches!(
                write_fail_err,
                SessionError::RemoteAlloc(RemoteAllocError::WriteFailed {
                    len: 1,
                    win32_error: ERROR_ACCESS_DENIED,
                    ..
                })
            ));
            assert_eq!(session.regions().len(), regions_before);
            assert_eq!(mock.state.borrow().remote_regions.len(), regions_before);

            let doomed_base = mock.state.borrow().next_remote_base;
            mock.state
                .borrow_mut()
                .fail_translate_pages
                .insert(doomed_base);
            let trans_fail_err = session
                .alloc_region(PAGE_SIZE_USIZE, PAGE_READWRITE)
                .unwrap_err();
            mock.state
                .borrow_mut()
                .fail_translate_pages
                .remove(&doomed_base);
            assert_eq!(
                trans_fail_err,
                SessionError::PageNotPresent {
                    addr: doomed_base,
                    missing_page: doomed_base,
                }
            );
            assert_eq!(session.regions().len(), regions_before);
            assert_eq!(mock.state.borrow().remote_regions.len(), regions_before);

            // 6. Explicitly freeing a region removes it from tracking; writing to its freed
            //    address returns `PageNotPresent` with zero OS fault attempts.
            session.free_region(rw_base).expect("free rw_base");
            mock.state.borrow_mut().events.clear();
            assert_eq!(
                session.write_memory(rw_base, &[0xAA; 4]).unwrap_err(),
                SessionError::PageNotPresent {
                    addr: rw_base,
                    missing_page: rw_base,
                }
            );
            assert!(!mock.state.borrow().events.iter().any(|e| matches!(
                e,
                SessionEvent::ReadProcessMemory { .. }
                    | SessionEvent::WriteProcessMemory { .. }
                    | SessionEvent::MemWrite { .. }
            )));

            // Remaining tracked regions (`na_base`, `ro_base`) free cleanly in LIFO order on close.
            let report = session.close();
            assert_eq!(report.freed_regions, vec![na_base, ro_base]);
            assert!(report.errors.is_empty());
            assert!(mock.state.borrow().remote_regions.is_empty());
        });
    }

    #[test]
    fn foreign_missing_page_still_errors_page_not_present_without_os_faulting() {
        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();

        let foreign_p0: u64 = 0x0000_0100_8000_0000;
        let foreign_p1: u64 = foreign_p0 + PAGE_SIZE;
        mock.map_bytes(foreign_p0, &[0xCCu8; PAGE_SIZE_USIZE]);

        with_mock(mock.clone(), || {
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open session");
            let owned_base = session
                .alloc_region(PAGE_SIZE_USIZE, PAGE_READWRITE)
                .expect("alloc owned 1-page region");
            session
                .write_memory(owned_base, &[0x42u8; 64])
                .expect("seed owned region");

            // 1. Direct write to an unmapped foreign page fails immediately with zero OS I/O.
            mock.state.borrow_mut().events.clear();
            assert_eq!(
                session.write_memory(foreign_p1, &[0x90; 16]).unwrap_err(),
                SessionError::PageNotPresent {
                    addr: foreign_p1,
                    missing_page: foreign_p1,
                }
            );
            assert!(!mock.state.borrow().events.iter().any(|e| matches!(
                e,
                SessionEvent::ReadProcessMemory { .. }
                    | SessionEvent::WriteProcessMemory { .. }
                    | SessionEvent::MemWrite { .. }
            )));

            // 2. Write crossing from a mapped foreign page into an unmapped foreign page fails
            //    without issuing OS fault calls or hypercall writes.
            mock.state.borrow_mut().events.clear();
            let cross_foreign = foreign_p0 + PAGE_SIZE - 8;
            assert_eq!(
                session
                    .write_memory(cross_foreign, &[0x77; 16])
                    .unwrap_err(),
                SessionError::PageNotPresent {
                    addr: cross_foreign,
                    missing_page: foreign_p1,
                }
            );
            assert!(!mock.state.borrow().events.iter().any(|e| matches!(
                e,
                SessionEvent::ReadProcessMemory { .. }
                    | SessionEvent::WriteProcessMemory { .. }
                    | SessionEvent::MemWrite { .. }
            )));
            assert_eq!(mock.read_mock_bytes(foreign_p0 + PAGE_SIZE - 8, 8), vec![0xCCu8; 8]);

            // 3. Write starting inside an owned region and crossing into an adjacent foreign
            //    missing page fails with `PageNotPresent` on the adjacent page and leaves the
            //    owned region untouched.
            let adjacent_foreign = owned_base + PAGE_SIZE;
            let cross_owned = owned_base + PAGE_SIZE - 8;
            mock.state.borrow_mut().events.clear();
            assert_eq!(
                session.write_memory(cross_owned, &[0xEE; 16]).unwrap_err(),
                SessionError::PageNotPresent {
                    addr: cross_owned,
                    missing_page: adjacent_foreign,
                }
            );
            assert!(!mock.state.borrow().events.iter().any(|e| matches!(
                e,
                SessionEvent::ReadProcessMemory { .. }
                    | SessionEvent::WriteProcessMemory { .. }
                    | SessionEvent::MemWrite { .. }
            )));
            assert_eq!(mock.read_mock_bytes(owned_base, 64), vec![0x42u8; 64]);
        });
    }

    #[test]
    fn fresh_session_allocation_rollback_restores_original_bytes_and_preserves_taint_policy() {
        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();

        with_mock(mock.clone(), || {
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open session");

            // Allocate a 24-page (96 KiB, multi-chunk) fresh remote region.
            let total_len = 24 * PAGE_SIZE_USIZE;
            let base = session
                .alloc_region(total_len, PAGE_READWRITE)
                .expect("alloc 96 KiB fresh region");

            // Case 1: Partial failure on the very first write to a freshly faulted all-zero
            // region restores the partially modified prefix back to zeros.
            let first_patch = vec![0xAAu8; 2 * PAGE_SIZE_USIZE];
            mock.state
                .borrow_mut()
                .write_plan
                .push_back(WriteInjection::PartialFail {
                    partial_bytes: PAGE_SIZE_USIZE,
                    status: HcMemStatus::TargetTranslationFailed,
                });
            let err0 = session.write_memory(base, &first_patch).unwrap_err();
            assert!(matches!(
                err0,
                SessionError::MemoryWrite {
                    restored: true,
                    ..
                }
            ));
            let mut check_zeros = vec![0xFFu8; 2 * PAGE_SIZE_USIZE];
            session
                .read_memory(base, &mut check_zeros)
                .expect("readback after initial rollback");
            assert_eq!(check_zeros, vec![0u8; 2 * PAGE_SIZE_USIZE]);

            // Case 2: Populate full 96 KiB with deterministic non-zero bytes, then inject a
            // multi-chunk partial failure (chunk 0 succeeds, chunk 1 fails after 4 KiB) and
            // confirm rollback restores every byte to the pre-write contents.
            let original: Vec<u8> = (0..total_len)
                .map(|i| ((i.wrapping_mul(41) ^ (i >> 6) ^ 0x5A) & 0xFF) as u8)
                .collect();
            session
                .write_memory(base, &original)
                .expect("write initial 96 KiB pattern to fresh alloc");

            let bad_patch = vec![0x99u8; total_len];
            {
                let mut st = mock.state.borrow_mut();
                st.write_plan.push_back(WriteInjection::Pass);
                st.write_plan.push_back(WriteInjection::PartialFail {
                    partial_bytes: PAGE_SIZE_USIZE,
                    status: HcMemStatus::TargetTranslationFailed,
                });
            }
            let err1 = session.write_memory(base, &bad_patch).unwrap_err();
            match err1 {
                SessionError::MemoryWrite {
                    source, restored, ..
                } => {
                    assert!(restored, "multi-chunk rollback on fresh alloc must restore");
                    assert_eq!(source.bytes_transferred, 64 * 1024 + PAGE_SIZE_USIZE);
                }
                other => panic!("expected MemoryWrite, got {other:?}"),
            }
            let mut verify = vec![0u8; total_len];
            session
                .read_memory(base, &mut verify)
                .expect("readback after multi-chunk rollback");
            assert_eq!(verify, original);

            // Case 3: Tainted session close still skips remote free on freshly faulted regions.
            session.mark_tainted("simulated remote stall");
            mock.state.borrow_mut().events.clear();
            let report = session.close();
            assert!(report.tainted);
            assert!(report.skipped_tainted);
            assert!(report.freed_regions.is_empty());
            assert!(
                !mock
                    .state
                    .borrow()
                    .events
                    .iter()
                    .any(|e| matches!(e, SessionEvent::RemoteFree { .. })),
                "tainted close must not free freshly allocated region"
            );
        });
    }

    #[test]
    fn resolve_export_and_dump_recover_paged_out_module_pages_via_read_fallback() {
        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();

        with_mock(mock.clone(), || {
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open session");

            // 1. Evict KERNEL32.DLL's `.rdata` export page (`+0x2000`) to standby so the
            //    hypercall read sees it non-present (`TargetTranslationFailed`).
            let k32_export_page = KERNEL32_BASE + 0x2000;
            mock.evict_page_to_standby(k32_export_page);
            assert!(!mock.state.borrow().pages.contains_key(&k32_export_page));
            mock.state.borrow_mut().events.clear();

            // Export resolution must fall back to ReadProcessMemory, fault the export page in,
            // and resolve `LoadLibraryW`.
            let load_lib_va = session
                .resolve_export("KERNEL32.DLL", "LoadLibraryW")
                .expect("resolve LoadLibraryW after fallback");
            assert_eq!(load_lib_va, KERNEL32_BASE + u64::from(LOAD_LIBRARY_W_RVA));
            assert!(
                mock.state.borrow().pages.contains_key(&k32_export_page),
                "ReadProcessMemory fallback must fault the paged-out export page in"
            );
            assert!(mock.state.borrow().events.contains(
                &SessionEvent::ReadProcessMemory {
                    addr: k32_export_page,
                    len: PAGE_SIZE_USIZE,
                }
            ));

            // Subsequent export lookup hits the fast hypercall path with ZERO ReadProcessMemory.
            mock.state.borrow_mut().events.clear();
            let free_lib_va = session
                .resolve_export("kernel32.dll", "FreeLibrary")
                .expect("resolve FreeLibrary on fast path");
            assert_eq!(free_lib_va, KERNEL32_BASE + u64::from(FREE_LIBRARY_RVA));
            assert!(
                !mock
                    .state
                    .borrow()
                    .events
                    .iter()
                    .any(|e| matches!(e, SessionEvent::ReadProcessMemory { .. })),
                "already-resident export page must not invoke ReadProcessMemory"
            );

            // 2. Evict KERNEL32 header + `.rdata` AND NTDLL `.rdata` simultaneously and verify
            //    forwarded export resolution (`KERNEL32!ForwardedFn -> NTDLL.RealFn`) succeeds.
            mock.evict_page_to_standby(KERNEL32_BASE);
            mock.evict_page_to_standby(k32_export_page);
            mock.evict_page_to_standby(NTDLL_BASE + 0x2000);
            let fwd_va = session
                .resolve_export("kernel32.dll", "ForwardedFn")
                .expect("resolve forwarded export with paged-out headers and export tables");
            assert_eq!(fwd_va, NTDLL_BASE + u64::from(NTDLL_REAL_FN_RVA));

            // 3. Evict KERNEL32 `.rdata` again and verify `load_module` (`sload` / `lcload` path)
            //    resolves `LoadLibraryW` and loads the DLL cleanly.
            mock.evict_page_to_standby(k32_export_page);
            let loaded = session
                .load_module("C:\\diag\\paged_exports.dll")
                .expect("load_module with paged-out kernel32 export page");
            assert_eq!(loaded.name, "paged_exports.dll");
            assert!(loaded.handle > u32::MAX as u64);

            // 4. Evict KERNEL32 `.rdata` again and verify `sys::dump::run` driven by the public
            //    session reader dumps the complete image including the paged-out export table.
            mock.evict_page_to_standby(k32_export_page);
            let dumped = crate::sys::dump::run(KERNEL32_BASE, |va, out| {
                session.read_memory(va, out).is_ok()
            })
            .expect("sys::dump::run with session reader must succeed");
            assert_eq!(
                dumped.image().find_export_bytes_rva(b"LoadLibraryW"),
                Some(LOAD_LIBRARY_W_RVA)
            );
        });
    }

    #[test]
    fn read_memory_fallback_handles_short_counts_multi_chunk_spans_and_genuine_missing_pages() {
        let kernel = test_kernel();
        let alloc_model = SyntheticModel::new();
        let mock = MockSessionBackend::new_default();

        // 20-page (80 KiB > 64 KiB chunk) span with deterministic bytes.
        let span_base: u64 = 0x0000_0100_9000_0000;
        let span_len = 20 * PAGE_SIZE_USIZE;
        let expected: Vec<u8> = (0..span_len)
            .map(|i| ((i.wrapping_mul(53) ^ (i >> 7) ^ 0x3C) & 0xFF) as u8)
            .collect();
        mock.map_bytes(span_base, &expected);

        with_backend_and_alloc(Rc::new(mock.clone()), alloc_model.clone(), || {
            let session = TargetSession::open(&kernel, TARGET_PID).expect("open session");

            // 1. Short byte count (`UnexpectedByteCount { actual < expected }`) falls back to
            //    ReadProcessMemory for the unread tail only (`span_base + 0x500`) and faults in
            //    the paged-out middle page.
            let short_len = 3 * PAGE_SIZE_USIZE;
            mock.evict_page_to_standby(span_base + PAGE_SIZE);
            mock.state
                .borrow_mut()
                .read_plan
                .push_back(ReadInjection::ShortCount {
                    actual_bytes: 0x500,
                });
            mock.state.borrow_mut().events.clear();
            let mut short_out = vec![0u8; short_len];
            session
                .read_memory(span_base, &mut short_out)
                .expect("short-count hypercall read must recover via ReadProcessMemory");
            assert_eq!(short_out, expected[..short_len]);
            assert!(mock.state.borrow().events.contains(
                &SessionEvent::ReadProcessMemory {
                    addr: span_base + 0x500,
                    len: short_len - 0x500,
                }
            ));

            // 2. Multi-chunk 80 KiB read with one paged-out page inside chunk 0 (page 2) and one
            //    inside chunk 1 (page 17) recovers both chunks cleanly.
            mock.evict_page_to_standby(span_base + 2 * PAGE_SIZE);
            mock.evict_page_to_standby(span_base + 17 * PAGE_SIZE);
            let mut full_out = vec![0u8; span_len];
            session
                .read_memory(span_base, &mut full_out)
                .expect("multi-chunk read with paged-out pages must recover");
            assert_eq!(full_out, expected);

            // 3. Non-eligible hypercall errors (AttachmentNotPresent, BufferTranslationFailed)
            //    must NOT fall back to ReadProcessMemory.
            for kind in [
                MemOpErrorKind::AttachmentNotPresent,
                MemOpErrorKind::HypervisorStatus(HcMemStatus::BufferTranslationFailed),
            ] {
                mock.state
                    .borrow_mut()
                    .read_plan
                    .push_back(ReadInjection::FailImmediate(kind));
                mock.state.borrow_mut().events.clear();
                let err = session
                    .read_memory(span_base, &mut [0u8; 64])
                    .unwrap_err();
                assert!(matches!(
                    err,
                    SessionError::MemoryRead { source, .. } if source.kind == kind
                ));
                assert!(
                    !mock
                        .state
                        .borrow()
                        .events
                        .iter()
                        .any(|e| matches!(e, SessionEvent::ReadProcessMemory { .. })),
                    "error {kind:?} must not fall back to ReadProcessMemory"
                );
            }

            // 4. Multi-page span `[present page0, paged-out page1, genuinely missing page2]`:
            //    fallback salvages page1 via page-by-page retry, stops at genuinely missing page2,
            //    and still returns `Err(SessionError::MemoryRead)` with truthful `bytes_transferred`.
            let hole_base: u64 = 0x0000_0100_9800_0000;
            mock.map_bytes(hole_base, &[0x11u8; PAGE_SIZE_USIZE]);
            mock.map_bytes(hole_base + PAGE_SIZE, &[0x22u8; PAGE_SIZE_USIZE]);
            mock.evict_page_to_standby(hole_base + PAGE_SIZE);
            // `hole_base + 2 * PAGE_SIZE` is genuinely unmapped (not in `pages`, `paged_out`, or `remote_regions`).
            let mut hole_out = vec![0xEEu8; 3 * PAGE_SIZE_USIZE];
            let hole_err = session.read_memory(hole_base, &mut hole_out).unwrap_err();
            match hole_err {
                SessionError::MemoryRead { source, .. } => {
                    assert_eq!(source.status, Some(HcMemStatus::TargetTranslationFailed));
                    assert_eq!(source.bytes_transferred, 2 * PAGE_SIZE_USIZE);
                }
                other => panic!("expected MemoryRead for genuinely missing page, got {other:?}"),
            }
            assert_eq!(&hole_out[..PAGE_SIZE_USIZE], &[0x11u8; PAGE_SIZE_USIZE]);
            assert_eq!(
                &hole_out[PAGE_SIZE_USIZE..2 * PAGE_SIZE_USIZE],
                &[0x22u8; PAGE_SIZE_USIZE]
            );
            assert_eq!(
                &hole_out[2 * PAGE_SIZE_USIZE..],
                &[0xEEu8; PAGE_SIZE_USIZE],
                "bytes past genuinely missing page must not be clobbered"
            );

            // 5. Genuinely missing module export page (removed without standby backing) reports
            //    `ExportNotFound`; genuinely missing PE header page reports `MemoryRead`.
            let k32_export_page = KERNEL32_BASE + 0x2000;
            mock.state.borrow_mut().pages.remove(&k32_export_page);
            mock.state.borrow_mut().paged_out.remove(&k32_export_page);
            assert_eq!(
                session
                    .resolve_export("KERNEL32.DLL", "LoadLibraryW")
                    .unwrap_err(),
                SessionError::ExportNotFound {
                    module: "KERNEL32.DLL".to_owned(),
                    symbol: "LoadLibraryW".to_owned(),
                }
            );

            mock.state.borrow_mut().pages.remove(&KERNEL32_BASE);
            mock.state.borrow_mut().paged_out.remove(&KERNEL32_BASE);
            assert!(matches!(
                session.resolve_export("KERNEL32.DLL", "LoadLibraryW"),
                Err(SessionError::MemoryRead {
                    addr,
                    source: MemOpError {
                        status: Some(HcMemStatus::TargetTranslationFailed),
                        ..
                    },
                    ..
                }) if addr == KERNEL32_BASE
            ));
        });

        assert_eq!(alloc_model.live_count(), 0);
    }

    #[test]
    fn read_fallback_is_read_only_and_preserves_write_and_cr3_validation_semantics() {
        let kernel = test_kernel();
        let mock = MockSessionBackend::new_default();

        // Foreign mapped page that will be evicted to standby (NOT owned by `session.regions()`).
        let foreign_va: u64 = 0x0000_0100_A000_0000;
        let foreign_bytes = [0x5Au8; PAGE_SIZE_USIZE];
        mock.map_bytes(foreign_va, &foreign_bytes);
        mock.evict_page_to_standby(foreign_va);

        with_mock(mock.clone(), || {
            // 1. Session open recovers when `MAIN_BASE` header is paged out under a VALID CR3,
            //    yet still rejects a WRONG CR3 even though `ReadProcessMemory` can read `MAIN_BASE`.
            mock.evict_page_to_standby(MAIN_BASE);
            mock.state.borrow_mut().cr3_result = Ok(ResolvedProcess {
                pid: TARGET_PID,
                eprocess: TARGET_EPROCESS,
                cr3: TARGET_CR3 + 0x1000,
                raw_directory_table_base: (TARGET_CR3 + 0x1000) | 0x0018,
            });
            assert!(matches!(
                TargetSession::open(&kernel, TARGET_PID),
                Err(SessionError::MemoryRead { .. })
            ));
            assert_eq!(active_session_pid(), None);

            // Re-evict `MAIN_BASE` and restore the true CR3 -> open faults `MAIN_BASE` in and
            // verifies it via hypercall retry.
            mock.evict_page_to_standby(MAIN_BASE);
            mock.state.borrow_mut().cr3_result = Ok(ResolvedProcess {
                pid: TARGET_PID,
                eprocess: TARGET_EPROCESS,
                cr3: TARGET_CR3,
                raw_directory_table_base: TARGET_CR3 | 0x0018,
            });
            let mut session = TargetSession::open(&kernel, TARGET_PID)
                .expect("open must recover paged-out main header under valid CR3");

            // 2. Write to a foreign paged-out page MUST still fail immediately with
            //    `PageNotPresent` and ZERO OS/hypercall write calls — even though `ReadProcessMemory`
            //    would succeed on that page.
            mock.state.borrow_mut().events.clear();
            assert_eq!(
                session.write_memory(foreign_va, &[0x90; 16]).unwrap_err(),
                SessionError::PageNotPresent {
                    addr: foreign_va,
                    missing_page: foreign_va,
                }
            );
            assert!(
                !mock.state.borrow().events.iter().any(|e| matches!(
                    e,
                    SessionEvent::ReadProcessMemory { .. }
                        | SessionEvent::WriteProcessMemory { .. }
                        | SessionEvent::MemWrite { .. }
                )),
                "write_memory must not invoke ReadProcessMemory or WriteProcessMemory on foreign paged-out page"
            );
            assert!(
                !mock.state.borrow().pages.contains_key(&foreign_va),
                "failed write must not fault foreign page into hardware PTEs"
            );

            // 3. Reading that same foreign paged-out page succeeds via the read-only fallback.
            let mut out = [0u8; 32];
            session
                .read_memory(foreign_va, &mut out)
                .expect("read_memory must fault foreign paged-out page via ReadProcessMemory");
            assert_eq!(out, [0x5Au8; 32]);

            // 4. `PAGE_NOACCESS` owned region remains both unreadable and unwritable.
            let na_base = session
                .alloc_region(PAGE_SIZE_USIZE, PAGE_NOACCESS)
                .expect("alloc PAGE_NOACCESS");
            assert!(matches!(
                session.read_memory(na_base, &mut [0u8; 16]),
                Err(SessionError::MemoryRead { .. })
            ));
            assert_eq!(
                session.write_memory(na_base, &[0xCC; 4]).unwrap_err(),
                SessionError::PageNotPresent {
                    addr: na_base,
                    missing_page: na_base,
                }
            );
        });
    }

    #[test]
    fn resolve_export_multichunk_module_recovers_via_native_hypercall_wire_fallback() {
        use shared::hypercall::{HcType, MemOpRequest};

        // Build a realistic PE32+ image (`0x16000` bytes) whose `.rdata` spans `0x2000..0x16000`
        // (80 KiB > 64 KiB `MAX_MEM_OP_CHUNK`) with the export directory in chunk 1 (`0x13000`),
        // mirroring real Windows `kernel32.dll` where `ExportDir` lies past earlier `.rdata` pages.
        fn build_large_rdata_pe64(exports: &[(&[u8], ExportSpec<'_>)]) -> Vec<u8> {
            let image_size = 0x16000usize;
            let mut img = vec![0u8; image_size];

            write_u16_le(&mut img, 0x00, 0x5A4D);
            let lfanew = 0x80usize;
            write_i32_le(&mut img, 0x3C, lfanew as i32);

            write_u32_le(&mut img, lfanew, 0x0000_4550);
            write_u16_le(&mut img, lfanew + 0x04, 0x8664);
            write_u16_le(&mut img, lfanew + 0x06, 2);
            write_u16_le(&mut img, lfanew + 0x14, 0x00F0);
            write_u16_le(&mut img, lfanew + 0x16, 0x0022);

            let opt = lfanew + 0x18;
            write_u16_le(&mut img, opt, 0x020B);
            write_u32_le(&mut img, opt + 0x38, image_size as u32);
            write_u32_le(&mut img, opt + 0x3C, 0x0400);
            write_u32_le(&mut img, opt + 0x6C, 16);

            let sec0 = opt + 0x00F0;
            img[sec0..sec0 + 8].copy_from_slice(b".text\0\0\0");
            write_u32_le(&mut img, sec0 + 0x08, 0x1000);
            write_u32_le(&mut img, sec0 + 0x0C, 0x1000);
            write_u32_le(&mut img, sec0 + 0x24, 0x6000_0020);

            let sec1 = sec0 + 40;
            img[sec1..sec1 + 8].copy_from_slice(b".rdata\0\0");
            write_u32_le(&mut img, sec1 + 0x08, 0x14000);
            write_u32_le(&mut img, sec1 + 0x0C, 0x2000);
            write_u32_le(&mut img, sec1 + 0x24, 0x4000_0040);

            let exp_dir_rva = 0x13000usize;
            let exp_dir_size = 0x0800usize;
            write_u32_le(&mut img, opt + 0x70, exp_dir_rva as u32);
            write_u32_le(&mut img, opt + 0x74, exp_dir_size as u32);

            let count = exports.len();
            let funcs_rva = exp_dir_rva + 0x40;
            let names_rva = funcs_rva + count * 4;
            let ords_rva = names_rva + count * 4;
            let mut str_cursor = ords_rva + count * 2;

            write_u32_le(&mut img, exp_dir_rva + 0x10, 1);
            write_u32_le(&mut img, exp_dir_rva + 0x14, count as u32);
            write_u32_le(&mut img, exp_dir_rva + 0x18, count as u32);
            write_u32_le(&mut img, exp_dir_rva + 0x1C, funcs_rva as u32);
            write_u32_le(&mut img, exp_dir_rva + 0x20, names_rva as u32);
            write_u32_le(&mut img, exp_dir_rva + 0x24, ords_rva as u32);

            for (idx, (name, spec)) in exports.iter().enumerate() {
                let func_rva = match spec {
                    ExportSpec::Direct(rva) => *rva,
                    ExportSpec::Forwarded(fwd) => {
                        let rva = str_cursor as u32;
                        img[str_cursor..str_cursor + fwd.len()].copy_from_slice(fwd);
                        img[str_cursor + fwd.len()] = 0;
                        str_cursor += fwd.len() + 1;
                        rva
                    }
                };
                write_u32_le(&mut img, funcs_rva + idx * 4, func_rva);
                let name_rva = str_cursor as u32;
                img[str_cursor..str_cursor + name.len()].copy_from_slice(name);
                img[str_cursor + name.len()] = 0;
                str_cursor += name.len() + 1;
                write_u32_le(&mut img, names_rva + idx * 4, name_rva);
                write_u16_le(&mut img, ords_rva + idx * 2, idx as u16);
            }

            img
        }

        struct WireRoutedBackend(MockSessionBackend);

        impl ProcessBackend for WireRoutedBackend {
            fn open_process(&self, a: u32, i: bool, p: u32) -> HANDLE {
                self.0.open_process(a, i, p)
            }
            unsafe fn close_handle(&self, h: HANDLE) -> BOOL {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { ProcessBackend::close_handle(&self.0, h) }
            }
            unsafe fn get_exit_code_process(&self, h: HANDLE, c: &mut u32) -> BOOL {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.get_exit_code_process(h, c) }
            }
            unsafe fn wait_for_single_object(&self, h: HANDLE, t: u32) -> u32 {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { ProcessBackend::wait_for_single_object(&self.0, h, t) }
            }
            unsafe fn get_process_times(
                &self,
                h: HANDLE,
                c: &mut FILETIME,
                e: &mut FILETIME,
                k: &mut FILETIME,
                u: &mut FILETIME,
            ) -> BOOL {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.get_process_times(h, c, e, k, u) }
            }
            unsafe fn is_wow64_process(&self, h: HANDLE, w: &mut BOOL) -> BOOL {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.is_wow64_process(h, w) }
            }
            fn get_current_process_id(&self) -> u32 {
                self.0.get_current_process_id()
            }
            fn create_toolhelp32_snapshot(&self, f: u32, p: u32) -> HANDLE {
                self.0.create_toolhelp32_snapshot(f, p)
            }
            unsafe fn module32_first_w(&self, s: HANDLE, e: &mut MODULEENTRY32W) -> BOOL {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.module32_first_w(s, e) }
            }
            unsafe fn module32_next_w(&self, s: HANDLE, e: &mut MODULEENTRY32W) -> BOOL {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.module32_next_w(s, e) }
            }
            fn get_last_error(&self) -> u32 {
                self.0.get_last_error()
            }
        }

        impl RemoteAllocBackend for WireRoutedBackend {
            unsafe fn virtual_alloc_ex(
                &self,
                p: HANDLE,
                a: u64,
                s: usize,
                t: u32,
                pr: u32,
            ) -> Result<u64, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.virtual_alloc_ex(p, a, s, t, pr) }
            }
            unsafe fn virtual_protect_ex(
                &self,
                p: HANDLE,
                a: u64,
                s: usize,
                pr: u32,
            ) -> Result<u32, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.virtual_protect_ex(p, a, s, pr) }
            }
            unsafe fn virtual_query_ex(
                &self,
                p: HANDLE,
                a: u64,
            ) -> Result<RemoteMemoryInfo, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.virtual_query_ex(p, a) }
            }
            unsafe fn virtual_free_ex(
                &self,
                p: HANDLE,
                a: u64,
                s: usize,
                f: u32,
            ) -> Result<(), u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.virtual_free_ex(p, a, s, f) }
            }
            unsafe fn read_process_memory(
                &self,
                p: HANDLE,
                a: u64,
                o: &mut [u8],
            ) -> Result<usize, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.read_process_memory(p, a, o) }
            }
            unsafe fn write_process_memory(
                &self,
                p: HANDLE,
                a: u64,
                d: &[u8],
            ) -> Result<usize, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.write_process_memory(p, a, d) }
            }
        }

        impl ThreadBackend for WireRoutedBackend {
            fn open_thread(&self, a: u32, i: bool, t: u32) -> Result<HANDLE, u32> {
                self.0.open_thread(a, i, t)
            }
            unsafe fn close_handle(&self, h: HANDLE) -> BOOL {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { ThreadBackend::close_handle(&self.0, h) }
            }
            unsafe fn suspend_thread(&self, h: HANDLE) -> Result<u32, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.suspend_thread(h) }
            }
            unsafe fn resume_thread(&self, h: HANDLE) -> Result<u32, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.resume_thread(h) }
            }
            unsafe fn get_thread_context(
                &self,
                h: HANDLE,
                c: &mut AlignedContext,
            ) -> Result<(), u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.get_thread_context(h, c) }
            }
            unsafe fn set_thread_context(
                &self,
                h: HANDLE,
                c: &AlignedContext,
            ) -> Result<(), u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.set_thread_context(h, c) }
            }
            unsafe fn create_remote_thread(
                &self,
                p: HANDLE,
                s: usize,
                st: u64,
                pa: u64,
                f: u32,
            ) -> Result<(HANDLE, u32), u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.create_remote_thread(p, s, st, pa, f) }
            }
            unsafe fn wait_for_single_object(&self, h: HANDLE, t: u32) -> Result<u32, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { ThreadBackend::wait_for_single_object(&self.0, h, t) }
            }
            unsafe fn get_exit_code_thread(&self, h: HANDLE) -> Result<u32, u32> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.get_exit_code_thread(h) }
            }
        }

        impl SessionBackend for WireRoutedBackend {
            unsafe fn resolve_process_cr3(
                &self,
                k: &KernelState,
                p: u32,
            ) -> Result<ResolvedProcess, ProcessResolveError> {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.resolve_process_cr3(k, p) }
            }
            unsafe fn translate_va(&self, cr3: u64, va: u64) -> u64 {
                // SAFETY: Forwarded to `MockSessionBackend`.
                unsafe { self.0.translate_va(cr3, va) }
            }
            unsafe fn mem_read(
                &self,
                writer_cr3: u64,
                target_cr3: u64,
                target_addr: u64,
                out: &mut [u8],
            ) -> Result<(), MemOpError> {
                // SAFETY: Routes through `NativeSessionBackend::mem_read_staged` ->
                // `hypercall::mem_read_locked` -> `test_transport`.
                unsafe {
                    super::NativeSessionBackend::mem_read_staged(
                        writer_cr3,
                        target_cr3,
                        target_addr,
                        out,
                    )
                }
            }
            unsafe fn mem_write(
                &self,
                writer_cr3: u64,
                target_cr3: u64,
                target_addr: u64,
                data: &[u8],
            ) -> Result<(), MemOpError> {
                // SAFETY: Routes through `NativeSessionBackend::mem_write_staged` ->
                // `hypercall::mem_write_locked` -> `test_transport`.
                unsafe {
                    super::NativeSessionBackend::mem_write_staged(
                        writer_cr3,
                        target_cr3,
                        target_addr,
                        data,
                    )
                }
            }
            fn sleep_ms(&self, ms: u32) {
                self.0.sleep_ms(ms);
            }
        }

        const BIGMOD_BASE: u64 = 0x0000_7FF8_5000_0000;
        let kernel = test_kernel();
        let alloc_model = SyntheticModel::new();
        let mock = MockSessionBackend::new_default();

        let big_img = build_large_rdata_pe64(&[
            (b"LoadLibraryW", ExportSpec::Direct(LOAD_LIBRARY_W_RVA)),
            (b"FreeLibrary", ExportSpec::Direct(FREE_LIBRARY_RVA)),
        ]);
        mock.map_bytes(BIGMOD_BASE, &big_img);
        mock.state.borrow_mut().modules.push(ProcessModule {
            base: BIGMOD_BASE,
            size: big_img.len() as u32,
            name: "BIGK32.DLL".to_owned(),
            path: "C:\\Windows\\System32\\bigk32.dll".to_owned(),
        });

        let force_short_addr = core::cell::Cell::new(0u64);
        let routed = WireRoutedBackend(mock.clone());

        const SESSION_TEST_KEY: u64 = 0x0000_B4E1_92D3_47A5;
        crate::hypercall::with_test_key(Some(SESSION_TEST_KEY), || {
        crate::hypercall::test_transport::with_mock_transport(
            |params| {
                // SAFETY: `hypercall::send` passes a live, aligned, initialized `HcParams`.
                let p = unsafe { *params };
                assert_eq!(p.info.key(), SESSION_TEST_KEY);
                let hc_type = p.info.hc_type().expect("valid HcType");
                let req = MemOpRequest::from_args(p.args);
                let len = usize::try_from(req.len).unwrap();
                let st = mock.state.borrow();
                if req.target_cr3 != st.expected_cr3 {
                    return MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0).raw();
                }
                match hc_type {
                    HcType::MemRead => {
                        let dst: *mut u8 =
                            core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                        let short_cap = if force_short_addr.get() == req.target_addr {
                            force_short_addr.set(0);
                            0x400usize.min(len)
                        } else {
                            len
                        };
                        for i in 0..short_cap {
                            let va = req.target_addr + i as u64;
                            let page_va = va & !PAGE_MASK_U64;
                            let off = (va & PAGE_MASK_U64) as usize;
                            let Some(page) = st.pages.get(&page_va) else {
                                return MemOpResponse::new(
                                    HcMemStatus::TargetTranslationFailed,
                                    i as u32,
                                )
                                .raw();
                            };
                            // SAFETY: `mem_read_locked` exposed writable provenance for `len` bytes.
                            unsafe { dst.add(i).write(page[off]) };
                        }
                        MemOpResponse::new(HcMemStatus::Ok, short_cap as u32).raw()
                    }
                    other => panic!("unexpected hypercall type in wire fallback test: {other:?}"),
                }
            },
            || {
                with_backend_and_alloc(Rc::new(routed), alloc_model.clone(), || {
                    let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open");

                    // 1. Evict an early `.rdata` page in chunk 0 (`+0x3000`) AND the export
                    //    directory page in chunk 1 (`+0x13000`); wire `TargetTranslationFailed`
                    //    with partial byte count must fall back to ReadProcessMemory and resolve.
                    let early_rdata_page = BIGMOD_BASE + 0x3000;
                    let export_dir_page = BIGMOD_BASE + 0x13000;
                    mock.evict_page_to_standby(early_rdata_page);
                    mock.evict_page_to_standby(export_dir_page);
                    mock.state.borrow_mut().events.clear();

                    let va = session
                        .resolve_export("BIGK32.DLL", "LoadLibraryW")
                        .expect("multi-chunk wire fallback must resolve LoadLibraryW");
                    assert_eq!(va, BIGMOD_BASE + u64::from(LOAD_LIBRARY_W_RVA));
                    assert!(mock.state.borrow().pages.contains_key(&early_rdata_page));
                    assert!(mock.state.borrow().pages.contains_key(&export_dir_page));

                    // 2. Evict export page again and inject a short `HcMemStatus::Ok` wire count
                    //    on `.rdata` chunk 1 (`BIGMOD_BASE + 0x12000`); `sys::dump::run` with the
                    //    session reader must recover the complete image.
                    mock.evict_page_to_standby(export_dir_page);
                    force_short_addr.set(BIGMOD_BASE + 0x12000);
                    let dumped = crate::sys::dump::run(BIGMOD_BASE, |va, out| {
                        session.read_memory(va, out).is_ok()
                    })
                    .expect("multi-chunk dump via session reader must succeed");
                    assert_eq!(
                        dumped.image().find_export_bytes_rva(b"LoadLibraryW"),
                        Some(LOAD_LIBRARY_W_RVA)
                    );

                    // 3. Write behavior remains strict on evicted foreign pages.
                    mock.evict_page_to_standby(early_rdata_page);
                    mock.state.borrow_mut().events.clear();
                    assert_eq!(
                        session
                            .write_memory(early_rdata_page, &[0x90; 4])
                            .unwrap_err(),
                        SessionError::PageNotPresent {
                            addr: early_rdata_page,
                            missing_page: early_rdata_page,
                        }
                    );
                    assert!(!mock.state.borrow().events.iter().any(|e| matches!(
                        e,
                        SessionEvent::ReadProcessMemory { .. }
                            | SessionEvent::WriteProcessMemory { .. }
                            | SessionEvent::MemWrite { .. }
                    )));

                    // 4. Genuinely missing export page (no standby backing) still errors.
                    mock.state.borrow_mut().pages.remove(&export_dir_page);
                    mock.state.borrow_mut().paged_out.remove(&export_dir_page);
                    assert_eq!(
                        session
                            .resolve_export("BIGK32.DLL", "LoadLibraryW")
                            .unwrap_err(),
                        SessionError::ExportNotFound {
                            module: "BIGK32.DLL".to_owned(),
                            symbol: "LoadLibraryW".to_owned(),
                        }
                    );
                });
            },
        );
        });
        assert_eq!(alloc_model.live_count(), 0);
    }

    #[test]
    fn split_cr3_session_uses_kernel_user_cr3_as_writer_cr3_across_open_rw_and_refresh() {
        const SPLIT_USER_CR3: u64 = 0x0000_0001_1111_0001;
        const NORM_SPLIT_USER_CR3: u64 = 0x0000_0001_1111_0000;
        const SPLIT_KERNEL_CR3: u64 = 0x0000_0001_4455_6000;
        const UPDATED_USER_CR3: u64 = 0x0000_0001_2222_0002;
        const NORM_UPDATED_USER_CR3: u64 = 0x0000_0001_2222_0000;

        let mut kernel = KernelState {
            user_cr3: SPLIT_USER_CR3,
            kernel_cr3: SPLIT_KERNEL_CR3,
            modules_list: HashMap::new(),
        };
        let alloc_model = SyntheticModel::new();
        let mock = MockSessionBackend::new_default();

        with_backend_and_alloc(Rc::new(mock.clone()), alloc_model.clone(), || {
            let mut session = TargetSession::open(&kernel, TARGET_PID).expect("open split session");
            assert_eq!(session.writer_cr3, NORM_SPLIT_USER_CR3);

            // Header probe during `open` must pass `normalize_cr3(kernel.user_cr3)`.
            assert_eq!(
                mock.state.borrow().observed_writer_cr3s,
                vec![("read", NORM_SPLIT_USER_CR3)]
            );

            // Explicit `read_memory` and `write_memory` must also pass `NORM_SPLIT_USER_CR3`
            // (never `SPLIT_KERNEL_CR3`).
            let mut read_buf = [0u8; 4];
            session
                .read_memory(MAIN_BASE, &mut read_buf)
                .expect("read_memory");
            assert_eq!(&read_buf[..2], b"MZ");

            let scratch_va = MAIN_BASE + 0x1000;
            mock.map_bytes(scratch_va, &[0x11, 0x22, 0x33, 0x44]);
            session
                .write_memory(scratch_va, &[0xAA, 0xBB, 0xCC, 0xDD])
                .expect("write_memory");

            assert!(
                mock.state
                    .borrow()
                    .observed_writer_cr3s
                    .iter()
                    .all(|&(_, w)| w == NORM_SPLIT_USER_CR3)
            );
            assert!(
                mock.state
                    .borrow()
                    .observed_writer_cr3s
                    .iter()
                    .any(|&(op, w)| op == "write" && w == NORM_SPLIT_USER_CR3)
            );

            // `refresh_cr3` updates `writer_cr3` from `kernel.user_cr3` (never `kernel.kernel_cr3`).
            mock.state.borrow_mut().observed_writer_cr3s.clear();
            kernel.user_cr3 = UPDATED_USER_CR3;
            session.refresh_cr3(&kernel).expect("refresh_cr3");
            assert_eq!(session.writer_cr3, NORM_UPDATED_USER_CR3);
            assert_eq!(
                mock.state.borrow().observed_writer_cr3s,
                vec![("read", NORM_UPDATED_USER_CR3)]
            );

            let _ = session.close();
        });
        assert_eq!(alloc_model.live_count(), 0);
    }
}
