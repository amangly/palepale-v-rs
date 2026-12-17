//! End-to-end target lifecycle orchestration above [`crate::sys::session::SessionManager`].
//!
//! Coordinates process launch (`nt::launch`), attachment by PID or name (`nt::process`),
//! session establishment via `TargetSession::open_with_handle`, local PE32+ x64 / SHA-256
//! module pre-validation, named ready/stop event handshakes (`nt::sync`), a zero-busy-poll
//! background exit monitor thread, taint propagation, and deterministic idempotent teardown.
//!
//! # Drop Order & Concurrency Invariants
//! - Zero global `static` owners with `Drop`.
//! - The exit monitor thread holds a duplicated synchronize handle (`OwnedSyncHandle`) and a
//!   dedicated manual-reset stop event (`Arc<OwnedEvent>`), blocking in a single
//!   `WaitForMultipleObjects` call (`INFINITE`) with zero busy polling.
//! - [`LifecycleController`] declares fields in strict teardown order:
//!   `monitor` -> `sessions` -> `stop_events` / `ready_events` / `cancel_event` ->
//!   `terminate_handle` -> `launched` -> metadata/backend.
//! - [`LifecycleController::teardown`] is idempotent and [`Drop`] delegates to it so neither
//!   normal scope exit nor panic unwind leaks monitor threads, OS handles, or remote state.

use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_PATH_NOT_FOUND,
    HANDLE,
};
use windows_sys::Win32::System::Threading::{PROCESS_SYNCHRONIZE, PROCESS_TERMINATE};

use crate::nt::launch::{
    LaunchBackend, LaunchError, LaunchSpec, LaunchedProcess, terminate_process_handle_with,
};
#[cfg(any(not(test), not(miri)))]
use crate::nt::launch::NativeLaunchBackend;
use crate::nt::process::{
    OwnedProcessHandle, ProcessAccessHint, ProcessArchitecture, ProcessError, enumerate_processes,
    find_pid_by_name,
};
use crate::nt::remote_alloc::RemoteAllocError;
#[cfg(any(not(test), not(miri)))]
use crate::nt::sync::NativeSyncBackend;
use crate::nt::sync::{
    INFINITE, OwnedEvent, OwnedSyncHandle, SyncBackend, SyncError, WaitOutcome, wait_any_with,
    wait_one_with,
};
use crate::nt::thread::ThreadError;
use crate::sys::kernel::KernelState;
use crate::sys::session::{
    DEFAULT_INVOKE_TIMEOUT_MS, InvokeMode, LoadedModuleRecord, SessionError, SessionLiveness,
    SessionManager, SessionStatus, TargetSession, TeardownReport,
};

/// Default bounded poll step (in milliseconds) while waiting for a newly started process's
/// main image or name resolution during establishment.
pub const DEFAULT_ESTABLISH_POLL_INTERVAL_MS: u32 = 25;

/// Default bounded timeout (in milliseconds) for launch/attach session establishment.
pub const DEFAULT_ATTACH_TIMEOUT_MS: u32 = 5_000;

/// Default bounded stop-signal grace wait (in milliseconds) during graceful teardown.
pub const DEFAULT_STOP_TIMEOUT_MS: u32 = 2_000;

/// Default bounded wait (in milliseconds) for a loaded module to signal its ready event.
pub const DEFAULT_READY_TIMEOUT_MS: u32 = 5_000;

const TERMINATE_DUP_ACCESS: u32 = PROCESS_TERMINATE | PROCESS_SYNCHRONIZE;

static EVENT_NAME_NONCE: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-256 (zero external crate dependencies)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.chunks_exact(4).enumerate() {
        w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes the FIPS 180-4 SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let mut chunks = data.chunks_exact(64);
    for chunk in chunks.by_ref() {
        let block: &[u8; 64] = chunk.try_into().expect("64-byte chunk");
        sha256_compress(&mut state, block);
    }

    let rem = chunks.remainder();
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;

    if rem.len() >= 56 {
        sha256_compress(&mut state, &tail);
        tail = [0u8; 64];
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut state, &tail);

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Parses a 64-character hexadecimal SHA-256 string (case-insensitive) into 32 bytes.
pub fn parse_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Formats a 32-byte SHA-256 digest as a lowercase 64-character hex string.
pub fn format_sha256_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in digest {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

// ============================================================================
// Public lifecycle phases, specs, policies, events, snapshots, reports, errors
// ============================================================================

/// Explicit lifecycle phases managed by [`LifecycleController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecyclePhase {
    /// No target launched or attached yet.
    Idle,
    /// Spawning the target process and optionally configuring its job object.
    Launching,
    /// Waiting for target initialization/main image and opening the diagnostic session.
    Establishing,
    /// Target session is open, validated, and monitored; ready to load a module or operate.
    SessionReady,
    /// Loading the target module into the target process via the session.
    LoadingModule,
    /// Waiting for the loaded module's named ready event (or target exit / cancel / timeout).
    WaitingReady,
    /// Target module signaled ready and session is active.
    Active,
    /// Target process exited (detected by the exit monitor, wait, or liveness poll).
    TargetExited,
    /// A lifecycle error or timeout faulted the workflow (teardown still runs cleanly).
    Faulted,
    /// Deterministic teardown is currently executing.
    TearingDown,
    /// Teardown completed; all monitor threads, events, session handles, and jobs are closed.
    Closed,
}

/// Teardown and ownership policy for a launched or attached target process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecyclePolicy {
    /// If `true` and this controller launched the target process, terminate the target or close
    /// its kill-on-close job object during teardown.
    pub terminate_on_close: bool,
    /// Bounded grace wait (in milliseconds) after signaling stop events during graceful teardown.
    pub stop_timeout_ms: u32,
    /// Exit code passed to `TerminateProcess` / `TerminateJobObject` when terminating on close.
    pub terminate_exit_code: u32,
}

impl Default for LifecyclePolicy {
    fn default() -> Self {
        Self::detach_on_close()
    }
}

impl LifecyclePolicy {
    /// Policy that leaves the target process running on teardown (default for attach).
    #[inline]
    pub const fn detach_on_close() -> Self {
        Self {
            terminate_on_close: false,
            stop_timeout_ms: DEFAULT_STOP_TIMEOUT_MS,
            terminate_exit_code: 1,
        }
    }

    /// Policy that terminates a controller-launched process (or closes its kill-on-close job)
    /// during teardown.
    #[inline]
    pub const fn terminate_on_close() -> Self {
        Self {
            terminate_on_close: true,
            stop_timeout_ms: DEFAULT_STOP_TIMEOUT_MS,
            terminate_exit_code: 1,
        }
    }

    /// Overrides the bounded stop-event grace wait timeout in milliseconds.
    #[inline]
    pub const fn with_stop_timeout_ms(mut self, timeout_ms: u32) -> Self {
        self.stop_timeout_ms = timeout_ms;
        self
    }

    /// Overrides the exit code used when terminating a launched target process.
    #[inline]
    pub const fn with_terminate_exit_code(mut self, code: u32) -> Self {
        self.terminate_exit_code = code;
        self
    }
}

/// Target process selector for [`LifecycleController::attach_and_establish`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachTarget {
    /// Attach directly by process ID.
    Pid(u32),
    /// Resolve a unique running process by executable name (e.g. `"TargetApp.exe"` or `"TargetApp"`).
    Name(String),
}

/// Specification for [`LifecycleController::load_and_await_ready`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleLoadSpec {
    /// Local path to the PE32+ x64 DLL to validate and load into the target.
    pub path: String,
    /// Optional expected SHA-256 digest of the local module file bytes.
    pub expected_sha256: Option<[u8; 32]>,
    /// Optional explicit Win32 name for the manual-reset ready event. If `None`, a unique
    /// `Local\palepale_ready_<pid>_<nonce>` name is generated when `wait_for_ready` is `true`.
    pub ready_event_name: Option<String>,
    /// Optional explicit Win32 name for the manual-reset stop event. If `None`, a unique
    /// `Local\palepale_stop_<pid>_<nonce>` name is generated when `wait_for_ready` is `true`.
    pub stop_event_name: Option<String>,
    /// Invocation path used for `LoadLibraryW` (default [`InvokeMode::RemoteThread`]).
    pub invoke_mode: InvokeMode,
    /// Bounded timeout for the `LoadLibraryW` call.
    pub load_timeout_ms: u32,
    /// Bounded timeout waiting for the module to signal its ready event after `LoadLibraryW`.
    pub ready_timeout_ms: u32,
    /// When `true` (default), wait for the module's ready event after `LoadLibraryW` succeeds.
    /// When `false` (`--no-ready-wait`), transition directly from `LoadingModule` -> `Active`.
    pub wait_for_ready: bool,
}

impl ModuleLoadSpec {
    /// Creates a default specification for loading `path` with bounded default timeouts.
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            expected_sha256: None,
            ready_event_name: None,
            stop_event_name: None,
            invoke_mode: InvokeMode::RemoteThread,
            load_timeout_ms: DEFAULT_INVOKE_TIMEOUT_MS,
            ready_timeout_ms: DEFAULT_READY_TIMEOUT_MS,
            wait_for_ready: true,
        }
    }

    /// Requires the local module bytes to match `digest`.
    #[inline]
    pub const fn with_expected_sha256(mut self, digest: [u8; 32]) -> Self {
        self.expected_sha256 = Some(digest);
        self
    }

    /// Sets an explicit Win32 name for the ready event.
    pub fn with_ready_event_name(mut self, name: impl Into<String>) -> Self {
        self.ready_event_name = Some(name.into());
        self
    }

    /// Sets an explicit Win32 name for the stop event.
    pub fn with_stop_event_name(mut self, name: impl Into<String>) -> Self {
        self.stop_event_name = Some(name.into());
        self
    }

    /// Sets the `LoadLibraryW` invocation mode.
    #[inline]
    pub const fn with_invoke_mode(mut self, mode: InvokeMode) -> Self {
        self.invoke_mode = mode;
        self
    }

    /// Sets the bounded timeout for `LoadLibraryW`.
    #[inline]
    pub const fn with_load_timeout_ms(mut self, timeout_ms: u32) -> Self {
        self.load_timeout_ms = timeout_ms;
        self
    }

    /// Sets the bounded timeout waiting for the module's ready event.
    #[inline]
    pub const fn with_ready_timeout_ms(mut self, timeout_ms: u32) -> Self {
        self.ready_timeout_ms = timeout_ms;
        self
    }

    /// Controls whether [`LifecycleController::load_and_await_ready`] waits for the ready event
    /// after `LoadLibraryW` returns (default `true`).
    #[inline]
    pub const fn with_wait_for_ready(mut self, wait_for_ready: bool) -> Self {
        self.wait_for_ready = wait_for_ready;
        self
    }
}

/// Read-only validation plan produced by [`LifecycleController::dry_run_launch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchDryRunPlan {
    pub executable: String,
    pub file_size: u64,
    pub arch: ProcessArchitecture,
    pub policy: LifecyclePolicy,
    pub kill_on_close_job: bool,
    pub attach_timeout_ms: u32,
    pub current_phase: LifecyclePhase,
}

/// Read-only validation plan produced by [`LifecycleController::dry_run_attach`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachDryRunPlan {
    pub pid: u32,
    pub name: Option<String>,
    pub arch: ProcessArchitecture,
    pub access: ProcessAccessHint,
    pub attach_timeout_ms: u32,
    pub current_phase: LifecyclePhase,
}

/// Read-only validation plan produced by [`LifecycleController::dry_run_load`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadDryRunPlan {
    pub path: String,
    pub name: String,
    pub file_size: u64,
    pub arch: ProcessArchitecture,
    pub sha256: [u8; 32],
    pub sha256_verified: bool,
    pub wait_for_ready: bool,
    pub invoke_mode: InvokeMode,
    pub load_timeout_ms: u32,
    pub ready_timeout_ms: u32,
    pub ready_event_name: Option<String>,
    pub stop_event_name: Option<String>,
    pub current_phase: LifecyclePhase,
    pub pid: Option<u32>,
}

/// Result returned when [`LifecycleController::load_and_await_ready`] completes and reaches
/// [`LifecyclePhase::Active`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedModuleReady {
    /// Session-recorded module metadata (`path`, `name`, remote `HMODULE`).
    pub record: LoadedModuleRecord,
    /// Win32 name of the manual-reset ready event signaled by the module.
    pub ready_event_name: String,
    /// Win32 name of the manual-reset stop event that teardown will signal.
    pub stop_event_name: String,
    /// SHA-256 digest of the locally validated module file bytes.
    pub sha256: [u8; 32],
}

/// Cloneable status snapshot of a [`LifecycleController`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleSnapshot {
    pub phase: LifecyclePhase,
    pub launched_by_controller: bool,
    pub pid: Option<u32>,
    pub primary_tid: Option<u32>,
    pub creation_time: Option<u64>,
    pub session: Option<SessionStatus>,
    pub tainted: bool,
    pub taint_reason: Option<String>,
    pub exit_code: Option<u32>,
    pub ready_events: Vec<String>,
    pub stop_events: Vec<String>,
}

/// Summary report returned by [`LifecycleController::teardown`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LifecycleTeardownReport {
    /// `true` if teardown had already completed (idempotent no-op).
    pub already_closed: bool,
    /// `true` if the background exit monitor thread was stopped and joined.
    pub monitor_joined: bool,
    /// `true` if the target process was observed alive at teardown start.
    pub target_alive: bool,
    /// `true` if one or more module stop events were signaled before closing the session.
    pub stop_signaled: bool,
    /// Outcome of the bounded stop-grace wait, when executed.
    pub stop_wait_outcome: Option<WaitOutcome>,
    /// Underlying [`TeardownReport`] returned by `SessionManager::close`, when a session existed.
    pub session_report: Option<TeardownReport>,
    /// `true` if the controller terminated the launched target (or its job) on close.
    pub terminated_target: bool,
    /// `true` if a kill-on-close job object owned by the controller was closed on teardown.
    pub job_closed: bool,
    /// Non-fatal errors encountered while completing best-effort teardown.
    pub errors: Vec<String>,
}

/// Queued lifecycle events returned by [`LifecycleController::poll_events`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LifecycleEvent {
    /// Controller transitioned from `from` to `to`.
    PhaseChanged {
        from: LifecyclePhase,
        to: LifecyclePhase,
    },
    /// Process was spawned by [`LifecycleController::launch_and_establish`].
    ProcessLaunched {
        pid: u32,
        primary_tid: u32,
        creation_time: u64,
    },
    /// Target session was established and validated.
    SessionEstablished {
        pid: u32,
        cr3: u64,
        main_module: String,
    },
    /// Target module was loaded and signaled its ready event.
    ModuleReady {
        name: String,
        handle: u64,
        ready_event: String,
        stop_event: String,
    },
    /// Target process exited (published by the exit monitor or synchronous liveness detection).
    TargetExited {
        pid: u32,
        exit_code: Option<u32>,
    },
    /// Controller/session became tainted (subsequent teardown skips remote unloads/frees).
    Tainted { reason: String },
    /// Controller entered [`LifecyclePhase::Faulted`].
    Faulted { reason: String },
    /// Teardown finished.
    TeardownCompleted { report: LifecycleTeardownReport },
}

/// Errors returned by [`LifecycleController`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LifecycleError {
    /// Operation was called while the controller was in an incompatible [`LifecyclePhase`].
    InvalidPhase {
        expected: &'static str,
        actual: LifecyclePhase,
    },
    /// Unbounded (`INFINITE`) timeout rejected where a bounded timeout is required.
    InvalidTimeout(u32),
    /// Process launch, job configuration, resume, or termination failed.
    Launch(LaunchError),
    /// Win32 process handle or enumeration failed.
    Process(ProcessError),
    /// Synchronization / event / wait / handle duplication failed.
    Sync(SyncError),
    /// Underlying target-session operation failed.
    Session(SessionError),
    /// Spawning the background exit monitor thread failed.
    MonitorSpawnFailed { reason: String },
    /// Timed out waiting for the target process or its main executable module to appear.
    AttachTimeout { pid: Option<u32>, timeout_ms: u32 },
    /// Target process exited before session establishment completed.
    TargetExitedEarly { pid: u32, exit_code: Option<u32> },
    /// Target process had already exited before the requested operation ran.
    TargetExited { pid: u32, exit_code: Option<u32> },
    /// Target process exited while waiting for the loaded module's ready event.
    TargetExitedDuringWait { pid: u32, exit_code: Option<u32> },
    /// Local module path was empty, lacked a filename, or contained interior NULs.
    InvalidModulePath { path: String },
    /// Reading the local module file for pre-validation failed.
    ModuleReadFailed { path: String, reason: String },
    /// Local module file was not a valid PE32+ x64 image.
    InvalidModuleImage { path: String, reason: &'static str },
    /// Local module file SHA-256 did not match `expected_sha256`.
    ModuleHashMismatch {
        path: String,
        expected: [u8; 32],
        actual: [u8; 32],
    },
    /// Remote `LoadLibraryW` timed out without restoring execution (session marked tainted).
    ModuleLoadTimeout { path: String, timeout_ms: u32 },
    /// Module ready event was not signaled within `ready_timeout_ms` (session marked tainted).
    ReadyTimeout { module: String, timeout_ms: u32 },
    /// Waiting for module readiness was canceled via the cancel handle (session marked tainted).
    Canceled,
    /// Waiting during launch or attach session establishment was canceled via the cancel handle
    /// (session NOT tainted).
    EstablishCanceled,
    /// Reading the local target executable for dry-run validation failed.
    TargetReadFailed {
        path: String,
        reason: String,
        win32_error: Option<u32>,
    },
    /// Local target executable was not a valid PE32+ x64 image (e.g. 32-bit WOW64 or corrupt PE).
    InvalidTargetImage {
        path: String,
        reason: &'static str,
        unsupported_arch: bool,
    },
}

impl From<LaunchError> for LifecycleError {
    #[inline]
    fn from(err: LaunchError) -> Self {
        Self::Launch(err)
    }
}

impl From<ProcessError> for LifecycleError {
    #[inline]
    fn from(err: ProcessError) -> Self {
        Self::Process(err)
    }
}

impl From<SyncError> for LifecycleError {
    #[inline]
    fn from(err: SyncError) -> Self {
        Self::Sync(err)
    }
}

impl From<SessionError> for LifecycleError {
    #[inline]
    fn from(err: SessionError) -> Self {
        Self::Session(err)
    }
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPhase { expected, actual } => {
                write!(f, "invalid lifecycle phase: expected {expected}, got {actual:?}")
            }
            Self::InvalidTimeout(ms) => write!(f, "invalid unbounded timeout: {ms} ms"),
            Self::Launch(err) => write!(f, "launch error: {err}"),
            Self::Process(err) => write!(f, "process error: {err}"),
            Self::Sync(err) => write!(f, "sync error: {err}"),
            Self::Session(err) => write!(f, "session error: {err}"),
            Self::MonitorSpawnFailed { reason } => {
                write!(f, "failed to spawn exit monitor thread: {reason}")
            }
            Self::AttachTimeout { pid, timeout_ms } => match pid {
                Some(p) => write!(
                    f,
                    "timed out after {timeout_ms} ms waiting for pid={p} main image"
                ),
                None => write!(
                    f,
                    "timed out after {timeout_ms} ms waiting for target process to appear"
                ),
            },
            Self::TargetExitedEarly { pid, exit_code } => write!(
                f,
                "target process pid={pid} exited early before establishment (exit_code={exit_code:?})"
            ),
            Self::TargetExited { pid, exit_code } => {
                write!(f, "target process pid={pid} has exited (exit_code={exit_code:?})")
            }
            Self::TargetExitedDuringWait { pid, exit_code } => write!(
                f,
                "target process pid={pid} exited while waiting for module ready (exit_code={exit_code:?})"
            ),
            Self::InvalidModulePath { path } => write!(f, "invalid module path: {path:?}"),
            Self::ModuleReadFailed { path, reason } => {
                write!(f, "failed to read local module {path:?}: {reason}")
            }
            Self::InvalidModuleImage { path, reason } => {
                write!(f, "local module {path:?} failed PE32+ x64 validation: {reason}")
            }
            Self::ModuleHashMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "SHA-256 mismatch for {path:?}: expected {}, got {}",
                format_sha256_hex(expected),
                format_sha256_hex(actual)
            ),
            Self::ModuleLoadTimeout { path, timeout_ms } => write!(
                f,
                "module load for {path:?} timed out after {timeout_ms} ms (session tainted)"
            ),
            Self::ReadyTimeout { module, timeout_ms } => write!(
                f,
                "module {module:?} did not signal ready within {timeout_ms} ms (session tainted)"
            ),
            Self::Canceled => write!(f, "module ready wait canceled (session tainted)"),
            Self::EstablishCanceled => write!(f, "lifecycle establishment canceled"),
            Self::TargetReadFailed { path, reason, .. } => {
                write!(f, "failed to read target executable {path:?}: {reason}")
            }
            Self::InvalidTargetImage { path, reason, .. } => {
                write!(
                    f,
                    "target executable {path:?} failed PE32+ x64 validation: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for LifecycleError {}

/// Stable machine-readable error metadata emitted alongside human-readable lifecycle errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleErrorMeta {
    /// Stable lowercase `snake_case` error code identifier.
    pub code: &'static str,
    /// `true` when the error tainted the active session (or occurred on a tainted session).
    pub tainted: bool,
    /// Associated PIDs when applicable (e.g., ambiguous process name matches or active session PID).
    pub pids: Vec<u32>,
    /// Underlying Win32 error code when available.
    pub win32_error: Option<u32>,
}

impl LifecycleErrorMeta {
    /// Constructs minimal metadata carrying only `code`.
    #[inline]
    pub const fn new(code: &'static str) -> Self {
        Self {
            code,
            tainted: false,
            pids: Vec::new(),
            win32_error: None,
        }
    }

    /// Formats the stable machine-readable line:
    /// `err_code=<snake_case>[ tainted=true][ pids=<p1>,<p2>,...][ win32=<N>]`.
    pub fn format_line(&self) -> String {
        let mut out = format!("err_code={}", self.code);
        if self.tainted {
            out.push_str(" tainted=true");
        }
        if !self.pids.is_empty() {
            out.push_str(" pids=");
            for (idx, pid) in self.pids.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = fmt::write(&mut out, format_args!("{pid}"));
            }
        }
        if let Some(code) = self.win32_error {
            let _ = fmt::write(&mut out, format_args!(" win32={code}"));
        }
        out
    }
}

/// Maps a [`ProcessError`] into stable machine-readable [`LifecycleErrorMeta`].
pub fn process_error_meta(err: &ProcessError) -> LifecycleErrorMeta {
    match err {
        ProcessError::InvalidPid(_) => LifecycleErrorMeta::new("invalid_pid"),
        ProcessError::OpenFailed { win32_error, .. } => {
            let code = match *win32_error {
                ERROR_ACCESS_DENIED => "access_denied",
                ERROR_INVALID_PARAMETER => "process_not_found",
                _ => "open_process_failed",
            };
            LifecycleErrorMeta {
                code,
                win32_error: Some(*win32_error),
                ..LifecycleErrorMeta::new(code)
            }
        }
        ProcessError::QueryExitCodeFailed { win32_error }
        | ProcessError::QueryTimesFailed { win32_error }
        | ProcessError::QueryWow64Failed { win32_error } => LifecycleErrorMeta {
            code: "query_process_failed",
            win32_error: Some(*win32_error),
            ..LifecycleErrorMeta::new("query_process_failed")
        },
        ProcessError::SnapshotFailed { win32_error, .. } => {
            let code = if *win32_error == ERROR_ACCESS_DENIED {
                "access_denied"
            } else {
                "snapshot_failed"
            };
            LifecycleErrorMeta {
                code,
                win32_error: Some(*win32_error),
                ..LifecycleErrorMeta::new(code)
            }
        }
        ProcessError::SnapshotRetryExhausted { .. } => {
            LifecycleErrorMeta::new("snapshot_retry_exhausted")
        }
        ProcessError::ModuleEnumerationFailed { win32_error, .. } => LifecycleErrorMeta {
            code: "module_enumeration_failed",
            win32_error: Some(*win32_error),
            ..LifecycleErrorMeta::new("module_enumeration_failed")
        },
        ProcessError::ModuleLimitExceeded { .. } => {
            LifecycleErrorMeta::new("module_limit_exceeded")
        }
        ProcessError::ProcessEnumerationFailed { win32_error } => LifecycleErrorMeta {
            code: "process_enumeration_failed",
            win32_error: Some(*win32_error),
            ..LifecycleErrorMeta::new("process_enumeration_failed")
        },
        ProcessError::ProcessLimitExceeded { .. } => {
            LifecycleErrorMeta::new("process_limit_exceeded")
        }
        ProcessError::ProcessNotFoundByName { .. } => LifecycleErrorMeta::new("process_not_found"),
        ProcessError::AmbiguousProcessName { pids, .. } => LifecycleErrorMeta {
            code: "ambiguous_process_name",
            pids: pids.clone(),
            ..LifecycleErrorMeta::new("ambiguous_process_name")
        },
    }
}

/// Maps a [`SyncError`] into stable machine-readable [`LifecycleErrorMeta`].
pub fn sync_error_meta(err: &SyncError) -> LifecycleErrorMeta {
    match err {
        SyncError::InvalidHandle => LifecycleErrorMeta::new("invalid_handle"),
        SyncError::InvalidName { .. } => LifecycleErrorMeta::new("invalid_event_name"),
        SyncError::EmptyWaitSet | SyncError::TooManyWaitHandles { .. } => {
            LifecycleErrorMeta::new("sync_error")
        }
        SyncError::CreateEventFailed { win32_error, .. } => LifecycleErrorMeta {
            code: "create_event_failed",
            win32_error: Some(*win32_error),
            ..LifecycleErrorMeta::new("create_event_failed")
        },
        SyncError::SetEventFailed { win32_error } => LifecycleErrorMeta {
            code: "set_event_failed",
            win32_error: Some(*win32_error),
            ..LifecycleErrorMeta::new("set_event_failed")
        },
        SyncError::ResetEventFailed { win32_error } => LifecycleErrorMeta {
            code: "reset_event_failed",
            win32_error: Some(*win32_error),
            ..LifecycleErrorMeta::new("reset_event_failed")
        },
        SyncError::WaitFailed { win32_error } => LifecycleErrorMeta {
            code: "wait_failed",
            win32_error: Some(*win32_error),
            ..LifecycleErrorMeta::new("wait_failed")
        },
        SyncError::UnexpectedWaitStatus(_) => LifecycleErrorMeta::new("wait_failed"),
        SyncError::DuplicateHandleFailed { win32_error } => LifecycleErrorMeta {
            code: "duplicate_handle_failed",
            win32_error: Some(*win32_error),
            ..LifecycleErrorMeta::new("duplicate_handle_failed")
        },
        SyncError::QueryExitCodeFailed { win32_error } => LifecycleErrorMeta {
            code: "query_process_failed",
            win32_error: Some(*win32_error),
            ..LifecycleErrorMeta::new("query_process_failed")
        },
    }
}

fn launch_error_meta(err: &LaunchError) -> LifecycleErrorMeta {
    const ERROR_ELEVATION_REQUIRED: u32 = 740;
    match err {
        LaunchError::EmptyExecutablePath => LifecycleErrorMeta::new("invalid_executable_path"),
        LaunchError::InteriorNul { .. } => LifecycleErrorMeta::new("invalid_arguments"),
        LaunchError::InvalidHandle => LifecycleErrorMeta::new("invalid_handle"),
        LaunchError::CreateJobFailed { win32_error } => LifecycleErrorMeta {
            code: "create_job_failed",
            win32_error: Some(*win32_error),
            ..LifecycleErrorMeta::new("create_job_failed")
        },
        LaunchError::ConfigureJobFailed { win32_error } => LifecycleErrorMeta {
            code: "configure_job_failed",
            win32_error: Some(*win32_error),
            ..LifecycleErrorMeta::new("configure_job_failed")
        },
        LaunchError::CreateProcessFailed { win32_error, .. } => {
            let code = match *win32_error {
                ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => "target_not_found",
                ERROR_ACCESS_DENIED => "access_denied",
                ERROR_ELEVATION_REQUIRED => "elevation_required",
                _ => "create_process_failed",
            };
            LifecycleErrorMeta {
                code,
                win32_error: Some(*win32_error),
                ..LifecycleErrorMeta::new(code)
            }
        }
        LaunchError::QueryCreationTimeFailed { win32_error, .. } => LifecycleErrorMeta {
            code: "query_process_failed",
            win32_error: Some(*win32_error),
            ..LifecycleErrorMeta::new("query_process_failed")
        },
        LaunchError::AssignJobFailed { win32_error, .. } => LifecycleErrorMeta {
            code: "assign_job_failed",
            win32_error: Some(*win32_error),
            ..LifecycleErrorMeta::new("assign_job_failed")
        },
        LaunchError::ResumeThreadFailed { win32_error, .. } => LifecycleErrorMeta {
            code: "resume_thread_failed",
            win32_error: Some(*win32_error),
            ..LifecycleErrorMeta::new("resume_thread_failed")
        },
        LaunchError::TerminateProcessFailed { win32_error, .. }
        | LaunchError::TerminateJobFailed { win32_error } => LifecycleErrorMeta {
            code: "terminate_failed",
            win32_error: Some(*win32_error),
            ..LifecycleErrorMeta::new("terminate_failed")
        },
        LaunchError::HandleUnavailable { .. } => LifecycleErrorMeta::new("handle_unavailable"),
    }
}

fn remote_alloc_win32(err: &RemoteAllocError) -> Option<u32> {
    match err {
        RemoteAllocError::AllocFailed { win32_error, .. }
        | RemoteAllocError::ProtectFailed { win32_error, .. }
        | RemoteAllocError::QueryFailed { win32_error, .. }
        | RemoteAllocError::FreeFailed { win32_error, .. }
        | RemoteAllocError::ReadFailed { win32_error, .. }
        | RemoteAllocError::WriteFailed { win32_error, .. } => Some(*win32_error),
        RemoteAllocError::InvalidHandle
        | RemoteAllocError::InvalidSize(_)
        | RemoteAllocError::SubrangeOutOfBounds { .. }
        | RemoteAllocError::AlreadyFreed => None,
    }
}

fn thread_error_win32(err: &ThreadError) -> Option<u32> {
    match err {
        ThreadError::OpenFailed { win32_error, .. }
        | ThreadError::SuspendFailed { win32_error }
        | ThreadError::ResumeFailed { win32_error }
        | ThreadError::GetContextFailed { win32_error, .. }
        | ThreadError::SetContextFailed { win32_error, .. }
        | ThreadError::CreateRemoteThreadFailed { win32_error, .. }
        | ThreadError::WaitFailed { win32_error }
        | ThreadError::GetExitCodeFailed { win32_error } => Some(*win32_error),
        ThreadError::InvalidThreadId(_)
        | ThreadError::InvalidHandle
        | ThreadError::InvalidStartAddress
        | ThreadError::UnexpectedWaitStatus(_) => None,
    }
}

fn session_error_meta(err: &SessionError) -> LifecycleErrorMeta {
    match err {
        SessionError::NoActiveSession => LifecycleErrorMeta::new("no_active_session"),
        SessionError::SessionAlreadyActive { active_pid } => LifecycleErrorMeta {
            code: "session_already_active",
            pids: vec![*active_pid],
            ..LifecycleErrorMeta::new("session_already_active")
        },
        SessionError::SessionNotActive { .. } => LifecycleErrorMeta::new("session_not_active"),
        SessionError::Process(pe) => process_error_meta(pe),
        SessionError::ProcessNotAlive { .. } => LifecycleErrorMeta::new("target_exited"),
        SessionError::ProcessHandlePidMismatch { .. }
        | SessionError::ProcessIdentityMismatch { .. } => {
            LifecycleErrorMeta::new("process_identity_mismatch")
        }
        SessionError::UnsupportedArchitecture { .. } => {
            LifecycleErrorMeta::new("unsupported_architecture")
        }
        SessionError::Cr3Resolve(_) | SessionError::InvalidCr3 { .. } => {
            LifecycleErrorMeta::new("cr3_resolve_failed")
        }
        SessionError::MainModuleNotFound { .. } => LifecycleErrorMeta::new("main_module_not_found"),
        SessionError::InvalidMainModuleHeader { .. } | SessionError::InvalidPeImage { .. } => {
            LifecycleErrorMeta::new("invalid_pe_image")
        }
        SessionError::RemoteAlloc(ra) => LifecycleErrorMeta {
            code: "remote_alloc_failed",
            win32_error: remote_alloc_win32(ra),
            ..LifecycleErrorMeta::new("remote_alloc_failed")
        },
        SessionError::Thread(te) => {
            let win32 = thread_error_win32(te);
            let code = if win32 == Some(ERROR_ACCESS_DENIED) {
                "access_denied"
            } else {
                "thread_error"
            };
            LifecycleErrorMeta {
                code,
                win32_error: win32,
                ..LifecycleErrorMeta::new(code)
            }
        }
        SessionError::InvokeTimeout {
            context_restored, ..
        } => LifecycleErrorMeta {
            code: "invoke_timeout",
            tainted: !context_restored,
            ..LifecycleErrorMeta::new("invoke_timeout")
        },
        SessionError::InvokeAborted { .. } => LifecycleErrorMeta {
            code: "invoke_aborted",
            tainted: true,
            ..LifecycleErrorMeta::new("invoke_aborted")
        },
        SessionError::InvalidModulePath { .. } => LifecycleErrorMeta::new("invalid_module_path"),
        SessionError::ModuleLoadFailed { .. } => LifecycleErrorMeta::new("module_load_failed"),
        SessionError::ModuleNotFound { .. }
        | SessionError::LoadedModuleNotFound { .. }
        | SessionError::MappedModuleNotFound { .. } => {
            LifecycleErrorMeta::new("module_not_found")
        }
        SessionError::ModuleUnloadFailed { .. } => LifecycleErrorMeta::new("module_unload_failed"),
        SessionError::PeMap(_) => LifecycleErrorMeta::new("pe_map_error"),
        SessionError::BaseAddressMismatch { .. } => {
            LifecycleErrorMeta::new("base_address_mismatch")
        }
        SessionError::ImageInitFailed { .. } => LifecycleErrorMeta::new("image_init_failed"),
        SessionError::RegionOwnedByMappedModule { .. } => {
            LifecycleErrorMeta::new("region_owned_by_mapped_module")
        }
        SessionError::InvalidTimeout(_) => LifecycleErrorMeta::new("invalid_timeout"),
        _ => LifecycleErrorMeta::new("session_error"),
    }
}

impl LifecycleError {
    /// Returns stable machine-readable metadata (`err_code`, `tainted`, `pids`, `win32`) for this error.
    pub fn error_meta(&self) -> LifecycleErrorMeta {
        match self {
            Self::InvalidPhase { .. } => LifecycleErrorMeta::new("invalid_phase"),
            Self::InvalidTimeout(_) => LifecycleErrorMeta::new("invalid_timeout"),
            Self::Launch(err) => launch_error_meta(err),
            Self::Process(err) => process_error_meta(err),
            Self::Sync(err) => sync_error_meta(err),
            Self::Session(err) => session_error_meta(err),
            Self::MonitorSpawnFailed { .. } => LifecycleErrorMeta::new("monitor_spawn_failed"),
            Self::AttachTimeout { .. } => LifecycleErrorMeta::new("attach_timeout"),
            Self::TargetExitedEarly { .. } => LifecycleErrorMeta::new("target_exited_early"),
            Self::TargetExited { .. } => LifecycleErrorMeta::new("target_exited"),
            Self::TargetExitedDuringWait { .. } => {
                LifecycleErrorMeta::new("target_exited_during_wait")
            }
            Self::InvalidModulePath { .. } => LifecycleErrorMeta::new("invalid_module_path"),
            Self::ModuleReadFailed { reason, .. } => {
                let lower = reason.to_ascii_lowercase();
                let code = if lower.contains("not found")
                    || lower.contains("cannot find")
                    || lower.contains("os error 2")
                    || lower.contains("os error 3")
                {
                    "module_not_found"
                } else if lower.contains("access is denied")
                    || lower.contains("permission denied")
                    || lower.contains("os error 5")
                {
                    "access_denied"
                } else {
                    "module_read_failed"
                };
                LifecycleErrorMeta::new(code)
            }
            Self::InvalidModuleImage { reason, .. } => {
                let code = if reason.contains("WOW64") || reason.contains("not x64") {
                    "unsupported_architecture"
                } else {
                    "invalid_pe_image"
                };
                LifecycleErrorMeta::new(code)
            }
            Self::ModuleHashMismatch { .. } => LifecycleErrorMeta::new("sha256_mismatch"),
            Self::ModuleLoadTimeout { .. } => LifecycleErrorMeta {
                code: "module_load_timeout",
                tainted: true,
                ..LifecycleErrorMeta::new("module_load_timeout")
            },
            Self::ReadyTimeout { .. } => LifecycleErrorMeta {
                code: "ready_timeout",
                tainted: true,
                ..LifecycleErrorMeta::new("ready_timeout")
            },
            Self::Canceled => LifecycleErrorMeta {
                code: "canceled",
                tainted: true,
                ..LifecycleErrorMeta::new("canceled")
            },
            Self::EstablishCanceled => LifecycleErrorMeta::new("canceled"),
            Self::TargetReadFailed {
                reason,
                win32_error,
                ..
            } => {
                let lower = reason.to_ascii_lowercase();
                let code = match *win32_error {
                    Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => "target_not_found",
                    Some(ERROR_ACCESS_DENIED) => "access_denied",
                    _ if lower.contains("not found") || lower.contains("cannot find") => {
                        "target_not_found"
                    }
                    _ if lower.contains("access is denied")
                        || lower.contains("permission denied") =>
                    {
                        "access_denied"
                    }
                    _ => "target_read_failed",
                };
                LifecycleErrorMeta {
                    code,
                    win32_error: *win32_error,
                    ..LifecycleErrorMeta::new(code)
                }
            }
            Self::InvalidTargetImage {
                unsupported_arch, ..
            } => LifecycleErrorMeta::new(if *unsupported_arch {
                "unsupported_architecture"
            } else {
                "invalid_pe_image"
            }),
        }
    }
}

// ============================================================================
// Injectable LifecycleBackend trait
// ============================================================================

/// Injectable thread-safe OS backend for [`LifecycleController`] combining [`LaunchBackend`],
/// [`SyncBackend`], local file reading (for module pre-validation), and bounded polling delays.
pub trait LifecycleBackend: LaunchBackend + SyncBackend + Send + Sync {
    /// Reads the raw bytes of a local file for pre-load PE32+ x64 / SHA-256 validation.
    fn read_local_file(&self, path: &Path) -> Result<Vec<u8>, std::io::Error>;

    /// Reads up to `max_bytes` from a local file together with its full byte length for read-only
    /// PE header validation without loading large executables completely into memory.
    fn read_local_file_prefix(
        &self,
        path: &Path,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, u64), std::io::Error> {
        let mut bytes = self.read_local_file(path)?;
        let total = bytes.len() as u64;
        if bytes.len() > max_bytes {
            bytes.truncate(max_bytes);
        }
        Ok((bytes, total))
    }

    /// Sleeps for up to `ms` milliseconds while polling for target process appearance.
    fn sleep_ms(&self, ms: u32);
}

/// Zero-overhead native Windows implementation of [`LifecycleBackend`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NativeLifecycleBackend;

#[cfg(any(not(test), not(miri)))]
impl LaunchBackend for NativeLifecycleBackend {
    #[inline]
    fn create_process(
        &self,
        application_name: Option<&str>,
        command_line: &str,
        working_dir: Option<&str>,
        creation_flags: u32,
    ) -> Result<crate::nt::launch::CreatedProcessInfo, u32> {
        NativeLaunchBackend.create_process(
            application_name,
            command_line,
            working_dir,
            creation_flags,
        )
    }

    #[inline]
    fn create_job_object(&self) -> Result<HANDLE, u32> {
        NativeLaunchBackend.create_job_object()
    }

    #[inline]
    unsafe fn set_job_kill_on_close(&self, job: HANDLE) -> Result<(), u32> {
        // SAFETY: Forwarded to `NativeLaunchBackend`.
        unsafe { NativeLaunchBackend.set_job_kill_on_close(job) }
    }

    #[inline]
    unsafe fn assign_process_to_job(&self, job: HANDLE, process: HANDLE) -> Result<(), u32> {
        // SAFETY: Forwarded to `NativeLaunchBackend`.
        unsafe { NativeLaunchBackend.assign_process_to_job(job, process) }
    }

    #[inline]
    unsafe fn get_process_creation_time(&self, process: HANDLE) -> Result<u64, u32> {
        // SAFETY: Forwarded to `NativeLaunchBackend`.
        unsafe { NativeLaunchBackend.get_process_creation_time(process) }
    }

    #[inline]
    unsafe fn resume_thread(&self, thread: HANDLE) -> Result<u32, u32> {
        // SAFETY: Forwarded to `NativeLaunchBackend`.
        unsafe { NativeLaunchBackend.resume_thread(thread) }
    }

    #[inline]
    unsafe fn terminate_process(&self, process: HANDLE, exit_code: u32) -> Result<(), u32> {
        // SAFETY: Forwarded to `NativeLaunchBackend`.
        unsafe { NativeLaunchBackend.terminate_process(process, exit_code) }
    }

    #[inline]
    unsafe fn terminate_job_object(&self, job: HANDLE, exit_code: u32) -> Result<(), u32> {
        // SAFETY: Forwarded to `NativeLaunchBackend`.
        unsafe { NativeLaunchBackend.terminate_job_object(job, exit_code) }
    }

    #[inline]
    unsafe fn close_handle(&self, handle: HANDLE) -> windows_sys::core::BOOL {
        // SAFETY: Forwarded to `NativeLaunchBackend`.
        unsafe { LaunchBackend::close_handle(&NativeLaunchBackend, handle) }
    }
}

#[cfg(any(not(test), not(miri)))]
impl SyncBackend for NativeLifecycleBackend {
    #[inline]
    fn create_event(
        &self,
        manual_reset: bool,
        initial_state: bool,
        name: Option<&str>,
    ) -> Result<(HANDLE, bool), u32> {
        NativeSyncBackend.create_event(manual_reset, initial_state, name)
    }

    #[inline]
    unsafe fn set_event(&self, handle: HANDLE) -> Result<(), u32> {
        // SAFETY: Forwarded to `NativeSyncBackend`.
        unsafe { NativeSyncBackend.set_event(handle) }
    }

    #[inline]
    unsafe fn reset_event(&self, handle: HANDLE) -> Result<(), u32> {
        // SAFETY: Forwarded to `NativeSyncBackend`.
        unsafe { NativeSyncBackend.reset_event(handle) }
    }

    #[inline]
    unsafe fn wait_for_single_object(&self, handle: HANDLE, timeout_ms: u32) -> Result<u32, u32> {
        // SAFETY: Forwarded to `NativeSyncBackend`.
        unsafe { NativeSyncBackend.wait_for_single_object(handle, timeout_ms) }
    }

    #[inline]
    unsafe fn wait_for_multiple_objects(
        &self,
        handles: &[HANDLE],
        wait_all: bool,
        timeout_ms: u32,
    ) -> Result<u32, u32> {
        // SAFETY: Forwarded to `NativeSyncBackend`.
        unsafe { NativeSyncBackend.wait_for_multiple_objects(handles, wait_all, timeout_ms) }
    }

    #[inline]
    unsafe fn duplicate_handle(
        &self,
        source_handle: HANDLE,
        desired_access: u32,
        inherit_handle: bool,
        options: u32,
    ) -> Result<HANDLE, u32> {
        // SAFETY: Forwarded to `NativeSyncBackend`.
        unsafe {
            NativeSyncBackend.duplicate_handle(source_handle, desired_access, inherit_handle, options)
        }
    }

    #[inline]
    unsafe fn get_exit_code_process(&self, handle: HANDLE) -> Result<u32, u32> {
        // SAFETY: Forwarded to `NativeSyncBackend`.
        unsafe { NativeSyncBackend.get_exit_code_process(handle) }
    }

    #[inline]
    unsafe fn close_handle(&self, handle: HANDLE) -> windows_sys::core::BOOL {
        // SAFETY: Forwarded to `NativeSyncBackend`.
        unsafe { SyncBackend::close_handle(&NativeSyncBackend, handle) }
    }
}

#[cfg(any(not(test), not(miri)))]
impl LifecycleBackend for NativeLifecycleBackend {
    #[inline]
    fn read_local_file(&self, path: &Path) -> Result<Vec<u8>, std::io::Error> {
        std::fs::read(path)
    }

    fn read_local_file_prefix(
        &self,
        path: &Path,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, u64), std::io::Error> {
        use std::io::Read as _;
        let file = std::fs::File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "target path is not a regular file",
            ));
        }
        let total = meta.len();
        let cap = usize::try_from(total).unwrap_or(max_bytes).min(max_bytes);
        let mut buf = Vec::with_capacity(cap);
        file.take(max_bytes as u64).read_to_end(&mut buf)?;
        Ok((buf, total))
    }

    #[inline]
    fn sleep_ms(&self, ms: u32) {
        if ms > 0 {
            thread::sleep(std::time::Duration::from_millis(u64::from(ms)));
        }
    }
}

// ============================================================================
// Shared monitor state, cancel handle, and exit monitor thread
// ============================================================================

struct SharedLifecycleState {
    phase: LifecyclePhase,
    events: VecDeque<LifecycleEvent>,
    target_exit: Option<(u32, Option<u32>)>,
    exit_event_published: bool,
}

impl SharedLifecycleState {
    fn new() -> Self {
        Self {
            phase: LifecyclePhase::Idle,
            events: VecDeque::new(),
            target_exit: None,
            exit_event_published: false,
        }
    }

    fn transition(&mut self, to: LifecyclePhase) {
        let from = self.phase;
        if from != to {
            self.phase = to;
            self.events
                .push_back(LifecycleEvent::PhaseChanged { from, to });
        }
    }

    fn record_target_exit(&mut self, pid: u32, exit_code: Option<u32>) {
        if self.target_exit.is_none() || exit_code.is_some() {
            self.target_exit = Some((pid, exit_code));
        }
        if !matches!(
            self.phase,
            LifecyclePhase::TearingDown | LifecyclePhase::Closed | LifecyclePhase::TargetExited
        ) {
            self.transition(LifecyclePhase::TargetExited);
        }
        if !self.exit_event_published {
            self.exit_event_published = true;
            self.events
                .push_back(LifecycleEvent::TargetExited { pid, exit_code });
        }
    }
}

/// Thread-safe handle allowing another thread to cancel an in-flight
/// [`LifecycleController::load_and_await_ready`] wait without busy polling.
#[derive(Clone)]
pub struct LifecycleCancelHandle {
    cancel_event: Arc<OwnedEvent>,
}

impl fmt::Debug for LifecycleCancelHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LifecycleCancelHandle").finish_non_exhaustive()
    }
}

impl LifecycleCancelHandle {
    /// Signals the controller's cancel event, waking any in-flight wait immediately.
    pub fn cancel(&self) -> Result<(), SyncError> {
        self.cancel_event.signal()
    }
}

/// Outcome returned by [`SharedLifecycleCancel::cancel_or_arm`].
#[derive(Debug, Clone)]
pub enum CancelTrigger {
    /// An already-installed cancel event was signaled immediately.
    Signaled,
    /// No cancel event existed yet; armed so the next installed event is signaled immediately.
    /// The inner [`AtomicBool`] transitions to `true` when consumed by the controller.
    Armed(Arc<AtomicBool>),
}

#[derive(Default)]
struct SharedCancelSlotInner {
    handle: Option<LifecycleCancelHandle>,
    pending_consumed: Option<Arc<AtomicBool>>,
}

/// Thread-safe (`Clone + Send + Sync`) cancel coordinator shared between a
/// [`LifecycleController`] and an out-of-band reader thread (such as `--bridge` stdin).
#[derive(Clone, Default)]
pub struct SharedLifecycleCancel {
    inner: Arc<Mutex<SharedCancelSlotInner>>,
}

impl fmt::Debug for SharedLifecycleCancel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedLifecycleCancel").finish_non_exhaustive()
    }
}

impl SharedLifecycleCancel {
    /// Creates an empty cancel coordinator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cloned [`LifecycleCancelHandle`] if a cancel event is currently installed.
    pub fn get(&self) -> Option<LifecycleCancelHandle> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .handle
            .clone()
    }

    fn install(&self, handle: LifecycleCancelHandle) -> Result<(), SyncError> {
        let should_signal = {
            let mut slot = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            slot.handle = Some(handle.clone());
            if let Some(consumed) = slot.pending_consumed.take() {
                consumed.store(true, Ordering::Release);
                true
            } else {
                false
            }
        };
        if should_signal {
            handle.cancel()?;
        }
        Ok(())
    }

    fn clear(&self) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .handle = None;
    }

    /// Clears any unconsumed armed cancel request (for example after an in-flight command
    /// finishes or fails before creating a cancel event).
    pub fn clear_pending(&self) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending_consumed = None;
    }

    /// Signals the currently installed cancel handle if present, returning `Ok(true)` if signaled
    /// or `Ok(false)` if no lifecycle cancel handle is installed.
    pub fn cancel_active(&self) -> Result<bool, SyncError> {
        match self.get() {
            Some(handle) => {
                handle.cancel()?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Signals an active cancel handle immediately, or arms a pending cancel token so a
    /// concurrently starting `launch_and_establish`/`attach_and_establish` cancels immediately
    /// upon creating its cancel event.
    pub fn cancel_or_arm(&self) -> Result<CancelTrigger, SyncError> {
        let active = {
            let mut slot = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(handle) = slot.handle.clone() {
                Some(handle)
            } else {
                let consumed = Arc::new(AtomicBool::new(false));
                slot.pending_consumed = Some(Arc::clone(&consumed));
                return Ok(CancelTrigger::Armed(consumed));
            }
        };
        if let Some(handle) = active {
            handle.cancel()?;
        }
        Ok(CancelTrigger::Signaled)
    }
}

/// Owned background thread monitoring target process termination via `WaitForMultipleObjects`
/// on `[dup_proc_handle, stop_event]` with zero busy polling.
struct ExitMonitor {
    stop_event: Arc<OwnedEvent>,
    join_handle: Option<JoinHandle<()>>,
}

impl fmt::Debug for ExitMonitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExitMonitor")
            .field("running", &self.join_handle.is_some())
            .finish()
    }
}

impl ExitMonitor {
    fn spawn(
        pid: u32,
        dup_proc_handle: OwnedSyncHandle,
        stop_event: Arc<OwnedEvent>,
        shared: Arc<Mutex<SharedLifecycleState>>,
    ) -> Result<Self, LifecycleError> {
        let stop_for_thread = Arc::clone(&stop_event);
        let join_handle = thread::Builder::new()
            .name(format!("palepale-exit-mon-{pid}"))
            .spawn(move || {
                // Single blocking multi-object wait (`INFINITE`): ZERO busy polling!
                let outcome = dup_proc_handle.wait_with_event(&stop_for_thread, INFINITE);
                if let Ok(WaitOutcome::Signaled(0)) = outcome {
                    let exit_code = dup_proc_handle.exit_code().ok().flatten();
                    let mut st = shared.lock().unwrap_or_else(PoisonError::into_inner);
                    st.record_target_exit(pid, exit_code);
                }
                // `dup_proc_handle` drops here on the monitor thread, closing the duplicated handle.
            })
            .map_err(|err| LifecycleError::MonitorSpawnFailed {
                reason: err.to_string(),
            })?;

        Ok(Self {
            stop_event,
            join_handle: Some(join_handle),
        })
    }

    fn stop_and_join(&mut self) -> bool {
        let Some(jh) = self.join_handle.take() else {
            return false;
        };
        let _ = self.stop_event.signal();
        let _ = jh.join();
        true
    }
}

impl Drop for ExitMonitor {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

// ============================================================================
// Pure helpers
// ============================================================================

fn validate_local_module_path(path: &str) -> Result<String, LifecycleError> {
    if path.is_empty() || path.contains('\0') {
        return Err(LifecycleError::InvalidModulePath {
            path: path.to_owned(),
        });
    }
    let name = path.rsplit(['\\', '/']).next().unwrap_or("");
    if name.is_empty() {
        return Err(LifecycleError::InvalidModulePath {
            path: path.to_owned(),
        });
    }
    Ok(name.to_owned())
}

const DRY_RUN_EXE_HEADER_MAX_BYTES: usize = 256 * 1024;

/// Inspects raw PE header bytes to distinguish valid PE32+ x64 images from 32-bit PE32
/// (x86/WOW64), other non-x64 architectures (e.g. ARM64), and invalid/corrupt PE headers.
///
/// Returns `Err((reason, unsupported_arch))` on failure.
fn inspect_pe64_bytes(bytes: &[u8]) -> Result<(), (&'static str, bool)> {
    const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;
    const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
    const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010B;

    if bytes.is_empty() {
        return Err(("file is empty", false));
    }

    if bytes.len() >= 0x40 && bytes[0] == b'M' && bytes[1] == b'Z' {
        let lfanew_i32 = i32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]);
        if let Ok(lfanew) = usize::try_from(lfanew_i32)
            && lfanew >= 0x40
            && lfanew.checked_add(24).is_some_and(|end| end <= bytes.len())
            && &bytes[lfanew..lfanew + 4] == b"PE\0\0"
        {
            let machine = u16::from_le_bytes([bytes[lfanew + 4], bytes[lfanew + 5]]);
            let opt_magic = lfanew
                .checked_add(26)
                .filter(|&end| end <= bytes.len())
                .map(|_| u16::from_le_bytes([bytes[lfanew + 24], bytes[lfanew + 25]]));
            if machine == IMAGE_FILE_MACHINE_I386 || opt_magic == Some(IMAGE_NT_OPTIONAL_HDR32_MAGIC)
            {
                return Err(("image is 32-bit PE32 (x86/WOW64), expected PE32+ x64", true));
            }
            if machine != IMAGE_FILE_MACHINE_AMD64 {
                return Err(("image machine is not x64 (AMD64)", true));
            }
        }
    }

    let Some(img) = pe::ImageRef::from_bytes(bytes) else {
        return Err(("invalid DOS/PE32+ headers", false));
    };
    if !img.is_x64() {
        return Err(("image machine is not x64 (AMD64)", true));
    }
    if img.size_of_image() == 0 {
        return Err(("OptionalHeader64::SizeOfImage is zero", false));
    }
    Ok(())
}

fn validate_local_pe64(path: &str, bytes: &[u8]) -> Result<(), LifecycleError> {
    inspect_pe64_bytes(bytes).map_err(|(reason, _)| LifecycleError::InvalidModuleImage {
        path: path.to_owned(),
        reason,
    })
}

// ============================================================================
// LifecycleController
// ============================================================================

/// High-level target lifecycle orchestrator built above [`SessionManager`].
///
/// Field declaration order is load-bearing as defense-in-depth alongside [`Drop`]:
/// 1. `monitor` stops and joins the exit monitor thread first.
/// 2. `sessions` closes the active [`TargetSession`] second.
/// 3. `stop_events`, `ready_events`, `cancel_event` close local Win32 events third.
/// 4. `terminate_handle` closes any duplicated terminate handle fourth.
/// 5. `launched` closes primary thread -> process -> kill-on-close job last.
pub struct LifecycleController {
    monitor: Option<ExitMonitor>,
    sessions: SessionManager,
    stop_events: Vec<OwnedEvent>,
    ready_events: Vec<OwnedEvent>,
    cancel_event: Option<Arc<OwnedEvent>>,
    shared_cancel: SharedLifecycleCancel,
    terminate_handle: Option<OwnedSyncHandle>,
    launched: Option<LaunchedProcess>,
    launched_by_controller: bool,
    policy: LifecyclePolicy,
    pid: Option<u32>,
    primary_tid: Option<u32>,
    creation_time: Option<u64>,
    taint_reason: Option<String>,
    shared: Arc<Mutex<SharedLifecycleState>>,
    backend: Arc<dyn LifecycleBackend>,
}

impl fmt::Debug for LifecycleController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LifecycleController")
            .field("phase", &self.phase())
            .field("launched_by_controller", &self.launched_by_controller)
            .field("pid", &self.pid)
            .field("primary_tid", &self.primary_tid)
            .field("creation_time", &self.creation_time)
            .field("tainted", &self.is_tainted())
            .field("monitor_active", &self.monitor.is_some())
            .field("session_open", &self.sessions.is_open())
            .finish()
    }
}

#[cfg(not(test))]
impl Default for LifecycleController {
    fn default() -> Self {
        Self::new()
    }
}

impl LifecycleController {
    /// Creates a new [`LifecycleController`] in [`LifecyclePhase::Idle`] backed by
    /// [`NativeLifecycleBackend`] (or the active thread-local test backend in `#[cfg(test)]`).
    #[must_use]
    pub fn new() -> Self {
        #[cfg(not(test))]
        let backend: Arc<dyn LifecycleBackend> = Arc::new(NativeLifecycleBackend);
        #[cfg(test)]
        let backend: Arc<dyn LifecycleBackend> = test_backend::active_backend();
        Self::with_backend(backend)
    }

    /// Creates a new [`LifecycleController`] in [`LifecyclePhase::Idle`] using an explicit
    /// [`LifecycleBackend`].
    #[must_use]
    pub fn with_backend(backend: Arc<dyn LifecycleBackend>) -> Self {
        Self {
            monitor: None,
            sessions: SessionManager::new(),
            stop_events: Vec::new(),
            ready_events: Vec::new(),
            cancel_event: None,
            shared_cancel: SharedLifecycleCancel::new(),
            terminate_handle: None,
            launched: None,
            launched_by_controller: false,
            policy: LifecyclePolicy::detach_on_close(),
            pid: None,
            primary_tid: None,
            creation_time: None,
            taint_reason: None,
            shared: Arc::new(Mutex::new(SharedLifecycleState::new())),
            backend,
        }
    }

    // ------------------------------------------------------------------------
    // Introspection & event polling
    // ------------------------------------------------------------------------

    /// Returns the controller's current [`LifecyclePhase`] (including asynchronous transitions
    /// published by the exit monitor thread).
    #[inline]
    pub fn phase(&self) -> LifecyclePhase {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .phase
    }

    /// Drains and returns all queued [`LifecycleEvent`]s in FIFO order.
    pub fn poll_events(&self) -> Vec<LifecycleEvent> {
        let mut st = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        st.events.drain(..).collect()
    }

    /// Returns a cloneable [`LifecycleSnapshot`] of the controller's current state.
    pub fn snapshot(&self) -> LifecycleSnapshot {
        let (phase, exit_code) = {
            let st = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
            (st.phase, st.target_exit.and_then(|(_, code)| code))
        };
        LifecycleSnapshot {
            phase,
            launched_by_controller: self.launched_by_controller,
            pid: self.pid,
            primary_tid: self.primary_tid,
            creation_time: self.creation_time,
            session: self.sessions.status(),
            tainted: self.is_tainted(),
            taint_reason: self.taint_reason().map(str::to_owned),
            exit_code,
            ready_events: self
                .ready_events
                .iter()
                .filter_map(|e| e.name().map(str::to_owned))
                .collect(),
            stop_events: self
                .stop_events
                .iter()
                .filter_map(|e| e.name().map(str::to_owned))
                .collect(),
        }
    }

    /// Returns a shared reference to the currently active [`TargetSession`], if any.
    #[inline]
    pub fn session(&self) -> Option<&TargetSession> {
        self.sessions.active()
    }

    /// Returns a mutable reference to the currently active [`TargetSession`], if any.
    #[inline]
    pub fn session_mut(&mut self) -> Option<&mut TargetSession> {
        self.sessions.active_mut()
    }

    /// Returns the controller's active [`LifecyclePolicy`].
    #[inline]
    pub const fn policy(&self) -> LifecyclePolicy {
        self.policy
    }

    /// Returns `true` if this controller currently owns a launched process assigned to a
    /// kill-on-close Win32 job object.
    #[inline]
    pub fn has_kill_on_close_job(&self) -> bool {
        self.launched
            .as_ref()
            .is_some_and(|launched| launched.job_handle().is_some())
    }

    /// Resets a [`LifecyclePhase::Closed`] controller back to [`LifecyclePhase::Idle`] so a
    /// long-lived owner (such as the CLI REPL/bridge [`AppState`]) can start a fresh launch or
    /// attach cycle using the same backend.
    ///
    /// Returns `true` if the controller was `Closed` and reset to `Idle`, or `false` if it was
    /// in any other phase (leaving active, idle, exited, or faulted state untouched).
    pub fn reset_if_closed(&mut self) -> bool {
        if self.phase() != LifecyclePhase::Closed {
            return false;
        }
        debug_assert!(self.monitor.is_none());
        debug_assert!(!self.sessions.is_open());
        debug_assert!(self.stop_events.is_empty());
        debug_assert!(self.ready_events.is_empty());
        debug_assert!(self.cancel_event.is_none());
        debug_assert!(self.terminate_handle.is_none());
        debug_assert!(self.launched.is_none());

        self.launched_by_controller = false;
        self.policy = LifecyclePolicy::detach_on_close();
        self.pid = None;
        self.primary_tid = None;
        self.creation_time = None;
        self.taint_reason = None;
        {
            let mut st = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
            *st = SharedLifecycleState::new();
        }
        true
    }

    /// Returns a cloneable, thread-safe cancel handle once a launch, attach, or session has
    /// created its cancel event.
    pub fn cancel_handle(&self) -> Option<LifecycleCancelHandle> {
        self.cancel_event
            .as_ref()
            .map(|ev| LifecycleCancelHandle {
                cancel_event: Arc::clone(ev),
            })
    }

    /// Returns the persistent thread-safe [`SharedLifecycleCancel`] coordinator bound to this
    /// controller so another thread (such as a `--bridge` stdin reader) can signal cancellation
    /// while `launch_and_establish`, `attach_and_establish`, or `load_and_await_ready` blocks.
    #[inline]
    pub fn shared_cancel(&self) -> SharedLifecycleCancel {
        self.shared_cancel.clone()
    }

    /// Signals the controller's cancel event (if established), waking any in-flight ready wait.
    pub fn cancel(&self) -> Result<(), SyncError> {
        if let Some(ref ev) = self.cancel_event {
            ev.signal()?;
        }
        Ok(())
    }

    /// Returns `true` if the controller or its underlying session is marked tainted.
    #[inline]
    pub fn is_tainted(&self) -> bool {
        self.taint_reason.is_some() || self.sessions.is_tainted()
    }

    /// Returns the root-cause taint reason, if tainted.
    #[inline]
    pub fn taint_reason(&self) -> Option<&str> {
        self.taint_reason
            .as_deref()
            .or_else(|| self.sessions.taint_reason())
    }

    /// Marks both the controller and underlying session as tainted so teardown skips remote
    /// module unloads and remote memory frees.
    pub fn mark_tainted(&mut self, reason: impl Into<String>) {
        let reason_str = reason.into();
        let newly_tainted = self.taint_reason.is_none();
        if newly_tainted {
            self.taint_reason = Some(reason_str.clone());
        }
        let _ = self.sessions.mark_tainted(reason_str.clone());
        if newly_tainted {
            self.push_event(LifecycleEvent::Tainted { reason: reason_str });
        }
    }

    /// Synchronously polls session liveness/identity, flipping phase to
    /// [`LifecyclePhase::TargetExited`] and emitting [`LifecycleEvent::TargetExited`] on exit.
    pub fn poll_liveness(&mut self) -> Result<SessionLiveness, LifecycleError> {
        let liveness = self.sessions.poll_liveness()?;
        match liveness {
            SessionLiveness::Alive => {}
            SessionLiveness::Exited { exit_code } => {
                if let Some(pid) = self.pid {
                    self.record_target_exit(pid, Some(exit_code));
                }
            }
            SessionLiveness::IdentityMismatch { .. } => {
                if let Some(pid) = self.pid {
                    self.record_target_exit(pid, None);
                }
            }
        }
        Ok(liveness)
    }

    /// Refreshes the active session's CR3 via `TargetSession::refresh_cr3`.
    pub fn refresh_cr3(&mut self, kernel: &KernelState) -> Result<u64, LifecycleError> {
        Ok(self.sessions.refresh_cr3(kernel)?)
    }

    // ------------------------------------------------------------------------
    // Internal state helpers
    // ------------------------------------------------------------------------

    fn transition(&self, to: LifecyclePhase) {
        let mut st = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        st.transition(to);
    }

    fn push_event(&self, event: LifecycleEvent) {
        let mut st = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        st.events.push_back(event);
    }

    fn record_target_exit(&self, pid: u32, exit_code: Option<u32>) {
        let mut st = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        st.record_target_exit(pid, exit_code);
    }

    fn fault(&self, reason: impl Into<String>) {
        let reason = reason.into();
        let mut st = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        st.transition(LifecyclePhase::Faulted);
        st.events.push_back(LifecycleEvent::Faulted { reason });
    }

    fn sync_backend_arc(&self) -> Arc<dyn SyncBackend> {
        struct SyncAdapter(Arc<dyn LifecycleBackend>);
        impl SyncBackend for SyncAdapter {
            fn create_event(
                &self,
                manual_reset: bool,
                initial_state: bool,
                name: Option<&str>,
            ) -> Result<(HANDLE, bool), u32> {
                self.0.create_event(manual_reset, initial_state, name)
            }
            unsafe fn set_event(&self, handle: HANDLE) -> Result<(), u32> {
                // SAFETY: Forwarded to `LifecycleBackend`.
                unsafe { self.0.set_event(handle) }
            }
            unsafe fn reset_event(&self, handle: HANDLE) -> Result<(), u32> {
                // SAFETY: Forwarded to `LifecycleBackend`.
                unsafe { self.0.reset_event(handle) }
            }
            unsafe fn wait_for_single_object(
                &self,
                handle: HANDLE,
                timeout_ms: u32,
            ) -> Result<u32, u32> {
                // SAFETY: Forwarded to `LifecycleBackend`.
                unsafe { self.0.wait_for_single_object(handle, timeout_ms) }
            }
            unsafe fn wait_for_multiple_objects(
                &self,
                handles: &[HANDLE],
                wait_all: bool,
                timeout_ms: u32,
            ) -> Result<u32, u32> {
                // SAFETY: Forwarded to `LifecycleBackend`.
                unsafe { self.0.wait_for_multiple_objects(handles, wait_all, timeout_ms) }
            }
            unsafe fn duplicate_handle(
                &self,
                source_handle: HANDLE,
                desired_access: u32,
                inherit_handle: bool,
                options: u32,
            ) -> Result<HANDLE, u32> {
                // SAFETY: Forwarded to `LifecycleBackend`.
                unsafe {
                    self.0
                        .duplicate_handle(source_handle, desired_access, inherit_handle, options)
                }
            }
            unsafe fn get_exit_code_process(&self, handle: HANDLE) -> Result<u32, u32> {
                // SAFETY: Forwarded to `LifecycleBackend`.
                unsafe { self.0.get_exit_code_process(handle) }
            }
            unsafe fn close_handle(&self, handle: HANDLE) -> windows_sys::core::BOOL {
                // SAFETY: Forwarded to `LifecycleBackend`.
                unsafe { SyncBackend::close_handle(self.0.as_ref(), handle) }
            }
        }
        Arc::new(SyncAdapter(Arc::clone(&self.backend)))
    }

    fn launch_backend_arc(&self) -> Arc<dyn LaunchBackend> {
        struct LaunchAdapter(Arc<dyn LifecycleBackend>);
        impl LaunchBackend for LaunchAdapter {
            fn create_process(
                &self,
                application_name: Option<&str>,
                command_line: &str,
                working_dir: Option<&str>,
                creation_flags: u32,
            ) -> Result<crate::nt::launch::CreatedProcessInfo, u32> {
                self.0.create_process(
                    application_name,
                    command_line,
                    working_dir,
                    creation_flags,
                )
            }
            fn create_job_object(&self) -> Result<HANDLE, u32> {
                self.0.create_job_object()
            }
            unsafe fn set_job_kill_on_close(&self, job: HANDLE) -> Result<(), u32> {
                // SAFETY: Forwarded to `LifecycleBackend`.
                unsafe { self.0.set_job_kill_on_close(job) }
            }
            unsafe fn assign_process_to_job(
                &self,
                job: HANDLE,
                process: HANDLE,
            ) -> Result<(), u32> {
                // SAFETY: Forwarded to `LifecycleBackend`.
                unsafe { self.0.assign_process_to_job(job, process) }
            }
            unsafe fn get_process_creation_time(&self, process: HANDLE) -> Result<u64, u32> {
                // SAFETY: Forwarded to `LifecycleBackend`.
                unsafe { self.0.get_process_creation_time(process) }
            }
            unsafe fn resume_thread(&self, thread: HANDLE) -> Result<u32, u32> {
                // SAFETY: Forwarded to `LifecycleBackend`.
                unsafe { self.0.resume_thread(thread) }
            }
            unsafe fn terminate_process(&self, process: HANDLE, exit_code: u32) -> Result<(), u32> {
                // SAFETY: Forwarded to `LifecycleBackend`.
                unsafe { self.0.terminate_process(process, exit_code) }
            }
            unsafe fn terminate_job_object(&self, job: HANDLE, exit_code: u32) -> Result<(), u32> {
                // SAFETY: Forwarded to `LifecycleBackend`.
                unsafe { self.0.terminate_job_object(job, exit_code) }
            }
            unsafe fn close_handle(&self, handle: HANDLE) -> windows_sys::core::BOOL {
                // SAFETY: Forwarded to `LifecycleBackend`.
                unsafe { LaunchBackend::close_handle(self.0.as_ref(), handle) }
            }
        }
        Arc::new(LaunchAdapter(Arc::clone(&self.backend)))
    }

    fn cleanup_failed_launch(&mut self, mut launched: Option<LaunchedProcess>) {
        if self.launched_by_controller && self.policy.terminate_on_close {
            if let Some(ref mut l) = launched {
                if l.job_handle().is_some() {
                    let _ = l.terminate(self.policy.terminate_exit_code);
                    l.close_job();
                } else if let Some(ref term_h) = self.terminate_handle {
                    // SAFETY: `term_h` is an owned duplicated handle with `PROCESS_TERMINATE`.
                    unsafe {
                        let _ = terminate_process_handle_with(
                            self.backend.as_ref(),
                            term_h.as_raw(),
                            self.policy.terminate_exit_code,
                        );
                    }
                } else {
                    let _ = l.terminate(self.policy.terminate_exit_code);
                }
            } else if let Some(ref term_h) = self.terminate_handle {
                // SAFETY: `term_h` is an owned duplicated handle with `PROCESS_TERMINATE`.
                unsafe {
                    let _ = terminate_process_handle_with(
                        self.backend.as_ref(),
                        term_h.as_raw(),
                        self.policy.terminate_exit_code,
                    );
                }
            }
        }
        let _ = self.terminate_handle.take();
        drop(launched);
    }

    fn ensure_cancel_event(&mut self) -> Result<Arc<OwnedEvent>, SyncError> {
        if let Some(ref existing) = self.cancel_event {
            return Ok(Arc::clone(existing));
        }
        let sync_arc = self.sync_backend_arc();
        let ev = Arc::new(OwnedEvent::create_manual_reset_with(sync_arc, None, false)?);
        self.cancel_event = Some(Arc::clone(&ev));
        self.shared_cancel.install(LifecycleCancelHandle {
            cancel_event: Arc::clone(&ev),
        })?;
        Ok(ev)
    }

    fn clear_cancel_event(&mut self) {
        self.shared_cancel.clear();
        self.cancel_event = None;
    }

    fn is_event_signaled(&self, ev: &OwnedEvent) -> bool {
        // SAFETY: `ev.as_raw()` is a live owned Win32 manual-reset event handle.
        matches!(
            unsafe { wait_one_with(self.backend.as_ref(), ev.as_raw(), 0) },
            Ok(WaitOutcome::Signaled(0))
        )
    }

    /// Waits up to `budget_ms` for `proc_handle`'s main executable module to appear in Toolhelp
    /// while detecting early process termination and cancel requests immediately via
    /// `WaitForMultipleObjects`.
    fn wait_for_main_image(
        &self,
        proc_handle: &OwnedProcessHandle,
        cancel_ev: &OwnedEvent,
        budget_ms: u32,
        elapsed_ms: &mut u32,
    ) -> Result<(), LifecycleError> {
        let pid = proc_handle.pid();
        loop {
            if self.is_event_signaled(cancel_ev) {
                return Err(LifecycleError::EstablishCanceled);
            }
            if let Some(code) = proc_handle.exit_code()? {
                return Err(LifecycleError::TargetExitedEarly {
                    pid,
                    exit_code: Some(code),
                });
            }

            match proc_handle.enumerate_modules() {
                Ok(mods) if mods.first().is_some_and(|m| m.base != 0) => return Ok(()),
                Ok(_)
                | Err(ProcessError::SnapshotFailed { .. })
                | Err(ProcessError::SnapshotRetryExhausted { .. }) => {
                    if *elapsed_ms >= budget_ms {
                        return Err(LifecycleError::AttachTimeout {
                            pid: Some(pid),
                            timeout_ms: budget_ms,
                        });
                    }
                    let step = DEFAULT_ESTABLISH_POLL_INTERVAL_MS.min(budget_ms - *elapsed_ms);
                    let handles = [proc_handle.as_raw(), cancel_ev.as_raw()];
                    // Wait on [process, cancel_event] so either early exit or cancel wakes immediately.
                    // SAFETY: Both handles are live owned handles for the duration of `wait_any_with`.
                    match unsafe { wait_any_with(self.backend.as_ref(), &handles, step) } {
                        Ok(WaitOutcome::Signaled(0)) => {
                            let code = proc_handle.exit_code().ok().flatten();
                            return Err(LifecycleError::TargetExitedEarly {
                                pid,
                                exit_code: code,
                            });
                        }
                        Ok(WaitOutcome::Signaled(1)) => {
                            return Err(LifecycleError::EstablishCanceled);
                        }
                        Ok(WaitOutcome::Timeout) => {
                            *elapsed_ms = elapsed_ms.saturating_add(step);
                        }
                        Ok(WaitOutcome::Signaled(_)) | Ok(WaitOutcome::Abandoned(_)) => {
                            *elapsed_ms = elapsed_ms.saturating_add(step);
                        }
                        Err(_) => {
                            self.backend.sleep_ms(step);
                            *elapsed_ms = elapsed_ms.saturating_add(step);
                        }
                    }
                }
                Err(err) => return Err(LifecycleError::Process(err)),
            }
        }
    }

    fn start_exit_monitor_and_cancel(&mut self, pid: u32) -> Result<(), LifecycleError> {
        let sync_arc = self.sync_backend_arc();
        let proc_raw = self
            .sessions
            .active()
            .and_then(TargetSession::process_handle)
            .map(OwnedProcessHandle::as_raw)
            .ok_or(LifecycleError::Session(SessionError::NoActiveSession))?;

        // SAFETY: `proc_raw` is an open owned process handle held by `self.sessions`.
        let dup_handle =
            unsafe { OwnedSyncHandle::duplicate_process_sync_with(Arc::clone(&sync_arc), proc_raw) }?;
        let monitor_stop = Arc::new(OwnedEvent::create_manual_reset_with(
            Arc::clone(&sync_arc),
            None,
            false,
        )?);
        let _ = self.ensure_cancel_event()?;

        let monitor =
            ExitMonitor::spawn(pid, dup_handle, monitor_stop, Arc::clone(&self.shared))?;
        self.monitor = Some(monitor);
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Read-only dry-run pre-flight validators (zero spawn / zero mutation)
    // ------------------------------------------------------------------------

    /// Validates a target launch specification read-only: checks executable existence,
    /// readability, PE32+ x64 architecture (rejecting 32-bit WOW64 and non-x64 binaries), and
    /// bounded timeout without spawning a process, creating a job object, or mutating phase.
    pub fn dry_run_launch(
        &self,
        launch_spec: &LaunchSpec,
        policy: LifecyclePolicy,
        attach_timeout_ms: u32,
    ) -> Result<LaunchDryRunPlan, LifecycleError> {
        if attach_timeout_ms == INFINITE {
            return Err(LifecycleError::InvalidTimeout(attach_timeout_ms));
        }
        if launch_spec.executable.is_empty() {
            return Err(LifecycleError::Launch(LaunchError::EmptyExecutablePath));
        }
        if launch_spec.executable.contains('\0') {
            return Err(LifecycleError::Launch(LaunchError::InteriorNul {
                field: "executable",
            }));
        }
        for arg in &launch_spec.args {
            if arg.contains('\0') {
                return Err(LifecycleError::Launch(LaunchError::InteriorNul {
                    field: "args",
                }));
            }
        }
        if let Some(ref dir) = launch_spec.working_dir
            && dir.contains('\0')
        {
            return Err(LifecycleError::Launch(LaunchError::InteriorNul {
                field: "working_dir",
            }));
        }

        let (prefix, file_size) = self
            .backend
            .read_local_file_prefix(
                Path::new(&launch_spec.executable),
                DRY_RUN_EXE_HEADER_MAX_BYTES,
            )
            .map_err(|err| LifecycleError::TargetReadFailed {
                path: launch_spec.executable.clone(),
                reason: err.to_string(),
                win32_error: err.raw_os_error().and_then(|c| u32::try_from(c).ok()),
            })?;

        if let Err((reason, unsupported_arch)) = inspect_pe64_bytes(&prefix) {
            return Err(LifecycleError::InvalidTargetImage {
                path: launch_spec.executable.clone(),
                reason,
                unsupported_arch,
            });
        }

        Ok(LaunchDryRunPlan {
            executable: launch_spec.executable.clone(),
            file_size,
            arch: ProcessArchitecture::X64,
            policy,
            kill_on_close_job: launch_spec.kill_on_close_job,
            attach_timeout_ms,
            current_phase: self.phase(),
        })
    }

    /// Validates an attach target read-only: resolves PID/name, probes session access, verifies
    /// the target process is alive and native x64 (rejecting WOW64), and closes the temporary
    /// handle immediately without opening a session or mutating controller state.
    pub fn dry_run_attach(
        &self,
        target: &AttachTarget,
        attach_timeout_ms: u32,
    ) -> Result<AttachDryRunPlan, LifecycleError> {
        if attach_timeout_ms == INFINITE {
            return Err(LifecycleError::InvalidTimeout(attach_timeout_ms));
        }

        let (pid, resolved_name) = match target {
            AttachTarget::Pid(pid) => {
                if *pid == 0 {
                    return Err(LifecycleError::Process(ProcessError::InvalidPid(0)));
                }
                let name = enumerate_processes()
                    .ok()
                    .and_then(|procs| procs.into_iter().find(|p| p.pid == *pid).map(|p| p.name));
                (*pid, name)
            }
            AttachTarget::Name(name) => {
                let pid = find_pid_by_name(name)?;
                let canonical = enumerate_processes()
                    .ok()
                    .and_then(|procs| procs.into_iter().find(|p| p.pid == pid).map(|p| p.name))
                    .or_else(|| Some(name.clone()));
                (pid, canonical)
            }
        };

        let proc_handle = match OwnedProcessHandle::open_session(pid) {
            Ok(h) => h,
            Err(ProcessError::OpenFailed {
                pid,
                access,
                win32_error,
            }) => {
                if win32_error == ERROR_ACCESS_DENIED
                    && let Ok(query_handle) = OwnedProcessHandle::open_query(pid)
                    && let Ok(false) = query_handle.is_64bit()
                {
                    drop(query_handle);
                    return Err(LifecycleError::Session(
                        SessionError::UnsupportedArchitecture { pid },
                    ));
                }
                return Err(LifecycleError::Process(ProcessError::OpenFailed {
                    pid,
                    access,
                    win32_error,
                }));
            }
            Err(err) => return Err(LifecycleError::Process(err)),
        };

        if let Some(code) = proc_handle.exit_code()? {
            drop(proc_handle);
            return Err(LifecycleError::TargetExited {
                pid,
                exit_code: Some(code),
            });
        }
        if !proc_handle.is_64bit()? {
            drop(proc_handle);
            return Err(LifecycleError::Session(
                SessionError::UnsupportedArchitecture { pid },
            ));
        }
        drop(proc_handle);

        Ok(AttachDryRunPlan {
            pid,
            name: resolved_name,
            arch: ProcessArchitecture::X64,
            access: ProcessAccessHint::Ok,
            attach_timeout_ms,
            current_phase: self.phase(),
        })
    }

    /// Validates a module load specification read-only: checks path syntax, reads the local DLL,
    /// validates PE32+ x64 headers, computes and optionally verifies SHA-256, and checks timeout
    /// bounds without creating OS events, loading the DLL, or mutating controller state.
    pub fn dry_run_load(&self, spec: &ModuleLoadSpec) -> Result<LoadDryRunPlan, LifecycleError> {
        if spec.load_timeout_ms == INFINITE {
            return Err(LifecycleError::InvalidTimeout(spec.load_timeout_ms));
        }
        if spec.wait_for_ready && spec.ready_timeout_ms == INFINITE {
            return Err(LifecycleError::InvalidTimeout(spec.ready_timeout_ms));
        }

        let name = validate_local_module_path(&spec.path)?;
        let file_bytes = self
            .backend
            .read_local_file(Path::new(&spec.path))
            .map_err(|err| LifecycleError::ModuleReadFailed {
                path: spec.path.clone(),
                reason: err.to_string(),
            })?;
        validate_local_pe64(&spec.path, &file_bytes)?;
        let actual_sha256 = sha256(&file_bytes);
        if let Some(expected) = spec.expected_sha256
            && actual_sha256 != expected
        {
            return Err(LifecycleError::ModuleHashMismatch {
                path: spec.path.clone(),
                expected,
                actual: actual_sha256,
            });
        }

        Ok(LoadDryRunPlan {
            path: spec.path.clone(),
            name,
            file_size: file_bytes.len() as u64,
            arch: ProcessArchitecture::X64,
            sha256: actual_sha256,
            sha256_verified: spec.expected_sha256.is_some(),
            wait_for_ready: spec.wait_for_ready,
            invoke_mode: spec.invoke_mode,
            load_timeout_ms: spec.load_timeout_ms,
            ready_timeout_ms: spec.ready_timeout_ms,
            ready_event_name: spec.ready_event_name.clone(),
            stop_event_name: spec.stop_event_name.clone(),
            current_phase: self.phase(),
            pid: self.pid,
        })
    }

    // ------------------------------------------------------------------------
    // Launch / attach orchestration
    // ------------------------------------------------------------------------

    /// Launches a target process according to `launch_spec`, resumes it if launched suspended,
    /// waits up to `attach_timeout_ms` for its main executable image (cancelable via
    /// [`LifecycleCancelHandle`] / [`SharedLifecycleCancel`]), opens the session via
    /// [`SessionManager::open_with_handle`] without reopening by PID, starts the background exit
    /// monitor, and returns a [`LifecycleSnapshot`].
    pub fn launch_and_establish(
        &mut self,
        kernel: &KernelState,
        launch_spec: &LaunchSpec,
        policy: LifecyclePolicy,
        attach_timeout_ms: u32,
    ) -> Result<LifecycleSnapshot, LifecycleError> {
        let cur = self.phase();
        if cur != LifecyclePhase::Idle {
            return Err(LifecycleError::InvalidPhase {
                expected: "Idle",
                actual: cur,
            });
        }
        if attach_timeout_ms == INFINITE {
            return Err(LifecycleError::InvalidTimeout(attach_timeout_ms));
        }

        // Create and publish the cancel event BEFORE spawning/waiting so concurrent `lccancel`
        // can abort long launch/establish waits immediately.
        let cancel_ev = self.ensure_cancel_event()?;

        self.policy = policy;
        self.launched_by_controller = true;
        self.transition(LifecyclePhase::Launching);

        if self.is_event_signaled(&cancel_ev) {
            self.clear_cancel_event();
            self.fault("launch canceled before process spawn");
            return Err(LifecycleError::EstablishCanceled);
        }

        let mut launched = match LaunchedProcess::launch_with(self.launch_backend_arc(), launch_spec)
        {
            Ok(p) => p,
            Err(err) => {
                self.clear_cancel_event();
                self.fault(format!("launch failed: {err}"));
                return Err(LifecycleError::Launch(err));
            }
        };

        let pid = launched.pid();
        let primary_tid = launched.primary_tid();
        let creation_time = launched.creation_time();
        self.pid = Some(pid);
        self.primary_tid = Some(primary_tid);
        self.creation_time = Some(creation_time);
        self.push_event(LifecycleEvent::ProcessLaunched {
            pid,
            primary_tid,
            creation_time,
        });

        if launched.is_suspended()
            && let Err(err) = launched.resume_primary_thread()
        {
            self.cleanup_failed_launch(Some(launched));
            self.clear_cancel_event();
            self.fault(format!("resume primary thread failed: {err}"));
            return Err(LifecycleError::Launch(err));
        }

        self.transition(LifecyclePhase::Establishing);

        // If policy asks to terminate on close and there is no job object, retain a duplicated
        // terminate handle BEFORE transferring the process handle into `TargetSession`.
        if policy.terminate_on_close && launched.job_handle().is_none() {
            if let Some(raw) = launched.process_handle_raw() {
                // SAFETY: `raw` is a live process handle owned by `launched`.
                match unsafe {
                    OwnedSyncHandle::duplicate_process_with(
                        self.sync_backend_arc(),
                        raw,
                        TERMINATE_DUP_ACCESS,
                    )
                } {
                    Ok(dup) => self.terminate_handle = Some(dup),
                    Err(err) => {
                        self.cleanup_failed_launch(Some(launched));
                        self.clear_cancel_event();
                        self.fault(format!("duplicate terminate handle failed: {err}"));
                        return Err(LifecycleError::Sync(err));
                    }
                }
            }
        }

        let proc_handle = match launched.take_process_handle() {
            Ok(h) => h,
            Err(err) => {
                self.cleanup_failed_launch(Some(launched));
                self.clear_cancel_event();
                self.fault(format!("take launched process handle failed: {err}"));
                return Err(LifecycleError::Process(err));
            }
        };

        let mut elapsed_ms = 0u32;
        if let Err(err) =
            self.wait_for_main_image(&proc_handle, &cancel_ev, attach_timeout_ms, &mut elapsed_ms)
        {
            drop(proc_handle);
            match err {
                LifecycleError::TargetExitedEarly { pid, exit_code } => {
                    let _ = self.terminate_handle.take();
                    drop(launched);
                    self.clear_cancel_event();
                    self.record_target_exit(pid, exit_code);
                    return Err(LifecycleError::TargetExitedEarly { pid, exit_code });
                }
                other => {
                    self.cleanup_failed_launch(Some(launched));
                    self.clear_cancel_event();
                    self.fault(format!("establish failed: {other}"));
                    return Err(other);
                }
            }
        }

        let status = match self.sessions.open_with_handle(
            kernel,
            pid,
            proc_handle,
            Some(creation_time),
        ) {
            Ok(st) => st,
            Err(SessionError::ProcessNotAlive { pid }) => {
                let _ = self.terminate_handle.take();
                drop(launched);
                self.clear_cancel_event();
                self.record_target_exit(pid, None);
                return Err(LifecycleError::TargetExitedEarly {
                    pid,
                    exit_code: None,
                });
            }
            Err(err) => {
                self.cleanup_failed_launch(Some(launched));
                self.clear_cancel_event();
                self.fault(format!("session open_with_handle failed: {err}"));
                return Err(LifecycleError::Session(err));
            }
        };

        self.launched = Some(launched);

        if let Err(err) = self.start_exit_monitor_and_cancel(pid) {
            let _ = self.sessions.close();
            let launched_owned = self.launched.take();
            self.cleanup_failed_launch(launched_owned);
            self.clear_cancel_event();
            self.fault(format!("exit monitor startup failed: {err}"));
            return Err(err);
        }

        self.transition(LifecyclePhase::SessionReady);
        self.push_event(LifecycleEvent::SessionEstablished {
            pid: status.pid,
            cr3: status.cr3,
            main_module: status.main_module.name.clone(),
        });

        Ok(self.snapshot())
    }

    /// Attaches to an existing target process by PID or executable name, waits up to
    /// `attach_timeout_ms` for target appearance and main image readiness (cancelable via
    /// [`LifecycleCancelHandle`] / [`SharedLifecycleCancel`]), opens the session, starts the
    /// background exit monitor, and returns a [`LifecycleSnapshot`].
    pub fn attach_and_establish(
        &mut self,
        kernel: &KernelState,
        target: &AttachTarget,
        attach_timeout_ms: u32,
    ) -> Result<LifecycleSnapshot, LifecycleError> {
        let cur = self.phase();
        if cur != LifecyclePhase::Idle {
            return Err(LifecycleError::InvalidPhase {
                expected: "Idle",
                actual: cur,
            });
        }
        if attach_timeout_ms == INFINITE {
            return Err(LifecycleError::InvalidTimeout(attach_timeout_ms));
        }

        // Create and publish the cancel event BEFORE polling/waiting so concurrent `lccancel`
        // wakes long attach waits immediately.
        let cancel_ev = self.ensure_cancel_event()?;

        self.policy = LifecyclePolicy::detach_on_close();
        self.launched_by_controller = false;
        self.transition(LifecyclePhase::Establishing);

        let mut elapsed_ms = 0u32;
        let pid = match target {
            AttachTarget::Pid(pid) => {
                if self.is_event_signaled(&cancel_ev) {
                    self.clear_cancel_event();
                    self.fault("attach canceled during establishment");
                    return Err(LifecycleError::EstablishCanceled);
                }
                if *pid == 0 {
                    let err = ProcessError::InvalidPid(0);
                    self.clear_cancel_event();
                    self.fault(format!("attach failed: {err}"));
                    return Err(LifecycleError::Process(err));
                }
                *pid
            }
            AttachTarget::Name(name) => loop {
                if self.is_event_signaled(&cancel_ev) {
                    self.clear_cancel_event();
                    self.fault(format!("attach canceled while waiting for process '{name}'"));
                    return Err(LifecycleError::EstablishCanceled);
                }
                match find_pid_by_name(name) {
                    Ok(pid) => break pid,
                    Err(ProcessError::ProcessNotFoundByName { .. }) => {
                        if elapsed_ms >= attach_timeout_ms {
                            self.clear_cancel_event();
                            self.fault(format!(
                                "attach timed out waiting for process '{name}' ({attach_timeout_ms} ms)"
                            ));
                            return Err(LifecycleError::AttachTimeout {
                                pid: None,
                                timeout_ms: attach_timeout_ms,
                            });
                        }
                        let step =
                            DEFAULT_ESTABLISH_POLL_INTERVAL_MS.min(attach_timeout_ms - elapsed_ms);
                        // Wait on `cancel_ev` instead of blind sleeping so `lccancel` wakes immediately.
                        // SAFETY: `cancel_ev.as_raw()` is a live owned Win32 manual-reset event.
                        match unsafe { wait_one_with(self.backend.as_ref(), cancel_ev.as_raw(), step) }
                        {
                            Ok(WaitOutcome::Signaled(0)) => {
                                self.clear_cancel_event();
                                self.fault(format!(
                                    "attach canceled while waiting for process '{name}'"
                                ));
                                return Err(LifecycleError::EstablishCanceled);
                            }
                            Ok(WaitOutcome::Timeout)
                            | Ok(WaitOutcome::Signaled(_))
                            | Ok(WaitOutcome::Abandoned(_)) => {
                                elapsed_ms = elapsed_ms.saturating_add(step);
                            }
                            Err(_) => {
                                self.backend.sleep_ms(step);
                                elapsed_ms = elapsed_ms.saturating_add(step);
                            }
                        }
                    }
                    Err(err) => {
                        self.clear_cancel_event();
                        self.fault(format!("resolve process name '{name}' failed: {err}"));
                        return Err(LifecycleError::Process(err));
                    }
                }
            },
        };

        let proc_handle = match OwnedProcessHandle::open_session(pid) {
            Ok(h) => h,
            Err(err) => {
                self.clear_cancel_event();
                self.fault(format!("open process pid={pid} failed: {err}"));
                return Err(LifecycleError::Process(err));
            }
        };

        self.pid = Some(pid);

        if let Err(err) =
            self.wait_for_main_image(&proc_handle, &cancel_ev, attach_timeout_ms, &mut elapsed_ms)
        {
            drop(proc_handle);
            self.clear_cancel_event();
            match err {
                LifecycleError::TargetExitedEarly { pid, exit_code } => {
                    self.record_target_exit(pid, exit_code);
                    return Err(LifecycleError::TargetExitedEarly { pid, exit_code });
                }
                other => {
                    self.fault(format!("attach establish failed: {other}"));
                    return Err(other);
                }
            }
        }

        let creation_time = match proc_handle.creation_time() {
            Ok(ts) => ts,
            Err(err) => {
                drop(proc_handle);
                self.clear_cancel_event();
                self.fault(format!("query creation_time pid={pid} failed: {err}"));
                return Err(LifecycleError::Process(err));
            }
        };
        self.creation_time = Some(creation_time);

        let status = match self.sessions.open_with_handle(
            kernel,
            pid,
            proc_handle,
            Some(creation_time),
        ) {
            Ok(st) => st,
            Err(SessionError::ProcessNotAlive { pid }) => {
                self.clear_cancel_event();
                self.record_target_exit(pid, None);
                return Err(LifecycleError::TargetExitedEarly {
                    pid,
                    exit_code: None,
                });
            }
            Err(err) => {
                self.clear_cancel_event();
                self.fault(format!("session open_with_handle failed: {err}"));
                return Err(LifecycleError::Session(err));
            }
        };

        if let Err(err) = self.start_exit_monitor_and_cancel(pid) {
            let _ = self.sessions.close();
            self.clear_cancel_event();
            self.fault(format!("exit monitor startup failed: {err}"));
            return Err(err);
        }

        self.transition(LifecyclePhase::SessionReady);
        self.push_event(LifecycleEvent::SessionEstablished {
            pid: status.pid,
            cr3: status.cr3,
            main_module: status.main_module.name.clone(),
        });

        Ok(self.snapshot())
    }

    // ------------------------------------------------------------------------
    // Module pre-validation, load, and ready-event handshake
    // ------------------------------------------------------------------------

    /// Pre-validates the local module file (path, PE32+ x64 headers, optional SHA-256), loads the
    /// DLL through the active session, and (when `spec.wait_for_ready` is `true`) waits on
    /// `[ready_event, target_process, cancel_event]` with `spec.ready_timeout_ms` before
    /// transitioning to [`LifecyclePhase::Active`].
    ///
    /// When `spec.wait_for_ready` is `false` (`--no-ready-wait`), skips creating/waiting on a
    /// ready event and transitions directly from [`LifecyclePhase::LoadingModule`] to
    /// [`LifecyclePhase::Active`] upon `LoadLibraryW` success while keeping PE64/SHA-256
    /// validation and clean LIFO teardown.
    ///
    /// If `LoadLibraryW` times out without context restoration, the ready wait times out, or
    /// the ready wait is canceled after loading, the session is marked **tainted** and the phase
    /// transitions to [`LifecyclePhase::Faulted`] so subsequent teardown does not call
    /// `FreeLibrary` or `VirtualFreeEx` on in-flight remote code/memory.
    pub fn load_and_await_ready(
        &mut self,
        spec: &ModuleLoadSpec,
    ) -> Result<LoadedModuleReady, LifecycleError> {
        let cur = self.phase();
        if cur == LifecyclePhase::TargetExited {
            let (pid, exit_code) = self
                .shared
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .target_exit
                .unwrap_or((self.pid.unwrap_or(0), None));
            return Err(LifecycleError::TargetExited { pid, exit_code });
        }
        if !matches!(cur, LifecyclePhase::SessionReady | LifecyclePhase::Active) {
            return Err(LifecycleError::InvalidPhase {
                expected: "SessionReady or Active",
                actual: cur,
            });
        }
        if spec.load_timeout_ms == INFINITE {
            return Err(LifecycleError::InvalidTimeout(spec.load_timeout_ms));
        }
        if spec.wait_for_ready && spec.ready_timeout_ms == INFINITE {
            return Err(LifecycleError::InvalidTimeout(spec.ready_timeout_ms));
        }

        // 1. Local pre-validation BEFORE mutating phase or creating OS events.
        let _mod_name = validate_local_module_path(&spec.path)?;
        let file_bytes = self
            .backend
            .read_local_file(Path::new(&spec.path))
            .map_err(|err| LifecycleError::ModuleReadFailed {
                path: spec.path.clone(),
                reason: err.to_string(),
            })?;
        validate_local_pe64(&spec.path, &file_bytes)?;
        let actual_sha256 = sha256(&file_bytes);
        if let Some(expected) = spec.expected_sha256
            && actual_sha256 != expected
        {
            return Err(LifecycleError::ModuleHashMismatch {
                path: spec.path.clone(),
                expected,
                actual: actual_sha256,
            });
        }

        let pid = self
            .pid
            .ok_or(LifecycleError::Session(SessionError::NoActiveSession))?;

        // 2. Create named manual-reset events before loading the DLL so the DLL's init thread
        //    can open them immediately upon `LoadLibraryW`. When `wait_for_ready == false`, no
        //    ready event is created and a stop event is created only if explicitly requested.
        let sync_arc = self.sync_backend_arc();
        let (ready_name, ready_event, stop_name, stop_event) = if spec.wait_for_ready {
            let nonce = EVENT_NAME_NONCE.fetch_add(1, Ordering::Relaxed);
            let r_name = spec
                .ready_event_name
                .clone()
                .unwrap_or_else(|| format!("Local\\palepale_ready_{pid}_{nonce}"));
            let s_name = spec
                .stop_event_name
                .clone()
                .unwrap_or_else(|| format!("Local\\palepale_stop_{pid}_{nonce}"));
            let r_ev =
                OwnedEvent::create_manual_reset_with(Arc::clone(&sync_arc), Some(&r_name), false)?;
            let s_ev = OwnedEvent::create_manual_reset_with(sync_arc, Some(&s_name), false)?;
            (r_name, Some(r_ev), s_name, Some(s_ev))
        } else if let Some(ref explicit_stop) = spec.stop_event_name {
            let s_ev =
                OwnedEvent::create_manual_reset_with(sync_arc, Some(explicit_stop), false)?;
            (String::new(), None, explicit_stop.clone(), Some(s_ev))
        } else {
            (String::new(), None, String::new(), None)
        };

        // 3. Load module through the active session.
        self.transition(LifecyclePhase::LoadingModule);
        let record = match self.sessions.load_module_with(
            &spec.path,
            spec.invoke_mode,
            spec.load_timeout_ms,
        ) {
            Ok(rec) => rec,
            Err(SessionError::InvokeTimeout {
                timeout_ms,
                context_restored: false,
                ..
            }) => {
                self.mark_tainted(format!(
                    "LoadLibraryW timed out for '{}' after {timeout_ms} ms",
                    spec.path
                ));
                self.fault(format!(
                    "module load timed out for '{}' after {timeout_ms} ms",
                    spec.path
                ));
                return Err(LifecycleError::ModuleLoadTimeout {
                    path: spec.path.clone(),
                    timeout_ms,
                });
            }
            Err(SessionError::ProcessNotAlive { pid }) => {
                let exit_code = match self.sessions.poll_liveness() {
                    Ok(SessionLiveness::Exited { exit_code }) => Some(exit_code),
                    _ => None,
                };
                self.record_target_exit(pid, exit_code);
                return Err(LifecycleError::TargetExited { pid, exit_code });
            }
            Err(err) => {
                self.fault(format!("load_module failed: {err}"));
                return Err(LifecycleError::Session(err));
            }
        };

        // 3b. `--no-ready-wait`: transition LoadingModule -> Active immediately without WaitingReady.
        let Some(ready_event) = ready_event else {
            if let Some(s_ev) = stop_event {
                self.stop_events.push(s_ev);
            }
            self.transition(LifecyclePhase::Active);
            self.push_event(LifecycleEvent::ModuleReady {
                name: record.name.clone(),
                handle: record.handle,
                ready_event: String::new(),
                stop_event: stop_name.clone(),
            });
            return Ok(LoadedModuleReady {
                record,
                ready_event_name: String::new(),
                stop_event_name: stop_name,
                sha256: actual_sha256,
            });
        };

        // 4. Wait on [ready_event, target_process_handle, cancel_event] with bounded timeout.
        self.transition(LifecyclePhase::WaitingReady);
        let proc_raw = self
            .sessions
            .active()
            .and_then(TargetSession::process_handle)
            .map(OwnedProcessHandle::as_raw)
            .ok_or(LifecycleError::Session(SessionError::NoActiveSession))?;
        let cancel_raw = self
            .cancel_event
            .as_ref()
            .map(|e| e.as_raw())
            .ok_or(LifecycleError::Sync(SyncError::InvalidHandle))?;

        let wait_handles = [ready_event.as_raw(), proc_raw, cancel_raw];
        // SAFETY: All three handles (`ready_event`, `proc_raw`, `cancel_event`) remain owned and
        // live for the entire duration of `wait_any_with`.
        let wait_res =
            unsafe { wait_any_with(self.backend.as_ref(), &wait_handles, spec.ready_timeout_ms) };

        // Store the created events so teardown can signal `stop_event` (when untainted) and close
        // both handles deterministically.
        self.ready_events.push(ready_event);
        if let Some(s_ev) = stop_event {
            self.stop_events.push(s_ev);
        }

        match wait_res {
            Ok(WaitOutcome::Signaled(0)) => {
                self.transition(LifecyclePhase::Active);
                self.push_event(LifecycleEvent::ModuleReady {
                    name: record.name.clone(),
                    handle: record.handle,
                    ready_event: ready_name.clone(),
                    stop_event: stop_name.clone(),
                });
                Ok(LoadedModuleReady {
                    record,
                    ready_event_name: ready_name,
                    stop_event_name: stop_name,
                    sha256: actual_sha256,
                })
            }
            Ok(WaitOutcome::Signaled(1)) => {
                let exit_code = match self.sessions.poll_liveness() {
                    Ok(SessionLiveness::Exited { exit_code }) => Some(exit_code),
                    _ => self
                        .shared
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .target_exit
                        .and_then(|(_, code)| code),
                };
                self.record_target_exit(pid, exit_code);
                Err(LifecycleError::TargetExitedDuringWait { pid, exit_code })
            }
            Ok(WaitOutcome::Signaled(2)) => {
                let reason = format!(
                    "module '{}' ready wait canceled after LoadLibraryW",
                    record.name
                );
                self.mark_tainted(reason.clone());
                self.fault(reason);
                Err(LifecycleError::Canceled)
            }
            Ok(WaitOutcome::Timeout) => {
                let reason = format!(
                    "module '{}' ready event timed out after {} ms",
                    record.name, spec.ready_timeout_ms
                );
                self.mark_tainted(reason.clone());
                self.fault(reason);
                Err(LifecycleError::ReadyTimeout {
                    module: record.name,
                    timeout_ms: spec.ready_timeout_ms,
                })
            }
            Ok(WaitOutcome::Signaled(other)) => {
                let err = SyncError::UnexpectedWaitStatus(other as u32);
                let reason = format!("unexpected ready wait outcome: {err}");
                self.mark_tainted(reason.clone());
                self.fault(reason);
                Err(LifecycleError::Sync(err))
            }
            Ok(WaitOutcome::Abandoned(idx)) => {
                let err = SyncError::UnexpectedWaitStatus(128 + idx as u32);
                let reason = format!("abandoned wait handle during ready wait: {err}");
                self.mark_tainted(reason.clone());
                self.fault(reason);
                Err(LifecycleError::Sync(err))
            }
            Err(err) => {
                let reason = format!("ready wait failed: {err}");
                self.mark_tainted(reason.clone());
                self.fault(reason);
                Err(LifecycleError::Sync(err))
            }
        }
    }

    // ------------------------------------------------------------------------
    // Deterministic idempotent teardown & Drop
    // ------------------------------------------------------------------------

    /// Deterministically tears down the lifecycle controller and returns a
    /// [`LifecycleTeardownReport`].
    ///
    /// Safe to call multiple times (idempotent): once [`LifecyclePhase::Closed`], subsequent
    /// calls return `LifecycleTeardownReport { already_closed: true, .. }` with zero OS calls.
    ///
    /// Order:
    /// 1. Stop and join the exit monitor thread.
    /// 2. Determine whether the target process is still alive (skipping remote ops if dead).
    /// 3. If alive and not tainted: signal stop events LIFO, perform bounded wait
    ///    (`policy.stop_timeout_ms`), then close the session (thread restore -> LIFO module
    ///    unloads -> LIFO region frees).
    /// 4. If alive and tainted: skip stop-event wait and remote unloads/frees in `session.close()`.
    /// 5. Close local event handles.
    /// 6. If launched by this controller and `policy.terminate_on_close` is set: terminate the
    ///    process or terminate/close the kill-on-close job object.
    /// 7. Transition to [`LifecyclePhase::Closed`].
    pub fn teardown(&mut self) -> LifecycleTeardownReport {
        if self.phase() == LifecyclePhase::Closed {
            return LifecycleTeardownReport {
                already_closed: true,
                ..LifecycleTeardownReport::default()
            };
        }

        self.transition(LifecyclePhase::TearingDown);
        let mut report = LifecycleTeardownReport::default();

        // 1. Signal any cancel event and stop + join the background exit monitor thread FIRST.
        if let Some(ref cancel) = self.cancel_event {
            let _ = cancel.signal();
        }
        if let Some(mut monitor) = self.monitor.take() {
            report.monitor_joined = monitor.stop_and_join();
        }

        // 2. Determine target liveness (checking both async monitor exit observation and session).
        let monitor_saw_exit = self
            .shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .target_exit
            .is_some();

        let mut target_alive = if monitor_saw_exit {
            let _ = self.sessions.poll_liveness();
            false
        } else {
            match self.sessions.poll_liveness() {
                Ok(SessionLiveness::Alive) => true,
                Ok(SessionLiveness::Exited { exit_code }) => {
                    if let Some(pid) = self.pid {
                        self.record_target_exit(pid, Some(exit_code));
                    }
                    false
                }
                Ok(SessionLiveness::IdentityMismatch { .. }) => {
                    if let Some(pid) = self.pid {
                        self.record_target_exit(pid, None);
                    }
                    false
                }
                Err(SessionError::NoActiveSession) => false,
                Err(err) => {
                    report.errors.push(format!("teardown poll_liveness: {err}"));
                    false
                }
            }
        };
        report.target_alive = target_alive;

        // Propagate controller-level taint to the underlying session before closing.
        if let Some(reason) = self.taint_reason.clone() {
            let _ = self.sessions.mark_tainted(reason);
        }
        let tainted = self.is_tainted();

        // 3. If target is alive and NOT tainted, signal stop events LIFO and run bounded grace wait.
        if target_alive && !tainted && !self.stop_events.is_empty() {
            for stop_ev in self.stop_events.iter().rev() {
                match stop_ev.signal() {
                    Ok(()) => report.stop_signaled = true,
                    Err(err) => report.errors.push(format!("signal stop event: {err}")),
                }
            }

            if self.policy.stop_timeout_ms > 0
                && let Some(proc_raw) = self
                    .sessions
                    .active()
                    .and_then(TargetSession::process_handle)
                    .map(OwnedProcessHandle::as_raw)
            {
                // SAFETY: `proc_raw` is an open owned process handle held by `self.sessions`.
                match unsafe {
                    wait_one_with(
                        self.backend.as_ref(),
                        proc_raw,
                        self.policy.stop_timeout_ms,
                    )
                } {
                    Ok(outcome) => {
                        report.stop_wait_outcome = Some(outcome);
                        if outcome.is_signaled() {
                            target_alive = false;
                            let _ = self.sessions.poll_liveness();
                        }
                    }
                    Err(err) => report.errors.push(format!("stop grace wait: {err}")),
                }
            }
        }

        // 4. Close underlying session (handles dead skip, tainted skip, or full LIFO teardown).
        let sess_report = self.sessions.close();
        if !sess_report.already_closed {
            if !sess_report.process_alive {
                target_alive = false;
            }
            report.session_report = Some(sess_report);
        }

        // 5. Release local Win32 event handles.
        self.stop_events.clear();
        self.ready_events.clear();
        self.clear_cancel_event();

        // 6. If we launched the process and policy requests terminate-on-close, terminate or close job.
        if self.launched_by_controller && self.policy.terminate_on_close {
            if let Some(mut launched) = self.launched.take() {
                if launched.job_handle().is_some() {
                    if target_alive {
                        match launched.terminate(self.policy.terminate_exit_code) {
                            Ok(()) => report.terminated_target = true,
                            Err(err) => report.errors.push(format!("terminate job: {err}")),
                        }
                    }
                    launched.close_job();
                    report.job_closed = true;
                } else {
                    if target_alive {
                        if let Some(term_h) = self.terminate_handle.take() {
                            // SAFETY: `term_h` is an owned duplicated handle with `PROCESS_TERMINATE`.
                            match unsafe {
                                terminate_process_handle_with(
                                    self.backend.as_ref(),
                                    term_h.as_raw(),
                                    self.policy.terminate_exit_code,
                                )
                            } {
                                Ok(()) => report.terminated_target = true,
                                Err(err) => {
                                    report.errors.push(format!("terminate process: {err}"));
                                }
                            }
                        } else if launched.process_handle_raw().is_some() {
                            match launched.terminate(self.policy.terminate_exit_code) {
                                Ok(()) => report.terminated_target = true,
                                Err(err) => {
                                    report.errors.push(format!("terminate process: {err}"));
                                }
                            }
                        }
                    }
                }
                drop(launched);
            } else if target_alive && let Some(term_h) = self.terminate_handle.take() {
                // SAFETY: `term_h` is an owned duplicated handle with `PROCESS_TERMINATE`.
                match unsafe {
                    terminate_process_handle_with(
                        self.backend.as_ref(),
                        term_h.as_raw(),
                        self.policy.terminate_exit_code,
                    )
                } {
                    Ok(()) => report.terminated_target = true,
                    Err(err) => report.errors.push(format!("terminate process: {err}")),
                }
            }
        }

        // Release any remaining launch / terminate handles cleanly.
        let _ = self.terminate_handle.take();
        let _ = self.launched.take();

        self.transition(LifecyclePhase::Closed);
        self.push_event(LifecycleEvent::TeardownCompleted {
            report: report.clone(),
        });
        report
    }
}

impl Drop for LifecycleController {
    fn drop(&mut self) {
        if self.phase() != LifecyclePhase::Closed {
            let _ = self.teardown();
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
    use std::sync::Arc;

    use crate::sys::session::{self, SessionBackend};

    use super::LifecycleBackend;
    #[cfg(not(miri))]
    use super::NativeLifecycleBackend;

    pub(super) const ABSENT_BACKEND_PANIC: &str =
        "sys::lifecycle test backend is not installed; select an explicit mock scope";

    pub(crate) type BackendHandle = Arc<dyn LifecycleBackend>;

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
                .map(Arc::clone)
                .expect(ABSENT_BACKEND_PANIC)
        })
    }

    /// Installs `lifecycle_backend` and `session_backend` on the current thread for the dynamic
    /// extent of `f`, restoring all previous TLS backends on normal return and panic unwind.
    pub(crate) fn with_backends<R>(
        lifecycle_backend: BackendHandle,
        session_backend: Rc<dyn SessionBackend>,
        f: impl FnOnce() -> R,
    ) -> R {
        let prev = ACTIVE_BACKEND.with(|slot| slot.replace(Some(lifecycle_backend)));
        let _guard = BackendScopeGuard { prev };
        session::test_backend::with_backend(session_backend, f)
    }

    #[cfg(not(miri))]
    #[allow(dead_code)]
    pub(crate) fn retain_native_backend() {
        fn assert_lifecycle_backend<B: LifecycleBackend>() {}
        assert_lifecycle_backend::<NativeLifecycleBackend>();
    }
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
    use std::io;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::path::Path;
    use std::rc::Rc;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use shared::hypercall::{HcMemStatus, MemOpResponse};
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, FILETIME, HANDLE,
        STILL_ACTIVE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{MODULEENTRY32W, PROCESSENTRY32W};
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_PRIVATE, PAGE_READWRITE,
    };
    use windows_sys::core::BOOL;

    use crate::arch::PAGE_SIZE;
    use crate::hypercall::{MemOpError, MemOpErrorKind};
    use crate::nt::launch::{CreatedProcessInfo, LaunchBackend, LaunchError, LaunchSpec};
    use crate::nt::process::{
        ProcessAccessHint, ProcessArchitecture, ProcessBackend, ProcessError, ProcessModule,
        TARGET_QUERY_ACCESS,
    };
    use crate::nt::remote_alloc::{RemoteAllocBackend, RemoteMemoryInfo};
    use crate::nt::sync::{INFINITE, SyncBackend, WaitOutcome};
    use crate::nt::thread::{AlignedContext, ThreadBackend};
    use crate::sys::kernel::KernelState;
    use crate::sys::process::{ProcessResolveError, ResolvedProcess};
    use crate::sys::session::{SessionBackend, SessionError, active_session_pid};

    use super::test_backend::{ABSENT_BACKEND_PANIC, retain_native_backend, with_backends};
    use super::{
        AttachTarget, CancelTrigger, LifecycleBackend, LifecycleController, LifecycleError,
        LifecycleErrorMeta, LifecycleEvent, LifecyclePhase, LifecyclePolicy, ModuleLoadSpec,
        SharedLifecycleCancel, format_sha256_hex, parse_sha256_hex, sha256,
    };

    const PAGE_SIZE_USIZE: usize = PAGE_SIZE as usize;
    const PAGE_MASK_U64: u64 = PAGE_SIZE - 1;

    const TARGET_PID: u32 = 6060;
    const TARGET_TID: u32 = 6061;
    const TARGET_CR3: u64 = 0x0000_0001_6060_0000;
    const WRITER_CR3: u64 = 0x0000_0001_1111_0000;
    const TARGET_EPROCESS: u64 = 0xFFFF_B400_6060_0000;
    const TARGET_CREATE_TIME: u64 = 0x01DB_6060_1234_5678;

    const MAIN_BASE: u64 = 0x0000_7FF6_1000_0000;
    const KERNEL32_BASE: u64 = 0x0000_7FF8_2000_0000;
    const LOAD_LIBRARY_W_RVA: u32 = 0x1200;
    const FREE_LIBRARY_RVA: u32 = 0x1300;

    const FAKE_LAUNCH_PROC: HANDLE = core::ptr::without_provenance_mut(0x1010);
    const FAKE_ATTACH_PROC: HANDLE = core::ptr::without_provenance_mut(0x1020);
    const FAKE_PRIMARY_THREAD: HANDLE = core::ptr::without_provenance_mut(0x2010);
    const FAKE_JOB: HANDLE = core::ptr::without_provenance_mut(0x3010);
    const FAKE_SNAP: HANDLE = core::ptr::without_provenance_mut(0x4010);
    const FAKE_CTRL_THREAD: HANDLE = core::ptr::without_provenance_mut(0x5010);

    fn write_u16_le(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn write_u32_le(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn write_i32_le(buf: &mut [u8], off: usize, v: i32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// Builds a valid PE32+ image (`machine` = `0x8664` for x64 or `0xAA64` for ARM64) with
    /// optional named direct exports at `.rdata` (`0x2000`).
    fn build_pe64(machine: u16, exports: &[(&[u8], u32)]) -> Vec<u8> {
        let image_size = 0x3000usize;
        let mut img = vec![0u8; image_size];

        write_u16_le(&mut img, 0x00, 0x5A4D);
        let lfanew = 0x80usize;
        write_i32_le(&mut img, 0x3C, lfanew as i32);

        write_u32_le(&mut img, lfanew, 0x0000_4550);
        write_u16_le(&mut img, lfanew + 0x04, machine);
        write_u16_le(&mut img, lfanew + 0x06, 2);
        write_u16_le(&mut img, lfanew + 0x14, 0x00F0);
        write_u16_le(&mut img, lfanew + 0x16, 0x2022);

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
        write_u32_le(&mut img, sec1 + 0x08, 0x1000);
        write_u32_le(&mut img, sec1 + 0x0C, 0x2000);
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

            write_u32_le(&mut img, exp_dir_rva + 0x10, 1);
            write_u32_le(&mut img, exp_dir_rva + 0x14, count as u32);
            write_u32_le(&mut img, exp_dir_rva + 0x18, count as u32);
            write_u32_le(&mut img, exp_dir_rva + 0x1C, funcs_rva as u32);
            write_u32_le(&mut img, exp_dir_rva + 0x20, names_rva as u32);
            write_u32_le(&mut img, exp_dir_rva + 0x24, ords_rva as u32);

            for (idx, (name, rva)) in exports.iter().enumerate() {
                write_u32_le(&mut img, funcs_rva + idx * 4, *rva);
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

    /// Builds a valid 32-bit PE32 (x86 / WOW64) image (`Machine = 0x014C`, `Magic = 0x010B`).
    fn build_pe32_x86() -> Vec<u8> {
        let mut img = vec![0u8; 0x1000];
        write_u16_le(&mut img, 0x00, 0x5A4D);
        let lfanew = 0x80usize;
        write_i32_le(&mut img, 0x3C, lfanew as i32);
        write_u32_le(&mut img, lfanew, 0x0000_4550);
        write_u16_le(&mut img, lfanew + 0x04, 0x014C);
        write_u16_le(&mut img, lfanew + 0x06, 1);
        write_u16_le(&mut img, lfanew + 0x14, 0x00E0);
        write_u16_le(&mut img, lfanew + 0x16, 0x0102);
        let opt = lfanew + 0x18;
        write_u16_le(&mut img, opt, 0x010B);
        write_u32_le(&mut img, opt + 0x38, 0x1000);
        img
    }

    fn test_kernel() -> KernelState {
        let mut kernel = KernelState::new();
        kernel.user_cr3 = WRITER_CR3;
        kernel.kernel_cr3 = WRITER_CR3;
        kernel
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum MockOp {
        CreateJob,
        CreateProcess { flags: u32 },
        ResumePrimaryThread,
        OpenProcess { pid: u32 },
        CreateNamedEvent(String),
        SetEvent(String),
        WaitStopGrace(u32),
        LoadLibrary(String),
        FreeLibrary(u64),
        RemoteAlloc(u64),
        RemoteFree(u64),
        ResumeCtrlThread,
        CloseProcessHandle(usize),
        TerminateProcess { exit_code: u32 },
        TerminateJob { exit_code: u32 },
        CloseJob(usize),
    }

    #[derive(Clone)]
    enum OnLoadAction {
        /// Signal the most recently created ready event immediately.
        SignalReadyImmediate,
        /// Signal the most recently created ready event from a background thread after `delay_ms`.
        SignalReadyAfterMs(u64),
        /// Never signal ready (causes `ReadyTimeout` and taint).
        NeverSignalReady,
        /// Simulate target process crash/exit with `exit_code` during the ready wait.
        ExitTargetDuringWait(u32),
        /// Leave `LoadLibraryW` waiting until timeout (`InvokeTimeout`).
        TimeoutLoadLibrary,
    }

    struct UnifiedMockState {
        last_error: u32,
        alive: bool,
        exit_code: u32,
        creation_time: u64,
        pid: u32,
        primary_tid: u32,
        /// Number of `enumerate_modules` calls returning empty before real modules appear.
        empty_module_snapshots_remaining: usize,
        /// Number of `enumerate_processes` calls returning empty before process list appears.
        empty_process_snapshots_remaining: usize,
        /// Process list rows returned by Toolhelp `TH32CS_SNAPPROCESS`.
        process_list: Vec<(u32, String)>,
        proc_snap_cursor: usize,
        modules: Vec<ProcessModule>,
        mod_snap_cursor: usize,
        pages: BTreeMap<u64, [u8; PAGE_SIZE_USIZE]>,
        /// Virtual local files keyed by path.
        local_files: HashMap<String, Vec<u8>>,
        /// Event and handle signaling table (for real Condvar-backed `WaitForMultipleObjects`).
        next_sync_handle: usize,
        signaled: HashMap<usize, bool>,
        event_names: HashMap<usize, String>,
        named_events: HashMap<String, usize>,
        process_handles: Vec<usize>,
        /// Remote allocations and thread control.
        next_remote_base: u64,
        remote_regions: HashMap<u64, (usize, u32)>,
        suspend_count: u32,
        thread_context: AlignedContext,
        next_remote_tid: u32,
        next_remote_thread_handle: usize,
        remote_thread_wait_override: VecDeque<Result<u32, u32>>,
        remote_thread_exit_override: VecDeque<u32>,
        load_library_next_base: u64,
        on_load_action: OnLoadAction,
        /// If `Some(exit_code)`, target exits immediately on the first `ResumeThread` (early exit).
        exit_on_primary_resume: Option<u32>,
        /// Track how many times `wait_for_multiple_objects` was called (to prove zero busy polling).
        wait_multiple_calls: usize,
        /// Optional per-PID overrides for `dry_run_attach` / process inspection tests.
        missing_pids: HashSet<u32>,
        denied_session_pids: HashSet<u32>,
        denied_all_pids: HashSet<u32>,
        wow64_pids: HashSet<u32>,
        handle_pids: HashMap<usize, u32>,
        ops: Vec<MockOp>,
    }

    struct UnifiedMock {
        inner: Mutex<UnifiedMockState>,
        cv: Condvar,
    }

    impl UnifiedMock {
        fn new() -> Arc<Self> {
            let mut pages = BTreeMap::new();
            Self::map_bytes_into(&mut pages, MAIN_BASE, &build_pe64(0x8664, &[]));
            Self::map_bytes_into(
                &mut pages,
                KERNEL32_BASE,
                &build_pe64(
                    0x8664,
                    &[
                        (b"LoadLibraryW", LOAD_LIBRARY_W_RVA),
                        (b"FreeLibrary", FREE_LIBRARY_RVA),
                    ],
                ),
            );

            let valid_dll = build_pe64(0x8664, &[]);
            let mut local_files = HashMap::new();
            local_files.insert(r"C:\mods\agent.dll".to_owned(), valid_dll.clone());
            local_files.insert(r"C:\mods\mod_a.dll".to_owned(), valid_dll.clone());
            local_files.insert(r"C:\mods\mod_b.dll".to_owned(), valid_dll);

            let mut signaled = HashMap::new();
            signaled.insert(FAKE_LAUNCH_PROC.addr(), false);
            signaled.insert(FAKE_ATTACH_PROC.addr(), false);

            Arc::new(Self {
                inner: Mutex::new(UnifiedMockState {
                    last_error: 0,
                    alive: true,
                    exit_code: STILL_ACTIVE as u32,
                    creation_time: TARGET_CREATE_TIME,
                    pid: TARGET_PID,
                    primary_tid: TARGET_TID,
                    empty_module_snapshots_remaining: 0,
                    empty_process_snapshots_remaining: 0,
                    process_list: vec![(TARGET_PID, "TargetApp.exe".to_owned())],
                    proc_snap_cursor: 0,
                    modules: vec![
                        ProcessModule {
                            base: MAIN_BASE,
                            size: 0x3000,
                            name: "TargetApp.exe".to_owned(),
                            path: r"C:\Apps\TargetApp.exe".to_owned(),
                        },
                        ProcessModule {
                            base: KERNEL32_BASE,
                            size: 0x3000,
                            name: "kernel32.dll".to_owned(),
                            path: r"C:\Windows\System32\kernel32.dll".to_owned(),
                        },
                    ],
                    mod_snap_cursor: 0,
                    pages,
                    local_files,
                    next_sync_handle: 0x8000,
                    signaled,
                    event_names: HashMap::new(),
                    named_events: HashMap::new(),
                    process_handles: vec![FAKE_LAUNCH_PROC.addr(), FAKE_ATTACH_PROC.addr()],
                    next_remote_base: 0x0000_0200_0010_0000,
                    remote_regions: HashMap::new(),
                    suspend_count: 0,
                    thread_context: AlignedContext::full(),
                    next_remote_tid: 9001,
                    next_remote_thread_handle: 0x9000,
                    remote_thread_wait_override: VecDeque::new(),
                    remote_thread_exit_override: VecDeque::new(),
                    load_library_next_base: 0x0000_7FF9_1000_0000,
                    on_load_action: OnLoadAction::SignalReadyImmediate,
                    exit_on_primary_resume: None,
                    wait_multiple_calls: 0,
                    missing_pids: HashSet::new(),
                    denied_session_pids: HashSet::new(),
                    denied_all_pids: HashSet::new(),
                    wow64_pids: HashSet::new(),
                    handle_pids: HashMap::new(),
                    ops: Vec::new(),
                }),
                cv: Condvar::new(),
            })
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

        fn read_wide_string(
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

        /// Simulates target process exit from any thread, signaling ALL process and duplicated
        /// process handles and waking blocked `WaitForMultipleObjects` waiters immediately.
        fn simulate_target_exit(&self, exit_code: u32) {
            let mut st = self.inner.lock().expect("lock");
            st.alive = false;
            st.exit_code = exit_code;
            let handles = st.process_handles.clone();
            for h in handles {
                st.signaled.insert(h, true);
            }
            self.cv.notify_all();
        }

        /// Restores the mock target process to a fresh live state (alive, `STILL_ACTIVE`,
        /// unsignaled process handles) so a subsequent lifecycle cycle can attach to a live
        /// process after an earlier cycle terminated the previous target.
        fn reset_target_alive(&self) {
            let mut st = self.inner.lock().expect("lock");
            st.alive = true;
            st.exit_code = STILL_ACTIVE as u32;
            for h in [FAKE_LAUNCH_PROC.addr(), FAKE_ATTACH_PROC.addr()] {
                if !st.process_handles.contains(&h) {
                    st.process_handles.push(h);
                }
            }
            let handles = st.process_handles.clone();
            for h in handles {
                st.signaled.insert(h, false);
            }
        }

        fn signal_named_event(&self, name: &str) {
            let mut st = self.inner.lock().expect("lock");
            if let Some(&h) = st.named_events.get(name) {
                st.signaled.insert(h, true);
                self.cv.notify_all();
            }
        }

        fn ops(&self) -> Vec<MockOp> {
            self.inner.lock().expect("lock").ops.clone()
        }
    }

    #[derive(Clone)]
    struct UnifiedBackendHandle(Arc<UnifiedMock>);

    impl LaunchBackend for UnifiedBackendHandle {
        fn create_process(
            &self,
            _application_name: Option<&str>,
            _command_line: &str,
            _working_dir: Option<&str>,
            creation_flags: u32,
        ) -> Result<CreatedProcessInfo, u32> {
            let mut st = self.0.inner.lock().expect("lock");
            st.ops.push(MockOp::CreateProcess {
                flags: creation_flags,
            });
            Ok(CreatedProcessInfo {
                process_handle: FAKE_LAUNCH_PROC,
                thread_handle: FAKE_PRIMARY_THREAD,
                pid: st.pid,
                primary_tid: st.primary_tid,
            })
        }

        fn create_job_object(&self) -> Result<HANDLE, u32> {
            let mut st = self.0.inner.lock().expect("lock");
            st.ops.push(MockOp::CreateJob);
            Ok(FAKE_JOB)
        }

        unsafe fn set_job_kill_on_close(&self, _job: HANDLE) -> Result<(), u32> {
            Ok(())
        }

        unsafe fn assign_process_to_job(&self, _job: HANDLE, _process: HANDLE) -> Result<(), u32> {
            Ok(())
        }

        unsafe fn get_process_creation_time(&self, _process: HANDLE) -> Result<u64, u32> {
            Ok(self.0.inner.lock().expect("lock").creation_time)
        }

        unsafe fn resume_thread(&self, _thread: HANDLE) -> Result<u32, u32> {
            let mut st = self.0.inner.lock().expect("lock");
            st.ops.push(MockOp::ResumePrimaryThread);
            if let Some(code) = st.exit_on_primary_resume.take() {
                st.alive = false;
                st.exit_code = code;
                let handles = st.process_handles.clone();
                for h in handles {
                    st.signaled.insert(h, true);
                }
                self.0.cv.notify_all();
            }
            Ok(1)
        }

        unsafe fn terminate_process(&self, _process: HANDLE, exit_code: u32) -> Result<(), u32> {
            let mut st = self.0.inner.lock().expect("lock");
            st.ops.push(MockOp::TerminateProcess { exit_code });
            st.alive = false;
            st.exit_code = exit_code;
            let handles = st.process_handles.clone();
            for h in handles {
                st.signaled.insert(h, true);
            }
            self.0.cv.notify_all();
            Ok(())
        }

        unsafe fn terminate_job_object(&self, _job: HANDLE, exit_code: u32) -> Result<(), u32> {
            let mut st = self.0.inner.lock().expect("lock");
            st.ops.push(MockOp::TerminateJob { exit_code });
            st.alive = false;
            st.exit_code = exit_code;
            let handles = st.process_handles.clone();
            for h in handles {
                st.signaled.insert(h, true);
            }
            self.0.cv.notify_all();
            Ok(())
        }

        unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
            let mut st = self.0.inner.lock().expect("lock");
            if handle == FAKE_JOB {
                st.ops.push(MockOp::CloseJob(handle.addr()));
            }
            1
        }
    }

    impl SyncBackend for UnifiedBackendHandle {
        fn create_event(
            &self,
            _manual_reset: bool,
            initial_state: bool,
            name: Option<&str>,
        ) -> Result<(HANDLE, bool), u32> {
            let mut st = self.0.inner.lock().expect("lock");
            let h = st.next_sync_handle;
            st.next_sync_handle += 0x10;
            st.signaled.insert(h, initial_state);
            if let Some(n) = name {
                st.event_names.insert(h, n.to_owned());
                st.named_events.insert(n.to_owned(), h);
                st.ops.push(MockOp::CreateNamedEvent(n.to_owned()));
            }
            Ok((core::ptr::without_provenance_mut(h), false))
        }

        unsafe fn set_event(&self, handle: HANDLE) -> Result<(), u32> {
            let mut st = self.0.inner.lock().expect("lock");
            st.signaled.insert(handle.addr(), true);
            if let Some(name) = st.event_names.get(&handle.addr()).cloned() {
                st.ops.push(MockOp::SetEvent(name));
            }
            self.0.cv.notify_all();
            Ok(())
        }

        unsafe fn reset_event(&self, handle: HANDLE) -> Result<(), u32> {
            let mut st = self.0.inner.lock().expect("lock");
            st.signaled.insert(handle.addr(), false);
            Ok(())
        }

        unsafe fn wait_for_single_object(&self, handle: HANDLE, timeout_ms: u32) -> Result<u32, u32> {
            {
                let mut st = self.0.inner.lock().expect("lock");
                if st.process_handles.contains(&handle.addr()) && timeout_ms > 0 {
                    st.ops.push(MockOp::WaitStopGrace(timeout_ms));
                }
            }
            // SAFETY: Forwarded to `wait_for_multiple_objects` on 1-handle slice.
            unsafe { self.wait_for_multiple_objects(&[handle], false, timeout_ms) }
        }

        unsafe fn wait_for_multiple_objects(
            &self,
            handles: &[HANDLE],
            wait_all: bool,
            timeout_ms: u32,
        ) -> Result<u32, u32> {
            let mut st = self.0.inner.lock().expect("lock");
            st.wait_multiple_calls += 1;

            let check = |st: &UnifiedMockState| -> Option<u32> {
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
                    handles.iter().enumerate().find_map(|(i, h)| {
                        st.signaled
                            .get(&h.addr())
                            .copied()
                            .unwrap_or(false)
                            .then_some(WAIT_OBJECT_0 + i as u32)
                    })
                }
            };

            if let Some(code) = check(&st) {
                return Ok(code);
            }
            if timeout_ms == 0 {
                return Ok(WAIT_TIMEOUT);
            }
            if timeout_ms == INFINITE {
                loop {
                    st = self.0.cv.wait(st).expect("cv wait");
                    if let Some(code) = check(&st) {
                        return Ok(code);
                    }
                }
            } else {
                let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
                loop {
                    let now = Instant::now();
                    if now >= deadline {
                        return Ok(WAIT_TIMEOUT);
                    }
                    let (guard, res) = self
                        .0
                        .cv
                        .wait_timeout(st, deadline.saturating_duration_since(now))
                        .expect("cv wait_timeout");
                    st = guard;
                    if let Some(code) = check(&st) {
                        return Ok(code);
                    }
                    if res.timed_out() {
                        return Ok(WAIT_TIMEOUT);
                    }
                }
            }
        }

        unsafe fn duplicate_handle(
            &self,
            source_handle: HANDLE,
            _desired_access: u32,
            _inherit_handle: bool,
            _options: u32,
        ) -> Result<HANDLE, u32> {
            let mut st = self.0.inner.lock().expect("lock");
            let h = st.next_sync_handle;
            st.next_sync_handle += 0x10;
            let src_sig = st
                .signaled
                .get(&source_handle.addr())
                .copied()
                .unwrap_or(false);
            st.signaled.insert(h, src_sig);
            if st.process_handles.contains(&source_handle.addr()) {
                st.process_handles.push(h);
            }
            Ok(core::ptr::without_provenance_mut(h))
        }

        unsafe fn get_exit_code_process(&self, _handle: HANDLE) -> Result<u32, u32> {
            let st = self.0.inner.lock().expect("lock");
            Ok(if st.alive {
                STILL_ACTIVE as u32
            } else {
                st.exit_code
            })
        }

        unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
            let mut st = self.0.inner.lock().expect("lock");
            st.signaled.remove(&handle.addr());
            st.process_handles.retain(|&h| h != handle.addr());
            1
        }
    }

    impl LifecycleBackend for UnifiedBackendHandle {
        fn read_local_file(&self, path: &Path) -> Result<Vec<u8>, io::Error> {
            let key = path.to_string_lossy();
            self.0
                .inner
                .lock()
                .expect("lock")
                .local_files
                .get(key.as_ref())
                .cloned()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "mock file not found"))
        }

        fn sleep_ms(&self, _ms: u32) {}
    }

    impl ProcessBackend for UnifiedBackendHandle {
        fn open_process(&self, desired_access: u32, _inherit_handle: bool, pid: u32) -> HANDLE {
            let mut st = self.0.inner.lock().expect("lock");
            st.ops.push(MockOp::OpenProcess { pid });
            if st.missing_pids.contains(&pid) {
                st.last_error = ERROR_INVALID_PARAMETER;
                return core::ptr::null_mut();
            }
            if st.denied_all_pids.contains(&pid)
                || (st.denied_session_pids.contains(&pid) && desired_access != TARGET_QUERY_ACCESS)
            {
                st.last_error = ERROR_ACCESS_DENIED;
                return core::ptr::null_mut();
            }
            let h = if pid == st.pid {
                FAKE_ATTACH_PROC
            } else {
                core::ptr::without_provenance_mut(0x1_0000 + pid as usize)
            };
            st.handle_pids.insert(h.addr(), pid);
            h
        }

        unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
            let mut st = self.0.inner.lock().expect("lock");
            if handle != FAKE_SNAP {
                st.ops.push(MockOp::CloseProcessHandle(handle.addr()));
            }
            1
        }

        unsafe fn get_exit_code_process(&self, _handle: HANDLE, exit_code: &mut u32) -> BOOL {
            let st = self.0.inner.lock().expect("lock");
            *exit_code = if st.alive {
                STILL_ACTIVE as u32
            } else {
                st.exit_code
            };
            1
        }

        unsafe fn wait_for_single_object(&self, _handle: HANDLE, _timeout_ms: u32) -> u32 {
            let st = self.0.inner.lock().expect("lock");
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
            let st = self.0.inner.lock().expect("lock");
            creation.dwLowDateTime = st.creation_time as u32;
            creation.dwHighDateTime = (st.creation_time >> 32) as u32;
            *exit = FILETIME::default();
            *kernel = FILETIME::default();
            *user = FILETIME::default();
            1
        }

        unsafe fn is_wow64_process(&self, handle: HANDLE, is_wow64: &mut BOOL) -> BOOL {
            let st = self.0.inner.lock().expect("lock");
            let is_w = st
                .handle_pids
                .get(&handle.addr())
                .is_some_and(|pid| st.wow64_pids.contains(pid));
            *is_wow64 = i32::from(is_w);
            1
        }

        fn get_current_process_id(&self) -> u32 {
            1000
        }

        fn create_toolhelp32_snapshot(&self, _flags: u32, _pid: u32) -> HANDLE {
            let mut st = self.0.inner.lock().expect("lock");
            st.mod_snap_cursor = 0;
            st.proc_snap_cursor = 0;
            FAKE_SNAP
        }

        unsafe fn module32_first_w(&self, _snapshot: HANDLE, entry: &mut MODULEENTRY32W) -> BOOL {
            let mut st = self.0.inner.lock().expect("lock");
            if st.empty_module_snapshots_remaining > 0 {
                st.empty_module_snapshots_remaining -= 1;
                st.last_error = ERROR_NO_MORE_FILES;
                return 0;
            }
            if st.modules.is_empty() {
                st.last_error = ERROR_NO_MORE_FILES;
                return 0;
            }
            let m = st.modules[0].clone();
            st.mod_snap_cursor = 1;
            entry.modBaseAddr = core::ptr::without_provenance_mut(m.base as usize);
            entry.modBaseSize = m.size;
            UnifiedMock::fill_wide(&mut entry.szModule, &m.name);
            UnifiedMock::fill_wide(&mut entry.szExePath, &m.path);
            1
        }

        unsafe fn module32_next_w(&self, _snapshot: HANDLE, entry: &mut MODULEENTRY32W) -> BOOL {
            let mut st = self.0.inner.lock().expect("lock");
            if st.mod_snap_cursor >= st.modules.len() {
                st.last_error = ERROR_NO_MORE_FILES;
                return 0;
            }
            let m = st.modules[st.mod_snap_cursor].clone();
            st.mod_snap_cursor += 1;
            entry.modBaseAddr = core::ptr::without_provenance_mut(m.base as usize);
            entry.modBaseSize = m.size;
            UnifiedMock::fill_wide(&mut entry.szModule, &m.name);
            UnifiedMock::fill_wide(&mut entry.szExePath, &m.path);
            1
        }

        unsafe fn process32_first_w(
            &self,
            _snapshot: HANDLE,
            entry: &mut PROCESSENTRY32W,
        ) -> BOOL {
            let mut st = self.0.inner.lock().expect("lock");
            if st.empty_process_snapshots_remaining > 0 {
                st.empty_process_snapshots_remaining -= 1;
                st.last_error = ERROR_NO_MORE_FILES;
                return 0;
            }
            if st.process_list.is_empty() {
                st.last_error = ERROR_NO_MORE_FILES;
                return 0;
            }
            let (pid, name) = st.process_list[0].clone();
            st.proc_snap_cursor = 1;
            entry.th32ProcessID = pid;
            entry.th32ParentProcessID = 1000;
            UnifiedMock::fill_wide(&mut entry.szExeFile, &name);
            1
        }

        unsafe fn process32_next_w(
            &self,
            _snapshot: HANDLE,
            entry: &mut PROCESSENTRY32W,
        ) -> BOOL {
            let mut st = self.0.inner.lock().expect("lock");
            if st.proc_snap_cursor >= st.process_list.len() {
                st.last_error = ERROR_NO_MORE_FILES;
                return 0;
            }
            let (pid, name) = st.process_list[st.proc_snap_cursor].clone();
            st.proc_snap_cursor += 1;
            entry.th32ProcessID = pid;
            entry.th32ParentProcessID = 1000;
            UnifiedMock::fill_wide(&mut entry.szExeFile, &name);
            1
        }

        fn get_last_error(&self) -> u32 {
            self.0.inner.lock().expect("lock").last_error
        }
    }

    impl RemoteAllocBackend for UnifiedBackendHandle {
        unsafe fn virtual_alloc_ex(
            &self,
            _process: HANDLE,
            address: u64,
            size: usize,
            _alloc_type: u32,
            protect: u32,
        ) -> Result<u64, u32> {
            let mut st = self.0.inner.lock().expect("lock");
            let rounded = size.next_multiple_of(PAGE_SIZE_USIZE);
            let base = if address != 0 {
                address & !PAGE_MASK_U64
            } else {
                let b = st.next_remote_base;
                st.next_remote_base = b.wrapping_add(rounded as u64 + 0x10000);
                b
            };
            // Demand-zero committed region (pages fault into `st.pages` upon OS read/write).
            st.remote_regions.insert(base, (size, protect));
            st.ops.push(MockOp::RemoteAlloc(base));
            Ok(base)
        }

        unsafe fn virtual_protect_ex(
            &self,
            _process: HANDLE,
            address: u64,
            _size: usize,
            new_protect: u32,
        ) -> Result<u32, u32> {
            let mut st = self.0.inner.lock().expect("lock");
            for (&base, (sz, prot)) in st.remote_regions.iter_mut() {
                if address >= base && address < base + *sz as u64 {
                    let old = *prot;
                    *prot = new_protect;
                    return Ok(old);
                }
            }
            Err(ERROR_ACCESS_DENIED)
        }

        unsafe fn virtual_query_ex(
            &self,
            _process: HANDLE,
            address: u64,
        ) -> Result<RemoteMemoryInfo, u32> {
            let st = self.0.inner.lock().expect("lock");
            for (&base, &(sz, prot)) in &st.remote_regions {
                if address >= base && address < base + sz as u64 {
                    return Ok(RemoteMemoryInfo {
                        base_address: address & !PAGE_MASK_U64,
                        allocation_base: base,
                        allocation_protect: prot,
                        region_size: sz,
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
            let mut st = self.0.inner.lock().expect("lock");
            st.ops.push(MockOp::RemoteFree(address));
            if let Some((sz, _)) = st.remote_regions.remove(&address) {
                let pages = sz.div_ceil(PAGE_SIZE_USIZE);
                for p in 0..pages {
                    st.pages.remove(&(address + (p as u64) * PAGE_SIZE));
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
            let mut st = self.0.inner.lock().expect("lock");
            for (i, slot) in out.iter_mut().enumerate() {
                let va = address + i as u64;
                let page_va = va & !PAGE_MASK_U64;
                let off = (va & PAGE_MASK_U64) as usize;
                if let Some(page) = st.pages.get(&page_va) {
                    *slot = page[off];
                    continue;
                }
                let committed = st.remote_regions.iter().find_map(|(&b, &(sz, prot))| {
                    let rounded = sz.next_multiple_of(PAGE_SIZE_USIZE) as u64;
                    (va >= b && va < b + rounded).then_some(prot)
                });
                let Some(prot) = committed else {
                    return Err(299);
                };
                if (prot & 0xFF) == 0x01 || (prot & 0x100) != 0 {
                    return Err(998);
                }
                let page = st.pages.entry(page_va).or_insert([0u8; PAGE_SIZE_USIZE]);
                *slot = page[off];
            }
            Ok(out.len())
        }

        unsafe fn write_process_memory(
            &self,
            _process: HANDLE,
            address: u64,
            data: &[u8],
        ) -> Result<usize, u32> {
            let mut st = self.0.inner.lock().expect("lock");
            for (i, &byte) in data.iter().enumerate() {
                let va = address + i as u64;
                let page_va = va & !PAGE_MASK_U64;
                let off = (va & PAGE_MASK_U64) as usize;
                let committed = st.remote_regions.iter().find_map(|(&b, &(sz, prot))| {
                    let rounded = sz.next_multiple_of(PAGE_SIZE_USIZE) as u64;
                    (va >= b && va < b + rounded).then_some(prot)
                });
                if let Some(prot) = committed {
                    if (prot & 0x100) != 0 || matches!(prot & 0xFF, 0x01 | 0x02) {
                        return Err(998);
                    }
                    let page = st.pages.entry(page_va).or_insert([0u8; PAGE_SIZE_USIZE]);
                    page[off] = byte;
                } else if let Some(page) = st.pages.get_mut(&page_va) {
                    page[off] = byte;
                } else {
                    return Err(299);
                }
            }
            Ok(data.len())
        }
    }

    impl ThreadBackend for UnifiedBackendHandle {
        fn open_thread(
            &self,
            _desired_access: u32,
            _inherit_handle: bool,
            _tid: u32,
        ) -> Result<HANDLE, u32> {
            Ok(FAKE_CTRL_THREAD)
        }

        unsafe fn close_handle(&self, _handle: HANDLE) -> BOOL {
            1
        }

        unsafe fn suspend_thread(&self, _handle: HANDLE) -> Result<u32, u32> {
            let mut st = self.0.inner.lock().expect("lock");
            let prev = st.suspend_count;
            st.suspend_count += 1;
            Ok(prev)
        }

        unsafe fn resume_thread(&self, _handle: HANDLE) -> Result<u32, u32> {
            let mut st = self.0.inner.lock().expect("lock");
            let prev = st.suspend_count;
            st.suspend_count = st.suspend_count.saturating_sub(1);
            st.ops.push(MockOp::ResumeCtrlThread);
            Ok(prev)
        }

        unsafe fn get_thread_context(
            &self,
            _handle: HANDLE,
            ctx: &mut AlignedContext,
        ) -> Result<(), u32> {
            let st = self.0.inner.lock().expect("lock");
            let flags = ctx.ContextFlags;
            *ctx = st.thread_context;
            ctx.ContextFlags = flags;
            Ok(())
        }

        unsafe fn set_thread_context(
            &self,
            _handle: HANDLE,
            ctx: &AlignedContext,
        ) -> Result<(), u32> {
            self.0.inner.lock().expect("lock").thread_context = *ctx;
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
            let mut spawn_bg: Option<(Arc<UnifiedMock>, OnLoadAction, Option<String>)> = None;
            let (handle, tid) = {
                let mut st = self.0.inner.lock().expect("lock");
                let tid = st.next_remote_tid;
                st.next_remote_tid += 1;
                let raw = st.next_remote_thread_handle;
                st.next_remote_thread_handle += 0x10;
                let handle = core::ptr::without_provenance_mut(raw);

                if start_address == KERNEL32_BASE + u64::from(LOAD_LIBRARY_W_RVA) {
                    let path = UnifiedMock::read_wide_string(&st.pages, parameter);
                    st.ops.push(MockOp::LoadLibrary(path.clone()));
                    let action = st.on_load_action.clone();
                    match action {
                        OnLoadAction::TimeoutLoadLibrary => {
                            st.remote_thread_wait_override.push_back(Ok(WAIT_TIMEOUT));
                        }
                        _ => {
                            let base = st.load_library_next_base;
                            st.load_library_next_base += 0x10_0000;
                            let name = path
                                .rsplit(['\\', '/'])
                                .next()
                                .unwrap_or(&path)
                                .to_owned();
                            st.modules.push(ProcessModule {
                                base,
                                size: 0x2000,
                                name,
                                path,
                            });
                            st.remote_thread_exit_override.push_back(base as u32);

                            // Find most recently created ready event name for signaling.
                            let ready_name = st
                                .ops
                                .iter()
                                .rev()
                                .find_map(|op| match op {
                                    MockOp::CreateNamedEvent(n) if n.contains("ready") => {
                                        Some(n.clone())
                                    }
                                    _ => None,
                                });
                            match action {
                                OnLoadAction::SignalReadyImmediate => {
                                    if let Some(ref rn) = ready_name
                                        && let Some(&ev_h) = st.named_events.get(rn)
                                    {
                                        st.signaled.insert(ev_h, true);
                                        self.0.cv.notify_all();
                                    }
                                }
                                OnLoadAction::SignalReadyAfterMs(_)
                                | OnLoadAction::ExitTargetDuringWait(_) => {
                                    spawn_bg = Some((Arc::clone(&self.0), action, ready_name));
                                }
                                OnLoadAction::NeverSignalReady
                                | OnLoadAction::TimeoutLoadLibrary => {}
                            }
                        }
                    }
                } else if start_address == KERNEL32_BASE + u64::from(FREE_LIBRARY_RVA) {
                    st.ops.push(MockOp::FreeLibrary(parameter));
                    st.modules.retain(|m| m.base != parameter);
                    st.remote_thread_exit_override.push_back(1);
                }
                (handle, tid)
            };

            if let Some((mock, action, ready_name)) = spawn_bg {
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(10));
                    match action {
                        OnLoadAction::SignalReadyAfterMs(_) => {
                            if let Some(rn) = ready_name {
                                mock.signal_named_event(&rn);
                            }
                        }
                        OnLoadAction::ExitTargetDuringWait(code) => {
                            mock.simulate_target_exit(code);
                        }
                        _ => {}
                    }
                });
            }

            Ok((handle, tid))
        }

        unsafe fn wait_for_single_object(
            &self,
            _handle: HANDLE,
            _timeout_ms: u32,
        ) -> Result<u32, u32> {
            Ok(self
                .0
                .inner
                .lock()
                .expect("lock")
                .remote_thread_wait_override
                .pop_front()
                .unwrap_or(Ok(WAIT_OBJECT_0))?)
        }

        unsafe fn get_exit_code_thread(&self, _handle: HANDLE) -> Result<u32, u32> {
            Ok(self
                .0
                .inner
                .lock()
                .expect("lock")
                .remote_thread_exit_override
                .pop_front()
                .unwrap_or(0))
        }
    }

    impl SessionBackend for UnifiedBackendHandle {
        unsafe fn resolve_process_cr3(
            &self,
            _kernel: &KernelState,
            pid: u32,
        ) -> Result<ResolvedProcess, ProcessResolveError> {
            Ok(ResolvedProcess {
                pid,
                eprocess: TARGET_EPROCESS,
                cr3: TARGET_CR3,
                raw_directory_table_base: TARGET_CR3 | 0x0018,
            })
        }

        unsafe fn translate_va(&self, cr3: u64, va: u64) -> u64 {
            let st = self.0.inner.lock().expect("lock");
            let page_va = va & !PAGE_MASK_U64;
            if cr3 == TARGET_CR3 && st.pages.contains_key(&page_va) {
                0x0000_0002_0000_0000 | (page_va & 0x0FFF_FFFF)
            } else {
                0
            }
        }

        unsafe fn mem_read(
            &self,
            _writer_cr3: u64,
            target_cr3: u64,
            target_addr: u64,
            out: &mut [u8],
        ) -> Result<(), MemOpError> {
            let st = self.0.inner.lock().expect("lock");
            if target_cr3 != TARGET_CR3 {
                return Err(MemOpError {
                    kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed),
                    status: Some(HcMemStatus::TargetTranslationFailed),
                    raw_response: MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0),
                    bytes_transferred: 0,
                });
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
            _writer_cr3: u64,
            target_cr3: u64,
            target_addr: u64,
            data: &[u8],
        ) -> Result<(), MemOpError> {
            let mut st = self.0.inner.lock().expect("lock");
            if target_cr3 != TARGET_CR3 {
                return Err(MemOpError {
                    kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed),
                    status: Some(HcMemStatus::TargetTranslationFailed),
                    raw_response: MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0),
                    bytes_transferred: 0,
                });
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

        fn sleep_ms(&self, _ms: u32) {}
    }

    fn run_with_unified<R>(mock: &Arc<UnifiedMock>, f: impl FnOnce() -> R) -> R {
        let handle = UnifiedBackendHandle(Arc::clone(mock));
        with_backends(Arc::new(handle.clone()), Rc::new(handle), f)
    }

    // ------------------------------------------------------------------------
    // Tests
    // ------------------------------------------------------------------------

    #[test]
    fn sha256_matches_nist_vectors_and_hex_round_trip() {
        assert_eq!(
            format_sha256_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            format_sha256_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            format_sha256_hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        let digest = sha256(b"palepale");
        let hex = format_sha256_hex(&digest);
        assert_eq!(parse_sha256_hex(&hex), Some(digest));
        assert_eq!(parse_sha256_hex(&hex.to_uppercase()), Some(digest));
        assert_eq!(parse_sha256_hex("short"), None);
        assert_eq!(parse_sha256_hex(&"z".repeat(64)), None);
    }

    #[test]
    fn launch_and_establish_success_and_early_exit() {
        let kernel = test_kernel();

        // Part A: Launch suspended with job, delayed main image, open_with_handle (zero OpenProcess),
        // and terminate-on-close teardown.
        let mock = UnifiedMock::new();
        mock.inner.lock().expect("lock").empty_module_snapshots_remaining = 2;

        run_with_unified(&mock, || {
            let mut ctrl = LifecycleController::new();
            assert_eq!(ctrl.phase(), LifecyclePhase::Idle);

            let spec = LaunchSpec::new(r"C:\Apps\TargetApp.exe")
                .suspended(true)
                .with_kill_on_close_job(true);
            let snap = ctrl
                .launch_and_establish(&kernel, &spec, LifecyclePolicy::terminate_on_close(), 500)
                .expect("launch_and_establish");

            assert_eq!(snap.phase, LifecyclePhase::SessionReady);
            assert!(snap.launched_by_controller);
            assert_eq!(snap.pid, Some(TARGET_PID));
            assert_eq!(snap.primary_tid, Some(TARGET_TID));
            assert_eq!(snap.creation_time, Some(TARGET_CREATE_TIME));
            assert_eq!(snap.session.as_ref().map(|s| s.cr3), Some(TARGET_CR3));

            let events = ctrl.poll_events();
            assert!(events.contains(&LifecycleEvent::ProcessLaunched {
                pid: TARGET_PID,
                primary_tid: TARGET_TID,
                creation_time: TARGET_CREATE_TIME,
            }));
            assert!(events.contains(&LifecycleEvent::SessionEstablished {
                pid: TARGET_PID,
                cr3: TARGET_CR3,
                main_module: "TargetApp.exe".to_owned(),
            }));

            // Zero OpenProcess calls — used `open_with_handle` directly!
            let ops = mock.ops();
            assert!(ops.contains(&MockOp::ResumePrimaryThread));
            assert!(
                !ops.iter().any(|op| matches!(op, MockOp::OpenProcess { .. })),
                "launch_and_establish must open session via open_with_handle without OpenProcess"
            );

            let report = ctrl.teardown();
            assert!(!report.already_closed);
            assert!(report.monitor_joined);
            assert!(report.target_alive);
            assert!(report.terminated_target);
            assert!(report.job_closed);
            assert_eq!(ctrl.phase(), LifecyclePhase::Closed);
            assert_eq!(active_session_pid(), None);
        });

        // Part B: Early exit right after resuming primary thread -> TargetExitedEarly + TargetExited phase.
        let early_mock = UnifiedMock::new();
        early_mock.inner.lock().expect("lock").exit_on_primary_resume = Some(0xDEAD);

        run_with_unified(&early_mock, || {
            let mut ctrl = LifecycleController::new();
            let spec = LaunchSpec::new(r"C:\Apps\Crasher.exe")
                .suspended(true)
                .with_kill_on_close_job(true);
            let err = ctrl
                .launch_and_establish(&kernel, &spec, LifecyclePolicy::terminate_on_close(), 500)
                .unwrap_err();
            assert_eq!(
                err,
                LifecycleError::TargetExitedEarly {
                    pid: TARGET_PID,
                    exit_code: Some(0xDEAD),
                }
            );
            assert_eq!(ctrl.phase(), LifecyclePhase::TargetExited);
            let events = ctrl.poll_events();
            assert!(events.contains(&LifecycleEvent::TargetExited {
                pid: TARGET_PID,
                exit_code: Some(0xDEAD),
            }));
            assert_eq!(active_session_pid(), None);

            let report = ctrl.teardown();
            assert!(!report.target_alive);
            assert!(!report.terminated_target);
            assert_eq!(ctrl.phase(), LifecyclePhase::Closed);
        });
    }

    #[test]
    fn attach_and_establish_by_pid_and_by_name_with_detach_policy() {
        let kernel = test_kernel();

        // Part A: Attach by process name with delayed process appearance.
        let mock = UnifiedMock::new();
        mock.inner
            .lock()
            .expect("lock")
            .empty_process_snapshots_remaining = 1;

        run_with_unified(&mock, || {
            let mut ctrl = LifecycleController::new();
            let snap = ctrl
                .attach_and_establish(
                    &kernel,
                    &AttachTarget::Name("targetapp".to_owned()),
                    500,
                )
                .expect("attach by name");
            assert_eq!(snap.phase, LifecyclePhase::SessionReady);
            assert!(!snap.launched_by_controller);
            assert_eq!(snap.pid, Some(TARGET_PID));

            let report = ctrl.teardown();
            assert!(report.monitor_joined);
            assert!(report.target_alive);
            assert!(!report.terminated_target);
            assert!(!report.job_closed);
            assert_eq!(ctrl.phase(), LifecyclePhase::Closed);
            assert!(
                !mock
                    .ops()
                    .iter()
                    .any(|op| matches!(op, MockOp::TerminateProcess { .. } | MockOp::TerminateJob { .. }))
            );
        });

        // Part B: Attach by explicit PID.
        let mock_pid = UnifiedMock::new();
        run_with_unified(&mock_pid, || {
            let mut ctrl = LifecycleController::new();
            let snap = ctrl
                .attach_and_establish(&kernel, &AttachTarget::Pid(TARGET_PID), 500)
                .expect("attach by pid");
            assert_eq!(snap.phase, LifecyclePhase::SessionReady);
            assert_eq!(snap.pid, Some(TARGET_PID));
            let _ = ctrl.teardown();
        });

        // Part C: Ambiguous process name faults immediately.
        let ambig = UnifiedMock::new();
        ambig.inner.lock().expect("lock").process_list = vec![
            (100, "dup.exe".to_owned()),
            (200, "DUP.EXE".to_owned()),
        ];
        run_with_unified(&ambig, || {
            let mut ctrl = LifecycleController::new();
            let err = ctrl
                .attach_and_establish(&kernel, &AttachTarget::Name("dup.exe".to_owned()), 500)
                .unwrap_err();
            assert_eq!(
                err,
                LifecycleError::Process(ProcessError::AmbiguousProcessName {
                    name: "dup.exe".to_owned(),
                    pids: vec![100, 200],
                })
            );
            assert_eq!(ctrl.phase(), LifecyclePhase::Faulted);
        });
    }

    #[test]
    fn load_and_await_ready_prevalidation_success_cancel_and_target_exit_during_wait() {
        let kernel = test_kernel();

        // Part A: Pre-validation rejections + valid SHA-256 + async ready signal -> Active.
        let mock = UnifiedMock::new();
        {
            let mut st = mock.inner.lock().expect("lock");
            st.local_files
                .insert(r"C:\mods\not_pe.dll".to_owned(), b"not a pe file".to_vec());
            st.local_files
                .insert(r"C:\mods\arm64.dll".to_owned(), build_pe64(0xAA64, &[]));
            st.on_load_action = OnLoadAction::SignalReadyAfterMs(10);
        }
        let expected_hash = sha256(
            mock.inner
                .lock()
                .expect("lock")
                .local_files
                .get(r"C:\mods\agent.dll")
                .expect("agent bytes"),
        );

        run_with_unified(&mock, || {
            let mut ctrl = LifecycleController::new();
            let _ = ctrl
                .attach_and_establish(&kernel, &AttachTarget::Pid(TARGET_PID), 500)
                .expect("attach");

            // Invalid PE, ARM64 PE, and SHA-256 mismatch all fail locally without leaving SessionReady.
            assert!(matches!(
                ctrl.load_and_await_ready(&ModuleLoadSpec::new(r"C:\mods\not_pe.dll")),
                Err(LifecycleError::InvalidModuleImage { .. })
            ));
            assert!(matches!(
                ctrl.load_and_await_ready(&ModuleLoadSpec::new(r"C:\mods\arm64.dll")),
                Err(LifecycleError::InvalidModuleImage { .. })
            ));
            assert!(matches!(
                ctrl.load_and_await_ready(
                    &ModuleLoadSpec::new(r"C:\mods\agent.dll").with_expected_sha256([0xAA; 32])
                ),
                Err(LifecycleError::ModuleHashMismatch { .. })
            ));
            assert_eq!(ctrl.phase(), LifecyclePhase::SessionReady);
            assert!(
                !mock
                    .ops()
                    .iter()
                    .any(|op| matches!(op, MockOp::CreateNamedEvent(_) | MockOp::LoadLibrary(_)))
            );

            // Valid PE32+ x64 + matching SHA-256 succeeds and transitions to Active.
            let loaded = ctrl
                .load_and_await_ready(
                    &ModuleLoadSpec::new(r"C:\mods\agent.dll")
                        .with_expected_sha256(expected_hash)
                        .with_ready_event_name("Local\\custom_ready")
                        .with_stop_event_name("Local\\custom_stop")
                        .with_ready_timeout_ms(1_000),
                )
                .expect("load_and_await_ready");
            assert_eq!(loaded.record.name, "agent.dll");
            assert_eq!(loaded.ready_event_name, "Local\\custom_ready");
            assert_eq!(loaded.stop_event_name, "Local\\custom_stop");
            assert_eq!(loaded.sha256, expected_hash);
            assert_eq!(ctrl.phase(), LifecyclePhase::Active);

            let events = ctrl.poll_events();
            assert!(events.contains(&LifecycleEvent::ModuleReady {
                name: "agent.dll".to_owned(),
                handle: loaded.record.handle,
                ready_event: "Local\\custom_ready".to_owned(),
                stop_event: "Local\\custom_stop".to_owned(),
            }));

            let _ = ctrl.teardown();
        });

        // Part B: Target exits during ready wait -> TargetExitedDuringWait, teardown skips remote ops.
        let exit_mock = UnifiedMock::new();
        exit_mock.inner.lock().expect("lock").on_load_action =
            OnLoadAction::ExitTargetDuringWait(0xC000_0005);

        run_with_unified(&exit_mock, || {
            let mut ctrl = LifecycleController::new();
            let _ = ctrl
                .attach_and_establish(&kernel, &AttachTarget::Pid(TARGET_PID), 500)
                .expect("attach");
            let err = ctrl
                .load_and_await_ready(
                    &ModuleLoadSpec::new(r"C:\mods\agent.dll").with_ready_timeout_ms(1_000),
                )
                .unwrap_err();
            assert_eq!(
                err,
                LifecycleError::TargetExitedDuringWait {
                    pid: TARGET_PID,
                    exit_code: Some(0xC000_0005),
                }
            );
            assert_eq!(ctrl.phase(), LifecyclePhase::TargetExited);

            let report = ctrl.teardown();
            assert!(!report.target_alive);
            assert!(!report.stop_signaled);
            let sess = report.session_report.expect("session report");
            assert!(sess.skipped_remote_ops);
            assert!(sess.unloaded_modules.is_empty());
        });

        // Part C: Cancel handle wakes ready wait cleanly and marks session tainted.
        let cancel_mock = UnifiedMock::new();
        cancel_mock.inner.lock().expect("lock").on_load_action = OnLoadAction::NeverSignalReady;

        run_with_unified(&cancel_mock, || {
            let mut ctrl = LifecycleController::new();
            let _ = ctrl
                .attach_and_establish(&kernel, &AttachTarget::Pid(TARGET_PID), 500)
                .expect("attach");
            let cancel = ctrl.cancel_handle().expect("cancel handle");
            let canceler = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(10));
                let _ = cancel.cancel();
            });
            let err = ctrl
                .load_and_await_ready(
                    &ModuleLoadSpec::new(r"C:\mods\agent.dll").with_ready_timeout_ms(1_000),
                )
                .unwrap_err();
            let _ = canceler.join();
            assert_eq!(err, LifecycleError::Canceled);
            assert_eq!(ctrl.phase(), LifecyclePhase::Faulted);
            assert!(ctrl.is_tainted());
            let _ = ctrl.teardown();
        });
    }

    #[test]
    fn tainted_ready_timeout_skips_unload_and_remote_free_on_teardown() {
        let kernel = test_kernel();
        let mock = UnifiedMock::new();
        mock.inner.lock().expect("lock").on_load_action = OnLoadAction::NeverSignalReady;

        run_with_unified(&mock, || {
            let mut ctrl = LifecycleController::new();
            let _ = ctrl
                .launch_and_establish(
                    &kernel,
                    &LaunchSpec::new(r"C:\Apps\TargetApp.exe").with_kill_on_close_job(true),
                    LifecyclePolicy::terminate_on_close(),
                    500,
                )
                .expect("launch");

            // Also allocate a tracked remote region to verify tainted teardown skips VirtualFreeEx too.
            let _ = ctrl
                .session_mut()
                .expect("active session")
                .alloc_region(0x1000, PAGE_READWRITE)
                .expect("alloc");

            let err = ctrl
                .load_and_await_ready(
                    &ModuleLoadSpec::new(r"C:\mods\agent.dll").with_ready_timeout_ms(20),
                )
                .unwrap_err();
            assert_eq!(
                err,
                LifecycleError::ReadyTimeout {
                    module: "agent.dll".to_owned(),
                    timeout_ms: 20,
                }
            );
            assert_eq!(ctrl.phase(), LifecyclePhase::Faulted);
            assert!(ctrl.is_tainted());

            let events = ctrl.poll_events();
            assert!(events.iter().any(|e| matches!(e, LifecycleEvent::Tainted { .. })));

            mock.inner.lock().expect("lock").ops.clear();
            let report = ctrl.teardown();
            assert!(report.monitor_joined);
            assert!(report.target_alive);
            assert!(!report.stop_signaled);
            assert!(report.terminated_target);
            assert!(report.job_closed);
            let sess = report.session_report.expect("session report");
            assert!(sess.tainted);
            assert!(sess.skipped_tainted);
            assert!(sess.unloaded_modules.is_empty());
            assert!(sess.freed_regions.is_empty());

            // Confirm ZERO FreeLibrary and ZERO RemoteFree calls occurred during teardown!
            let ops = mock.ops();
            assert!(!ops.iter().any(|op| matches!(op, MockOp::FreeLibrary(_))));
            assert!(!ops.iter().any(|op| matches!(op, MockOp::RemoteFree(_))));
            assert!(ops.iter().any(|op| matches!(op, MockOp::TerminateJob { .. })));
        });
    }

    #[test]
    fn teardown_is_idempotent_and_runs_stop_grace_wait_then_lifo_unload_and_free() {
        let kernel = test_kernel();
        let mock = UnifiedMock::new();

        run_with_unified(&mock, || {
            let mut ctrl = LifecycleController::new();
            let _ = ctrl
                .launch_and_establish(
                    &kernel,
                    &LaunchSpec::new(r"C:\Apps\TargetApp.exe").with_kill_on_close_job(true),
                    LifecyclePolicy::terminate_on_close().with_stop_timeout_ms(15),
                    500,
                )
                .expect("launch");

            let m_a = ctrl
                .load_and_await_ready(
                    &ModuleLoadSpec::new(r"C:\mods\mod_a.dll")
                        .with_ready_event_name("Local\\ready_a")
                        .with_stop_event_name("Local\\stop_a"),
                )
                .expect("load mod_a");
            let m_b = ctrl
                .load_and_await_ready(
                    &ModuleLoadSpec::new(r"C:\mods\mod_b.dll")
                        .with_ready_event_name("Local\\ready_b")
                        .with_stop_event_name("Local\\stop_b"),
                )
                .expect("load mod_b");

            let r1 = ctrl
                .session_mut()
                .expect("session")
                .alloc_region(0x1000, PAGE_READWRITE)
                .expect("r1");
            let r2 = ctrl
                .session_mut()
                .expect("session")
                .alloc_region(0x2000, PAGE_READWRITE)
                .expect("r2");
            let _ = ctrl
                .session_mut()
                .expect("session")
                .suspend_thread(888)
                .expect("suspend");

            mock.inner.lock().expect("lock").ops.clear();
            let report = ctrl.teardown();
            assert!(!report.already_closed);
            assert!(report.monitor_joined);
            assert!(report.target_alive);
            assert!(report.stop_signaled);
            assert_eq!(report.stop_wait_outcome, Some(WaitOutcome::Timeout));
            assert!(report.terminated_target);
            assert!(report.job_closed);

            let sess = report.session_report.expect("session report");
            assert!(sess.thread_restored);
            assert!(!sess.tainted);
            assert!(!sess.skipped_tainted);
            assert_eq!(sess.unloaded_modules, vec![m_b.record.clone(), m_a.record.clone()]);
            assert_eq!(sess.freed_regions, vec![r2, r1]);

            // Verify exact causal sequence in backend op log:
            // SetEvent(stop_b) -> SetEvent(stop_a) -> WaitStopGrace(15) -> ResumeCtrlThread
            // -> FreeLibrary(mod_b) -> FreeLibrary(mod_a) -> RemoteFree(r2) -> RemoteFree(r1)
            // -> CloseProcessHandle -> TerminateJob -> CloseJob.
            let ops = mock.ops();
            let pos = |pred: &dyn Fn(&MockOp) -> bool| {
                ops.iter().position(pred).expect("expected op missing")
            };
            let i_stop_b = pos(&|o| matches!(o, MockOp::SetEvent(n) if n == "Local\\stop_b"));
            let i_stop_a = pos(&|o| matches!(o, MockOp::SetEvent(n) if n == "Local\\stop_a"));
            let i_wait = pos(&|o| matches!(o, MockOp::WaitStopGrace(15)));
            let i_resume = pos(&|o| matches!(o, MockOp::ResumeCtrlThread));
            let i_free_b = pos(&|o| matches!(o, MockOp::FreeLibrary(h) if *h == m_b.record.handle));
            let i_free_a = pos(&|o| matches!(o, MockOp::FreeLibrary(h) if *h == m_a.record.handle));
            let i_r2 = pos(&|o| matches!(o, MockOp::RemoteFree(a) if *a == r2));
            let i_r1 = pos(&|o| matches!(o, MockOp::RemoteFree(a) if *a == r1));
            let i_close_proc = pos(&|o| matches!(o, MockOp::CloseProcessHandle(_)));
            let i_term_job = pos(&|o| matches!(o, MockOp::TerminateJob { .. }));
            let i_close_job = pos(&|o| matches!(o, MockOp::CloseJob(_)));

            assert!(i_stop_b < i_stop_a);
            assert!(i_stop_a < i_wait);
            assert!(i_wait < i_resume);
            assert!(i_resume < i_free_b);
            assert!(i_free_b < i_free_a);
            assert!(i_free_a < i_r2);
            assert!(i_r2 < i_r1);
            assert!(i_r1 < i_close_proc);
            assert!(i_close_proc < i_term_job);
            assert!(i_term_job < i_close_job);

            // Second teardown is an idempotent no-op producing zero backend ops.
            mock.inner.lock().expect("lock").ops.clear();
            let second = ctrl.teardown();
            assert!(second.already_closed);
            assert!(mock.ops().is_empty());

            // Closed controller can be explicitly reset to Idle for a fresh lifecycle cycle.
            assert!(ctrl.reset_if_closed());
            assert_eq!(ctrl.phase(), LifecyclePhase::Idle);
            assert!(!ctrl.reset_if_closed());
            assert!(ctrl.poll_events().is_empty());

            // Teardown above terminated the launched target via the kill-on-close job; bring a
            // fresh live target online in the mock before re-attaching.
            mock.reset_target_alive();
            let snap2 = ctrl
                .attach_and_establish(&kernel, &AttachTarget::Pid(TARGET_PID), 500)
                .expect("re-attach after reset_if_closed");
            assert_eq!(snap2.phase, LifecyclePhase::SessionReady);
            assert_eq!(ctrl.phase(), LifecyclePhase::SessionReady);
            assert!(!ctrl.reset_if_closed());
            let report2 = ctrl.teardown();
            assert!(!report2.already_closed);
            assert!(report2.monitor_joined);
            assert!(report2.target_alive);
            assert!(!report2.terminated_target);
            assert_eq!(ctrl.phase(), LifecyclePhase::Closed);
        });
    }

    #[test]
    fn exit_monitor_fires_without_busy_polling_and_flips_phase() {
        let kernel = test_kernel();
        let mock = UnifiedMock::new();

        run_with_unified(&mock, || {
            let mut ctrl = LifecycleController::new();
            let _ = ctrl
                .attach_and_establish(&kernel, &AttachTarget::Pid(TARGET_PID), 500)
                .expect("attach");
            let _ = ctrl
                .load_and_await_ready(&ModuleLoadSpec::new(r"C:\mods\agent.dll"))
                .expect("load");
            assert_eq!(ctrl.phase(), LifecyclePhase::Active);
            let _ = ctrl.poll_events();

            // Wait briefly and confirm the exit monitor is blocked on a single WaitForMultipleObjects
            // call (NOT spinning in a busy polling loop!).
            std::thread::sleep(Duration::from_millis(20));
            let waits_before = mock.inner.lock().expect("lock").wait_multiple_calls;
            std::thread::sleep(Duration::from_millis(20));
            let waits_after = mock.inner.lock().expect("lock").wait_multiple_calls;
            assert_eq!(
                waits_before, waits_after,
                "exit monitor must block with zero busy polling"
            );

            // Simulate asynchronous target exit from another thread.
            mock.simulate_target_exit(0x1337);

            // Wait bounded time for the exit monitor thread to publish the event and flip phase.
            let deadline = Instant::now() + Duration::from_secs(2);
            while ctrl.phase() != LifecyclePhase::TargetExited && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(ctrl.phase(), LifecyclePhase::TargetExited);

            let events = ctrl.poll_events();
            assert!(events.contains(&LifecycleEvent::TargetExited {
                pid: TARGET_PID,
                exit_code: Some(0x1337),
            }));

            // Loading another module after TargetExited is refused immediately.
            assert_eq!(
                ctrl.load_and_await_ready(&ModuleLoadSpec::new(r"C:\mods\mod_a.dll"))
                    .unwrap_err(),
                LifecycleError::TargetExited {
                    pid: TARGET_PID,
                    exit_code: Some(0x1337),
                }
            );

            // Teardown joins monitor and skips all remote ops cleanly.
            mock.inner.lock().expect("lock").ops.clear();
            let report = ctrl.teardown();
            assert!(report.monitor_joined);
            assert!(!report.target_alive);
            assert!(!report.stop_signaled);
            let sess = report.session_report.expect("session report");
            assert!(sess.skipped_remote_ops);
            assert!(!mock.ops().iter().any(|op| matches!(op, MockOp::FreeLibrary(_))));
        });
    }

    #[test]
    fn drop_safety_cleans_up_on_normal_drop_unwind_and_outside_tls_scope() {
        let kernel = test_kernel();

        // 1. Normal scope drop without explicit `teardown()` runs full teardown.
        let mock1 = UnifiedMock::new();
        run_with_unified(&mock1, || {
            let mut ctrl = LifecycleController::new();
            let _ = ctrl
                .launch_and_establish(
                    &kernel,
                    &LaunchSpec::new(r"C:\Apps\TargetApp.exe").with_kill_on_close_job(true),
                    LifecyclePolicy::terminate_on_close().with_stop_timeout_ms(0),
                    500,
                )
                .expect("launch");
            let _ = ctrl
                .load_and_await_ready(&ModuleLoadSpec::new(r"C:\mods\agent.dll"))
                .expect("load");
            drop(ctrl);
        });
        assert_eq!(active_session_pid(), None);
        assert!(mock1.ops().iter().any(|op| matches!(op, MockOp::FreeLibrary(_))));
        assert!(mock1.ops().iter().any(|op| matches!(op, MockOp::CloseJob(_))));

        // 2. Panic unwind cleans up monitor, session, and job without leaking slot or handles.
        let mock2 = UnifiedMock::new();
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            run_with_unified(&mock2, || {
                let mut ctrl = LifecycleController::new();
                let _ = ctrl
                    .launch_and_establish(
                        &kernel,
                        &LaunchSpec::new(r"C:\Apps\TargetApp.exe").with_kill_on_close_job(true),
                        LifecyclePolicy::terminate_on_close().with_stop_timeout_ms(0),
                        500,
                    )
                    .expect("launch");
                panic!("simulated panic while lifecycle controller is active");
            });
        }));
        assert!(unwound.is_err());
        assert_eq!(active_session_pid(), None);
        assert!(mock2.ops().iter().any(|op| matches!(op, MockOp::CloseJob(_))));

        // 3. Controller moved OUT of TLS mock scope still tears down cleanly on drop!
        let mock3 = UnifiedMock::new();
        let escaped = run_with_unified(&mock3, || {
            let mut ctrl = LifecycleController::new();
            let _ = ctrl
                .launch_and_establish(
                    &kernel,
                    &LaunchSpec::new(r"C:\Apps\TargetApp.exe").with_kill_on_close_job(true),
                    LifecyclePolicy::terminate_on_close().with_stop_timeout_ms(0),
                    500,
                )
                .expect("launch");
            let _ = ctrl
                .load_and_await_ready(&ModuleLoadSpec::new(r"C:\mods\agent.dll"))
                .expect("load");
            ctrl
        });
        assert_eq!(active_session_pid(), Some(TARGET_PID));
        drop(escaped);
        assert_eq!(active_session_pid(), None);
        assert!(mock3.ops().iter().any(|op| matches!(op, MockOp::CloseJob(_))));

        // 4. Absent TLS backend fails closed on `LifecycleController::new()`.
        let absent = catch_unwind(|| {
            let _ = LifecycleController::new();
        });
        let payload = absent.expect_err("must panic without installed backend");
        let text = payload
            .downcast_ref::<&'static str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("");
        assert!(text.contains(ABSENT_BACKEND_PANIC), "got: {text}");

        #[cfg(not(miri))]
        retain_native_backend();
    }

    #[test]
    fn dry_run_launch_attach_and_load_validate_read_only_without_spawning_or_mutating() {
        let mock = UnifiedMock::new();
        {
            let mut st = mock.inner.lock().expect("lock");
            st.local_files
                .insert(r"C:\Apps\TargetApp.exe".to_owned(), build_pe64(0x8664, &[]));
            st.local_files
                .insert(r"C:\Apps\Wow64App.exe".to_owned(), build_pe32_x86());
            st.local_files
                .insert(r"C:\Apps\Arm64App.exe".to_owned(), build_pe64(0xAA64, &[]));
            st.local_files
                .insert(r"C:\Apps\Corrupt.exe".to_owned(), b"not a pe image".to_vec());
            st.local_files
                .insert(r"C:\mods\wow64.dll".to_owned(), build_pe32_x86());
            st.local_files
                .insert(r"C:\mods\corrupt.dll".to_owned(), b"bad!".to_vec());
            st.process_list = vec![
                (TARGET_PID, "TargetApp.exe".to_owned()),
                (7001, "WowApp.exe".to_owned()),
                (7002, "ProtectedX64.exe".to_owned()),
                (7003, "ProtectedWow.exe".to_owned()),
                (8001, "DupApp.exe".to_owned()),
                (8002, "DupApp.exe".to_owned()),
            ];
            st.wow64_pids.insert(7001);
            st.wow64_pids.insert(7003);
            st.denied_session_pids.insert(7002);
            st.denied_session_pids.insert(7003);
            st.missing_pids.insert(9999);
        }

        let agent_sha = sha256(
            mock.inner
                .lock()
                .expect("lock")
                .local_files
                .get(r"C:\mods\agent.dll")
                .expect("agent"),
        );

        run_with_unified(&mock, || {
            let ctrl = LifecycleController::new();
            assert_eq!(ctrl.phase(), LifecyclePhase::Idle);

            // 1. `dry_run_launch`: valid x64 PE32+ executable succeeds with zero process/job ops.
            let launch_plan = ctrl
                .dry_run_launch(
                    &LaunchSpec::new(r"C:\Apps\TargetApp.exe").with_kill_on_close_job(true),
                    LifecyclePolicy::terminate_on_close(),
                    1500,
                )
                .expect("dry_run_launch x64");
            assert_eq!(launch_plan.executable, r"C:\Apps\TargetApp.exe");
            assert_eq!(launch_plan.arch, ProcessArchitecture::X64);
            assert_eq!(launch_plan.file_size, 0x3000);
            assert!(launch_plan.kill_on_close_job);
            assert_eq!(launch_plan.current_phase, LifecyclePhase::Idle);
            assert!(mock.ops().is_empty(), "dry_run_launch must perform zero OS mutating ops");

            // 32-bit WOW64, ARM64, corrupt, and missing launch executables are rejected read-only.
            let err_wow = ctrl
                .dry_run_launch(
                    &LaunchSpec::new(r"C:\Apps\Wow64App.exe"),
                    LifecyclePolicy::terminate_on_close(),
                    500,
                )
                .unwrap_err();
            assert_eq!(err_wow.error_meta().code, "unsupported_architecture");
            let err_arm = ctrl
                .dry_run_launch(
                    &LaunchSpec::new(r"C:\Apps\Arm64App.exe"),
                    LifecyclePolicy::terminate_on_close(),
                    500,
                )
                .unwrap_err();
            assert_eq!(err_arm.error_meta().code, "unsupported_architecture");
            let err_corrupt = ctrl
                .dry_run_launch(
                    &LaunchSpec::new(r"C:\Apps\Corrupt.exe"),
                    LifecyclePolicy::terminate_on_close(),
                    500,
                )
                .unwrap_err();
            assert_eq!(err_corrupt.error_meta().code, "invalid_pe_image");
            let err_missing = ctrl
                .dry_run_launch(
                    &LaunchSpec::new(r"C:\Apps\Missing.exe"),
                    LifecyclePolicy::terminate_on_close(),
                    500,
                )
                .unwrap_err();
            assert_eq!(err_missing.error_meta().code, "target_not_found");
            assert!(mock.ops().is_empty());

            // 2. `dry_run_attach`: resolves PID/name, probes and immediately closes temporary handle.
            let attach_plan = ctrl
                .dry_run_attach(&AttachTarget::Name("TargetApp".to_owned()), 1000)
                .expect("dry_run_attach by name");
            assert_eq!(attach_plan.pid, TARGET_PID);
            assert_eq!(attach_plan.name.as_deref(), Some("TargetApp.exe"));
            assert_eq!(attach_plan.arch, ProcessArchitecture::X64);
            assert_eq!(attach_plan.access, ProcessAccessHint::Ok);
            assert_eq!(attach_plan.current_phase, LifecyclePhase::Idle);
            let ops = mock.ops();
            assert!(ops.contains(&MockOp::OpenProcess { pid: TARGET_PID }));
            assert!(ops.contains(&MockOp::CloseProcessHandle(FAKE_ATTACH_PROC.addr())));
            assert!(!ops.iter().any(|o| matches!(
                o,
                MockOp::CreateProcess { .. }
                    | MockOp::CreateJob
                    | MockOp::CreateNamedEvent(_)
                    | MockOp::LoadLibrary(_)
            )));
            assert_eq!(active_session_pid(), None);

            // WOW64, access-denied x64, access-denied WOW64, missing PID, and ambiguous name errors.
            assert_eq!(
                ctrl.dry_run_attach(&AttachTarget::Pid(7001), 500)
                    .unwrap_err()
                    .error_meta()
                    .code,
                "unsupported_architecture"
            );
            let denied_meta = ctrl
                .dry_run_attach(&AttachTarget::Pid(7002), 500)
                .unwrap_err()
                .error_meta();
            assert_eq!(denied_meta.code, "access_denied");
            assert_eq!(denied_meta.win32_error, Some(ERROR_ACCESS_DENIED));
            assert_eq!(
                ctrl.dry_run_attach(&AttachTarget::Pid(7003), 500)
                    .unwrap_err()
                    .error_meta()
                    .code,
                "unsupported_architecture"
            );
            let missing_pid_meta = ctrl
                .dry_run_attach(&AttachTarget::Pid(9999), 500)
                .unwrap_err()
                .error_meta();
            assert_eq!(missing_pid_meta.code, "process_not_found");
            assert_eq!(missing_pid_meta.win32_error, Some(ERROR_INVALID_PARAMETER));
            let ambig_meta = ctrl
                .dry_run_attach(&AttachTarget::Name("DupApp.exe".to_owned()), 500)
                .unwrap_err()
                .error_meta();
            assert_eq!(ambig_meta.code, "ambiguous_process_name");
            assert_eq!(ambig_meta.pids, vec![8001, 8002]);

            // 3. `dry_run_load`: validates PE32+ x64 + SHA-256 without creating events or loading.
            mock.inner.lock().expect("lock").ops.clear();
            let load_spec = ModuleLoadSpec::new(r"C:\mods\agent.dll")
                .with_expected_sha256(agent_sha)
                .with_wait_for_ready(false);
            let load_plan = ctrl.dry_run_load(&load_spec).expect("dry_run_load");
            assert_eq!(load_plan.name, "agent.dll");
            assert_eq!(load_plan.arch, ProcessArchitecture::X64);
            assert_eq!(load_plan.sha256, agent_sha);
            assert!(load_plan.sha256_verified);
            assert!(!load_plan.wait_for_ready);
            assert_eq!(load_plan.current_phase, LifecyclePhase::Idle);
            assert!(mock.ops().is_empty());

            // Hash mismatch, WOW64 DLL, corrupt DLL, and missing DLL errors.
            assert_eq!(
                ctrl.dry_run_load(
                    &ModuleLoadSpec::new(r"C:\mods\agent.dll").with_expected_sha256([0xEE; 32])
                )
                .unwrap_err()
                .error_meta()
                .code,
                "sha256_mismatch"
            );
            assert_eq!(
                ctrl.dry_run_load(&ModuleLoadSpec::new(r"C:\mods\wow64.dll"))
                    .unwrap_err()
                    .error_meta()
                    .code,
                "unsupported_architecture"
            );
            assert_eq!(
                ctrl.dry_run_load(&ModuleLoadSpec::new(r"C:\mods\corrupt.dll"))
                    .unwrap_err()
                    .error_meta()
                    .code,
                "invalid_pe_image"
            );
            assert_eq!(
                ctrl.dry_run_load(&ModuleLoadSpec::new(r"C:\mods\missing.dll"))
                    .unwrap_err()
                    .error_meta()
                    .code,
                "module_not_found"
            );
            assert!(mock.ops().is_empty());
            assert_eq!(ctrl.phase(), LifecyclePhase::Idle);
            assert!(ctrl.poll_events().is_empty());
        });
    }

    #[test]
    fn load_and_await_ready_no_ready_wait_skips_ready_event_and_tears_down_cleanly() {
        let kernel = test_kernel();
        let mock = UnifiedMock::new();
        {
            let mut st = mock.inner.lock().expect("lock");
            st.on_load_action = OnLoadAction::NeverSignalReady;
            st.local_files
                .insert(r"C:\mods\bad.dll".to_owned(), b"not-pe".to_vec());
        }
        let agent_sha = sha256(
            mock.inner
                .lock()
                .expect("lock")
                .local_files
                .get(r"C:\mods\agent.dll")
                .expect("agent"),
        );

        run_with_unified(&mock, || {
            let mut ctrl = LifecycleController::new();
            let _ = ctrl
                .attach_and_establish(&kernel, &AttachTarget::Pid(TARGET_PID), 500)
                .expect("attach");
            let _ = ctrl.poll_events();

            // Local PE64 & SHA-256 pre-validation still executes when `wait_for_ready == false`.
            assert_eq!(
                ctrl.load_and_await_ready(
                    &ModuleLoadSpec::new(r"C:\mods\bad.dll").with_wait_for_ready(false)
                )
                .unwrap_err()
                .error_meta()
                .code,
                "invalid_pe_image"
            );
            assert_eq!(
                ctrl.load_and_await_ready(
                    &ModuleLoadSpec::new(r"C:\mods\agent.dll")
                        .with_expected_sha256([0xAA; 32])
                        .with_wait_for_ready(false)
                )
                .unwrap_err()
                .error_meta()
                .code,
                "sha256_mismatch"
            );
            assert_eq!(ctrl.phase(), LifecyclePhase::SessionReady);

            // Load first module with `--no-ready-wait` and no explicit stop event:
            // transitions LoadingModule -> Active without creating any named events or waiting.
            mock.inner.lock().expect("lock").ops.clear();
            let ready1 = ctrl
                .load_and_await_ready(
                    &ModuleLoadSpec::new(r"C:\mods\agent.dll")
                        .with_expected_sha256(agent_sha)
                        .with_wait_for_ready(false),
                )
                .expect("load without ready wait");
            assert_eq!(ctrl.phase(), LifecyclePhase::Active);
            assert!(!ctrl.is_tainted());
            assert!(ready1.ready_event_name.is_empty());
            assert!(ready1.stop_event_name.is_empty());
            assert_eq!(ready1.sha256, agent_sha);

            let ops1 = mock.ops();
            assert!(!ops1.iter().any(|op| matches!(op, MockOp::CreateNamedEvent(_))));
            assert!(ops1.contains(&MockOp::LoadLibrary(r"C:\mods\agent.dll".to_owned())));

            let events = ctrl.poll_events();
            assert!(events.contains(&LifecycleEvent::PhaseChanged {
                from: LifecyclePhase::SessionReady,
                to: LifecyclePhase::LoadingModule,
            }));
            assert!(events.contains(&LifecycleEvent::PhaseChanged {
                from: LifecyclePhase::LoadingModule,
                to: LifecyclePhase::Active,
            }));
            assert!(!events.iter().any(|ev| matches!(
                ev,
                LifecycleEvent::PhaseChanged {
                    to: LifecyclePhase::WaitingReady,
                    ..
                }
            )));

            // Load second module with `--no-ready-wait` + explicit `--stop-event`:
            // creates ONLY the explicit stop event and still skips `WaitingReady`.
            mock.inner.lock().expect("lock").ops.clear();
            let ready2 = ctrl
                .load_and_await_ready(
                    &ModuleLoadSpec::new(r"C:\mods\mod_a.dll")
                        .with_wait_for_ready(false)
                        .with_stop_event_name("Local\\explicit_stop_only"),
                )
                .expect("load second module without ready wait");
            assert!(ready2.ready_event_name.is_empty());
            assert_eq!(ready2.stop_event_name, "Local\\explicit_stop_only");
            let ops2 = mock.ops();
            assert_eq!(
                ops2.iter()
                    .filter(|op| matches!(op, MockOp::CreateNamedEvent(_)))
                    .count(),
                1
            );
            assert!(ops2.contains(&MockOp::CreateNamedEvent(
                "Local\\explicit_stop_only".to_owned()
            )));

            // Teardown signals the explicit stop event and unloads both DLLs LIFO.
            mock.inner.lock().expect("lock").ops.clear();
            let report = ctrl.teardown();
            assert!(report.monitor_joined);
            assert!(report.stop_signaled);
            let sess = report.session_report.expect("session report");
            assert_eq!(sess.unloaded_modules.len(), 2);
            let td_ops = mock.ops();
            let i_stop = td_ops
                .iter()
                .position(|o| o == &MockOp::SetEvent("Local\\explicit_stop_only".to_owned()))
                .expect("stop event signaled");
            let i_free_2 = td_ops
                .iter()
                .position(|o| o == &MockOp::FreeLibrary(ready2.record.handle))
                .expect("free mod_a");
            let i_free_1 = td_ops
                .iter()
                .position(|o| o == &MockOp::FreeLibrary(ready1.record.handle))
                .expect("free agent");
            assert!(i_stop < i_free_2 && i_free_2 < i_free_1);
        });
    }

    #[test]
    fn shared_cancel_interrupts_launch_and_attach_waits_promptly_without_taint() {
        let kernel = test_kernel();

        // 1. Cancel during `attach_and_establish` by name while waiting for process to appear.
        let mock_name = UnifiedMock::new();
        mock_name.inner.lock().expect("lock").process_list.clear();
        run_with_unified(&mock_name, || {
            let mut ctrl = LifecycleController::new();
            let shared_cancel = ctrl.shared_cancel();
            let cancel_thread = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(30));
                let trigger = shared_cancel.cancel_or_arm().expect("cancel attach name");
                assert!(matches!(trigger, CancelTrigger::Signaled | CancelTrigger::Armed(_)));
            });

            let start = Instant::now();
            let err = ctrl
                .attach_and_establish(&kernel, &AttachTarget::Name("NeverAppears.exe".to_owned()), 30_000)
                .unwrap_err();
            let elapsed = start.elapsed();
            cancel_thread.join().expect("join cancel thread");

            assert_eq!(err, LifecycleError::EstablishCanceled);
            assert_eq!(err.error_meta(), LifecycleErrorMeta::new("canceled"));
            assert!(!ctrl.is_tainted(), "establish cancel must NOT taint the controller");
            assert_eq!(ctrl.phase(), LifecyclePhase::Faulted);
            assert!(
                elapsed < Duration::from_secs(2),
                "attach-by-name wait must wake promptly on cancel (took {elapsed:?})"
            );
            assert!(!mock_name.ops().iter().any(|op| matches!(
                op,
                MockOp::TerminateProcess { .. } | MockOp::TerminateJob { .. }
            )));
            let _ = ctrl.teardown();
        });

        // 2. Cancel during `attach_and_establish` by PID while waiting for main module image.
        let mock_pid = UnifiedMock::new();
        mock_pid
            .inner
            .lock()
            .expect("lock")
            .empty_module_snapshots_remaining = usize::MAX;
        run_with_unified(&mock_pid, || {
            let mut ctrl = LifecycleController::new();
            let shared_cancel = ctrl.shared_cancel();
            let cancel_thread = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(30));
                let _ = shared_cancel.cancel_or_arm().expect("cancel attach pid");
            });

            let start = Instant::now();
            let err = ctrl
                .attach_and_establish(&kernel, &AttachTarget::Pid(TARGET_PID), 30_000)
                .unwrap_err();
            let elapsed = start.elapsed();
            cancel_thread.join().expect("join cancel thread");

            assert_eq!(err, LifecycleError::EstablishCanceled);
            assert!(!ctrl.is_tainted());
            assert_eq!(ctrl.phase(), LifecyclePhase::Faulted);
            assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
            assert!(!mock_pid.ops().iter().any(|op| matches!(
                op,
                MockOp::TerminateProcess { .. } | MockOp::TerminateJob { .. }
            )));
            let _ = ctrl.teardown();
        });

        // 3. Cancel during `launch_and_establish` while waiting for main module image:
        //    terminates and closes the kill-on-close job cleanly without taint.
        let mock_launch = UnifiedMock::new();
        mock_launch
            .inner
            .lock()
            .expect("lock")
            .empty_module_snapshots_remaining = usize::MAX;
        run_with_unified(&mock_launch, || {
            let mut ctrl = LifecycleController::new();
            let shared_cancel = ctrl.shared_cancel();
            let cancel_thread = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(30));
                let _ = shared_cancel.cancel_or_arm().expect("cancel launch");
            });

            let start = Instant::now();
            let err = ctrl
                .launch_and_establish(
                    &kernel,
                    &LaunchSpec::new(r"C:\Apps\TargetApp.exe").with_kill_on_close_job(true),
                    LifecyclePolicy::terminate_on_close(),
                    30_000,
                )
                .unwrap_err();
            let elapsed = start.elapsed();
            cancel_thread.join().expect("join cancel thread");

            assert_eq!(err, LifecycleError::EstablishCanceled);
            assert!(!ctrl.is_tainted());
            assert_eq!(ctrl.phase(), LifecyclePhase::Faulted);
            assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
            let ops = mock_launch.ops();
            assert!(ops.iter().any(|op| matches!(op, MockOp::TerminateJob { .. })));
            assert!(ops.iter().any(|op| matches!(op, MockOp::CloseJob(_))));
            let _ = ctrl.teardown();
        });
    }

    #[test]
    fn shared_cancel_arm_and_clear_pending_semantics() {
        let kernel = test_kernel();
        let mock = UnifiedMock::new();
        run_with_unified(&mock, || {
            let mut ctrl = LifecycleController::new();
            let shared = ctrl.shared_cancel();

            // Arming before any cancel event exists returns `Armed` and fires on install.
            let armed_flag = match shared.cancel_or_arm().expect("arm") {
                CancelTrigger::Armed(flag) => flag,
                CancelTrigger::Signaled => panic!("expected Armed before install"),
            };
            assert!(!armed_flag.load(Ordering::Acquire));

            let err = ctrl
                .launch_and_establish(
                    &kernel,
                    &LaunchSpec::new(r"C:\Apps\TargetApp.exe"),
                    LifecyclePolicy::terminate_on_close(),
                    500,
                )
                .unwrap_err();
            assert_eq!(err, LifecycleError::EstablishCanceled);
            assert!(armed_flag.load(Ordering::Acquire));
            assert!(
                !mock.ops().iter().any(|op| matches!(op, MockOp::CreateProcess { .. })),
                "pre-armed cancel must abort before CreateProcess"
            );

            // Clearing pending arm prevents leaking a cancel into a later cycle.
            let _ = ctrl.teardown();
            assert!(ctrl.reset_if_closed());
            let stale = match shared.cancel_or_arm().expect("arm stale") {
                CancelTrigger::Armed(flag) => flag,
                CancelTrigger::Signaled => panic!("expected Armed after teardown"),
            };
            shared.clear_pending();
            assert!(!stale.load(Ordering::Acquire));
            assert!(!shared.cancel_active().expect("cancel_active when idle"));

            let snap = ctrl
                .attach_and_establish(&kernel, &AttachTarget::Pid(TARGET_PID), 500)
                .expect("attach succeeds after clear_pending");
            assert_eq!(snap.phase, LifecyclePhase::SessionReady);
            let _ = ctrl.teardown();
        });

        let fresh = SharedLifecycleCancel::new();
        assert!(!fresh.cancel_active().expect("idle cancel_active"));
    }

    #[test]
    fn lifecycle_error_meta_formats_codes_taint_pids_and_win32() {
        let ambig = LifecycleError::Process(ProcessError::AmbiguousProcessName {
            name: "dup.exe".to_owned(),
            pids: vec![100, 200, 300],
        });
        assert_eq!(
            ambig.error_meta().format_line(),
            "err_code=ambiguous_process_name pids=100,200,300"
        );

        let denied = LifecycleError::Process(ProcessError::OpenFailed {
            pid: 42,
            access: 0x1F0FFF,
            win32_error: ERROR_ACCESS_DENIED,
        });
        assert_eq!(
            denied.error_meta().format_line(),
            "err_code=access_denied win32=5"
        );

        let ready_cancel = LifecycleError::Canceled;
        assert_eq!(
            ready_cancel.error_meta().format_line(),
            "err_code=canceled tainted=true"
        );

        let est_cancel = LifecycleError::EstablishCanceled;
        assert_eq!(est_cancel.error_meta().format_line(), "err_code=canceled");

        let ready_to = LifecycleError::ReadyTimeout {
            module: "agent.dll".to_owned(),
            timeout_ms: 5000,
        };
        assert_eq!(
            ready_to.error_meta().format_line(),
            "err_code=ready_timeout tainted=true"
        );

        let launch_missing = LifecycleError::Launch(LaunchError::CreateProcessFailed {
            executable: r"C:\missing.exe".to_owned(),
            win32_error: 2,
        });
        assert_eq!(
            launch_missing.error_meta().format_line(),
            "err_code=target_not_found win32=2"
        );

        let session_active = LifecycleError::Session(SessionError::SessionAlreadyActive {
            active_pid: 4242,
        });
        assert_eq!(
            session_active.error_meta().format_line(),
            "err_code=session_already_active pids=4242"
        );
    }
}
