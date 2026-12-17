//! `palepale-v` usermode CLI kernel debugger entry point and owned `AppState`.
//!
//! Reference source: `reference-hyper-reV/usermode/src/main.cpp`.
//!
//! Enforces `docs/PORTING.md` §5 #2, #16, and #71 (`docs/LIFETIMES.tsv`):
//! - Zero global `static` owners with `Drop`; all hook, arena, session, lifecycle, and kernel
//!   state lives in an owned [`AppState`] on the entry-point stack frame.
//! - Field declaration order (`hooks` -> `arena` -> `sessions` -> `lifecycle` -> `kernel`) ensures
//!   deterministic top-to-bottom `Drop` removes every active SLAT shadow hook strictly before
//!   tearing down the `ntoskrnl` `Pad` arena, then closes any active target-process session and
//!   tears down the target lifecycle controller before dropping the kernel metadata cache on both
//!   normal exit and panic unwind.
//! - All six [`StartupMode`] dispatch paths preserve reference outputs, exit codes
//!   (`0, 1, 2, 3, 4, 64`), binary stdio configuration, ready-banner flush, and lazy arena
//!   initialization in both interactive and bridge modes.

use core::fmt;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use shared::log::LogEntry;
use usermode::cmd::lifecycle::LifecycleCommandError;
use usermode::cmd::{self, CommandBackend};
use usermode::hook::{HookArena, HookManager, Shadow};
use usermode::hypercall;
use usermode::nt::launch::LaunchSpec;
use usermode::nt::process::{InspectedProcess, ProcessModule};
use usermode::nt::thread::AlignedContext;
use usermode::script;
use usermode::startup::{self, StartupMode};
use usermode::sys;
use usermode::sys::kernel::KernelState;
use usermode::sys::lifecycle::{
    AttachDryRunPlan, AttachTarget, LaunchDryRunPlan, LifecycleCancelHandle, LifecycleController,
    LifecycleEvent, LifecyclePhase, LifecyclePolicy, LifecycleSnapshot, LifecycleTeardownReport,
    LoadDryRunPlan, LoadedModuleReady, ModuleLoadSpec, SharedLifecycleCancel,
};
use usermode::sys::session::{
    InvokeMode, LoadedModuleRecord, MapImageOptions, MappedModuleInfo, RegionSnapshot,
    SessionError, SessionManager, SessionStatus, TargetSession, TeardownReport, UnmapImageOptions,
    UnmapTarget,
};
#[cfg(all(windows, not(miri)))]
use windows_sys::Win32::Foundation::{
    CloseHandle, FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE, STILL_ACTIVE, WAIT_FAILED,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
#[cfg(windows)]
use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    SetConsoleCtrlHandler,
};
#[cfg(all(windows, not(miri)))]
use windows_sys::Win32::System::Diagnostics::Debug::SetThreadContext;
#[cfg(all(windows, not(miri)))]
use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFreeEx};
#[cfg(all(windows, not(miri)))]
use windows_sys::Win32::System::Threading::{
    EVENT_MODIFY_STATE, GetExitCodeProcess, GetProcessTimes, OpenEventW, OpenProcess, OpenThread,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    PROCESS_VM_OPERATION, ResumeThread, SetEvent, THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
    TerminateProcess, WaitForSingleObject,
};
#[cfg(windows)]
use windows_sys::core::BOOL;

const EXPECTED_PROBE: u64 = 0x1337;
const BRIDGE_READY_BANNER: &[u8] = b"@hyperrev:ready:1\n";

/// Owned top-level usermode state replacing all reference C++ file-static globals
/// (`docs/PORTING.md` §5 #2, #16, and #71; `docs/LIFETIMES.tsv`).
///
/// Field declaration order is load-bearing because Rust drops struct fields top-to-bottom:
/// 1. `hooks` drops first, removing all active target and overflow SLAT shadow hooks (so Ring -1
///    schedules deferred epoch-acked reclamation of their hidden-heap shadow pages).
/// 2. `arena` drops second, removing the `ntoskrnl` `Pad` shadow hook only after no active hook
///    jumps into it.
/// 3. `sessions` drops third, deterministically closing any standalone target-process session
///    (restoring suspended threads, unloading recorded DLLs LIFO, releasing remote regions LIFO,
///    and closing OS handles).
/// 4. `lifecycle` drops fourth, deterministically tearing down the [`LifecycleController`]
///    (canceling waits, stopping/joining the exit monitor thread, signaling stop events LIFO with
///    bounded grace wait, closing any lifecycle-owned session, and enforcing launch job/terminate
///    policy) before dropping kernel metadata.
/// 5. `kernel` drops last (plain metadata cache).
#[derive(Debug, Default)]
pub struct AppState<
    H = HookManager,
    A = HookArena,
    S = SessionManager,
    L = LifecycleController,
    K = KernelState,
> {
    pub hooks: H,
    pub arena: A,
    pub sessions: S,
    pub lifecycle: L,
    pub kernel: K,
}

impl AppState {
    /// Creates an empty owned [`AppState`] with no installed hooks, an uninitialized stub
    /// arena, no active target session, an idle lifecycle controller, and an empty kernel metadata
    /// cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            hooks: HookManager::new(),
            arena: HookArena::new(),
            sessions: SessionManager::new(),
            lifecycle: LifecycleController::new(),
            kernel: KernelState::new(),
        }
    }
}

#[cfg(windows)]
unsafe extern "C" {
    #[cfg_attr(all(test, miri), allow(dead_code))]
    fn _setmode(fd: core::ffi::c_int, mode: core::ffi::c_int) -> core::ffi::c_int;
}

#[cfg_attr(all(test, miri), allow(dead_code))]
fn configure_binary_stdio() -> bool {
    #[cfg(windows)]
    {
        const O_BINARY: core::ffi::c_int = 0x8000;
        // SAFETY: Configures standard CRT file descriptors 0 (stdin), 1 (stdout), and
        // 2 (stderr) to `_O_BINARY` (`0x8000`) during single-threaded bridge startup
        // before framed protocol I/O begins.
        unsafe {
            _setmode(0, O_BINARY) != -1
                && _setmode(1, O_BINARY) != -1
                && _setmode(2, O_BINARY) != -1
        }
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Converts raw OS CLI arguments (excluding `argv[0]`) to raw encoded byte slices without
/// lossy UTF-8 replacement.
fn os_args_to_slices(args: &[OsString]) -> Vec<&[u8]> {
    args.iter().map(|arg| arg.as_encoded_bytes()).collect()
}

/// Injectable runtime backend for [`run_main_with`].
pub trait MainBackend {
    /// Configures `stdin`, `stdout`, and `stderr` for binary mode (`_O_BINARY` on Windows).
    fn configure_binary_stdio(&mut self) -> bool;

    /// Loads the per-boot 48-bit hypercall key from the volatile (`BS | RT`) UEFI runtime
    /// variable (read-only at OS runtime per UEFI Spec §8.2) and initializes the process-global
    /// runtime key before any hypercall is issued.
    fn init_boot_key(&mut self) -> Result<u64, String>;

    /// Issues `HcType::BindSession` (`15`) to bind (or re-bind) this controller's guest `CR3`
    /// in Ring -1.
    fn bind_session(&mut self) -> bool;

    /// Issues best-effort `HcType::UnbindSession` (`16`) on clean exit to clear Ring -1's
    /// `BOUND_CR3` back to `0` after `AppState` has dropped.
    fn unbind_session(&mut self) -> bool;

    /// Executes the Ring -1 attachment presence probe (`HcType::Test`).
    fn probe_test(&mut self) -> u64;

    /// Queries the current guest CR3 (`HcType::CurrCr3`).
    fn curr_cr3(&mut self) -> u64;

    /// Initializes `kernel` (CR3 query and kernel module metadata cache).
    fn init_kernel(&mut self, kernel: &mut KernelState) -> bool;

    /// Runs read-only attachment diagnostics (`--diagnose`) and returns the exit code.
    fn run_diagnose(&mut self, kernel: &mut KernelState) -> i32;

    /// Runs the interactive debugger REPL (`cmd::run`).
    fn run_interactive(&mut self, state: &mut AppState);

    /// Runs the framed bridge protocol loop (`cmd::run_bridge`) and returns the exit code.
    fn run_bridge(&mut self, state: &mut AppState) -> i32;

    /// Writes raw bytes to `stdout`, ignoring stdio write errors to match `LOG_*`/`fputs`.
    fn write_stdout(&mut self, bytes: &[u8]);

    /// Flushes `stdout`, ignoring stdio flush errors.
    fn flush_stdout(&mut self);
}

#[cfg(windows)]
const fn is_termination_ctrl_event(ctrl_type: u32) -> bool {
    matches!(
        ctrl_type,
        CTRL_C_EVENT
            | CTRL_BREAK_EVENT
            | CTRL_CLOSE_EVENT
            | CTRL_LOGOFF_EVENT
            | CTRL_SHUTDOWN_EVENT
    )
}

#[cfg(not(windows))]
const fn is_termination_ctrl_event(ctrl_type: u32) -> bool {
    matches!(ctrl_type, 0 | 1 | 2 | 5 | 6)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TrackedHook {
    target_va: usize,
    target_gpa: u64,
    overflow_gpa: Option<u64>,
}

/// Process-global synchronized mirror of live SLAT shadow hook GPAs installed through
/// `NativeMainBackend` (`docs/PORTING.md` §3.7).
///
/// # Soundness & Residual Limitations
/// - Windows executes `SetConsoleCtrlHandler` callbacks (`PHANDLER_ROUTINE`) on a separate
///   OS control-handler thread while the main thread owns `AppState` on its stack (and may
///   be blocked in `stdin` I/O). Because `AppState` (`HookManager` / `HookArena` / `Shadow` /
///   `VirtualAllocBuf`) is `!Send`/`!Sync` and exclusively borrowed on the main thread,
///   touching or dropping `AppState` from the handler thread would cause data races / `&mut`
///   aliasing UB.
/// - Instead, `NativeMainBackend` and `TrackedNativeCommandBackend` acquire
///   [`ACTIVE_SLAT_HOOKS`] only for brief in-memory `tearing_down` checks and GPA registry
///   mutations — NEVER across `arena.init_with`, `hooks.install_with`, `hooks.remove`,
///   `Shadow::create`, or any `log_err!` / stdout I/O. If stdout blocks (e.g. console
///   QuickEdit freeze or a full `--bridge` stdout pipe), [`console_ctrl_handler`] can still
///   acquire [`ACTIVE_SLAT_HOOKS`] immediately, set `tearing_down = true` to reject further
///   installs (disarming any shadow created concurrently before returning `false`), and remove
///   every target/overflow GPA strictly before the `Pad` arena GPA before returning `0`
///   (`FALSE`) so Windows terminates the process only after all SLAT hooks are disarmed.
/// - Residual limitations:
///   1. `AppState::drop` is still bypassed once Windows invokes `ExitProcess` after `FALSE`
///      returns; live shadow pages reside in Ring -1's hidden heap (reclaimed after `hook_remove`
///      + shootdown ack) rather than usermode `VirtualAlloc`, so process exit cannot free live
///      `SHADOW` backing frames out from under active SLAT PTEs.
///   2. Windows imposes a bounded timeout (~5s) on `CTRL_CLOSE_EVENT` / `CTRL_LOGOFF_EVENT` /
///      `CTRL_SHUTDOWN_EVENT` and never invokes console handlers on `TerminateProcess` (under
///      `TerminateProcess`, installed hooks remain active in Ring -1 hidden-heap pages until
///      explicitly removed rather than dangling on freed usermode PFNs).
///   3. If normal `AppState::drop` races with a late control event before [`NativeConsoleCtrlGuard`]
///      unregisters the handler, `hypercall::hook_remove(gpa)` may run twice for the same GPA;
///      `hyperv-attachment`'s `slat::hook::remove` acquires `HOOKS.write()` and treats absent
///      GPAs as an idempotent `false` no-op.
struct ActiveHookRegistry {
    hooks: Vec<TrackedHook>,
    arena_gpa: Option<u64>,
    tearing_down: bool,
    #[cfg(test)]
    remove_override: Option<Box<dyn FnMut(u64) -> bool + Send>>,
}

impl ActiveHookRegistry {
    const fn new() -> Self {
        Self {
            hooks: Vec::new(),
            arena_gpa: None,
            tearing_down: false,
            #[cfg(test)]
            remove_override: None,
        }
    }

    fn record_arena(&mut self, gpa: u64) {
        if gpa != 0 {
            self.arena_gpa = Some(gpa);
        }
    }

    fn record_hook(&mut self, target_va: usize, target_gpa: u64, overflow_gpa: Option<u64>) {
        if target_gpa == 0 {
            return;
        }
        let overflow_gpa = overflow_gpa.filter(|&g| g != 0);
        if let Some(existing) = self.hooks.iter_mut().find(|h| h.target_va == target_va) {
            existing.target_gpa = target_gpa;
            existing.overflow_gpa = overflow_gpa;
        } else {
            self.hooks.push(TrackedHook {
                target_va,
                target_gpa,
                overflow_gpa,
            });
        }
    }

    fn forget_hook(&mut self, target_va: usize) {
        if let Some(pos) = self.hooks.iter().position(|h| h.target_va == target_va) {
            self.hooks.remove(pos);
        }
    }

    fn clear(&mut self) {
        self.hooks.clear();
        self.arena_gpa = None;
        self.tearing_down = false;
    }

    fn invoke_hook_remove(&mut self, gpa: u64) {
        #[cfg(test)]
        if let Some(remover) = self.remove_override.as_mut() {
            let _ = remover(gpa);
            return;
        }
        // SAFETY: `gpa` was recorded only after a successful `Shadow::create` while
        // `hyperv-attachment` was active. Target/overflow GPAs are removed strictly before
        // `arena_gpa` so no target page redirects into the `Pad` arena after teardown, and
        // `slat::hook::remove` is lock-synchronized and idempotent if `AppState::drop`
        // concurrently removes the same GPA.
        let _ = unsafe { hypercall::hook_remove(gpa) };
    }

    /// Marks teardown active and disarms every tracked SLAT hook in strict `hooks` -> `arena`
    /// order, draining entries and deduplicating shared page GPAs before invoking `hook_remove`
    /// so shared pages and repeated events never issue duplicate removals.
    fn emergency_teardown(&mut self) -> usize {
        self.tearing_down = true;
        let hooks = core::mem::take(&mut self.hooks);
        let arena_gpa = self.arena_gpa.take();

        let mut removed_gpas = Vec::new();
        for hook in hooks {
            if hook.target_gpa != 0 && !removed_gpas.contains(&hook.target_gpa) {
                self.invoke_hook_remove(hook.target_gpa);
                removed_gpas.push(hook.target_gpa);
            }
            if let Some(overflow_gpa) = hook.overflow_gpa
                && overflow_gpa != 0
                && !removed_gpas.contains(&overflow_gpa)
            {
                self.invoke_hook_remove(overflow_gpa);
                removed_gpas.push(overflow_gpa);
            }
        }
        if let Some(pad_gpa) = arena_gpa
            && pad_gpa != 0
            && !removed_gpas.contains(&pad_gpa)
        {
            self.invoke_hook_remove(pad_gpa);
            removed_gpas.push(pad_gpa);
        }
        removed_gpas.len()
    }
}

#[derive(Debug, Clone)]
struct MirroredSuspendedThread {
    tid: u32,
    saved_context: Option<Box<AlignedContext>>,
}

/// Process-global synchronized mirror of live target-session cleanup metadata (plain PID,
/// creation timestamp for PID-reuse validation, optional suspended thread ID/saved context,
/// and tracked remote region base addresses).
///
/// Mirrors the same soundness architecture as [`ActiveHookRegistry`]: the control-handler
/// thread never aliases stack-owned [`AppState`] or its `OwnedProcessHandle`; instead, on a
/// console control event it runs strictly AFTER SLAT hook emergency teardown, opens a fresh
/// local Win32 handle to `pid`, verifies `creation_time` and liveness, restores/resumes any
/// suspended thread, re-verifies liveness, and releases tracked remote regions in strict LIFO
/// order before returning `FALSE` so Windows terminates the process.
#[derive(Debug, Clone)]
struct MirroredSession {
    pid: u32,
    creation_time: u64,
    suspended_thread: Option<MirroredSuspendedThread>,
    regions: Vec<u64>,
}

impl MirroredSession {
    #[cfg_attr(all(test, miri), allow(dead_code))]
    fn from_session(session: &TargetSession) -> Self {
        let suspended_thread = session.thread_guard().and_then(|guard| {
            if !guard.is_suspended() && !guard.is_context_modified() {
                return None;
            }
            let saved_context = guard
                .is_context_modified()
                .then(|| Box::new(*guard.saved_context()));
            Some(MirroredSuspendedThread {
                tid: guard.tid(),
                saved_context,
            })
        });
        let mut regions: Vec<u64> = Vec::new();
        if !session.is_tainted() {
            regions.extend(session.regions().iter().map(|r| r.base()));
            regions.extend(session.mapped_modules().iter().map(|m| m.base()));
        }
        Self {
            pid: session.pid(),
            creation_time: session.creation_time(),
            suspended_thread,
            regions,
        }
    }
}

trait EmergencySessionOps {
    fn open_process(&mut self, pid: u32, expected_creation_time: u64) -> bool;
    fn is_process_alive(&mut self) -> bool;
    fn resume_thread(&mut self, tid: u32, saved_context: Option<&AlignedContext>) -> bool;
    fn free_region(&mut self, base: u64) -> bool;
}

/// Executes best-effort emergency session teardown using `ops`: verifies process identity and
/// liveness, resumes any suspended thread first (restoring context if modified), re-verifies
/// liveness, and frees tracked remote regions in strict LIFO order.
fn run_emergency_session_teardown(
    snapshot: &MirroredSession,
    ops: &mut dyn EmergencySessionOps,
) -> bool {
    if snapshot.pid == 0 {
        return false;
    }
    let has_thread = snapshot
        .suspended_thread
        .as_ref()
        .is_some_and(|t| t.tid != 0);
    let has_regions = snapshot.regions.iter().any(|&base| base != 0);
    if !has_thread && !has_regions {
        return true;
    }
    if !ops.open_process(snapshot.pid, snapshot.creation_time) {
        return false;
    }
    if !ops.is_process_alive() {
        return false;
    }

    let mut resumed_thread = false;
    if let Some(thread) = snapshot.suspended_thread.as_ref()
        && thread.tid != 0
    {
        let _ = ops.resume_thread(thread.tid, thread.saved_context.as_deref());
        resumed_thread = true;
    }

    if resumed_thread && !ops.is_process_alive() {
        return true;
    }

    for &base in snapshot.regions.iter().rev() {
        if base != 0 {
            let _ = ops.free_region(base);
        }
    }
    true
}

#[cfg(all(windows, not(miri)))]
struct CloseOnDrop(HANDLE);

#[cfg(all(windows, not(miri)))]
impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            let h = self.0;
            self.0 = core::ptr::null_mut();
            // SAFETY: `h` is a locally opened OS handle owned solely by this guard.
            unsafe {
                let _ = CloseHandle(h);
            }
        }
    }
}

#[cfg(all(windows, not(miri)))]
struct NativeEmergencySessionOps {
    process: Option<CloseOnDrop>,
}

#[cfg(all(windows, not(miri)))]
impl NativeEmergencySessionOps {
    const fn new() -> Self {
        Self { process: None }
    }
}

#[cfg(all(windows, not(miri)))]
impl EmergencySessionOps for NativeEmergencySessionOps {
    fn open_process(&mut self, pid: u32, expected_creation_time: u64) -> bool {
        let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION | PROCESS_SYNCHRONIZE;
        // SAFETY: Plain Win32 `OpenProcess` acquiring a fresh local handle on the ctrl thread.
        let raw = unsafe { OpenProcess(access, 0, pid) };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return false;
        }
        let guard = CloseOnDrop(raw);
        if expected_creation_time != 0 {
            let mut creation = FILETIME::default();
            let mut exit = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            // SAFETY: `guard.0` is an open process handle and all four `FILETIME` pointers are valid.
            let ok = unsafe {
                GetProcessTimes(
                    guard.0,
                    &raw mut creation,
                    &raw mut exit,
                    &raw mut kernel,
                    &raw mut user,
                )
            };
            if ok == 0 {
                return false;
            }
            let observed =
                ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64);
            if observed != expected_creation_time {
                return false;
            }
        }
        self.process = Some(guard);
        true
    }

    fn is_process_alive(&mut self) -> bool {
        let Some(proc_guard) = self.process.as_ref() else {
            return false;
        };
        let mut code: u32 = 0;
        // SAFETY: `proc_guard.0` is a live process handle owned by `self`.
        let ok = unsafe { GetExitCodeProcess(proc_guard.0, &raw mut code) };
        if ok == 0 || code != STILL_ACTIVE as u32 {
            return false;
        }
        // SAFETY: Zero-timeout liveness probe disambiguating exit code 259 (`STILL_ACTIVE`).
        match unsafe { WaitForSingleObject(proc_guard.0, 0) } {
            WAIT_TIMEOUT => true,
            WAIT_OBJECT_0 => false,
            _ => false,
        }
    }

    fn resume_thread(&mut self, tid: u32, saved_context: Option<&AlignedContext>) -> bool {
        let desired = if saved_context.is_some() {
            THREAD_SUSPEND_RESUME | THREAD_SET_CONTEXT
        } else {
            THREAD_SUSPEND_RESUME
        };
        // SAFETY: Opens a fresh local handle to `tid` on the control-handler thread.
        let mut raw = unsafe { OpenThread(desired, 0, tid) };
        let mut has_set_ctx = saved_context.is_some();
        if (raw.is_null() || raw == INVALID_HANDLE_VALUE) && has_set_ctx {
            has_set_ctx = false;
            // SAFETY: Fallback to suspend/resume rights so a suspended thread is still resumed.
            raw = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, tid) };
        }
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return false;
        }
        let thread_guard = CloseOnDrop(raw);
        if has_set_ctx && let Some(ctx) = saved_context {
            // SAFETY: `ctx.as_ptr()` is 16-byte aligned and `thread_guard.0` has `THREAD_SET_CONTEXT`.
            let _ = unsafe { SetThreadContext(thread_guard.0, ctx.as_ptr()) };
        }
        // SAFETY: `thread_guard.0` is an open handle with `THREAD_SUSPEND_RESUME`.
        let prev = unsafe { ResumeThread(thread_guard.0) };
        prev != u32::MAX
    }

    fn free_region(&mut self, base: u64) -> bool {
        let Some(proc_guard) = self.process.as_ref() else {
            return false;
        };
        let addr_ptr = core::ptr::without_provenance_mut::<core::ffi::c_void>(base as usize);
        // SAFETY: `proc_guard.0` is a verified-alive process handle with `PROCESS_VM_OPERATION`
        // and `base` was recorded from `RemoteAlloc::base()` in the same process instance.
        unsafe { VirtualFreeEx(proc_guard.0, addr_ptr, 0, MEM_RELEASE) != 0 }
    }
}

struct ActiveSessionRegistry {
    active: Option<MirroredSession>,
    tearing_down: bool,
    #[cfg(test)]
    ops_override: Option<Box<dyn EmergencySessionOps + Send>>,
}

impl ActiveSessionRegistry {
    const fn new() -> Self {
        Self {
            active: None,
            tearing_down: false,
            #[cfg(test)]
            ops_override: None,
        }
    }

    fn record_snapshot(&mut self, snapshot: MirroredSession) {
        self.active = Some(snapshot);
    }

    fn clear_active(&mut self) {
        self.active = None;
    }

    fn clear(&mut self) {
        self.active = None;
        self.tearing_down = false;
    }

    /// Marks session teardown active and performs best-effort emergency cleanup (resuming any
    /// suspended thread and freeing tracked regions LIFO if the process is still alive),
    /// draining the active mirror first so repeated control events are idempotent.
    fn emergency_teardown(&mut self) -> bool {
        self.tearing_down = true;
        let Some(snapshot) = self.active.take() else {
            return false;
        };

        #[cfg(test)]
        if let Some(ops) = self.ops_override.as_deref_mut() {
            return run_emergency_session_teardown(&snapshot, ops);
        }

        #[cfg(all(windows, not(miri)))]
        {
            let mut native_ops = NativeEmergencySessionOps::new();
            run_emergency_session_teardown(&snapshot, &mut native_ops)
        }
        #[cfg(not(all(windows, not(miri))))]
        {
            let _ = snapshot;
            false
        }
    }
}

/// Process-global synchronized mirror of live [`LifecycleController`] teardown metadata
/// (PID, creation timestamp for PID-reuse verification, launch ownership & teardown policy,
/// taint state, named module stop events, optional thread-safe cancel handle, and underlying
/// mirrored session metadata).
///
/// Runs strictly AFTER SLAT hook emergency teardown on the Windows console control-handler
/// thread, never aliases stack-owned [`AppState`], signals any in-flight cancel event, signals
/// stop events LIFO with a bounded grace wait (when untainted and target alive), cleans up
/// suspended threads / remote regions LIFO, and enforces `terminate_on_close` for controller-
/// launched targets while recording every non-fatal error without panicking.
#[derive(Debug, Clone)]
struct MirroredLifecycle {
    pid: u32,
    creation_time: u64,
    launched_by_controller: bool,
    terminate_on_close: bool,
    stop_timeout_ms: u32,
    terminate_exit_code: u32,
    tainted: bool,
    stop_event_names: Vec<String>,
    cancel_handle: Option<LifecycleCancelHandle>,
    session: Option<MirroredSession>,
}

impl MirroredLifecycle {
    #[cfg_attr(all(test, miri), allow(dead_code))]
    fn from_controller(ctrl: &LifecycleController) -> Option<Self> {
        let snap = ctrl.snapshot();
        if matches!(snap.phase, LifecyclePhase::Idle | LifecyclePhase::Closed) {
            return None;
        }
        let pid = snap.pid.unwrap_or(0);
        let cancel_handle = ctrl.cancel_handle();
        if pid == 0 && snap.stop_events.is_empty() && cancel_handle.is_none() {
            return None;
        }
        let policy = ctrl.policy();
        Some(Self {
            pid,
            creation_time: snap.creation_time.unwrap_or(0),
            launched_by_controller: snap.launched_by_controller,
            terminate_on_close: policy.terminate_on_close,
            stop_timeout_ms: policy.stop_timeout_ms,
            terminate_exit_code: policy.terminate_exit_code,
            tainted: snap.tainted,
            stop_event_names: snap.stop_events,
            cancel_handle,
            session: ctrl.session().map(MirroredSession::from_session),
        })
    }
}

/// Summary report collected by [`run_emergency_lifecycle_teardown`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct EmergencyLifecycleReport {
    canceled_wait: bool,
    target_alive: bool,
    stop_signaled: usize,
    stop_wait_exited: bool,
    session_cleaned: bool,
    terminated_target: bool,
    errors: Vec<String>,
}

trait EmergencyLifecycleOps {
    fn cancel_wait(&mut self, handle: &LifecycleCancelHandle) -> Result<(), String>;
    fn open_process(
        &mut self,
        pid: u32,
        expected_creation_time: u64,
        need_terminate: bool,
    ) -> Result<(), String>;
    fn is_process_alive(&mut self) -> bool;
    fn signal_stop_event(&mut self, name: &str) -> Result<(), String>;
    fn wait_process_exit(&mut self, timeout_ms: u32) -> Result<bool, String>;
    fn resume_thread(
        &mut self,
        tid: u32,
        saved_context: Option<&AlignedContext>,
    ) -> Result<(), String>;
    fn free_region(&mut self, base: u64) -> Result<(), String>;
    fn terminate_process(&mut self, exit_code: u32) -> Result<(), String>;
}

/// Executes best-effort emergency lifecycle teardown using `ops`:
/// 1. Cancels any pending ready wait via `cancel_handle`.
/// 2. Opens and verifies process identity (`creation_time`) and liveness.
/// 3. If alive and untainted: signals named stop events in strict LIFO order, continuing on
///    per-event errors, and runs a bounded stop-grace wait.
/// 4. If still alive: resumes any suspended thread, re-checks liveness, and (when untainted)
///    frees tracked remote regions in strict LIFO order.
/// 5. If still alive and launched by this controller with `terminate_on_close`: terminates the
///    target with `terminate_exit_code`.
fn run_emergency_lifecycle_teardown(
    snapshot: &MirroredLifecycle,
    ops: &mut dyn EmergencyLifecycleOps,
) -> EmergencyLifecycleReport {
    let mut report = EmergencyLifecycleReport::default();

    if let Some(ref handle) = snapshot.cancel_handle {
        match ops.cancel_wait(handle) {
            Ok(()) => report.canceled_wait = true,
            Err(err) => report.errors.push(format!("cancel wait: {err}")),
        }
    }

    if snapshot.pid == 0 {
        return report;
    }

    let has_stop_events = !snapshot.tainted && !snapshot.stop_event_names.is_empty();
    let has_thread = snapshot
        .session
        .as_ref()
        .and_then(|s| s.suspended_thread.as_ref())
        .is_some_and(|t| t.tid != 0);
    let has_regions = !snapshot.tainted
        && snapshot
            .session
            .as_ref()
            .is_some_and(|s| s.regions.iter().any(|&base| base != 0));
    let has_terminate = snapshot.launched_by_controller && snapshot.terminate_on_close;

    if !has_stop_events && !has_thread && !has_regions && !has_terminate {
        return report;
    }

    if let Err(err) = ops.open_process(snapshot.pid, snapshot.creation_time, has_terminate) {
        report.errors.push(format!("open process pid={}: {err}", snapshot.pid));
        return report;
    }

    let mut target_alive = ops.is_process_alive();
    report.target_alive = target_alive;
    if !target_alive {
        return report;
    }

    if has_stop_events {
        for name in snapshot.stop_event_names.iter().rev() {
            match ops.signal_stop_event(name) {
                Ok(()) => report.stop_signaled += 1,
                Err(err) => report
                    .errors
                    .push(format!("signal stop event '{name}': {err}")),
            }
        }
        if report.stop_signaled > 0 && snapshot.stop_timeout_ms > 0 {
            match ops.wait_process_exit(snapshot.stop_timeout_ms) {
                Ok(true) => {
                    report.stop_wait_exited = true;
                    target_alive = false;
                }
                Ok(false) => {}
                Err(err) => report.errors.push(format!("stop grace wait: {err}")),
            }
        }
    }

    if target_alive && let Some(ref sess) = snapshot.session {
        let mut resumed_thread = false;
        if let Some(ref thread) = sess.suspended_thread
            && thread.tid != 0
        {
            if let Err(err) = ops.resume_thread(thread.tid, thread.saved_context.as_deref()) {
                report
                    .errors
                    .push(format!("resume thread tid={}: {err}", thread.tid));
            }
            resumed_thread = true;
        }

        if resumed_thread {
            target_alive = ops.is_process_alive();
        }

        if target_alive && !snapshot.tainted {
            for &base in sess.regions.iter().rev() {
                if base != 0
                    && let Err(err) = ops.free_region(base)
                {
                    report
                        .errors
                        .push(format!("free region 0x{base:016x}: {err}"));
                }
            }
        }
        report.session_cleaned = true;
    }

    if target_alive && has_terminate {
        match ops.terminate_process(snapshot.terminate_exit_code) {
            Ok(()) => report.terminated_target = true,
            Err(err) => report
                .errors
                .push(format!("terminate process pid={}: {err}", snapshot.pid)),
        }
    }

    report
}

/// Caps the native console-ctrl stop grace wait so emergency teardown stays well inside
/// Windows' ~5s `CTRL_CLOSE_EVENT` / `CTRL_SHUTDOWN_EVENT` handler deadline.
#[cfg(all(windows, not(miri)))]
const EMERGENCY_MAX_STOP_TIMEOUT_MS: u32 = 1_500;

#[cfg(all(windows, not(miri)))]
struct NativeEmergencyLifecycleOps {
    process: Option<CloseOnDrop>,
}

#[cfg(all(windows, not(miri)))]
impl NativeEmergencyLifecycleOps {
    const fn new() -> Self {
        Self { process: None }
    }
}

#[cfg(all(windows, not(miri)))]
impl EmergencyLifecycleOps for NativeEmergencyLifecycleOps {
    fn cancel_wait(&mut self, handle: &LifecycleCancelHandle) -> Result<(), String> {
        handle.cancel().map_err(|e| e.to_string())
    }

    fn open_process(
        &mut self,
        pid: u32,
        expected_creation_time: u64,
        need_terminate: bool,
    ) -> Result<(), String> {
        let base_access =
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION | PROCESS_SYNCHRONIZE;
        let full_access = if need_terminate {
            base_access | PROCESS_TERMINATE
        } else {
            base_access
        };
        // SAFETY: Plain Win32 `OpenProcess` acquiring a fresh local handle on the ctrl thread.
        let mut raw = unsafe { OpenProcess(full_access, 0, pid) };
        if (raw.is_null() || raw == INVALID_HANDLE_VALUE) && need_terminate {
            let term_only =
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE;
            // SAFETY: Fallback without `PROCESS_VM_OPERATION` so termination still succeeds.
            raw = unsafe { OpenProcess(term_only, 0, pid) };
        }
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            // SAFETY: Reads the calling thread's last-error slot.
            let err = unsafe { GetLastError() };
            return Err(format!("OpenProcess failed: win32_error={err}"));
        }
        let guard = CloseOnDrop(raw);
        if expected_creation_time != 0 {
            let mut creation = FILETIME::default();
            let mut exit = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            // SAFETY: `guard.0` is an open process handle and all four `FILETIME` pointers are valid.
            let ok = unsafe {
                GetProcessTimes(
                    guard.0,
                    &raw mut creation,
                    &raw mut exit,
                    &raw mut kernel,
                    &raw mut user,
                )
            };
            if ok == 0 {
                // SAFETY: Reads the calling thread's last-error slot.
                let err = unsafe { GetLastError() };
                return Err(format!("GetProcessTimes failed: win32_error={err}"));
            }
            let observed =
                ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64);
            if observed != expected_creation_time {
                return Err(format!(
                    "process identity mismatch: expected 0x{expected_creation_time:016x}, observed 0x{observed:016x}"
                ));
            }
        }
        self.process = Some(guard);
        Ok(())
    }

    fn is_process_alive(&mut self) -> bool {
        let Some(proc_guard) = self.process.as_ref() else {
            return false;
        };
        let mut code: u32 = 0;
        // SAFETY: `proc_guard.0` is a live process handle owned by `self`.
        let ok = unsafe { GetExitCodeProcess(proc_guard.0, &raw mut code) };
        if ok == 0 || code != STILL_ACTIVE as u32 {
            return false;
        }
        // SAFETY: Zero-timeout liveness probe disambiguating exit code 259 (`STILL_ACTIVE`).
        matches!(unsafe { WaitForSingleObject(proc_guard.0, 0) }, WAIT_TIMEOUT)
    }

    fn signal_stop_event(&mut self, name: &str) -> Result<(), String> {
        if name.is_empty() || name.contains('\0') {
            return Err("invalid stop event name".to_string());
        }
        let mut wide: Vec<u16> = name.encode_utf16().collect();
        wide.push(0);
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 event name.
        let raw = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, wide.as_ptr()) };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            // SAFETY: Reads the calling thread's last-error slot.
            let err = unsafe { GetLastError() };
            return Err(format!("OpenEventW failed: win32_error={err}"));
        }
        let guard = CloseOnDrop(raw);
        // SAFETY: `guard.0` is an open event handle with `EVENT_MODIFY_STATE`.
        if unsafe { SetEvent(guard.0) } == 0 {
            // SAFETY: Reads the calling thread's last-error slot.
            let err = unsafe { GetLastError() };
            return Err(format!("SetEvent failed: win32_error={err}"));
        }
        Ok(())
    }

    fn wait_process_exit(&mut self, timeout_ms: u32) -> Result<bool, String> {
        let Some(proc_guard) = self.process.as_ref() else {
            return Err("process handle not open".to_string());
        };
        let bounded = timeout_ms.min(EMERGENCY_MAX_STOP_TIMEOUT_MS);
        // SAFETY: `proc_guard.0` is a live process handle with `SYNCHRONIZE`.
        let status = unsafe { WaitForSingleObject(proc_guard.0, bounded) };
        match status {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            WAIT_FAILED => {
                // SAFETY: Reads the calling thread's last-error slot.
                let err = unsafe { GetLastError() };
                Err(format!("WaitForSingleObject failed: win32_error={err}"))
            }
            other => Err(format!("WaitForSingleObject unexpected status 0x{other:08x}")),
        }
    }

    fn resume_thread(
        &mut self,
        tid: u32,
        saved_context: Option<&AlignedContext>,
    ) -> Result<(), String> {
        let desired = if saved_context.is_some() {
            THREAD_SUSPEND_RESUME | THREAD_SET_CONTEXT
        } else {
            THREAD_SUSPEND_RESUME
        };
        // SAFETY: Opens a fresh local handle to `tid` on the control-handler thread.
        let mut raw = unsafe { OpenThread(desired, 0, tid) };
        let mut has_set_ctx = saved_context.is_some();
        if (raw.is_null() || raw == INVALID_HANDLE_VALUE) && has_set_ctx {
            has_set_ctx = false;
            // SAFETY: Fallback to suspend/resume rights so a suspended thread is still resumed.
            raw = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, tid) };
        }
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            // SAFETY: Reads the calling thread's last-error slot.
            let err = unsafe { GetLastError() };
            return Err(format!("OpenThread failed: win32_error={err}"));
        }
        let thread_guard = CloseOnDrop(raw);
        if has_set_ctx && let Some(ctx) = saved_context {
            // SAFETY: `ctx.as_ptr()` is 16-byte aligned and `thread_guard.0` has `THREAD_SET_CONTEXT`.
            let _ = unsafe { SetThreadContext(thread_guard.0, ctx.as_ptr()) };
        }
        // SAFETY: `thread_guard.0` is an open handle with `THREAD_SUSPEND_RESUME`.
        if unsafe { ResumeThread(thread_guard.0) } == u32::MAX {
            // SAFETY: Reads the calling thread's last-error slot.
            let err = unsafe { GetLastError() };
            return Err(format!("ResumeThread failed: win32_error={err}"));
        }
        Ok(())
    }

    fn free_region(&mut self, base: u64) -> Result<(), String> {
        let Some(proc_guard) = self.process.as_ref() else {
            return Err("process handle not open".to_string());
        };
        let addr_ptr = core::ptr::without_provenance_mut::<core::ffi::c_void>(base as usize);
        // SAFETY: `proc_guard.0` is a verified-alive process handle with `PROCESS_VM_OPERATION`
        // and `base` was recorded from `RemoteAlloc::base()` in the same process instance.
        if unsafe { VirtualFreeEx(proc_guard.0, addr_ptr, 0, MEM_RELEASE) } == 0 {
            // SAFETY: Reads the calling thread's last-error slot.
            let err = unsafe { GetLastError() };
            return Err(format!("VirtualFreeEx failed: win32_error={err}"));
        }
        Ok(())
    }

    fn terminate_process(&mut self, exit_code: u32) -> Result<(), String> {
        let Some(proc_guard) = self.process.as_ref() else {
            return Err("process handle not open".to_string());
        };
        // SAFETY: `proc_guard.0` is a verified-alive process handle opened with `PROCESS_TERMINATE`.
        if unsafe { TerminateProcess(proc_guard.0, exit_code) } == 0 {
            // SAFETY: Reads the calling thread's last-error slot.
            let err = unsafe { GetLastError() };
            return Err(format!("TerminateProcess failed: win32_error={err}"));
        }
        Ok(())
    }
}

struct ActiveLifecycleRegistry {
    active: Option<MirroredLifecycle>,
    tearing_down: bool,
    last_report: Option<EmergencyLifecycleReport>,
    #[cfg(test)]
    ops_override: Option<Box<dyn EmergencyLifecycleOps + Send>>,
}

impl ActiveLifecycleRegistry {
    const fn new() -> Self {
        Self {
            active: None,
            tearing_down: false,
            last_report: None,
            #[cfg(test)]
            ops_override: None,
        }
    }

    fn record_snapshot(&mut self, snapshot: MirroredLifecycle) {
        self.active = Some(snapshot);
    }

    fn clear_active(&mut self) {
        self.active = None;
    }

    fn clear(&mut self) {
        self.active = None;
        self.tearing_down = false;
        self.last_report = None;
    }

    /// Marks lifecycle teardown active and runs best-effort emergency teardown (cancel waits,
    /// LIFO stop events + bounded grace wait, thread resume / LIFO region free, and policy-driven
    /// termination), draining the active mirror first so repeated control events are idempotent.
    fn emergency_teardown(&mut self) -> Option<EmergencyLifecycleReport> {
        self.tearing_down = true;
        let snapshot = self.active.take()?;

        #[cfg(test)]
        if let Some(ops) = self.ops_override.as_deref_mut() {
            let report = run_emergency_lifecycle_teardown(&snapshot, ops);
            self.last_report = Some(report.clone());
            return Some(report);
        }

        #[cfg(all(windows, not(miri)))]
        {
            let mut native_ops = NativeEmergencyLifecycleOps::new();
            let report = run_emergency_lifecycle_teardown(&snapshot, &mut native_ops);
            self.last_report = Some(report.clone());
            Some(report)
        }
        #[cfg(not(all(windows, not(miri))))]
        {
            let _ = snapshot;
            None
        }
    }
}

static CTRL_EXIT_REQUESTED: AtomicBool = AtomicBool::new(false);
static ACTIVE_SLAT_HOOKS: Mutex<ActiveHookRegistry> = Mutex::new(ActiveHookRegistry::new());
static ACTIVE_SESSION_MIRROR: Mutex<ActiveSessionRegistry> =
    Mutex::new(ActiveSessionRegistry::new());
static ACTIVE_LIFECYCLE_MIRROR: Mutex<ActiveLifecycleRegistry> =
    Mutex::new(ActiveLifecycleRegistry::new());

fn lock_hook_registry() -> MutexGuard<'static, ActiveHookRegistry> {
    ACTIVE_SLAT_HOOKS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn lock_session_registry() -> MutexGuard<'static, ActiveSessionRegistry> {
    ACTIVE_SESSION_MIRROR
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn lock_lifecycle_registry() -> MutexGuard<'static, ActiveLifecycleRegistry> {
    ACTIVE_LIFECYCLE_MIRROR
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn is_hook_registry_tearing_down() -> bool {
    lock_hook_registry().tearing_down
}

fn is_session_registry_tearing_down() -> bool {
    lock_session_registry().tearing_down
}

fn is_lifecycle_registry_tearing_down() -> bool {
    lock_lifecycle_registry().tearing_down
}

#[cfg_attr(all(test, miri), allow(dead_code))]
fn record_session_mirror_unless_tearing_down(session: Option<&TargetSession>) -> bool {
    let mut reg = lock_session_registry();
    if reg.tearing_down {
        return false;
    }
    match session {
        Some(s) => reg.record_snapshot(MirroredSession::from_session(s)),
        None => reg.clear_active(),
    }
    true
}

#[cfg_attr(all(test, miri), allow(dead_code))]
fn sync_session_mirror_if_not_tearing_down(session: Option<&TargetSession>) {
    let _ = record_session_mirror_unless_tearing_down(session);
}

#[cfg_attr(all(test, miri), allow(dead_code))]
fn clear_session_mirror_active() {
    lock_session_registry().clear_active();
}

#[cfg_attr(all(test, miri), allow(dead_code))]
fn record_lifecycle_mirror_unless_tearing_down(ctrl: &LifecycleController) -> bool {
    let mut reg = lock_lifecycle_registry();
    if reg.tearing_down {
        return false;
    }
    match MirroredLifecycle::from_controller(ctrl) {
        Some(snap) => reg.record_snapshot(snap),
        None => reg.clear_active(),
    }
    true
}

#[cfg_attr(all(test, miri), allow(dead_code))]
fn sync_lifecycle_mirror_if_not_tearing_down(ctrl: &LifecycleController) {
    let _ = record_lifecycle_mirror_unless_tearing_down(ctrl);
}

#[cfg_attr(all(test, miri), allow(dead_code))]
fn clear_lifecycle_mirror_active() {
    lock_lifecycle_registry().clear_active();
}

/// Handles a console control event by disarming all registered SLAT shadow hooks in
/// `hooks` -> `arena` order, then performing best-effort session and lifecycle teardown
/// (canceling pending waits, signaling stop events LIFO + bounded grace wait, resuming any
/// suspended thread, freeing tracked regions LIFO if untainted and alive, and applying launch
/// termination policy), and returning `false` (`FALSE`) so Windows proceeds with default
/// termination only after emergency cleanup finishes.
fn handle_console_ctrl_event(ctrl_type: u32) -> bool {
    if !is_termination_ctrl_event(ctrl_type) {
        return false;
    }
    CTRL_EXIT_REQUESTED.store(true, Ordering::Release);
    {
        let mut reg = lock_hook_registry();
        let _ = reg.emergency_teardown();
    }
    {
        let mut sess = lock_session_registry();
        let _ = sess.emergency_teardown();
    }
    {
        let mut lc = lock_lifecycle_registry();
        let _ = lc.emergency_teardown();
    }
    false
}

/// Windows `SetConsoleCtrlHandler` callback (`PHANDLER_ROUTINE`).
///
/// Never unwinds across the `extern "system"` FFI boundary (`catch_unwind`) and never
/// touches stack-owned `AppState`; see [`ActiveHookRegistry`] for the full soundness
/// argument and residual limitations.
#[cfg(windows)]
unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> BOOL {
    let handled =
        std::panic::catch_unwind(|| handle_console_ctrl_event(ctrl_type)).unwrap_or(false);
    if handled { 1 } else { 0 }
}

struct ConsoleCtrlGuard<U: FnOnce()> {
    registered: bool,
    unregister: Option<U>,
}

impl<U: FnOnce()> ConsoleCtrlGuard<U> {
    fn register_with(register: impl FnOnce() -> bool, unregister: U) -> Self {
        let registered = register();
        Self {
            registered,
            unregister: registered.then_some(unregister),
        }
    }

    #[cfg(test)]
    fn is_registered(&self) -> bool {
        self.registered
    }
}

impl<U: FnOnce()> Drop for ConsoleCtrlGuard<U> {
    fn drop(&mut self) {
        if let Some(unregister) = self.unregister.take() {
            unregister();
        }
        self.registered = false;
    }
}

struct RegistryResetGuard;

impl Drop for RegistryResetGuard {
    fn drop(&mut self) {
        // Synchronizes with any in-flight console-ctrl callback before clearing state.
        lock_hook_registry().clear();
        lock_session_registry().clear();
        lock_lifecycle_registry().clear();
        CTRL_EXIT_REQUESTED.store(false, Ordering::Release);
    }
}

/// RAII scope guard for process-wide console-ctrl registration and registry cleanup.
///
/// Field declaration order is load-bearing: `handler` unregisters the OS callback FIRST so
/// no new callback can start, and `_registry_cleanup` then acquires [`ACTIVE_SLAT_HOOKS`]
/// (draining any already-in-flight callback) and resets the registry.
struct NativeConsoleCtrlGuard {
    _handler: ConsoleCtrlGuard<fn()>,
    _registry_cleanup: RegistryResetGuard,
}

#[cfg(test)]
impl NativeConsoleCtrlGuard {
    fn is_registered(&self) -> bool {
        self._handler.is_registered()
    }
}

#[cfg(all(windows, not(miri)))]
fn register_native_console_ctrl_handler() -> NativeConsoleCtrlGuard {
    fn unregister() {
        // SAFETY: Unregisters the exact `console_ctrl_handler` callback registered below.
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 0);
        }
    }

    CTRL_EXIT_REQUESTED.store(false, Ordering::Release);
    lock_hook_registry().clear();
    lock_session_registry().clear();
    lock_lifecycle_registry().clear();
    let _handler = ConsoleCtrlGuard::register_with(
        || {
            // SAFETY: `console_ctrl_handler` is a valid `extern "system"` `PHANDLER_ROUTINE`
            // that catches panics before returning across FFI and uses only synchronized
            // process-global state.
            unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) != 0 }
        },
        unregister as fn(),
    );
    NativeConsoleCtrlGuard {
        _handler,
        _registry_cleanup: RegistryResetGuard,
    }
}

#[cfg(not(all(windows, not(miri))))]
#[cfg_attr(all(test, miri), allow(dead_code))]
fn register_native_console_ctrl_handler() -> NativeConsoleCtrlGuard {
    fn noop() {}

    CTRL_EXIT_REQUESTED.store(false, Ordering::Release);
    lock_hook_registry().clear();
    lock_session_registry().clear();
    lock_lifecycle_registry().clear();
    let _handler = ConsoleCtrlGuard::register_with(|| true, noop as fn());
    NativeConsoleCtrlGuard {
        _handler,
        _registry_cleanup: RegistryResetGuard,
    }
}

/// Initializes `arena` while keeping [`ACTIVE_SLAT_HOOKS`] synchronized without ever holding
/// the registry mutex across `arena.init_with`, `read_mem`, `create_shadow`, or any
/// `log_err!` / stdout I/O.
fn init_arena_tracked_with<ReadMem, CreateShadow>(
    arena: &mut HookArena,
    kernel: &KernelState,
    read_mem: ReadMem,
    mut create_shadow: CreateShadow,
) -> bool
where
    ReadMem: FnMut(u64, &mut [u8]) -> bool,
    CreateShadow: FnMut(u64, u64, usize, &[u8]) -> Option<(Shadow, u64)>,
{
    if is_hook_registry_tearing_down() {
        return false;
    }

    arena.init_with(kernel, read_mem, |kernel_cr3, page_va, off, patch| {
        if is_hook_registry_tearing_down() {
            return None;
        }

        let (shadow, pad_gpa) = create_shadow(kernel_cr3, page_va, off, patch)?;

        let mut reg = lock_hook_registry();
        if reg.tearing_down {
            if pad_gpa != 0 {
                reg.invoke_hook_remove(pad_gpa);
            }
            drop(reg);
            drop(shadow);
            return None;
        }
        if pad_gpa != 0 {
            reg.record_arena(pad_gpa);
        }
        drop(reg);
        Some(shadow)
    })
}

#[cfg_attr(all(test, miri), allow(dead_code))]
unsafe fn init_arena_tracked(arena: &mut HookArena, kernel: &KernelState) -> bool {
    init_arena_tracked_with(
        arena,
        kernel,
        |va, out| {
            // SAFETY: Forwarded from caller's hypervisor/kernel contract.
            unsafe { kernel.read_bytes_curr(va, out) }
        },
        |kernel_cr3, page_va, off, patch| {
            // SAFETY: Forwarded from caller's hypervisor/SLAT contract.
            let shadow = unsafe { Shadow::create(kernel_cr3, page_va, off, patch) }?;
            let pad_gpa = shadow.gpa();
            Some((shadow, pad_gpa))
        },
    )
}

/// Tracks per-install shadow creation against [`ACTIVE_SLAT_HOOKS`] without holding the
/// registry mutex across `Shadow::create` or `log_err!`.
///
/// Immediately disarms any shadow created concurrently with `tearing_down`, and rolls back a
/// newly-recorded target entry if a cross-page overflow shadow fails or unwinds (without ever
/// touching pre-existing hooks).
struct TrackedHookInstallSession {
    target_va: usize,
    recorded_target_gpa: Option<u64>,
    armed: bool,
}

impl TrackedHookInstallSession {
    fn new(target_va: usize) -> Self {
        Self {
            target_va,
            recorded_target_gpa: None,
            armed: false,
        }
    }

    fn create_and_track<F>(&mut self, create_shadow: F) -> Option<Shadow>
    where
        F: FnOnce() -> Option<(Shadow, u64)>,
    {
        if is_hook_registry_tearing_down() {
            return None;
        }

        let (shadow, gpa) = create_shadow()?;

        let mut reg = lock_hook_registry();
        if reg.tearing_down {
            if gpa != 0 {
                reg.invoke_hook_remove(gpa);
            }
            drop(reg);
            drop(shadow);
            return None;
        }
        if let Some(first_gpa) = self.recorded_target_gpa {
            if gpa != 0 {
                reg.record_hook(self.target_va, first_gpa, Some(gpa));
            }
        } else if gpa != 0 {
            reg.record_hook(self.target_va, gpa, None);
            self.recorded_target_gpa = Some(gpa);
            self.armed = true;
        }
        drop(reg);
        Some(shadow)
    }

    fn commit(&mut self) {
        self.armed = false;
    }
}

impl Drop for TrackedHookInstallSession {
    fn drop(&mut self) {
        if self.armed {
            let mut reg = lock_hook_registry();
            reg.forget_hook(self.target_va);
        }
    }
}

/// Installs an inline hook via `hooks.install_with` while keeping [`ACTIVE_SLAT_HOOKS`]
/// synchronized without ever holding the registry mutex across `install_with`, `read_mem`,
/// `translate_page`, `create_shadow`, `arena.alloc`, or any `log_err!` / stdout I/O.
#[allow(clippy::too_many_arguments)]
fn hook_install_tracked_with<ReadMem, TranslatePage, CreateShadow>(
    hooks: &mut HookManager,
    arena: &mut HookArena,
    target_va: usize,
    pre: &[u8],
    post: &[u8],
    monitor: bool,
    read_mem: ReadMem,
    translate_page: TranslatePage,
    mut create_shadow: CreateShadow,
) -> bool
where
    ReadMem: FnMut(u64, &mut [u8]) -> bool,
    TranslatePage: FnMut(u64) -> u64,
    CreateShadow: FnMut(u64, u64, usize, &[u8]) -> Option<(Shadow, u64)>,
{
    if is_hook_registry_tearing_down() {
        return false;
    }

    let mut session = TrackedHookInstallSession::new(target_va);
    let ok = hooks.install_with(
        arena,
        target_va,
        pre,
        post,
        monitor,
        read_mem,
        translate_page,
        |page_va, page_gpa, off, patch| {
            session.create_and_track(|| create_shadow(page_va, page_gpa, off, patch))
        },
    );
    if !ok {
        return false;
    }

    // Reconcile the registry entry for hooks that reused an already-active shared shadow page
    // (where `create_shadow` was not invoked for the reused page) so removing an earlier sibling
    // hook never drops the shared page GPA from emergency teardown.
    if let Some(rec) = hooks.get(target_va) {
        let target_gpa = rec.target.page_gpa;
        let overflow_gpa = rec.overflow.map(|p| p.page_gpa);
        let mut reg = lock_hook_registry();
        if reg.tearing_down {
            drop(reg);
            let _ = hooks.remove(arena, target_va);
            return false;
        }
        reg.record_hook(target_va, target_gpa, overflow_gpa);
        drop(reg);
    }
    session.commit();
    true
}

/// Removes an inline hook via `hooks.remove` without ever holding [`ACTIVE_SLAT_HOOKS`]
/// across `hooks.remove` (which may call `log_err!` when absent) or any stdout I/O.
fn hook_remove_tracked(hooks: &mut HookManager, arena: &mut HookArena, target_va: usize) -> bool {
    let ok = hooks.remove(arena, target_va);
    if ok {
        let mut reg = lock_hook_registry();
        reg.forget_hook(target_va);
    }
    ok
}

/// Live [`CommandBackend`] wrapper that mirrors installed/removed SLAT hook GPAs into
/// [`ACTIVE_SLAT_HOOKS`], active session metadata into [`ACTIVE_SESSION_MIRROR`], and active
/// lifecycle metadata into [`ACTIVE_LIFECYCLE_MIRROR`] under lock so [`console_ctrl_handler`]
/// can disarm hooks and perform best-effort session + lifecycle teardown cleanly on Ctrl+C /
/// console close without aliasing stack-owned [`AppState`].
#[cfg_attr(all(test, miri), allow(dead_code))]
struct TrackedNativeCommandBackend<'a> {
    hooks: &'a mut HookManager,
    arena: &'a mut HookArena,
    sessions: &'a mut SessionManager,
    lifecycle: &'a mut LifecycleController,
    kernel: &'a mut KernelState,
}

#[cfg_attr(all(test, miri), allow(dead_code))]
impl<'a> TrackedNativeCommandBackend<'a> {
    /// # Safety
    /// Caller must ensure the compatible `hyperv-attachment` hypervisor is active and that
    /// `hooks`, `arena`, `sessions`, `lifecycle`, and `kernel` satisfy all hypercall,
    /// memory-residency, aliasing, and lifetime contracts for commands dispatched through this
    /// backend.
    unsafe fn new(
        hooks: &'a mut HookManager,
        arena: &'a mut HookArena,
        sessions: &'a mut SessionManager,
        lifecycle: &'a mut LifecycleController,
        kernel: &'a mut KernelState,
    ) -> Self {
        Self {
            hooks,
            arena,
            sessions,
            lifecycle,
            kernel,
        }
    }

    fn active_session(&self) -> Option<&TargetSession> {
        if let Some(session) = self.sessions.active() {
            Some(session)
        } else if self.lifecycle.phase() != LifecyclePhase::TargetExited {
            self.lifecycle.session()
        } else {
            None
        }
    }

    fn active_session_mut(&mut self) -> Option<&mut TargetSession> {
        if self.sessions.is_open() {
            self.sessions.active_mut()
        } else if self.lifecycle.phase() != LifecyclePhase::TargetExited {
            self.lifecycle.session_mut()
        } else {
            None
        }
    }
}

impl CommandBackend for TrackedNativeCommandBackend<'_> {
    fn curr_cr3(&mut self) -> u64 {
        // SAFETY: Forwarded from `TrackedNativeCommandBackend::new` caller contract.
        unsafe { hypercall::curr_cr3() }
    }

    fn translate_va(&mut self, cr3: u64, va: u64) -> u64 {
        // SAFETY: Forwarded from `TrackedNativeCommandBackend::new` caller contract.
        unsafe { hypercall::translate_va(cr3, va) }
    }

    fn phys_copy(&mut self, src_phys: u64, dest_phys: u64, size: u64) -> bool {
        // SAFETY: Forwarded from `TrackedNativeCommandBackend::new` caller contract;
        // routes strictly through guarded `HcType::MemRead` + `HcType::MemWrite`.
        unsafe { hypercall::mem_copy_phys(src_phys, dest_phys, size) }
    }

    fn virt_copy(
        &mut self,
        src_cr3: u64,
        src_va: u64,
        dest_cr3: u64,
        dest_va: u64,
        size: u64,
    ) -> bool {
        // SAFETY: Forwarded from `TrackedNativeCommandBackend::new` caller contract;
        // routes strictly through guarded `HcType::MemRead` + `HcType::MemWrite`.
        unsafe { hypercall::mem_copy_virt(src_cr3, src_va, dest_cr3, dest_va, size) }
    }

    fn hide_page(&mut self, target_gpa: u64) -> bool {
        // SAFETY: Forwarded from `TrackedNativeCommandBackend::new` caller contract.
        unsafe { hypercall::hide_page(target_gpa) }
    }

    fn rem_heap_size(&mut self) -> usize {
        // SAFETY: Forwarded from `TrackedNativeCommandBackend::new` caller contract.
        unsafe { hypercall::rem_heap_size() }
    }

    fn flush_logs(&mut self, out: &mut [LogEntry]) -> usize {
        // SAFETY: `out` is a live, 8-byte-aligned, zero-initialized normal usermode slice of
        // `LogEntry`; `flush_logs_slice` pre-touches every 4 KiB page before issuing the
        // hypercall, and caller upholds the hypervisor contract.
        unsafe { hypercall::flush_logs_slice(out) }
    }

    fn parse_modules(&mut self) {
        // SAFETY: Forwarded from `TrackedNativeCommandBackend::new` caller contract.
        unsafe { self.kernel.parse_modules() }
    }

    fn kernel_state(&self) -> &KernelState {
        self.kernel
    }

    fn ensure_hooks_init(&mut self) -> bool {
        if is_hook_registry_tearing_down() {
            return false;
        }
        if self.arena.is_initialized() {
            return true;
        }
        // SAFETY: Forwarded from `TrackedNativeCommandBackend::new` caller contract.
        unsafe { init_arena_tracked(self.arena, self.kernel) }
    }

    fn hook_install(&mut self, target_va: usize, pre: &[u8], post: &[u8], monitor: bool) -> bool {
        let kernel_cr3 = self.kernel.kernel_cr3;
        let kernel: &KernelState = self.kernel;
        hook_install_tracked_with(
            self.hooks,
            self.arena,
            target_va,
            pre,
            post,
            monitor,
            |va, out| {
                // SAFETY: Forwarded from `TrackedNativeCommandBackend::new` caller contract.
                unsafe { kernel.read_bytes_curr(va, out) }
            },
            |page_va| {
                // SAFETY: Forwarded from `TrackedNativeCommandBackend::new` caller contract.
                unsafe { hypercall::translate_va(kernel_cr3, page_va) }
            },
            |page_va, page_gpa, off, patch| {
                // SAFETY: Forwarded from `TrackedNativeCommandBackend::new` caller contract.
                let shadow =
                    unsafe { Shadow::create_for_gpa(kernel_cr3, page_va, page_gpa, off, patch) }?;
                let gpa = shadow.gpa();
                Some((shadow, gpa))
            },
        )
    }

    fn hook_remove(&mut self, target_va: usize) -> bool {
        hook_remove_tracked(self.hooks, self.arena, target_va)
    }

    fn dump_to_disk(&mut self, path: &Path, mod_va: u64) -> bool {
        let kernel: &KernelState = self.kernel;
        sys::dump::to_disk(path, mod_va, |va, out| {
            // SAFETY: Forwarded from `TrackedNativeCommandBackend::new` caller contract.
            unsafe { kernel.read_bytes_curr(va, out) }
        })
    }

    fn script_compile(&mut self, src: &str, aliases: &cmd::alias::AliasMap) -> Vec<u8> {
        script::compile(src, aliases)
    }

    fn script_compile_file(&mut self, path: &Path, aliases: &cmd::alias::AliasMap) -> Vec<u8> {
        script::compile_file(path, aliases)
    }

    fn resolve_process_name(&mut self, name: &str) -> Result<u32, String> {
        usermode::nt::process::find_pid_by_name(name).map_err(|e| e.to_string())
    }

    fn session_open(&mut self, pid: u32) -> Result<SessionStatus, String> {
        if is_session_registry_tearing_down() {
            return Err("console termination in progress".to_string());
        }
        let status = self
            .sessions
            .open(self.kernel, pid)
            .map_err(|e| e.to_string())?;
        if !record_session_mirror_unless_tearing_down(self.sessions.active()) {
            let _ = self.sessions.close();
            return Err("console termination in progress".to_string());
        }
        Ok(status)
    }

    fn session_close(&mut self) -> TeardownReport {
        let report = self.sessions.close();
        clear_session_mirror_active();
        report
    }

    fn session_status(&self) -> Option<SessionStatus> {
        self.active_session().map(TargetSession::status)
    }

    fn session_modules(&self) -> Result<Vec<ProcessModule>, String> {
        let session = self
            .active_session()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        Ok(session.modules().to_vec())
    }

    fn session_refresh_modules(&mut self) -> Result<Vec<ProcessModule>, String> {
        let session = self
            .active_session_mut()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        session
            .refresh_modules()
            .map(|m| m.to_vec())
            .map_err(|e| e.to_string())
    }

    fn session_resolve_module(&self, name: &str) -> Result<ProcessModule, String> {
        let session = self
            .active_session()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        session
            .resolve_module(name)
            .cloned()
            .ok_or_else(|| SessionError::ModuleNotFound { name: name.to_owned() }.to_string())
    }

    fn session_resolve_export(&self, module: &str, symbol: &str) -> Result<u64, String> {
        let session = self
            .active_session()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        session
            .resolve_export(module, symbol)
            .map_err(|e| e.to_string())
    }

    fn session_read_memory(&self, addr: u64, out: &mut [u8]) -> Result<(), String> {
        let session = self
            .active_session()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        session.read_memory(addr, out).map_err(|e| e.to_string())
    }

    fn session_write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), String> {
        let session = self
            .active_session_mut()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        session.write_memory(addr, data).map_err(|e| e.to_string())
    }

    fn session_alloc_region(
        &mut self,
        preferred_base: u64,
        size: usize,
        protect: u32,
    ) -> Result<u64, String> {
        if is_session_registry_tearing_down() || is_lifecycle_registry_tearing_down() {
            return Err("console termination in progress".to_string());
        }
        if self.sessions.is_open() {
            let base = self
                .sessions
                .alloc_region_at(preferred_base, size, protect)
                .map_err(|e| e.to_string())?;
            if !record_session_mirror_unless_tearing_down(self.sessions.active()) {
                let _ = self.sessions.free_region(base);
                return Err("console termination in progress".to_string());
            }
            return Ok(base);
        }
        if self.lifecycle.phase() != LifecyclePhase::TargetExited
            && let Some(session) = self.lifecycle.session_mut()
        {
            let base = session
                .alloc_region_at(preferred_base, size, protect)
                .map_err(|e| e.to_string())?;
            if !record_lifecycle_mirror_unless_tearing_down(self.lifecycle) {
                if let Some(s) = self.lifecycle.session_mut() {
                    let _ = s.free_region(base);
                }
                return Err("console termination in progress".to_string());
            }
            return Ok(base);
        }
        Err(SessionError::NoActiveSession.to_string())
    }

    fn session_protect_region(
        &mut self,
        base: u64,
        offset: usize,
        len: Option<usize>,
        new_protect: u32,
    ) -> Result<u32, String> {
        let session = self
            .active_session_mut()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        session
            .protect_region(base, offset, len, new_protect)
            .map_err(|e| e.to_string())
    }

    fn session_free_region(&mut self, base: u64) -> Result<(), String> {
        if self.sessions.is_open() {
            let res = self.sessions.free_region(base).map_err(|e| e.to_string());
            sync_session_mirror_if_not_tearing_down(self.sessions.active());
            return res;
        }
        if self.lifecycle.phase() != LifecyclePhase::TargetExited
            && let Some(session) = self.lifecycle.session_mut()
        {
            let res = session.free_region(base).map_err(|e| e.to_string());
            sync_lifecycle_mirror_if_not_tearing_down(self.lifecycle);
            return res;
        }
        Err(SessionError::NoActiveSession.to_string())
    }

    fn session_regions(&self) -> Result<Vec<RegionSnapshot>, String> {
        let session = self
            .active_session()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        Ok(session.region_snapshots())
    }

    fn session_load_module(
        &mut self,
        path: &str,
        mode: InvokeMode,
        timeout_ms: u32,
    ) -> Result<LoadedModuleRecord, String> {
        if is_session_registry_tearing_down() || is_lifecycle_registry_tearing_down() {
            return Err("console termination in progress".to_string());
        }
        if self.sessions.is_open() {
            let res = self
                .sessions
                .load_module_with(path, mode, timeout_ms)
                .map_err(|e| e.to_string());
            sync_session_mirror_if_not_tearing_down(self.sessions.active());
            return res;
        }
        if self.lifecycle.phase() != LifecyclePhase::TargetExited
            && let Some(session) = self.lifecycle.session_mut()
        {
            let res = session
                .load_module_with(path, mode, timeout_ms)
                .map_err(|e| e.to_string());
            sync_lifecycle_mirror_if_not_tearing_down(self.lifecycle);
            return res;
        }
        Err(SessionError::NoActiveSession.to_string())
    }

    fn session_unload_module(
        &mut self,
        name: &str,
        mode: InvokeMode,
        timeout_ms: u32,
    ) -> Result<LoadedModuleRecord, String> {
        if self.sessions.is_open() {
            let res = self
                .sessions
                .unload_module_with(name, mode, timeout_ms)
                .map_err(|e| e.to_string());
            sync_session_mirror_if_not_tearing_down(self.sessions.active());
            return res;
        }
        if self.lifecycle.phase() != LifecyclePhase::TargetExited
            && let Some(session) = self.lifecycle.session_mut()
        {
            let res = session
                .unload_module_with(name, mode, timeout_ms)
                .map_err(|e| e.to_string());
            sync_lifecycle_mirror_if_not_tearing_down(self.lifecycle);
            return res;
        }
        Err(SessionError::NoActiveSession.to_string())
    }

    fn session_loaded_modules(&self) -> Result<Vec<LoadedModuleRecord>, String> {
        let session = self
            .active_session()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        Ok(session.loaded_modules().to_vec())
    }

    fn session_map_image(
        &mut self,
        path: &str,
        pe_bytes: &[u8],
        opts: MapImageOptions,
    ) -> Result<MappedModuleInfo, String> {
        if is_session_registry_tearing_down() || is_lifecycle_registry_tearing_down() {
            return Err("console termination in progress".to_string());
        }
        if self.sessions.is_open() {
            let info = self
                .sessions
                .map_image(path, pe_bytes, opts)
                .map_err(|e| e.to_string())?;
            if !record_session_mirror_unless_tearing_down(self.sessions.active()) {
                let _ = self
                    .sessions
                    .unmap_image_with(info.base, UnmapImageOptions::no_detach());
                return Err("console termination in progress".to_string());
            }
            return Ok(info);
        }
        if self.lifecycle.phase() != LifecyclePhase::TargetExited
            && let Some(session) = self.lifecycle.session_mut()
        {
            let info = session
                .map_image(path, pe_bytes, opts)
                .map_err(|e| e.to_string())?;
            if !record_lifecycle_mirror_unless_tearing_down(self.lifecycle) {
                if let Some(s) = self.lifecycle.session_mut() {
                    let _ = s.unmap_image_with(info.base, UnmapImageOptions::no_detach());
                }
                return Err("console termination in progress".to_string());
            }
            return Ok(info);
        }
        Err(SessionError::NoActiveSession.to_string())
    }

    fn session_unmap_image(
        &mut self,
        target: UnmapTarget<'_>,
        opts: UnmapImageOptions,
    ) -> Result<MappedModuleInfo, String> {
        if self.sessions.is_open() {
            let res = self
                .sessions
                .unmap_image_with(target, opts)
                .map_err(|e| e.to_string());
            sync_session_mirror_if_not_tearing_down(self.sessions.active());
            return res;
        }
        if self.lifecycle.phase() != LifecyclePhase::TargetExited
            && let Some(session) = self.lifecycle.session_mut()
        {
            let res = session
                .unmap_image_with(target, opts)
                .map_err(|e| e.to_string());
            sync_lifecycle_mirror_if_not_tearing_down(self.lifecycle);
            return res;
        }
        Err(SessionError::NoActiveSession.to_string())
    }

    fn session_mapped_modules(&self) -> Result<Vec<MappedModuleInfo>, String> {
        let session = self
            .active_session()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        Ok(session.mapped_module_infos())
    }

    fn lifecycle_launch(
        &mut self,
        spec: &LaunchSpec,
        policy: LifecyclePolicy,
        attach_timeout_ms: u32,
    ) -> Result<LifecycleSnapshot, LifecycleCommandError> {
        if is_lifecycle_registry_tearing_down() || is_session_registry_tearing_down() {
            return Err(LifecycleCommandError::terminating());
        }
        let _ = self.lifecycle.reset_if_closed();
        let res = self
            .lifecycle
            .launch_and_establish(self.kernel, spec, policy, attach_timeout_ms)
            .map_err(LifecycleCommandError::from);
        match res {
            Ok(snap) => {
                if !record_lifecycle_mirror_unless_tearing_down(self.lifecycle) {
                    let _ = self.lifecycle.teardown();
                    return Err(LifecycleCommandError::terminating());
                }
                Ok(snap)
            }
            Err(err) => {
                sync_lifecycle_mirror_if_not_tearing_down(self.lifecycle);
                Err(err)
            }
        }
    }

    fn lifecycle_attach(
        &mut self,
        target: &AttachTarget,
        attach_timeout_ms: u32,
    ) -> Result<LifecycleSnapshot, LifecycleCommandError> {
        if is_lifecycle_registry_tearing_down() || is_session_registry_tearing_down() {
            return Err(LifecycleCommandError::terminating());
        }
        let _ = self.lifecycle.reset_if_closed();
        let res = self
            .lifecycle
            .attach_and_establish(self.kernel, target, attach_timeout_ms)
            .map_err(LifecycleCommandError::from);
        match res {
            Ok(snap) => {
                if !record_lifecycle_mirror_unless_tearing_down(self.lifecycle) {
                    let _ = self.lifecycle.teardown();
                    return Err(LifecycleCommandError::terminating());
                }
                Ok(snap)
            }
            Err(err) => {
                sync_lifecycle_mirror_if_not_tearing_down(self.lifecycle);
                Err(err)
            }
        }
    }

    fn lifecycle_load(
        &mut self,
        spec: &ModuleLoadSpec,
    ) -> Result<LoadedModuleReady, LifecycleCommandError> {
        if is_lifecycle_registry_tearing_down() || is_session_registry_tearing_down() {
            return Err(LifecycleCommandError::terminating());
        }
        let res = self
            .lifecycle
            .load_and_await_ready(spec)
            .map_err(LifecycleCommandError::from);
        if !record_lifecycle_mirror_unless_tearing_down(self.lifecycle) {
            let _ = self.lifecycle.teardown();
            return Err(LifecycleCommandError::terminating());
        }
        res
    }

    fn lifecycle_dry_run_launch(
        &self,
        spec: &LaunchSpec,
        policy: LifecyclePolicy,
        attach_timeout_ms: u32,
    ) -> Result<LaunchDryRunPlan, LifecycleCommandError> {
        if is_lifecycle_registry_tearing_down() || is_session_registry_tearing_down() {
            return Err(LifecycleCommandError::terminating());
        }
        self.lifecycle
            .dry_run_launch(spec, policy, attach_timeout_ms)
            .map_err(LifecycleCommandError::from)
    }

    fn lifecycle_dry_run_attach(
        &self,
        target: &AttachTarget,
        attach_timeout_ms: u32,
    ) -> Result<AttachDryRunPlan, LifecycleCommandError> {
        if is_lifecycle_registry_tearing_down() || is_session_registry_tearing_down() {
            return Err(LifecycleCommandError::terminating());
        }
        self.lifecycle
            .dry_run_attach(target, attach_timeout_ms)
            .map_err(LifecycleCommandError::from)
    }

    fn lifecycle_dry_run_load(
        &self,
        spec: &ModuleLoadSpec,
    ) -> Result<LoadDryRunPlan, LifecycleCommandError> {
        if is_lifecycle_registry_tearing_down() || is_session_registry_tearing_down() {
            return Err(LifecycleCommandError::terminating());
        }
        self.lifecycle
            .dry_run_load(spec)
            .map_err(LifecycleCommandError::from)
    }

    fn lifecycle_procs(
        &self,
        filter: Option<&str>,
        include_all: bool,
    ) -> Result<Vec<InspectedProcess>, LifecycleCommandError> {
        if is_lifecycle_registry_tearing_down() || is_session_registry_tearing_down() {
            return Err(LifecycleCommandError::terminating());
        }
        usermode::nt::process::enumerate_inspected_processes(filter, include_all)
            .map_err(LifecycleCommandError::from)
    }

    fn lifecycle_snapshot(&self) -> LifecycleSnapshot {
        self.lifecycle.snapshot()
    }

    fn lifecycle_poll_events(&mut self) -> Vec<LifecycleEvent> {
        self.lifecycle.poll_events()
    }

    fn lifecycle_teardown(&mut self) -> LifecycleTeardownReport {
        let report = self.lifecycle.teardown();
        clear_lifecycle_mirror_active();
        report
    }

    fn lifecycle_cancel(&mut self) -> Result<(), LifecycleCommandError> {
        let Some(handle) = self.lifecycle.cancel_handle() else {
            return Err(LifecycleCommandError::no_active_lifecycle());
        };
        handle.cancel().map_err(LifecycleCommandError::from)
    }

    fn lifecycle_shared_cancel(&self) -> Option<SharedLifecycleCancel> {
        Some(self.lifecycle.shared_cancel())
    }

    fn read_file_bytes(&mut self, path: &Path) -> Result<Vec<u8>, String> {
        std::fs::read(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))
    }

    fn write_file_bytes(&mut self, path: &Path, data: &[u8]) -> Result<(), String> {
        std::fs::write(path, data).map_err(|e| format!("failed to write '{}': {e}", path.display()))
    }

    fn write_stdout(&mut self, bytes: &[u8]) {
        let stdout = io::stdout();
        let mut handle = stdout.lock();
        let _ = handle.write_all(bytes);
    }

    fn flush_stdout(&mut self) {
        let _ = io::stdout().flush();
    }

    fn flush_all_streams(&mut self) {
        let _ = io::stdout().flush();
        let _ = io::stderr().flush();
    }
}

#[cfg_attr(all(test, miri), allow(dead_code))]
struct NativeMainBackend;

#[cfg_attr(all(test, miri), allow(dead_code))]
impl NativeMainBackend {
    /// Creates the live native backend for process startup.
    ///
    /// # Safety
    /// Caller must ensure `main()` runs single-threaded with exclusive ownership of
    /// [`AppState`] and that either a compatible `hyperv-attachment` handler is active
    /// in Ring -1 or only presence-probe / usage paths will execute.
    unsafe fn new() -> Self {
        Self
    }
}

impl MainBackend for NativeMainBackend {
    fn configure_binary_stdio(&mut self) -> bool {
        configure_binary_stdio()
    }

    fn init_boot_key(&mut self) -> Result<u64, String> {
        hypercall::init_boot_key_from_uefi().map_err(|e| e.to_string())
    }

    fn bind_session(&mut self) -> bool {
        // SAFETY: Forwarded from `NativeMainBackend::new` caller contract.
        unsafe { hypercall::bind_session() }
    }

    fn unbind_session(&mut self) -> bool {
        // SAFETY: Forwarded from `NativeMainBackend::new` caller contract.
        unsafe { hypercall::unbind_session() }
    }

    fn probe_test(&mut self) -> u64 {
        // SAFETY: Forwarded from `NativeMainBackend::new` caller contract.
        unsafe { hypercall::test() }
    }

    fn curr_cr3(&mut self) -> u64 {
        // SAFETY: Forwarded from `NativeMainBackend::new` caller contract.
        unsafe { hypercall::curr_cr3() }
    }

    fn init_kernel(&mut self, kernel: &mut KernelState) -> bool {
        // SAFETY: Forwarded from `NativeMainBackend::new` caller contract.
        unsafe { kernel.init() }
    }

    fn run_diagnose(&mut self, kernel: &mut KernelState) -> i32 {
        // SAFETY: Forwarded from `NativeMainBackend::new` caller contract.
        unsafe { sys::diagnose::run(kernel) }
    }

    fn run_interactive(&mut self, state: &mut AppState) {
        // SAFETY: Forwarded from `NativeMainBackend::new` caller contract.
        let mut cmd_backend = unsafe {
            TrackedNativeCommandBackend::new(
                &mut state.hooks,
                &mut state.arena,
                &mut state.sessions,
                &mut state.lifecycle,
                &mut state.kernel,
            )
        };
        let stdin = io::stdin();
        let mut input = stdin.lock();
        cmd::run_with(&mut input, &mut cmd_backend);
    }

    fn run_bridge(&mut self, state: &mut AppState) -> i32 {
        // SAFETY: Forwarded from `NativeMainBackend::new` caller contract.
        let mut cmd_backend = unsafe {
            TrackedNativeCommandBackend::new(
                &mut state.hooks,
                &mut state.arena,
                &mut state.sessions,
                &mut state.lifecycle,
                &mut state.kernel,
            )
        };
        let mut stdin = io::stdin();
        cmd::run_bridge_with(&mut stdin, &mut cmd_backend)
    }

    fn write_stdout(&mut self, bytes: &[u8]) {
        let mut stdout = io::stdout().lock();
        let _ = stdout.write_all(bytes);
    }

    fn flush_stdout(&mut self) {
        let mut stdout = io::stdout().lock();
        let _ = stdout.flush();
    }
}

fn emit_log_line<B: MainBackend + ?Sized>(backend: &mut B, args: fmt::Arguments<'_>) {
    let mut formatted = String::new();
    if fmt::write(&mut formatted, args).is_err() {
        return;
    }
    if let Some(nul_pos) = formatted.find('\0') {
        formatted.truncate(nul_pos);
    }
    formatted.push('\n');
    backend.write_stdout(formatted.as_bytes());
}

fn init_auth_session<B: MainBackend + ?Sized>(
    backend: &mut B,
    prefix: &str,
) -> Result<(), i32> {
    if let Err(err) = backend.init_boot_key() {
        emit_log_line(
            backend,
            format_args!("{prefix}failed to load hypercall boot key: {err}"),
        );
        return Err(1);
    }

    if !backend.bind_session() {
        emit_log_line(
            backend,
            format_args!(
                "{prefix}hyper-v session binding failed (attachment not loaded or key rejected)"
            ),
        );
        return Err(2);
    }

    Ok(())
}

/// Dispatches all six [`StartupMode`] paths over caller-supplied CLI arguments (excluding
/// `argv[0]`) using an owned stack [`AppState`] and an injectable [`MainBackend`].
///
/// `AppState` lives in the scoped dispatch block so `hooks` drops strictly before `arena`,
/// which drops strictly before `sessions`, which drops strictly before `lifecycle`, and `kernel`
/// drops last on both normal return and panic unwind — and strictly BEFORE best-effort
/// `unbind_session()` runs on clean exit (so `HookManager`/`HookArena` `hook_remove` hypercalls
/// execute while `BOUND_CR3` is still active).
pub fn run_main_with<B: MainBackend + ?Sized>(args: &[&[u8]], backend: &mut B) -> i32 {
    let mut session_bound = false;
    let code = 'mode: {
        let mut state: AppState = AppState::new();

        match startup::select_mode(args) {
            StartupMode::Bridge => {
                if !backend.configure_binary_stdio() {
                    emit_log_line(
                        backend,
                        format_args!("bridge startup: failed to configure binary stdio"),
                    );
                    break 'mode 1;
                }

                if let Err(code) = init_auth_session(backend, "bridge startup: ") {
                    break 'mode code;
                }
                session_bound = true;

                let response = backend.probe_test();
                if response != EXPECTED_PROBE {
                    emit_log_line(
                        backend,
                        format_args!(
                            "bridge startup: hyper-v probe returned 0x{response:x} (expected 0x1337)"
                        ),
                    );
                    break 'mode 2;
                }

                // Bridge startup intentionally leaves the hook arena untouched until an `akh` request.
                if !backend.init_kernel(&mut state.kernel) {
                    emit_log_line(
                        backend,
                        format_args!("bridge startup: kernel initialization failed"),
                    );
                    break 'mode 4;
                }

                backend.write_stdout(BRIDGE_READY_BANNER);
                backend.flush_stdout();
                backend.run_bridge(&mut state)
            }
            StartupMode::Diagnose => {
                if let Err(code) = init_auth_session(backend, "") {
                    break 'mode code;
                }
                session_bound = true;
                backend.run_diagnose(&mut state.kernel)
            }
            StartupMode::Check => {
                if let Err(code) = init_auth_session(backend, "") {
                    break 'mode code;
                }
                session_bound = true;

                let response = backend.probe_test();
                emit_log_line(
                    backend,
                    format_args!("hyper-v probe: 0x{response:x} (expected 0x1337)"),
                );
                if response != EXPECTED_PROBE {
                    emit_log_line(
                        backend,
                        format_args!("hyper-v attachment did not respond to the presence probe"),
                    );
                    break 'mode 2;
                }

                let cr3 = backend.curr_cr3();
                emit_log_line(backend, format_args!("guest CR3: 0x{cr3:x}"));
                if cr3 == 0 {
                    emit_log_line(
                        backend,
                        format_args!(
                            "hyper-v presence probe passed, but the CR3 query returned zero"
                        ),
                    );
                    break 'mode 3;
                }

                emit_log_line(
                    backend,
                    format_args!("hyper-v attachment is loaded and responding"),
                );
                0
            }
            StartupMode::Modules => {
                if let Err(code) = init_auth_session(backend, "") {
                    break 'mode code;
                }
                session_bound = true;

                if !backend.init_kernel(&mut state.kernel) {
                    break 'mode 4;
                }

                let formatted = cmd::display::format_modules(&state.kernel);
                if !formatted.is_empty() {
                    backend.write_stdout(&formatted);
                }
                let count = state.kernel.modules_list.len();
                emit_log_line(backend, format_args!("kernel-module count: {count}"));
                0
            }
            StartupMode::Usage => {
                backend.write_stdout(startup::USAGE);
                64
            }
            StartupMode::Interactive => {
                if let Err(code) = init_auth_session(backend, "") {
                    break 'mode code;
                }
                session_bound = true;

                // Interactive startup intentionally leaves the hook arena untouched until an `akh`
                // command triggers `ensure_hooks_init` (matching `--bridge`).
                if !backend.init_kernel(&mut state.kernel) {
                    emit_log_line(backend, format_args!("sys::init failed"));
                    break 'mode 1;
                }

                backend.run_interactive(&mut state);
                0
            }
        }
    };

    if session_bound {
        let _ = backend.unbind_session();
    }
    code
}

#[cfg_attr(all(test, miri), allow(dead_code))]
fn run_native() -> i32 {
    // Register the console control handler BEFORE entering `run_main_with` so `_ctrl_guard`
    // outlives `AppState` on both normal return and panic unwind (`PORTING.md` §3.7).
    let _ctrl_guard = register_native_console_ctrl_handler();
    let raw_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let arg_slices = os_args_to_slices(&raw_args);
    // SAFETY: Single-threaded process entry point owning `AppState` inside `run_main_with`.
    let mut backend = unsafe { NativeMainBackend::new() };
    run_main_with(&arg_slices, &mut backend)
}

fn main() {
    let code = run_native();
    // `AppState` inside `run_main_with` has already dropped in deterministic field order
    // (`hooks` -> `arena` -> `sessions` -> `lifecycle` -> `kernel`) before `run_native()` returned.
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
    if code != 0 {
        std::process::exit(code);
    }
}

#[cfg(test)]
mod tests {
    use core::cell::RefCell;
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::io;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError, TryLockError};

    use pe::SectionCharacteristics;
    use usermode::cmd::lifecycle::LifecycleCommandError;
    use usermode::cmd::{self, CommandBackend};
    use usermode::hook::{HookArena, HookManager, Shadow};
    use usermode::nt::launch::LaunchSpec;
    use usermode::nt::thread::AlignedContext;
    use usermode::startup::{self, StartupMode};
    use usermode::sys::kernel::{KernelModule, KernelState};
    use usermode::sys::lifecycle::{
        AttachTarget, LifecycleCancelHandle, LifecycleController, LifecyclePhase, LifecyclePolicy,
        ModuleLoadSpec,
    };
    use usermode::sys::session::{
        InvokeMode, MapImageOptions, MappedModuleInfo, SessionManager, UnmapImageOptions,
        UnmapTarget,
    };

    use super::{
        ACTIVE_LIFECYCLE_MIRROR, ACTIVE_SESSION_MIRROR, ACTIVE_SLAT_HOOKS, AppState,
        BRIDGE_READY_BANNER, CTRL_EXIT_REQUESTED, ConsoleCtrlGuard, EXPECTED_PROBE,
        EmergencyLifecycleOps, EmergencyLifecycleReport, EmergencySessionOps, MainBackend,
        MirroredLifecycle, MirroredSession, MirroredSuspendedThread, TrackedHookInstallSession,
        TrackedNativeCommandBackend, handle_console_ctrl_event, hook_install_tracked_with,
        hook_remove_tracked, init_arena_tracked, init_arena_tracked_with, lock_hook_registry,
        lock_lifecycle_registry, lock_session_registry, os_args_to_slices,
        register_native_console_ctrl_handler, run_emergency_lifecycle_teardown,
        run_emergency_session_teardown, run_main_with,
    };
    #[cfg(windows)]
    use super::console_ctrl_handler;
    #[cfg(windows)]
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    };

    /// Serializes tests that touch the process-global console control handler / hook registry.
    static CTRL_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct MockMainBackend {
        binary_stdio_ok: bool,
        boot_key_result: Result<u64, String>,
        bind_session_ok: bool,
        unbind_session_ok: bool,
        probe_response: u64,
        cr3_value: u64,
        kernel_init_ok: bool,
        diagnose_code: i32,
        bridge_code: i32,
        panic_on_interactive: bool,
        seed_modules: Vec<(Vec<u8>, KernelModule)>,
        events: Vec<&'static str>,
        stdout: Vec<u8>,
        flushed: bool,
        stdout_at_bridge: Option<Vec<u8>>,
        flushed_before_bridge: bool,
        arena_initialized_at_interactive: Option<bool>,
        arena_base_va_at_interactive: Option<usize>,
        hooks_empty_at_interactive: Option<bool>,
        sessions_empty_at_interactive: Option<bool>,
        lifecycle_phase_at_interactive: Option<LifecyclePhase>,
        kernel_cr3_at_interactive: Option<u64>,
        arena_initialized_at_bridge: Option<bool>,
        hooks_empty_at_bridge: Option<bool>,
        sessions_empty_at_bridge: Option<bool>,
        lifecycle_phase_at_bridge: Option<LifecyclePhase>,
        diagnose_cr3_before: Option<u64>,
    }

    impl MockMainBackend {
        fn new() -> Self {
            Self {
                binary_stdio_ok: true,
                boot_key_result: Ok(0x0000_B4E1_92D3_47A5),
                bind_session_ok: true,
                unbind_session_ok: true,
                probe_response: EXPECTED_PROBE,
                cr3_value: 0x0000_0001_ABCD_E000,
                kernel_init_ok: true,
                diagnose_code: 0,
                bridge_code: 0,
                panic_on_interactive: false,
                seed_modules: Vec::new(),
                events: Vec::new(),
                stdout: Vec::new(),
                flushed: false,
                stdout_at_bridge: None,
                flushed_before_bridge: false,
                arena_initialized_at_interactive: None,
                arena_base_va_at_interactive: None,
                hooks_empty_at_interactive: None,
                sessions_empty_at_interactive: None,
                lifecycle_phase_at_interactive: None,
                kernel_cr3_at_interactive: None,
                arena_initialized_at_bridge: None,
                hooks_empty_at_bridge: None,
                sessions_empty_at_bridge: None,
                lifecycle_phase_at_bridge: None,
                diagnose_cr3_before: None,
            }
        }
    }

    impl MainBackend for MockMainBackend {
        fn configure_binary_stdio(&mut self) -> bool {
            self.events.push("configure_binary_stdio");
            self.binary_stdio_ok
        }

        fn init_boot_key(&mut self) -> Result<u64, String> {
            self.events.push("init_boot_key");
            self.boot_key_result.clone()
        }

        fn bind_session(&mut self) -> bool {
            self.events.push("bind_session");
            self.bind_session_ok
        }

        fn unbind_session(&mut self) -> bool {
            self.events.push("unbind_session");
            self.unbind_session_ok
        }

        fn probe_test(&mut self) -> u64 {
            self.events.push("probe_test");
            self.probe_response
        }

        fn curr_cr3(&mut self) -> u64 {
            self.events.push("curr_cr3");
            self.cr3_value
        }

        fn init_kernel(&mut self, kernel: &mut KernelState) -> bool {
            self.events.push("init_kernel");
            if !self.kernel_init_ok {
                return false;
            }
            kernel.user_cr3 = self.cr3_value;
            kernel.kernel_cr3 = self.cr3_value;
            kernel.modules_list.clear();
            for (name, module) in &self.seed_modules {
                kernel.modules_list.insert(name.clone(), module.clone());
            }
            true
        }

        fn run_diagnose(&mut self, kernel: &mut KernelState) -> i32 {
            self.events.push("run_diagnose");
            self.diagnose_cr3_before = Some(kernel.user_cr3);
            kernel.user_cr3 = self.cr3_value;
            kernel.kernel_cr3 = self.cr3_value;
            self.diagnose_code
        }

        fn run_interactive(&mut self, state: &mut AppState) {
            self.events.push("run_interactive");
            self.arena_initialized_at_interactive = Some(state.arena.is_initialized());
            self.arena_base_va_at_interactive = Some(state.arena.base_va());
            self.hooks_empty_at_interactive = Some(state.hooks.is_empty());
            self.sessions_empty_at_interactive = Some(state.sessions.is_empty());
            self.lifecycle_phase_at_interactive = Some(state.lifecycle.phase());
            self.kernel_cr3_at_interactive = Some(state.kernel.kernel_cr3);
            if self.panic_on_interactive {
                panic!("simulated interactive panic");
            }
        }

        fn run_bridge(&mut self, state: &mut AppState) -> i32 {
            self.events.push("run_bridge");
            self.stdout_at_bridge = Some(self.stdout.clone());
            self.flushed_before_bridge = self.flushed;
            self.arena_initialized_at_bridge = Some(state.arena.is_initialized());
            self.hooks_empty_at_bridge = Some(state.hooks.is_empty());
            self.sessions_empty_at_bridge = Some(state.sessions.is_empty());
            self.lifecycle_phase_at_bridge = Some(state.lifecycle.phase());
            self.bridge_code
        }

        fn write_stdout(&mut self, bytes: &[u8]) {
            self.events.push("write_stdout");
            self.stdout.extend_from_slice(bytes);
        }

        fn flush_stdout(&mut self) {
            self.events.push("flush_stdout");
            self.flushed = true;
        }
    }

    struct DropProbe<'a> {
        label: &'static str,
        events: &'a RefCell<Vec<&'static str>>,
    }

    impl<'a> DropProbe<'a> {
        fn new(label: &'static str, events: &'a RefCell<Vec<&'static str>>) -> Self {
            Self { label, events }
        }
    }

    impl Drop for DropProbe<'_> {
        fn drop(&mut self) {
            self.events.borrow_mut().push(self.label);
        }
    }

    #[test]
    fn bridge_mode_success_failures_ready_flush_and_lazy_arena() {
        // 1. Binary stdio setup failure -> exit 1, exact error, stops immediately.
        let mut backend = MockMainBackend::new();
        backend.binary_stdio_ok = false;
        assert_eq!(run_main_with(&[b"--bridge".as_slice()], &mut backend), 1);
        assert_eq!(
            backend.stdout,
            b"bridge startup: failed to configure binary stdio\n"
        );
        assert_eq!(backend.events, vec!["configure_binary_stdio", "write_stdout"]);

        // 2. Presence probe mismatch (0 and 0xDEAD_BEEF) -> exit 2, lowercase hex, stops before kernel init.
        for (probe, expected_line) in [
            (
                0u64,
                b"bridge startup: hyper-v probe returned 0x0 (expected 0x1337)\n".as_slice(),
            ),
            (
                0xDEAD_BEEFu64,
                b"bridge startup: hyper-v probe returned 0xdeadbeef (expected 0x1337)\n"
                    .as_slice(),
            ),
        ] {
            let mut backend = MockMainBackend::new();
            backend.probe_response = probe;
            assert_eq!(run_main_with(&[b"--bridge".as_slice()], &mut backend), 2);
            assert_eq!(backend.stdout, expected_line);
            assert_eq!(
                backend.events,
                vec![
                    "configure_binary_stdio",
                    "init_boot_key",
                    "bind_session",
                    "probe_test",
                    "write_stdout",
                    "unbind_session",
                ]
            );
        }

        // 3. Kernel initialization failure -> exit 4, exact error, no ready banner or run_bridge.
        let mut backend = MockMainBackend::new();
        backend.kernel_init_ok = false;
        assert_eq!(run_main_with(&[b"--bridge".as_slice()], &mut backend), 4);
        assert_eq!(
            backend.stdout,
            b"bridge startup: kernel initialization failed\n"
        );
        assert_eq!(
            backend.events,
            vec![
                "configure_binary_stdio",
                "init_boot_key",
                "bind_session",
                "probe_test",
                "init_kernel",
                "write_stdout",
                "unbind_session",
            ]
        );

        // 4. Success: ready banner written & flushed strictly BEFORE run_bridge, arena stays lazy,
        //    and run_bridge exit code (0 and nonzero 74) is propagated unchanged.
        for expected_code in [0i32, 74i32] {
            let mut backend = MockMainBackend::new();
            backend.bridge_code = expected_code;
            assert_eq!(
                run_main_with(&[b"--bridge".as_slice()], &mut backend),
                expected_code
            );
            assert_eq!(backend.stdout, BRIDGE_READY_BANNER);
            assert_eq!(
                backend.stdout_at_bridge.as_deref(),
                Some(b"@hyperrev:ready:1\n".as_slice())
            );
            assert!(backend.flushed_before_bridge);
            assert_eq!(backend.arena_initialized_at_bridge, Some(false));
            assert_eq!(backend.hooks_empty_at_bridge, Some(true));
            assert_eq!(backend.sessions_empty_at_bridge, Some(true));
            assert_eq!(backend.lifecycle_phase_at_bridge, Some(LifecyclePhase::Idle));
            assert_eq!(
                backend.events,
                vec![
                    "configure_binary_stdio",
                    "init_boot_key",
                    "bind_session",
                    "probe_test",
                    "init_kernel",
                    "write_stdout",
                    "flush_stdout",
                    "run_bridge",
                    "unbind_session",
                ]
            );
        }
    }

    #[test]
    fn startup_boot_key_and_bind_session_failures_stop_before_any_other_hypercall() {
        let modes: &[(&[&[u8]], bool)] = &[
            (&[b"--bridge".as_slice()], true),
            (&[b"--diagnose".as_slice()], false),
            (&[b"--check".as_slice()], false),
            (&[b"--modules".as_slice()], false),
            (&[], false),
        ];

        for &(args, is_bridge) in modes {
            // 1. Boot key read failure -> exit 1, clear error, never binds or probes.
            let mut backend = MockMainBackend::new();
            backend.boot_key_result = Err("UEFI runtime variable 'PalePaleHcKey' not found".into());
            assert_eq!(run_main_with(args, &mut backend), 1);
            let out = String::from_utf8_lossy(&backend.stdout);
            assert!(out.contains("failed to load hypercall boot key"), "out={out}");
            assert!(out.contains("PalePaleHcKey"), "out={out}");
            if is_bridge {
                assert_eq!(
                    backend.events,
                    vec!["configure_binary_stdio", "init_boot_key", "write_stdout"]
                );
            } else {
                assert_eq!(backend.events, vec!["init_boot_key", "write_stdout"]);
            }

            // 2. BindSession failure -> exit 2, clear error, never runs probe/kernel/diagnose/REPL.
            let mut backend = MockMainBackend::new();
            backend.bind_session_ok = false;
            assert_eq!(run_main_with(args, &mut backend), 2);
            let out = String::from_utf8_lossy(&backend.stdout);
            assert!(out.contains("session binding failed"), "out={out}");
            if is_bridge {
                assert_eq!(
                    backend.events,
                    vec![
                        "configure_binary_stdio",
                        "init_boot_key",
                        "bind_session",
                        "write_stdout",
                    ]
                );
            } else {
                assert_eq!(
                    backend.events,
                    vec!["init_boot_key", "bind_session", "write_stdout"]
                );
            }
        }
    }

    #[test]
    fn diagnose_mode_delegates_and_propagates_exit_codes() {
        for expected_code in [0i32, 2, 3, 4] {
            let mut backend = MockMainBackend::new();
            backend.diagnose_code = expected_code;
            assert_eq!(
                run_main_with(&[b"--diagnose".as_slice()], &mut backend),
                expected_code
            );
            assert_eq!(backend.diagnose_cr3_before, Some(0));
            assert_eq!(
                backend.events,
                vec![
                    "init_boot_key",
                    "bind_session",
                    "run_diagnose",
                    "unbind_session",
                ]
            );
            assert!(backend.stdout.is_empty());
        }
    }

    #[test]
    fn check_mode_probe_cr3_outputs_and_exit_codes() {
        // 1. Presence probe mismatch -> exit 2 without querying CR3.
        let mut backend = MockMainBackend::new();
        backend.probe_response = 0x42;
        assert_eq!(run_main_with(&[b"--check".as_slice()], &mut backend), 2);
        assert_eq!(
            backend.stdout,
            b"hyper-v probe: 0x42 (expected 0x1337)\nhyper-v attachment did not respond to the presence probe\n"
        );
        assert_eq!(
            backend.events,
            vec![
                "init_boot_key",
                "bind_session",
                "probe_test",
                "write_stdout",
                "write_stdout",
                "unbind_session",
            ]
        );

        // 2. Presence probe passes, CR3 == 0 -> exit 3.
        let mut backend = MockMainBackend::new();
        backend.probe_response = EXPECTED_PROBE;
        backend.cr3_value = 0;
        assert_eq!(run_main_with(&[b"--check".as_slice()], &mut backend), 3);
        assert_eq!(
            backend.stdout,
            b"hyper-v probe: 0x1337 (expected 0x1337)\nguest CR3: 0x0\nhyper-v presence probe passed, but the CR3 query returned zero\n"
        );
        assert_eq!(
            backend.events,
            vec![
                "init_boot_key",
                "bind_session",
                "probe_test",
                "write_stdout",
                "curr_cr3",
                "write_stdout",
                "write_stdout",
                "unbind_session",
            ]
        );

        // 3. Presence probe passes, nonzero CR3 -> exit 0, exact lowercase hex.
        let mut backend = MockMainBackend::new();
        backend.probe_response = EXPECTED_PROBE;
        backend.cr3_value = 0x0000_0001_ABCD_E000;
        assert_eq!(run_main_with(&[b"--check".as_slice()], &mut backend), 0);
        assert_eq!(
            backend.stdout,
            b"hyper-v probe: 0x1337 (expected 0x1337)\nguest CR3: 0x1abcde000\nhyper-v attachment is loaded and responding\n"
        );
        assert_eq!(
            backend.events,
            vec![
                "init_boot_key",
                "bind_session",
                "probe_test",
                "write_stdout",
                "curr_cr3",
                "write_stdout",
                "write_stdout",
                "unbind_session",
            ]
        );
    }

    #[test]
    fn modules_mode_failure_empty_and_populated_formatting() {
        // 1. Kernel init failure -> exit 4, no extra stdout from main.
        let mut backend = MockMainBackend::new();
        backend.kernel_init_ok = false;
        assert_eq!(run_main_with(&[b"--modules".as_slice()], &mut backend), 4);
        assert!(backend.stdout.is_empty());
        assert_eq!(
            backend.events,
            vec![
                "init_boot_key",
                "bind_session",
                "init_kernel",
                "unbind_session",
            ]
        );

        // 2. Kernel init succeeds with empty module map -> exit 0, count 0 only.
        let mut backend = MockMainBackend::new();
        assert_eq!(run_main_with(&[b"--modules".as_slice()], &mut backend), 0);
        assert_eq!(backend.stdout, b"kernel-module count: 0\n");
        assert_eq!(
            backend.events,
            vec![
                "init_boot_key",
                "bind_session",
                "init_kernel",
                "write_stdout",
                "unbind_session",
            ]
        );

        // 3. Single populated module -> exact uppercase hex golden + count 1.
        let mut backend = MockMainBackend::new();
        backend.seed_modules.push((
            b"ntoskrnl.exe".to_vec(),
            KernelModule {
                base: 0xFFFF_F800_1234_0000,
                size: 0x00A0_B000,
                exports: HashMap::new(),
            },
        ));
        assert_eq!(run_main_with(&[b"--modules".as_slice()], &mut backend), 0);
        assert_eq!(
            backend.stdout,
            b"'ntoskrnl.exe' base=0xFFFFF80012340000 size=0xA0B000\nkernel-module count: 1\n"
        );
        assert_eq!(
            backend.events,
            vec![
                "init_boot_key",
                "bind_session",
                "init_kernel",
                "write_stdout",
                "write_stdout",
                "unbind_session",
            ]
        );

        // 4. Multi-module including raw non-UTF-8 name bytes -> matches format_modules + count 2.
        let mut backend = MockMainBackend::new();
        let raw_name = vec![b'd', b'r', b'v', 0xFF, b'.', b's', b'y', b's'];
        backend.seed_modules.push((
            b"ntoskrnl.exe".to_vec(),
            KernelModule {
                base: 0xFFFF_F800_0100_0000,
                size: 0x1000,
                exports: HashMap::new(),
            },
        ));
        backend.seed_modules.push((
            raw_name.clone(),
            KernelModule {
                base: 0xFFFF_F801_0000_0000,
                size: 0x2000,
                exports: HashMap::new(),
            },
        ));
        assert_eq!(run_main_with(&[b"--modules".as_slice()], &mut backend), 0);
        assert!(backend.stdout.ends_with(b"kernel-module count: 2\n"));
        let expected_nt = b"'ntoskrnl.exe' base=0xFFFFF80001000000 size=0x1000\n";
        let mut expected_raw = Vec::new();
        expected_raw.push(b'\'');
        expected_raw.extend_from_slice(&raw_name);
        expected_raw.extend_from_slice(b"' base=0xFFFFF80100000000 size=0x2000\n");
        let mut order_ab = Vec::new();
        order_ab.extend_from_slice(expected_nt);
        order_ab.extend_from_slice(&expected_raw);
        order_ab.extend_from_slice(b"kernel-module count: 2\n");
        let mut order_ba = Vec::new();
        order_ba.extend_from_slice(&expected_raw);
        order_ba.extend_from_slice(expected_nt);
        order_ba.extend_from_slice(b"kernel-module count: 2\n");
        assert!(
            backend.stdout == order_ab || backend.stdout == order_ba,
            "unexpected modules output: {:?}",
            backend.stdout
        );
        // Verify formatting consistency with `cmd::display::format_modules`.
        let mut check_state = KernelState::new();
        for (name, module) in &backend.seed_modules {
            check_state.modules_list.insert(name.clone(), module.clone());
        }
        assert_eq!(
            cmd::display::format_modules(&check_state).len() + b"kernel-module count: 2\n".len(),
            backend.stdout.len()
        );
    }

    #[test]
    fn usage_mode_unknown_and_extra_args_emit_exact_usage_and_exit_64() {
        let usage_cases: &[&[&[u8]]] = &[
            &[b"--help".as_slice()],
            &[b"--BRIDGE".as_slice()],
            &[b"".as_slice()],
            &[b"\xff\xfe".as_slice()],
            &[b"--bridge".as_slice(), b"--check".as_slice()],
            &[b"--check".as_slice(), b"--diagnose".as_slice(), b"--modules".as_slice()],
        ];

        for &args in usage_cases {
            let mut backend = MockMainBackend::new();
            assert_eq!(run_main_with(args, &mut backend), 64);
            assert_eq!(backend.stdout, startup::USAGE);
            assert_eq!(
                backend.stdout,
                b"Usage: usermode.exe [--check|--diagnose|--modules|--bridge]\n"
            );
            assert_eq!(backend.events, vec!["write_stdout"]);
        }

        // Verify `os_args_to_slices` preserves raw `OsString` bytes without lossy mutation.
        let ascii_raw = [OsString::from("--check")];
        let ascii_slices = os_args_to_slices(&ascii_raw);
        assert_eq!(ascii_slices, vec![b"--check".as_slice()]);
        assert_eq!(startup::select_mode(&ascii_slices), StartupMode::Check);

        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            let unpaired = OsString::from_wide(&[u16::from(b'-'), u16::from(b'-'), 0xD800]);
            let raw = [unpaired];
            let slices = os_args_to_slices(&raw);
            assert_eq!(slices.len(), 1);
            // WTF-8 preserves the unpaired surrogate (ED A0 80) instead of U+FFFD (EF BF BD).
            assert_eq!(slices[0], &[b'-', b'-', 0xED, 0xA0, 0x80]);
            assert_eq!(startup::select_mode(&slices), StartupMode::Usage);
        }
    }

    #[test]
    fn interactive_mode_kernel_init_failure_and_lazy_arena_startup() {
        // 1. Kernel init failure -> exit 1, exact error, never runs interactive REPL.
        let mut backend = MockMainBackend::new();
        backend.kernel_init_ok = false;
        assert_eq!(run_main_with(&[], &mut backend), 1);
        assert_eq!(backend.stdout, b"sys::init failed\n");
        assert_eq!(
            backend.events,
            vec![
                "init_boot_key",
                "bind_session",
                "init_kernel",
                "write_stdout",
                "unbind_session",
            ]
        );

        // 2. Kernel init succeeds -> interactive startup initializes kernel metadata while
        //    leaving HookArena untouched (lazy until first `akh`, matching `--bridge`), runs
        //    REPL, exits 0, and unbinds session cleanly.
        let mut backend = MockMainBackend::new();
        assert_eq!(run_main_with(&[], &mut backend), 0);
        assert!(backend.stdout.is_empty());
        assert_eq!(backend.arena_initialized_at_interactive, Some(false));
        assert_eq!(backend.arena_base_va_at_interactive, Some(0));
        assert_eq!(backend.hooks_empty_at_interactive, Some(true));
        assert_eq!(backend.sessions_empty_at_interactive, Some(true));
        assert_eq!(
            backend.lifecycle_phase_at_interactive,
            Some(LifecyclePhase::Idle)
        );
        assert_eq!(backend.kernel_cr3_at_interactive, Some(backend.cr3_value));
        assert_eq!(
            backend.events,
            vec![
                "init_boot_key",
                "bind_session",
                "init_kernel",
                "run_interactive",
                "unbind_session",
            ]
        );
    }

    #[test]
    fn interactive_mode_defers_pad_hook_until_first_akh_and_preserves_session_lifecycle() {
        use std::io::Cursor;
        use std::path::Path;
        use shared::log::LogEntry;
        use usermode::nt::process::{InspectedProcess, ProcessModule};
        use usermode::sys::lifecycle::{
            AttachDryRunPlan, LaunchDryRunPlan, LifecycleEvent, LifecycleSnapshot,
            LifecycleTeardownReport, LoadDryRunPlan, LoadedModuleReady,
        };
        use usermode::sys::session::{
            LoadedModuleRecord, RegionSnapshot, SessionStatus, TeardownReport,
        };

        let _serial = CTRL_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _restore = GlobalRegistryRestoreGuard;

        const NTOS_BASE: u64 = 0xFFFF_F801_1000_0000;
        const NT_CLOSE_VA: u64 = NTOS_BASE + 0x1200;
        const PS_GET_CURR_VA: u64 = NTOS_BASE + 0x1400;
        const TEST_CR3: u64 = 0x0000_0001_5555_0000;
        const PAD2_RVA: u32 = 0x3000;
        const PAD2_VSIZE: u32 = 0x2000;
        const PAD_GPA: u64 = 0x0000_0000_1111_0000;

        fn build_ntos_pe_with_sections(sections: &[([u8; 8], u32, u32, u32, u32)]) -> [u8; 4096] {
            let mut buf = [0u8; 4096];
            let lfanew: usize = 0x80;
            buf[0x00..0x02].copy_from_slice(&0x5A4Du16.to_le_bytes());
            buf[0x3C..0x40].copy_from_slice(&(lfanew as i32).to_le_bytes());
            buf[lfanew..lfanew + 4].copy_from_slice(&0x0000_4550u32.to_le_bytes());
            buf[lfanew + 0x04..lfanew + 0x06].copy_from_slice(&0x8664u16.to_le_bytes());
            buf[lfanew + 0x06..lfanew + 0x08]
                .copy_from_slice(&(sections.len() as u16).to_le_bytes());
            buf[lfanew + 0x14..lfanew + 0x16].copy_from_slice(&0x00F0u16.to_le_bytes());
            buf[lfanew + 0x16..lfanew + 0x18].copy_from_slice(&0x0022u16.to_le_bytes());

            let opt = lfanew + 0x18;
            buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
            buf[opt + 0x38..opt + 0x3C].copy_from_slice(&0x6000u32.to_le_bytes());
            buf[opt + 0x3C..opt + 0x40].copy_from_slice(&0x0400u32.to_le_bytes());
            buf[opt + 0x6C..opt + 0x70].copy_from_slice(&16u32.to_le_bytes());

            let sec_table = opt + 0x00F0;
            for (idx, &(name, vsize, rva, raw_size, chars)) in sections.iter().enumerate() {
                let s = sec_table + idx * 40;
                buf[s..s + 8].copy_from_slice(&name);
                buf[s + 0x08..s + 0x0C].copy_from_slice(&vsize.to_le_bytes());
                buf[s + 0x0C..s + 0x10].copy_from_slice(&rva.to_le_bytes());
                buf[s + 0x10..s + 0x14].copy_from_slice(&raw_size.to_le_bytes());
                buf[s + 0x14..s + 0x18]
                    .copy_from_slice(&(if raw_size > 0 { 0x0400u32 } else { 0u32 }).to_le_bytes());
                buf[s + 0x24..s + 0x28].copy_from_slice(&chars.to_le_bytes());
            }
            buf
        }

        struct SyntheticInteractiveCmd<'a> {
            state: &'a mut AppState,
            pe_probe: [u8; 4096],
            pad_initialized: bool,
            pad_shadow_creates: &'a mut usize,
            installed_hooks: Vec<usize>,
            hook_install_calls: &'a mut usize,
            hook_remove_calls: &'a mut usize,
            stdout: &'a mut Vec<u8>,
        }

        impl CommandBackend for SyntheticInteractiveCmd<'_> {
            fn curr_cr3(&mut self) -> u64 {
                self.state.kernel.user_cr3
            }
            fn translate_va(&mut self, _cr3: u64, _va: u64) -> u64 {
                0
            }
            fn phys_copy(&mut self, _src_phys: u64, _dest_phys: u64, _size: u64) -> bool {
                false
            }
            fn virt_copy(
                &mut self,
                _src_cr3: u64,
                _src_va: u64,
                _dest_cr3: u64,
                _dest_va: u64,
                _size: u64,
            ) -> bool {
                false
            }
            fn hide_page(&mut self, _target_gpa: u64) -> bool {
                false
            }
            fn rem_heap_size(&mut self) -> usize {
                4096 * 16
            }
            fn flush_logs(&mut self, _out: &mut [LogEntry]) -> usize {
                0
            }
            fn parse_modules(&mut self) {}
            fn kernel_state(&self) -> &KernelState {
                &self.state.kernel
            }
            fn ensure_hooks_init(&mut self) -> bool {
                if self.pad_initialized {
                    return true;
                }
                let probe = self.pe_probe;
                let creates = &mut *self.pad_shadow_creates;
                let ok = init_arena_tracked_with(
                    &mut self.state.arena,
                    &self.state.kernel,
                    |va, out| {
                        if va == NTOS_BASE {
                            out.copy_from_slice(&probe);
                        }
                        true
                    },
                    |_cr3, _page_va, _off, _patch| {
                        *creates += 1;
                        Some((Shadow::default(), PAD_GPA))
                    },
                );
                if ok {
                    self.pad_initialized = true;
                }
                ok
            }
            fn hook_install(
                &mut self,
                target_va: usize,
                _pre: &[u8],
                _post: &[u8],
                _monitor: bool,
            ) -> bool {
                *self.hook_install_calls += 1;
                if !self.pad_initialized || self.installed_hooks.contains(&target_va) {
                    return false;
                }
                self.installed_hooks.push(target_va);
                true
            }
            fn hook_remove(&mut self, target_va: usize) -> bool {
                *self.hook_remove_calls += 1;
                if let Some(pos) = self.installed_hooks.iter().position(|&va| va == target_va) {
                    self.installed_hooks.remove(pos);
                    true
                } else {
                    false
                }
            }
            fn dump_to_disk(&mut self, _path: &Path, _mod_va: u64) -> bool {
                false
            }
            fn script_compile(
                &mut self,
                src: &str,
                aliases: &cmd::alias::AliasMap,
            ) -> Vec<u8> {
                usermode::script::compile(src, aliases)
            }
            fn script_compile_file(
                &mut self,
                path: &Path,
                aliases: &cmd::alias::AliasMap,
            ) -> Vec<u8> {
                usermode::script::compile_file(path, aliases)
            }
            fn resolve_process_name(&mut self, _name: &str) -> Result<u32, String> {
                Err("not used".to_string())
            }
            fn session_open(&mut self, _pid: u32) -> Result<SessionStatus, String> {
                Err("not used".to_string())
            }
            fn session_close(&mut self) -> TeardownReport {
                self.state.sessions.close()
            }
            fn session_status(&self) -> Option<SessionStatus> {
                self.state.sessions.active().map(|s| s.status())
            }
            fn session_modules(&self) -> Result<Vec<ProcessModule>, String> {
                Err("no active target session".to_string())
            }
            fn session_refresh_modules(&mut self) -> Result<Vec<ProcessModule>, String> {
                Err("no active target session".to_string())
            }
            fn session_resolve_module(&self, _name: &str) -> Result<ProcessModule, String> {
                Err("no active target session".to_string())
            }
            fn session_resolve_export(
                &self,
                _module: &str,
                _symbol: &str,
            ) -> Result<u64, String> {
                Err("no active target session".to_string())
            }
            fn session_read_memory(&self, _addr: u64, _out: &mut [u8]) -> Result<(), String> {
                Err("no active target session".to_string())
            }
            fn session_write_memory(&mut self, _addr: u64, _data: &[u8]) -> Result<(), String> {
                Err("no active target session".to_string())
            }
            fn session_alloc_region(
                &mut self,
                _preferred_base: u64,
                _size: usize,
                _protect: u32,
            ) -> Result<u64, String> {
                Err("no active target session".to_string())
            }
            fn session_protect_region(
                &mut self,
                _base: u64,
                _offset: usize,
                _len: Option<usize>,
                _new_protect: u32,
            ) -> Result<u32, String> {
                Err("no active target session".to_string())
            }
            fn session_free_region(&mut self, _base: u64) -> Result<(), String> {
                Err("no active target session".to_string())
            }
            fn session_regions(&self) -> Result<Vec<RegionSnapshot>, String> {
                Err("no active target session".to_string())
            }
            fn session_load_module(
                &mut self,
                _path: &str,
                _mode: InvokeMode,
                _timeout_ms: u32,
            ) -> Result<LoadedModuleRecord, String> {
                Err("no active target session".to_string())
            }
            fn session_unload_module(
                &mut self,
                _name: &str,
                _mode: InvokeMode,
                _timeout_ms: u32,
            ) -> Result<LoadedModuleRecord, String> {
                Err("no active target session".to_string())
            }
            fn session_loaded_modules(&self) -> Result<Vec<LoadedModuleRecord>, String> {
                Err("no active target session".to_string())
            }
            fn session_map_image(
                &mut self,
                _path: &str,
                _pe_bytes: &[u8],
                _opts: MapImageOptions,
            ) -> Result<MappedModuleInfo, String> {
                Err("no active target session".to_string())
            }
            fn session_unmap_image(
                &mut self,
                _target: UnmapTarget<'_>,
                _opts: UnmapImageOptions,
            ) -> Result<MappedModuleInfo, String> {
                Err("no active target session".to_string())
            }
            fn session_mapped_modules(&self) -> Result<Vec<MappedModuleInfo>, String> {
                Err("no active target session".to_string())
            }
            fn lifecycle_launch(
                &mut self,
                _spec: &LaunchSpec,
                _policy: LifecyclePolicy,
                _attach_timeout_ms: u32,
            ) -> Result<LifecycleSnapshot, LifecycleCommandError> {
                Err(LifecycleCommandError::no_active_lifecycle())
            }
            fn lifecycle_attach(
                &mut self,
                _target: &AttachTarget,
                _attach_timeout_ms: u32,
            ) -> Result<LifecycleSnapshot, LifecycleCommandError> {
                Err(LifecycleCommandError::no_active_lifecycle())
            }
            fn lifecycle_load(
                &mut self,
                _spec: &ModuleLoadSpec,
            ) -> Result<LoadedModuleReady, LifecycleCommandError> {
                Err(LifecycleCommandError::no_active_lifecycle())
            }
            fn lifecycle_dry_run_launch(
                &self,
                _spec: &LaunchSpec,
                _policy: LifecyclePolicy,
                _attach_timeout_ms: u32,
            ) -> Result<LaunchDryRunPlan, LifecycleCommandError> {
                Err(LifecycleCommandError::no_active_lifecycle())
            }
            fn lifecycle_dry_run_attach(
                &self,
                _target: &AttachTarget,
                _attach_timeout_ms: u32,
            ) -> Result<AttachDryRunPlan, LifecycleCommandError> {
                Err(LifecycleCommandError::no_active_lifecycle())
            }
            fn lifecycle_dry_run_load(
                &self,
                _spec: &ModuleLoadSpec,
            ) -> Result<LoadDryRunPlan, LifecycleCommandError> {
                Err(LifecycleCommandError::no_active_lifecycle())
            }
            fn lifecycle_procs(
                &self,
                _filter: Option<&str>,
                _include_all: bool,
            ) -> Result<Vec<InspectedProcess>, LifecycleCommandError> {
                Ok(Vec::new())
            }
            fn lifecycle_snapshot(&self) -> LifecycleSnapshot {
                self.state.lifecycle.snapshot()
            }
            fn lifecycle_poll_events(&mut self) -> Vec<LifecycleEvent> {
                self.state.lifecycle.poll_events()
            }
            fn lifecycle_teardown(&mut self) -> LifecycleTeardownReport {
                self.state.lifecycle.teardown()
            }
            fn lifecycle_cancel(&mut self) -> Result<(), LifecycleCommandError> {
                Err(LifecycleCommandError::no_active_lifecycle())
            }
            fn read_file_bytes(&mut self, _path: &Path) -> Result<Vec<u8>, String> {
                Err("not used".to_string())
            }
            fn write_file_bytes(&mut self, _path: &Path, _data: &[u8]) -> Result<(), String> {
                Err("not used".to_string())
            }
            fn write_stdout(&mut self, bytes: &[u8]) {
                self.stdout.extend_from_slice(bytes);
            }
            fn flush_stdout(&mut self) {}
            fn flush_all_streams(&mut self) {}
        }

        struct InteractiveHarness {
            pe_probe: [u8; 4096],
            repl_script: String,
            pad_shadow_creates: usize,
            hook_install_calls: usize,
            hook_remove_calls: usize,
            arena_base_va_at_entry: Option<usize>,
            arena_base_va_at_exit: Option<usize>,
            arena_cap_at_exit: Option<usize>,
            registry_arena_gpa_at_entry: Option<Option<u64>>,
            registry_arena_gpa_at_exit: Option<Option<u64>>,
            stdout: Vec<u8>,
            events: Vec<&'static str>,
        }

        impl InteractiveHarness {
            fn new(pe_probe: [u8; 4096], repl_script: &str) -> Self {
                Self {
                    pe_probe,
                    repl_script: repl_script.to_owned(),
                    pad_shadow_creates: 0,
                    hook_install_calls: 0,
                    hook_remove_calls: 0,
                    arena_base_va_at_entry: None,
                    arena_base_va_at_exit: None,
                    arena_cap_at_exit: None,
                    registry_arena_gpa_at_entry: None,
                    registry_arena_gpa_at_exit: None,
                    stdout: Vec::new(),
                    events: Vec::new(),
                }
            }
        }

        impl MainBackend for InteractiveHarness {
            fn configure_binary_stdio(&mut self) -> bool {
                true
            }
            fn init_boot_key(&mut self) -> Result<u64, String> {
                self.events.push("init_boot_key");
                Ok(0x0000_B4E1_92D3_47A5)
            }
            fn bind_session(&mut self) -> bool {
                self.events.push("bind_session");
                true
            }
            fn unbind_session(&mut self) -> bool {
                self.events.push("unbind_session");
                true
            }
            fn probe_test(&mut self) -> u64 {
                EXPECTED_PROBE
            }
            fn curr_cr3(&mut self) -> u64 {
                TEST_CR3
            }
            fn init_kernel(&mut self, kernel: &mut KernelState) -> bool {
                self.events.push("init_kernel");
                kernel.user_cr3 = TEST_CR3;
                kernel.kernel_cr3 = TEST_CR3;
                kernel.modules_list.insert(
                    b"ntoskrnl.exe".to_vec(),
                    KernelModule {
                        base: NTOS_BASE,
                        size: 0x6000,
                        exports: HashMap::from([
                            (b"NtClose".to_vec(), NT_CLOSE_VA),
                            (b"PsGetCurrentProcess".to_vec(), PS_GET_CURR_VA),
                        ]),
                    },
                );
                true
            }
            fn run_diagnose(&mut self, _kernel: &mut KernelState) -> i32 {
                0
            }
            fn run_interactive(&mut self, state: &mut AppState) {
                self.events.push("run_interactive");
                self.arena_base_va_at_entry = Some(state.arena.base_va());
                self.registry_arena_gpa_at_entry = Some(lock_hook_registry().arena_gpa);

                let mut cmd_backend = SyntheticInteractiveCmd {
                    state,
                    pe_probe: self.pe_probe,
                    pad_initialized: false,
                    pad_shadow_creates: &mut self.pad_shadow_creates,
                    installed_hooks: Vec::new(),
                    hook_install_calls: &mut self.hook_install_calls,
                    hook_remove_calls: &mut self.hook_remove_calls,
                    stdout: &mut self.stdout,
                };
                let mut cursor = Cursor::new(self.repl_script.as_bytes());
                cmd::run_with(&mut cursor, &mut cmd_backend);

                self.arena_base_va_at_exit = Some(state.arena.base_va());
                self.arena_cap_at_exit = Some(state.arena.capacity());
                self.registry_arena_gpa_at_exit = Some(lock_hook_registry().arena_gpa);
            }
            fn run_bridge(&mut self, _state: &mut AppState) -> i32 {
                0
            }
            fn write_stdout(&mut self, bytes: &[u8]) {
                self.stdout.extend_from_slice(bytes);
            }
            fn flush_stdout(&mut self) {}
        }

        let code_pad_chars = SectionCharacteristics::MEM_EXECUTE
            | SectionCharacteristics::MEM_READ
            | SectionCharacteristics::MEM_DISCARDABLE
            | SectionCharacteristics::CNT_CODE;
        let real_pad2_chars = SectionCharacteristics::MEM_EXECUTE
            | SectionCharacteristics::MEM_READ
            | SectionCharacteristics::MEM_DISCARDABLE
            | SectionCharacteristics::CNT_UNINIT_DATA;

        let pe_with_code_and_pad2 = build_ntos_pe_with_sections(&[
            (*b"PadCode\0", 0x1000, 0x1000, 0x1000, code_pad_chars),
            (*b"Pad2\0\0\0\0", PAD2_VSIZE, PAD2_RVA, 0, real_pad2_chars),
        ]);
        let pe_with_code_pad_only = build_ntos_pe_with_sections(&[(
            *b"PadCode\0",
            0x1000,
            0x1000,
            0x1000,
            code_pad_chars,
        )]);

        // Case 1: Interactive session with NO valid `akh` (only lkm, gva, rkh, bad akh,
        // session/lifecycle queries, exit) NEVER installs a Pad shadow hook.
        lock_hook_registry().clear();
        let mut no_hook = InteractiveHarness::new(
            pe_with_code_and_pad2,
            "lkm\ngva ntoskrnl.exe\nrkh ntoskrnl.exe!NtClose\nakh\nsstatus\nsclose\nlcphase\nlcevents\nlcteardown\nlcteardown\nexit\n",
        );
        assert_eq!(run_main_with(&[], &mut no_hook), 0);
        assert_eq!(no_hook.pad_shadow_creates, 0);
        assert_eq!(no_hook.hook_install_calls, 0);
        assert_eq!(no_hook.hook_remove_calls, 1);
        assert_eq!(no_hook.arena_base_va_at_entry, Some(0));
        assert_eq!(no_hook.arena_base_va_at_exit, Some(0));
        assert_eq!(no_hook.registry_arena_gpa_at_entry, Some(None));
        assert_eq!(no_hook.registry_arena_gpa_at_exit, Some(None));
        let no_hook_out = String::from_utf8_lossy(&no_hook.stdout);
        assert!(no_hook_out.contains("session: none (closed)"), "out={no_hook_out}");
        assert!(no_hook_out.contains("session already closed"), "out={no_hook_out}");
        assert!(no_hook_out.contains("lifecycle: phase=Idle"), "out={no_hook_out}");
        assert!(no_hook_out.contains("lifecycle teardown:"), "out={no_hook_out}");
        assert!(no_hook_out.contains("lifecycle already closed"), "out={no_hook_out}");
        assert_eq!(
            no_hook.events,
            vec![
                "init_boot_key",
                "bind_session",
                "init_kernel",
                "run_interactive",
                "unbind_session",
            ]
        );

        // Case 2: Interactive session starts with zero Pad hook, then first valid `akh` lazily
        // initializes HookArena (skipping code-bearing `PadCode` and selecting `Pad2`), records
        // `PAD_GPA` in `ACTIVE_SLAT_HOOKS`, subsequent `akh` reuses the arena without reinstalling
        // `Pad`, and `rkh` + session/lifecycle commands continue working cleanly.
        lock_hook_registry().clear();
        let mut lazy_hook = InteractiveHarness::new(
            pe_with_code_and_pad2,
            "sstatus\nlcphase\nakh ntoskrnl.exe!NtClose\nakh ntoskrnl.exe!PsGetCurrentProcess\nrkh ntoskrnl.exe!NtClose\nsstatus\nlcphase\nexit\n",
        );
        assert_eq!(run_main_with(&[], &mut lazy_hook), 0);
        assert_eq!(lazy_hook.arena_base_va_at_entry, Some(0));
        assert_eq!(lazy_hook.registry_arena_gpa_at_entry, Some(None));
        assert_eq!(lazy_hook.pad_shadow_creates, 1);
        assert_eq!(lazy_hook.hook_install_calls, 2);
        assert_eq!(lazy_hook.hook_remove_calls, 1);
        assert_eq!(
            lazy_hook.arena_base_va_at_exit,
            Some((NTOS_BASE + u64::from(PAD2_RVA)) as usize)
        );
        assert_eq!(lazy_hook.arena_cap_at_exit, Some(4096));
        assert_eq!(lazy_hook.registry_arena_gpa_at_exit, Some(Some(PAD_GPA)));
        let lazy_out = String::from_utf8_lossy(&lazy_hook.stdout);
        assert_eq!(lazy_out.matches("success in hook\n").count(), 2, "out={lazy_out}");
        assert!(lazy_out.contains("success in hook removal\n"), "out={lazy_out}");
        assert!(lazy_out.contains("session: none (closed)"), "out={lazy_out}");
        assert!(lazy_out.contains("lifecycle: phase=Idle"), "out={lazy_out}");

        // Case 3: When `ntoskrnl.exe` only has a real-code `PadCode` section, interactive startup
        // still succeeds, `akh` fails closed on lazy `ensure_hooks_init` without installing any
        // shadow hook, and remaining REPL commands continue working cleanly.
        lock_hook_registry().clear();
        let mut rejected_pad = InteractiveHarness::new(
            pe_with_code_pad_only,
            "akh ntoskrnl.exe!NtClose\nlkm\nsstatus\nlcphase\nexit\n",
        );
        assert_eq!(run_main_with(&[], &mut rejected_pad), 0);
        assert_eq!(rejected_pad.pad_shadow_creates, 0);
        assert_eq!(rejected_pad.hook_install_calls, 0);
        assert_eq!(rejected_pad.arena_base_va_at_exit, Some(0));
        assert_eq!(rejected_pad.registry_arena_gpa_at_exit, Some(None));
        let rejected_out = String::from_utf8_lossy(&rejected_pad.stdout);
        assert!(
            rejected_out.contains("akh: hook subsystem initialization failed\n"),
            "out={rejected_out}"
        );
        assert!(rejected_out.contains("'ntoskrnl.exe'"), "out={rejected_out}");
        assert!(rejected_out.contains("session: none (closed)"), "out={rejected_out}");
        assert!(rejected_out.contains("lifecycle: phase=Idle"), "out={rejected_out}");
    }

    #[test]
    fn app_state_drops_hooks_before_arena_before_sessions_before_lifecycle_before_kernel_on_normal_exit()
    {
        let events = RefCell::new(Vec::<&'static str>::new());
        let events_ref = &events;
        let outer = DropProbe::new("outer", events_ref);

        {
            let state = AppState {
                hooks: DropProbe::new("hooks", events_ref),
                arena: DropProbe::new("arena", events_ref),
                sessions: DropProbe::new("sessions", events_ref),
                lifecycle: DropProbe::new("lifecycle", events_ref),
                kernel: DropProbe::new("kernel", events_ref),
            };
            assert!(events.borrow().is_empty());
            drop(state);
        }

        // `AppState` fields drop strictly top-to-bottom
        // (`hooks` -> `arena` -> `sessions` -> `lifecycle` -> `kernel`)
        // before the enclosing outer guard drops.
        assert_eq!(
            *events.borrow(),
            vec!["hooks", "arena", "sessions", "lifecycle", "kernel"]
        );
        drop(outer);
        assert_eq!(
            *events.borrow(),
            vec!["hooks", "arena", "sessions", "lifecycle", "kernel", "outer"]
        );

        // Concrete `AppState` field types and zero-side-effect empty construction/drop.
        let concrete: AppState<
            HookManager,
            HookArena,
            SessionManager,
            LifecycleController,
            KernelState,
        > = AppState::new();
        assert!(concrete.hooks.is_empty());
        assert!(!concrete.arena.is_initialized());
        assert!(concrete.sessions.is_empty());
        assert_eq!(concrete.lifecycle.phase(), LifecyclePhase::Idle);
        assert_eq!(concrete.kernel.user_cr3, 0);
        assert_eq!(concrete.kernel.kernel_cr3, 0);
        assert!(concrete.kernel.modules_list.is_empty());
        drop(concrete);
    }

    #[test]
    fn app_state_drops_hooks_before_arena_before_sessions_before_lifecycle_before_kernel_on_panic_unwind()
    {
        let events = RefCell::new(Vec::<&'static str>::new());
        let events_ref = &events;
        let outer = DropProbe::new("outer", events_ref);

        let state = AppState {
            hooks: DropProbe::new("hooks", events_ref),
            arena: DropProbe::new("arena", events_ref),
            sessions: DropProbe::new("sessions", events_ref),
            lifecycle: DropProbe::new("lifecycle", events_ref),
            kernel: DropProbe::new("kernel", events_ref),
        };

        let caught = catch_unwind(AssertUnwindSafe(move || {
            let _owned = state;
            events_ref.borrow_mut().push("before_panic");
            panic!("simulated app_state unwind");
        }));

        let payload = caught.expect_err("closure must panic to test unwind drop order");
        assert_eq!(
            payload.downcast_ref::<&'static str>().copied(),
            Some("simulated app_state unwind")
        );
        assert_eq!(
            *events.borrow(),
            vec![
                "before_panic",
                "hooks",
                "arena",
                "sessions",
                "lifecycle",
                "kernel"
            ]
        );

        drop(outer);
        assert_eq!(
            *events.borrow(),
            vec![
                "before_panic",
                "hooks",
                "arena",
                "sessions",
                "lifecycle",
                "kernel",
                "outer"
            ]
        );

        // Verify `run_main_with` unwinds cleanly with concrete `AppState` when a command panics.
        let mut backend = MockMainBackend::new();
        backend.panic_on_interactive = true;
        let caught_main = catch_unwind(AssertUnwindSafe(|| {
            let _ = run_main_with(&[], &mut backend);
        }));
        let main_payload = caught_main.expect_err("interactive panic must propagate for unwind");
        assert_eq!(
            main_payload.downcast_ref::<&'static str>().copied(),
            Some("simulated interactive panic")
        );
        assert_eq!(
            backend.events,
            vec![
                "init_boot_key",
                "bind_session",
                "init_kernel",
                "run_interactive"
            ]
        );

        // Bounded native-only non-invoked function-pointer retention for `run_native` / `_setmode`.
        #[cfg(not(miri))]
        {
            let f_native: fn() -> i32 = super::run_native;
            let p_native = f_native as *const ();
            assert!(!core::hint::black_box(p_native).is_null());
        }
    }

    struct GlobalRegistryRestoreGuard;

    impl Drop for GlobalRegistryRestoreGuard {
        fn drop(&mut self) {
            ACTIVE_SLAT_HOOKS.clear_poison();
            {
                let mut reg = lock_hook_registry();
                reg.remove_override = None;
                reg.clear();
            }
            ACTIVE_SESSION_MIRROR.clear_poison();
            {
                let mut sess = lock_session_registry();
                sess.ops_override = None;
                sess.clear();
            }
            ACTIVE_LIFECYCLE_MIRROR.clear_poison();
            {
                let mut lc = lock_lifecycle_registry();
                lc.ops_override = None;
                lc.clear();
            }
            CTRL_EXIT_REQUESTED.store(false, Ordering::Release);
        }
    }

    #[test]
    fn console_ctrl_handler_registration_guard_and_teardown_order() {
        let _serial = CTRL_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _restore = GlobalRegistryRestoreGuard;

        // 1. Injectable `ConsoleCtrlGuard::register_with`: normal drop, unwind drop, and
        //    failed-registration no-unregister semantics.
        let guard_events = RefCell::new(Vec::<&'static str>::new());
        {
            let guard = ConsoleCtrlGuard::register_with(
                || {
                    guard_events.borrow_mut().push("register_ok");
                    true
                },
                || {
                    guard_events.borrow_mut().push("unregister_ok");
                },
            );
            assert!(guard.is_registered());
        }
        assert_eq!(*guard_events.borrow(), vec!["register_ok", "unregister_ok"]);

        guard_events.borrow_mut().clear();
        let caught_guard = catch_unwind(AssertUnwindSafe(|| {
            let guard = ConsoleCtrlGuard::register_with(
                || {
                    guard_events.borrow_mut().push("register_unwind");
                    true
                },
                || {
                    guard_events.borrow_mut().push("unregister_unwind");
                },
            );
            assert!(guard.is_registered());
            panic!("simulated panic while console ctrl guard active");
        }));
        assert_eq!(
            caught_guard
                .expect_err("panic must propagate")
                .downcast_ref::<&'static str>()
                .copied(),
            Some("simulated panic while console ctrl guard active")
        );
        assert_eq!(
            *guard_events.borrow(),
            vec!["register_unwind", "unregister_unwind"]
        );

        guard_events.borrow_mut().clear();
        {
            let failed_guard = ConsoleCtrlGuard::register_with(
                || {
                    guard_events.borrow_mut().push("register_fail");
                    false
                },
                || {
                    guard_events.borrow_mut().push("unregister_must_not_run");
                },
            );
            assert!(!failed_guard.is_registered());
        }
        assert_eq!(*guard_events.borrow(), vec!["register_fail"]);

        // 2. Real Win32 `SetConsoleCtrlHandler` registration & unregistration on normal drop
        //    and panic unwind, plus non-invoked function-pointer retention.
        #[cfg(all(windows, not(miri)))]
        {
            let f_handler: unsafe extern "system" fn(u32) -> i32 = console_ctrl_handler;
            let p_handler = f_handler as *const ();
            assert!(!core::hint::black_box(p_handler).is_null());

            let native_guard = register_native_console_ctrl_handler();
            assert!(
                native_guard.is_registered(),
                "SetConsoleCtrlHandler registration must succeed on Windows"
            );
            drop(native_guard);

            let unwind_native = catch_unwind(AssertUnwindSafe(|| {
                let g = register_native_console_ctrl_handler();
                assert!(g.is_registered());
                panic!("simulated unwind with native console ctrl guard");
            }));
            assert_eq!(
                unwind_native
                    .expect_err("panic must propagate")
                    .downcast_ref::<&'static str>()
                    .copied(),
                Some("simulated unwind with native console ctrl guard")
            );
        }

        #[cfg(not(all(windows, not(miri))))]
        {
            let guard = register_native_console_ctrl_handler();
            assert!(guard.is_registered());
            drop(guard);
        }

        // 3. Cross-thread console control event disarms active SLAT hooks strictly in
        //    `hooks` (target -> overflow) -> `arena` order, ignores removed hooks and unknown
        //    event codes, blocks subsequent tracked installs once tearing down, and is idempotent.
        #[cfg(windows)]
        let termination_events: [u32; 5] = [
            CTRL_C_EVENT,
            CTRL_BREAK_EVENT,
            CTRL_CLOSE_EVENT,
            CTRL_LOGOFF_EVENT,
            CTRL_SHUTDOWN_EVENT,
        ];
        #[cfg(not(windows))]
        let termination_events: [u32; 5] = [0, 1, 2, 5, 6];

        const PAD_GPA: u64 = 0x0000_0000_1111_0000;
        const HOOK1_VA: usize = 0xFFFF_F801_2000_1000;
        const HOOK1_GPA: u64 = 0x0000_0000_2222_1000;
        const HOOK2_VA: usize = 0xFFFF_F801_2000_2FF8;
        const HOOK2_GPA0: u64 = 0x0000_0000_2222_2000;
        const HOOK2_GPA1: u64 = 0x0000_0000_2222_3000;
        const REMOVED_VA: usize = 0xFFFF_F801_2000_4000;
        const REMOVED_GPA: u64 = 0x0000_0000_2222_4000;

        for ctrl_event in termination_events {
            let removed = Arc::new(Mutex::new(Vec::<u64>::new()));
            let removed_cb = Arc::clone(&removed);
            CTRL_EXIT_REQUESTED.store(false, Ordering::Release);
            {
                let mut reg = lock_hook_registry();
                reg.clear();
                reg.remove_override = Some(Box::new(move |gpa| {
                    removed_cb
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(gpa);
                    true
                }));
                reg.record_arena(PAD_GPA);
                reg.record_hook(HOOK1_VA, HOOK1_GPA, None);
                reg.record_hook(HOOK2_VA, HOOK2_GPA0, Some(HOOK2_GPA1));
                reg.record_hook(REMOVED_VA, REMOVED_GPA, None);
                reg.forget_hook(REMOVED_VA);
            }

            // Unknown control code must NOT trigger teardown or set exit flag.
            assert!(!handle_console_ctrl_event(99));
            assert!(!CTRL_EXIT_REQUESTED.load(Ordering::Acquire));
            assert!(
                removed
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_empty()
            );

            // Invoke the actual console-ctrl handler from a separate OS thread (mirroring
            // Windows `PHANDLER_ROUTINE` delivery on a dedicated console thread).
            let ret = std::thread::spawn(move || {
                #[cfg(windows)]
                {
                    // SAFETY: Test override is installed on `ACTIVE_SLAT_HOOKS`; no live
                    // `cpuid` hypercall is executed.
                    unsafe { console_ctrl_handler(ctrl_event) != 0 }
                }
                #[cfg(not(windows))]
                {
                    handle_console_ctrl_event(ctrl_event)
                }
            })
            .join()
            .expect("console-ctrl worker thread must not panic");

            assert!(!ret, "handler must return FALSE so Windows exits after cleanup");
            assert!(CTRL_EXIT_REQUESTED.load(Ordering::Acquire));
            assert_eq!(
                *removed.lock().unwrap_or_else(PoisonError::into_inner),
                vec![HOOK1_GPA, HOOK2_GPA0, HOOK2_GPA1, PAD_GPA],
                "target/overflow hooks must disarm strictly before Pad arena for ctrl={ctrl_event}"
            );

            // Repeated control event is idempotent (zero duplicate removals).
            assert!(!handle_console_ctrl_event(ctrl_event));
            assert_eq!(
                *removed.lock().unwrap_or_else(PoisonError::into_inner),
                vec![HOOK1_GPA, HOOK2_GPA0, HOOK2_GPA1, PAD_GPA]
            );

            // Once `tearing_down` is set, tracked native arena/hook install paths refuse
            // new installs immediately without touching hypercalls.
            let mut state = AppState::new();
            // SAFETY: `tearing_down == true` short-circuits before any hypercall.
            assert!(!unsafe { init_arena_tracked(&mut state.arena, &state.kernel) });
            // SAFETY: `tearing_down == true` short-circuits before any hypercall.
            let mut cmd_backend = unsafe {
                TrackedNativeCommandBackend::new(
                    &mut state.hooks,
                    &mut state.arena,
                    &mut state.sessions,
                    &mut state.lifecycle,
                    &mut state.kernel,
                )
            };
            assert!(!cmd_backend.ensure_hooks_init());
            assert!(!cmd_backend.hook_install(HOOK1_VA, &[], &[], false));
        }

        // 4. Poisoned-mutex recovery: if the main thread panicked while holding
        //    `ACTIVE_SLAT_HOOKS`, the control handler STILL recovers the registry and disarms
        //    active hooks strictly before the arena.
        let poison_removed = Arc::new(Mutex::new(Vec::<u64>::new()));
        let poison_cb = Arc::clone(&poison_removed);
        {
            let mut reg = lock_hook_registry();
            reg.clear();
            reg.remove_override = Some(Box::new(move |gpa| {
                poison_cb
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(gpa);
                true
            }));
            reg.record_arena(PAD_GPA);
            reg.record_hook(HOOK1_VA, HOOK1_GPA, None);
        }
        let poison_res = std::thread::spawn(|| {
            let _guard = ACTIVE_SLAT_HOOKS.lock().expect("lock before poisoning");
            panic!("intentional mutex poison");
        })
        .join();
        assert!(poison_res.is_err());
        assert!(ACTIVE_SLAT_HOOKS.is_poisoned());

        #[cfg(windows)]
        let poison_ret = std::thread::spawn(|| {
            // SAFETY: Test override is installed on `ACTIVE_SLAT_HOOKS`.
            unsafe { console_ctrl_handler(CTRL_CLOSE_EVENT) }
        })
        .join()
        .expect("poison recovery thread must not panic");
        #[cfg(windows)]
        assert_eq!(poison_ret, 0);
        #[cfg(not(windows))]
        assert!(!handle_console_ctrl_event(2));

        assert_eq!(
            *poison_removed
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            vec![HOOK1_GPA, PAD_GPA]
        );
        ACTIVE_SLAT_HOOKS.clear_poison();

        // 5. FFI panic-boundary safety: a panicking remover inside `console_ctrl_handler`
        //    must be caught and return `0` (`FALSE`) rather than unwinding across `extern "system"`.
        #[cfg(windows)]
        {
            let mut reg = lock_hook_registry();
            reg.clear();
            reg.remove_override = Some(Box::new(|_gpa| panic!("simulated remover panic")));
            reg.record_hook(HOOK1_VA, HOOK1_GPA, None);
            drop(reg);

            // SAFETY: Test override panics safely inside `catch_unwind`; no live `cpuid` runs.
            let ret = unsafe { console_ctrl_handler(CTRL_C_EVENT) };
            assert_eq!(ret, 0);
        }
    }

    fn is_hook_registry_locked() -> bool {
        match ACTIVE_SLAT_HOOKS.try_lock() {
            Ok(guard) => {
                drop(guard);
                false
            }
            Err(TryLockError::WouldBlock) => true,
            Err(TryLockError::Poisoned(err)) => {
                drop(err.into_inner());
                false
            }
        }
    }

    #[test]
    fn tracked_hook_paths_never_hold_registry_lock_across_stdout_io() {
        let _serial = CTRL_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _restore = GlobalRegistryRestoreGuard;

        const NTOS_BASE: u64 = 0xFFFF_F801_1000_0000;
        const TEST_CR3: u64 = 0x0000_0001_5555_0000;
        const PAD_RVA: u32 = 0x2000;
        const PAD_VSIZE: u32 = 0x1000;
        const PAD_GPA: u64 = 0x0000_0000_1111_0000;
        const RACE_PAD_GPA: u64 = 0x0000_0000_1111_9000;
        const HOOK1_VA: usize = 0xFFFF_F801_2000_1000;
        const HOOK1_GPA: u64 = 0x0000_0000_2222_1000;
        const HOOK2_VA: usize = 0xFFFF_F801_2000_2FF8;
        const HOOK2_GPA0: u64 = 0x0000_0000_2222_2000;
        const HOOK2_GPA1: u64 = 0x0000_0000_2222_3000;
        const RACE_HOOK_VA: usize = 0xFFFF_F801_2000_5000;
        const RACE_HOOK_GPA: u64 = 0x0000_0000_2222_5000;
        const UNHOOKED_VA: usize = 0xFFFF_F801_2000_9000;

        #[cfg(windows)]
        const CLOSE_EVENT: u32 = CTRL_CLOSE_EVENT;
        #[cfg(not(windows))]
        const CLOSE_EVENT: u32 = 2;

        // 1. Positive and negative control for the lock-state probe itself.
        assert!(!is_hook_registry_locked());
        {
            let _held = lock_hook_registry();
            assert!(is_hook_registry_locked());
        }
        assert!(!is_hook_registry_locked());

        let pe_probe = build_ntos_pad_pe_probe(PAD_RVA, PAD_VSIZE);
        let build_kernel_with_ntos = || {
            let mut kernel = KernelState::new();
            kernel.user_cr3 = TEST_CR3;
            kernel.kernel_cr3 = TEST_CR3;
            kernel.modules_list.insert(
                b"ntoskrnl.exe".to_vec(),
                KernelModule {
                    base: NTOS_BASE,
                    size: 0x4000,
                    exports: HashMap::new(),
                },
            );
            kernel
        };

        // 2. `init_arena_tracked_with`: lock must never be held in `read_mem`, `create_shadow`,
        //    or across `log_err!` on failure; success records `arena_gpa`; concurrent teardown
        //    during `create_shadow` completes without deadlock and disarms the racing GPA.
        {
            let mut reg = lock_hook_registry();
            reg.clear();
            reg.record_hook(HOOK1_VA, HOOK1_GPA, None);
        }
        let kernel = build_kernel_with_ntos();

        // 2a. `read_mem` fails -> `arena.init_with` emits `log_err!("hook::arena: dump failed")`.
        let mut arena = HookArena::new();
        let observed_locks = RefCell::new(Vec::<bool>::new());
        let ok = init_arena_tracked_with(
            &mut arena,
            &kernel,
            |_va, _out| {
                observed_locks.borrow_mut().push(is_hook_registry_locked());
                false
            },
            |_cr3, _va, _off, _patch| {
                panic!("create_shadow must not run when PE dump fails");
            },
        );
        assert!(!ok);
        assert_eq!(*observed_locks.borrow(), vec![false]);
        assert!(!is_hook_registry_locked());
        assert_eq!(lock_hook_registry().arena_gpa, None);

        // 2b. `create_shadow` fails -> both callbacks observe unlocked registry.
        observed_locks.borrow_mut().clear();
        let ok = init_arena_tracked_with(
            &mut arena,
            &kernel,
            |va, out| {
                observed_locks.borrow_mut().push(is_hook_registry_locked());
                if va == NTOS_BASE {
                    out.copy_from_slice(&pe_probe);
                }
                true
            },
            |_cr3, _va, _off, _patch| {
                observed_locks.borrow_mut().push(is_hook_registry_locked());
                None
            },
        );
        assert!(!ok);
        {
            let locks = observed_locks.borrow();
            assert!(locks.len() >= 2);
            assert!(locks.iter().all(|&locked| !locked));
        }
        assert_eq!(lock_hook_registry().arena_gpa, None);

        // 2c. Success -> unlocked in callbacks, records `PAD_GPA` after `create_shadow`.
        observed_locks.borrow_mut().clear();
        let ok = init_arena_tracked_with(
            &mut arena,
            &kernel,
            |va, out| {
                observed_locks.borrow_mut().push(is_hook_registry_locked());
                if va == NTOS_BASE {
                    out.copy_from_slice(&pe_probe);
                }
                true
            },
            |_cr3, _va, _off, _patch| {
                observed_locks.borrow_mut().push(is_hook_registry_locked());
                Some((Shadow::default(), PAD_GPA))
            },
        );
        assert!(ok);
        {
            let locks = observed_locks.borrow();
            assert!(locks.len() >= 2);
            assert!(locks.iter().all(|&locked| !locked));
        }
        assert!(!is_hook_registry_locked());
        assert_eq!(lock_hook_registry().arena_gpa, Some(PAD_GPA));

        // 2d. Concurrent `tearing_down` inside `create_shadow`: handler runs immediately without
        //     deadlocking, and `init_arena_tracked_with` disarms `RACE_PAD_GPA` and returns false.
        let removed = Arc::new(Mutex::new(Vec::<u64>::new()));
        let removed_cb = Arc::clone(&removed);
        {
            let mut reg = lock_hook_registry();
            reg.clear();
            reg.remove_override = Some(Box::new(move |gpa| {
                removed_cb
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(gpa);
                true
            }));
            reg.record_hook(HOOK1_VA, HOOK1_GPA, None);
        }
        let mut race_arena = HookArena::new();
        let ok = init_arena_tracked_with(
            &mut race_arena,
            &kernel,
            |va, out| {
                assert!(!is_hook_registry_locked());
                if va == NTOS_BASE {
                    out.copy_from_slice(&pe_probe);
                }
                true
            },
            |_cr3, _va, _off, _patch| {
                assert!(!is_hook_registry_locked());
                // Simulated concurrent console-ctrl event while `Shadow::create` is in flight.
                assert!(!handle_console_ctrl_event(CLOSE_EVENT));
                Some((Shadow::default(), RACE_PAD_GPA))
            },
        );
        assert!(!ok);
        assert_eq!(race_arena.base_va(), 0);
        assert_eq!(race_arena.capacity(), 0);
        assert_eq!(
            *removed.lock().unwrap_or_else(PoisonError::into_inner),
            vec![HOOK1_GPA, RACE_PAD_GPA]
        );
        assert_eq!(lock_hook_registry().arena_gpa, None);

        // 3. `hook_install_tracked_with` & `TrackedHookInstallSession`:
        //    - `tearing_down` rejects immediately without touching callbacks.
        //    - `read_mem` failure runs unlocked and preserves pre-existing hooks in registry.
        //    - Cross-page session records `target -> overflow`, rollback forgets failed partials
        //      (both normal error and unwind), and concurrent teardown disarms racing shadows.
        let mut hooks = HookManager::new();
        let mut dummy_arena = HookArena::new();
        assert!(!hook_install_tracked_with(
            &mut hooks,
            &mut dummy_arena,
            HOOK1_VA,
            &[],
            &[],
            false,
            |_va, _out| panic!("read_mem must not run while tearing_down"),
            |_page_va| panic!("translate_page must not run while tearing_down"),
            |_va, _gpa, _off, _patch| panic!("create_shadow must not run while tearing_down"),
        ));

        {
            let mut reg = lock_hook_registry();
            reg.clear();
            reg.record_arena(PAD_GPA);
            reg.record_hook(HOOK1_VA, HOOK1_GPA, None);
        }
        let mut install_read_locked = None;
        let ok = hook_install_tracked_with(
            &mut hooks,
            &mut dummy_arena,
            HOOK1_VA,
            &[],
            &[],
            false,
            |_va, _out| {
                install_read_locked = Some(is_hook_registry_locked());
                false
            },
            |_page_va| panic!("translate_page must not run when read_mem fails"),
            |_va, _gpa, _off, _patch| panic!("create_shadow must not run when read_mem fails"),
        );
        assert!(!ok);
        assert_eq!(install_read_locked, Some(false));
        assert!(!is_hook_registry_locked());
        // Pre-existing hook at `HOOK1_VA` must remain registered when a new install fails early.
        assert!(
            lock_hook_registry()
                .hooks
                .iter()
                .any(|h| h.target_va == HOOK1_VA && h.target_gpa == HOOK1_GPA)
        );

        // 3b. Cross-page `TrackedHookInstallSession` records target + overflow unlocked and
        //     disarms strictly `target -> overflow -> arena`.
        let session_removed = Arc::new(Mutex::new(Vec::<u64>::new()));
        let session_cb = Arc::clone(&session_removed);
        {
            let mut reg = lock_hook_registry();
            reg.clear();
            reg.remove_override = Some(Box::new(move |gpa| {
                session_cb
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(gpa);
                true
            }));
            reg.record_arena(PAD_GPA);
        }
        {
            let mut session = TrackedHookInstallSession::new(HOOK2_VA);
            let s0 = session.create_and_track(|| {
                assert!(!is_hook_registry_locked());
                Some((Shadow::default(), HOOK2_GPA0))
            });
            assert!(s0.is_some());
            let s1 = session.create_and_track(|| {
                assert!(!is_hook_registry_locked());
                Some((Shadow::default(), HOOK2_GPA1))
            });
            assert!(s1.is_some());
            session.commit();
        }
        assert!(!handle_console_ctrl_event(CLOSE_EVENT));
        assert_eq!(
            *session_removed
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            vec![HOOK2_GPA0, HOOK2_GPA1, PAD_GPA]
        );

        // 3c. Failed overflow (no `commit()`) and unwind both roll back only the partial entry.
        {
            let mut reg = lock_hook_registry();
            reg.clear();
            reg.record_hook(HOOK1_VA, HOOK1_GPA, None);
        }
        {
            let mut session = TrackedHookInstallSession::new(HOOK2_VA);
            assert!(
                session
                    .create_and_track(|| {
                        assert!(!is_hook_registry_locked());
                        Some((Shadow::default(), HOOK2_GPA0))
                    })
                    .is_some()
            );
            assert!(
                session
                    .create_and_track(|| {
                        assert!(!is_hook_registry_locked());
                        None
                    })
                    .is_none()
            );
            // Drop without `commit()` -> rolls back `HOOK2_VA` while preserving `HOOK1_VA`.
        }
        {
            let reg = lock_hook_registry();
            assert_eq!(reg.hooks.len(), 1);
            assert_eq!(reg.hooks[0].target_va, HOOK1_VA);
        }

        let caught_session = catch_unwind(AssertUnwindSafe(|| {
            let mut session = TrackedHookInstallSession::new(HOOK2_VA);
            assert!(
                session
                    .create_and_track(|| Some((Shadow::default(), HOOK2_GPA0)))
                    .is_some()
            );
            let _ = session.create_and_track(|| -> Option<(Shadow, u64)> {
                panic!("simulated overflow shadow panic");
            });
        }));
        assert!(caught_session.is_err());
        {
            let reg = lock_hook_registry();
            assert_eq!(reg.hooks.len(), 1);
            assert_eq!(reg.hooks[0].target_va, HOOK1_VA);
        }

        // 3d. Concurrent `tearing_down` inside `TrackedHookInstallSession::create_and_track`.
        let race_hook_removed = Arc::new(Mutex::new(Vec::<u64>::new()));
        let race_hook_cb = Arc::clone(&race_hook_removed);
        {
            let mut reg = lock_hook_registry();
            reg.clear();
            reg.remove_override = Some(Box::new(move |gpa| {
                race_hook_cb
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(gpa);
                true
            }));
            reg.record_arena(PAD_GPA);
            reg.record_hook(HOOK1_VA, HOOK1_GPA, None);
        }
        {
            let mut session = TrackedHookInstallSession::new(RACE_HOOK_VA);
            let res = session.create_and_track(|| {
                assert!(!is_hook_registry_locked());
                assert!(!handle_console_ctrl_event(CLOSE_EVENT));
                Some((Shadow::default(), RACE_HOOK_GPA))
            });
            assert!(res.is_none());
        }
        assert_eq!(
            *race_hook_removed
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            vec![HOOK1_GPA, PAD_GPA, RACE_HOOK_GPA]
        );

        // 3e. Shared-page GPA deduplication and sibling survival in `ActiveHookRegistry`.
        let shared_removed = Arc::new(Mutex::new(Vec::<u64>::new()));
        let shared_cb = Arc::clone(&shared_removed);
        {
            let mut reg = lock_hook_registry();
            reg.clear();
            reg.remove_override = Some(Box::new(move |gpa| {
                shared_cb
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(gpa);
                true
            }));
            reg.record_arena(PAD_GPA);
            reg.record_hook(HOOK1_VA, HOOK1_GPA, None);
            reg.record_hook(HOOK1_VA + 0x100, HOOK1_GPA, None);
        }
        assert!(!handle_console_ctrl_event(CLOSE_EVENT));
        assert_eq!(
            *shared_removed
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            vec![HOOK1_GPA, PAD_GPA],
            "emergency teardown must deduplicate shared page GPA and remove it once before Pad"
        );

        let sibling_removed = Arc::new(Mutex::new(Vec::<u64>::new()));
        let sibling_cb = Arc::clone(&sibling_removed);
        {
            let mut reg = lock_hook_registry();
            reg.clear();
            reg.remove_override = Some(Box::new(move |gpa| {
                sibling_cb
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(gpa);
                true
            }));
            reg.record_arena(PAD_GPA);
            reg.record_hook(HOOK1_VA, HOOK1_GPA, None);
            reg.record_hook(HOOK1_VA + 0x100, HOOK1_GPA, None);
            // Removing the first sibling must keep the shared page GPA armed for the second.
            reg.forget_hook(HOOK1_VA);
        }
        assert!(!handle_console_ctrl_event(CLOSE_EVENT));
        assert_eq!(
            *sibling_removed
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            vec![HOOK1_GPA, PAD_GPA],
            "forgetting one hook on a shared page must leave the shared GPA tracked for remaining hooks"
        );

        // 4. `hook_remove_tracked` on an unhooked target emits `log_err!` without holding lock.
        {
            let mut reg = lock_hook_registry();
            reg.clear();
            reg.record_hook(HOOK1_VA, HOOK1_GPA, None);
        }
        assert!(!hook_remove_tracked(&mut hooks, &mut dummy_arena, UNHOOKED_VA));
        assert!(!is_hook_registry_locked());

        // 5. Real cross-thread blocked-stdout deadlock witness:
        //    Hold `io::stdout().lock()` on this thread (simulating QuickEdit freeze or a full
        //    `--bridge` pipe) while a worker enters each real `log_err!`-emitting tracked path.
        //    Assert the worker is genuinely blocked on stdout, `ACTIVE_SLAT_HOOKS` is NOT held,
        //    and `console_ctrl_handler(CTRL_CLOSE_EVENT)` immediately disarms all active SLAT
        //    hooks in strict `target -> overflow -> arena` order BEFORE stdout is released.
        struct JoinOnDrop(Option<std::thread::JoinHandle<bool>>);
        impl Drop for JoinOnDrop {
            fn drop(&mut self) {
                if let Some(handle) = self.0.take() {
                    let _ = handle.join();
                }
            }
        }

        #[derive(Clone, Copy)]
        enum BlockedStdoutCase {
            InitArenaTracked,
            EnsureHooksInit,
            HookInstallTrackedWith,
            HookRemoveTracked,
        }

        for case in [
            BlockedStdoutCase::InitArenaTracked,
            BlockedStdoutCase::EnsureHooksInit,
            BlockedStdoutCase::HookInstallTrackedWith,
            BlockedStdoutCase::HookRemoveTracked,
        ] {
            let blocked_removed = Arc::new(Mutex::new(Vec::<u64>::new()));
            let blocked_cb = Arc::clone(&blocked_removed);
            CTRL_EXIT_REQUESTED.store(false, Ordering::Release);
            {
                let mut reg = lock_hook_registry();
                reg.clear();
                reg.remove_override = Some(Box::new(move |gpa| {
                    blocked_cb
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(gpa);
                    true
                }));
                reg.record_arena(PAD_GPA);
                reg.record_hook(HOOK1_VA, HOOK1_GPA, None);
                reg.record_hook(HOOK2_VA, HOOK2_GPA0, Some(HOOK2_GPA1));
            }

            let entered = Arc::new(AtomicBool::new(false));
            let finished = Arc::new(AtomicBool::new(false));
            let entered_w = Arc::clone(&entered);
            let finished_w = Arc::clone(&finished);

            // Declaration order guarantees `stdout_guard` drops BEFORE `worker` joins even on
            // assertion unwind, preventing any test-thread hang.
            let mut worker = JoinOnDrop(None);
            let stdout_guard = io::stdout().lock();

            worker.0 = Some(std::thread::spawn(move || {
                let mut state = AppState::new();
                let res = match case {
                    BlockedStdoutCase::InitArenaTracked => {
                        entered_w.store(true, Ordering::Release);
                        // Empty `KernelState` fails immediately at `kernel.nt()` -> `log_err!`,
                        // never invoking any hypercall.
                        // SAFETY: No hypercall executes on empty `KernelState`.
                        unsafe { init_arena_tracked(&mut state.arena, &state.kernel) }
                    }
                    BlockedStdoutCase::EnsureHooksInit => {
                        // SAFETY: Empty `KernelState` fails at `kernel.nt()` -> `log_err!`.
                        let mut cmd_backend = unsafe {
                            TrackedNativeCommandBackend::new(
                                &mut state.hooks,
                                &mut state.arena,
                                &mut state.sessions,
                                &mut state.lifecycle,
                                &mut state.kernel,
                            )
                        };
                        entered_w.store(true, Ordering::Release);
                        cmd_backend.ensure_hooks_init()
                    }
                    BlockedStdoutCase::HookInstallTrackedWith => hook_install_tracked_with(
                        &mut state.hooks,
                        &mut state.arena,
                        UNHOOKED_VA,
                        &[],
                        &[],
                        false,
                        |_va, _out| {
                            entered_w.store(true, Ordering::Release);
                            false
                        },
                        |_page_va| 0,
                        |_va, _gpa, _off, _patch| None,
                    ),
                    BlockedStdoutCase::HookRemoveTracked => {
                        // SAFETY: `UNHOOKED_VA` fails at `records.remove` -> `log_err!`.
                        let mut cmd_backend = unsafe {
                            TrackedNativeCommandBackend::new(
                                &mut state.hooks,
                                &mut state.arena,
                                &mut state.sessions,
                                &mut state.lifecycle,
                                &mut state.kernel,
                            )
                        };
                        entered_w.store(true, Ordering::Release);
                        cmd_backend.hook_remove(UNHOOKED_VA)
                    }
                };
                finished_w.store(true, Ordering::Release);
                res
            }));

            // Wait until the worker is about to invoke `log_err!`, then yield so it actually
            // blocks on `io::stdout().lock()` held by this thread.
            while !entered.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            #[cfg(not(miri))]
            std::thread::sleep(std::time::Duration::from_millis(10));
            #[cfg(miri)]
            for _ in 0..32 {
                std::thread::yield_now();
            }

            assert!(
                !finished.load(Ordering::Acquire),
                "worker must remain blocked inside log_err! while stdout is locked"
            );
            assert!(
                !is_hook_registry_locked(),
                "ACTIVE_SLAT_HOOKS must never be held while blocked in stdout I/O"
            );

            // Invoke the console-ctrl handler WHILE stdout is STILL locked and the worker is
            // STILL blocked in `log_err!`.
            #[cfg(windows)]
            let ctrl_ret = {
                // SAFETY: Test override is installed on `ACTIVE_SLAT_HOOKS`; no live `cpuid`.
                unsafe { console_ctrl_handler(CTRL_CLOSE_EVENT) != 0 }
            };
            #[cfg(not(windows))]
            let ctrl_ret = handle_console_ctrl_event(CLOSE_EVENT);

            assert!(!ctrl_ret);
            assert!(CTRL_EXIT_REQUESTED.load(Ordering::Acquire));
            assert_eq!(
                *blocked_removed
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner),
                vec![HOOK1_GPA, HOOK2_GPA0, HOOK2_GPA1, PAD_GPA]
            );

            // Release stdout so the worker unblocks from `log_err!` and completes cleanly.
            drop(stdout_guard);
            let worker_ok = worker
                .0
                .take()
                .expect("worker handle present")
                .join()
                .expect("worker thread must not panic");
            assert!(!worker_ok);
            assert!(finished.load(Ordering::Acquire));
        }
    }

    fn build_ntos_pad_pe_probe(pad_rva: u32, pad_vsize: u32) -> [u8; 4096] {
        let mut buf = [0u8; 4096];
        let lfanew: usize = 0x80;
        buf[0x00..0x02].copy_from_slice(&0x5A4Du16.to_le_bytes());
        buf[0x3C..0x40].copy_from_slice(&(lfanew as i32).to_le_bytes());

        buf[lfanew..lfanew + 4].copy_from_slice(&0x0000_4550u32.to_le_bytes());
        buf[lfanew + 0x04..lfanew + 0x06].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[lfanew + 0x06..lfanew + 0x08].copy_from_slice(&1u16.to_le_bytes());
        buf[lfanew + 0x14..lfanew + 0x16].copy_from_slice(&0x00F0u16.to_le_bytes());
        buf[lfanew + 0x16..lfanew + 0x18].copy_from_slice(&0x0022u16.to_le_bytes());

        let opt = lfanew + 0x18;
        buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
        buf[opt + 0x38..opt + 0x3C].copy_from_slice(&0x4000u32.to_le_bytes());
        buf[opt + 0x3C..opt + 0x40].copy_from_slice(&0x0400u32.to_le_bytes());
        buf[opt + 0x6C..opt + 0x70].copy_from_slice(&16u32.to_le_bytes());

        let sec = opt + 0x00F0;
        buf[sec..sec + 8].copy_from_slice(b"Pad\0\0\0\0\0");
        buf[sec + 0x08..sec + 0x0C].copy_from_slice(&pad_vsize.to_le_bytes());
        buf[sec + 0x0C..sec + 0x10].copy_from_slice(&pad_rva.to_le_bytes());
        buf[sec + 0x10..sec + 0x14].copy_from_slice(&0u32.to_le_bytes());
        buf[sec + 0x14..sec + 0x18].copy_from_slice(&0u32.to_le_bytes());
        let pad_chars = SectionCharacteristics::MEM_EXECUTE
            | SectionCharacteristics::MEM_READ
            | SectionCharacteristics::MEM_DISCARDABLE
            | SectionCharacteristics::CNT_UNINIT_DATA;
        buf[sec + 0x24..sec + 0x28].copy_from_slice(&pad_chars.to_le_bytes());
        buf
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum RealAppDropEvent {
        BeforePanic,
        HooksStart { len: usize },
        HooksEnd,
        ArenaStart { base_va: usize, capacity: usize },
        ArenaEnd,
        SessionsStart { is_empty: bool },
        SessionsEnd,
        LifecycleStart { phase: LifecyclePhase },
        LifecycleEnd,
        KernelStart {
            cr3: u64,
            has_nt: bool,
            module_count: usize,
        },
        KernelEnd,
        Outer,
    }

    struct ObservedHooks<'a> {
        inner: Option<HookManager>,
        events: &'a RefCell<Vec<RealAppDropEvent>>,
    }

    impl Drop for ObservedHooks<'_> {
        fn drop(&mut self) {
            if let Some(hooks) = self.inner.take() {
                self.events
                    .borrow_mut()
                    .push(RealAppDropEvent::HooksStart { len: hooks.len() });
                drop(hooks);
                self.events.borrow_mut().push(RealAppDropEvent::HooksEnd);
            }
        }
    }

    struct ObservedArena<'a> {
        inner: Option<HookArena>,
        events: &'a RefCell<Vec<RealAppDropEvent>>,
    }

    impl Drop for ObservedArena<'_> {
        fn drop(&mut self) {
            if let Some(arena) = self.inner.take() {
                self.events
                    .borrow_mut()
                    .push(RealAppDropEvent::ArenaStart {
                        base_va: arena.base_va(),
                        capacity: arena.capacity(),
                    });
                drop(arena);
                self.events.borrow_mut().push(RealAppDropEvent::ArenaEnd);
            }
        }
    }

    struct ObservedSessions<'a> {
        inner: Option<SessionManager>,
        events: &'a RefCell<Vec<RealAppDropEvent>>,
    }

    impl Drop for ObservedSessions<'_> {
        fn drop(&mut self) {
            if let Some(sessions) = self.inner.take() {
                self.events
                    .borrow_mut()
                    .push(RealAppDropEvent::SessionsStart {
                        is_empty: sessions.is_empty(),
                    });
                drop(sessions);
                self.events
                    .borrow_mut()
                    .push(RealAppDropEvent::SessionsEnd);
            }
        }
    }

    struct ObservedLifecycle<'a> {
        inner: Option<LifecycleController>,
        events: &'a RefCell<Vec<RealAppDropEvent>>,
    }

    impl Drop for ObservedLifecycle<'_> {
        fn drop(&mut self) {
            if let Some(lifecycle) = self.inner.take() {
                self.events
                    .borrow_mut()
                    .push(RealAppDropEvent::LifecycleStart {
                        phase: lifecycle.phase(),
                    });
                drop(lifecycle);
                self.events
                    .borrow_mut()
                    .push(RealAppDropEvent::LifecycleEnd);
            }
        }
    }

    struct ObservedKernel<'a> {
        inner: Option<KernelState>,
        events: &'a RefCell<Vec<RealAppDropEvent>>,
    }

    impl Drop for ObservedKernel<'_> {
        fn drop(&mut self) {
            if let Some(kernel) = self.inner.take() {
                self.events
                    .borrow_mut()
                    .push(RealAppDropEvent::KernelStart {
                        cr3: kernel.kernel_cr3,
                        has_nt: kernel.nt().is_some(),
                        module_count: kernel.modules_list.len(),
                    });
                drop(kernel);
                self.events.borrow_mut().push(RealAppDropEvent::KernelEnd);
            }
        }
    }

    struct RealOuterGuard<'a>(&'a RefCell<Vec<RealAppDropEvent>>);

    impl Drop for RealOuterGuard<'_> {
        fn drop(&mut self) {
            self.0.borrow_mut().push(RealAppDropEvent::Outer);
        }
    }

    #[test]
    fn populated_app_state_with_real_hook_manager_arena_and_kernel_drops_in_order() {
        const NTOS_BASE: u64 = 0xFFFF_F801_1000_0000;
        const TEST_CR3: u64 = 0x0000_0001_5555_0000;
        const PAD_RVA: u32 = 0x2000;
        const PAD_VSIZE: u32 = 0x1000;
        const EXPECTED_PAD_VA: usize = (NTOS_BASE + PAD_RVA as u64) as usize;

        assert!(core::mem::needs_drop::<HookManager>());
        assert!(core::mem::needs_drop::<HookArena>());
        assert!(core::mem::needs_drop::<SessionManager>());
        assert!(core::mem::needs_drop::<LifecycleController>());
        assert!(core::mem::needs_drop::<KernelState>());
        assert!(core::mem::needs_drop::<AppState>());

        let pe_probe = build_ntos_pad_pe_probe(PAD_RVA, PAD_VSIZE);

        let build_populated_parts = || {
            let mut kernel = KernelState::new();
            kernel.user_cr3 = TEST_CR3;
            kernel.kernel_cr3 = TEST_CR3;
            kernel.modules_list.insert(
                b"ntoskrnl.exe".to_vec(),
                KernelModule {
                    base: NTOS_BASE,
                    size: 0x4000,
                    exports: HashMap::from([(b"NtClose".to_vec(), NTOS_BASE + 0x1230)]),
                },
            );
            kernel.modules_list.insert(
                b"hal.dll".to_vec(),
                KernelModule {
                    base: 0xFFFF_F801_2000_0000,
                    size: 0x2000,
                    exports: HashMap::new(),
                },
            );

            // Populate the real `HookArena` via its public `init_with` PE-parsing path.
            // Note: `Shadow::create_with` / `HookArena::from_test_shadow` are `#[cfg(test)]`
            // inside the `usermode` library crate (unavailable from this binary crate without
            // live Ring -1 `cpuid`), so `Shadow::default()` supplies a non-hypercall shadow
            // while `HookArena` still parses the PE `Pad` section and populates `pad_va`,
            // `pad_len`, and its free-hole `Vec`; active-`Shadow` `hook_remove` ordering across
            // `HookManager`/`HookArena` (with zero usermode `VirtualFree` of Ring -1 backing) is
            // additionally covered by
            // `usermode::hook::tests::app_state_drop_order_unhooks_all_hooks_before_pad_arena_teardown`.
            let mut arena = HookArena::new();
            let mut shadow_args = None;
            let ok = arena.init_with(
                &kernel,
                |va, out| {
                    if va == NTOS_BASE {
                        out.copy_from_slice(&pe_probe);
                    }
                    true
                },
                |cr3, page_va, off, patch| {
                    shadow_args = Some((cr3, page_va, off, patch.len()));
                    Some(Shadow::default())
                },
            );
            assert!(ok);
            assert_eq!(shadow_args, Some((TEST_CR3, NTOS_BASE + PAD_RVA as u64, 0, 0)));
            assert_eq!(arena.base_va(), EXPECTED_PAD_VA);
            assert_eq!(arena.capacity(), PAD_VSIZE as usize);

            let hooks = HookManager::new();
            let sessions = SessionManager::new();
            let lifecycle = LifecycleController::new();
            (hooks, arena, sessions, lifecycle, kernel)
        };

        // 1. Real `AppState` struct field-order witness using real `HookManager`, populated
        //    `HookArena`, `SessionManager`, `LifecycleController`, and populated `KernelState`
        //    on BOTH normal exit and panic unwind.
        for unwind_via_panic in [false, true] {
            let events = RefCell::new(Vec::<RealAppDropEvent>::new());
            let events_ref = &events;
            let outer = RealOuterGuard(events_ref);
            let (hooks, arena, sessions, lifecycle, kernel) = build_populated_parts();

            let state = AppState {
                hooks: ObservedHooks {
                    inner: Some(hooks),
                    events: events_ref,
                },
                arena: ObservedArena {
                    inner: Some(arena),
                    events: events_ref,
                },
                sessions: ObservedSessions {
                    inner: Some(sessions),
                    events: events_ref,
                },
                lifecycle: ObservedLifecycle {
                    inner: Some(lifecycle),
                    events: events_ref,
                },
                kernel: ObservedKernel {
                    inner: Some(kernel),
                    events: events_ref,
                },
            };

            if unwind_via_panic {
                let caught = catch_unwind(AssertUnwindSafe(move || {
                    let _owned = state;
                    events_ref.borrow_mut().push(RealAppDropEvent::BeforePanic);
                    panic!("simulated real app_state unwind");
                }));
                assert_eq!(
                    caught
                        .expect_err("panic must propagate")
                        .downcast_ref::<&'static str>()
                        .copied(),
                    Some("simulated real app_state unwind")
                );
            } else {
                drop(state);
            }

            drop(outer);

            let mut expected = Vec::new();
            if unwind_via_panic {
                expected.push(RealAppDropEvent::BeforePanic);
            }
            expected.extend([
                RealAppDropEvent::HooksStart { len: 0 },
                RealAppDropEvent::HooksEnd,
                RealAppDropEvent::ArenaStart {
                    base_va: EXPECTED_PAD_VA,
                    capacity: PAD_VSIZE as usize,
                },
                RealAppDropEvent::ArenaEnd,
                RealAppDropEvent::SessionsStart { is_empty: true },
                RealAppDropEvent::SessionsEnd,
                RealAppDropEvent::LifecycleStart {
                    phase: LifecyclePhase::Idle,
                },
                RealAppDropEvent::LifecycleEnd,
                RealAppDropEvent::KernelStart {
                    cr3: TEST_CR3,
                    has_nt: true,
                    module_count: 2,
                },
                RealAppDropEvent::KernelEnd,
                RealAppDropEvent::Outer,
            ]);
            assert_eq!(*events.borrow(), expected);
        }

        // 2. Direct concrete default
        //    `AppState<HookManager, HookArena, SessionManager, LifecycleController, KernelState>`
        //    populated drop on both normal exit and panic unwind.
        for unwind_via_panic in [false, true] {
            let (hooks, arena, sessions, lifecycle, kernel) = build_populated_parts();
            let state: AppState = AppState {
                hooks,
                arena,
                sessions,
                lifecycle,
                kernel,
            };
            assert_eq!(state.arena.base_va(), EXPECTED_PAD_VA);
            assert_eq!(state.arena.capacity(), PAD_VSIZE as usize);
            assert!(state.sessions.is_empty());
            assert_eq!(state.lifecycle.phase(), LifecyclePhase::Idle);
            assert_eq!(state.kernel.user_cr3, TEST_CR3);
            assert_eq!(state.kernel.kernel_cr3, TEST_CR3);
            assert_eq!(state.kernel.modules_list.len(), 2);

            if unwind_via_panic {
                let caught = catch_unwind(AssertUnwindSafe(move || {
                    let _owned = state;
                    panic!("concrete populated app_state unwind");
                }));
                assert_eq!(
                    caught
                        .expect_err("panic must propagate")
                        .downcast_ref::<&'static str>()
                        .copied(),
                    Some("concrete populated app_state unwind")
                );
            } else {
                drop(state);
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum CtrlTeardownEvent {
        HookRemove(u64),
        SessionOpen {
            pid: u32,
            creation_time: u64,
        },
        SessionAliveCheck(bool),
        SessionResumeThread {
            tid: u32,
            restored_rip: Option<u64>,
        },
        SessionFreeRegion(u64),
    }

    struct MockEmergencySessionOps {
        open_ok: bool,
        alive_checks: std::collections::VecDeque<bool>,
        log: Arc<Mutex<Vec<CtrlTeardownEvent>>>,
    }

    impl EmergencySessionOps for MockEmergencySessionOps {
        fn open_process(&mut self, pid: u32, expected_creation_time: u64) -> bool {
            self.log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(CtrlTeardownEvent::SessionOpen {
                    pid,
                    creation_time: expected_creation_time,
                });
            self.open_ok
        }

        fn is_process_alive(&mut self) -> bool {
            let alive = self.alive_checks.pop_front().unwrap_or(true);
            self.log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(CtrlTeardownEvent::SessionAliveCheck(alive));
            alive
        }

        fn resume_thread(&mut self, tid: u32, saved_context: Option<&AlignedContext>) -> bool {
            self.log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(CtrlTeardownEvent::SessionResumeThread {
                    tid,
                    restored_rip: saved_context.map(|c| c.Rip),
                });
            true
        }

        fn free_region(&mut self, base: u64) -> bool {
            self.log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(CtrlTeardownEvent::SessionFreeRegion(base));
            true
        }
    }

    #[test]
    fn console_ctrl_handler_runs_session_teardown_after_slat_hooks() {
        let _serial = CTRL_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _restore = GlobalRegistryRestoreGuard;

        const PAD_GPA: u64 = 0x0000_0000_1111_0000;
        const HOOK_VA: usize = 0xFFFF_F801_2000_1000;
        const HOOK_GPA: u64 = 0x0000_0000_2222_1000;
        const TARGET_PID: u32 = 4242;
        const CREATION_TIME: u64 = 0x01DB_0000_1234_5678;
        const SUSPENDED_TID: u32 = 9001;
        const SAVED_RIP: u64 = 0x0000_7FF6_1000_4321;
        const R1: u64 = 0x0000_0200_0001_0000;
        const R2: u64 = 0x0000_0200_0002_0000;
        const R3: u64 = 0x0000_0200_0003_0000;

        #[cfg(windows)]
        const CLOSE_EVENT: u32 = CTRL_CLOSE_EVENT;
        #[cfg(not(windows))]
        const CLOSE_EVENT: u32 = 2;

        // 1. Full ordering: SLAT hook -> Pad arena -> Session open -> alive -> resume thread
        //    (with restored context) -> re-check alive -> free regions in strict LIFO order.
        let log = Arc::new(Mutex::new(Vec::<CtrlTeardownEvent>::new()));
        let hook_log = Arc::clone(&log);
        {
            let mut reg = lock_hook_registry();
            reg.clear();
            reg.remove_override = Some(Box::new(move |gpa| {
                hook_log
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(CtrlTeardownEvent::HookRemove(gpa));
                true
            }));
            reg.record_arena(PAD_GPA);
            reg.record_hook(HOOK_VA, HOOK_GPA, None);
        }
        let mut saved_ctx = AlignedContext::zeroed();
        saved_ctx.Rip = SAVED_RIP;
        {
            let mut sess = lock_session_registry();
            sess.clear();
            sess.ops_override = Some(Box::new(MockEmergencySessionOps {
                open_ok: true,
                alive_checks: [true, true].into_iter().collect(),
                log: Arc::clone(&log),
            }));
            sess.record_snapshot(MirroredSession {
                pid: TARGET_PID,
                creation_time: CREATION_TIME,
                suspended_thread: Some(MirroredSuspendedThread {
                    tid: SUSPENDED_TID,
                    saved_context: Some(Box::new(saved_ctx)),
                }),
                regions: vec![R1, R2, R3],
            });
        }

        assert!(!handle_console_ctrl_event(CLOSE_EVENT));
        let expected = vec![
            CtrlTeardownEvent::HookRemove(HOOK_GPA),
            CtrlTeardownEvent::HookRemove(PAD_GPA),
            CtrlTeardownEvent::SessionOpen {
                pid: TARGET_PID,
                creation_time: CREATION_TIME,
            },
            CtrlTeardownEvent::SessionAliveCheck(true),
            CtrlTeardownEvent::SessionResumeThread {
                tid: SUSPENDED_TID,
                restored_rip: Some(SAVED_RIP),
            },
            CtrlTeardownEvent::SessionAliveCheck(true),
            CtrlTeardownEvent::SessionFreeRegion(R3),
            CtrlTeardownEvent::SessionFreeRegion(R2),
            CtrlTeardownEvent::SessionFreeRegion(R1),
        ];
        assert_eq!(*log.lock().unwrap_or_else(PoisonError::into_inner), expected);

        // 2. Repeated control event is idempotent (no duplicate session or hook teardown).
        assert!(!handle_console_ctrl_event(CLOSE_EVENT));
        assert_eq!(*log.lock().unwrap_or_else(PoisonError::into_inner), expected);

        // 3. Once `tearing_down` is set, tracked native session mutators reject new work cleanly.
        let mut state = AppState::new();
        // SAFETY: `tearing_down == true` short-circuits before any Win32 or hypercall work.
        let mut cmd_backend = unsafe {
            TrackedNativeCommandBackend::new(
                &mut state.hooks,
                &mut state.arena,
                &mut state.sessions,
                &mut state.lifecycle,
                &mut state.kernel,
            )
        };
        assert_eq!(
            cmd_backend.session_open(TARGET_PID),
            Err("console termination in progress".to_string())
        );
        assert_eq!(
            cmd_backend.session_alloc_region(0, 0x1000, 0x04),
            Err("console termination in progress".to_string())
        );
        assert_eq!(
            cmd_backend.session_load_module(r"C:\test.dll", InvokeMode::RemoteThread, 1000),
            Err("console termination in progress".to_string())
        );

        // 4. Dead process skips thread resume and region frees.
        let dead_log = Arc::new(Mutex::new(Vec::<CtrlTeardownEvent>::new()));
        let mut dead_ops = MockEmergencySessionOps {
            open_ok: true,
            alive_checks: [false].into_iter().collect(),
            log: Arc::clone(&dead_log),
        };
        let snapshot = MirroredSession {
            pid: TARGET_PID,
            creation_time: CREATION_TIME,
            suspended_thread: Some(MirroredSuspendedThread {
                tid: SUSPENDED_TID,
                saved_context: None,
            }),
            regions: vec![R1, R2],
        };
        assert!(!run_emergency_session_teardown(&snapshot, &mut dead_ops));
        assert_eq!(
            *dead_log.lock().unwrap_or_else(PoisonError::into_inner),
            vec![
                CtrlTeardownEvent::SessionOpen {
                    pid: TARGET_PID,
                    creation_time: CREATION_TIME,
                },
                CtrlTeardownEvent::SessionAliveCheck(false),
            ]
        );

        // 5. PID-reuse / OpenProcess failure skips liveness check, thread resume, and region frees.
        let open_fail_log = Arc::new(Mutex::new(Vec::<CtrlTeardownEvent>::new()));
        let mut open_fail_ops = MockEmergencySessionOps {
            open_ok: false,
            alive_checks: [true].into_iter().collect(),
            log: Arc::clone(&open_fail_log),
        };
        assert!(!run_emergency_session_teardown(
            &snapshot,
            &mut open_fail_ops
        ));
        assert_eq!(
            *open_fail_log.lock().unwrap_or_else(PoisonError::into_inner),
            vec![CtrlTeardownEvent::SessionOpen {
                pid: TARGET_PID,
                creation_time: CREATION_TIME,
            }]
        );

        // 6. Process exiting right after thread resume skips region frees.
        let post_resume_dead_log = Arc::new(Mutex::new(Vec::<CtrlTeardownEvent>::new()));
        let mut post_resume_dead_ops = MockEmergencySessionOps {
            open_ok: true,
            alive_checks: [true, false].into_iter().collect(),
            log: Arc::clone(&post_resume_dead_log),
        };
        assert!(run_emergency_session_teardown(
            &snapshot,
            &mut post_resume_dead_ops
        ));
        assert_eq!(
            *post_resume_dead_log
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            vec![
                CtrlTeardownEvent::SessionOpen {
                    pid: TARGET_PID,
                    creation_time: CREATION_TIME,
                },
                CtrlTeardownEvent::SessionAliveCheck(true),
                CtrlTeardownEvent::SessionResumeThread {
                    tid: SUSPENDED_TID,
                    restored_rip: None,
                },
                CtrlTeardownEvent::SessionAliveCheck(false),
            ]
        );

        // 7. Snapshot with no suspended thread and no tracked regions performs zero remote ops.
        let noop_log = Arc::new(Mutex::new(Vec::<CtrlTeardownEvent>::new()));
        let mut noop_ops = MockEmergencySessionOps {
            open_ok: true,
            alive_checks: [true].into_iter().collect(),
            log: Arc::clone(&noop_log),
        };
        let empty_snapshot = MirroredSession {
            pid: TARGET_PID,
            creation_time: CREATION_TIME,
            suspended_thread: None,
            regions: Vec::new(),
        };
        assert!(run_emergency_session_teardown(
            &empty_snapshot,
            &mut noop_ops
        ));
        assert!(
            noop_log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        );

        // 8. Poisoned `ACTIVE_SESSION_MIRROR` still recovers and frees tracked regions on ctrl.
        let poison_log = Arc::new(Mutex::new(Vec::<CtrlTeardownEvent>::new()));
        {
            let mut reg = lock_hook_registry();
            reg.clear();
            reg.remove_override = Some(Box::new(|_| true));
        }
        {
            let mut sess = lock_session_registry();
            sess.clear();
            sess.ops_override = Some(Box::new(MockEmergencySessionOps {
                open_ok: true,
                alive_checks: [true].into_iter().collect(),
                log: Arc::clone(&poison_log),
            }));
            sess.record_snapshot(MirroredSession {
                pid: TARGET_PID,
                creation_time: CREATION_TIME,
                suspended_thread: None,
                regions: vec![R1, R2],
            });
        }
        let poison_res = std::thread::spawn(|| {
            let _guard = ACTIVE_SESSION_MIRROR
                .lock()
                .expect("lock session mirror before poisoning");
            panic!("intentional session mirror poison");
        })
        .join();
        assert!(poison_res.is_err());
        assert!(ACTIVE_SESSION_MIRROR.is_poisoned());

        assert!(!handle_console_ctrl_event(CLOSE_EVENT));
        assert_eq!(
            *poison_log.lock().unwrap_or_else(PoisonError::into_inner),
            vec![
                CtrlTeardownEvent::SessionOpen {
                    pid: TARGET_PID,
                    creation_time: CREATION_TIME,
                },
                CtrlTeardownEvent::SessionAliveCheck(true),
                CtrlTeardownEvent::SessionFreeRegion(R2),
                CtrlTeardownEvent::SessionFreeRegion(R1),
            ]
        );
        ACTIVE_SESSION_MIRROR.clear_poison();
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum LifecycleCtrlEvent {
        HookRemove(u64),
        OpenProcess {
            pid: u32,
            creation_time: u64,
            need_terminate: bool,
        },
        AliveCheck(bool),
        SignalStopEvent(String),
        WaitProcessExit(u32),
        ResumeThread {
            tid: u32,
            restored_rip: Option<u64>,
        },
        FreeRegion(u64),
        TerminateProcess(u32),
    }

    struct MockEmergencyLifecycleOps {
        open_res: Result<(), String>,
        alive_checks: std::collections::VecDeque<bool>,
        fail_stop_events: Vec<String>,
        wait_res: Result<bool, String>,
        fail_free_regions: Vec<u64>,
        terminate_res: Result<(), String>,
        log: Arc<Mutex<Vec<LifecycleCtrlEvent>>>,
    }

    impl MockEmergencyLifecycleOps {
        fn new(log: Arc<Mutex<Vec<LifecycleCtrlEvent>>>) -> Self {
            Self {
                open_res: Ok(()),
                alive_checks: [true, true].into_iter().collect(),
                fail_stop_events: Vec::new(),
                wait_res: Ok(false),
                fail_free_regions: Vec::new(),
                terminate_res: Ok(()),
                log,
            }
        }
    }

    impl EmergencyLifecycleOps for MockEmergencyLifecycleOps {
        fn cancel_wait(&mut self, _handle: &LifecycleCancelHandle) -> Result<(), String> {
            Ok(())
        }

        fn open_process(
            &mut self,
            pid: u32,
            expected_creation_time: u64,
            need_terminate: bool,
        ) -> Result<(), String> {
            self.log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(LifecycleCtrlEvent::OpenProcess {
                    pid,
                    creation_time: expected_creation_time,
                    need_terminate,
                });
            self.open_res.clone()
        }

        fn is_process_alive(&mut self) -> bool {
            let alive = self.alive_checks.pop_front().unwrap_or(true);
            self.log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(LifecycleCtrlEvent::AliveCheck(alive));
            alive
        }

        fn signal_stop_event(&mut self, name: &str) -> Result<(), String> {
            self.log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(LifecycleCtrlEvent::SignalStopEvent(name.to_string()));
            if self.fail_stop_events.iter().any(|s| s == name) {
                Err(format!("OpenEventW failed for {name}"))
            } else {
                Ok(())
            }
        }

        fn wait_process_exit(&mut self, timeout_ms: u32) -> Result<bool, String> {
            self.log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(LifecycleCtrlEvent::WaitProcessExit(timeout_ms));
            self.wait_res.clone()
        }

        fn resume_thread(
            &mut self,
            tid: u32,
            saved_context: Option<&AlignedContext>,
        ) -> Result<(), String> {
            self.log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(LifecycleCtrlEvent::ResumeThread {
                    tid,
                    restored_rip: saved_context.map(|c| c.Rip),
                });
            Ok(())
        }

        fn free_region(&mut self, base: u64) -> Result<(), String> {
            self.log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(LifecycleCtrlEvent::FreeRegion(base));
            if self.fail_free_regions.contains(&base) {
                Err(format!("VirtualFreeEx failed for 0x{base:016x}"))
            } else {
                Ok(())
            }
        }

        fn terminate_process(&mut self, exit_code: u32) -> Result<(), String> {
            self.log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(LifecycleCtrlEvent::TerminateProcess(exit_code));
            self.terminate_res.clone()
        }
    }

    #[test]
    fn console_ctrl_handler_runs_lifecycle_teardown_after_slat_hooks() {
        let _serial = CTRL_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _restore = GlobalRegistryRestoreGuard;

        const PAD_GPA: u64 = 0x0000_0000_1111_0000;
        const HOOK_VA: usize = 0xFFFF_F801_2000_1000;
        const HOOK_GPA: u64 = 0x0000_0000_2222_1000;
        const TARGET_PID: u32 = 6060;
        const CREATION_TIME: u64 = 0x01DB_6060_1234_5678;
        const SUSPENDED_TID: u32 = 9009;
        const SAVED_RIP: u64 = 0x0000_7FF6_1000_5678;
        const R1: u64 = 0x0000_0200_0001_0000;
        const R2: u64 = 0x0000_0200_0002_0000;

        #[cfg(windows)]
        const CLOSE_EVENT: u32 = CTRL_CLOSE_EVENT;
        #[cfg(not(windows))]
        const CLOSE_EVENT: u32 = 2;

        // 1. Full ordering: SLAT hook -> Pad arena -> Lifecycle open -> alive ->
        //    LIFO stop events (stop_b -> stop_a) -> stop grace wait -> resume thread ->
        //    re-check alive -> LIFO free regions (R2 -> R1) -> terminate launched target.
        let log = Arc::new(Mutex::new(Vec::<LifecycleCtrlEvent>::new()));
        let hook_log = Arc::clone(&log);
        {
            let mut reg = lock_hook_registry();
            reg.clear();
            reg.remove_override = Some(Box::new(move |gpa| {
                hook_log
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(LifecycleCtrlEvent::HookRemove(gpa));
                true
            }));
            reg.record_arena(PAD_GPA);
            reg.record_hook(HOOK_VA, HOOK_GPA, None);
        }
        let mut saved_ctx = AlignedContext::zeroed();
        saved_ctx.Rip = SAVED_RIP;
        {
            let mut lc = lock_lifecycle_registry();
            lc.clear();
            lc.ops_override = Some(Box::new(MockEmergencyLifecycleOps::new(Arc::clone(&log))));
            lc.record_snapshot(MirroredLifecycle {
                pid: TARGET_PID,
                creation_time: CREATION_TIME,
                launched_by_controller: true,
                terminate_on_close: true,
                stop_timeout_ms: 250,
                terminate_exit_code: 9,
                tainted: false,
                stop_event_names: vec!["Local\\stop_a".to_string(), "Local\\stop_b".to_string()],
                cancel_handle: None,
                session: Some(MirroredSession {
                    pid: TARGET_PID,
                    creation_time: CREATION_TIME,
                    suspended_thread: Some(MirroredSuspendedThread {
                        tid: SUSPENDED_TID,
                        saved_context: Some(Box::new(saved_ctx)),
                    }),
                    regions: vec![R1, R2],
                }),
            });
        }

        assert!(!handle_console_ctrl_event(CLOSE_EVENT));
        let expected = vec![
            LifecycleCtrlEvent::HookRemove(HOOK_GPA),
            LifecycleCtrlEvent::HookRemove(PAD_GPA),
            LifecycleCtrlEvent::OpenProcess {
                pid: TARGET_PID,
                creation_time: CREATION_TIME,
                need_terminate: true,
            },
            LifecycleCtrlEvent::AliveCheck(true),
            LifecycleCtrlEvent::SignalStopEvent("Local\\stop_b".to_string()),
            LifecycleCtrlEvent::SignalStopEvent("Local\\stop_a".to_string()),
            LifecycleCtrlEvent::WaitProcessExit(250),
            LifecycleCtrlEvent::ResumeThread {
                tid: SUSPENDED_TID,
                restored_rip: Some(SAVED_RIP),
            },
            LifecycleCtrlEvent::AliveCheck(true),
            LifecycleCtrlEvent::FreeRegion(R2),
            LifecycleCtrlEvent::FreeRegion(R1),
            LifecycleCtrlEvent::TerminateProcess(9),
        ];
        assert_eq!(*log.lock().unwrap_or_else(PoisonError::into_inner), expected);
        assert_eq!(
            lock_lifecycle_registry().last_report,
            Some(EmergencyLifecycleReport {
                canceled_wait: false,
                target_alive: true,
                stop_signaled: 2,
                stop_wait_exited: false,
                session_cleaned: true,
                terminated_target: true,
                errors: Vec::new(),
            })
        );

        // 2. Repeated control event is strictly idempotent.
        assert!(!handle_console_ctrl_event(CLOSE_EVENT));
        assert_eq!(*log.lock().unwrap_or_else(PoisonError::into_inner), expected);

        // 3. Once `tearing_down == true`, tracked native lifecycle mutators reject new work cleanly.
        let mut state = AppState::new();
        // SAFETY: `tearing_down == true` short-circuits before any Win32 or hypercall work.
        let mut cmd_backend = unsafe {
            TrackedNativeCommandBackend::new(
                &mut state.hooks,
                &mut state.arena,
                &mut state.sessions,
                &mut state.lifecycle,
                &mut state.kernel,
            )
        };
        assert_eq!(
            cmd_backend.lifecycle_launch(
                &LaunchSpec::new(r"C:\Apps\TargetApp.exe"),
                LifecyclePolicy::terminate_on_close(),
                500,
            ),
            Err(LifecycleCommandError::terminating())
        );
        assert_eq!(
            cmd_backend.lifecycle_attach(&AttachTarget::Pid(TARGET_PID), 500),
            Err(LifecycleCommandError::terminating())
        );
        assert_eq!(
            cmd_backend.lifecycle_load(&ModuleLoadSpec::new(r"C:\mods\agent.dll")),
            Err(LifecycleCommandError::terminating())
        );

        // 4. Stop-event and region-free error handling: errors are collected, remaining steps still run.
        let err_log = Arc::new(Mutex::new(Vec::<LifecycleCtrlEvent>::new()));
        let mut err_ops = MockEmergencyLifecycleOps::new(Arc::clone(&err_log));
        err_ops.fail_stop_events = vec!["Local\\stop_b".to_string()];
        err_ops.fail_free_regions = vec![R2];
        err_ops.terminate_res = Err("TerminateProcess failed: win32_error=5".to_string());
        let snap = MirroredLifecycle {
            pid: TARGET_PID,
            creation_time: CREATION_TIME,
            launched_by_controller: true,
            terminate_on_close: true,
            stop_timeout_ms: 100,
            terminate_exit_code: 1,
            tainted: false,
            stop_event_names: vec!["Local\\stop_a".to_string(), "Local\\stop_b".to_string()],
            cancel_handle: None,
            session: Some(MirroredSession {
                pid: TARGET_PID,
                creation_time: CREATION_TIME,
                suspended_thread: None,
                regions: vec![R1, R2],
            }),
        };
        let err_report = run_emergency_lifecycle_teardown(&snap, &mut err_ops);
        assert!(err_report.target_alive);
        assert_eq!(err_report.stop_signaled, 1);
        assert!(err_report.session_cleaned);
        assert!(!err_report.terminated_target);
        assert_eq!(err_report.errors.len(), 3);
        assert!(err_report.errors[0].contains("Local\\stop_b"));
        assert!(err_report.errors[1].contains(&format!("0x{R2:016x}")));
        assert!(err_report.errors[2].contains("terminate process"));
        assert_eq!(
            *err_log.lock().unwrap_or_else(PoisonError::into_inner),
            vec![
                LifecycleCtrlEvent::OpenProcess {
                    pid: TARGET_PID,
                    creation_time: CREATION_TIME,
                    need_terminate: true,
                },
                LifecycleCtrlEvent::AliveCheck(true),
                LifecycleCtrlEvent::SignalStopEvent("Local\\stop_b".to_string()),
                LifecycleCtrlEvent::SignalStopEvent("Local\\stop_a".to_string()),
                LifecycleCtrlEvent::WaitProcessExit(100),
                LifecycleCtrlEvent::FreeRegion(R2),
                LifecycleCtrlEvent::FreeRegion(R1),
                LifecycleCtrlEvent::TerminateProcess(1),
            ]
        );

        // 5. Stop grace wait observes graceful exit -> skips remote region frees and terminate.
        let exit_log = Arc::new(Mutex::new(Vec::<LifecycleCtrlEvent>::new()));
        let mut exit_ops = MockEmergencyLifecycleOps::new(Arc::clone(&exit_log));
        exit_ops.wait_res = Ok(true);
        let exit_report = run_emergency_lifecycle_teardown(&snap, &mut exit_ops);
        assert!(exit_report.stop_wait_exited);
        assert!(!exit_report.session_cleaned);
        assert!(!exit_report.terminated_target);
        assert!(exit_report.errors.is_empty());
        assert_eq!(
            *exit_log.lock().unwrap_or_else(PoisonError::into_inner),
            vec![
                LifecycleCtrlEvent::OpenProcess {
                    pid: TARGET_PID,
                    creation_time: CREATION_TIME,
                    need_terminate: true,
                },
                LifecycleCtrlEvent::AliveCheck(true),
                LifecycleCtrlEvent::SignalStopEvent("Local\\stop_b".to_string()),
                LifecycleCtrlEvent::SignalStopEvent("Local\\stop_a".to_string()),
                LifecycleCtrlEvent::WaitProcessExit(100),
            ]
        );

        // 6. Attached target (detach policy) signals stop events & frees regions without terminating.
        let detach_log = Arc::new(Mutex::new(Vec::<LifecycleCtrlEvent>::new()));
        let mut detach_ops = MockEmergencyLifecycleOps::new(Arc::clone(&detach_log));
        let mut detach_snap = snap.clone();
        detach_snap.launched_by_controller = false;
        detach_snap.terminate_on_close = false;
        let detach_report = run_emergency_lifecycle_teardown(&detach_snap, &mut detach_ops);
        assert_eq!(detach_report.stop_signaled, 2);
        assert!(detach_report.session_cleaned);
        assert!(!detach_report.terminated_target);
        assert!(
            !detach_log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .any(|e| matches!(e, LifecycleCtrlEvent::TerminateProcess(_)))
        );

        // 7. Tainted launched lifecycle skips stop events & region frees, still resumes thread and terminates.
        let taint_log = Arc::new(Mutex::new(Vec::<LifecycleCtrlEvent>::new()));
        let mut taint_ops = MockEmergencyLifecycleOps::new(Arc::clone(&taint_log));
        let mut taint_snap = snap.clone();
        taint_snap.tainted = true;
        taint_snap.session.as_mut().unwrap().suspended_thread = Some(MirroredSuspendedThread {
            tid: SUSPENDED_TID,
            saved_context: None,
        });
        let taint_report = run_emergency_lifecycle_teardown(&taint_snap, &mut taint_ops);
        assert_eq!(taint_report.stop_signaled, 0);
        assert!(taint_report.terminated_target);
        assert_eq!(
            *taint_log.lock().unwrap_or_else(PoisonError::into_inner),
            vec![
                LifecycleCtrlEvent::OpenProcess {
                    pid: TARGET_PID,
                    creation_time: CREATION_TIME,
                    need_terminate: true,
                },
                LifecycleCtrlEvent::AliveCheck(true),
                LifecycleCtrlEvent::ResumeThread {
                    tid: SUSPENDED_TID,
                    restored_rip: None,
                },
                LifecycleCtrlEvent::AliveCheck(true),
                LifecycleCtrlEvent::TerminateProcess(1),
            ]
        );

        // 8. Dead process and PID-reuse failure skip stop events, remote frees, and termination.
        let dead_log = Arc::new(Mutex::new(Vec::<LifecycleCtrlEvent>::new()));
        let mut dead_ops = MockEmergencyLifecycleOps::new(Arc::clone(&dead_log));
        dead_ops.alive_checks = [false].into_iter().collect();
        let dead_report = run_emergency_lifecycle_teardown(&snap, &mut dead_ops);
        assert!(!dead_report.target_alive);
        assert_eq!(dead_report.stop_signaled, 0);
        assert!(!dead_report.terminated_target);

        let reuse_log = Arc::new(Mutex::new(Vec::<LifecycleCtrlEvent>::new()));
        let mut reuse_ops = MockEmergencyLifecycleOps::new(Arc::clone(&reuse_log));
        reuse_ops.open_res = Err("process identity mismatch".to_string());
        let reuse_report = run_emergency_lifecycle_teardown(&snap, &mut reuse_ops);
        assert!(!reuse_report.target_alive);
        assert_eq!(reuse_report.errors.len(), 1);
        assert!(reuse_report.errors[0].contains("identity mismatch"));

        // 9. Poisoned `ACTIVE_LIFECYCLE_MIRROR` recovers and executes emergency teardown cleanly.
        let poison_log = Arc::new(Mutex::new(Vec::<LifecycleCtrlEvent>::new()));
        {
            let mut reg = lock_hook_registry();
            reg.clear();
            reg.remove_override = Some(Box::new(|_| true));
        }
        {
            let mut lc = lock_lifecycle_registry();
            lc.clear();
            lc.ops_override = Some(Box::new(MockEmergencyLifecycleOps::new(Arc::clone(
                &poison_log,
            ))));
            lc.record_snapshot(MirroredLifecycle {
                pid: TARGET_PID,
                creation_time: CREATION_TIME,
                launched_by_controller: true,
                terminate_on_close: true,
                stop_timeout_ms: 0,
                terminate_exit_code: 7,
                tainted: false,
                stop_event_names: vec!["Local\\poison_stop".to_string()],
                cancel_handle: None,
                session: None,
            });
        }
        let poison_res = std::thread::spawn(|| {
            let _guard = ACTIVE_LIFECYCLE_MIRROR
                .lock()
                .expect("lock lifecycle mirror before poisoning");
            panic!("intentional lifecycle mirror poison");
        })
        .join();
        assert!(poison_res.is_err());
        assert!(ACTIVE_LIFECYCLE_MIRROR.is_poisoned());

        assert!(!handle_console_ctrl_event(CLOSE_EVENT));
        assert_eq!(
            *poison_log.lock().unwrap_or_else(PoisonError::into_inner),
            vec![
                LifecycleCtrlEvent::OpenProcess {
                    pid: TARGET_PID,
                    creation_time: CREATION_TIME,
                    need_terminate: true,
                },
                LifecycleCtrlEvent::AliveCheck(true),
                LifecycleCtrlEvent::SignalStopEvent("Local\\poison_stop".to_string()),
                LifecycleCtrlEvent::TerminateProcess(7),
            ]
        );
        ACTIVE_LIFECYCLE_MIRROR.clear_poison();
    }

    #[test]
    fn sequential_check_exit_check_rebind_and_unbind_session_lifecycle() {
        use shared::hypercall::{is_valid_key_value, normalize_cr3};

        const RING_MINUS_ONE_KEY: u64 = 0x0000_CAFE_1234_5678;

        /// Stateful synthetic Ring -1 session + read-only volatile UEFI variable model.
        struct StatefulHvModel {
            boot_key: u64,
            bound_cr3: u64,
        }

        impl StatefulHvModel {
            fn new(boot_key: u64) -> Self {
                Self {
                    boot_key,
                    bound_cr3: 0,
                }
            }

            fn bind(&mut self, presented_key: u64, caller_cr3: u64) -> bool {
                let norm = normalize_cr3(caller_cr3);
                if !is_valid_key_value(self.boot_key) || presented_key != self.boot_key || norm == 0
                {
                    return false;
                }
                self.bound_cr3 = norm;
                true
            }

            fn unbind(&mut self, presented_key: u64, caller_cr3: u64) -> bool {
                let norm = normalize_cr3(caller_cr3);
                if !is_valid_key_value(self.boot_key)
                    || presented_key != self.boot_key
                    || norm == 0
                    || self.bound_cr3 != norm
                {
                    return false;
                }
                self.bound_cr3 = 0;
                true
            }

            fn is_authorized(&self, presented_key: u64, caller_cr3: u64) -> bool {
                let norm = normalize_cr3(caller_cr3);
                is_valid_key_value(self.boot_key)
                    && presented_key == self.boot_key
                    && norm != 0
                    && self.bound_cr3 == norm
            }
        }

        struct ProcessSessionBackend<'a> {
            hv: &'a mut StatefulHvModel,
            process_cr3: u64,
            presented_key: u64,
            loaded_key: Option<u64>,
            stdout: Vec<u8>,
            events: Vec<&'static str>,
        }

        impl<'a> ProcessSessionBackend<'a> {
            fn new(hv: &'a mut StatefulHvModel, process_cr3: u64, presented_key: u64) -> Self {
                Self {
                    hv,
                    process_cr3,
                    presented_key,
                    loaded_key: None,
                    stdout: Vec::new(),
                    events: Vec::new(),
                }
            }
        }

        impl MainBackend for ProcessSessionBackend<'_> {
            fn configure_binary_stdio(&mut self) -> bool {
                true
            }
            fn init_boot_key(&mut self) -> Result<u64, String> {
                self.events.push("init_boot_key");
                // Read-only volatile UEFI variable: returns the per-boot key on every run.
                let k = self.presented_key;
                if !is_valid_key_value(k) {
                    return Err(format!("invalid key 0x{k:x}"));
                }
                self.loaded_key = Some(k);
                Ok(k)
            }
            fn bind_session(&mut self) -> bool {
                self.events.push("bind_session");
                let Some(k) = self.loaded_key else {
                    return false;
                };
                self.hv.bind(k, self.process_cr3)
            }
            fn unbind_session(&mut self) -> bool {
                self.events.push("unbind_session");
                let Some(k) = self.loaded_key else {
                    return false;
                };
                self.hv.unbind(k, self.process_cr3)
            }
            fn probe_test(&mut self) -> u64 {
                self.events.push("probe_test");
                let Some(k) = self.loaded_key else {
                    return 0;
                };
                if self.hv.is_authorized(k, self.process_cr3) {
                    EXPECTED_PROBE
                } else {
                    0x20
                }
            }
            fn curr_cr3(&mut self) -> u64 {
                self.events.push("curr_cr3");
                let Some(k) = self.loaded_key else {
                    return 0;
                };
                if self.hv.is_authorized(k, self.process_cr3) {
                    self.process_cr3
                } else {
                    0
                }
            }
            fn init_kernel(&mut self, kernel: &mut KernelState) -> bool {
                self.events.push("init_kernel");
                let cr3 = self.curr_cr3();
                if cr3 == 0 {
                    return false;
                }
                kernel.user_cr3 = cr3;
                kernel.kernel_cr3 = cr3;
                true
            }
            fn run_diagnose(&mut self, _kernel: &mut KernelState) -> i32 {
                0
            }
            fn run_interactive(&mut self, _state: &mut AppState) {}
            fn run_bridge(&mut self, _state: &mut AppState) -> i32 {
                0
            }
            fn write_stdout(&mut self, bytes: &[u8]) {
                self.stdout.extend_from_slice(bytes);
            }
            fn flush_stdout(&mut self) {}
        }

        let mut hv = StatefulHvModel::new(RING_MINUS_ONE_KEY);
        let cr3_proc1 = 0x0000_0001_1111_0001u64;
        let cr3_proc2 = 0x0000_0002_2222_0002u64;
        let cr3_proc3 = 0x0000_0003_3333_0003u64;
        let cr3_proc4 = 0x0000_0004_4444_0004u64;

        // 1. Unbound calls fail before any BindSession.
        assert!(!hv.is_authorized(RING_MINUS_ONE_KEY, cr3_proc1));
        assert!(!hv.unbind(RING_MINUS_ONE_KEY, cr3_proc1));

        // 2. First `--check` (Process 1): binds CR3_1, probes 0x1337, exits 0, unbinds to 0.
        {
            let mut proc1 = ProcessSessionBackend::new(&mut hv, cr3_proc1, RING_MINUS_ONE_KEY);
            assert_eq!(run_main_with(&[b"--check".as_slice()], &mut proc1), 0);
            assert_eq!(
                proc1.events,
                vec![
                    "init_boot_key",
                    "bind_session",
                    "probe_test",
                    "curr_cr3",
                    "unbind_session",
                ]
            );
        }
        assert_eq!(
            hv.bound_cr3, 0,
            "clean exit must unbind BOUND_CR3 back to 0"
        );
        // After unbind, subsequent non-BindSession calls from Process 1 fail.
        assert!(!hv.is_authorized(RING_MINUS_ONE_KEY, cr3_proc1));

        // 3. Second `--check` (Process 2, different CR3): reads the same volatile boot key,
        //    binds CR3_2, probes 0x1337, exits 0, unbinds to 0.
        {
            let mut proc2 = ProcessSessionBackend::new(&mut hv, cr3_proc2, RING_MINUS_ONE_KEY);
            assert_eq!(run_main_with(&[b"--check".as_slice()], &mut proc2), 0);
        }
        assert_eq!(hv.bound_cr3, 0);

        // 4. Simulated abrupt crash of Process 3 (binds CR3_3 and dies without unbinding),
        //    followed by wrong-key attempt (rejected without disturbing CR3_3), then Process 4
        //    presenting the valid key re-binds from CR3_3 -> CR3_4 and runs `--bridge` cleanly.
        assert!(hv.bind(RING_MINUS_ONE_KEY, cr3_proc3));
        assert_eq!(hv.bound_cr3, normalize_cr3(cr3_proc3));

        {
            let mut bad_key_proc =
                ProcessSessionBackend::new(&mut hv, cr3_proc4, RING_MINUS_ONE_KEY ^ 1);
            assert_eq!(run_main_with(&[b"--check".as_slice()], &mut bad_key_proc), 2);
            assert_eq!(bad_key_proc.events, vec!["init_boot_key", "bind_session"]);
        }
        assert_eq!(
            hv.bound_cr3,
            normalize_cr3(cr3_proc3),
            "wrong key must not alter BOUND_CR3"
        );

        {
            let mut proc4 = ProcessSessionBackend::new(&mut hv, cr3_proc4, RING_MINUS_ONE_KEY);
            assert_eq!(run_main_with(&[b"--bridge".as_slice()], &mut proc4), 0);
            assert_eq!(
                proc4.events,
                vec![
                    "init_boot_key",
                    "bind_session",
                    "probe_test",
                    "init_kernel",
                    "curr_cr3",
                    "unbind_session",
                ]
            );
        }
        assert_eq!(hv.bound_cr3, 0);

        // 5. Best-effort unbind failure on exit never overrides a clean exit code 0.
        let mut backend = MockMainBackend::new();
        backend.unbind_session_ok = false;
        assert_eq!(run_main_with(&[b"--check".as_slice()], &mut backend), 0);
        assert_eq!(backend.events.last().copied(), Some("unbind_session"));
    }
}
