//! `hyper-v-rs` usermode CLI kernel debugger entry point and owned `AppState`.
//!
//! Reference source: `reference-hyper-reV/usermode/src/main.cpp`.
//!
//! Enforces `docs/PORTING.md` §5 #2, #16, and #71 (`docs/LIFETIMES.tsv`):
//! - Zero global `static` owners with `Drop`; all hook, arena, and kernel state lives in an
//!   owned [`AppState`] on the entry-point stack frame.
//! - Field declaration order (`hooks` -> `arena` -> `kernel`) ensures deterministic top-to-bottom
//!   `Drop` removes every active SLAT shadow hook strictly before tearing down the `ntoskrnl`
//!   `Pad` arena on both normal exit and panic unwind.
//! - All six [`StartupMode`] dispatch paths preserve reference outputs, exit codes
//!   (`0, 1, 2, 3, 4, 64`), binary stdio configuration, ready-banner flush, and lazy arena
//!   initialization in bridge mode.

use core::fmt;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use shared::log::LogEntry;
use usermode::cmd::{self, CommandBackend};
use usermode::hook::{HookArena, HookManager, Shadow};
use usermode::script;
use usermode::startup::{self, StartupMode};
use usermode::sys;
use usermode::sys::kernel::KernelState;
use usermode::hypercall;
#[cfg(windows)]
use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    SetConsoleCtrlHandler,
};
#[cfg(windows)]
use windows_sys::core::BOOL;

const EXPECTED_PROBE: u64 = 0x1337;
const BRIDGE_READY_BANNER: &[u8] = b"@hyperrev:ready:1\n";

/// Owned top-level usermode state replacing all reference C++ file-static globals
/// (`docs/PORTING.md` §5 #2, #16, and #71; `docs/LIFETIMES.tsv`).
///
/// Field declaration order is load-bearing because Rust drops struct fields top-to-bottom:
/// 1. `hooks` drops first, removing all active target and overflow SLAT shadow hooks before
///    freeing their backing pages.
/// 2. `arena` drops second, removing the `ntoskrnl` `Pad` shadow hook and freeing its backing
///    page only after no active hook jumps into it.
/// 3. `kernel` drops last (plain metadata cache).
#[derive(Debug, Default)]
pub struct AppState<H = HookManager, A = HookArena, K = KernelState> {
    pub hooks: H,
    pub arena: A,
    pub kernel: K,
}

impl AppState {
    /// Creates an empty owned [`AppState`] with no installed hooks, an uninitialized stub
    /// arena, and an empty kernel metadata cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            hooks: HookManager::new(),
            arena: HookArena::new(),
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

    /// Executes the Ring -1 attachment presence probe (`HcType::Test`).
    fn probe_test(&mut self) -> u64;

    /// Queries the current guest CR3 (`HcType::CurrCr3`).
    fn curr_cr3(&mut self) -> u64;

    /// Initializes `kernel` (CR3 query and kernel module metadata cache).
    fn init_kernel(&mut self, kernel: &mut KernelState) -> bool;

    /// Initializes the interactive subsystem (`sys::init`: kernel first, then hook arena).
    fn init_sys(&mut self, arena: &mut HookArena, kernel: &mut KernelState) -> bool;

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
///      returns; the OS reclaims the locked shadow virtual pages once SLAT hooks are disarmed.
///   2. Windows imposes a bounded timeout (~5s) on `CTRL_CLOSE_EVENT` / `CTRL_LOGOFF_EVENT` /
///      `CTRL_SHUTDOWN_EVENT` and never invokes console handlers on `TerminateProcess`.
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
    /// order, draining entries before invoking `hook_remove` so repeated events never issue
    /// duplicate removals.
    fn emergency_teardown(&mut self) -> usize {
        self.tearing_down = true;
        let hooks = core::mem::take(&mut self.hooks);
        let arena_gpa = self.arena_gpa.take();

        let mut removed = 0usize;
        for hook in hooks {
            if hook.target_gpa != 0 {
                self.invoke_hook_remove(hook.target_gpa);
                removed += 1;
            }
            if let Some(overflow_gpa) = hook.overflow_gpa {
                if overflow_gpa != 0 {
                    self.invoke_hook_remove(overflow_gpa);
                    removed += 1;
                }
            }
        }
        if let Some(pad_gpa) = arena_gpa {
            if pad_gpa != 0 {
                self.invoke_hook_remove(pad_gpa);
                removed += 1;
            }
        }
        removed
    }
}

static CTRL_EXIT_REQUESTED: AtomicBool = AtomicBool::new(false);
static ACTIVE_SLAT_HOOKS: Mutex<ActiveHookRegistry> = Mutex::new(ActiveHookRegistry::new());

fn lock_hook_registry() -> MutexGuard<'static, ActiveHookRegistry> {
    ACTIVE_SLAT_HOOKS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn is_hook_registry_tearing_down() -> bool {
    lock_hook_registry().tearing_down
}

/// Handles a console control event by disarming all registered SLAT shadow hooks in
/// `hooks` -> `arena` order and returning `false` (`FALSE`) so Windows proceeds with
/// default termination only after every hook has been removed.
fn handle_console_ctrl_event(ctrl_type: u32) -> bool {
    if !is_termination_ctrl_event(ctrl_type) {
        return false;
    }
    CTRL_EXIT_REQUESTED.store(true, Ordering::Release);
    let mut reg = lock_hook_registry();
    let _ = reg.emergency_teardown();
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

    arena.init_with(kernel, read_mem, |curr_cr3, page_va, off, patch| {
        if is_hook_registry_tearing_down() {
            return None;
        }

        let (shadow, pad_gpa) = create_shadow(curr_cr3, page_va, off, patch)?;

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
        |curr_cr3, page_va, off, patch| {
            // SAFETY: Forwarded from caller's hypervisor/SLAT contract.
            let shadow = unsafe { Shadow::create(curr_cr3, page_va, off, patch) }?;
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
/// `create_shadow`, `arena.alloc`, or any `log_err!` / stdout I/O.
#[allow(clippy::too_many_arguments)]
fn hook_install_tracked_with<ReadMem, CreateShadow>(
    hooks: &mut HookManager,
    arena: &mut HookArena,
    target_va: usize,
    pre: &[u8],
    post: &[u8],
    monitor: bool,
    read_mem: ReadMem,
    mut create_shadow: CreateShadow,
) -> bool
where
    ReadMem: FnMut(u64, &mut [u8]) -> bool,
    CreateShadow: FnMut(u64, usize, &[u8]) -> Option<(Shadow, u64)>,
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
        |page_va, off, patch| session.create_and_track(|| create_shadow(page_va, off, patch)),
    );
    if ok {
        session.commit();
    }
    ok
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
/// [`ACTIVE_SLAT_HOOKS`] under lock so [`console_ctrl_handler`] can disarm them cleanly on
/// Ctrl+C / console close without aliasing stack-owned [`AppState`].
#[cfg_attr(all(test, miri), allow(dead_code))]
struct TrackedNativeCommandBackend<'a> {
    hooks: &'a mut HookManager,
    arena: &'a mut HookArena,
    kernel: &'a mut KernelState,
}

#[cfg_attr(all(test, miri), allow(dead_code))]
impl<'a> TrackedNativeCommandBackend<'a> {
    /// # Safety
    /// Caller must ensure the compatible `hyperv-attachment` hypervisor is active and that
    /// `hooks`, `arena`, and `kernel` satisfy all hypercall, memory-residency, aliasing, and
    /// lifetime contracts for commands dispatched through this backend.
    unsafe fn new(
        hooks: &'a mut HookManager,
        arena: &'a mut HookArena,
        kernel: &'a mut KernelState,
    ) -> Self {
        Self {
            hooks,
            arena,
            kernel,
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
        // SAFETY: Forwarded from `TrackedNativeCommandBackend::new` caller contract.
        unsafe { hypercall::phys_copy(src_phys, dest_phys, size) }
    }

    fn virt_copy(
        &mut self,
        src_cr3: u64,
        src_va: u64,
        dest_cr3: u64,
        dest_va: u64,
        size: u64,
    ) -> bool {
        // SAFETY: Forwarded from `TrackedNativeCommandBackend::new` caller contract.
        unsafe { hypercall::virt_copy(src_cr3, src_va, dest_cr3, dest_va, size) }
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
        let count = u16::try_from(out.len()).unwrap_or(u16::MAX);
        let ptr = out.as_mut_ptr();
        // SAFETY: `out` is a live, 8-byte-aligned, zero-initialized slice of `LogEntry`
        // with `usize::from(count) <= out.len()`, and caller upholds the hypervisor contract.
        unsafe { hypercall::flush_logs(ptr, count) }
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
        let curr_cr3 = self.kernel.curr_cr3;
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
            |page_va, off, patch| {
                // SAFETY: Forwarded from `TrackedNativeCommandBackend::new` caller contract.
                let shadow = unsafe { Shadow::create(curr_cr3, page_va, off, patch) }?;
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

    fn init_sys(&mut self, arena: &mut HookArena, kernel: &mut KernelState) -> bool {
        // SAFETY: Forwarded from `NativeMainBackend::new` caller contract.
        unsafe {
            sys::init(kernel, |k| {
                // SAFETY: Forwarded from `NativeMainBackend::new` caller contract;
                // `k` was initialized by `KernelState::init` inside `sys::init`.
                init_arena_tracked(arena, k)
            })
        }
    }

    fn run_diagnose(&mut self, kernel: &mut KernelState) -> i32 {
        // SAFETY: Forwarded from `NativeMainBackend::new` caller contract.
        unsafe { sys::diagnose::run(kernel) }
    }

    fn run_interactive(&mut self, state: &mut AppState) {
        // SAFETY: Forwarded from `NativeMainBackend::new` caller contract.
        let mut cmd_backend = unsafe {
            TrackedNativeCommandBackend::new(&mut state.hooks, &mut state.arena, &mut state.kernel)
        };
        let stdin = io::stdin();
        let mut input = stdin.lock();
        cmd::run_with(&mut input, &mut cmd_backend);
    }

    fn run_bridge(&mut self, state: &mut AppState) -> i32 {
        // SAFETY: Forwarded from `NativeMainBackend::new` caller contract.
        let mut cmd_backend = unsafe {
            TrackedNativeCommandBackend::new(&mut state.hooks, &mut state.arena, &mut state.kernel)
        };
        let stdin = io::stdin();
        let mut input = stdin.lock();
        cmd::run_bridge_with(&mut input, &mut cmd_backend)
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

/// Dispatches all six [`StartupMode`] paths over caller-supplied CLI arguments (excluding
/// `argv[0]`) using an owned stack [`AppState`] and an injectable [`MainBackend`].
///
/// `AppState` lives on this function's stack frame so `hooks` drops strictly before `arena`
/// (and `kernel` drops last) on both normal return and panic unwind.
pub fn run_main_with<B: MainBackend + ?Sized>(args: &[&[u8]], backend: &mut B) -> i32 {
    let mut state: AppState = AppState::new();

    match startup::select_mode(args) {
        StartupMode::Bridge => {
            if !backend.configure_binary_stdio() {
                emit_log_line(
                    backend,
                    format_args!("bridge startup: failed to configure binary stdio"),
                );
                return 1;
            }

            let response = backend.probe_test();
            if response != EXPECTED_PROBE {
                emit_log_line(
                    backend,
                    format_args!(
                        "bridge startup: hyper-reV probe returned 0x{response:x} (expected 0x1337)"
                    ),
                );
                return 2;
            }

            // Bridge startup intentionally leaves the hook arena untouched until an `akh` request.
            if !backend.init_kernel(&mut state.kernel) {
                emit_log_line(
                    backend,
                    format_args!("bridge startup: kernel initialization failed"),
                );
                return 4;
            }

            backend.write_stdout(BRIDGE_READY_BANNER);
            backend.flush_stdout();
            backend.run_bridge(&mut state)
        }
        StartupMode::Diagnose => backend.run_diagnose(&mut state.kernel),
        StartupMode::Check => {
            let response = backend.probe_test();
            emit_log_line(
                backend,
                format_args!("hyper-reV probe: 0x{response:x} (expected 0x1337)"),
            );
            if response != EXPECTED_PROBE {
                emit_log_line(
                    backend,
                    format_args!("hyper-reV attachment did not respond to the presence probe"),
                );
                return 2;
            }

            let cr3 = backend.curr_cr3();
            emit_log_line(backend, format_args!("guest CR3: 0x{cr3:x}"));
            if cr3 == 0 {
                emit_log_line(
                    backend,
                    format_args!(
                        "hyper-reV presence probe passed, but the CR3 query returned zero"
                    ),
                );
                return 3;
            }

            emit_log_line(
                backend,
                format_args!("hyper-reV attachment is loaded and responding"),
            );
            0
        }
        StartupMode::Modules => {
            if !backend.init_kernel(&mut state.kernel) {
                return 4;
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
            if !backend.init_sys(&mut state.arena, &mut state.kernel) {
                emit_log_line(backend, format_args!("sys::init failed"));
                return 1;
            }

            backend.run_interactive(&mut state);
            0
        }
    }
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
    // (`hooks` -> `arena` -> `kernel`) before `run_native()` returned.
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
    use usermode::cmd::{self, CommandBackend};
    use usermode::hook::{HookArena, HookManager, Shadow};
    use usermode::startup::{self, StartupMode};
    use usermode::sys::kernel::{KernelModule, KernelState};

    use super::{
        ACTIVE_SLAT_HOOKS, AppState, BRIDGE_READY_BANNER, CTRL_EXIT_REQUESTED, ConsoleCtrlGuard,
        EXPECTED_PROBE, MainBackend, TrackedHookInstallSession, TrackedNativeCommandBackend,
        handle_console_ctrl_event, hook_install_tracked_with, hook_remove_tracked,
        init_arena_tracked, init_arena_tracked_with, lock_hook_registry, os_args_to_slices,
        register_native_console_ctrl_handler, run_main_with,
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
        probe_response: u64,
        cr3_value: u64,
        kernel_init_ok: bool,
        arena_init_ok: bool,
        diagnose_code: i32,
        bridge_code: i32,
        panic_on_interactive: bool,
        seed_modules: Vec<(Vec<u8>, KernelModule)>,
        events: Vec<&'static str>,
        stdout: Vec<u8>,
        flushed: bool,
        stdout_at_bridge: Option<Vec<u8>>,
        flushed_before_bridge: bool,
        arena_initialized_at_bridge: Option<bool>,
        hooks_empty_at_bridge: Option<bool>,
        diagnose_cr3_before: Option<u64>,
    }

    impl MockMainBackend {
        fn new() -> Self {
            Self {
                binary_stdio_ok: true,
                probe_response: EXPECTED_PROBE,
                cr3_value: 0x0000_0001_ABCD_E000,
                kernel_init_ok: true,
                arena_init_ok: true,
                diagnose_code: 0,
                bridge_code: 0,
                panic_on_interactive: false,
                seed_modules: Vec::new(),
                events: Vec::new(),
                stdout: Vec::new(),
                flushed: false,
                stdout_at_bridge: None,
                flushed_before_bridge: false,
                arena_initialized_at_bridge: None,
                hooks_empty_at_bridge: None,
                diagnose_cr3_before: None,
            }
        }
    }

    impl MainBackend for MockMainBackend {
        fn configure_binary_stdio(&mut self) -> bool {
            self.events.push("configure_binary_stdio");
            self.binary_stdio_ok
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
            kernel.curr_cr3 = self.cr3_value;
            kernel.modules_list.clear();
            for (name, module) in &self.seed_modules {
                kernel.modules_list.insert(name.clone(), module.clone());
            }
            true
        }

        fn init_sys(&mut self, arena: &mut HookArena, kernel: &mut KernelState) -> bool {
            self.events.push("init_sys");
            self.events.push("init_kernel");
            if !self.kernel_init_ok {
                return false;
            }
            kernel.curr_cr3 = self.cr3_value;
            kernel.modules_list.clear();
            for (name, module) in &self.seed_modules {
                kernel.modules_list.insert(name.clone(), module.clone());
            }

            let _ = &arena;
            self.events.push("init_arena");
            if !self.arena_init_ok {
                // Mirror `sys::init_with`'s non-fatal disabled-hook diagnostic into the mock's
                // captured stdout buffer instead of leaking to process stdout.
                self.stdout
                    .extend_from_slice(b"sys::init: hook subsystem disabled\n");
            }
            true
        }

        fn run_diagnose(&mut self, kernel: &mut KernelState) -> i32 {
            self.events.push("run_diagnose");
            self.diagnose_cr3_before = Some(kernel.curr_cr3);
            kernel.curr_cr3 = self.cr3_value;
            self.diagnose_code
        }

        fn run_interactive(&mut self, _state: &mut AppState) {
            self.events.push("run_interactive");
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
                b"bridge startup: hyper-reV probe returned 0x0 (expected 0x1337)\n".as_slice(),
            ),
            (
                0xDEAD_BEEFu64,
                b"bridge startup: hyper-reV probe returned 0xdeadbeef (expected 0x1337)\n"
                    .as_slice(),
            ),
        ] {
            let mut backend = MockMainBackend::new();
            backend.probe_response = probe;
            assert_eq!(run_main_with(&[b"--bridge".as_slice()], &mut backend), 2);
            assert_eq!(backend.stdout, expected_line);
            assert_eq!(
                backend.events,
                vec!["configure_binary_stdio", "probe_test", "write_stdout"]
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
                "probe_test",
                "init_kernel",
                "write_stdout",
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
            assert_eq!(
                backend.events,
                vec![
                    "configure_binary_stdio",
                    "probe_test",
                    "init_kernel",
                    "write_stdout",
                    "flush_stdout",
                    "run_bridge",
                ]
            );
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
            assert_eq!(backend.events, vec!["run_diagnose"]);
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
            b"hyper-reV probe: 0x42 (expected 0x1337)\nhyper-reV attachment did not respond to the presence probe\n"
        );
        assert_eq!(
            backend.events,
            vec!["probe_test", "write_stdout", "write_stdout"]
        );

        // 2. Presence probe passes, CR3 == 0 -> exit 3.
        let mut backend = MockMainBackend::new();
        backend.probe_response = EXPECTED_PROBE;
        backend.cr3_value = 0;
        assert_eq!(run_main_with(&[b"--check".as_slice()], &mut backend), 3);
        assert_eq!(
            backend.stdout,
            b"hyper-reV probe: 0x1337 (expected 0x1337)\nguest CR3: 0x0\nhyper-reV presence probe passed, but the CR3 query returned zero\n"
        );
        assert_eq!(
            backend.events,
            vec![
                "probe_test",
                "write_stdout",
                "curr_cr3",
                "write_stdout",
                "write_stdout",
            ]
        );

        // 3. Presence probe passes, nonzero CR3 -> exit 0, exact lowercase hex.
        let mut backend = MockMainBackend::new();
        backend.probe_response = EXPECTED_PROBE;
        backend.cr3_value = 0x0000_0001_ABCD_E000;
        assert_eq!(run_main_with(&[b"--check".as_slice()], &mut backend), 0);
        assert_eq!(
            backend.stdout,
            b"hyper-reV probe: 0x1337 (expected 0x1337)\nguest CR3: 0x1abcde000\nhyper-reV attachment is loaded and responding\n"
        );
        assert_eq!(
            backend.events,
            vec![
                "probe_test",
                "write_stdout",
                "curr_cr3",
                "write_stdout",
                "write_stdout",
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
        assert_eq!(backend.events, vec!["init_kernel"]);

        // 2. Kernel init succeeds with empty module map -> exit 0, count 0 only.
        let mut backend = MockMainBackend::new();
        assert_eq!(run_main_with(&[b"--modules".as_slice()], &mut backend), 0);
        assert_eq!(backend.stdout, b"kernel-module count: 0\n");
        assert_eq!(backend.events, vec!["init_kernel", "write_stdout"]);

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
            vec!["init_kernel", "write_stdout", "write_stdout"]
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
    fn interactive_mode_sys_init_failure_degraded_hooks_and_success() {
        // 1. Kernel init failure inside `sys::init` -> exit 1, exact error, no arena/REPL.
        let mut backend = MockMainBackend::new();
        backend.kernel_init_ok = false;
        assert_eq!(run_main_with(&[], &mut backend), 1);
        assert_eq!(backend.stdout, b"sys::init failed\n");
        assert_eq!(
            backend.events,
            vec!["init_sys", "init_kernel", "write_stdout"]
        );

        // 2. Kernel init succeeds, hook arena init fails -> non-fatal in `sys::init`,
        //    emits captured disabled diagnostic, REPL still runs, exit 0.
        let mut backend = MockMainBackend::new();
        backend.kernel_init_ok = true;
        backend.arena_init_ok = false;
        assert_eq!(run_main_with(&[], &mut backend), 0);
        assert_eq!(backend.stdout, b"sys::init: hook subsystem disabled\n");
        assert_eq!(
            backend.events,
            vec!["init_sys", "init_kernel", "init_arena", "run_interactive"]
        );

        // 3. Kernel and hook arena both initialize -> REPL runs, exit 0.
        let mut backend = MockMainBackend::new();
        assert_eq!(run_main_with(&[], &mut backend), 0);
        assert!(backend.stdout.is_empty());
        assert_eq!(
            backend.events,
            vec!["init_sys", "init_kernel", "init_arena", "run_interactive"]
        );
    }

    #[test]
    fn app_state_drops_hooks_before_arena_before_kernel_on_normal_exit() {
        let events = RefCell::new(Vec::<&'static str>::new());
        let events_ref = &events;
        let outer = DropProbe::new("outer", events_ref);

        {
            let state = AppState {
                hooks: DropProbe::new("hooks", events_ref),
                arena: DropProbe::new("arena", events_ref),
                kernel: DropProbe::new("kernel", events_ref),
            };
            assert!(events.borrow().is_empty());
            drop(state);
        }

        // `AppState` fields drop strictly top-to-bottom (`hooks` -> `arena` -> `kernel`)
        // before the enclosing outer guard drops.
        assert_eq!(*events.borrow(), vec!["hooks", "arena", "kernel"]);
        drop(outer);
        assert_eq!(*events.borrow(), vec!["hooks", "arena", "kernel", "outer"]);

        // Concrete `AppState` field types and zero-side-effect empty construction/drop.
        let concrete: AppState<HookManager, HookArena, KernelState> = AppState::new();
        assert!(concrete.hooks.is_empty());
        assert!(!concrete.arena.is_initialized());
        assert_eq!(concrete.kernel.curr_cr3, 0);
        assert!(concrete.kernel.modules_list.is_empty());
        drop(concrete);
    }

    #[test]
    fn app_state_drops_hooks_before_arena_before_kernel_on_panic_unwind() {
        let events = RefCell::new(Vec::<&'static str>::new());
        let events_ref = &events;
        let outer = DropProbe::new("outer", events_ref);

        let state = AppState {
            hooks: DropProbe::new("hooks", events_ref),
            arena: DropProbe::new("arena", events_ref),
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
            vec!["before_panic", "hooks", "arena", "kernel"]
        );

        drop(outer);
        assert_eq!(
            *events.borrow(),
            vec!["before_panic", "hooks", "arena", "kernel", "outer"]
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
            vec!["init_sys", "init_kernel", "init_arena", "run_interactive"]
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
            let mut reg = lock_hook_registry();
            reg.remove_override = None;
            reg.clear();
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
            kernel.curr_cr3 = TEST_CR3;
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
            |_va, _off, _patch| panic!("create_shadow must not run while tearing_down"),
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
            |_va, _off, _patch| panic!("create_shadow must not run when read_mem fails"),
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
                        |_va, _off, _patch| None,
                    ),
                    BlockedStdoutCase::HookRemoveTracked => {
                        // SAFETY: `UNHOOKED_VA` fails at `records.remove` -> `log_err!`.
                        let mut cmd_backend = unsafe {
                            TrackedNativeCommandBackend::new(
                                &mut state.hooks,
                                &mut state.arena,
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
        let exec = SectionCharacteristics::MEM_EXECUTE | SectionCharacteristics::MEM_READ;
        buf[sec + 0x24..sec + 0x28].copy_from_slice(&exec.to_le_bytes());
        buf
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum RealAppDropEvent {
        BeforePanic,
        HooksStart { len: usize },
        HooksEnd,
        ArenaStart { base_va: usize, capacity: usize },
        ArenaEnd,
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
                        cr3: kernel.curr_cr3,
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
        assert!(core::mem::needs_drop::<KernelState>());
        assert!(core::mem::needs_drop::<AppState>());

        let pe_probe = build_ntos_pad_pe_probe(PAD_RVA, PAD_VSIZE);

        let build_populated_parts = || {
            let mut kernel = KernelState::new();
            kernel.curr_cr3 = TEST_CR3;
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
            // `pad_len`, and its free-hole `Vec`; active-`Shadow` `hook_remove` -> `VirtualFree`
            // ordering across `HookManager`/`HookArena` is additionally covered by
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
            (hooks, arena, kernel)
        };

        // 1. Real `AppState` struct field-order witness using real `HookManager`, populated
        //    `HookArena`, and populated `KernelState` on BOTH normal exit and panic unwind.
        for unwind_via_panic in [false, true] {
            let events = RefCell::new(Vec::<RealAppDropEvent>::new());
            let events_ref = &events;
            let outer = RealOuterGuard(events_ref);
            let (hooks, arena, kernel) = build_populated_parts();

            let state = AppState {
                hooks: ObservedHooks {
                    inner: Some(hooks),
                    events: events_ref,
                },
                arena: ObservedArena {
                    inner: Some(arena),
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

        // 2. Direct concrete default `AppState<HookManager, HookArena, KernelState>` populated
        //    drop on both normal exit and panic unwind.
        for unwind_via_panic in [false, true] {
            let (hooks, arena, kernel) = build_populated_parts();
            let state: AppState = AppState {
                hooks,
                arena,
                kernel,
            };
            assert_eq!(state.arena.base_va(), EXPECTED_PAD_VA);
            assert_eq!(state.arena.capacity(), PAD_VSIZE as usize);
            assert_eq!(state.kernel.curr_cr3, TEST_CR3);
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
}
