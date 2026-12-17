//! Usermode CLI/REPL command processor and framed bridge controller.
//!
//! Reference source: `reference-hyper-reV/usermode/src/cmd/cmd.{hpp,cpp}`
//! (signed specification in `docs/PORTING.md` §3.7, §5 #13, #14, #46, #50, #53, #55, and #68).

pub mod alias;
pub mod bridge_output;
pub mod bridge_protocol;
pub mod display;
pub mod lifecycle;
pub mod session;

use std::any::Any;
use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};

use shared::log::{LogEntry, RING_CAPACITY};

use crate::arch::PAGE_SIZE;
use crate::hook::HookManager;
use crate::hook::arena::HookArena;
use crate::nt::launch::LaunchSpec;
use crate::nt::process::{InspectedProcess, ProcessModule};
use crate::sys::kernel::KernelState;
use crate::sys::lifecycle::{
    AttachDryRunPlan, AttachTarget, CancelTrigger, LaunchDryRunPlan, LifecycleController,
    LifecycleErrorMeta, LifecycleEvent, LifecyclePhase, LifecyclePolicy, LifecycleSnapshot,
    LifecycleTeardownReport, LoadDryRunPlan, LoadedModuleReady, ModuleLoadSpec,
    SharedLifecycleCancel, format_sha256_hex,
};
use crate::sys::session::{
    InvokeMode, LoadedModuleRecord, MapImageOptions, MappedModuleInfo, RegionSnapshot,
    SessionError, SessionManager, SessionStatus, TargetSession, TeardownReport, UnmapImageOptions,
    UnmapTarget,
};

use self::lifecycle::{
    LifecycleCommandError, extract_win32_error, format_attach_dry_run_plan,
    format_inspected_process, format_launch_dry_run_plan, format_lifecycle_event,
    format_lifecycle_phase, format_load_dry_run_plan, format_wait_outcome, parse_lcattach,
    parse_lclaunch, parse_lcload, parse_lcprocs,
};
use self::session::{
    MAX_CLI_MEM_OP_SIZE, SessionListKind, SessionOpenTarget, SessionUnmapTarget,
    SessionWriteSource, format_hex_compact, format_hex_dump, format_page_protect,
    parse_module_invoke, parse_salloc, parse_sexp, parse_slist, parse_smap, parse_smod,
    parse_sopen, parse_sprot, parse_sread, parse_sunmap, parse_swrite,
};

#[repr(C, align(8))]
struct AlignedU64(u64);

const _: () = {
    assert!(core::mem::size_of::<usize>() == 8);
    assert!(core::mem::size_of::<AlignedU64>() == 8);
    assert!(core::mem::align_of::<AlignedU64>() == 8);
    assert!(RING_CAPACITY <= u16::MAX as usize);
};

/// Injectable execution and I/O backend for [`process_with`], [`run_with`],
/// and [`run_bridge_with`].
pub trait CommandBackend {
    fn curr_cr3(&mut self) -> u64;
    fn translate_va(&mut self, cr3: u64, va: u64) -> u64;
    fn phys_copy(&mut self, src_phys: u64, dest_phys: u64, size: u64) -> bool;
    fn virt_copy(
        &mut self,
        src_cr3: u64,
        src_va: u64,
        dest_cr3: u64,
        dest_va: u64,
        size: u64,
    ) -> bool;
    fn hide_page(&mut self, target_gpa: u64) -> bool;
    fn rem_heap_size(&mut self) -> usize;
    fn flush_logs(&mut self, out: &mut [LogEntry]) -> usize;
    fn parse_modules(&mut self);
    fn kernel_state(&self) -> &KernelState;
    fn ensure_hooks_init(&mut self) -> bool;
    fn hook_install(&mut self, target_va: usize, pre: &[u8], post: &[u8], monitor: bool) -> bool;
    fn hook_remove(&mut self, target_va: usize) -> bool;
    fn dump_to_disk(&mut self, path: &Path, mod_va: u64) -> bool;
    fn script_compile(&mut self, src: &str, aliases: &alias::AliasMap) -> Vec<u8>;
    fn script_compile_file(&mut self, path: &Path, aliases: &alias::AliasMap) -> Vec<u8>;
    fn resolve_process_name(&mut self, name: &str) -> Result<u32, String>;
    fn session_open(&mut self, pid: u32) -> Result<SessionStatus, String>;
    fn session_close(&mut self) -> TeardownReport;
    fn session_status(&self) -> Option<SessionStatus>;
    fn session_modules(&self) -> Result<Vec<ProcessModule>, String>;
    fn session_refresh_modules(&mut self) -> Result<Vec<ProcessModule>, String>;
    fn session_resolve_module(&self, name: &str) -> Result<ProcessModule, String>;
    fn session_resolve_export(&self, module: &str, symbol: &str) -> Result<u64, String>;
    fn session_read_memory(&self, addr: u64, out: &mut [u8]) -> Result<(), String>;
    fn session_write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), String>;
    fn session_alloc_region(
        &mut self,
        preferred_base: u64,
        size: usize,
        protect: u32,
    ) -> Result<u64, String>;
    fn session_protect_region(
        &mut self,
        base: u64,
        offset: usize,
        len: Option<usize>,
        new_protect: u32,
    ) -> Result<u32, String>;
    fn session_free_region(&mut self, base: u64) -> Result<(), String>;
    fn session_regions(&self) -> Result<Vec<RegionSnapshot>, String>;
    fn session_load_module(
        &mut self,
        path: &str,
        mode: InvokeMode,
        timeout_ms: u32,
    ) -> Result<LoadedModuleRecord, String>;
    fn session_unload_module(
        &mut self,
        name: &str,
        mode: InvokeMode,
        timeout_ms: u32,
    ) -> Result<LoadedModuleRecord, String>;
    fn session_loaded_modules(&self) -> Result<Vec<LoadedModuleRecord>, String>;
    fn session_map_image(
        &mut self,
        path: &str,
        pe_bytes: &[u8],
        opts: MapImageOptions,
    ) -> Result<MappedModuleInfo, String>;
    fn session_unmap_image(
        &mut self,
        target: UnmapTarget<'_>,
        opts: UnmapImageOptions,
    ) -> Result<MappedModuleInfo, String>;
    fn session_mapped_modules(&self) -> Result<Vec<MappedModuleInfo>, String>;
    fn lifecycle_launch(
        &mut self,
        spec: &LaunchSpec,
        policy: LifecyclePolicy,
        attach_timeout_ms: u32,
    ) -> Result<LifecycleSnapshot, LifecycleCommandError>;
    fn lifecycle_attach(
        &mut self,
        target: &AttachTarget,
        attach_timeout_ms: u32,
    ) -> Result<LifecycleSnapshot, LifecycleCommandError>;
    fn lifecycle_load(
        &mut self,
        spec: &ModuleLoadSpec,
    ) -> Result<LoadedModuleReady, LifecycleCommandError>;
    fn lifecycle_dry_run_launch(
        &self,
        spec: &LaunchSpec,
        policy: LifecyclePolicy,
        attach_timeout_ms: u32,
    ) -> Result<LaunchDryRunPlan, LifecycleCommandError>;
    fn lifecycle_dry_run_attach(
        &self,
        target: &AttachTarget,
        attach_timeout_ms: u32,
    ) -> Result<AttachDryRunPlan, LifecycleCommandError>;
    fn lifecycle_dry_run_load(
        &self,
        spec: &ModuleLoadSpec,
    ) -> Result<LoadDryRunPlan, LifecycleCommandError>;
    fn lifecycle_procs(
        &self,
        filter: Option<&str>,
        include_all: bool,
    ) -> Result<Vec<InspectedProcess>, LifecycleCommandError>;
    fn lifecycle_snapshot(&self) -> LifecycleSnapshot;
    fn lifecycle_poll_events(&mut self) -> Vec<LifecycleEvent>;
    fn lifecycle_teardown(&mut self) -> LifecycleTeardownReport;
    fn lifecycle_cancel(&mut self) -> Result<(), LifecycleCommandError>;
    /// Optional thread-safe cancel coordinator allowing `--bridge`'s stdin reader thread to
    /// signal `lccancel` immediately while a blocking lifecycle command executes.
    fn lifecycle_shared_cancel(&self) -> Option<SharedLifecycleCancel> {
        None
    }
    fn read_file_bytes(&mut self, path: &Path) -> Result<Vec<u8>, String>;
    fn write_file_bytes(&mut self, path: &Path, data: &[u8]) -> Result<(), String>;
    fn write_stdout(&mut self, bytes: &[u8]);
    fn flush_stdout(&mut self);
    fn flush_all_streams(&mut self);
}

struct NativeBackend<'a> {
    hooks: &'a mut HookManager,
    arena: &'a mut HookArena,
    sessions: &'a mut SessionManager,
    lifecycle: &'a mut LifecycleController,
    kernel: &'a mut KernelState,
}

impl<'a> NativeBackend<'a> {
    /// # Safety
    /// Caller must ensure the compatible `hyperv-attachment` hypervisor is active
    /// and that `hooks`, `arena`, `sessions`, `lifecycle`, and `kernel` satisfy all hypercall,
    /// memory-residency, aliasing, and lifetime contracts for commands dispatched
    /// through this backend.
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

impl CommandBackend for NativeBackend<'_> {
    fn curr_cr3(&mut self) -> u64 {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract.
        unsafe { crate::hypercall::curr_cr3() }
    }

    fn translate_va(&mut self, cr3: u64, va: u64) -> u64 {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract.
        unsafe { crate::hypercall::translate_va(cr3, va) }
    }

    fn phys_copy(&mut self, src_phys: u64, dest_phys: u64, size: u64) -> bool {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract; routes strictly
        // through guarded `HcType::MemRead` + `HcType::MemWrite` (`MEM_OP_FLAG_PHYSICAL`).
        unsafe { crate::hypercall::mem_copy_phys(src_phys, dest_phys, size) }
    }

    fn virt_copy(
        &mut self,
        src_cr3: u64,
        src_va: u64,
        dest_cr3: u64,
        dest_va: u64,
        size: u64,
    ) -> bool {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract; routes strictly
        // through guarded `HcType::MemRead` + `HcType::MemWrite`.
        unsafe { crate::hypercall::mem_copy_virt(src_cr3, src_va, dest_cr3, dest_va, size) }
    }

    fn hide_page(&mut self, target_gpa: u64) -> bool {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract.
        unsafe { crate::hypercall::hide_page(target_gpa) }
    }

    fn rem_heap_size(&mut self) -> usize {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract.
        unsafe { crate::hypercall::rem_heap_size() }
    }

    fn flush_logs(&mut self, out: &mut [LogEntry]) -> usize {
        // SAFETY: `out` is a live, 8-byte-aligned, zero-initialized normal usermode slice of
        // `LogEntry`; `flush_logs_slice` pre-touches every 4 KiB page before issuing the
        // hypercall, and the caller upholds the hypervisor contract.
        unsafe { crate::hypercall::flush_logs_slice(out) }
    }

    fn parse_modules(&mut self) {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract.
        unsafe { self.kernel.parse_modules() }
    }

    fn kernel_state(&self) -> &KernelState {
        self.kernel
    }

    fn ensure_hooks_init(&mut self) -> bool {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract.
        unsafe { self.arena.ensure_init(self.kernel) }
    }

    fn hook_install(&mut self, target_va: usize, pre: &[u8], post: &[u8], monitor: bool) -> bool {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract.
        unsafe {
            self.hooks
                .install(self.arena, self.kernel, target_va, pre, post, monitor)
        }
    }

    fn hook_remove(&mut self, target_va: usize) -> bool {
        self.hooks.remove(self.arena, target_va)
    }

    fn dump_to_disk(&mut self, path: &Path, mod_va: u64) -> bool {
        let kernel: &KernelState = self.kernel;
        crate::sys::dump::to_disk(path, mod_va, |va, out| {
            // SAFETY: Forwarded from `NativeBackend::new` caller contract; `dump::run`
            // passes initialized, live, non-overlapping slices.
            unsafe { kernel.read_bytes_curr(va, out) }
        })
    }

    fn script_compile(&mut self, src: &str, aliases: &alias::AliasMap) -> Vec<u8> {
        crate::script::compile(src, aliases)
    }

    fn script_compile_file(&mut self, path: &Path, aliases: &alias::AliasMap) -> Vec<u8> {
        crate::script::compile_file(path, aliases)
    }

    fn resolve_process_name(&mut self, name: &str) -> Result<u32, String> {
        crate::nt::process::find_pid_by_name(name).map_err(|e| e.to_string())
    }

    fn session_open(&mut self, pid: u32) -> Result<SessionStatus, String> {
        self.sessions
            .open(self.kernel, pid)
            .map_err(|e| e.to_string())
    }

    fn session_close(&mut self) -> TeardownReport {
        self.sessions.close()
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
        let session = self
            .active_session_mut()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        session
            .alloc_region_at(preferred_base, size, protect)
            .map_err(|e| e.to_string())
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
        let session = self
            .active_session_mut()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        session.free_region(base).map_err(|e| e.to_string())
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
        let session = self
            .active_session_mut()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        session
            .load_module_with(path, mode, timeout_ms)
            .map_err(|e| e.to_string())
    }

    fn session_unload_module(
        &mut self,
        name: &str,
        mode: InvokeMode,
        timeout_ms: u32,
    ) -> Result<LoadedModuleRecord, String> {
        let session = self
            .active_session_mut()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        session
            .unload_module_with(name, mode, timeout_ms)
            .map_err(|e| e.to_string())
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
        let session = self
            .active_session_mut()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        session
            .map_image(path, pe_bytes, opts)
            .map_err(|e| e.to_string())
    }

    fn session_unmap_image(
        &mut self,
        target: UnmapTarget<'_>,
        opts: UnmapImageOptions,
    ) -> Result<MappedModuleInfo, String> {
        let session = self
            .active_session_mut()
            .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
        session
            .unmap_image_with(target, opts)
            .map_err(|e| e.to_string())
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
        let _ = self.lifecycle.reset_if_closed();
        self.lifecycle
            .launch_and_establish(self.kernel, spec, policy, attach_timeout_ms)
            .map_err(LifecycleCommandError::from)
    }

    fn lifecycle_attach(
        &mut self,
        target: &AttachTarget,
        attach_timeout_ms: u32,
    ) -> Result<LifecycleSnapshot, LifecycleCommandError> {
        let _ = self.lifecycle.reset_if_closed();
        self.lifecycle
            .attach_and_establish(self.kernel, target, attach_timeout_ms)
            .map_err(LifecycleCommandError::from)
    }

    fn lifecycle_load(
        &mut self,
        spec: &ModuleLoadSpec,
    ) -> Result<LoadedModuleReady, LifecycleCommandError> {
        self.lifecycle
            .load_and_await_ready(spec)
            .map_err(LifecycleCommandError::from)
    }

    fn lifecycle_dry_run_launch(
        &self,
        spec: &LaunchSpec,
        policy: LifecyclePolicy,
        attach_timeout_ms: u32,
    ) -> Result<LaunchDryRunPlan, LifecycleCommandError> {
        self.lifecycle
            .dry_run_launch(spec, policy, attach_timeout_ms)
            .map_err(LifecycleCommandError::from)
    }

    fn lifecycle_dry_run_attach(
        &self,
        target: &AttachTarget,
        attach_timeout_ms: u32,
    ) -> Result<AttachDryRunPlan, LifecycleCommandError> {
        self.lifecycle
            .dry_run_attach(target, attach_timeout_ms)
            .map_err(LifecycleCommandError::from)
    }

    fn lifecycle_dry_run_load(
        &self,
        spec: &ModuleLoadSpec,
    ) -> Result<LoadDryRunPlan, LifecycleCommandError> {
        self.lifecycle
            .dry_run_load(spec)
            .map_err(LifecycleCommandError::from)
    }

    fn lifecycle_procs(
        &self,
        filter: Option<&str>,
        include_all: bool,
    ) -> Result<Vec<InspectedProcess>, LifecycleCommandError> {
        crate::nt::process::enumerate_inspected_processes(filter, include_all)
            .map_err(LifecycleCommandError::from)
    }

    fn lifecycle_snapshot(&self) -> LifecycleSnapshot {
        self.lifecycle.snapshot()
    }

    fn lifecycle_poll_events(&mut self) -> Vec<LifecycleEvent> {
        self.lifecycle.poll_events()
    }

    fn lifecycle_teardown(&mut self) -> LifecycleTeardownReport {
        self.lifecycle.teardown()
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

/// Compiles an [`alias::AliasMap`] from `kernel.kernel_cr3` (as `current_cr3`),
/// `kernel.user_cr3` (as `user_cr3`), and `kernel.modules_list`.
pub fn compile_aliases(kernel: &KernelState) -> alias::AliasMap {
    alias::compile_with_user_cr3(
        kernel.kernel_cr3,
        kernel.user_cr3,
        kernel.modules_list.iter().map(|(name, info)| {
            (
                name.as_slice(),
                info.base,
                info.exports
                    .iter()
                    .map(|(exp_name, &addr)| (exp_name.as_slice(), addr)),
            )
        }),
    )
}

fn emit_log_line<B: CommandBackend + ?Sized>(backend: &mut B, args: fmt::Arguments<'_>) {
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

fn is_ascii_cli_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0B' | '\x0C')
}

/// CLI11-compatible quote- and backslash-aware command tokenizer.
///
/// Preserves ordinary Windows backslashes (such as `C:\dumps\out` and `"C:\my dir\out"`)
/// while handling single/double quotes and escaping quote/whitespace/backslash delimiters.
fn tokenize(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else if ch == '\\' {
                    match chars.peek().copied() {
                        Some(next) if next == q || next == '\\' => {
                            let _ = chars.next();
                            current.push(next);
                        }
                        _ => current.push('\\'),
                    }
                } else {
                    current.push(ch);
                }
            }
            None => {
                if is_ascii_cli_space(ch) {
                    if in_token {
                        tokens.push(core::mem::take(&mut current));
                        in_token = false;
                    }
                } else if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    in_token = true;
                } else if ch == '\\' {
                    in_token = true;
                    match chars.peek().copied() {
                        Some(next)
                            if next == ' ' || next == '\t' || next == '"' || next == '\'' =>
                        {
                            let _ = chars.next();
                            current.push(next);
                        }
                        _ => current.push('\\'),
                    }
                } else {
                    in_token = true;
                    current.push(ch);
                }
            }
        }
    }

    if let Some(q) = quote {
        return Err(format!("unterminated quote ({q})"));
    }
    if in_token {
        tokens.push(current);
    }

    Ok(tokens)
}

/// Parses an unsigned 64-bit integer accepting `0x`/`0X`, `0b`/`0B`, `0o`/`0O`, and decimal.
pub(super) fn parse_u64_radix(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }

    let (radix, digits) = if let Some(d) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (16, d)
    } else if let Some(d) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        (2, d)
    } else if let Some(d) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        (8, d)
    } else {
        (10, s)
    };

    if digits.is_empty()
        || !digits.bytes().all(|b| match radix {
            2 => b == b'0' || b == b'1',
            8 => (b'0'..=b'7').contains(&b),
            10 => b.is_ascii_digit(),
            16 => b.is_ascii_hexdigit(),
            _ => false,
        })
    {
        return None;
    }

    u64::from_str_radix(digits, radix).ok()
}

/// Parses an unsigned 8-bit integer accepting `0x`/`0X`, `0b`/`0B`, `0o`/`0O`, and decimal.
fn parse_u8_radix(s: &str) -> Option<u8> {
    let val = parse_u64_radix(s)?;
    u8::try_from(val).ok()
}

/// Resolves a `TREQ` token case-insensitively against `aliases` (preferring an exact match,
/// then breaking ASCII-case collisions deterministically by lexicographically smallest key),
/// falling back to [`parse_u64_radix`].
pub(super) fn parse_treq_u64(token: &str, aliases: &alias::AliasMap) -> Option<u64> {
    let target = token.as_bytes();
    if let Some(&val) = aliases.get(target) {
        return Some(val);
    }
    if let Some((_, &val)) = aliases
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(target))
        .min_by(|(ka, _), (kb, _)| ka.as_slice().cmp(kb.as_slice()))
    {
        return Some(val);
    }
    parse_u64_radix(token)
}

fn parse_size_0_to_8(sub: &str, token: &str) -> Result<u64, String> {
    let size = parse_u64_radix(token).ok_or_else(|| format!("{sub}: invalid size: '{token}'"))?;
    if size > 8 {
        return Err(format!("{sub}: size must be in 0..=8, got {size}"));
    }
    Ok(size)
}

pub(super) fn is_help_flag(token: &str) -> bool {
    token.eq_ignore_ascii_case("-h") || token.eq_ignore_ascii_case("--help")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SubcommandKind {
    Rgpm,
    Wgpm,
    Cgpm,
    Gvat,
    Rgvm,
    Wgvm,
    Cgvm,
    Akh,
    Rkh,
    Gva,
    Hgpp,
    Fl,
    Hfpc,
    Lkm,
    Kme,
    Dkm,
    Session,
    Sopen,
    Sclose,
    Sstatus,
    Smod,
    Sexp,
    Sread,
    Swrite,
    Salloc,
    Sprot,
    Sfree,
    Sload,
    Sunload,
    Smap,
    Sunmap,
    Slist,
    Lifecycle,
    LcLaunch,
    LcAttach,
    LcLoad,
    LcPhase,
    LcEvents,
    LcTeardown,
    LcCancel,
    LcProcs,
}

impl SubcommandKind {
    const ALL: [Self; 41] = [
        Self::Rgpm,
        Self::Wgpm,
        Self::Cgpm,
        Self::Gvat,
        Self::Rgvm,
        Self::Wgvm,
        Self::Cgvm,
        Self::Akh,
        Self::Rkh,
        Self::Gva,
        Self::Hgpp,
        Self::Fl,
        Self::Hfpc,
        Self::Lkm,
        Self::Kme,
        Self::Dkm,
        Self::Session,
        Self::Sopen,
        Self::Sclose,
        Self::Sstatus,
        Self::Smod,
        Self::Sexp,
        Self::Sread,
        Self::Swrite,
        Self::Salloc,
        Self::Sprot,
        Self::Sfree,
        Self::Sload,
        Self::Sunload,
        Self::Smap,
        Self::Sunmap,
        Self::Slist,
        Self::Lifecycle,
        Self::LcLaunch,
        Self::LcAttach,
        Self::LcLoad,
        Self::LcPhase,
        Self::LcEvents,
        Self::LcTeardown,
        Self::LcCancel,
        Self::LcProcs,
    ];

    const SESSION_ALL: [Self; 15] = [
        Self::Sopen,
        Self::Sclose,
        Self::Sstatus,
        Self::Smod,
        Self::Sexp,
        Self::Sread,
        Self::Swrite,
        Self::Salloc,
        Self::Sprot,
        Self::Sfree,
        Self::Sload,
        Self::Sunload,
        Self::Smap,
        Self::Sunmap,
        Self::Slist,
    ];

    const LIFECYCLE_ALL: [Self; 8] = [
        Self::LcLaunch,
        Self::LcAttach,
        Self::LcLoad,
        Self::LcPhase,
        Self::LcEvents,
        Self::LcTeardown,
        Self::LcCancel,
        Self::LcProcs,
    ];

    fn from_str_ignore_case(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("rgpm") {
            Some(Self::Rgpm)
        } else if s.eq_ignore_ascii_case("wgpm") {
            Some(Self::Wgpm)
        } else if s.eq_ignore_ascii_case("cgpm") {
            Some(Self::Cgpm)
        } else if s.eq_ignore_ascii_case("gvat") {
            Some(Self::Gvat)
        } else if s.eq_ignore_ascii_case("rgvm") {
            Some(Self::Rgvm)
        } else if s.eq_ignore_ascii_case("wgvm") {
            Some(Self::Wgvm)
        } else if s.eq_ignore_ascii_case("cgvm") {
            Some(Self::Cgvm)
        } else if s.eq_ignore_ascii_case("akh") {
            Some(Self::Akh)
        } else if s.eq_ignore_ascii_case("rkh") {
            Some(Self::Rkh)
        } else if s.eq_ignore_ascii_case("gva") {
            Some(Self::Gva)
        } else if s.eq_ignore_ascii_case("hgpp") {
            Some(Self::Hgpp)
        } else if s.eq_ignore_ascii_case("fl") {
            Some(Self::Fl)
        } else if s.eq_ignore_ascii_case("hfpc") {
            Some(Self::Hfpc)
        } else if s.eq_ignore_ascii_case("lkm") {
            Some(Self::Lkm)
        } else if s.eq_ignore_ascii_case("kme") {
            Some(Self::Kme)
        } else if s.eq_ignore_ascii_case("dkm") {
            Some(Self::Dkm)
        } else if s.eq_ignore_ascii_case("session") || s.eq_ignore_ascii_case("sess") {
            Some(Self::Session)
        } else if s.eq_ignore_ascii_case("sopen")
            || s.eq_ignore_ascii_case("so")
            || s.eq_ignore_ascii_case("attach")
        {
            Some(Self::Sopen)
        } else if s.eq_ignore_ascii_case("sclose")
            || s.eq_ignore_ascii_case("sc")
            || s.eq_ignore_ascii_case("detach")
        {
            Some(Self::Sclose)
        } else if s.eq_ignore_ascii_case("sstatus")
            || s.eq_ignore_ascii_case("ss")
            || s.eq_ignore_ascii_case("sinfo")
        {
            Some(Self::Sstatus)
        } else if s.eq_ignore_ascii_case("smod") || s.eq_ignore_ascii_case("sm") {
            Some(Self::Smod)
        } else if s.eq_ignore_ascii_case("sexp") || s.eq_ignore_ascii_case("se") {
            Some(Self::Sexp)
        } else if s.eq_ignore_ascii_case("sread") || s.eq_ignore_ascii_case("sr") {
            Some(Self::Sread)
        } else if s.eq_ignore_ascii_case("swrite") || s.eq_ignore_ascii_case("sw") {
            Some(Self::Swrite)
        } else if s.eq_ignore_ascii_case("salloc") || s.eq_ignore_ascii_case("sa") {
            Some(Self::Salloc)
        } else if s.eq_ignore_ascii_case("sprot") || s.eq_ignore_ascii_case("sp") {
            Some(Self::Sprot)
        } else if s.eq_ignore_ascii_case("sfree") || s.eq_ignore_ascii_case("sf") {
            Some(Self::Sfree)
        } else if s.eq_ignore_ascii_case("sload") || s.eq_ignore_ascii_case("sl") {
            Some(Self::Sload)
        } else if s.eq_ignore_ascii_case("sunload") || s.eq_ignore_ascii_case("su") {
            Some(Self::Sunload)
        } else if s.eq_ignore_ascii_case("smap") || s.eq_ignore_ascii_case("smp") {
            Some(Self::Smap)
        } else if s.eq_ignore_ascii_case("sunmap") || s.eq_ignore_ascii_case("sum") {
            Some(Self::Sunmap)
        } else if s.eq_ignore_ascii_case("slist") || s.eq_ignore_ascii_case("sls") {
            Some(Self::Slist)
        } else if s.eq_ignore_ascii_case("lifecycle") || s.eq_ignore_ascii_case("lc") {
            Some(Self::Lifecycle)
        } else if s.eq_ignore_ascii_case("lclaunch") || s.eq_ignore_ascii_case("launch") {
            Some(Self::LcLaunch)
        } else if s.eq_ignore_ascii_case("lcattach") {
            Some(Self::LcAttach)
        } else if s.eq_ignore_ascii_case("lcload") {
            Some(Self::LcLoad)
        } else if s.eq_ignore_ascii_case("lcphase")
            || s.eq_ignore_ascii_case("lcstatus")
            || s.eq_ignore_ascii_case("lcsnapshot")
            || s.eq_ignore_ascii_case("lcinfo")
        {
            Some(Self::LcPhase)
        } else if s.eq_ignore_ascii_case("lcevents")
            || s.eq_ignore_ascii_case("lcpoll")
            || s.eq_ignore_ascii_case("lcev")
        {
            Some(Self::LcEvents)
        } else if s.eq_ignore_ascii_case("lcteardown")
            || s.eq_ignore_ascii_case("teardown")
            || s.eq_ignore_ascii_case("lcclose")
        {
            Some(Self::LcTeardown)
        } else if s.eq_ignore_ascii_case("lccancel") {
            Some(Self::LcCancel)
        } else if s.eq_ignore_ascii_case("lcprocs") || s.eq_ignore_ascii_case("lcps") {
            Some(Self::LcProcs)
        } else {
            None
        }
    }

    const fn is_lifecycle(self) -> bool {
        matches!(
            self,
            Self::Lifecycle
                | Self::LcLaunch
                | Self::LcAttach
                | Self::LcLoad
                | Self::LcPhase
                | Self::LcEvents
                | Self::LcTeardown
                | Self::LcCancel
                | Self::LcProcs
        )
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Rgpm => "rgpm",
            Self::Wgpm => "wgpm",
            Self::Cgpm => "cgpm",
            Self::Gvat => "gvat",
            Self::Rgvm => "rgvm",
            Self::Wgvm => "wgvm",
            Self::Cgvm => "cgvm",
            Self::Akh => "akh",
            Self::Rkh => "rkh",
            Self::Gva => "gva",
            Self::Hgpp => "hgpp",
            Self::Fl => "fl",
            Self::Hfpc => "hfpc",
            Self::Lkm => "lkm",
            Self::Kme => "kme",
            Self::Dkm => "dkm",
            Self::Session => "session",
            Self::Sopen => "sopen",
            Self::Sclose => "sclose",
            Self::Sstatus => "sstatus",
            Self::Smod => "smod",
            Self::Sexp => "sexp",
            Self::Sread => "sread",
            Self::Swrite => "swrite",
            Self::Salloc => "salloc",
            Self::Sprot => "sprot",
            Self::Sfree => "sfree",
            Self::Sload => "sload",
            Self::Sunload => "sunload",
            Self::Smap => "smap",
            Self::Sunmap => "sunmap",
            Self::Slist => "slist",
            Self::Lifecycle => "lifecycle",
            Self::LcLaunch => "lclaunch",
            Self::LcAttach => "lcattach",
            Self::LcLoad => "lcload",
            Self::LcPhase => "lcphase",
            Self::LcEvents => "lcevents",
            Self::LcTeardown => "lcteardown",
            Self::LcCancel => "lccancel",
            Self::LcProcs => "lcprocs",
        }
    }

    const fn description(self) -> &'static str {
        match self {
            Self::Rgpm => "reads memory from a given guest physical address",
            Self::Wgpm => "writes memory to a given guest physical address",
            Self::Cgpm => {
                "copies memory from a given source to a destination (guest physical addresses)"
            }
            Self::Gvat => {
                "translates a guest virtual address to its corresponding guest physical address, with the given guest cr3 value"
            }
            Self::Rgvm => {
                "reads memory from a given guest virtual address (when given the corresponding guest cr3 value)"
            }
            Self::Wgvm => {
                "writes memory from a given guest virtual address (when given the corresponding guest cr3 value)"
            }
            Self::Cgvm => {
                "copies memory from a given source to a destination (guest virtual addresses) (when given the corresponding guest cr3 values)"
            }
            Self::Akh => {
                "add a hook on specified kernel code (given the guest virtual address) (asmbytes in form: 0xE8 0x12 0x23 0x34 0x45)"
            }
            Self::Rkh => {
                "remove a previously placed hook on specified kernel code (given the guest virtual address)"
            }
            Self::Gva => "get the numerical value of an alias",
            Self::Hgpp => "hide a physical page's real contents from the guest",
            Self::Fl => "flush trap frame logs from hooks",
            Self::Hfpc => "get hyper-v attachment's heap free page count",
            Self::Lkm => "print list of loaded kernel modules",
            Self::Kme => "list the exports of a loaded kernel module (when given the name)",
            Self::Dkm => "dump kernel module to a file on disk",
            Self::Session => "grouped target-process session commands (alias: sess)",
            Self::Sopen => "open a target-process session by pid or process name (aliases: so, attach)",
            Self::Sclose => "close the active target-process session idempotently (aliases: sc, detach)",
            Self::Sstatus => "show active target-process session status (aliases: ss, sinfo)",
            Self::Smod => "resolve or list modules in the active target session (alias: sm)",
            Self::Sexp => "resolve a PE32+ export VA in a target session module (alias: se)",
            Self::Sread => "read memory from the active target session as hex or to a file (alias: sr)",
            Self::Swrite => "write memory to the active target session from hex or a file (alias: sw)",
            Self::Salloc => "allocate a tracked remote memory region in the active session (alias: sa)",
            Self::Sprot => "change page protection on a tracked remote region or subrange (alias: sp)",
            Self::Sfree => "free a tracked remote memory region in the active session (alias: sf)",
            Self::Sload => "load a DLL into the active target session via LoadLibraryW (alias: sl)",
            Self::Sunload => "unload a session-loaded DLL via FreeLibrary (alias: su)",
            Self::Smap => {
                "manually map a PE32+ DLL into the active session and optionally run its initializer (alias: smp)"
            }
            Self::Sunmap => {
                "unmap (optionally detaching) and free a manually mapped image from the active session (alias: sum)"
            }
            Self::Slist => {
                "list active session, allocations, modules, loaded DLLs, or mapped images (aliases: sls, sallocs)"
            }
            Self::Lifecycle => "grouped target lifecycle controller commands (alias: lc)",
            Self::LcLaunch => "launch a target process and establish a lifecycle session (alias: launch)",
            Self::LcAttach => "attach lifecycle controller to a running target by pid or name",
            Self::LcLoad => "validate, load a DLL into the lifecycle session, and wait for readiness",
            Self::LcPhase => "show current lifecycle phase and status snapshot (aliases: lcstatus, lcsnapshot, lcinfo)",
            Self::LcEvents => "drain and display pending lifecycle events (aliases: lcpoll, lcev)",
            Self::LcTeardown => "tear down lifecycle controller and report results idempotently (aliases: teardown, lcclose)",
            Self::LcCancel => "cancel a pending lifecycle launch/attach/ready wait",
            Self::LcProcs => "enumerate native x64 running processes with access hints (alias: lcps)",
        }
    }

    const fn usage(self) -> &'static str {
        match self {
            Self::Rgpm => "rgpm <physical_address> <size>",
            Self::Wgpm => "wgpm <physical_address> <value> <size>",
            Self::Cgpm => "cgpm <destination_physical_address> <source_physical_address> <size>",
            Self::Gvat => "gvat <virtual_address> <cr3>",
            Self::Rgvm => "rgvm <virtual_address> <cr3> <size>",
            Self::Wgvm => "wgvm <virtual_address> <cr3> <value> <size>",
            Self::Cgvm => {
                "cgvm <destination_virtual_address> <destination_cr3> <source_virtual_address> <source_cr3> <size>"
            }
            Self::Akh => {
                "akh <virtual_address> [--script_text ...] [--script_file ...] [--asmbytes ...] [--post_original_asmbytes ...] [--monitor]"
            }
            Self::Rkh => "rkh <virtual_address>",
            Self::Gva => "gva <alias_name>",
            Self::Hgpp => "hgpp <physical_address>",
            Self::Fl => "fl",
            Self::Hfpc => "hfpc",
            Self::Lkm => "lkm",
            Self::Kme => "kme <module_name>",
            Self::Dkm => "dkm <module_name> <output_directory>",
            Self::Session => {
                "session <open|close|status|mod|exp|read|write|alloc|protect|free|load|unload|map|unmap|list|allocs|mapped> [args...]"
            }
            Self::Sopen => "sopen <pid|process_name> | sopen --name <process_name>",
            Self::Sclose => "sclose",
            Self::Sstatus => "sstatus",
            Self::Smod => "smod [module_name] [--refresh|-r]",
            Self::Sexp => "sexp <module> <symbol> | sexp <module>!<symbol>",
            Self::Sread => {
                "sread <address> <size> [--out <path> | --file <path> | -o <path>] [--compact|--hex]"
            }
            Self::Swrite => {
                "swrite <address> (--hex <bytes...> | -x <bytes...> | --file <path> | -f <path> | <hex_bytes...>)"
            }
            Self::Salloc => "salloc <size> [protect] [--base <preferred_va>] [--protect|-p <protect>]",
            Self::Sprot => {
                "sprot <base> <protect> [--offset <off>] [--size <len>] | sprot <base> <offset> <size> <protect>"
            }
            Self::Sfree => "sfree <base>",
            Self::Sload => "sload <dll_path> [--timeout <ms>] [--hijack <tid>]",
            Self::Sunload => "sunload <module_name_or_path> [--timeout <ms>] [--hijack <tid>]",
            Self::Smap => {
                "smap <dll_path> [--base <va>] [--strict-base] [--no-entry] [--timeout <ms>] [--hijack <tid>]"
            }
            Self::Sunmap => {
                "sunmap <name_or_path_or_base> [--no-detach] [--timeout <ms>] [--hijack <tid>]"
            }
            Self::Slist => "slist [sessions|allocs|regions|modules|loaded|mapped|all]",
            Self::Lifecycle => {
                "lifecycle <launch|attach|load|phase|status|events|teardown|cancel|procs> [args...]"
            }
            Self::LcLaunch => {
                "lclaunch <exe_path> [args...] [--timeout <ms>] [--cwd <dir>] [--stop-timeout <ms>] [--exit-code <code>] [--terminate-on-close | --detach-on-close] [--no-job] [--new-console] [--dry-run] [-- <child_args...>]"
            }
            Self::LcAttach => {
                "lcattach <pid|process_name> [--timeout <ms>] [--dry-run] | lcattach --name <process_name> [--timeout <ms>] [--dry-run] | lcattach --pid <pid> [--timeout <ms>] [--dry-run]"
            }
            Self::LcLoad => {
                "lcload <dll_path> [--sha256 <hex64>] [--ready-timeout <ms> | --timeout <ms>] [--load-timeout <ms>] [--ready-event <name>] [--stop-event <name>] [--hijack <tid>] [--no-ready-wait] [--dry-run]"
            }
            Self::LcPhase => "lcphase",
            Self::LcEvents => "lcevents",
            Self::LcTeardown => "lcteardown",
            Self::LcCancel => "lccancel",
            Self::LcProcs => "lcprocs [filter] [--filter <pattern>] [--all]",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedCommand {
    Help(Option<SubcommandKind>),
    Rgpm {
        pa: u64,
        size: u64,
    },
    Wgpm {
        pa: u64,
        value: u64,
        size: u64,
    },
    Cgpm {
        dst: u64,
        src: u64,
        size: u64,
    },
    Gvat {
        va: u64,
        cr3: u64,
    },
    Rgvm {
        va: u64,
        cr3: u64,
        size: u64,
    },
    Wgvm {
        va: u64,
        cr3: u64,
        value: u64,
        size: u64,
    },
    Cgvm {
        dst_va: u64,
        dst_cr3: u64,
        src_va: u64,
        src_cr3: u64,
        size: u64,
    },
    Akh {
        va: u64,
        script_text: String,
        script_file: String,
        pre: Vec<u8>,
        post: Vec<u8>,
        monitor: bool,
    },
    Rkh {
        va: u64,
    },
    Gva {
        value: u64,
    },
    Hgpp {
        pa: u64,
    },
    Fl,
    Hfpc,
    Lkm,
    Kme {
        module_name: String,
    },
    Dkm {
        module_name: String,
        output_directory: String,
    },
    Sopen {
        target: SessionOpenTarget,
    },
    Sclose,
    Sstatus,
    Smod {
        module_name: Option<String>,
        refresh: bool,
    },
    Sexp {
        module: String,
        symbol: String,
    },
    Sread {
        addr: u64,
        size: usize,
        out_path: Option<String>,
        compact: bool,
    },
    Swrite {
        addr: u64,
        source: SessionWriteSource,
    },
    Salloc {
        preferred_base: u64,
        size: usize,
        protect: u32,
    },
    Sprot {
        base: u64,
        offset: usize,
        len: Option<usize>,
        protect: u32,
    },
    Sfree {
        base: u64,
    },
    Sload {
        path: String,
        mode: InvokeMode,
        timeout_ms: u32,
    },
    Sunload {
        name: String,
        mode: InvokeMode,
        timeout_ms: u32,
    },
    Smap {
        path: String,
        opts: MapImageOptions,
    },
    Sunmap {
        target: SessionUnmapTarget,
        opts: UnmapImageOptions,
    },
    Slist {
        kind: SessionListKind,
    },
    LcLaunch {
        spec: LaunchSpec,
        policy: LifecyclePolicy,
        attach_timeout_ms: u32,
        dry_run: bool,
    },
    LcAttach {
        target: AttachTarget,
        attach_timeout_ms: u32,
        dry_run: bool,
    },
    LcLoad {
        spec: ModuleLoadSpec,
        dry_run: bool,
    },
    LcPhase,
    LcEvents,
    LcTeardown,
    LcCancel,
    LcProcs {
        filter: Option<String>,
        include_all: bool,
    },
}

fn extract_positionals<'a>(sub: &str, args: &'a [String]) -> Result<Option<Vec<&'a str>>, String> {
    let mut positionals = Vec::new();
    let mut after_double_dash = false;

    for raw in args {
        let tok = raw.as_str();
        if !after_double_dash {
            if tok == "--" {
                after_double_dash = true;
                continue;
            }
            if is_help_flag(tok) {
                return Ok(None);
            }
            if tok.starts_with("--")
                || (tok.starts_with('-')
                    && tok.len() > 1
                    && !tok.as_bytes()[1].is_ascii_digit())
            {
                return Err(format!("{sub}: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
    }

    Ok(Some(positionals))
}

fn require_exact_positionals<'a>(
    sub: &str,
    args: &'a [String],
    expected: usize,
) -> Result<Option<Vec<&'a str>>, String> {
    let Some(pos) = extract_positionals(sub, args)? else {
        return Ok(None);
    };
    if pos.len() < expected {
        return Err(format!(
            "{sub}: missing required argument(s) (expected {expected}, got {})",
            pos.len()
        ));
    }
    if pos.len() > expected {
        return Err(format!(
            "{sub}: unexpected extra argument: '{}'",
            pos[expected]
        ));
    }
    Ok(Some(pos))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AkhVarOpt {
    ScriptText,
    ScriptFile,
    AsmBytes,
    PostOriginalAsmBytes,
}

fn parse_akh(args: &[String], aliases: &alias::AliasMap) -> Result<ParsedCommand, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut script_text_tokens: Vec<&str> = Vec::new();
    let mut script_file_tokens: Vec<&str> = Vec::new();
    let mut pre: Vec<u8> = Vec::new();
    let mut post: Vec<u8> = Vec::new();
    let mut monitor = false;
    let mut after_double_dash = false;

    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if !after_double_dash {
            if tok == "--" {
                after_double_dash = true;
                i += 1;
                continue;
            }
            if is_help_flag(tok) {
                return Ok(ParsedCommand::Help(Some(SubcommandKind::Akh)));
            }
            if let Some(rest) = tok.strip_prefix("--") {
                let (opt_name, inline_val) = match rest.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (rest, None),
                };

                if opt_name.eq_ignore_ascii_case("monitor") {
                    if let Some(val) = inline_val {
                        if val.eq_ignore_ascii_case("true")
                            || val == "1"
                            || val.eq_ignore_ascii_case("yes")
                            || val.eq_ignore_ascii_case("on")
                        {
                            monitor = true;
                        } else if val.eq_ignore_ascii_case("false")
                            || val == "0"
                            || val.eq_ignore_ascii_case("no")
                            || val.eq_ignore_ascii_case("off")
                        {
                            monitor = false;
                        } else {
                            return Err(format!("akh: invalid value for --monitor: '{val}'"));
                        }
                    } else {
                        monitor = true;
                    }
                    i += 1;
                    continue;
                }

                let kind = if opt_name.eq_ignore_ascii_case("script_text") {
                    AkhVarOpt::ScriptText
                } else if opt_name.eq_ignore_ascii_case("script_file") {
                    AkhVarOpt::ScriptFile
                } else if opt_name.eq_ignore_ascii_case("asmbytes") {
                    AkhVarOpt::AsmBytes
                } else if opt_name.eq_ignore_ascii_case("post_original_asmbytes") {
                    AkhVarOpt::PostOriginalAsmBytes
                } else {
                    return Err(format!("akh: unknown option: '{tok}'"));
                };

                let mut values: Vec<&str> = Vec::new();
                if let Some(val) = inline_val {
                    values.push(val);
                    i += 1;
                } else {
                    i += 1;
                    while i < args.len() {
                        let next = args[i].as_str();
                        if next.starts_with("--") || is_help_flag(next) {
                            break;
                        }
                        values.push(next);
                        i += 1;
                    }
                    if values.is_empty() {
                        return Err(format!(
                            "akh: option --{opt_name} requires at least one value"
                        ));
                    }
                }

                match kind {
                    AkhVarOpt::ScriptText => script_text_tokens.extend(values),
                    AkhVarOpt::ScriptFile => script_file_tokens.extend(values),
                    AkhVarOpt::AsmBytes => {
                        for v in values {
                            let byte = parse_u8_radix(v).ok_or_else(|| {
                                format!("akh: invalid byte in --asmbytes: '{v}'")
                            })?;
                            pre.push(byte);
                        }
                    }
                    AkhVarOpt::PostOriginalAsmBytes => {
                        for v in values {
                            let byte = parse_u8_radix(v).ok_or_else(|| {
                                format!("akh: invalid byte in --post_original_asmbytes: '{v}'")
                            })?;
                            post.push(byte);
                        }
                    }
                }
                continue;
            }
            if tok.starts_with('-') && tok.len() > 1 && !tok.as_bytes()[1].is_ascii_digit() {
                return Err(format!("akh: unknown option: '{tok}'"));
            }
        }

        positionals.push(tok);
        i += 1;
    }

    if positionals.is_empty() {
        return Err("akh: missing required argument: virtual_address".to_string());
    }
    if positionals.len() > 1 {
        return Err(format!(
            "akh: unexpected extra argument: '{}'",
            positionals[1]
        ));
    }

    let va = parse_treq_u64(positionals[0], aliases)
        .ok_or_else(|| format!("akh: invalid virtual_address: '{}'", positionals[0]))?;

    Ok(ParsedCommand::Akh {
        va,
        script_text: script_text_tokens.join(" "),
        script_file: script_file_tokens.join(" "),
        pre,
        post,
        monitor,
    })
}

fn parse_subcommand_kind(
    kind: SubcommandKind,
    args: &[String],
    aliases: &alias::AliasMap,
) -> Result<ParsedCommand, String> {
    match kind {
        SubcommandKind::Rgpm => {
            let Some(pos) = require_exact_positionals("rgpm", args, 2)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let pa = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("rgpm: invalid physical_address: '{}'", pos[0]))?;
            let size = parse_size_0_to_8("rgpm", pos[1])?;
            Ok(ParsedCommand::Rgpm { pa, size })
        }
        SubcommandKind::Wgpm => {
            let Some(pos) = require_exact_positionals("wgpm", args, 3)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let pa = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("wgpm: invalid physical_address: '{}'", pos[0]))?;
            let value = parse_u64_radix(pos[1])
                .ok_or_else(|| format!("wgpm: invalid value: '{}'", pos[1]))?;
            let size = parse_size_0_to_8("wgpm", pos[2])?;
            Ok(ParsedCommand::Wgpm { pa, value, size })
        }
        SubcommandKind::Cgpm => {
            let Some(pos) = require_exact_positionals("cgpm", args, 3)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let dst = parse_treq_u64(pos[0], aliases).ok_or_else(|| {
                format!("cgpm: invalid destination_physical_address: '{}'", pos[0])
            })?;
            let src = parse_treq_u64(pos[1], aliases)
                .ok_or_else(|| format!("cgpm: invalid source_physical_address: '{}'", pos[1]))?;
            let size = parse_u64_radix(pos[2])
                .ok_or_else(|| format!("cgpm: invalid size: '{}'", pos[2]))?;
            Ok(ParsedCommand::Cgpm { dst, src, size })
        }
        SubcommandKind::Gvat => {
            let Some(pos) = require_exact_positionals("gvat", args, 2)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let va = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("gvat: invalid virtual_address: '{}'", pos[0]))?;
            let cr3 = parse_treq_u64(pos[1], aliases)
                .ok_or_else(|| format!("gvat: invalid cr3: '{}'", pos[1]))?;
            Ok(ParsedCommand::Gvat { va, cr3 })
        }
        SubcommandKind::Rgvm => {
            let Some(pos) = require_exact_positionals("rgvm", args, 3)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let va = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("rgvm: invalid virtual_address: '{}'", pos[0]))?;
            let cr3 = parse_treq_u64(pos[1], aliases)
                .ok_or_else(|| format!("rgvm: invalid cr3: '{}'", pos[1]))?;
            let size = parse_size_0_to_8("rgvm", pos[2])?;
            Ok(ParsedCommand::Rgvm { va, cr3, size })
        }
        SubcommandKind::Wgvm => {
            let Some(pos) = require_exact_positionals("wgvm", args, 4)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let va = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("wgvm: invalid virtual_address: '{}'", pos[0]))?;
            let cr3 = parse_treq_u64(pos[1], aliases)
                .ok_or_else(|| format!("wgvm: invalid cr3: '{}'", pos[1]))?;
            let value = parse_u64_radix(pos[2])
                .ok_or_else(|| format!("wgvm: invalid value: '{}'", pos[2]))?;
            let size = parse_size_0_to_8("wgvm", pos[3])?;
            Ok(ParsedCommand::Wgvm {
                va,
                cr3,
                value,
                size,
            })
        }
        SubcommandKind::Cgvm => {
            let Some(pos) = require_exact_positionals("cgvm", args, 5)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let dst_va = parse_treq_u64(pos[0], aliases).ok_or_else(|| {
                format!("cgvm: invalid destination_virtual_address: '{}'", pos[0])
            })?;
            let dst_cr3 = parse_treq_u64(pos[1], aliases)
                .ok_or_else(|| format!("cgvm: invalid destination_cr3: '{}'", pos[1]))?;
            let src_va = parse_treq_u64(pos[2], aliases)
                .ok_or_else(|| format!("cgvm: invalid source_virtual_address: '{}'", pos[2]))?;
            let src_cr3 = parse_treq_u64(pos[3], aliases)
                .ok_or_else(|| format!("cgvm: invalid source_cr3: '{}'", pos[3]))?;
            let size = parse_u64_radix(pos[4])
                .ok_or_else(|| format!("cgvm: invalid size: '{}'", pos[4]))?;
            Ok(ParsedCommand::Cgvm {
                dst_va,
                dst_cr3,
                src_va,
                src_cr3,
                size,
            })
        }
        SubcommandKind::Akh => parse_akh(args, aliases),
        SubcommandKind::Rkh => {
            let Some(pos) = require_exact_positionals("rkh", args, 1)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let va = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("rkh: invalid virtual_address: '{}'", pos[0]))?;
            Ok(ParsedCommand::Rkh { va })
        }
        SubcommandKind::Gva => {
            let Some(pos) = require_exact_positionals("gva", args, 1)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let value = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("gva: invalid alias_name: '{}'", pos[0]))?;
            Ok(ParsedCommand::Gva { value })
        }
        SubcommandKind::Hgpp => {
            let Some(pos) = require_exact_positionals("hgpp", args, 1)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let pa = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("hgpp: invalid physical_address: '{}'", pos[0]))?;
            Ok(ParsedCommand::Hgpp { pa })
        }
        SubcommandKind::Fl => {
            if require_exact_positionals("fl", args, 0)?.is_none() {
                return Ok(ParsedCommand::Help(Some(kind)));
            }
            Ok(ParsedCommand::Fl)
        }
        SubcommandKind::Hfpc => {
            if require_exact_positionals("hfpc", args, 0)?.is_none() {
                return Ok(ParsedCommand::Help(Some(kind)));
            }
            Ok(ParsedCommand::Hfpc)
        }
        SubcommandKind::Lkm => {
            if require_exact_positionals("lkm", args, 0)?.is_none() {
                return Ok(ParsedCommand::Help(Some(kind)));
            }
            Ok(ParsedCommand::Lkm)
        }
        SubcommandKind::Kme => {
            let Some(pos) = require_exact_positionals("kme", args, 1)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            Ok(ParsedCommand::Kme {
                module_name: pos[0].to_string(),
            })
        }
        SubcommandKind::Dkm => {
            let Some(pos) = require_exact_positionals("dkm", args, 2)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            Ok(ParsedCommand::Dkm {
                module_name: pos[0].to_string(),
                output_directory: pos[1].to_string(),
            })
        }
        SubcommandKind::Session => {
            let Some(action) = args.first() else {
                return Ok(ParsedCommand::Help(Some(SubcommandKind::Session)));
            };
            if is_help_flag(action) {
                return Ok(ParsedCommand::Help(Some(SubcommandKind::Session)));
            }
            let rest = &args[1..];
            if action.eq_ignore_ascii_case("open") || action.eq_ignore_ascii_case("attach") {
                parse_subcommand_kind(SubcommandKind::Sopen, rest, aliases)
            } else if action.eq_ignore_ascii_case("close") || action.eq_ignore_ascii_case("detach")
            {
                parse_subcommand_kind(SubcommandKind::Sclose, rest, aliases)
            } else if action.eq_ignore_ascii_case("status") || action.eq_ignore_ascii_case("info")
            {
                parse_subcommand_kind(SubcommandKind::Sstatus, rest, aliases)
            } else if action.eq_ignore_ascii_case("mod")
                || action.eq_ignore_ascii_case("module")
                || action.eq_ignore_ascii_case("modules")
            {
                parse_subcommand_kind(SubcommandKind::Smod, rest, aliases)
            } else if action.eq_ignore_ascii_case("exp") || action.eq_ignore_ascii_case("export") {
                parse_subcommand_kind(SubcommandKind::Sexp, rest, aliases)
            } else if action.eq_ignore_ascii_case("read") {
                parse_subcommand_kind(SubcommandKind::Sread, rest, aliases)
            } else if action.eq_ignore_ascii_case("write") {
                parse_subcommand_kind(SubcommandKind::Swrite, rest, aliases)
            } else if action.eq_ignore_ascii_case("alloc") {
                parse_subcommand_kind(SubcommandKind::Salloc, rest, aliases)
            } else if action.eq_ignore_ascii_case("prot") || action.eq_ignore_ascii_case("protect")
            {
                parse_subcommand_kind(SubcommandKind::Sprot, rest, aliases)
            } else if action.eq_ignore_ascii_case("free") {
                parse_subcommand_kind(SubcommandKind::Sfree, rest, aliases)
            } else if action.eq_ignore_ascii_case("load") {
                parse_subcommand_kind(SubcommandKind::Sload, rest, aliases)
            } else if action.eq_ignore_ascii_case("unload") {
                parse_subcommand_kind(SubcommandKind::Sunload, rest, aliases)
            } else if action.eq_ignore_ascii_case("map") {
                parse_subcommand_kind(SubcommandKind::Smap, rest, aliases)
            } else if action.eq_ignore_ascii_case("unmap") {
                parse_subcommand_kind(SubcommandKind::Sunmap, rest, aliases)
            } else if action.eq_ignore_ascii_case("list") || action.eq_ignore_ascii_case("ls") {
                parse_subcommand_kind(SubcommandKind::Slist, rest, aliases)
            } else if action.eq_ignore_ascii_case("allocs")
                || action.eq_ignore_ascii_case("allocations")
                || action.eq_ignore_ascii_case("regions")
            {
                if require_exact_positionals("session allocs", rest, 0)?.is_none() {
                    return Ok(ParsedCommand::Help(Some(SubcommandKind::Slist)));
                }
                Ok(ParsedCommand::Slist {
                    kind: SessionListKind::Allocs,
                })
            } else if action.eq_ignore_ascii_case("mapped") || action.eq_ignore_ascii_case("maps") {
                if require_exact_positionals("session mapped", rest, 0)?.is_none() {
                    return Ok(ParsedCommand::Help(Some(SubcommandKind::Slist)));
                }
                Ok(ParsedCommand::Slist {
                    kind: SessionListKind::Mapped,
                })
            } else {
                Err(format!("session: unknown action: '{action}'"))
            }
        }
        SubcommandKind::Sopen => match parse_sopen(args)? {
            Some(target) => Ok(ParsedCommand::Sopen { target }),
            None => Ok(ParsedCommand::Help(Some(kind))),
        },
        SubcommandKind::Sclose => {
            if require_exact_positionals("sclose", args, 0)?.is_none() {
                return Ok(ParsedCommand::Help(Some(kind)));
            }
            Ok(ParsedCommand::Sclose)
        }
        SubcommandKind::Sstatus => {
            if require_exact_positionals("sstatus", args, 0)?.is_none() {
                return Ok(ParsedCommand::Help(Some(kind)));
            }
            Ok(ParsedCommand::Sstatus)
        }
        SubcommandKind::Smod => match parse_smod(args)? {
            Some((module_name, refresh)) => Ok(ParsedCommand::Smod {
                module_name,
                refresh,
            }),
            None => Ok(ParsedCommand::Help(Some(kind))),
        },
        SubcommandKind::Sexp => match parse_sexp(args)? {
            Some((module, symbol)) => Ok(ParsedCommand::Sexp { module, symbol }),
            None => Ok(ParsedCommand::Help(Some(kind))),
        },
        SubcommandKind::Sread => match parse_sread(args, aliases)? {
            Some(parsed) => Ok(ParsedCommand::Sread {
                addr: parsed.addr,
                size: parsed.size,
                out_path: parsed.out_path,
                compact: parsed.compact,
            }),
            None => Ok(ParsedCommand::Help(Some(kind))),
        },
        SubcommandKind::Swrite => match parse_swrite(args, aliases)? {
            Some((addr, source)) => Ok(ParsedCommand::Swrite { addr, source }),
            None => Ok(ParsedCommand::Help(Some(kind))),
        },
        SubcommandKind::Salloc => match parse_salloc(args, aliases)? {
            Some((preferred_base, size, protect)) => Ok(ParsedCommand::Salloc {
                preferred_base,
                size,
                protect,
            }),
            None => Ok(ParsedCommand::Help(Some(kind))),
        },
        SubcommandKind::Sprot => match parse_sprot(args, aliases)? {
            Some(parsed) => Ok(ParsedCommand::Sprot {
                base: parsed.base,
                offset: parsed.offset,
                len: parsed.len,
                protect: parsed.protect,
            }),
            None => Ok(ParsedCommand::Help(Some(kind))),
        },
        SubcommandKind::Sfree => {
            let Some(pos) = require_exact_positionals("sfree", args, 1)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let base = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("sfree: invalid base address: '{}'", pos[0]))?;
            Ok(ParsedCommand::Sfree { base })
        }
        SubcommandKind::Sload => match parse_module_invoke("sload", "dll_path", args)? {
            Some((path, mode, timeout_ms)) => Ok(ParsedCommand::Sload {
                path,
                mode,
                timeout_ms,
            }),
            None => Ok(ParsedCommand::Help(Some(kind))),
        },
        SubcommandKind::Sunload => {
            match parse_module_invoke("sunload", "module_name_or_path", args)? {
                Some((name, mode, timeout_ms)) => Ok(ParsedCommand::Sunload {
                    name,
                    mode,
                    timeout_ms,
                }),
                None => Ok(ParsedCommand::Help(Some(kind))),
            }
        }
        SubcommandKind::Smap => match parse_smap(args, aliases)? {
            Some(parsed) => Ok(ParsedCommand::Smap {
                path: parsed.path,
                opts: parsed.opts,
            }),
            None => Ok(ParsedCommand::Help(Some(kind))),
        },
        SubcommandKind::Sunmap => match parse_sunmap(args)? {
            Some(parsed) => Ok(ParsedCommand::Sunmap {
                target: parsed.target,
                opts: parsed.opts,
            }),
            None => Ok(ParsedCommand::Help(Some(kind))),
        },
        SubcommandKind::Slist => match parse_slist(args)? {
            Some(list_kind) => Ok(ParsedCommand::Slist { kind: list_kind }),
            None => Ok(ParsedCommand::Help(Some(kind))),
        },
        SubcommandKind::Lifecycle => {
            let Some(action) = args.first() else {
                return Ok(ParsedCommand::Help(Some(SubcommandKind::Lifecycle)));
            };
            if is_help_flag(action) {
                return Ok(ParsedCommand::Help(Some(SubcommandKind::Lifecycle)));
            }
            let rest = &args[1..];
            if action.eq_ignore_ascii_case("launch") {
                parse_subcommand_kind(SubcommandKind::LcLaunch, rest, aliases)
            } else if action.eq_ignore_ascii_case("attach") {
                parse_subcommand_kind(SubcommandKind::LcAttach, rest, aliases)
            } else if action.eq_ignore_ascii_case("load") {
                parse_subcommand_kind(SubcommandKind::LcLoad, rest, aliases)
            } else if action.eq_ignore_ascii_case("phase")
                || action.eq_ignore_ascii_case("status")
                || action.eq_ignore_ascii_case("snapshot")
                || action.eq_ignore_ascii_case("info")
            {
                parse_subcommand_kind(SubcommandKind::LcPhase, rest, aliases)
            } else if action.eq_ignore_ascii_case("events")
                || action.eq_ignore_ascii_case("poll")
                || action.eq_ignore_ascii_case("ev")
            {
                parse_subcommand_kind(SubcommandKind::LcEvents, rest, aliases)
            } else if action.eq_ignore_ascii_case("teardown")
                || action.eq_ignore_ascii_case("close")
                || action.eq_ignore_ascii_case("stop")
            {
                parse_subcommand_kind(SubcommandKind::LcTeardown, rest, aliases)
            } else if action.eq_ignore_ascii_case("cancel") {
                parse_subcommand_kind(SubcommandKind::LcCancel, rest, aliases)
            } else if action.eq_ignore_ascii_case("procs")
                || action.eq_ignore_ascii_case("ps")
                || action.eq_ignore_ascii_case("processes")
            {
                parse_subcommand_kind(SubcommandKind::LcProcs, rest, aliases)
            } else {
                Err(format!("lifecycle: unknown action: '{action}'"))
            }
        }
        SubcommandKind::LcLaunch => match parse_lclaunch(args)? {
            Some(parsed) => Ok(ParsedCommand::LcLaunch {
                spec: parsed.spec,
                policy: parsed.policy,
                attach_timeout_ms: parsed.attach_timeout_ms,
                dry_run: parsed.dry_run,
            }),
            None => Ok(ParsedCommand::Help(Some(kind))),
        },
        SubcommandKind::LcAttach => match parse_lcattach(args)? {
            Some(parsed) => Ok(ParsedCommand::LcAttach {
                target: parsed.target,
                attach_timeout_ms: parsed.attach_timeout_ms,
                dry_run: parsed.dry_run,
            }),
            None => Ok(ParsedCommand::Help(Some(kind))),
        },
        SubcommandKind::LcLoad => match parse_lcload(args)? {
            Some(parsed) => Ok(ParsedCommand::LcLoad {
                spec: parsed.spec,
                dry_run: parsed.dry_run,
            }),
            None => Ok(ParsedCommand::Help(Some(kind))),
        },
        SubcommandKind::LcPhase => {
            if require_exact_positionals("lcphase", args, 0)?.is_none() {
                return Ok(ParsedCommand::Help(Some(kind)));
            }
            Ok(ParsedCommand::LcPhase)
        }
        SubcommandKind::LcEvents => {
            if require_exact_positionals("lcevents", args, 0)?.is_none() {
                return Ok(ParsedCommand::Help(Some(kind)));
            }
            Ok(ParsedCommand::LcEvents)
        }
        SubcommandKind::LcTeardown => {
            if require_exact_positionals("lcteardown", args, 0)?.is_none() {
                return Ok(ParsedCommand::Help(Some(kind)));
            }
            Ok(ParsedCommand::LcTeardown)
        }
        SubcommandKind::LcCancel => {
            if require_exact_positionals("lccancel", args, 0)?.is_none() {
                return Ok(ParsedCommand::Help(Some(kind)));
            }
            Ok(ParsedCommand::LcCancel)
        }
        SubcommandKind::LcProcs => match parse_lcprocs(args)? {
            Some(parsed) => Ok(ParsedCommand::LcProcs {
                filter: parsed.filter,
                include_all: parsed.include_all,
            }),
            None => Ok(ParsedCommand::Help(Some(kind))),
        },
    }
}

fn parse_command(command: &str, aliases: &alias::AliasMap) -> Result<ParsedCommand, String> {
    let tokens = tokenize(command)?;
    let Some(first) = tokens.first() else {
        return Err("A subcommand is required".to_string());
    };

    if is_help_flag(first) {
        return Ok(ParsedCommand::Help(None));
    }

    let args = &tokens[1..];
    if first.eq_ignore_ascii_case("sallocs") {
        if require_exact_positionals("sallocs", args, 0)?.is_none() {
            return Ok(ParsedCommand::Help(Some(SubcommandKind::Slist)));
        }
        return Ok(ParsedCommand::Slist {
            kind: SessionListKind::Allocs,
        });
    }

    let Some(kind) = SubcommandKind::from_str_ignore_case(first) else {
        return Err(format!("unknown subcommand: '{first}'"));
    };

    parse_subcommand_kind(kind, args, aliases)
}

fn emit_help<B: CommandBackend + ?Sized>(backend: &mut B, sub: Option<SubcommandKind>) {
    match sub {
        None => {
            emit_log_line(backend, format_args!("Subcommands:"));
            for kind in SubcommandKind::ALL {
                emit_log_line(
                    backend,
                    format_args!("  {:10} {}", kind.name(), kind.description()),
                );
            }
        }
        Some(SubcommandKind::Session) => {
            emit_log_line(backend, format_args!("{}", SubcommandKind::Session.description()));
            emit_log_line(
                backend,
                format_args!("Usage: {}", SubcommandKind::Session.usage()),
            );
            emit_log_line(backend, format_args!("Session subcommands:"));
            for kind in SubcommandKind::SESSION_ALL {
                emit_log_line(
                    backend,
                    format_args!("  {:10} {}", kind.name(), kind.usage()),
                );
            }
        }
        Some(SubcommandKind::Lifecycle) => {
            emit_log_line(
                backend,
                format_args!("{}", SubcommandKind::Lifecycle.description()),
            );
            emit_log_line(
                backend,
                format_args!("Usage: {}", SubcommandKind::Lifecycle.usage()),
            );
            emit_log_line(backend, format_args!("Lifecycle subcommands:"));
            for kind in SubcommandKind::LIFECYCLE_ALL {
                emit_log_line(
                    backend,
                    format_args!("  {:10} {}", kind.name(), kind.usage()),
                );
            }
        }
        Some(kind) => {
            emit_log_line(backend, format_args!("{}", kind.description()));
            emit_log_line(backend, format_args!("Usage: {}", kind.usage()));
        }
    }
}

fn read_gpm<B: CommandBackend + ?Sized>(backend: &mut B, src_pa: u64, size: u64) -> Option<u64> {
    let mut value = AlignedU64(0);
    let dest_ptr = &raw mut value.0;
    let dest_va = dest_ptr.expose_provenance() as u64;
    let cr3 = backend.curr_cr3();
    let dest_pa = backend.translate_va(cr3, dest_va);
    if dest_pa == 0 || !backend.phys_copy(src_pa, dest_pa, size) {
        return None;
    }
    // SAFETY: `dest_ptr` points to the live, 8-byte-aligned, zero-initialized stack slot
    // `value.0` whose writable provenance was exposed before `phys_copy`. Volatile reload
    // observes any bytes written through the hypercall / exposed address.
    Some(unsafe { core::ptr::read_volatile(dest_ptr) })
}

fn write_gpm<B: CommandBackend + ?Sized>(
    backend: &mut B,
    value: u64,
    dest_pa: u64,
    size: u64,
) -> bool {
    let slot = AlignedU64(value);
    let src_ptr = &raw const slot.0;
    let src_va = src_ptr.expose_provenance() as u64;
    let cr3 = backend.curr_cr3();
    let src_pa = backend.translate_va(cr3, src_va);
    let ok = src_pa != 0 && backend.phys_copy(src_pa, dest_pa, size);
    let _ = core::hint::black_box(src_ptr);
    ok
}

fn read_gvm<B: CommandBackend + ?Sized>(
    backend: &mut B,
    src_va: u64,
    src_cr3: u64,
    size: u64,
) -> Option<u64> {
    let mut value = AlignedU64(0);
    let dest_ptr = &raw mut value.0;
    let dest_va = dest_ptr.expose_provenance() as u64;
    let dest_cr3 = backend.curr_cr3();
    if !backend.virt_copy(src_cr3, src_va, dest_cr3, dest_va, size) {
        return None;
    }
    // SAFETY: `dest_ptr` points to the live, 8-byte-aligned, zero-initialized stack slot
    // `value.0` whose writable provenance was exposed before `virt_copy`. Volatile reload
    // observes any bytes written through the hypercall / exposed address.
    Some(unsafe { core::ptr::read_volatile(dest_ptr) })
}

fn write_gvm<B: CommandBackend + ?Sized>(
    backend: &mut B,
    value: u64,
    dest_va: u64,
    dest_cr3: u64,
    size: u64,
) -> bool {
    let slot = AlignedU64(value);
    let src_ptr = &raw const slot.0;
    let src_va = src_ptr.expose_provenance() as u64;
    let src_cr3 = backend.curr_cr3();
    let ok = backend.virt_copy(src_cr3, src_va, dest_cr3, dest_va, size);
    let _ = core::hint::black_box(src_ptr);
    ok
}

fn process_fl<B: CommandBackend + ?Sized>(backend: &mut B) {
    let mut buf = vec![LogEntry::default(); RING_CAPACITY];
    let n = backend.flush_logs(&mut buf).min(buf.len());
    if n == 0 {
        emit_log_line(backend, format_args!("no logs"));
        return;
    }

    emit_log_line(backend, format_args!("flushed {n} log(s)"));
    for (i, entry) in buf.iter().take(n).enumerate() {
        let mut e = *entry;
        // Stub pushed the caller's rcx before clobbering it; recover the real value.
        e.regs.rcx = e.stack_data[0];

        let r = &e.regs;
        emit_log_line(
            backend,
            format_args!("[{i}] rip=0x{:016X} cr3=0x{:016X}", e.rip, e.cr3),
        );
        emit_log_line(
            backend,
            format_args!(
                "  rax=0x{:016X}  rbx=0x{:016X}  rcx=0x{:016X}  rdx=0x{:016X}",
                r.rax, r.rbx, r.rcx, r.rdx
            ),
        );
        emit_log_line(
            backend,
            format_args!(
                "  rsi=0x{:016X}  rdi=0x{:016X}  rbp=0x{:016X}  rsp=0x{:016X}",
                r.rsi, r.rdi, r.rbp, r.rsp
            ),
        );
        emit_log_line(
            backend,
            format_args!(
                "  r8 =0x{:016X}  r9 =0x{:016X}  r10=0x{:016X}  r11=0x{:016X}",
                r.r8, r.r9, r.r10, r.r11
            ),
        );
        emit_log_line(
            backend,
            format_args!(
                "  r12=0x{:016X}  r13=0x{:016X}  r14=0x{:016X}  r15=0x{:016X}",
                r.r12, r.r13, r.r14, r.r15
            ),
        );
        emit_log_line(
            backend,
            format_args!(
                "  stack: 0x{:016X} 0x{:016X} 0x{:016X} 0x{:016X}",
                e.stack_data[1], e.stack_data[2], e.stack_data[3], e.stack_data[4]
            ),
        );
    }
}

fn process_lkm<B: CommandBackend + ?Sized>(backend: &mut B) {
    let bytes = display::format_modules(backend.kernel_state());
    if !bytes.is_empty() {
        backend.write_stdout(&bytes);
    }
}

fn process_kme<B: CommandBackend + ?Sized>(backend: &mut B, module_name: &str) {
    let bytes = display::format_exports(backend.kernel_state(), module_name.as_bytes());
    if !bytes.is_empty() {
        backend.write_stdout(&bytes);
    }
}

fn process_dkm<B: CommandBackend + ?Sized>(
    backend: &mut B,
    module_name: &str,
    output_directory: &str,
) {
    let Some(base) = backend
        .kernel_state()
        .modules_list
        .get(module_name.as_bytes())
        .map(|info| info.base)
    else {
        emit_log_line(backend, format_args!("module not found"));
        return;
    };

    let path = format!("{output_directory}\\dump_{module_name}");
    if backend.dump_to_disk(Path::new(&path), base) {
        emit_log_line(backend, format_args!("dumped to '{path}'"));
    } else {
        emit_log_line(backend, format_args!("failed to dump to '{path}'"));
    }
}

fn emit_session_status_lines<B: CommandBackend + ?Sized>(
    backend: &mut B,
    status: &SessionStatus,
) {
    emit_log_line(
        backend,
        format_args!(
            "session: active pid={} cr3=0x{:016x} eprocess=0x{:016x} creation_time=0x{:016x}",
            status.pid, status.cr3, status.eprocess, status.creation_time
        ),
    );
    emit_log_line(
        backend,
        format_args!(
            "main_module: '{}' base=0x{:016X} size=0x{:X} path='{}'",
            status.main_module.name,
            status.main_module.base,
            status.main_module.size,
            status.main_module.path
        ),
    );
    let thread_desc = match status.suspended_tid {
        Some(tid) => format!("tid={tid}"),
        None => "none".to_string(),
    };
    emit_log_line(
        backend,
        format_args!(
            "counts: modules={} regions={} mapped_modules={} loaded_modules={} thread_guard={}",
            status.module_count,
            status.region_count,
            status.mapped_module_count,
            status.loaded_module_count,
            thread_desc
        ),
    );
}

fn process_sopen<B: CommandBackend + ?Sized>(
    backend: &mut B,
    target: &SessionOpenTarget,
) -> i32 {
    let pid = match target {
        SessionOpenTarget::Pid(pid) => *pid,
        SessionOpenTarget::Name(name) => match backend.resolve_process_name(name) {
            Ok(pid) => pid,
            Err(err) => {
                emit_log_line(backend, format_args!("sopen: {err}"));
                return 1;
            }
        },
    };

    match backend.session_open(pid) {
        Ok(status) => {
            emit_log_line(
                backend,
                format_args!(
                    "session opened: pid={} cr3=0x{:016x} eprocess=0x{:016x} main='{}' base=0x{:016X} modules={}",
                    status.pid,
                    status.cr3,
                    status.eprocess,
                    status.main_module.name,
                    status.main_module.base,
                    status.module_count
                ),
            );
            0
        }
        Err(err) => {
            emit_log_line(backend, format_args!("sopen: {err}"));
            1
        }
    }
}

fn process_sclose<B: CommandBackend + ?Sized>(backend: &mut B) -> i32 {
    let report = backend.session_close();
    if report.already_closed {
        emit_log_line(backend, format_args!("session already closed"));
        return 0;
    }

    emit_log_line(
        backend,
        format_args!(
            "session closed: process_alive={} skipped_remote_ops={} thread_restored={} mapped_modules={} unloaded_modules={} freed_regions={}",
            report.process_alive,
            report.skipped_remote_ops,
            report.thread_restored,
            report.mapped_modules.len(),
            report.unloaded_modules.len(),
            report.freed_regions.len()
        ),
    );
    if !report.errors.is_empty() {
        for err in &report.errors {
            emit_log_line(backend, format_args!("sclose: error: {err}"));
        }
        return 1;
    }
    0
}

fn process_sstatus<B: CommandBackend + ?Sized>(backend: &mut B) -> i32 {
    match backend.session_status() {
        Some(status) => {
            emit_session_status_lines(backend, &status);
            0
        }
        None => {
            emit_log_line(backend, format_args!("session: none (closed)"));
            0
        }
    }
}

fn process_smod<B: CommandBackend + ?Sized>(
    backend: &mut B,
    module_name: Option<&str>,
    refresh: bool,
) -> i32 {
    if refresh
        && let Err(err) = backend.session_refresh_modules()
    {
        emit_log_line(backend, format_args!("smod: {err}"));
        return 1;
    }

    if let Some(name) = module_name {
        match backend.session_resolve_module(name) {
            Ok(m) => {
                emit_log_line(
                    backend,
                    format_args!(
                        "'{}' base=0x{:016X} size=0x{:X} path='{}'",
                        m.name, m.base, m.size, m.path
                    ),
                );
                0
            }
            Err(err) => {
                emit_log_line(backend, format_args!("smod: {err}"));
                1
            }
        }
    } else {
        match backend.session_modules() {
            Ok(mods) => {
                for m in &mods {
                    emit_log_line(
                        backend,
                        format_args!(
                            "'{}' base=0x{:016X} size=0x{:X} path='{}'",
                            m.name, m.base, m.size, m.path
                        ),
                    );
                }
                emit_log_line(backend, format_args!("module count: {}", mods.len()));
                0
            }
            Err(err) => {
                emit_log_line(backend, format_args!("smod: {err}"));
                1
            }
        }
    }
}

fn process_sexp<B: CommandBackend + ?Sized>(
    backend: &mut B,
    module: &str,
    symbol: &str,
) -> i32 {
    match backend.session_resolve_export(module, symbol) {
        Ok(va) => {
            emit_log_line(backend, format_args!("{module}!{symbol} = 0x{va:016X}"));
            0
        }
        Err(err) => {
            emit_log_line(backend, format_args!("sexp: {err}"));
            1
        }
    }
}

fn process_sread<B: CommandBackend + ?Sized>(
    backend: &mut B,
    addr: u64,
    size: usize,
    out_path: Option<&str>,
    compact: bool,
) -> i32 {
    let mut buf = Vec::new();
    if buf.try_reserve_exact(size).is_err() {
        emit_log_line(
            backend,
            format_args!("sread: failed to allocate local buffer ({size} bytes)"),
        );
        return 1;
    }
    buf.resize(size, 0u8);

    if let Err(err) = backend.session_read_memory(addr, &mut buf) {
        emit_log_line(backend, format_args!("sread: {err}"));
        return 1;
    }

    if let Some(path) = out_path {
        if let Err(err) = backend.write_file_bytes(Path::new(path), &buf) {
            emit_log_line(backend, format_args!("sread: {err}"));
            return 1;
        }
        emit_log_line(
            backend,
            format_args!("read {} byte(s) from 0x{addr:016x} -> '{path}'", buf.len()),
        );
        return 0;
    }

    if compact {
        let hex = format_hex_compact(&buf);
        emit_log_line(backend, format_args!("hex: {hex}"));
    } else {
        for line in format_hex_dump(addr, &buf) {
            emit_log_line(backend, format_args!("{line}"));
        }
    }
    0
}

fn process_swrite<B: CommandBackend + ?Sized>(
    backend: &mut B,
    addr: u64,
    source: &SessionWriteSource,
) -> i32 {
    let owned_file_bytes;
    let payload: &[u8] = match source {
        SessionWriteSource::Hex(bytes) => bytes.as_slice(),
        SessionWriteSource::File(path) => match backend.read_file_bytes(Path::new(path)) {
            Ok(bytes) => {
                if bytes.is_empty() {
                    emit_log_line(backend, format_args!("swrite: input file '{path}' is empty"));
                    return 1;
                }
                if bytes.len() > MAX_CLI_MEM_OP_SIZE {
                    emit_log_line(
                        backend,
                        format_args!(
                            "swrite: input file '{path}' size {} exceeds maximum of {MAX_CLI_MEM_OP_SIZE} bytes",
                            bytes.len()
                        ),
                    );
                    return 1;
                }
                owned_file_bytes = bytes;
                owned_file_bytes.as_slice()
            }
            Err(err) => {
                emit_log_line(backend, format_args!("swrite: {err}"));
                return 1;
            }
        },
    };

    match backend.session_write_memory(addr, payload) {
        Ok(()) => {
            emit_log_line(
                backend,
                format_args!("wrote {} byte(s) to 0x{addr:016x}", payload.len()),
            );
            0
        }
        Err(err) => {
            emit_log_line(backend, format_args!("swrite: {err}"));
            1
        }
    }
}

fn process_salloc<B: CommandBackend + ?Sized>(
    backend: &mut B,
    preferred_base: u64,
    size: usize,
    protect: u32,
) -> i32 {
    match backend.session_alloc_region(preferred_base, size, protect) {
        Ok(base) => {
            let prot_str = format_page_protect(protect);
            emit_log_line(
                backend,
                format_args!(
                    "allocated region: base=0x{base:016x} size=0x{size:x} protect={prot_str}"
                ),
            );
            0
        }
        Err(err) => {
            emit_log_line(backend, format_args!("salloc: {err}"));
            1
        }
    }
}

fn process_sprot<B: CommandBackend + ?Sized>(
    backend: &mut B,
    base: u64,
    offset: usize,
    len: Option<usize>,
    protect: u32,
) -> i32 {
    match backend.session_protect_region(base, offset, len, protect) {
        Ok(old_protect) => {
            let old_str = format_page_protect(old_protect);
            let new_str = format_page_protect(protect);
            emit_log_line(
                backend,
                format_args!(
                    "protected region: base=0x{base:016x} old={old_str} new={new_str}"
                ),
            );
            0
        }
        Err(err) => {
            emit_log_line(backend, format_args!("sprot: {err}"));
            1
        }
    }
}

fn process_sfree<B: CommandBackend + ?Sized>(backend: &mut B, base: u64) -> i32 {
    match backend.session_free_region(base) {
        Ok(()) => {
            emit_log_line(backend, format_args!("freed region: base=0x{base:016x}"));
            0
        }
        Err(err) => {
            emit_log_line(backend, format_args!("sfree: {err}"));
            1
        }
    }
}

fn process_sload<B: CommandBackend + ?Sized>(
    backend: &mut B,
    path: &str,
    mode: InvokeMode,
    timeout_ms: u32,
) -> i32 {
    match backend.session_load_module(path, mode, timeout_ms) {
        Ok(rec) => {
            emit_log_line(
                backend,
                format_args!(
                    "loaded module: '{}' handle=0x{:016x} path='{}'",
                    rec.name, rec.handle, rec.path
                ),
            );
            0
        }
        Err(err) => {
            emit_log_line(backend, format_args!("sload: {err}"));
            1
        }
    }
}

fn process_sunload<B: CommandBackend + ?Sized>(
    backend: &mut B,
    name: &str,
    mode: InvokeMode,
    timeout_ms: u32,
) -> i32 {
    match backend.session_unload_module(name, mode, timeout_ms) {
        Ok(rec) => {
            emit_log_line(
                backend,
                format_args!(
                    "unloaded module: '{}' handle=0x{:016x}",
                    rec.name, rec.handle
                ),
            );
            0
        }
        Err(err) => {
            emit_log_line(backend, format_args!("sunload: {err}"));
            1
        }
    }
}

fn process_smap<B: CommandBackend + ?Sized>(
    backend: &mut B,
    path: &str,
    opts: MapImageOptions,
) -> i32 {
    if backend.session_status().is_none() {
        emit_log_line(backend, format_args!("smap: {}", SessionError::NoActiveSession));
        return 1;
    }

    let bytes = match backend.read_file_bytes(Path::new(path)) {
        Ok(bytes) => {
            if bytes.is_empty() {
                emit_log_line(backend, format_args!("smap: input file '{path}' is empty"));
                return 1;
            }
            bytes
        }
        Err(err) => {
            emit_log_line(backend, format_args!("smap: {err}"));
            return 1;
        }
    };

    match backend.session_map_image(path, &bytes, opts) {
        Ok(info) => {
            let entry = info.entry_va.unwrap_or(0);
            match (info.attached, info.entry_result) {
                (true, Some(res)) => {
                    emit_log_line(
                        backend,
                        format_args!(
                            "mapped image: '{}' base=0x{:016x} size=0x{:x} entry=0x{:016x} relocs={} imports={} tls_callbacks={} initialized=true entry_result=0x{:x} path='{}'",
                            info.name,
                            info.base,
                            info.size,
                            entry,
                            info.reloc_count,
                            info.import_count,
                            info.tls_callbacks.len(),
                            res,
                            info.path
                        ),
                    );
                }
                _ => {
                    emit_log_line(
                        backend,
                        format_args!(
                            "mapped image: '{}' base=0x{:016x} size=0x{:x} entry=0x{:016x} relocs={} imports={} tls_callbacks={} initialized={} path='{}'",
                            info.name,
                            info.base,
                            info.size,
                            entry,
                            info.reloc_count,
                            info.import_count,
                            info.tls_callbacks.len(),
                            info.attached,
                            info.path
                        ),
                    );
                }
            }
            0
        }
        Err(err) => {
            emit_log_line(backend, format_args!("smap: {err}"));
            1
        }
    }
}

fn process_sunmap<B: CommandBackend + ?Sized>(
    backend: &mut B,
    target: &SessionUnmapTarget,
    opts: UnmapImageOptions,
) -> i32 {
    match backend.session_unmap_image(target.as_unmap_target(), opts) {
        Ok(info) => {
            let detached = info.attached && opts.run_detach;
            emit_log_line(
                backend,
                format_args!(
                    "unmapped image: '{}' base=0x{:016x} detached={detached}",
                    info.name, info.base
                ),
            );
            0
        }
        Err(err) => {
            emit_log_line(backend, format_args!("sunmap: {err}"));
            1
        }
    }
}

fn emit_allocs_list<B: CommandBackend + ?Sized>(backend: &mut B, regions: &[RegionSnapshot]) {
    if regions.is_empty() {
        emit_log_line(backend, format_args!("allocations: none"));
        return;
    }
    emit_log_line(backend, format_args!("allocations ({}):", regions.len()));
    for (idx, r) in regions.iter().enumerate() {
        let prot_str = format_page_protect(r.protect);
        emit_log_line(
            backend,
            format_args!(
                "  [{idx}] base=0x{:016x} size=0x{:x} protect={prot_str}",
                r.base, r.size
            ),
        );
    }
}

fn emit_loaded_list<B: CommandBackend + ?Sized>(backend: &mut B, loaded: &[LoadedModuleRecord]) {
    if loaded.is_empty() {
        emit_log_line(backend, format_args!("loaded modules: none"));
        return;
    }
    emit_log_line(backend, format_args!("loaded modules ({}):", loaded.len()));
    for (idx, m) in loaded.iter().enumerate() {
        emit_log_line(
            backend,
            format_args!(
                "  [{idx}] '{}' handle=0x{:016x} path='{}'",
                m.name, m.handle, m.path
            ),
        );
    }
}

fn emit_mapped_list<B: CommandBackend + ?Sized>(backend: &mut B, mapped: &[MappedModuleInfo]) {
    if mapped.is_empty() {
        emit_log_line(backend, format_args!("mapped images: none"));
        return;
    }
    emit_log_line(backend, format_args!("mapped images ({}):", mapped.len()));
    for (idx, m) in mapped.iter().enumerate() {
        let entry = m.entry_va.unwrap_or(0);
        emit_log_line(
            backend,
            format_args!(
                "  [{idx}] '{}' base=0x{:016x} size=0x{:x} entry=0x{:016x} initialized={} path='{}'",
                m.name, m.base, m.size, entry, m.attached, m.path
            ),
        );
    }
}

fn process_slist<B: CommandBackend + ?Sized>(backend: &mut B, kind: SessionListKind) -> i32 {
    match kind {
        SessionListKind::Sessions => {
            match backend.session_status() {
                Some(status) => {
                    emit_log_line(
                        backend,
                        format_args!(
                            "sessions (1): pid={} cr3=0x{:016x} main='{}' regions={} mapped={} loaded={}",
                            status.pid,
                            status.cr3,
                            status.main_module.name,
                            status.region_count,
                            status.mapped_module_count,
                            status.loaded_module_count
                        ),
                    );
                }
                None => emit_log_line(backend, format_args!("sessions: none")),
            }
            0
        }
        SessionListKind::Allocs => match backend.session_regions() {
            Ok(regions) => {
                emit_allocs_list(backend, &regions);
                0
            }
            Err(err) => {
                emit_log_line(backend, format_args!("slist: {err}"));
                1
            }
        },
        SessionListKind::Modules => process_smod(backend, None, false),
        SessionListKind::Loaded => match backend.session_loaded_modules() {
            Ok(loaded) => {
                emit_loaded_list(backend, &loaded);
                0
            }
            Err(err) => {
                emit_log_line(backend, format_args!("slist: {err}"));
                1
            }
        },
        SessionListKind::Mapped => match backend.session_mapped_modules() {
            Ok(mapped) => {
                emit_mapped_list(backend, &mapped);
                0
            }
            Err(err) => {
                emit_log_line(backend, format_args!("slist: {err}"));
                1
            }
        },
        SessionListKind::All => {
            let Some(status) = backend.session_status() else {
                emit_log_line(backend, format_args!("sessions: none"));
                return 0;
            };
            emit_session_status_lines(backend, &status);
            match backend.session_regions() {
                Ok(regions) => emit_allocs_list(backend, &regions),
                Err(err) => {
                    emit_log_line(backend, format_args!("slist: {err}"));
                    return 1;
                }
            }
            match backend.session_mapped_modules() {
                Ok(mapped) => emit_mapped_list(backend, &mapped),
                Err(err) => {
                    emit_log_line(backend, format_args!("slist: {err}"));
                    return 1;
                }
            }
            match backend.session_loaded_modules() {
                Ok(loaded) => emit_loaded_list(backend, &loaded),
                Err(err) => {
                    emit_log_line(backend, format_args!("slist: {err}"));
                    return 1;
                }
            }
            0
        }
    }
}

fn is_lifecycle_command_prefix(command: &str) -> bool {
    let first = command
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches(['"', '\'']);
    SubcommandKind::from_str_ignore_case(first).is_some_and(SubcommandKind::is_lifecycle)
}

fn emit_lifecycle_error<B: CommandBackend + ?Sized>(
    backend: &mut B,
    cmd: &str,
    err: &LifecycleCommandError,
) {
    emit_log_line(backend, format_args!("{cmd}: {}", err.message));
    let tainted = backend.lifecycle_snapshot().tainted;
    let err_line = err.format_err_code_line(tainted);
    emit_log_line(backend, format_args!("{err_line}"));
}

fn process_lclaunch<B: CommandBackend + ?Sized>(
    backend: &mut B,
    spec: &LaunchSpec,
    policy: LifecyclePolicy,
    attach_timeout_ms: u32,
    dry_run: bool,
) -> i32 {
    if dry_run {
        return match backend.lifecycle_dry_run_launch(spec, policy, attach_timeout_ms) {
            Ok(plan) => {
                let line = format_launch_dry_run_plan(&plan);
                emit_log_line(backend, format_args!("{line}"));
                0
            }
            Err(err) => {
                emit_lifecycle_error(backend, "lclaunch", &err);
                1
            }
        };
    }

    match backend.lifecycle_launch(spec, policy, attach_timeout_ms) {
        Ok(snap) => {
            let phase = format_lifecycle_phase(snap.phase);
            let pid = snap.pid.unwrap_or(0);
            let tid = snap.primary_tid.unwrap_or(0);
            let (cr3, main_name) = snap
                .session
                .as_ref()
                .map_or((0u64, "<none>"), |s| (s.cr3, s.main_module.name.as_str()));
            emit_log_line(
                backend,
                format_args!(
                    "lifecycle launched: phase={phase} pid={pid} primary_tid={tid} cr3=0x{cr3:016x} main='{main_name}' terminate_on_close={} job={}",
                    policy.terminate_on_close, spec.kill_on_close_job
                ),
            );
            0
        }
        Err(err) => {
            emit_lifecycle_error(backend, "lclaunch", &err);
            1
        }
    }
}

fn process_lcattach<B: CommandBackend + ?Sized>(
    backend: &mut B,
    target: &AttachTarget,
    attach_timeout_ms: u32,
    dry_run: bool,
) -> i32 {
    if dry_run {
        return match backend.lifecycle_dry_run_attach(target, attach_timeout_ms) {
            Ok(plan) => {
                let line = format_attach_dry_run_plan(&plan);
                emit_log_line(backend, format_args!("{line}"));
                0
            }
            Err(err) => {
                emit_lifecycle_error(backend, "lcattach", &err);
                1
            }
        };
    }

    match backend.lifecycle_attach(target, attach_timeout_ms) {
        Ok(snap) => {
            let phase = format_lifecycle_phase(snap.phase);
            let pid = snap.pid.unwrap_or(0);
            let (cr3, main_name) = snap
                .session
                .as_ref()
                .map_or((0u64, "<none>"), |s| (s.cr3, s.main_module.name.as_str()));
            emit_log_line(
                backend,
                format_args!(
                    "lifecycle attached: phase={phase} pid={pid} cr3=0x{cr3:016x} main='{main_name}'"
                ),
            );
            0
        }
        Err(err) => {
            emit_lifecycle_error(backend, "lcattach", &err);
            1
        }
    }
}

fn process_lcload<B: CommandBackend + ?Sized>(
    backend: &mut B,
    spec: &ModuleLoadSpec,
    dry_run: bool,
) -> i32 {
    if dry_run {
        return match backend.lifecycle_dry_run_load(spec) {
            Ok(plan) => {
                let line = format_load_dry_run_plan(&plan);
                emit_log_line(backend, format_args!("{line}"));
                0
            }
            Err(err) => {
                emit_lifecycle_error(backend, "lcload", &err);
                1
            }
        };
    }

    match backend.lifecycle_load(spec) {
        Ok(ready) => {
            let sha_hex = format_sha256_hex(&ready.sha256);
            if spec.wait_for_ready {
                emit_log_line(
                    backend,
                    format_args!(
                        "lifecycle module ready: '{}' handle=0x{:016x} ready_event='{}' stop_event='{}' sha256={sha_hex}",
                        ready.record.name,
                        ready.record.handle,
                        ready.ready_event_name,
                        ready.stop_event_name
                    ),
                );
            } else {
                emit_log_line(
                    backend,
                    format_args!(
                        "lifecycle module ready: '{}' handle=0x{:016x} ready_event='{}' stop_event='{}' sha256={sha_hex} ready_wait=false",
                        ready.record.name,
                        ready.record.handle,
                        ready.ready_event_name,
                        ready.stop_event_name
                    ),
                );
            }
            0
        }
        Err(err) => {
            emit_lifecycle_error(backend, "lcload", &err);
            1
        }
    }
}

fn process_lcprocs<B: CommandBackend + ?Sized>(
    backend: &mut B,
    filter: Option<&str>,
    include_all: bool,
) -> i32 {
    match backend.lifecycle_procs(filter, include_all) {
        Ok(procs) => {
            if procs.is_empty() {
                emit_log_line(backend, format_args!("processes: none"));
            } else {
                emit_log_line(backend, format_args!("processes ({}):", procs.len()));
                for proc in &procs {
                    let line = format_inspected_process(proc);
                    emit_log_line(backend, format_args!("{line}"));
                }
            }
            0
        }
        Err(err) => {
            emit_log_line(backend, format_args!("lcprocs: {}", err.message));
            let err_line = err.format_err_code_line(false);
            emit_log_line(backend, format_args!("{err_line}"));
            1
        }
    }
}

fn process_lcphase<B: CommandBackend + ?Sized>(backend: &mut B) -> i32 {
    let snap = backend.lifecycle_snapshot();
    let phase = format_lifecycle_phase(snap.phase);
    let pid_desc = snap
        .pid
        .map_or_else(|| "none".to_string(), |p| p.to_string());
    let tid_desc = snap
        .primary_tid
        .map_or_else(|| "none".to_string(), |t| t.to_string());
    let ct_desc = snap
        .creation_time
        .map_or_else(|| "none".to_string(), |c| format!("0x{c:016x}"));
    let exit_desc = snap
        .exit_code
        .map_or_else(|| "none".to_string(), |c| format!("0x{c:x}"));
    emit_log_line(
        backend,
        format_args!(
            "lifecycle: phase={phase} launched={} pid={pid_desc} primary_tid={tid_desc} creation_time={ct_desc} tainted={} exit_code={exit_desc}",
            snap.launched_by_controller, snap.tainted
        ),
    );
    if let Some(ref reason) = snap.taint_reason {
        emit_log_line(backend, format_args!("taint_reason: {reason}"));
    }
    if let Some(ref status) = snap.session {
        emit_session_status_lines(backend, status);
    } else {
        emit_log_line(backend, format_args!("session: none"));
    }
    if snap.ready_events.is_empty() {
        emit_log_line(backend, format_args!("ready_events: none"));
    } else {
        emit_log_line(
            backend,
            format_args!(
                "ready_events ({}): {}",
                snap.ready_events.len(),
                snap.ready_events.join(", ")
            ),
        );
    }
    if snap.stop_events.is_empty() {
        emit_log_line(backend, format_args!("stop_events: none"));
    } else {
        emit_log_line(
            backend,
            format_args!(
                "stop_events ({}): {}",
                snap.stop_events.len(),
                snap.stop_events.join(", ")
            ),
        );
    }
    0
}

fn process_lcevents<B: CommandBackend + ?Sized>(backend: &mut B) -> i32 {
    let events = backend.lifecycle_poll_events();
    if events.is_empty() {
        emit_log_line(backend, format_args!("lifecycle events: none"));
        return 0;
    }
    emit_log_line(backend, format_args!("lifecycle events ({}):", events.len()));
    for (idx, event) in events.iter().enumerate() {
        let formatted = format_lifecycle_event(event);
        emit_log_line(backend, format_args!("  [{idx}] {formatted}"));
    }
    0
}

fn process_lcteardown<B: CommandBackend + ?Sized>(backend: &mut B) -> i32 {
    let report = backend.lifecycle_teardown();
    if report.already_closed {
        emit_log_line(backend, format_args!("lifecycle already closed"));
        return 0;
    }

    let wait_desc = report
        .stop_wait_outcome
        .map_or_else(|| "none".to_string(), format_wait_outcome);
    emit_log_line(
        backend,
        format_args!(
            "lifecycle teardown: monitor_joined={} target_alive={} stop_signaled={} stop_wait={wait_desc} terminated_target={} job_closed={}",
            report.monitor_joined,
            report.target_alive,
            report.stop_signaled,
            report.terminated_target,
            report.job_closed
        ),
    );
    if let Some(ref sess) = report.session_report {
        emit_log_line(
            backend,
            format_args!(
                "session closed: process_alive={} skipped_remote_ops={} tainted={} skipped_tainted={} thread_restored={} mapped_modules={} unloaded_modules={} freed_regions={}",
                sess.process_alive,
                sess.skipped_remote_ops,
                sess.tainted,
                sess.skipped_tainted,
                sess.thread_restored,
                sess.mapped_modules.len(),
                sess.unloaded_modules.len(),
                sess.freed_regions.len()
            ),
        );
    }

    let mut had_error = false;
    let mut first_win32 = None;
    for err in &report.errors {
        if first_win32.is_none() {
            first_win32 = extract_win32_error(err);
        }
        emit_log_line(backend, format_args!("lcteardown: error: {err}"));
        had_error = true;
    }
    if let Some(ref sess) = report.session_report {
        for err in &sess.errors {
            if first_win32.is_none() {
                first_win32 = extract_win32_error(err);
            }
            emit_log_line(backend, format_args!("lcteardown: session error: {err}"));
            had_error = true;
        }
    }
    if had_error {
        let meta = LifecycleErrorMeta {
            code: "teardown_error",
            tainted: report.session_report.as_ref().is_some_and(|s| s.tainted),
            pids: Vec::new(),
            win32_error: first_win32,
        };
        emit_log_line(backend, format_args!("{}", meta.format_line()));
        1
    } else {
        0
    }
}

fn process_lccancel<B: CommandBackend + ?Sized>(backend: &mut B) -> i32 {
    match backend.lifecycle_cancel() {
        Ok(()) => {
            emit_log_line(backend, format_args!("lifecycle wait cancel signaled"));
            0
        }
        Err(err) => {
            emit_lifecycle_error(backend, "lccancel", &err);
            1
        }
    }
}

/// Dispatches a single debugger command line through an injectable [`CommandBackend`].
///
/// Mirrors `cmd.cpp::process`: empty strings return `0` without refreshing kernel modules;
/// legacy handlers report operation results through stdout and return `0` once dispatch
/// completes, returning nonzero on parse errors, failed `akh` hook-subsystem initialization,
/// or any session or lifecycle subcommand error.
pub fn process_with<B: CommandBackend + ?Sized>(backend: &mut B, command: &str) -> i32 {
    if command.is_empty() {
        return 0;
    }

    backend.parse_modules();
    let mut aliases = compile_aliases(backend.kernel_state());
    if let Some(status) = backend.session_status() {
        aliases.entry(b"session_cr3".to_vec()).or_insert(status.cr3);
        aliases
            .entry(b"session_eprocess".to_vec())
            .or_insert(status.eprocess);
        aliases
            .entry(b"session_base".to_vec())
            .or_insert(status.main_module.base);
        if let Ok(mods) = backend.session_modules() {
            for m in mods {
                aliases.entry(m.name.into_bytes()).or_insert(m.base);
            }
        }
        if let Ok(mapped) = backend.session_mapped_modules() {
            for m in mapped.into_iter().rev() {
                if m.name.is_empty() || m.base == 0 {
                    continue;
                }
                let key = m.name.as_bytes();
                if !aliases
                    .keys()
                    .any(|existing| existing.eq_ignore_ascii_case(key))
                {
                    aliases.insert(m.name.into_bytes(), m.base);
                }
            }
        }
    }

    let parsed = match parse_command(command, &aliases) {
        Ok(cmd) => cmd,
        Err(msg) => {
            emit_log_line(backend, format_args!("{msg}"));
            if is_lifecycle_command_prefix(command) {
                emit_log_line(backend, format_args!("err_code=invalid_arguments"));
            }
            return 1;
        }
    };

    match parsed {
        ParsedCommand::Help(sub) => {
            emit_help(backend, sub);
            0
        }
        ParsedCommand::Rgpm { pa, size } => {
            if let Some(value) = read_gpm(backend, pa, size) {
                emit_log_line(backend, format_args!("value: 0x{value:x}"));
            } else {
                emit_log_line(backend, format_args!("failed to read"));
            }
            0
        }
        ParsedCommand::Wgpm { pa, value, size } => {
            if write_gpm(backend, value, pa, size) {
                emit_log_line(backend, format_args!("success in write"));
            } else {
                emit_log_line(backend, format_args!("failed to write"));
            }
            0
        }
        ParsedCommand::Cgpm { dst, src, size } => {
            if backend.phys_copy(src, dst, size) {
                emit_log_line(backend, format_args!("success in copy"));
            } else {
                emit_log_line(backend, format_args!("failed to copy"));
            }
            0
        }
        ParsedCommand::Gvat { va, cr3 } => {
            let pa = backend.translate_va(cr3, va);
            emit_log_line(backend, format_args!("physical address: 0x{pa:x}"));
            0
        }
        ParsedCommand::Rgvm { va, cr3, size } => {
            if let Some(value) = read_gvm(backend, va, cr3, size) {
                emit_log_line(backend, format_args!("value: 0x{value:x}"));
            } else {
                emit_log_line(backend, format_args!("failed to read"));
            }
            0
        }
        ParsedCommand::Wgvm {
            va,
            cr3,
            value,
            size,
        } => {
            if write_gvm(backend, value, va, cr3, size) {
                emit_log_line(backend, format_args!("success in write at given address"));
            } else {
                emit_log_line(backend, format_args!("failed to write at given address"));
            }
            0
        }
        ParsedCommand::Cgvm {
            dst_va,
            dst_cr3,
            src_va,
            src_cr3,
            size,
        } => {
            if backend.virt_copy(src_cr3, src_va, dst_cr3, dst_va, size) {
                emit_log_line(backend, format_args!("success in copy"));
            } else {
                emit_log_line(backend, format_args!("failed to copy"));
            }
            0
        }
        ParsedCommand::Akh {
            va,
            script_text,
            script_file,
            mut pre,
            post,
            monitor,
        } => {
            if !backend.ensure_hooks_init() {
                emit_log_line(
                    backend,
                    format_args!("akh: hook subsystem initialization failed"),
                );
                return 1;
            }

            let script_bytes = if !script_text.is_empty() {
                backend.script_compile(&script_text, &aliases)
            } else if !script_file.is_empty() {
                backend.script_compile_file(Path::new(&script_file), &aliases)
            } else {
                Vec::new()
            };
            pre.extend_from_slice(&script_bytes);

            if backend.hook_install(va as usize, &pre, &post, monitor) {
                emit_log_line(backend, format_args!("success in hook"));
            } else {
                emit_log_line(backend, format_args!("failed to hook"));
            }
            0
        }
        ParsedCommand::Rkh { va } => {
            if backend.hook_remove(va as usize) {
                emit_log_line(backend, format_args!("success in hook removal"));
            } else {
                emit_log_line(backend, format_args!("failed to remove hook"));
            }
            0
        }
        ParsedCommand::Gva { value } => {
            emit_log_line(backend, format_args!("alias value: 0x{value:X}"));
            0
        }
        ParsedCommand::Hgpp { pa } => {
            if backend.hide_page(pa) {
                emit_log_line(backend, format_args!("success in hiding page"));
            } else {
                emit_log_line(backend, format_args!("failed to hide page"));
            }
            0
        }
        ParsedCommand::Fl => {
            process_fl(backend);
            0
        }
        ParsedCommand::Hfpc => {
            let pages = backend.rem_heap_size() / (PAGE_SIZE as usize);
            emit_log_line(backend, format_args!("heap free page count: {pages}"));
            0
        }
        ParsedCommand::Lkm => {
            process_lkm(backend);
            0
        }
        ParsedCommand::Kme { module_name } => {
            process_kme(backend, &module_name);
            0
        }
        ParsedCommand::Dkm {
            module_name,
            output_directory,
        } => {
            process_dkm(backend, &module_name, &output_directory);
            0
        }
        ParsedCommand::Sopen { target } => process_sopen(backend, &target),
        ParsedCommand::Sclose => process_sclose(backend),
        ParsedCommand::Sstatus => process_sstatus(backend),
        ParsedCommand::Smod {
            module_name,
            refresh,
        } => process_smod(backend, module_name.as_deref(), refresh),
        ParsedCommand::Sexp { module, symbol } => process_sexp(backend, &module, &symbol),
        ParsedCommand::Sread {
            addr,
            size,
            out_path,
            compact,
        } => process_sread(backend, addr, size, out_path.as_deref(), compact),
        ParsedCommand::Swrite { addr, source } => process_swrite(backend, addr, &source),
        ParsedCommand::Salloc {
            preferred_base,
            size,
            protect,
        } => process_salloc(backend, preferred_base, size, protect),
        ParsedCommand::Sprot {
            base,
            offset,
            len,
            protect,
        } => process_sprot(backend, base, offset, len, protect),
        ParsedCommand::Sfree { base } => process_sfree(backend, base),
        ParsedCommand::Sload {
            path,
            mode,
            timeout_ms,
        } => process_sload(backend, &path, mode, timeout_ms),
        ParsedCommand::Sunload {
            name,
            mode,
            timeout_ms,
        } => process_sunload(backend, &name, mode, timeout_ms),
        ParsedCommand::Smap { path, opts } => process_smap(backend, &path, opts),
        ParsedCommand::Sunmap { target, opts } => process_sunmap(backend, &target, opts),
        ParsedCommand::Slist { kind } => process_slist(backend, kind),
        ParsedCommand::LcLaunch {
            spec,
            policy,
            attach_timeout_ms,
            dry_run,
        } => process_lclaunch(backend, &spec, policy, attach_timeout_ms, dry_run),
        ParsedCommand::LcAttach {
            target,
            attach_timeout_ms,
            dry_run,
        } => process_lcattach(backend, &target, attach_timeout_ms, dry_run),
        ParsedCommand::LcLoad { spec, dry_run } => process_lcload(backend, &spec, dry_run),
        ParsedCommand::LcPhase => process_lcphase(backend),
        ParsedCommand::LcEvents => process_lcevents(backend),
        ParsedCommand::LcTeardown => process_lcteardown(backend),
        ParsedCommand::LcCancel => process_lccancel(backend),
        ParsedCommand::LcProcs {
            filter,
            include_all,
        } => process_lcprocs(backend, filter.as_deref(), include_all),
    }
}

/// Runs the interactive REPL loop over caller-supplied `input` and `backend`.
///
/// Prints `"> "` and flushes stdout before each line read, strips only the trailing line
/// ending (`\n` / `\r\n`), and terminates on EOF/read error or an exact untrimmed `"exit"`.
pub fn run_with<R: BufRead + ?Sized, B: CommandBackend + ?Sized>(
    input: &mut R,
    backend: &mut B,
) {
    let mut line = String::new();
    loop {
        backend.write_stdout(b"> ");
        backend.flush_stdout();

        line.clear();
        match input.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }

        if line.ends_with('\n') {
            line.pop();
            if line.ends_with('\r') {
                line.pop();
            }
        }

        if line == "exit" {
            break;
        }

        let _ = process_with(backend, &line);
    }
}

fn panic_payload_message(payload: &(dyn Any + Send)) -> Option<&str> {
    if let Some(s) = payload.downcast_ref::<&'static str>() {
        Some(*s)
    } else if let Some(s) = payload.downcast_ref::<String>() {
        Some(s.as_str())
    } else {
        None
    }
}

enum BridgePreCancel {
    None,
    Signaled,
    Armed(Arc<AtomicBool>),
    Error(LifecycleCommandError),
}

enum BridgeInput {
    Request {
        request: bridge_protocol::Request,
        cancelable: bool,
        teardown: bool,
        pre_cancel: BridgePreCancel,
    },
    ReadError,
    TransportPanic(Option<String>),
}

/// Classifies a bridge command byte slice for out-of-band cancellation coordination on the stdin
/// reader thread: `(is_live_cancel, is_cancelable_lifecycle_op, is_teardown)`.
fn classify_bridge_command(cmd_bytes: &[u8]) -> (bool, bool, bool) {
    let Ok(cmd_str) = std::str::from_utf8(cmd_bytes) else {
        return (false, false, false);
    };
    let Ok(tokens) = tokenize(cmd_str) else {
        return (false, false, false);
    };
    let Some(first) = tokens.first() else {
        return (false, false, false);
    };
    let Some(kind) = SubcommandKind::from_str_ignore_case(first) else {
        return (false, false, false);
    };

    let (resolved, rest) = if kind == SubcommandKind::Lifecycle {
        let Some(action) = tokens.get(1) else {
            return (false, false, false);
        };
        let sub = if action.eq_ignore_ascii_case("launch") {
            SubcommandKind::LcLaunch
        } else if action.eq_ignore_ascii_case("attach") {
            SubcommandKind::LcAttach
        } else if action.eq_ignore_ascii_case("load") {
            SubcommandKind::LcLoad
        } else if action.eq_ignore_ascii_case("cancel") {
            SubcommandKind::LcCancel
        } else if action.eq_ignore_ascii_case("teardown")
            || action.eq_ignore_ascii_case("close")
            || action.eq_ignore_ascii_case("stop")
        {
            SubcommandKind::LcTeardown
        } else {
            return (false, false, false);
        };
        (sub, &tokens[2..])
    } else {
        (kind, &tokens[1..])
    };

    let has_flag_before_dd = |pred: &dyn Fn(&str) -> bool| -> bool {
        for tok in rest {
            if tok == "--" {
                break;
            }
            if pred(tok.as_str()) {
                return true;
            }
        }
        false
    };

    match resolved {
        SubcommandKind::LcCancel => (rest.is_empty(), false, false),
        SubcommandKind::LcLaunch | SubcommandKind::LcAttach | SubcommandKind::LcLoad => {
            let skipped = has_flag_before_dd(&|t| is_help_flag(t) || t.eq_ignore_ascii_case("--dry-run"));
            (false, !skipped, false)
        }
        SubcommandKind::LcTeardown => (false, false, rest.is_empty()),
        _ => (false, false, false),
    }
}

fn run_bridge_loop<R: Read + Send + ?Sized, B: CommandBackend + ?Sized>(
    input: &mut R,
    backend: &mut B,
) -> i32 {
    let shared_cancel = backend.lifecycle_shared_cancel();
    let in_flight_cancelable = Arc::new(AtomicUsize::new(0));
    let pending_teardowns = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = mpsc::channel::<BridgeInput>();

    let reader_cancel = shared_cancel.clone();
    let reader_cancelable = Arc::clone(&in_flight_cancelable);
    let reader_teardowns = Arc::clone(&pending_teardowns);

    std::thread::scope(|scope| {
        let _reader = scope.spawn(move || {
            let mut line = bridge_protocol::Line::default();
            loop {
                let read_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    bridge_protocol::read_line(input, &mut line)
                }));
                let status = match read_res {
                    Ok(st) => st,
                    Err(payload) => {
                        let msg = panic_payload_message(payload.as_ref()).map(str::to_owned);
                        let _ = tx.send(BridgeInput::TransportPanic(msg));
                        break;
                    }
                };

                match status {
                    bridge_protocol::ReadStatus::Eof => break,
                    bridge_protocol::ReadStatus::Error => {
                        let _ = tx.send(BridgeInput::ReadError);
                        break;
                    }
                    bridge_protocol::ReadStatus::Line => {}
                }

                let request = bridge_protocol::parse_request(&line);
                let is_exit = !request.id.is_empty()
                    && request.error.is_none()
                    && request.command == b"exit";

                let (is_live_cancel, cancelable, teardown) =
                    if !request.id.is_empty() && request.error.is_none() && !is_exit {
                        classify_bridge_command(&request.command)
                    } else {
                        (false, false, false)
                    };

                let mut pre_cancel = BridgePreCancel::None;
                if is_live_cancel
                    && reader_cancelable.load(Ordering::Acquire) > 0
                    && reader_teardowns.load(Ordering::Acquire) == 0
                    && let Some(ref sc) = reader_cancel
                {
                    match sc.cancel_or_arm() {
                        Ok(CancelTrigger::Signaled) => {
                            pre_cancel = BridgePreCancel::Signaled;
                        }
                        Ok(CancelTrigger::Armed(flag)) => {
                            pre_cancel = BridgePreCancel::Armed(flag);
                        }
                        Err(err) => {
                            pre_cancel = BridgePreCancel::Error(LifecycleCommandError::from(err));
                        }
                    }
                }

                if cancelable {
                    reader_cancelable.fetch_add(1, Ordering::AcqRel);
                }
                if teardown {
                    reader_teardowns.fetch_add(1, Ordering::AcqRel);
                }

                if tx
                    .send(BridgeInput::Request {
                        request,
                        cancelable,
                        teardown,
                        pre_cancel,
                    })
                    .is_err()
                {
                    break;
                }

                if is_exit {
                    // Stop reading immediately on `exit` so trailing bytes remain unconsumed.
                    break;
                }
            }
        });

        while let Ok(item) = rx.recv() {
            match item {
                BridgeInput::ReadError => {
                    emit_log_line(backend, format_args!("bridge: stdin read failed"));
                    backend.flush_all_streams();
                    return 74;
                }
                BridgeInput::TransportPanic(msg) => {
                    if let Some(msg) = msg {
                        emit_log_line(backend, format_args!("bridge: transport failed: {msg}"));
                    } else {
                        emit_log_line(
                            backend,
                            format_args!("bridge: transport failed with an unexpected exception"),
                        );
                    }
                    backend.flush_all_streams();
                    return 1;
                }
                BridgeInput::Request {
                    request,
                    cancelable,
                    teardown,
                    pre_cancel,
                } => {
                    if request.id.is_empty() {
                        // Invalid IDs have no safe correlation token; report without request framing.
                        if let Some(err_frame) = bridge_output::format_error(&request) {
                            backend.write_stdout(&err_frame);
                        }
                        backend.flush_all_streams();
                        continue;
                    }

                    backend.write_stdout(&bridge_output::format_begin(&request.id));
                    backend.flush_stdout();

                    let mut status = 0i32;
                    let mut exit = false;

                    if request.error.is_some() {
                        if let Some(err_frame) = bridge_output::format_error(&request) {
                            backend.write_stdout(&err_frame);
                        }
                        status = bridge_protocol::INVALID_REQUEST_STATUS;
                    } else if request.command == b"exit" {
                        exit = true;
                    } else {
                        let pre_handled = match pre_cancel {
                            BridgePreCancel::Signaled => {
                                emit_log_line(
                                    backend,
                                    format_args!("lifecycle wait cancel signaled"),
                                );
                                Some(0)
                            }
                            BridgePreCancel::Armed(consumed)
                                if consumed.load(Ordering::Acquire) =>
                            {
                                emit_log_line(
                                    backend,
                                    format_args!("lifecycle wait cancel signaled"),
                                );
                                Some(0)
                            }
                            BridgePreCancel::Error(err) => {
                                emit_lifecycle_error(backend, "lccancel", &err);
                                Some(1)
                            }
                            BridgePreCancel::None | BridgePreCancel::Armed(_) => None,
                        };

                        if let Some(code) = pre_handled {
                            status = code;
                        } else if let Ok(command_str) = std::str::from_utf8(&request.command) {
                            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                process_with(&mut *backend, command_str)
                            })) {
                                Ok(code) => status = code,
                                Err(payload) => {
                                    if let Some(msg) = panic_payload_message(payload.as_ref()) {
                                        emit_log_line(
                                            backend,
                                            format_args!("bridge: command failed: {msg}"),
                                        );
                                    } else {
                                        emit_log_line(
                                            backend,
                                            format_args!(
                                                "bridge: command failed with an unexpected exception"
                                            ),
                                        );
                                    }
                                    status = 1;
                                }
                            }
                        } else {
                            emit_log_line(
                                backend,
                                format_args!("bridge: command failed with an unexpected exception"),
                            );
                            status = 1;
                        }
                    }

                    if cancelable {
                        let prev = in_flight_cancelable.fetch_sub(1, Ordering::AcqRel);
                        if prev == 1
                            && let Some(ref sc) = shared_cancel
                        {
                            sc.clear_pending();
                        }
                    }
                    if teardown {
                        pending_teardowns.fetch_sub(1, Ordering::AcqRel);
                    }

                    backend.flush_all_streams();
                    backend.write_stdout(&bridge_output::format_end(&request.id, status));
                    backend.flush_stdout();

                    if exit {
                        return 0;
                    }
                }
            }
        }
        0
    })
}

/// Runs the framed bridge protocol loop over caller-supplied `input` and `backend`,
/// reading lines on a dedicated thread so `lccancel` can signal an in-flight lifecycle wait
/// immediately while command execution and stdout framing remain strictly sequential.
pub fn run_bridge_with<R: Read + Send + ?Sized, B: CommandBackend + ?Sized>(
    input: &mut R,
    backend: &mut B,
) -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_bridge_loop(&mut *input, &mut *backend)
    })) {
        Ok(code) => code,
        Err(payload) => {
            if let Some(msg) = panic_payload_message(payload.as_ref()) {
                emit_log_line(backend, format_args!("bridge: transport failed: {msg}"));
            } else {
                emit_log_line(
                    backend,
                    format_args!("bridge: transport failed with an unexpected exception"),
                );
            }
            backend.flush_all_streams();
            1
        }
    }
}

/// Parses and dispatches a single debugger command line against live native state.
///
/// # Safety
/// Caller must ensure the compatible `hyperv-attachment` hypervisor is active and that
/// `hooks`, `arena`, `sessions`, `lifecycle`, and `kernel` satisfy all hypercall,
/// kernel-memory, aliasing, and lifetime contracts for `command`.
pub unsafe fn process(
    hooks: &mut HookManager,
    arena: &mut HookArena,
    sessions: &mut SessionManager,
    lifecycle: &mut LifecycleController,
    kernel: &mut KernelState,
    command: &str,
) -> i32 {
    // SAFETY: Forwarded from caller contract.
    let mut backend = unsafe { NativeBackend::new(hooks, arena, sessions, lifecycle, kernel) };
    process_with(&mut backend, command)
}

/// Runs the interactive debugger REPL on `stdin`/`stdout` until EOF or exact untrimmed `"exit"`.
///
/// # Safety
/// Caller must ensure the compatible `hyperv-attachment` hypervisor is active and that
/// `hooks`, `arena`, `sessions`, `lifecycle`, and `kernel` satisfy all hypercall,
/// kernel-memory, aliasing, and lifetime contracts for any command entered interactively.
pub unsafe fn run(
    hooks: &mut HookManager,
    arena: &mut HookArena,
    sessions: &mut SessionManager,
    lifecycle: &mut LifecycleController,
    kernel: &mut KernelState,
) {
    // SAFETY: Forwarded from caller contract.
    let mut backend = unsafe { NativeBackend::new(hooks, arena, sessions, lifecycle, kernel) };
    let stdin = io::stdin();
    let mut input = stdin.lock();
    run_with(&mut input, &mut backend);
}

/// Runs the framed bridge protocol loop on `stdin`/`stdout`.
///
/// # Safety
/// Caller must ensure the compatible `hyperv-attachment` hypervisor is active and that
/// `hooks`, `arena`, `sessions`, `lifecycle`, and `kernel` satisfy all hypercall,
/// kernel-memory, aliasing, and lifetime contracts for any framed command received on `stdin`.
pub unsafe fn run_bridge(
    hooks: &mut HookManager,
    arena: &mut HookArena,
    sessions: &mut SessionManager,
    lifecycle: &mut LifecycleController,
    kernel: &mut KernelState,
) -> i32 {
    // SAFETY: Forwarded from caller contract.
    let mut backend = unsafe { NativeBackend::new(hooks, arena, sessions, lifecycle, kernel) };
    let mut stdin = io::stdin();
    run_bridge_with(&mut stdin, &mut backend)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::io::{self, Cursor, ErrorKind, Read};
    use std::path::{Path, PathBuf};

    use shared::guest_regs::GuestRegs;
    use shared::log::{LogEntry, RING_CAPACITY};

    use crate::nt::launch::LaunchSpec;
    use crate::nt::process::{
        InspectedProcess, ProcessAccessHint, ProcessArchitecture, ProcessModule,
    };
    use crate::nt::sync::WaitOutcome;
    use crate::sys::kernel::{KernelModule, KernelState};
    use crate::sys::lifecycle::{
        AttachDryRunPlan, AttachTarget, LaunchDryRunPlan, LifecycleEvent, LifecyclePhase,
        LifecyclePolicy, LifecycleSnapshot, LifecycleTeardownReport, LoadDryRunPlan,
        LoadedModuleReady, ModuleLoadSpec, SharedLifecycleCancel,
    };
    use crate::sys::session::{
        InvokeMode, LoadedModuleRecord, MapImageOptions, MappedModuleInfo, RegionSnapshot,
        SessionError, SessionState, SessionStatus, TeardownReport, UnmapImageOptions, UnmapTarget,
    };

    use super::lifecycle::LifecycleCommandError;
    use super::session::{
        ParsedSunmap, SessionListKind, SessionUnmapTarget, parse_list_kind, parse_smap,
        parse_sunmap,
    };
    use super::{
        CommandBackend, compile_aliases, parse_u8_radix, parse_u64_radix, process_with,
        run_bridge_with, run_with, tokenize,
    };

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Event {
        ParseModules,
        CurrCr3,
        TranslateVa {
            cr3: u64,
            va: u64,
        },
        PhysCopy {
            src: u64,
            dst: u64,
            size: u64,
        },
        VirtCopy {
            src_cr3: u64,
            src_va: u64,
            dst_cr3: u64,
            dst_va: u64,
            size: u64,
        },
        HidePage {
            pa: u64,
        },
        RemHeapSize,
        FlushLogs {
            len: usize,
        },
        EnsureHooksInit,
        ScriptCompile {
            src: String,
        },
        ScriptCompileFile {
            path: PathBuf,
        },
        HookInstall {
            target_va: usize,
            pre: Vec<u8>,
            post: Vec<u8>,
            monitor: bool,
        },
        HookRemove {
            target_va: usize,
        },
        DumpToDisk {
            path: PathBuf,
            mod_va: u64,
        },
        ResolveProcessName(String),
        SessionOpen(u32),
        SessionClose,
        SessionRefreshModules,
        SessionWrite {
            addr: u64,
            data: Vec<u8>,
        },
        SessionAlloc {
            preferred_base: u64,
            size: usize,
            protect: u32,
        },
        SessionProtect {
            base: u64,
            offset: usize,
            len: Option<usize>,
            new_protect: u32,
        },
        SessionFree(u64),
        SessionLoadModule {
            path: String,
            mode: InvokeMode,
            timeout_ms: u32,
        },
        SessionUnloadModule {
            name: String,
            mode: InvokeMode,
            timeout_ms: u32,
        },
        SessionMapImage {
            path: String,
            byte_len: usize,
            opts: MapImageOptions,
        },
        SessionUnmapImage {
            target: SessionUnmapTarget,
            opts: UnmapImageOptions,
        },
        LifecycleLaunch {
            spec: LaunchSpec,
            policy: LifecyclePolicy,
            attach_timeout_ms: u32,
        },
        LifecycleAttach {
            target: AttachTarget,
            attach_timeout_ms: u32,
        },
        LifecycleLoad {
            spec: ModuleLoadSpec,
        },
        LifecyclePollEvents,
        LifecycleTeardown,
        LifecycleCancel,
        ReadFile(PathBuf),
        WriteFile {
            path: PathBuf,
            len: usize,
        },
        FlushStdout,
        FlushAll,
    }

    struct MockBackend {
        kernel: KernelState,
        curr_cr3_val: u64,
        translate_va_result: Option<u64>,
        last_local_translation: Option<(u64, u64)>,
        local_mem_io: bool,
        phys_read_payload: Vec<u8>,
        virt_read_payload: Vec<u8>,
        captured_write_bytes: Vec<u8>,
        phys_copy_ok: bool,
        virt_copy_ok: bool,
        hide_page_ok: bool,
        rem_heap_bytes: usize,
        queued_logs: Vec<LogEntry>,
        ensure_hooks_ok: bool,
        hook_install_ok: bool,
        hook_remove_ok: bool,
        dump_ok: bool,
        use_real_script_compile: bool,
        mock_script_bytes: Vec<u8>,
        mock_script_file_bytes: Vec<u8>,
        panic_on_hide_page: Option<&'static str>,
        // Mock session state for pure CLI unit tests:
        process_names: HashMap<String, Result<u32, String>>,
        session_active: Option<SessionStatus>,
        session_open_err: Option<String>,
        session_close_errors: Vec<String>,
        session_modules: Vec<ProcessModule>,
        session_exports: HashMap<(String, String), u64>,
        session_mem: BTreeMap<u64, u8>,
        session_read_err: Option<String>,
        session_write_err: Option<String>,
        session_regions: Vec<RegionSnapshot>,
        next_alloc_base: u64,
        session_alloc_err: Option<String>,
        session_loaded: Vec<LoadedModuleRecord>,
        next_loaded_handle: u64,
        session_load_err: Option<String>,
        session_unload_err: Option<String>,
        session_mapped: Vec<MappedModuleInfo>,
        next_mapped_base: u64,
        session_map_err: Option<String>,
        session_unmap_err: Option<String>,
        mock_map_entry_rva: u32,
        mock_map_entry_result: u64,
        mock_map_relocs: usize,
        mock_map_imports: usize,
        mock_map_tls_callbacks: Vec<u64>,
        // Mock lifecycle state for pure CLI unit tests:
        lifecycle_phase: LifecyclePhase,
        lifecycle_launched: bool,
        lifecycle_policy: LifecyclePolicy,
        lifecycle_job: bool,
        lifecycle_pid: Option<u32>,
        lifecycle_primary_tid: Option<u32>,
        lifecycle_creation_time: Option<u64>,
        lifecycle_session: Option<SessionStatus>,
        lifecycle_tainted: bool,
        lifecycle_taint_reason: Option<String>,
        lifecycle_exit_code: Option<u32>,
        lifecycle_ready_events: Vec<String>,
        lifecycle_stop_events: Vec<String>,
        lifecycle_events: Vec<LifecycleEvent>,
        lifecycle_launch_err: Option<String>,
        lifecycle_attach_err: Option<String>,
        lifecycle_load_err: Option<String>,
        lifecycle_cancel_err: Option<String>,
        lifecycle_teardown_errors: Vec<String>,
        lifecycle_teardown_session_errors: Vec<String>,
        lifecycle_teardown_mapped: Vec<MappedModuleInfo>,
        lifecycle_canceled: bool,
        lifecycle_procs_list: Vec<InspectedProcess>,
        lifecycle_procs_err: Option<LifecycleCommandError>,
        mock_fs: Option<HashMap<PathBuf, Vec<u8>>>,
        stdout: Vec<u8>,
        events: Vec<Event>,
    }

    impl MockBackend {
        fn new() -> Self {
            let mut modules_list = HashMap::new();
            modules_list.insert(
                b"ntoskrnl.exe".to_vec(),
                KernelModule {
                    base: 0xFFFF_F800_0100_0000,
                    size: 0x00A0_0000,
                    exports: HashMap::from([
                        (b"NtClose".to_vec(), 0xFFFF_F800_0100_1110),
                        (b"PsGetCurrentProcess".to_vec(), 0xFFFF_F800_0100_2220),
                    ]),
                },
            );
            modules_list.insert(
                b"hal.dll".to_vec(),
                KernelModule {
                    base: 0xFFFF_F800_0200_0000,
                    size: 0x0008_0000,
                    exports: HashMap::new(),
                },
            );

            Self {
                kernel: KernelState {
                    user_cr3: 0x0000_0001_2345_6000,
                    kernel_cr3: 0x0000_0001_2345_6000,
                    modules_list,
                },
                curr_cr3_val: 0x0000_0001_2345_6000,
                translate_va_result: None,
                last_local_translation: None,
                local_mem_io: false,
                phys_read_payload: Vec::new(),
                virt_read_payload: Vec::new(),
                captured_write_bytes: Vec::new(),
                phys_copy_ok: true,
                virt_copy_ok: true,
                hide_page_ok: true,
                rem_heap_bytes: 42 * 4096,
                queued_logs: Vec::new(),
                ensure_hooks_ok: true,
                hook_install_ok: true,
                hook_remove_ok: true,
                dump_ok: true,
                use_real_script_compile: false,
                mock_script_bytes: Vec::new(),
                mock_script_file_bytes: Vec::new(),
                panic_on_hide_page: None,
                process_names: HashMap::new(),
                session_active: None,
                session_open_err: None,
                session_close_errors: Vec::new(),
                session_modules: Vec::new(),
                session_exports: HashMap::new(),
                session_mem: BTreeMap::new(),
                session_read_err: None,
                session_write_err: None,
                session_regions: Vec::new(),
                next_alloc_base: 0x0000_0200_0000_0000,
                session_alloc_err: None,
                session_loaded: Vec::new(),
                next_loaded_handle: 0x0000_7FF9_1000_0000,
                session_load_err: None,
                session_unload_err: None,
                session_mapped: Vec::new(),
                next_mapped_base: 0x0000_0200_1000_0000,
                session_map_err: None,
                session_unmap_err: None,
                mock_map_entry_rva: 0x1000,
                mock_map_entry_result: 1,
                mock_map_relocs: 0,
                mock_map_imports: 0,
                mock_map_tls_callbacks: Vec::new(),
                lifecycle_phase: LifecyclePhase::Idle,
                lifecycle_launched: false,
                lifecycle_policy: LifecyclePolicy::detach_on_close(),
                lifecycle_job: false,
                lifecycle_pid: None,
                lifecycle_primary_tid: None,
                lifecycle_creation_time: None,
                lifecycle_session: None,
                lifecycle_tainted: false,
                lifecycle_taint_reason: None,
                lifecycle_exit_code: None,
                lifecycle_ready_events: Vec::new(),
                lifecycle_stop_events: Vec::new(),
                lifecycle_events: Vec::new(),
                lifecycle_launch_err: None,
                lifecycle_attach_err: None,
                lifecycle_load_err: None,
                lifecycle_cancel_err: None,
                lifecycle_teardown_errors: Vec::new(),
                lifecycle_teardown_session_errors: Vec::new(),
                lifecycle_teardown_mapped: Vec::new(),
                lifecycle_canceled: false,
                lifecycle_procs_list: Vec::new(),
                lifecycle_procs_err: None,
                mock_fs: None,
                stdout: Vec::new(),
                events: Vec::new(),
            }
        }

        fn clear_trace(&mut self) {
            self.stdout.clear();
            self.events.clear();
            self.captured_write_bytes.clear();
            self.last_local_translation = None;
        }

        fn stdout_str(&self) -> &str {
            std::str::from_utf8(&self.stdout).expect("test stdout must be valid UTF-8")
        }

        fn take_stdout(&mut self) -> String {
            String::from_utf8(core::mem::take(&mut self.stdout))
                .expect("test stdout must be valid UTF-8")
        }
    }

    impl CommandBackend for MockBackend {
        fn curr_cr3(&mut self) -> u64 {
            self.events.push(Event::CurrCr3);
            self.curr_cr3_val
        }

        fn translate_va(&mut self, cr3: u64, va: u64) -> u64 {
            self.events.push(Event::TranslateVa { cr3, va });
            if let Some(fixed) = self.translate_va_result {
                return fixed;
            }
            if self.local_mem_io {
                assert_eq!(va % 8, 0, "local GPM stack buffer must be 8-byte aligned");
                let synthetic_gpa = 0x0000_0005_0000_0000 | (va & 0x0FFF);
                self.last_local_translation = Some((synthetic_gpa, va));
                return synthetic_gpa;
            }
            0x0000_0000_DEAD_BEE0
        }

        fn phys_copy(&mut self, src_phys: u64, dest_phys: u64, size: u64) -> bool {
            self.events.push(Event::PhysCopy {
                src: src_phys,
                dst: dest_phys,
                size,
            });
            if !self.phys_copy_ok {
                return false;
            }
            if self.local_mem_io && size > 0 {
                let len = usize::try_from(size).expect("local GPM size fits usize");
                assert!(len <= 8, "local GPM transfer must be <= 8 bytes");
                if let Some((gpa, local_va)) = self.last_local_translation {
                    if dest_phys == gpa {
                        assert_eq!(local_va % 8, 0);
                        let dst = core::ptr::with_exposed_provenance_mut::<u8>(local_va as usize);
                        // SAFETY: `read_gpm` exposes a live, 8-byte-aligned, zero-initialized
                        // 8-byte stack slot and `len <= 8`.
                        unsafe {
                            let initial = core::slice::from_raw_parts(dst.cast_const(), 8);
                            assert!(
                                initial.iter().all(|&b| b == 0),
                                "read_gpm stack buffer must be zero-initialized before phys_copy"
                            );
                            let out = core::slice::from_raw_parts_mut(dst, len);
                            out.copy_from_slice(&self.phys_read_payload[..len]);
                        }
                    } else if src_phys == gpa {
                        assert_eq!(local_va % 8, 0);
                        let src = core::ptr::with_exposed_provenance::<u8>(local_va as usize);
                        // SAFETY: `write_gpm` exposes a live, 8-byte-aligned, initialized
                        // 8-byte stack slot and `len <= 8`.
                        let bytes = unsafe { core::slice::from_raw_parts(src, len) };
                        self.captured_write_bytes = bytes.to_vec();
                    }
                }
            }
            true
        }

        fn virt_copy(
            &mut self,
            src_cr3: u64,
            src_va: u64,
            dest_cr3: u64,
            dest_va: u64,
            size: u64,
        ) -> bool {
            self.events.push(Event::VirtCopy {
                src_cr3,
                src_va,
                dst_cr3: dest_cr3,
                dst_va: dest_va,
                size,
            });
            if !self.virt_copy_ok {
                return false;
            }
            if self.local_mem_io && size > 0 {
                let len = usize::try_from(size).expect("local GVM size fits usize");
                assert!(len <= 8, "local GVM transfer must be <= 8 bytes");
                if dest_cr3 == self.curr_cr3_val && src_cr3 != self.curr_cr3_val {
                    assert_eq!(dest_va % 8, 0, "rgvm stack buffer must be 8-byte aligned");
                    let dst = core::ptr::with_exposed_provenance_mut::<u8>(dest_va as usize);
                    // SAFETY: `read_gvm` exposes a live, 8-byte-aligned, zero-initialized
                    // 8-byte stack slot and `len <= 8`.
                    unsafe {
                        let initial = core::slice::from_raw_parts(dst.cast_const(), 8);
                        assert!(
                            initial.iter().all(|&b| b == 0),
                            "read_gvm stack buffer must be zero-initialized before virt_copy"
                        );
                        let out = core::slice::from_raw_parts_mut(dst, len);
                        out.copy_from_slice(&self.virt_read_payload[..len]);
                    }
                } else if src_cr3 == self.curr_cr3_val && dest_cr3 != self.curr_cr3_val {
                    assert_eq!(src_va % 8, 0, "wgvm stack buffer must be 8-byte aligned");
                    let src = core::ptr::with_exposed_provenance::<u8>(src_va as usize);
                    // SAFETY: `write_gvm` exposes a live, 8-byte-aligned, initialized
                    // 8-byte stack slot and `len <= 8`.
                    let bytes = unsafe { core::slice::from_raw_parts(src, len) };
                    self.captured_write_bytes = bytes.to_vec();
                }
            }
            true
        }

        fn hide_page(&mut self, target_gpa: u64) -> bool {
            self.events.push(Event::HidePage { pa: target_gpa });
            if let Some(msg) = self.panic_on_hide_page.take() {
                panic!("{msg}");
            }
            self.hide_page_ok
        }

        fn rem_heap_size(&mut self) -> usize {
            self.events.push(Event::RemHeapSize);
            self.rem_heap_bytes
        }

        fn flush_logs(&mut self, out: &mut [LogEntry]) -> usize {
            let len = out.len();
            self.events.push(Event::FlushLogs { len });
            assert_eq!(len, RING_CAPACITY);
            assert_eq!(out.as_ptr().addr() % 8, 0);
            for entry in out.iter() {
                assert_eq!(*entry, LogEntry::default());
            }
            let count = self.queued_logs.len().min(len);
            out[..count].copy_from_slice(&self.queued_logs[..count]);
            count
        }

        fn parse_modules(&mut self) {
            self.events.push(Event::ParseModules);
        }

        fn kernel_state(&self) -> &KernelState {
            &self.kernel
        }

        fn ensure_hooks_init(&mut self) -> bool {
            self.events.push(Event::EnsureHooksInit);
            self.ensure_hooks_ok
        }

        fn hook_install(
            &mut self,
            target_va: usize,
            pre: &[u8],
            post: &[u8],
            monitor: bool,
        ) -> bool {
            self.events.push(Event::HookInstall {
                target_va,
                pre: pre.to_vec(),
                post: post.to_vec(),
                monitor,
            });
            self.hook_install_ok
        }

        fn hook_remove(&mut self, target_va: usize) -> bool {
            self.events.push(Event::HookRemove { target_va });
            self.hook_remove_ok
        }

        fn dump_to_disk(&mut self, path: &Path, mod_va: u64) -> bool {
            self.events.push(Event::DumpToDisk {
                path: path.to_path_buf(),
                mod_va,
            });
            self.dump_ok
        }

        fn script_compile(&mut self, src: &str, aliases: &super::alias::AliasMap) -> Vec<u8> {
            self.events.push(Event::ScriptCompile {
                src: src.to_string(),
            });
            if self.use_real_script_compile {
                crate::script::compile(src, aliases)
            } else {
                self.mock_script_bytes.clone()
            }
        }

        fn script_compile_file(&mut self, path: &Path, _aliases: &super::alias::AliasMap) -> Vec<u8> {
            self.events.push(Event::ScriptCompileFile {
                path: path.to_path_buf(),
            });
            self.mock_script_file_bytes.clone()
        }

        fn resolve_process_name(&mut self, name: &str) -> Result<u32, String> {
            self.events.push(Event::ResolveProcessName(name.to_string()));
            if let Some(res) = self.process_names.get(&name.to_ascii_lowercase()) {
                return res.clone();
            }
            Err(format!("no running process found matching '{name}'"))
        }

        fn session_open(&mut self, pid: u32) -> Result<SessionStatus, String> {
            self.events.push(Event::SessionOpen(pid));
            if let Some(err) = self.session_open_err.clone() {
                return Err(err);
            }
            if pid == 0 {
                return Err("process error: invalid target process id: 0".to_string());
            }
            if let Some(active) = self.session_active.as_ref() {
                return Err(format!(
                    "target session already active for pid={}",
                    active.pid
                ));
            }
            if self.session_modules.is_empty() {
                self.session_modules = vec![
                    ProcessModule {
                        base: 0x0000_7FF6_1000_0000,
                        size: 0x3000,
                        name: "target.exe".to_string(),
                        path: r"C:\Apps\target.exe".to_string(),
                    },
                    ProcessModule {
                        base: 0x0000_7FF8_2000_0000,
                        size: 0x3000,
                        name: "kernel32.dll".to_string(),
                        path: r"C:\Windows\System32\kernel32.dll".to_string(),
                    },
                ];
            }
            let status = SessionStatus {
                pid,
                creation_time: 0x01DB_0000_0000_0001,
                cr3: 0x0000_0001_4242_0000,
                eprocess: 0xFFFF_B400_1234_0000,
                main_module: self.session_modules[0].clone(),
                module_count: self.session_modules.len(),
                region_count: self.session_regions.len(),
                mapped_module_count: self.session_mapped.len(),
                loaded_module_count: self.session_loaded.len(),
                suspended_tid: None,
                state: SessionState::Active,
            };
            self.session_active = Some(status.clone());
            Ok(status)
        }

        fn session_close(&mut self) -> TeardownReport {
            self.events.push(Event::SessionClose);
            let Some(_) = self.session_active.take() else {
                return TeardownReport {
                    already_closed: true,
                    ..TeardownReport::default()
                };
            };
            let mapped_modules: Vec<MappedModuleInfo> =
                self.session_mapped.drain(..).rev().collect();
            let unloaded_modules: Vec<LoadedModuleRecord> =
                self.session_loaded.drain(..).rev().collect();
            let freed_regions: Vec<u64> = self
                .session_regions
                .drain(..)
                .rev()
                .map(|r| r.base)
                .collect();
            let errors = core::mem::take(&mut self.session_close_errors);
            TeardownReport {
                already_closed: false,
                process_alive: true,
                skipped_remote_ops: false,
                tainted: false,
                skipped_tainted: false,
                thread_restored: false,
                mapped_modules,
                unloaded_modules,
                freed_regions,
                errors,
            }
        }

        fn session_status(&self) -> Option<SessionStatus> {
            self.session_active.as_ref().map(|s| {
                let mut copy = s.clone();
                copy.module_count = self.session_modules.len();
                copy.region_count = self.session_regions.len();
                copy.mapped_module_count = self.session_mapped.len();
                copy.loaded_module_count = self.session_loaded.len();
                copy
            })
        }

        fn session_modules(&self) -> Result<Vec<ProcessModule>, String> {
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            Ok(self.session_modules.clone())
        }

        fn session_refresh_modules(&mut self) -> Result<Vec<ProcessModule>, String> {
            self.events.push(Event::SessionRefreshModules);
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            Ok(self.session_modules.clone())
        }

        fn session_resolve_module(&self, name: &str) -> Result<ProcessModule, String> {
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            self.session_modules
                .iter()
                .find(|m| m.name.eq_ignore_ascii_case(name))
                .cloned()
                .ok_or_else(|| format!("module not found in snapshot: {name}"))
        }

        fn session_resolve_export(&self, module: &str, symbol: &str) -> Result<u64, String> {
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            let key = (module.to_ascii_lowercase(), symbol.to_string());
            self.session_exports
                .get(&key)
                .copied()
                .ok_or_else(|| format!("export {symbol} not found in module {module}"))
        }

        fn session_read_memory(&self, addr: u64, out: &mut [u8]) -> Result<(), String> {
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            if let Some(err) = self.session_read_err.clone() {
                return Err(err);
            }
            for (i, slot) in out.iter_mut().enumerate() {
                let Some(byte_addr) = addr.checked_add(i as u64) else {
                    return Err(format!("target address span overflow: addr=0x{addr:016x}"));
                };
                *slot = self.session_mem.get(&byte_addr).copied().unwrap_or(0);
            }
            Ok(())
        }

        fn session_write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), String> {
            self.events.push(Event::SessionWrite {
                addr,
                data: data.to_vec(),
            });
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            if let Some(err) = self.session_write_err.clone() {
                return Err(err);
            }
            for (i, &b) in data.iter().enumerate() {
                let Some(byte_addr) = addr.checked_add(i as u64) else {
                    return Err(format!("target address span overflow: addr=0x{addr:016x}"));
                };
                self.session_mem.insert(byte_addr, b);
            }
            Ok(())
        }

        fn session_alloc_region(
            &mut self,
            preferred_base: u64,
            size: usize,
            protect: u32,
        ) -> Result<u64, String> {
            self.events.push(Event::SessionAlloc {
                preferred_base,
                size,
                protect,
            });
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            if let Some(err) = self.session_alloc_err.clone() {
                return Err(err);
            }
            let base = if preferred_base != 0 {
                preferred_base
            } else {
                let b = self.next_alloc_base;
                self.next_alloc_base += ((size as u64).max(0x1000)).next_multiple_of(0x10000);
                b
            };
            self.session_regions.push(RegionSnapshot {
                base,
                size,
                protect,
            });
            Ok(base)
        }

        fn session_protect_region(
            &mut self,
            base: u64,
            offset: usize,
            len: Option<usize>,
            new_protect: u32,
        ) -> Result<u32, String> {
            self.events.push(Event::SessionProtect {
                base,
                offset,
                len,
                new_protect,
            });
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            let Some(region) = self.session_regions.iter_mut().find(|r| r.base == base) else {
                return Err(format!(
                    "remote region 0x{base:016x} is not recorded in this session"
                ));
            };
            let eff_len = len.unwrap_or_else(|| region.size.saturating_sub(offset));
            if eff_len == 0 || offset.checked_add(eff_len).is_none_or(|end| end > region.size) {
                return Err(format!(
                    "remote subrange [0x{offset:x}..+0x{eff_len:x}) exceeds region size 0x{:x}",
                    region.size
                ));
            }
            let old = region.protect;
            if offset == 0 && eff_len == region.size {
                region.protect = new_protect;
            }
            Ok(old)
        }

        fn session_free_region(&mut self, base: u64) -> Result<(), String> {
            self.events.push(Event::SessionFree(base));
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            let Some(pos) = self.session_regions.iter().position(|r| r.base == base) else {
                return Err(format!(
                    "remote region 0x{base:016x} is not recorded in this session"
                ));
            };
            self.session_regions.remove(pos);
            Ok(())
        }

        fn session_regions(&self) -> Result<Vec<RegionSnapshot>, String> {
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            Ok(self.session_regions.clone())
        }

        fn session_load_module(
            &mut self,
            path: &str,
            mode: InvokeMode,
            timeout_ms: u32,
        ) -> Result<LoadedModuleRecord, String> {
            self.events.push(Event::SessionLoadModule {
                path: path.to_string(),
                mode,
                timeout_ms,
            });
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            if let Some(err) = self.session_load_err.clone() {
                return Err(err);
            }
            let name = path.rsplit(['\\', '/']).next().unwrap_or(path).to_string();
            let handle = self.next_loaded_handle;
            self.next_loaded_handle += 0x10000;
            let rec = LoadedModuleRecord {
                path: path.to_string(),
                name,
                handle,
            };
            self.session_loaded.push(rec.clone());
            Ok(rec)
        }

        fn session_unload_module(
            &mut self,
            name: &str,
            mode: InvokeMode,
            timeout_ms: u32,
        ) -> Result<LoadedModuleRecord, String> {
            self.events.push(Event::SessionUnloadModule {
                name: name.to_string(),
                mode,
                timeout_ms,
            });
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            if let Some(err) = self.session_unload_err.clone() {
                return Err(err);
            }
            let Some(pos) = self.session_loaded.iter().rposition(|m| {
                m.name.eq_ignore_ascii_case(name) || m.path.eq_ignore_ascii_case(name)
            }) else {
                return Err(format!(
                    "module {name} is not recorded as loaded by this session"
                ));
            };
            Ok(self.session_loaded.remove(pos))
        }

        fn session_loaded_modules(&self) -> Result<Vec<LoadedModuleRecord>, String> {
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            Ok(self.session_loaded.clone())
        }

        fn session_map_image(
            &mut self,
            path: &str,
            pe_bytes: &[u8],
            opts: MapImageOptions,
        ) -> Result<MappedModuleInfo, String> {
            self.events.push(Event::SessionMapImage {
                path: path.to_string(),
                byte_len: pe_bytes.len(),
                opts,
            });
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            if let Some(err) = self.session_map_err.clone() {
                return Err(err);
            }
            let name = path.rsplit(['\\', '/']).next().unwrap_or(path).to_string();
            let base = match opts.preferred_base {
                Some(b) if b != 0 => b,
                _ => {
                    let b = self.next_mapped_base;
                    self.next_mapped_base += 0x10000;
                    b
                }
            };
            let size = (pe_bytes.len().max(0x1000).next_multiple_of(0x1000)) as u32;
            let entry_rva = self.mock_map_entry_rva;
            let entry_va = (entry_rva != 0).then(|| base.wrapping_add(u64::from(entry_rva)));
            let has_initializer = entry_va.is_some() || !self.mock_map_tls_callbacks.is_empty();
            let attached = opts.run_entry && has_initializer;
            let entry_result =
                (opts.run_entry && entry_va.is_some()).then_some(self.mock_map_entry_result);
            let info = MappedModuleInfo {
                path: path.to_string(),
                name,
                size,
                base,
                alloc_size: size as usize,
                preferred_base: opts.preferred_base.unwrap_or(0x0000_0001_8000_0000),
                entry_rva,
                entry_va,
                tls_callbacks: self.mock_map_tls_callbacks.clone(),
                reloc_count: self.mock_map_relocs,
                import_count: self.mock_map_imports,
                attached,
                entry_result,
            };
            self.session_mapped.push(info.clone());
            Ok(info)
        }

        fn session_unmap_image(
            &mut self,
            target: UnmapTarget<'_>,
            opts: UnmapImageOptions,
        ) -> Result<MappedModuleInfo, String> {
            let owned_target = match target {
                UnmapTarget::Base(base) => SessionUnmapTarget::Base(base),
                UnmapTarget::Name(name) => SessionUnmapTarget::Name(name.to_string()),
            };
            self.events.push(Event::SessionUnmapImage {
                target: owned_target,
                opts,
            });
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            if let Some(err) = self.session_unmap_err.clone() {
                return Err(err);
            }
            let pos = match target {
                UnmapTarget::Base(base) => self.session_mapped.iter().rposition(|m| m.base == base),
                UnmapTarget::Name(name) if name.is_empty() => None,
                UnmapTarget::Name(name) => self.session_mapped.iter().rposition(|m| {
                    m.name.eq_ignore_ascii_case(name) || m.path.eq_ignore_ascii_case(name)
                }),
            };
            let Some(pos) = pos else {
                let target_desc = match target {
                    UnmapTarget::Base(base) => format!("0x{base:016x}"),
                    UnmapTarget::Name(name) => name.to_owned(),
                };
                return Err(SessionError::MappedModuleNotFound {
                    target: target_desc,
                }
                .to_string());
            };
            Ok(self.session_mapped.remove(pos))
        }

        fn session_mapped_modules(&self) -> Result<Vec<MappedModuleInfo>, String> {
            if self.session_active.is_none() {
                return Err("no active target session".to_string());
            }
            Ok(self.session_mapped.clone())
        }

        fn lifecycle_launch(
            &mut self,
            spec: &LaunchSpec,
            policy: LifecyclePolicy,
            attach_timeout_ms: u32,
        ) -> Result<LifecycleSnapshot, LifecycleCommandError> {
            self.events.push(Event::LifecycleLaunch {
                spec: spec.clone(),
                policy,
                attach_timeout_ms,
            });
            if self.lifecycle_phase == LifecyclePhase::Closed {
                self.lifecycle_phase = LifecyclePhase::Idle;
                self.lifecycle_pid = None;
                self.lifecycle_primary_tid = None;
                self.lifecycle_creation_time = None;
                self.lifecycle_session = None;
                self.lifecycle_tainted = false;
                self.lifecycle_taint_reason = None;
                self.lifecycle_exit_code = None;
                self.lifecycle_ready_events.clear();
                self.lifecycle_stop_events.clear();
                self.lifecycle_events.clear();
                self.lifecycle_canceled = false;
            }
            if self.lifecycle_phase != LifecyclePhase::Idle {
                return Err(LifecycleCommandError::from_message(
                    format!(
                        "invalid lifecycle phase: expected Idle, got {:?}",
                        self.lifecycle_phase
                    ),
                    self.lifecycle_tainted,
                ));
            }
            if let Some(err) = self.lifecycle_launch_err.clone() {
                self.lifecycle_phase = LifecyclePhase::Faulted;
                self.lifecycle_events.push(LifecycleEvent::Faulted {
                    reason: err.clone(),
                });
                return Err(LifecycleCommandError::from_message(
                    err,
                    self.lifecycle_tainted,
                ));
            }
            let pid = 6060;
            let tid = 6061;
            let ct = 0x01DB_6060_1234_5678;
            let main_name = spec
                .executable
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&spec.executable)
                .to_string();
            let sess = SessionStatus {
                pid,
                creation_time: ct,
                cr3: 0x0000_0001_6060_0000,
                eprocess: 0xFFFF_B400_6060_0000,
                main_module: ProcessModule {
                    base: 0x0000_7FF6_1000_0000,
                    size: 0x3000,
                    name: main_name.clone(),
                    path: spec.executable.clone(),
                },
                module_count: 2,
                region_count: 0,
                mapped_module_count: 0,
                loaded_module_count: 0,
                suspended_tid: None,
                state: SessionState::Active,
            };
            self.lifecycle_phase = LifecyclePhase::SessionReady;
            self.lifecycle_launched = true;
            self.lifecycle_policy = policy;
            self.lifecycle_job = spec.kill_on_close_job;
            self.lifecycle_pid = Some(pid);
            self.lifecycle_primary_tid = Some(tid);
            self.lifecycle_creation_time = Some(ct);
            self.lifecycle_session = Some(sess.clone());
            self.lifecycle_events.push(LifecycleEvent::ProcessLaunched {
                pid,
                primary_tid: tid,
                creation_time: ct,
            });
            self.lifecycle_events.push(LifecycleEvent::SessionEstablished {
                pid,
                cr3: sess.cr3,
                main_module: main_name,
            });
            Ok(self.lifecycle_snapshot())
        }

        fn lifecycle_attach(
            &mut self,
            target: &AttachTarget,
            attach_timeout_ms: u32,
        ) -> Result<LifecycleSnapshot, LifecycleCommandError> {
            self.events.push(Event::LifecycleAttach {
                target: target.clone(),
                attach_timeout_ms,
            });
            if self.lifecycle_phase == LifecyclePhase::Closed {
                self.lifecycle_phase = LifecyclePhase::Idle;
                self.lifecycle_pid = None;
                self.lifecycle_primary_tid = None;
                self.lifecycle_creation_time = None;
                self.lifecycle_session = None;
                self.lifecycle_tainted = false;
                self.lifecycle_taint_reason = None;
                self.lifecycle_exit_code = None;
                self.lifecycle_ready_events.clear();
                self.lifecycle_stop_events.clear();
                self.lifecycle_events.clear();
                self.lifecycle_canceled = false;
            }
            if self.lifecycle_phase != LifecyclePhase::Idle {
                return Err(LifecycleCommandError::from_message(
                    format!(
                        "invalid lifecycle phase: expected Idle, got {:?}",
                        self.lifecycle_phase
                    ),
                    self.lifecycle_tainted,
                ));
            }
            if let Some(err) = self.lifecycle_attach_err.clone() {
                self.lifecycle_phase = LifecyclePhase::Faulted;
                self.lifecycle_events.push(LifecycleEvent::Faulted {
                    reason: err.clone(),
                });
                return Err(LifecycleCommandError::from_message(
                    err,
                    self.lifecycle_tainted,
                ));
            }
            let pid = match target {
                AttachTarget::Pid(p) => *p,
                AttachTarget::Name(n) => {
                    match self.process_names.get(&n.to_ascii_lowercase()) {
                        Some(Ok(p)) => *p,
                        Some(Err(e)) => {
                            self.lifecycle_phase = LifecyclePhase::Faulted;
                            return Err(LifecycleCommandError::from_message(
                                e.clone(),
                                self.lifecycle_tainted,
                            ));
                        }
                        None => {
                            self.lifecycle_phase = LifecyclePhase::Faulted;
                            return Err(LifecycleCommandError::from_message(
                                format!("no running process found matching '{n}'"),
                                self.lifecycle_tainted,
                            ));
                        }
                    }
                }
            };
            let ct = 0x01DB_7070_0000_0001;
            let sess = SessionStatus {
                pid,
                creation_time: ct,
                cr3: 0x0000_0001_7070_0000,
                eprocess: 0xFFFF_B400_7070_0000,
                main_module: ProcessModule {
                    base: 0x0000_7FF6_2000_0000,
                    size: 0x3000,
                    name: "target.exe".to_string(),
                    path: r"C:\Apps\target.exe".to_string(),
                },
                module_count: 2,
                region_count: 0,
                mapped_module_count: 0,
                loaded_module_count: 0,
                suspended_tid: None,
                state: SessionState::Active,
            };
            self.lifecycle_phase = LifecyclePhase::SessionReady;
            self.lifecycle_launched = false;
            self.lifecycle_policy = LifecyclePolicy::detach_on_close();
            self.lifecycle_job = false;
            self.lifecycle_pid = Some(pid);
            self.lifecycle_primary_tid = None;
            self.lifecycle_creation_time = Some(ct);
            self.lifecycle_session = Some(sess.clone());
            self.lifecycle_events.push(LifecycleEvent::SessionEstablished {
                pid,
                cr3: sess.cr3,
                main_module: "target.exe".to_string(),
            });
            Ok(self.lifecycle_snapshot())
        }

        fn lifecycle_load(
            &mut self,
            spec: &ModuleLoadSpec,
        ) -> Result<LoadedModuleReady, LifecycleCommandError> {
            self.events.push(Event::LifecycleLoad { spec: spec.clone() });
            if !matches!(
                self.lifecycle_phase,
                LifecyclePhase::SessionReady | LifecyclePhase::Active
            ) {
                return Err(LifecycleCommandError::from_message(
                    format!(
                        "invalid lifecycle phase: expected SessionReady or Active, got {:?}",
                        self.lifecycle_phase
                    ),
                    self.lifecycle_tainted,
                ));
            }
            if let Some(err) = self.lifecycle_load_err.clone() {
                return Err(LifecycleCommandError::from_message(
                    err,
                    self.lifecycle_tainted,
                ));
            }
            if spec.wait_for_ready && self.lifecycle_canceled {
                self.lifecycle_tainted = true;
                self.lifecycle_taint_reason = Some("module ready wait canceled".to_string());
                self.lifecycle_phase = LifecyclePhase::Faulted;
                self.lifecycle_events.push(LifecycleEvent::Tainted {
                    reason: "module ready wait canceled".to_string(),
                });
                return Err(LifecycleCommandError::from_message(
                    "module ready wait canceled (session tainted)",
                    true,
                ));
            }
            let name = spec
                .path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&spec.path)
                .to_string();
            let handle = self.next_loaded_handle;
            self.next_loaded_handle += 0x10000;
            let pid = self.lifecycle_pid.unwrap_or(0);
            let idx = self.lifecycle_ready_events.len() + 1;
            let (ready_ev, stop_ev) = if spec.wait_for_ready {
                let r = spec
                    .ready_event_name
                    .clone()
                    .unwrap_or_else(|| format!("Local\\palepale_ready_{pid}_{idx}"));
                let s = spec
                    .stop_event_name
                    .clone()
                    .unwrap_or_else(|| format!("Local\\palepale_stop_{pid}_{idx}"));
                self.lifecycle_ready_events.push(r.clone());
                self.lifecycle_stop_events.push(s.clone());
                (r, s)
            } else {
                let s = spec.stop_event_name.clone().unwrap_or_default();
                if !s.is_empty() {
                    self.lifecycle_stop_events.push(s.clone());
                }
                (String::new(), s)
            };
            let sha = spec.expected_sha256.unwrap_or([0x42; 32]);
            let record = LoadedModuleRecord {
                path: spec.path.clone(),
                name: name.clone(),
                handle,
            };
            self.lifecycle_phase = LifecyclePhase::Active;
            if let Some(sess) = self.lifecycle_session.as_mut() {
                sess.loaded_module_count += 1;
            }
            self.lifecycle_events.push(LifecycleEvent::ModuleReady {
                name,
                handle,
                ready_event: ready_ev.clone(),
                stop_event: stop_ev.clone(),
            });
            Ok(LoadedModuleReady {
                record,
                ready_event_name: ready_ev,
                stop_event_name: stop_ev,
                sha256: sha,
            })
        }

        fn lifecycle_dry_run_launch(
            &self,
            spec: &LaunchSpec,
            policy: LifecyclePolicy,
            attach_timeout_ms: u32,
        ) -> Result<LaunchDryRunPlan, LifecycleCommandError> {
            if let Some(err) = self.lifecycle_launch_err.clone() {
                return Err(LifecycleCommandError::from_message(
                    err,
                    self.lifecycle_tainted,
                ));
            }
            Ok(LaunchDryRunPlan {
                executable: spec.executable.clone(),
                file_size: 0x3000,
                arch: ProcessArchitecture::X64,
                policy,
                kill_on_close_job: spec.kill_on_close_job,
                attach_timeout_ms,
                current_phase: self.lifecycle_phase,
            })
        }

        fn lifecycle_dry_run_attach(
            &self,
            target: &AttachTarget,
            attach_timeout_ms: u32,
        ) -> Result<AttachDryRunPlan, LifecycleCommandError> {
            if let Some(err) = self.lifecycle_attach_err.clone() {
                return Err(LifecycleCommandError::from_message(
                    err,
                    self.lifecycle_tainted,
                ));
            }
            let (pid, name) = match target {
                AttachTarget::Pid(p) => (*p, Some("target.exe".to_string())),
                AttachTarget::Name(n) => {
                    match self.process_names.get(&n.to_ascii_lowercase()) {
                        Some(Ok(p)) => (*p, Some(n.clone())),
                        Some(Err(e)) => {
                            return Err(LifecycleCommandError::from_message(
                                e.clone(),
                                self.lifecycle_tainted,
                            ));
                        }
                        None => {
                            return Err(LifecycleCommandError::from_message(
                                format!("no running process found matching '{n}'"),
                                self.lifecycle_tainted,
                            ));
                        }
                    }
                }
            };
            Ok(AttachDryRunPlan {
                pid,
                name,
                arch: ProcessArchitecture::X64,
                access: ProcessAccessHint::Ok,
                attach_timeout_ms,
                current_phase: self.lifecycle_phase,
            })
        }

        fn lifecycle_dry_run_load(
            &self,
            spec: &ModuleLoadSpec,
        ) -> Result<LoadDryRunPlan, LifecycleCommandError> {
            if let Some(err) = self.lifecycle_load_err.clone() {
                return Err(LifecycleCommandError::from_message(
                    err,
                    self.lifecycle_tainted,
                ));
            }
            let name = spec
                .path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&spec.path)
                .to_string();
            Ok(LoadDryRunPlan {
                path: spec.path.clone(),
                name,
                file_size: 0x3000,
                arch: ProcessArchitecture::X64,
                sha256: spec.expected_sha256.unwrap_or([0x42; 32]),
                sha256_verified: spec.expected_sha256.is_some(),
                wait_for_ready: spec.wait_for_ready,
                invoke_mode: spec.invoke_mode,
                load_timeout_ms: spec.load_timeout_ms,
                ready_timeout_ms: spec.ready_timeout_ms,
                ready_event_name: spec.ready_event_name.clone(),
                stop_event_name: spec.stop_event_name.clone(),
                current_phase: self.lifecycle_phase,
                pid: self.lifecycle_pid,
            })
        }

        fn lifecycle_procs(
            &self,
            filter: Option<&str>,
            include_all: bool,
        ) -> Result<Vec<InspectedProcess>, LifecycleCommandError> {
            if let Some(err) = self.lifecycle_procs_err.clone() {
                return Err(err);
            }
            let filter_lc = filter
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase());
            let mut out: Vec<InspectedProcess> = self
                .lifecycle_procs_list
                .iter()
                .filter(|p| include_all || p.arch != ProcessArchitecture::Wow64)
                .filter(|p| match &filter_lc {
                    Some(pat) => {
                        p.name.to_ascii_lowercase().contains(pat) || p.pid.to_string() == *pat
                    }
                    None => true,
                })
                .cloned()
                .collect();
            out.sort_by_key(|p| p.pid);
            Ok(out)
        }

        fn lifecycle_snapshot(&self) -> LifecycleSnapshot {
            LifecycleSnapshot {
                phase: self.lifecycle_phase,
                launched_by_controller: self.lifecycle_launched,
                pid: self.lifecycle_pid,
                primary_tid: self.lifecycle_primary_tid,
                creation_time: self.lifecycle_creation_time,
                session: self.lifecycle_session.clone(),
                tainted: self.lifecycle_tainted,
                taint_reason: self.lifecycle_taint_reason.clone(),
                exit_code: self.lifecycle_exit_code,
                ready_events: self.lifecycle_ready_events.clone(),
                stop_events: self.lifecycle_stop_events.clone(),
            }
        }

        fn lifecycle_poll_events(&mut self) -> Vec<LifecycleEvent> {
            self.events.push(Event::LifecyclePollEvents);
            core::mem::take(&mut self.lifecycle_events)
        }

        fn lifecycle_teardown(&mut self) -> LifecycleTeardownReport {
            self.events.push(Event::LifecycleTeardown);
            if self.lifecycle_phase == LifecyclePhase::Closed {
                return LifecycleTeardownReport {
                    already_closed: true,
                    ..LifecycleTeardownReport::default()
                };
            }
            let had_session = self.lifecycle_session.take().is_some();
            let target_alive = had_session && self.lifecycle_phase != LifecyclePhase::TargetExited;
            let stop_signaled =
                target_alive && !self.lifecycle_tainted && !self.lifecycle_stop_events.is_empty();
            let stop_wait_outcome = (stop_signaled && self.lifecycle_policy.stop_timeout_ms > 0)
                .then_some(WaitOutcome::Timeout);
            let terminated_target =
                target_alive && self.lifecycle_launched && self.lifecycle_policy.terminate_on_close;
            let job_closed =
                self.lifecycle_launched && self.lifecycle_policy.terminate_on_close && self.lifecycle_job;
            let sess_errors = core::mem::take(&mut self.lifecycle_teardown_session_errors);
            let errors = core::mem::take(&mut self.lifecycle_teardown_errors);
            let mapped_modules = core::mem::take(&mut self.lifecycle_teardown_mapped);
            let session_report = had_session.then(|| TeardownReport {
                already_closed: false,
                process_alive: target_alive,
                skipped_remote_ops: !target_alive,
                tainted: self.lifecycle_tainted,
                skipped_tainted: target_alive && self.lifecycle_tainted,
                thread_restored: false,
                mapped_modules,
                unloaded_modules: Vec::new(),
                freed_regions: Vec::new(),
                errors: sess_errors,
            });
            self.lifecycle_ready_events.clear();
            self.lifecycle_stop_events.clear();
            self.lifecycle_phase = LifecyclePhase::Closed;
            let report = LifecycleTeardownReport {
                already_closed: false,
                monitor_joined: had_session,
                target_alive,
                stop_signaled,
                stop_wait_outcome,
                session_report,
                terminated_target,
                job_closed,
                errors,
            };
            self.lifecycle_events
                .push(LifecycleEvent::TeardownCompleted {
                    report: report.clone(),
                });
            report
        }

        fn lifecycle_cancel(&mut self) -> Result<(), LifecycleCommandError> {
            self.events.push(Event::LifecycleCancel);
            if let Some(err) = self.lifecycle_cancel_err.clone() {
                return Err(LifecycleCommandError::from_message(
                    err,
                    self.lifecycle_tainted,
                ));
            }
            if matches!(
                self.lifecycle_phase,
                LifecyclePhase::Idle | LifecyclePhase::Closed
            ) {
                return Err(LifecycleCommandError::no_active_lifecycle());
            }
            self.lifecycle_canceled = true;
            Ok(())
        }

        fn read_file_bytes(&mut self, path: &Path) -> Result<Vec<u8>, String> {
            self.events.push(Event::ReadFile(path.to_path_buf()));
            if let Some(fs) = self.mock_fs.as_ref() {
                return fs
                    .get(path)
                    .cloned()
                    .ok_or_else(|| format!("failed to read '{}': not found", path.display()));
            }
            std::fs::read(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))
        }

        fn write_file_bytes(&mut self, path: &Path, data: &[u8]) -> Result<(), String> {
            self.events.push(Event::WriteFile {
                path: path.to_path_buf(),
                len: data.len(),
            });
            if let Some(fs) = self.mock_fs.as_mut() {
                fs.insert(path.to_path_buf(), data.to_vec());
                return Ok(());
            }
            std::fs::write(path, data)
                .map_err(|e| format!("failed to write '{}': {e}", path.display()))
        }

        fn write_stdout(&mut self, bytes: &[u8]) {
            self.stdout.extend_from_slice(bytes);
        }

        fn flush_stdout(&mut self) {
            self.events.push(Event::FlushStdout);
        }

        fn flush_all_streams(&mut self) {
            self.events.push(Event::FlushAll);
        }
    }

    enum ReaderAction {
        Bytes(Vec<u8>),
        Err(ErrorKind),
        Panic(&'static str),
    }

    struct ScriptedReader {
        actions: std::collections::VecDeque<ReaderAction>,
        offset: usize,
    }

    impl ScriptedReader {
        fn new(actions: impl IntoIterator<Item = ReaderAction>) -> Self {
            Self {
                actions: actions.into_iter().collect(),
                offset: 0,
            }
        }
    }

    impl Read for ScriptedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                match self.actions.front() {
                    None => return Ok(0),
                    Some(ReaderAction::Bytes(data)) => {
                        if self.offset >= data.len() {
                            self.actions.pop_front();
                            self.offset = 0;
                            continue;
                        }
                        let take = buf.len().min(data.len() - self.offset);
                        buf[..take].copy_from_slice(&data[self.offset..self.offset + take]);
                        self.offset += take;
                        return Ok(take);
                    }
                    Some(ReaderAction::Err(kind)) => {
                        let k = *kind;
                        self.actions.pop_front();
                        return Err(io::Error::new(k, "scripted read error"));
                    }
                    Some(ReaderAction::Panic(msg)) => {
                        let m = *msg;
                        self.actions.pop_front();
                        panic!("{m}");
                    }
                }
            }
        }
    }

    #[test]
    fn tokenizer_quotes_escapes_windows_paths_and_errors() {
        assert_eq!(tokenize(""), Ok(vec![]));
        assert_eq!(tokenize("   \t\r\n  "), Ok(vec![]));
        assert_eq!(
            tokenize("rgpm   0x1000\t8"),
            Ok(vec!["rgpm".to_string(), "0x1000".to_string(), "8".to_string()])
        );
        assert_eq!(
            tokenize(r#"dkm ntoskrnl.exe C:\Users\Admin\dumps"#),
            Ok(vec![
                "dkm".to_string(),
                "ntoskrnl.exe".to_string(),
                r"C:\Users\Admin\dumps".to_string(),
            ])
        );
        assert_eq!(
            tokenize(r#"dkm ntoskrnl.exe "C:\my dumps\out""#),
            Ok(vec![
                "dkm".to_string(),
                "ntoskrnl.exe".to_string(),
                r"C:\my dumps\out".to_string(),
            ])
        );
        assert_eq!(
            tokenize(r#"akh 0x1000 --script_text="mov rax, 1" --script_file 'C:\s\a.asm'"#),
            Ok(vec![
                "akh".to_string(),
                "0x1000".to_string(),
                "--script_text=mov rax, 1".to_string(),
                "--script_file".to_string(),
                r"C:\s\a.asm".to_string(),
            ])
        );
        assert_eq!(
            tokenize(r#"kme "" '' "a\"b" 'c\'d' "tail\\" unq\ spc"#),
            Ok(vec![
                "kme".to_string(),
                String::new(),
                String::new(),
                r#"a"b"#.to_string(),
                "c'd".to_string(),
                r"tail\".to_string(),
                "unq spc".to_string(),
            ])
        );
        assert_eq!(
            tokenize(r#"dkm ntoskrnl.exe \\server\share"#),
            Ok(vec![
                "dkm".to_string(),
                "ntoskrnl.exe".to_string(),
                r"\\server\share".to_string(),
            ])
        );
        assert!(tokenize(r#"kme "unterminated"#).is_err());
        assert!(tokenize("kme 'unterminated").is_err());
        assert!(tokenize(r#"kme "trailing\"#).is_err());
    }

    #[test]
    fn radix_parsers_u64_and_u8_boundaries() {
        assert_eq!(parse_u64_radix("0"), Some(0));
        assert_eq!(parse_u64_radix("42"), Some(42));
        assert_eq!(parse_u64_radix("0x10"), Some(16));
        assert_eq!(parse_u64_radix("0X10"), Some(16));
        assert_eq!(parse_u64_radix("0b1010"), Some(10));
        assert_eq!(parse_u64_radix("0B1010"), Some(10));
        assert_eq!(parse_u64_radix("0o77"), Some(63));
        assert_eq!(parse_u64_radix("0O77"), Some(63));
        assert_eq!(parse_u64_radix("0xFFFFFFFFFFFFFFFF"), Some(u64::MAX));
        assert_eq!(parse_u64_radix("18446744073709551615"), Some(u64::MAX));

        for bad in [
            "",
            "0x",
            "0X",
            "0b",
            "0o",
            "0b102",
            "0o78",
            "0x1G",
            "-1",
            "+1",
            "0x+1",
            "0x1_0",
            "0x10000000000000000",
            "18446744073709551616",
            "current_cr3",
        ] {
            assert_eq!(parse_u64_radix(bad), None, "bad u64={bad:?}");
        }

        assert_eq!(parse_u8_radix("0"), Some(0));
        assert_eq!(parse_u8_radix("0xE8"), Some(0xE8));
        assert_eq!(parse_u8_radix("0XFF"), Some(0xFF));
        assert_eq!(parse_u8_radix("0b10010000"), Some(0x90));
        assert_eq!(parse_u8_radix("0o303"), Some(0xC3));
        assert_eq!(parse_u8_radix("255"), Some(255));
        assert_eq!(parse_u8_radix("256"), None);
        assert_eq!(parse_u8_radix("0x100"), None);
        assert_eq!(parse_u8_radix("-1"), None);
    }

    #[test]
    fn empty_whitespace_unknown_and_help_dispatch() {
        let mut backend = MockBackend::new();

        // Empty command returns 0 without calling parse_modules or emitting output.
        assert_eq!(process_with(&mut backend, ""), 0);
        assert!(backend.events.is_empty());
        assert!(backend.stdout.is_empty());

        // Whitespace-only command refreshes modules and fails with missing subcommand.
        assert_eq!(process_with(&mut backend, "   \t "), 1);
        assert_eq!(backend.events, vec![Event::ParseModules]);
        assert!(!backend.stdout.is_empty());

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "does_not_exist"), 1);
        assert_eq!(backend.events, vec![Event::ParseModules]);
        assert!(backend.stdout_str().contains("unknown subcommand"));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "--help"), 0);
        assert_eq!(backend.events, vec![Event::ParseModules]);
        for sub in [
            "rgpm", "wgpm", "cgpm", "gvat", "rgvm", "wgvm", "cgvm", "akh", "rkh", "gva", "hgpp",
            "fl", "hfpc", "lkm", "kme", "dkm",
        ] {
            assert!(
                backend.stdout_str().contains(sub),
                "top-level help missing {sub}"
            );
        }

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "AKH -h"), 0);
        assert_eq!(backend.events, vec![Event::ParseModules]);
        assert!(backend.stdout_str().contains("Usage: akh"));
    }

    #[test]
    fn subcommands_case_insensitive_and_treq_vs_non_treq() {
        let mut backend = MockBackend::new();

        // Case-insensitive subcommand and TREQ alias lookup (uppercase hex output on gva).
        assert_eq!(process_with(&mut backend, "GvA CURRENT_CR3"), 0);
        assert_eq!(backend.stdout_str(), "alias value: 0x123456000\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "gva NTOSKRNL.EXE!ntclose"), 0);
        assert_eq!(backend.stdout_str(), "alias value: 0xFFFFF80001001110\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "GVA NtOsKrNl.ExE"), 0);
        assert_eq!(backend.stdout_str(), "alias value: 0xFFFFF80001000000\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "gva 0x1234abcd"), 0);
        assert_eq!(backend.stdout_str(), "alias value: 0x1234ABCD\n");

        // Non-TREQ positional arguments MUST NOT resolve aliases.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "wgpm current_cr3 current_cr3 8"), 1);
        assert_eq!(backend.events, vec![Event::ParseModules]);

        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, "wgvm ntoskrnl.exe current_cr3 current_cr3 8"),
            1
        );
        assert_eq!(backend.events, vec![Event::ParseModules]);

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "rgpm 0x1000 current_cr3"), 1);
        assert_eq!(backend.events, vec![Event::ParseModules]);

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "cgpm 0x1000 0x2000 current_cr3"), 1);
        assert_eq!(backend.events, vec![Event::ParseModules]);
    }

    #[test]
    fn rgpm_wgpm_rgvm_wgvm_alignment_zero_init_size_bounds_and_goldens() {
        let mut backend = MockBackend::new();
        backend.local_mem_io = true;

        // Size out of 0..=8 rejected for all four commands without issuing hypercalls.
        for cmd in [
            "rgpm 0x1000 9",
            "wgpm 0x1000 0x42 9",
            "rgvm 0x1000 current_cr3 9",
            "wgvm 0x1000 current_cr3 0x42 9",
            "rgpm 0x1000 0x10",
            "rgvm 0x1000 current_cr3 -1",
        ] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, cmd), 1, "cmd={cmd}");
            assert_eq!(backend.events, vec![Event::ParseModules], "cmd={cmd}");
        }

        // rgpm size 0 succeeds and outputs 0x0 (lowercase hex).
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "RGPM 0x1000 0"), 0);
        assert_eq!(backend.stdout_str(), "value: 0x0\n");

        // rgpm size 4 writes low 4 bytes into zeroed aligned stack slot -> upper bytes stay 0.
        backend.clear_trace();
        backend.phys_read_payload = vec![0x78, 0x56, 0x34, 0x12, 0xFF, 0xFF, 0xFF, 0xFF];
        assert_eq!(process_with(&mut backend, "rgpm 0x2000 0b100"), 0);
        assert_eq!(backend.stdout_str(), "value: 0x12345678\n");

        // rgpm size 8 reads full 64-bit value.
        backend.clear_trace();
        backend.phys_read_payload = 0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes().to_vec();
        assert_eq!(process_with(&mut backend, "rgpm 0x3000 0x8"), 0);
        assert_eq!(backend.stdout_str(), "value: 0xdeadbeefcafebabe\n");

        // rgpm when translate_va returns 0 must NOT invoke phys_copy.
        backend.clear_trace();
        backend.translate_va_result = Some(0);
        assert_eq!(process_with(&mut backend, "rgpm 0x3000 8"), 0);
        assert_eq!(backend.stdout_str(), "failed to read\n");
        assert!(
            !backend
                .events
                .iter()
                .any(|e| matches!(e, Event::PhysCopy { .. }))
        );
        backend.translate_va_result = None;

        // rgpm when phys_copy returns false logs "failed to read".
        backend.clear_trace();
        backend.phys_copy_ok = false;
        assert_eq!(process_with(&mut backend, "rgpm 0x3000 8"), 0);
        assert_eq!(backend.stdout_str(), "failed to read\n");
        backend.phys_copy_ok = true;

        // wgpm writes exact little-endian bytes from aligned stack slot.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "WgPm 0x4000 0x11223344 4"), 0);
        assert_eq!(backend.stdout_str(), "success in write\n");
        assert_eq!(backend.captured_write_bytes, vec![0x44, 0x33, 0x22, 0x11]);

        backend.clear_trace();
        backend.translate_va_result = Some(0);
        assert_eq!(process_with(&mut backend, "wgpm 0x4000 0x1 1"), 0);
        assert_eq!(backend.stdout_str(), "failed to write\n");
        assert!(
            !backend
                .events
                .iter()
                .any(|e| matches!(e, Event::PhysCopy { .. }))
        );
        backend.translate_va_result = None;

        backend.clear_trace();
        backend.phys_copy_ok = false;
        assert_eq!(process_with(&mut backend, "wgpm 0x4000 0x1 1"), 0);
        assert_eq!(backend.stdout_str(), "failed to write\n");
        backend.phys_copy_ok = true;

        // rgvm reads via virt_copy(src_cr3, src_va, curr_cr3, dest_va, size).
        backend.clear_trace();
        backend.virt_read_payload = vec![0xEF, 0xBE, 0xAD, 0xDE];
        assert_eq!(
            process_with(&mut backend, "RgVm ntoskrnl.exe!NtClose 0x5555000 0o4"),
            0
        );
        assert_eq!(backend.stdout_str(), "value: 0xdeadbeef\n");
        assert!(backend.events.iter().any(|e| matches!(
            e,
            Event::VirtCopy {
                src_cr3: 0x555_5000,
                src_va: 0xFFFF_F800_0100_1110,
                dst_cr3: 0x0000_0001_2345_6000,
                size: 4,
                ..
            }
        )));

        backend.clear_trace();
        backend.virt_copy_ok = false;
        assert_eq!(process_with(&mut backend, "rgvm 0x1000 0x5555000 8"), 0);
        assert_eq!(backend.stdout_str(), "failed to read\n");
        backend.virt_copy_ok = true;

        // wgvm writes exact bytes and uses distinct "at given address" messages.
        backend.clear_trace();
        assert_eq!(
            process_with(
                &mut backend,
                "wGvM ntoskrnl.exe 0x6666000 0x0102030405060708 8"
            ),
            0
        );
        assert_eq!(backend.stdout_str(), "success in write at given address\n");
        assert_eq!(
            backend.captured_write_bytes,
            vec![0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
        );
        assert!(backend.events.iter().any(|e| matches!(
            e,
            Event::VirtCopy {
                src_cr3: 0x0000_0001_2345_6000,
                dst_cr3: 0x666_6000,
                dst_va: 0xFFFF_F800_0100_0000,
                size: 8,
                ..
            }
        )));

        backend.clear_trace();
        backend.virt_copy_ok = false;
        assert_eq!(process_with(&mut backend, "wgvm 0x1000 0x6666000 0x99 1"), 0);
        assert_eq!(backend.stdout_str(), "failed to write at given address\n");
    }

    #[test]
    fn cgpm_cgvm_argument_order_swap_and_gvat_hgpp_hfpc() {
        let mut backend = MockBackend::new();

        // cgpm CLI order is (dst, src, size) -> hypercall order is phys_copy(src, dst, size).
        assert_eq!(process_with(&mut backend, "cGpM 0xAAA000 0xBBB000 0x2000"), 0);
        assert_eq!(backend.stdout_str(), "success in copy\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::PhysCopy {
                    src: 0xBBB000,
                    dst: 0xAAA000,
                    size: 0x2000,
                },
            ]
        );

        backend.clear_trace();
        backend.phys_copy_ok = false;
        assert_eq!(process_with(&mut backend, "cgpm 0x1000 0x2000 16"), 0);
        assert_eq!(backend.stdout_str(), "failed to copy\n");
        backend.phys_copy_ok = true;

        // cgvm CLI order is (dst_va, dst_cr3, src_va, src_cr3, size)
        // -> hypercall order is virt_copy(src_cr3, src_va, dst_cr3, dst_va, size).
        backend.clear_trace();
        assert_eq!(
            process_with(
                &mut backend,
                "CGVM hal.dll 0xD000 ntoskrnl.exe!NtClose CURRENT_CR3 0x400"
            ),
            0
        );
        assert_eq!(backend.stdout_str(), "success in copy\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::VirtCopy {
                    src_cr3: 0x0000_0001_2345_6000,
                    src_va: 0xFFFF_F800_0100_1110,
                    dst_cr3: 0xD000,
                    dst_va: 0xFFFF_F800_0200_0000,
                    size: 0x400,
                },
            ]
        );

        backend.clear_trace();
        backend.virt_copy_ok = false;
        assert_eq!(process_with(&mut backend, "cgvm 1 2 3 4 5"), 0);
        assert_eq!(backend.stdout_str(), "failed to copy\n");
        backend.virt_copy_ok = true;

        // gvat calls translate_va(cr3, va) and prints lowercase hex.
        backend.clear_trace();
        backend.translate_va_result = Some(0x0000_0001_ABCD_E000);
        assert_eq!(
            process_with(&mut backend, "GVAT ntoskrnl.exe!NtClose current_cr3"),
            0
        );
        assert_eq!(backend.stdout_str(), "physical address: 0x1abcde000\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::TranslateVa {
                    cr3: 0x0000_0001_2345_6000,
                    va: 0xFFFF_F800_0100_1110,
                },
            ]
        );

        // hgpp
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "HgPp 0x77000"), 0);
        assert_eq!(backend.stdout_str(), "success in hiding page\n");
        assert_eq!(
            backend.events,
            vec![Event::ParseModules, Event::HidePage { pa: 0x77000 }]
        );

        backend.clear_trace();
        backend.hide_page_ok = false;
        assert_eq!(process_with(&mut backend, "hgpp 0x77000"), 0);
        assert_eq!(backend.stdout_str(), "failed to hide page\n");
        backend.hide_page_ok = true;

        // hfpc divides rem_heap_size by PAGE_SIZE (4096).
        backend.clear_trace();
        backend.rem_heap_bytes = 123 * 4096 + 512;
        assert_eq!(process_with(&mut backend, "HfPc"), 0);
        assert_eq!(backend.stdout_str(), "heap free page count: 123\n");
        assert_eq!(backend.events, vec![Event::ParseModules, Event::RemHeapSize]);
    }

    #[test]
    fn akh_lazy_init_options_script_precedence_and_rkh() {
        let mut backend = MockBackend::new();

        // Lazy hook init failure logs exact message, returns 1, and skips hook_install.
        backend.ensure_hooks_ok = false;
        assert_eq!(process_with(&mut backend, "akh ntoskrnl.exe!NtClose --monitor"), 1);
        assert_eq!(
            backend.stdout_str(),
            "akh: hook subsystem initialization failed\n"
        );
        assert_eq!(
            backend.events,
            vec![Event::ParseModules, Event::EnsureHooksInit]
        );

        // Parse errors on akh return 1 without triggering ensure_hooks_init.
        for bad in [
            "akh",
            "akh 0x1000 --asmbytes 0x100",
            "akh 0x1000 --asmbytes",
            "akh 0x1000 --asmbytes --monitor",
            "akh 0x1000 --bogus",
            "akh 0x1000 --monitor=maybe",
            "akh 0x1000 0x2000",
        ] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, bad), 1, "bad={bad}");
            assert_eq!(backend.events, vec![Event::ParseModules], "bad={bad}");
        }

        // Full akh with case-insensitive flags, mixed-radix byte lists, repeated --asmbytes,
        // real script::compile with case-sensitive limp, and --monitor.
        backend.clear_trace();
        backend.ensure_hooks_ok = true;
        backend.use_real_script_compile = true;
        assert_eq!(
            process_with(
                &mut backend,
                "AKH NTOSKRNL.EXE!ntclose --ASMBYTES 0xE8 0b10010000 --asmbytes 0o303 --POST_ORIGINAL_ASMBYTES 204 0X90 --SCRIPT_TEXT \"limp rax, ntoskrnl.exe!NtClose\nnop\" --MONITOR"
            ),
            0
        );
        assert_eq!(backend.stdout_str(), "success in hook\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::EnsureHooksInit,
                Event::ScriptCompile {
                    src: "limp rax, ntoskrnl.exe!NtClose\nnop".to_string(),
                },
                Event::HookInstall {
                    target_va: 0xFFFF_F800_0100_1110,
                    pre: vec![
                        0xE8, 0x90, 0xC3, // --asmbytes
                        0x48, 0xB8, 0x10, 0x11, 0x00, 0x01, 0x00, 0xF8, 0xFF, 0xFF, // mov rax, NtClose
                        0x90, // nop
                    ],
                    post: vec![0xCC, 0x90],
                    monitor: true,
                },
            ]
        );

        // --script_text takes precedence over --script_file; unquoted multi-token joins with space.
        backend.clear_trace();
        backend.use_real_script_compile = false;
        backend.mock_script_bytes = vec![0x90];
        backend.mock_script_file_bytes = vec![0xCC];
        assert_eq!(
            process_with(
                &mut backend,
                r"akh --monitor=false 0x1234 --script_text mov rax, 1 --script_file C:\hook.asm"
            ),
            0
        );
        assert_eq!(backend.stdout_str(), "success in hook\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::EnsureHooksInit,
                Event::ScriptCompile {
                    src: "mov rax, 1".to_string(),
                },
                Event::HookInstall {
                    target_va: 0x1234,
                    pre: vec![0x90],
                    post: vec![],
                    monitor: false,
                },
            ]
        );

        // --script_file runs when --script_text is absent, and failed hook_install logs error.
        backend.clear_trace();
        backend.hook_install_ok = false;
        assert_eq!(
            process_with(
                &mut backend,
                r#"akh --script_file="C:\my hooks\test.asm" -- 0x5678"#
            ),
            0
        );
        assert_eq!(backend.stdout_str(), "failed to hook\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::EnsureHooksInit,
                Event::ScriptCompileFile {
                    path: PathBuf::from(r"C:\my hooks\test.asm"),
                },
                Event::HookInstall {
                    target_va: 0x5678,
                    pre: vec![0xCC],
                    post: vec![],
                    monitor: false,
                },
            ]
        );

        // rkh resolves TREQ case-insensitively and reports success / failure.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "RkH NTOSKRNL.EXE!NtClose"), 0);
        assert_eq!(backend.stdout_str(), "success in hook removal\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::HookRemove {
                    target_va: 0xFFFF_F800_0100_1110,
                },
            ]
        );

        backend.clear_trace();
        backend.hook_remove_ok = false;
        assert_eq!(process_with(&mut backend, "rkh 0x1000"), 0);
        assert_eq!(backend.stdout_str(), "failed to remove hook\n");
    }

    #[test]
    fn fl_zeroed_ring_buffer_empty_and_rcx_recovery_golden() {
        let mut backend = MockBackend::new();

        // Empty log ring prints "no logs".
        assert_eq!(process_with(&mut backend, "FL"), 0);
        assert_eq!(backend.stdout_str(), "no logs\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::FlushLogs { len: RING_CAPACITY },
            ]
        );

        // Populated log entries recover rcx from stack_data[0] and print stack_data[1..=4].
        backend.clear_trace();
        let e0 = LogEntry {
            regs: GuestRegs {
                rax: 0x0000_0000_0000_0001,
                rcx: 0xDEAD_DEAD_DEAD_DEAD, // clobbered by monitor stub; must be replaced by stack_data[0]
                rdx: 0x0000_0000_0000_0003,
                rbx: 0x0000_0000_0000_0002,
                rsp: 0xFFFF_F800_0000_0007,
                rbp: 0xFFFF_F800_0000_0006,
                rsi: 0x0000_0000_0000_0004,
                rdi: 0x0000_0000_0000_0005,
                r8: 0x0000_0000_0000_0008,
                r9: 0x0000_0000_0000_0009,
                r10: 0x0000_0000_0000_000A,
                r11: 0x0000_0000_0000_000B,
                r12: 0x0000_0000_0000_000C,
                r13: 0x0000_0000_0000_000D,
                r14: 0x0000_0000_0000_000E,
                r15: 0x0000_0000_0000_000F,
            },
            rip: 0xFFFF_F800_0100_1110,
            cr3: 0x0000_0001_2345_6000,
            stack_data: [
                0x1111_2222_3333_4444, // real rcx
                0xAAAA_0000_0000_0001,
                0xBBBB_0000_0000_0002,
                0xCCCC_0000_0000_0003,
                0xDDDD_0000_0000_0004,
            ],
        };
        let e1 = LogEntry {
            regs: GuestRegs {
                rcx: 0x9999_9999_9999_9999,
                ..GuestRegs::default()
            },
            rip: 0x1234,
            cr3: 0x5678,
            stack_data: [0x42, 0x1, 0x2, 0x3, 0x4],
        };
        backend.queued_logs = vec![e0, e1];

        assert_eq!(process_with(&mut backend, "fl"), 0);

        let expected = concat!(
            "flushed 2 log(s)\n",
            "[0] rip=0xFFFFF80001001110 cr3=0x0000000123456000\n",
            "  rax=0x0000000000000001  rbx=0x0000000000000002  rcx=0x1111222233334444  rdx=0x0000000000000003\n",
            "  rsi=0x0000000000000004  rdi=0x0000000000000005  rbp=0xFFFFF80000000006  rsp=0xFFFFF80000000007\n",
            "  r8 =0x0000000000000008  r9 =0x0000000000000009  r10=0x000000000000000A  r11=0x000000000000000B\n",
            "  r12=0x000000000000000C  r13=0x000000000000000D  r14=0x000000000000000E  r15=0x000000000000000F\n",
            "  stack: 0xAAAA000000000001 0xBBBB000000000002 0xCCCC000000000003 0xDDDD000000000004\n",
            "[1] rip=0x0000000000001234 cr3=0x0000000000005678\n",
            "  rax=0x0000000000000000  rbx=0x0000000000000000  rcx=0x0000000000000042  rdx=0x0000000000000000\n",
            "  rsi=0x0000000000000000  rdi=0x0000000000000000  rbp=0x0000000000000000  rsp=0x0000000000000000\n",
            "  r8 =0x0000000000000000  r9 =0x0000000000000000  r10=0x0000000000000000  r11=0x0000000000000000\n",
            "  r12=0x0000000000000000  r13=0x0000000000000000  r14=0x0000000000000000  r15=0x0000000000000000\n",
            "  stack: 0x0000000000000001 0x0000000000000002 0x0000000000000003 0x0000000000000004\n",
        );
        assert_eq!(backend.stdout_str(), expected);
    }

    #[test]
    fn lkm_kme_dkm_case_sensitivity_and_exact_output() {
        let mut backend = MockBackend::new();

        // lkm matches display::format_modules byte-for-byte.
        let expected_lkm = super::display::format_modules(&backend.kernel);
        assert_eq!(process_with(&mut backend, "LkM"), 0);
        assert_eq!(backend.stdout, expected_lkm);

        // kme exact case matches display::format_exports; wrong case prints "module not found".
        backend.clear_trace();
        let expected_kme = super::display::format_exports(&backend.kernel, b"ntoskrnl.exe");
        assert_eq!(process_with(&mut backend, "KmE ntoskrnl.exe"), 0);
        assert_eq!(backend.stdout, expected_kme);

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "kme NTOSKRNL.EXE"), 0);
        assert_eq!(backend.stdout_str(), "module not found\n");

        // Present module with empty exports emits nothing.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "kme hal.dll"), 0);
        assert!(backend.stdout.is_empty());

        // dkm exact case constructs "<out_dir>\\dump_<name>" and invokes dump_to_disk.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, r"DkM ntoskrnl.exe C:\dumps"), 0);
        assert_eq!(
            backend.stdout_str(),
            "dumped to 'C:\\dumps\\dump_ntoskrnl.exe'\n"
        );
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::DumpToDisk {
                    path: PathBuf::from(r"C:\dumps\dump_ntoskrnl.exe"),
                    mod_va: 0xFFFF_F800_0100_0000,
                },
            ]
        );

        // dkm write failure reports failed path.
        backend.clear_trace();
        backend.dump_ok = false;
        assert_eq!(process_with(&mut backend, r#"dkm hal.dll "C:\my dumps""#), 0);
        assert_eq!(
            backend.stdout_str(),
            "failed to dump to 'C:\\my dumps\\dump_hal.dll'\n"
        );
        backend.dump_ok = true;

        // dkm case-sensitive miss does NOT call dump_to_disk.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, r"dkm NTOSKRNL.EXE C:\dumps"), 0);
        assert_eq!(backend.stdout_str(), "module not found\n");
        assert_eq!(backend.events, vec![Event::ParseModules]);
    }

    #[test]
    fn repl_prompt_flush_untrimmed_exit_and_eof() {
        let mut backend = MockBackend::new();

        // Exact untrimmed "exit" terminates immediately without calling parse_modules.
        let mut exact_exit = Cursor::new(b"exit\nhfpc\n".as_slice());
        run_with(&mut exact_exit, &mut backend);
        assert_eq!(backend.stdout_str(), "> ");
        assert_eq!(backend.events, vec![Event::FlushStdout]);

        // CRLF "exit\r\n" also terminates immediately.
        backend.clear_trace();
        let mut crlf_exit = Cursor::new(b"exit\r\n".as_slice());
        run_with(&mut crlf_exit, &mut backend);
        assert_eq!(backend.stdout_str(), "> ");
        assert_eq!(backend.events, vec![Event::FlushStdout]);

        // Case-mismatched and padded variants MUST NOT terminate the REPL.
        backend.clear_trace();
        let mut non_exits = Cursor::new(b"EXIT\n exit \nexit \n\nhfpc\nexit\n".as_slice());
        run_with(&mut non_exits, &mut backend);
        assert_eq!(
            backend.stdout_str(),
            concat!(
                "> unknown subcommand: 'EXIT'\n",
                "> unknown subcommand: 'exit'\n",
                "> unknown subcommand: 'exit'\n",
                "> > heap free page count: 42\n",
                "> ",
            )
        );
        let flush_count = backend
            .events
            .iter()
            .filter(|e| matches!(e, Event::FlushStdout))
            .count();
        assert_eq!(flush_count, 6);

        // Clean EOF terminates after printing prompt and flushing.
        backend.clear_trace();
        let mut eof = Cursor::new(b"".as_slice());
        run_with(&mut eof, &mut backend);
        assert_eq!(backend.stdout_str(), "> ");
        assert_eq!(backend.events, vec![Event::FlushStdout]);
    }

    #[test]
    fn bridge_framing_errors_exit_eof_read_error_and_panic_recovery() {
        let mut backend = MockBackend::new();

        // 1. Mixed stream: unframed missing-TAB, unframed bad-ID, valid hfpc, framed empty-command
        //    (status 64), failed akh init (status 1), framed exit (stops before trailing command).
        backend.ensure_hooks_ok = false;
        let stream = concat!(
            "no_tab\n",
            "bad id\thfpc\n",
            "req_1\thfpc\n",
            "req_2\t\n",
            "req_3\takh 0x1000\n",
            "req_bye\texit\n",
            "req_never\thfpc\n",
        );
        let mut reader = Cursor::new(stream.as_bytes());
        let rc = run_bridge_with(&mut reader, &mut backend);
        assert_eq!(rc, 0);
        assert_eq!(
            backend.stdout_str(),
            concat!(
                "@hyperrev:error:expected <id> TAB <commandline> size=6 max_command=16384\n",
                "@hyperrev:error:id must match [A-Za-z0-9_-]{1,64} size=11 command_size=4 max_command=16384\n",
                "@hyperrev:begin:req_1\n",
                "heap free page count: 42\n",
                "@hyperrev:end:req_1:0\n",
                "@hyperrev:begin:req_2\n",
                "@hyperrev:error:command is empty size=6 command_size=0 max_command=16384\n",
                "@hyperrev:end:req_2:64\n",
                "@hyperrev:begin:req_3\n",
                "akh: hook subsystem initialization failed\n",
                "@hyperrev:end:req_3:1\n",
                "@hyperrev:begin:req_bye\n",
                "@hyperrev:end:req_bye:0\n",
            )
        );
        // Trailing request after `exit` was never consumed.
        let mut trailing = String::new();
        reader.read_to_string(&mut trailing).unwrap();
        assert_eq!(trailing, "req_never\thfpc\n");

        // 2. Clean EOF returns 0 with no output.
        backend.clear_trace();
        let mut empty = Cursor::new(&b""[..]);
        assert_eq!(run_bridge_with(&mut empty, &mut backend), 0);
        assert!(backend.stdout.is_empty());

        // 3. Stdin read error (including after partial bytes) returns exact exit code 74 and flushes.
        backend.clear_trace();
        let mut err_reader = ScriptedReader::new([
            ReaderAction::Bytes(b"partial_id\thf".to_vec()),
            ReaderAction::Err(ErrorKind::BrokenPipe),
        ]);
        assert_eq!(run_bridge_with(&mut err_reader, &mut backend), 74);
        assert_eq!(backend.stdout_str(), "bridge: stdin read failed\n");
        assert_eq!(backend.events, vec![Event::FlushAll]);

        // 4. Panic during command execution is caught, emits end status 1, and continues.
        backend.clear_trace();
        backend.panic_on_hide_page = Some("injected command failure");
        let mut panic_cmd_reader = Cursor::new(b"p1\thgpp 0x1000\np2\thfpc\n".as_slice());
        assert_eq!(run_bridge_with(&mut panic_cmd_reader, &mut backend), 0);
        assert_eq!(
            backend.stdout_str(),
            concat!(
                "@hyperrev:begin:p1\n",
                "bridge: command failed: injected command failure\n",
                "@hyperrev:end:p1:1\n",
                "@hyperrev:begin:p2\n",
                "heap free page count: 42\n",
                "@hyperrev:end:p2:0\n",
            )
        );

        // 5. Panic inside transport reader is caught, logs transport failed, flushes, returns 1.
        backend.clear_trace();
        let mut panic_transport =
            ScriptedReader::new([ReaderAction::Panic("injected transport boom")]);
        assert_eq!(run_bridge_with(&mut panic_transport, &mut backend), 1);
        assert_eq!(
            backend.stdout_str(),
            "bridge: transport failed: injected transport boom\n"
        );
        assert_eq!(backend.events, vec![Event::FlushAll]);
    }

    #[test]
    fn parse_treq_u64_resolves_case_colliding_aliases_deterministically() {
        // ASCII byte ordering: b"Foo" (0x46..) < b"fOo" (0x66, 0x4F..) < b"foo" (0x66, 0x6F..).
        let orders: [[(&[u8], u64); 3]; 6] = [
            [(b"Foo", 0x1000), (b"fOo", 0x3000), (b"foo", 0x2000)],
            [(b"Foo", 0x1000), (b"foo", 0x2000), (b"fOo", 0x3000)],
            [(b"fOo", 0x3000), (b"Foo", 0x1000), (b"foo", 0x2000)],
            [(b"fOo", 0x3000), (b"foo", 0x2000), (b"Foo", 0x1000)],
            [(b"foo", 0x2000), (b"Foo", 0x1000), (b"fOo", 0x3000)],
            [(b"foo", 0x2000), (b"fOo", 0x3000), (b"Foo", 0x1000)],
        ];

        // Construct many independent HashMaps (distinct RandomState seeds and bucket layouts)
        // across all 6 insertion permutations to prove resolution never depends on hash order.
        for round in 0..16usize {
            for entries in &orders {
                let mut aliases = super::alias::AliasMap::new();
                for pad in 0..round {
                    aliases.insert(format!("pad_{pad}").into_bytes(), 0x9000 + pad as u64);
                }
                for &(k, v) in entries {
                    aliases.insert(k.to_vec(), v);
                }

                // Exact matches always win.
                assert_eq!(super::parse_treq_u64("Foo", &aliases), Some(0x1000));
                assert_eq!(super::parse_treq_u64("foo", &aliases), Some(0x2000));
                assert_eq!(super::parse_treq_u64("fOo", &aliases), Some(0x3000));

                // Case-mismatched queries deterministically pick lexicographically smallest key
                // (`b"Foo"` -> `0x1000`), regardless of HashMap seed or insertion order.
                assert_eq!(super::parse_treq_u64("FOO", &aliases), Some(0x1000));
                assert_eq!(super::parse_treq_u64("FoO", &aliases), Some(0x1000));
                assert_eq!(super::parse_treq_u64("foO", &aliases), Some(0x1000));
            }
        }

        // End-to-end command dispatch via `gva` on ASCII-case-colliding exports.
        let mut backend = MockBackend::new();
        let ntos = backend
            .kernel
            .modules_list
            .get_mut(b"ntoskrnl.exe".as_slice())
            .expect("mock ntoskrnl");
        ntos.exports.insert(b"Sym".to_vec(), 0xFFFF_F800_0000_1111);
        ntos.exports.insert(b"sym".to_vec(), 0xFFFF_F800_0000_2222);
        ntos.exports.insert(b"sYm".to_vec(), 0xFFFF_F800_0000_3333);

        // Exact match wins for each exact spelling.
        assert_eq!(process_with(&mut backend, "gva ntoskrnl.exe!sym"), 0);
        assert_eq!(backend.stdout_str(), "alias value: 0xFFFFF80000002222\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "gva ntoskrnl.exe!sYm"), 0);
        assert_eq!(backend.stdout_str(), "alias value: 0xFFFFF80000003333\n");

        // Case-mismatched query deterministically resolves to `ntoskrnl.exe!Sym` (smallest key).
        for _ in 0..8 {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, "gva NTOSKRNL.EXE!SYM"), 0);
            assert_eq!(backend.stdout_str(), "alias value: 0xFFFFF80000001111\n");
        }
    }

    #[test]
    fn session_command_parsing_aliases_help_and_errors() {
        let mut backend = MockBackend::new();
        backend.mock_fs = Some(HashMap::from([(
            PathBuf::from(r"C:\payload.bin"),
            vec![0xDE, 0xAD, 0xBE, 0xEF],
        )]));
        backend
            .process_names
            .insert("target.exe".to_string(), Ok(4242));
        backend
            .process_names
            .insert("1234".to_string(), Ok(4243));
        backend.session_exports.insert(
            ("kernel32.dll".to_string(), "LoadLibraryW".to_string()),
            0x0000_7FF8_2000_1200,
        );

        // 1. Top-level `--help` and grouped `session` / `sess` / subcommand `-h` help paths.
        assert_eq!(process_with(&mut backend, "--help"), 0);
        for sub in [
            "session", "sopen", "sclose", "sstatus", "smod", "sexp", "sread", "swrite", "salloc",
            "sprot", "sfree", "sload", "sunload", "smap", "sunmap", "slist",
        ] {
            assert!(
                backend.stdout_str().contains(sub),
                "top-level help missing {sub}"
            );
        }

        for help_cmd in [
            "session",
            "sess",
            "session -h",
            "session --help",
            "session open -h",
            "session allocs -h",
            "sopen -h",
            "sclose --help",
            "sstatus -h",
            "smod -h",
            "sexp -h",
            "sread -h",
            "swrite -h",
            "salloc -h",
            "sprot -h",
            "sfree -h",
            "sload -h",
            "sunload -h",
            "slist -h",
            "sallocs -h",
        ] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, help_cmd), 0, "help_cmd={help_cmd}");
            assert!(
                backend.stdout_str().contains("Usage:"),
                "help_cmd={help_cmd} output={:?}",
                backend.stdout_str()
            );
        }

        // 2. Parse-error matrix: every invalid command MUST return exit code 1 with error output.
        for bad in [
            "session bogus",
            "session allocs extra",
            "sopen",
            "sopen 1 2",
            "sopen -1",
            "sopen 4294967296",
            "sopen --name",
            r#"sopen --name """#,
            "sopen --name a --name b",
            "sopen --name a extra",
            "sopen --unknown",
            "sclose extra",
            "sstatus extra",
            "smod a b",
            r#"smod """#,
            "smod --unknown",
            "sexp",
            "sexp onlymod",
            "sexp !sym",
            "sexp mod!",
            "sexp a b c",
            r#"sexp "" sym"#,
            "sexp --bad mod sym",
            "sread",
            "sread 0x1000",
            "sread 0x1000 0",
            "sread 0x1000 0x4000001",
            "sread 0x1000 16 --compact --out x.bin",
            "sread 0x1000 16 --hex --file x.bin",
            r#"sread 0x1000 16 -o """#,
            "sread 0x1000 16 -o a.bin -o b.bin",
            "sread not_an_addr 16",
            "sread 0x1000 16 extra",
            "swrite",
            "swrite 0x1000",
            "swrite 0x1000 --hex",
            "swrite 0x1000 -x",
            "swrite 0x1000 abc",
            "swrite 0x1000 0x123",
            "swrite 0x1000 zz",
            r#"swrite 0x1000 --hex """#,
            "swrite 0x1000 --file a.bin --hex 90",
            "swrite 0x1000 --file a.bin 90",
            r#"swrite 0x1000 -f """#,
            "swrite 0x1000 -f a.bin --in b.bin",
            "salloc",
            "salloc 0",
            "salloc 0x1000 bogus_prot",
            "salloc 0x1000 rw --protect rx",
            "salloc 0x1000 --base bad_va",
            "salloc 0x1000 --protect 0",
            "salloc 0x1000 rw extra",
            "salloc 0x1000 --base 0x1000 --base 0x2000",
            "sprot",
            "sprot 0x1000",
            "sprot 0x1000 0 0x100",
            "sprot 0x1000 0 0 rx",
            "sprot 0x1000 0 0x100 rx --offset 0",
            "sprot 0x1000 rx --size 0",
            "sprot 0x1000 bogus_prot",
            "sprot 0x1000 0 0x100 rx extra",
            "sfree",
            "sfree not_an_addr",
            "sfree 0x1000 0x2000",
            "sload",
            r#"sload """#,
            "sload a.dll --timeout 0xFFFFFFFF",
            "sload a.dll --hijack 0",
            "sload a.dll --timeout 10 --timeout 20",
            "sload a.dll --hijack 1 --hijack 2",
            "sload a.dll extra",
            "sunload",
            "sunload a.dll --timeout 0xFFFFFFFF",
            "sunload a.dll --hijack 0",
            "slist bogus",
            "slist allocs extra",
            "sallocs extra",
        ] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, bad), 1, "expected error for: {bad}");
            assert!(
                !backend.stdout.is_empty(),
                "expected clear error text for: {bad}"
            );
            assert_eq!(
                backend.events,
                vec![Event::ParseModules],
                "parse error must not invoke backend for: {bad}"
            );
        }

        // 3. Aliases and grouped forms dispatch identically.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "attach 0x1092"), 0);
        assert!(backend.events.contains(&Event::SessionOpen(0x1092)));
        assert!(backend.stdout_str().contains("session opened: pid=4242"));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "detach"), 0);
        assert!(backend.events.contains(&Event::SessionClose));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sess open --name=1234"), 0);
        assert!(backend.events.contains(&Event::ResolveProcessName("1234".to_string())));
        assert!(backend.events.contains(&Event::SessionOpen(4243)));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sc"), 0);

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "so target.exe"), 0);
        assert!(backend.events.contains(&Event::ResolveProcessName("target.exe".to_string())));
        assert!(backend.events.contains(&Event::SessionOpen(4242)));

        // Aliases: ss / sinfo / session status, sm / session mod, se / session exp.
        for cmd in ["ss", "sinfo", "session info", "session status"] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, cmd), 0, "cmd={cmd}");
            assert!(backend.stdout_str().contains("session: active pid=4242"));
        }

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sm kernel32.dll -r"), 0);
        assert!(backend.events.contains(&Event::SessionRefreshModules));
        assert!(backend.stdout_str().contains("'kernel32.dll'"));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "se kernel32.dll!LoadLibraryW"), 0);
        assert_eq!(
            backend.stdout_str(),
            "kernel32.dll!LoadLibraryW = 0x00007FF820001200\n"
        );

        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, "session export kernel32.dll LoadLibraryW"),
            0
        );
        assert_eq!(
            backend.stdout_str(),
            "kernel32.dll!LoadLibraryW = 0x00007FF820001200\n"
        );

        // Alloc / protect / write / read / list / load / unload / free aliases.
        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, "sa 0x2000 --base 0x20000000 -p rw"),
            0
        );
        assert!(backend.events.contains(&Event::SessionAlloc {
            preferred_base: 0x2000_0000,
            size: 0x2000,
            protect: 0x04,
        }));

        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, "sp 0x20000000 rx --offset 0x1000 --size 0x1000"),
            0
        );
        assert!(backend.events.contains(&Event::SessionProtect {
            base: 0x2000_0000,
            offset: 0x1000,
            len: Some(0x1000),
            new_protect: 0x20,
        }));

        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, "sw 0x20000000 -x 0x5 90c3"),
            0
        );
        assert!(backend.events.contains(&Event::SessionWrite {
            addr: 0x2000_0000,
            data: vec![0x05, 0x90, 0xC3],
        }));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sr 0x20000000 3 --compact"), 0);
        assert_eq!(backend.stdout_str(), "hex: 0590c3\n");

        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, r"session write 0x20000010 -f C:\payload.bin"),
            0
        );
        assert!(backend.events.contains(&Event::SessionWrite {
            addr: 0x2000_0010,
            data: vec![0xDE, 0xAD, 0xBE, 0xEF],
        }));

        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, r"sr 0x20000010 4 -o C:\readback.bin"),
            0
        );
        assert_eq!(
            backend
                .mock_fs
                .as_ref()
                .unwrap()
                .get(Path::new(r"C:\readback.bin"))
                .map(Vec::as_slice),
            Some([0xDE, 0xAD, 0xBE, 0xEF].as_slice())
        );

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sallocs"), 0);
        assert!(backend.stdout_str().contains("allocations (1):"));
        assert!(backend.stdout_str().contains("0x0000000020000000"));

        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, r"sl C:\mods\probe.dll --timeout 1500 --hijack 777"),
            0
        );
        assert!(backend.events.contains(&Event::SessionLoadModule {
            path: r"C:\mods\probe.dll".to_string(),
            mode: InvokeMode::ThreadHijack { tid: 777 },
            timeout_ms: 1500,
        }));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sls loaded"), 0);
        assert!(backend.stdout_str().contains("'probe.dll'"));

        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, "su probe.dll --timeout 1500"),
            0
        );
        assert!(backend.events.contains(&Event::SessionUnloadModule {
            name: "probe.dll".to_string(),
            mode: InvokeMode::RemoteThread,
            timeout_ms: 1500,
        }));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sf 0x20000000"), 0);
        assert!(backend.events.contains(&Event::SessionFree(0x2000_0000)));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "session allocs"), 0);
        assert_eq!(backend.stdout_str(), "allocations: none\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "session close"), 0);
        assert!(backend.stdout_str().contains("session closed:"));
    }

    #[test]
    fn session_dispatch_error_returns_and_idempotent_close() {
        let mut backend = MockBackend::new();
        backend.mock_fs = Some(HashMap::from([
            (PathBuf::from(r"C:\empty.bin"), Vec::new()),
            (
                PathBuf::from(r"C:\huge.bin"),
                vec![0u8; super::MAX_CLI_MEM_OP_SIZE + 1],
            ),
        ]));
        backend.process_names.insert(
            "ambig.exe".to_string(),
            Err("ambiguous process name 'ambig.exe': matched pids 100, 200; pass an explicit pid"
                .to_string()),
        );

        // 1. Closed-state queries and idempotent close return 0.
        assert_eq!(process_with(&mut backend, "sstatus"), 0);
        assert_eq!(backend.stdout_str(), "session: none (closed)\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "slist"), 0);
        assert_eq!(backend.stdout_str(), "sessions: none\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "slist sessions"), 0);
        assert_eq!(backend.stdout_str(), "sessions: none\n");

        for _ in 0..2 {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, "sclose"), 0);
            assert_eq!(backend.stdout_str(), "session already closed\n");
        }

        // 2. Every operation requiring an active session returns 1 when closed.
        for cmd in [
            "smod",
            "smod kernel32.dll",
            "smod -r",
            "sexp kernel32.dll LoadLibraryW",
            "sread 0x1000 4",
            "swrite 0x1000 90",
            "salloc 0x1000",
            "sprot 0x1000 rx",
            "sfree 0x1000",
            r"sload C:\a.dll",
            "sunload a.dll",
            "slist allocs",
            "sallocs",
            "slist modules",
            "slist loaded",
        ] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, cmd), 1, "cmd={cmd}");
            assert!(
                backend.stdout_str().contains("no active target session"),
                "cmd={cmd} stdout={:?}",
                backend.stdout_str()
            );
        }

        // 3. Open failures: pid 0, unknown name, ambiguous name, backend error.
        for (cmd, expected_substr) in [
            ("sopen 0", "invalid target process id"),
            ("sopen missing.exe", "no running process found"),
            ("sopen ambig.exe", "ambiguous process name"),
        ] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, cmd), 1, "cmd={cmd}");
            assert!(
                backend.stdout_str().contains(expected_substr),
                "cmd={cmd} stdout={:?}",
                backend.stdout_str()
            );
        }

        // 4. Open succeeds; second open while active fails with exit 1.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sopen 4242"), 0);
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sopen 9999"), 1);
        assert!(backend.stdout_str().contains("already active"));

        // 5. Active-session backend errors all return exit 1 with clear diagnostics.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "smod missing.dll"), 1);
        assert!(backend.stdout_str().contains("module not found"));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sexp kernel32.dll MissingFn"), 1);
        assert!(backend.stdout_str().contains("export MissingFn not found"));

        backend.clear_trace();
        backend.session_read_err = Some("hypercall read fault".to_string());
        assert_eq!(process_with(&mut backend, "sread 0x1000 8"), 1);
        assert!(backend.stdout_str().contains("hypercall read fault"));
        backend.session_read_err = None;

        backend.clear_trace();
        backend.session_write_err = Some("page not present".to_string());
        assert_eq!(process_with(&mut backend, "swrite 0x1000 90"), 1);
        assert!(backend.stdout_str().contains("page not present"));
        backend.session_write_err = None;

        for (cmd, expected) in [
            (r"swrite 0x1000 --file C:\missing.bin", "not found"),
            (r"swrite 0x1000 --file C:\empty.bin", "is empty"),
            (r"swrite 0x1000 --file C:\huge.bin", "exceeds maximum"),
        ] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, cmd), 1, "cmd={cmd}");
            assert!(
                backend.stdout_str().contains(expected),
                "cmd={cmd} stdout={:?}",
                backend.stdout_str()
            );
        }

        backend.clear_trace();
        backend.session_alloc_err = Some("VirtualAllocEx failed".to_string());
        assert_eq!(process_with(&mut backend, "salloc 0x1000"), 1);
        assert!(backend.stdout_str().contains("VirtualAllocEx failed"));
        backend.session_alloc_err = None;

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sprot 0xDEAD0000 rx"), 1);
        assert!(backend.stdout_str().contains("not recorded"));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sfree 0xDEAD0000"), 1);
        assert!(backend.stdout_str().contains("not recorded"));

        backend.clear_trace();
        backend.session_load_err = Some("LoadLibraryW failed".to_string());
        assert_eq!(process_with(&mut backend, r"sload C:\bad.dll"), 1);
        assert!(backend.stdout_str().contains("LoadLibraryW failed"));
        backend.session_load_err = None;

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sunload notloaded.dll"), 1);
        assert!(backend.stdout_str().contains("not recorded as loaded"));

        // 6. Teardown errors during `sclose` report errors and exit 1; subsequent `sclose` is idempotent (0).
        backend.clear_trace();
        backend.session_close_errors = vec!["free region 0x20000000: win32_error=5".to_string()];
        assert_eq!(process_with(&mut backend, "sclose"), 1);
        assert!(backend.stdout_str().contains("session closed:"));
        assert!(
            backend
                .stdout_str()
                .contains("sclose: error: free region 0x20000000: win32_error=5")
        );

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sclose"), 0);
        assert_eq!(backend.stdout_str(), "session already closed\n");
    }

    #[test]
    fn session_repl_and_bridge_mode_framed_output() {
        // 1. Interactive REPL flow with session commands.
        let mut repl_backend = MockBackend::new();
        repl_backend
            .process_names
            .insert("target.exe".to_string(), Ok(4242));
        repl_backend.session_exports.insert(
            ("kernel32.dll".to_string(), "LoadLibraryW".to_string()),
            0x0000_7FF8_2000_1200,
        );
        let repl_input = concat!(
            "sopen target.exe\n",
            "smod kernel32.dll\n",
            "sexp kernel32.dll!LoadLibraryW\n",
            "salloc 0x1000 rw\n",
            "swrite 0x20000000000 48 83 ec 20\n",
            "sread 0x20000000000 4 --compact\n",
            "sclose\n",
            "sclose\n",
            "exit\n",
        );
        let mut repl_cursor = Cursor::new(repl_input.as_bytes());
        run_with(&mut repl_cursor, &mut repl_backend);
        let repl_out = repl_backend.stdout_str();
        assert!(repl_out.contains("> session opened: pid=4242"));
        assert!(repl_out.contains("'kernel32.dll' base=0x00007FF820000000"));
        assert!(repl_out.contains("kernel32.dll!LoadLibraryW = 0x00007FF820001200"));
        assert!(repl_out.contains("allocated region: base=0x0000020000000000"));
        assert!(repl_out.contains("wrote 4 byte(s) to 0x0000020000000000"));
        assert!(repl_out.contains("hex: 4883ec20"));
        assert!(repl_out.contains("session closed: process_alive=true"));
        assert!(repl_out.contains("session already closed"));

        // 2. Framed bridge mode flow: both success (`:0`) and error (`:1`) requests preserve exact framing.
        let mut bridge_backend = MockBackend::new();
        bridge_backend
            .process_names
            .insert("target.exe".to_string(), Ok(4242));
        bridge_backend.session_exports.insert(
            ("kernel32.dll".to_string(), "LoadLibraryW".to_string()),
            0x0000_7FF8_2000_1200,
        );
        let bridge_stream = concat!(
            "b1\tsopen target.exe\n",
            "b2\tsstatus\n",
            "b3\tsalloc 0x1000 rw\n",
            "b4\tswrite 0x20000000000 deadbeef\n",
            "b5\tsread 0x20000000000 4 --compact\n",
            "b6\tslist allocs\n",
            "b7\tsclose\n",
            "b8\tsclose\n",
            "b9\tsread 0x20000000000 4\n",
            "b10\texit\n",
        );
        let mut bridge_reader = Cursor::new(bridge_stream.as_bytes());
        assert_eq!(run_bridge_with(&mut bridge_reader, &mut bridge_backend), 0);

        let out = bridge_backend.stdout_str();
        for expected in [
            "@hyperrev:begin:b1\nsession opened: pid=4242",
            "@hyperrev:end:b1:0\n",
            "@hyperrev:begin:b2\nsession: active pid=4242",
            "@hyperrev:end:b2:0\n",
            "@hyperrev:begin:b3\nallocated region: base=0x0000020000000000 size=0x1000 protect=rw (0x04)\n@hyperrev:end:b3:0\n",
            "@hyperrev:begin:b4\nwrote 4 byte(s) to 0x0000020000000000\n@hyperrev:end:b4:0\n",
            "@hyperrev:begin:b5\nhex: deadbeef\n@hyperrev:end:b5:0\n",
            "@hyperrev:begin:b6\nallocations (1):\n  [0] base=0x0000020000000000 size=0x1000 protect=rw (0x04)\n@hyperrev:end:b6:0\n",
            "@hyperrev:begin:b7\nsession closed: process_alive=true skipped_remote_ops=false thread_restored=false mapped_modules=0 unloaded_modules=0 freed_regions=1\n@hyperrev:end:b7:0\n",
            "@hyperrev:begin:b8\nsession already closed\n@hyperrev:end:b8:0\n",
            "@hyperrev:begin:b9\nsread: no active target session\n@hyperrev:end:b9:1\n",
            "@hyperrev:begin:b10\n@hyperrev:end:b10:0\n",
        ] {
            assert!(
                out.contains(expected),
                "bridge output missing {expected:?}\nfull output:\n{out}"
            );
        }
    }

    #[test]
    fn host_mock_end_to_end_real_session_manager_cli_flow() {
        use core::cell::RefCell;
        use std::rc::Rc;

        use shared::hypercall::{HcMemStatus, MemOpResponse};
        use windows_sys::Win32::Foundation::{
            ERROR_NO_MORE_FILES, FILETIME, HANDLE, STILL_ACTIVE, WAIT_OBJECT_0, WAIT_TIMEOUT,
        };
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
        };
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE_READ, PAGE_READWRITE,
        };
        use windows_sys::core::BOOL;

        use crate::hypercall::{MemOpError, MemOpErrorKind};
        use crate::nt::process::ProcessBackend;
        use crate::nt::remote_alloc::{RemoteAllocBackend, RemoteMemoryInfo};
        use crate::nt::thread::{AlignedContext, ThreadBackend};
        use crate::sys::process::{ProcessResolveError, ResolvedProcess};
        use crate::sys::session::{
            SessionBackend, SessionManager, test_backend::with_mock,
        };

        const TARGET_PID: u32 = 4242;
        const TARGET_CR3: u64 = 0x0000_0001_4242_0000;
        const WRITER_CR3: u64 = 0x0000_0001_1111_0000;
        const TARGET_EPROCESS: u64 = 0xFFFF_B400_1234_0000;
        const MAIN_BASE: u64 = 0x0000_7FF6_1000_0000;
        const KERNEL32_BASE: u64 = 0x0000_7FF8_2000_0000;
        const LOAD_LIBRARY_W_RVA: u32 = 0x1200;
        const FREE_LIBRARY_RVA: u32 = 0x1300;
        const TARGET_API_RVA: u32 = 0x1450;
        const PROC_HANDLE: HANDLE = core::ptr::without_provenance_mut(0x1010);
        const MOD_SNAP_HANDLE: HANDLE = core::ptr::without_provenance_mut(0x2020);
        const PROC_SNAP_HANDLE: HANDLE = core::ptr::without_provenance_mut(0x2030);
        const PAGE_SZ: usize = 0x1000;

        fn write_u16(buf: &mut [u8], off: usize, v: u16) {
            buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
        }
        fn write_u32(buf: &mut [u8], off: usize, v: u32) {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        fn write_i32(buf: &mut [u8], off: usize, v: i32) {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        fn copy_wide(dst: &mut [u16], s: &str) {
            dst.fill(0);
            for (slot, unit) in dst.iter_mut().zip(s.encode_utf16()) {
                *slot = unit;
            }
        }
        fn build_pe64(exports: &[(&[u8], u32)]) -> Vec<u8> {
            let mut img = vec![0u8; 0x3000];
            write_u16(&mut img, 0x00, 0x5A4D);
            let lfanew = 0x80usize;
            write_i32(&mut img, 0x3C, lfanew as i32);
            write_u32(&mut img, lfanew, 0x0000_4550);
            write_u16(&mut img, lfanew + 0x04, 0x8664);
            write_u16(&mut img, lfanew + 0x06, 2);
            write_u16(&mut img, lfanew + 0x14, 0x00F0);
            write_u16(&mut img, lfanew + 0x16, 0x0022);
            let opt = lfanew + 0x18;
            write_u16(&mut img, opt, 0x020B);
            write_u32(&mut img, opt + 0x38, 0x3000);
            write_u32(&mut img, opt + 0x3C, 0x0400);
            write_u32(&mut img, opt + 0x6C, 16);
            let sec0 = opt + 0x00F0;
            img[sec0..sec0 + 8].copy_from_slice(b".text\0\0\0");
            write_u32(&mut img, sec0 + 0x08, 0x1000);
            write_u32(&mut img, sec0 + 0x0C, 0x1000);
            write_u32(&mut img, sec0 + 0x24, 0x6000_0020);
            let sec1 = sec0 + 40;
            img[sec1..sec1 + 8].copy_from_slice(b".rdata\0\0");
            write_u32(&mut img, sec1 + 0x08, 0x1000);
            write_u32(&mut img, sec1 + 0x0C, 0x2000);
            write_u32(&mut img, sec1 + 0x24, 0x4000_0040);
            if !exports.is_empty() {
                let exp_rva = 0x2000usize;
                write_u32(&mut img, opt + 0x70, exp_rva as u32);
                write_u32(&mut img, opt + 0x74, 0x0800);
                let count = exports.len();
                let funcs_rva = exp_rva + 0x40;
                let names_rva = funcs_rva + count * 4;
                let ords_rva = names_rva + count * 4;
                let mut str_cur = ords_rva + count * 2;
                write_u32(&mut img, exp_rva + 0x10, 1);
                write_u32(&mut img, exp_rva + 0x14, count as u32);
                write_u32(&mut img, exp_rva + 0x18, count as u32);
                write_u32(&mut img, exp_rva + 0x1C, funcs_rva as u32);
                write_u32(&mut img, exp_rva + 0x20, names_rva as u32);
                write_u32(&mut img, exp_rva + 0x24, ords_rva as u32);
                for (idx, (name, rva)) in exports.iter().enumerate() {
                    write_u32(&mut img, funcs_rva + idx * 4, *rva);
                    write_u32(&mut img, names_rva + idx * 4, str_cur as u32);
                    write_u16(&mut img, ords_rva + idx * 2, idx as u16);
                    img[str_cur..str_cur + name.len()].copy_from_slice(name);
                    img[str_cur + name.len()] = 0;
                    str_cur += name.len() + 1;
                }
            }
            img
        }

        struct E2eHostState {
            last_error: u32,
            processes: Vec<(u32, String)>,
            proc_cursor: usize,
            modules: Vec<ProcessModule>,
            mod_cursor: usize,
            pages: BTreeMap<u64, [u8; PAGE_SZ]>,
            next_alloc_base: u64,
            regions: HashMap<u64, (usize, u32)>,
            next_dll_base: u64,
            next_thread_handle: usize,
            thread_exits: HashMap<usize, u32>,
            closed_proc_handles: usize,
            freed_bases: Vec<u64>,
            loaded_dlls: Vec<String>,
            freed_dll_handles: Vec<u64>,
        }

        impl E2eHostState {
            fn new() -> Self {
                let mut st = Self {
                    last_error: 0,
                    processes: vec![
                        (100, "explorer.exe".to_string()),
                        (TARGET_PID, "TargetApp.exe".to_string()),
                    ],
                    proc_cursor: 0,
                    modules: vec![
                        ProcessModule {
                            base: MAIN_BASE,
                            size: 0x3000,
                            name: "TargetApp.exe".to_string(),
                            path: r"C:\Apps\TargetApp.exe".to_string(),
                        },
                        ProcessModule {
                            base: KERNEL32_BASE,
                            size: 0x3000,
                            name: "kernel32.dll".to_string(),
                            path: r"C:\Windows\System32\kernel32.dll".to_string(),
                        },
                    ],
                    mod_cursor: 0,
                    pages: BTreeMap::new(),
                    next_alloc_base: 0x0000_0200_0000_0000,
                    regions: HashMap::new(),
                    next_dll_base: 0x0000_7FF9_1000_0000,
                    next_thread_handle: 0x5000,
                    thread_exits: HashMap::new(),
                    closed_proc_handles: 0,
                    freed_bases: Vec::new(),
                    loaded_dlls: Vec::new(),
                    freed_dll_handles: Vec::new(),
                };
                st.map_image(MAIN_BASE, &build_pe64(&[]));
                st.map_image(
                    KERNEL32_BASE,
                    &build_pe64(&[
                        (b"LoadLibraryW", LOAD_LIBRARY_W_RVA),
                        (b"FreeLibrary", FREE_LIBRARY_RVA),
                        (b"TargetApi", TARGET_API_RVA),
                    ]),
                );
                st
            }

            fn map_image(&mut self, base: u64, bytes: &[u8]) {
                for (i, chunk) in bytes.chunks(PAGE_SZ).enumerate() {
                    let mut page = [0u8; PAGE_SZ];
                    page[..chunk.len()].copy_from_slice(chunk);
                    self.pages.insert(base + (i as u64) * PAGE_SZ as u64, page);
                }
            }

            fn read_wide_z(&self, addr: u64) -> String {
                let mut units = Vec::new();
                for idx in 0..260u64 {
                    let a = addr + idx * 2;
                    let p0 = a & !(PAGE_SZ as u64 - 1);
                    let o0 = (a as usize) & (PAGE_SZ - 1);
                    let p1 = (a + 1) & !(PAGE_SZ as u64 - 1);
                    let o1 = ((a + 1) as usize) & (PAGE_SZ - 1);
                    let (Some(b0), Some(b1)) = (self.pages.get(&p0), self.pages.get(&p1)) else {
                        break;
                    };
                    let u = u16::from_le_bytes([b0[o0], b1[o1]]);
                    if u == 0 {
                        break;
                    }
                    units.push(u);
                }
                String::from_utf16_lossy(&units)
            }
        }

        #[derive(Clone)]
        struct E2eHostBackend(Rc<RefCell<E2eHostState>>);

        impl ProcessBackend for E2eHostBackend {
            fn open_process(&self, _access: u32, _inherit: bool, pid: u32) -> HANDLE {
                if pid == TARGET_PID {
                    PROC_HANDLE
                } else {
                    self.0.borrow_mut().last_error = 87;
                    core::ptr::null_mut()
                }
            }

            unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
                if handle == PROC_HANDLE {
                    self.0.borrow_mut().closed_proc_handles += 1;
                }
                1
            }

            unsafe fn get_exit_code_process(&self, _handle: HANDLE, exit_code: &mut u32) -> BOOL {
                *exit_code = STILL_ACTIVE as u32;
                1
            }

            unsafe fn wait_for_single_object(&self, _handle: HANDLE, _timeout_ms: u32) -> u32 {
                WAIT_TIMEOUT
            }

            unsafe fn get_process_times(
                &self,
                _handle: HANDLE,
                creation: &mut FILETIME,
                _exit: &mut FILETIME,
                _kernel: &mut FILETIME,
                _user: &mut FILETIME,
            ) -> BOOL {
                creation.dwLowDateTime = 0x1122_3344;
                creation.dwHighDateTime = 0x01DB_0000;
                1
            }

            unsafe fn is_wow64_process(&self, _handle: HANDLE, is_wow64: &mut BOOL) -> BOOL {
                *is_wow64 = 0;
                1
            }

            fn get_current_process_id(&self) -> u32 {
                1000
            }

            fn create_toolhelp32_snapshot(&self, flags: u32, _pid: u32) -> HANDLE {
                let mut st = self.0.borrow_mut();
                if flags == TH32CS_SNAPPROCESS {
                    st.proc_cursor = 0;
                    PROC_SNAP_HANDLE
                } else {
                    st.mod_cursor = 0;
                    MOD_SNAP_HANDLE
                }
            }

            unsafe fn module32_first_w(
                &self,
                snapshot: HANDLE,
                entry: &mut MODULEENTRY32W,
            ) -> BOOL {
                if snapshot != MOD_SNAP_HANDLE {
                    return 0;
                }
                self.0.borrow_mut().mod_cursor = 0;
                // SAFETY: Forwarded to `module32_next_w` within the same mock.
                unsafe { self.module32_next_w(snapshot, entry) }
            }

            unsafe fn module32_next_w(
                &self,
                snapshot: HANDLE,
                entry: &mut MODULEENTRY32W,
            ) -> BOOL {
                if snapshot != MOD_SNAP_HANDLE {
                    return 0;
                }
                let mut st = self.0.borrow_mut();
                if st.mod_cursor >= st.modules.len() {
                    st.last_error = ERROR_NO_MORE_FILES;
                    return 0;
                }
                let m = st.modules[st.mod_cursor].clone();
                st.mod_cursor += 1;
                entry.modBaseAddr = core::ptr::without_provenance_mut(m.base as usize);
                entry.modBaseSize = m.size;
                copy_wide(&mut entry.szModule, &m.name);
                copy_wide(&mut entry.szExePath, &m.path);
                1
            }

            unsafe fn process32_first_w(
                &self,
                snapshot: HANDLE,
                entry: &mut PROCESSENTRY32W,
            ) -> BOOL {
                if snapshot != PROC_SNAP_HANDLE {
                    return 0;
                }
                self.0.borrow_mut().proc_cursor = 0;
                // SAFETY: Forwarded to `process32_next_w` within the same mock.
                unsafe { self.process32_next_w(snapshot, entry) }
            }

            unsafe fn process32_next_w(
                &self,
                snapshot: HANDLE,
                entry: &mut PROCESSENTRY32W,
            ) -> BOOL {
                if snapshot != PROC_SNAP_HANDLE {
                    return 0;
                }
                let mut st = self.0.borrow_mut();
                if st.proc_cursor >= st.processes.len() {
                    st.last_error = ERROR_NO_MORE_FILES;
                    return 0;
                }
                let (pid, name) = st.processes[st.proc_cursor].clone();
                st.proc_cursor += 1;
                entry.th32ProcessID = pid;
                entry.th32ParentProcessID = 4;
                copy_wide(&mut entry.szExeFile, &name);
                1
            }

            fn get_last_error(&self) -> u32 {
                self.0.borrow().last_error
            }
        }

        impl RemoteAllocBackend for E2eHostBackend {
            unsafe fn virtual_alloc_ex(
                &self,
                _process: HANDLE,
                address: u64,
                size: usize,
                _alloc_type: u32,
                protect: u32,
            ) -> Result<u64, u32> {
                let mut st = self.0.borrow_mut();
                let base = if address != 0 {
                    address
                } else {
                    let b = st.next_alloc_base;
                    st.next_alloc_base += ((size as u64).max(0x1000)).next_multiple_of(0x10000);
                    b
                };
                // Demand-zero committed region (pages fault into `st.pages` upon OS read/write).
                st.regions.insert(base, (size, protect));
                Ok(base)
            }

            unsafe fn virtual_protect_ex(
                &self,
                _process: HANDLE,
                address: u64,
                _size: usize,
                new_protect: u32,
            ) -> Result<u32, u32> {
                let mut st = self.0.borrow_mut();
                let region = st
                    .regions
                    .iter_mut()
                    .find(|&(&b, &mut (sz, _))| address >= b && address < b + sz as u64);
                let Some((_, (_, prot))) = region else {
                    return Err(487);
                };
                let old = *prot;
                *prot = new_protect;
                Ok(old)
            }

            unsafe fn virtual_query_ex(
                &self,
                _process: HANDLE,
                address: u64,
            ) -> Result<RemoteMemoryInfo, u32> {
                let st = self.0.borrow();
                let Some((&base, &(size, protect))) = st
                    .regions
                    .iter()
                    .find(|&(&b, &(sz, _))| address >= b && address < b + sz as u64)
                else {
                    return Err(87);
                };
                Ok(RemoteMemoryInfo {
                    base_address: base,
                    allocation_base: base,
                    allocation_protect: protect,
                    region_size: size,
                    state: MEM_COMMIT,
                    protect,
                    mem_type: MEM_PRIVATE,
                })
            }

            unsafe fn virtual_free_ex(
                &self,
                _process: HANDLE,
                address: u64,
                _size: usize,
                _free_type: u32,
            ) -> Result<(), u32> {
                let mut st = self.0.borrow_mut();
                let Some((size, _)) = st.regions.remove(&address) else {
                    return Err(487);
                };
                let pages = size.div_ceil(PAGE_SZ);
                for p in 0..pages {
                    st.pages.remove(&(address + (p as u64) * PAGE_SZ as u64));
                }
                st.freed_bases.push(address);
                Ok(())
            }

            unsafe fn read_process_memory(
                &self,
                _process: HANDLE,
                address: u64,
                out: &mut [u8],
            ) -> Result<usize, u32> {
                let mut st = self.0.borrow_mut();
                for (i, slot) in out.iter_mut().enumerate() {
                    let va = address + i as u64;
                    let page_va = va & !(PAGE_SZ as u64 - 1);
                    let off = (va as usize) & (PAGE_SZ - 1);
                    if let Some(page) = st.pages.get(&page_va) {
                        *slot = page[off];
                        continue;
                    }
                    let committed = st.regions.iter().find_map(|(&b, &(sz, prot))| {
                        let rounded = sz.next_multiple_of(PAGE_SZ) as u64;
                        (va >= b && va < b + rounded).then_some(prot)
                    });
                    let Some(prot) = committed else {
                        return Err(299);
                    };
                    if (prot & 0xFF) == 0x01 || (prot & 0x100) != 0 {
                        return Err(998);
                    }
                    let page = st.pages.entry(page_va).or_insert([0u8; PAGE_SZ]);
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
                let mut st = self.0.borrow_mut();
                for (i, &byte) in data.iter().enumerate() {
                    let va = address + i as u64;
                    let page_va = va & !(PAGE_SZ as u64 - 1);
                    let off = (va as usize) & (PAGE_SZ - 1);
                    let committed = st.regions.iter().find_map(|(&b, &(sz, prot))| {
                        let rounded = sz.next_multiple_of(PAGE_SZ) as u64;
                        (va >= b && va < b + rounded).then_some(prot)
                    });
                    if let Some(prot) = committed {
                        if (prot & 0x100) != 0 || matches!(prot & 0xFF, 0x01 | 0x02) {
                            return Err(998);
                        }
                        let page = st.pages.entry(page_va).or_insert([0u8; PAGE_SZ]);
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

        impl ThreadBackend for E2eHostBackend {
            fn open_thread(&self, _access: u32, _inherit: bool, _tid: u32) -> Result<HANDLE, u32> {
                Err(5)
            }
            unsafe fn close_handle(&self, _handle: HANDLE) -> BOOL {
                1
            }
            unsafe fn suspend_thread(&self, _handle: HANDLE) -> Result<u32, u32> {
                Err(5)
            }
            unsafe fn resume_thread(&self, _handle: HANDLE) -> Result<u32, u32> {
                Err(5)
            }
            unsafe fn get_thread_context(
                &self,
                _handle: HANDLE,
                _ctx: &mut AlignedContext,
            ) -> Result<(), u32> {
                Err(5)
            }
            unsafe fn set_thread_context(
                &self,
                _handle: HANDLE,
                _ctx: &AlignedContext,
            ) -> Result<(), u32> {
                Err(5)
            }
            unsafe fn create_remote_thread(
                &self,
                _process: HANDLE,
                _stack_size: usize,
                start_address: u64,
                parameter: u64,
                _creation_flags: u32,
            ) -> Result<(HANDLE, u32), u32> {
                let mut st = self.0.borrow_mut();
                let h = st.next_thread_handle;
                st.next_thread_handle += 0x10;
                let exit_code = if start_address == KERNEL32_BASE + u64::from(LOAD_LIBRARY_W_RVA) {
                    let path = st.read_wide_z(parameter);
                    let name = path.rsplit(['\\', '/']).next().unwrap_or(&path).to_string();
                    let base = st.next_dll_base;
                    st.next_dll_base += 0x10000;
                    st.loaded_dlls.push(path.clone());
                    st.modules.push(ProcessModule {
                        base,
                        size: 0x3000,
                        name,
                        path,
                    });
                    base as u32
                } else if start_address == KERNEL32_BASE + u64::from(FREE_LIBRARY_RVA) {
                    st.freed_dll_handles.push(parameter);
                    st.modules.retain(|m| m.base != parameter);
                    1
                } else {
                    0
                };
                st.thread_exits.insert(h, exit_code);
                Ok((core::ptr::without_provenance_mut(h), 7000 + (h as u32)))
            }
            unsafe fn wait_for_single_object(
                &self,
                _handle: HANDLE,
                _timeout_ms: u32,
            ) -> Result<u32, u32> {
                Ok(WAIT_OBJECT_0)
            }
            unsafe fn get_exit_code_thread(&self, handle: HANDLE) -> Result<u32, u32> {
                Ok(*self.0.borrow().thread_exits.get(&handle.addr()).unwrap_or(&0))
            }
        }

        impl SessionBackend for E2eHostBackend {
            unsafe fn resolve_process_cr3(
                &self,
                _kernel: &KernelState,
                pid: u32,
            ) -> Result<ResolvedProcess, ProcessResolveError> {
                if pid == TARGET_PID {
                    Ok(ResolvedProcess {
                        pid,
                        eprocess: TARGET_EPROCESS,
                        cr3: TARGET_CR3,
                        raw_directory_table_base: TARGET_CR3,
                    })
                } else {
                    Err(ProcessResolveError::ProcessNotFound { pid, visited: 0 })
                }
            }

            unsafe fn translate_va(&self, cr3: u64, va: u64) -> u64 {
                if cr3 != TARGET_CR3 {
                    return 0;
                }
                let page_va = va & !(PAGE_SZ as u64 - 1);
                if self.0.borrow().pages.contains_key(&page_va) {
                    0x0000_0002_0000_0000 | (va & 0x0FFF_FFFF)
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
                if target_cr3 != TARGET_CR3 {
                    return Err(MemOpError {
                        kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed),
                        status: Some(HcMemStatus::TargetTranslationFailed),
                        raw_response: MemOpResponse(0),
                        bytes_transferred: 0,
                    });
                }
                let st = self.0.borrow();
                for (i, slot) in out.iter_mut().enumerate() {
                    let va = target_addr + i as u64;
                    let page_va = va & !(PAGE_SZ as u64 - 1);
                    let off = (va as usize) & (PAGE_SZ - 1);
                    let Some(page) = st.pages.get(&page_va) else {
                        return Err(MemOpError {
                            kind: MemOpErrorKind::HypervisorStatus(
                                HcMemStatus::TargetTranslationFailed,
                            ),
                            status: Some(HcMemStatus::TargetTranslationFailed),
                            raw_response: MemOpResponse(0),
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
                if target_cr3 != TARGET_CR3 {
                    return Err(MemOpError {
                        kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed),
                        status: Some(HcMemStatus::TargetTranslationFailed),
                        raw_response: MemOpResponse(0),
                        bytes_transferred: 0,
                    });
                }
                let mut st = self.0.borrow_mut();
                for (i, &b) in data.iter().enumerate() {
                    let va = target_addr + i as u64;
                    let page_va = va & !(PAGE_SZ as u64 - 1);
                    let off = (va as usize) & (PAGE_SZ - 1);
                    let Some(page) = st.pages.get_mut(&page_va) else {
                        return Err(MemOpError {
                            kind: MemOpErrorKind::HypervisorStatus(
                                HcMemStatus::TargetTranslationFailed,
                            ),
                            status: Some(HcMemStatus::TargetTranslationFailed),
                            raw_response: MemOpResponse(0),
                            bytes_transferred: i,
                        });
                    };
                    page[off] = b;
                }
                Ok(())
            }

            fn sleep_ms(&self, _ms: u32) {}
        }

        // CommandBackend delegating every session call directly to the REAL `SessionManager`
        // and process-name resolution directly to `nt::process::find_pid_by_name`.
        struct RealSessionCliBackend {
            sessions: SessionManager,
            kernel: KernelState,
            mock_fs: HashMap<PathBuf, Vec<u8>>,
            stdout: Vec<u8>,
        }

        impl RealSessionCliBackend {
            fn new() -> Self {
                let mut kernel = KernelState::new();
                kernel.user_cr3 = WRITER_CR3;
                kernel.kernel_cr3 = WRITER_CR3;
                Self {
                    sessions: SessionManager::new(),
                    kernel,
                    mock_fs: HashMap::new(),
                    stdout: Vec::new(),
                }
            }

            fn take_stdout(&mut self) -> String {
                String::from_utf8(core::mem::take(&mut self.stdout))
                    .expect("CLI stdout must be valid UTF-8")
            }
        }

        impl CommandBackend for RealSessionCliBackend {
            fn curr_cr3(&mut self) -> u64 {
                WRITER_CR3
            }
            fn translate_va(&mut self, _cr3: u64, _va: u64) -> u64 {
                0
            }
            fn phys_copy(&mut self, _s: u64, _d: u64, _n: u64) -> bool {
                false
            }
            fn virt_copy(&mut self, _sc: u64, _sv: u64, _dc: u64, _dv: u64, _n: u64) -> bool {
                false
            }
            fn hide_page(&mut self, _gpa: u64) -> bool {
                false
            }
            fn rem_heap_size(&mut self) -> usize {
                0
            }
            fn flush_logs(&mut self, _out: &mut [LogEntry]) -> usize {
                0
            }
            fn parse_modules(&mut self) {}
            fn kernel_state(&self) -> &KernelState {
                &self.kernel
            }
            fn ensure_hooks_init(&mut self) -> bool {
                false
            }
            fn hook_install(&mut self, _va: usize, _pre: &[u8], _post: &[u8], _mon: bool) -> bool {
                false
            }
            fn hook_remove(&mut self, _va: usize) -> bool {
                false
            }
            fn dump_to_disk(&mut self, _path: &Path, _mod_va: u64) -> bool {
                false
            }
            fn script_compile(&mut self, _src: &str, _aliases: &super::alias::AliasMap) -> Vec<u8> {
                Vec::new()
            }
            fn script_compile_file(
                &mut self,
                _path: &Path,
                _aliases: &super::alias::AliasMap,
            ) -> Vec<u8> {
                Vec::new()
            }
            fn resolve_process_name(&mut self, name: &str) -> Result<u32, String> {
                crate::nt::process::find_pid_by_name(name).map_err(|e| e.to_string())
            }
            fn session_open(&mut self, pid: u32) -> Result<SessionStatus, String> {
                self.sessions
                    .open(&self.kernel, pid)
                    .map_err(|e| e.to_string())
            }
            fn session_close(&mut self) -> TeardownReport {
                self.sessions.close()
            }
            fn session_status(&self) -> Option<SessionStatus> {
                self.sessions.status()
            }
            fn session_modules(&self) -> Result<Vec<ProcessModule>, String> {
                self.sessions
                    .modules()
                    .map(|m| m.to_vec())
                    .map_err(|e| e.to_string())
            }
            fn session_refresh_modules(&mut self) -> Result<Vec<ProcessModule>, String> {
                self.sessions
                    .refresh_modules()
                    .map(|m| m.to_vec())
                    .map_err(|e| e.to_string())
            }
            fn session_resolve_module(&self, name: &str) -> Result<ProcessModule, String> {
                self.sessions
                    .resolve_module(name)
                    .cloned()
                    .map_err(|e| e.to_string())
            }
            fn session_resolve_export(&self, module: &str, symbol: &str) -> Result<u64, String> {
                self.sessions
                    .resolve_export(module, symbol)
                    .map_err(|e| e.to_string())
            }
            fn session_read_memory(&self, addr: u64, out: &mut [u8]) -> Result<(), String> {
                self.sessions
                    .read_memory(addr, out)
                    .map_err(|e| e.to_string())
            }
            fn session_write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), String> {
                self.sessions
                    .write_memory(addr, data)
                    .map_err(|e| e.to_string())
            }
            fn session_alloc_region(
                &mut self,
                preferred_base: u64,
                size: usize,
                protect: u32,
            ) -> Result<u64, String> {
                self.sessions
                    .alloc_region_at(preferred_base, size, protect)
                    .map_err(|e| e.to_string())
            }
            fn session_protect_region(
                &mut self,
                base: u64,
                offset: usize,
                len: Option<usize>,
                new_protect: u32,
            ) -> Result<u32, String> {
                self.sessions
                    .protect_region(base, offset, len, new_protect)
                    .map_err(|e| e.to_string())
            }
            fn session_free_region(&mut self, base: u64) -> Result<(), String> {
                self.sessions.free_region(base).map_err(|e| e.to_string())
            }
            fn session_regions(&self) -> Result<Vec<RegionSnapshot>, String> {
                self.sessions.regions().map_err(|e| e.to_string())
            }
            fn session_load_module(
                &mut self,
                path: &str,
                mode: InvokeMode,
                timeout_ms: u32,
            ) -> Result<LoadedModuleRecord, String> {
                self.sessions
                    .load_module_with(path, mode, timeout_ms)
                    .map_err(|e| e.to_string())
            }
            fn session_unload_module(
                &mut self,
                name: &str,
                mode: InvokeMode,
                timeout_ms: u32,
            ) -> Result<LoadedModuleRecord, String> {
                self.sessions
                    .unload_module_with(name, mode, timeout_ms)
                    .map_err(|e| e.to_string())
            }
            fn session_loaded_modules(&self) -> Result<Vec<LoadedModuleRecord>, String> {
                self.sessions
                    .loaded_modules()
                    .map(|m| m.to_vec())
                    .map_err(|e| e.to_string())
            }
            fn session_map_image(
                &mut self,
                path: &str,
                pe_bytes: &[u8],
                opts: MapImageOptions,
            ) -> Result<MappedModuleInfo, String> {
                self.sessions
                    .map_image(path, pe_bytes, opts)
                    .map_err(|e| e.to_string())
            }
            fn session_unmap_image(
                &mut self,
                target: UnmapTarget<'_>,
                opts: UnmapImageOptions,
            ) -> Result<MappedModuleInfo, String> {
                self.sessions
                    .unmap_image_with(target, opts)
                    .map_err(|e| e.to_string())
            }
            fn session_mapped_modules(&self) -> Result<Vec<MappedModuleInfo>, String> {
                self.sessions.mapped_modules().map_err(|e| e.to_string())
            }
            fn lifecycle_launch(
                &mut self,
                _spec: &LaunchSpec,
                _policy: LifecyclePolicy,
                _attach_timeout_ms: u32,
            ) -> Result<LifecycleSnapshot, LifecycleCommandError> {
                Err(LifecycleCommandError::from_message(
                    "lifecycle controller not configured in session-only harness",
                    false,
                ))
            }
            fn lifecycle_attach(
                &mut self,
                _target: &AttachTarget,
                _attach_timeout_ms: u32,
            ) -> Result<LifecycleSnapshot, LifecycleCommandError> {
                Err(LifecycleCommandError::from_message(
                    "lifecycle controller not configured in session-only harness",
                    false,
                ))
            }
            fn lifecycle_load(
                &mut self,
                _spec: &ModuleLoadSpec,
            ) -> Result<LoadedModuleReady, LifecycleCommandError> {
                Err(LifecycleCommandError::from_message(
                    "lifecycle controller not configured in session-only harness",
                    false,
                ))
            }
            fn lifecycle_dry_run_launch(
                &self,
                _spec: &LaunchSpec,
                _policy: LifecyclePolicy,
                _attach_timeout_ms: u32,
            ) -> Result<LaunchDryRunPlan, LifecycleCommandError> {
                Err(LifecycleCommandError::from_message(
                    "lifecycle controller not configured in session-only harness",
                    false,
                ))
            }
            fn lifecycle_dry_run_attach(
                &self,
                _target: &AttachTarget,
                _attach_timeout_ms: u32,
            ) -> Result<AttachDryRunPlan, LifecycleCommandError> {
                Err(LifecycleCommandError::from_message(
                    "lifecycle controller not configured in session-only harness",
                    false,
                ))
            }
            fn lifecycle_dry_run_load(
                &self,
                _spec: &ModuleLoadSpec,
            ) -> Result<LoadDryRunPlan, LifecycleCommandError> {
                Err(LifecycleCommandError::from_message(
                    "lifecycle controller not configured in session-only harness",
                    false,
                ))
            }
            fn lifecycle_procs(
                &self,
                _filter: Option<&str>,
                _include_all: bool,
            ) -> Result<Vec<InspectedProcess>, LifecycleCommandError> {
                Ok(Vec::new())
            }
            fn lifecycle_snapshot(&self) -> LifecycleSnapshot {
                LifecycleSnapshot {
                    phase: LifecyclePhase::Idle,
                    launched_by_controller: false,
                    pid: None,
                    primary_tid: None,
                    creation_time: None,
                    session: None,
                    tainted: false,
                    taint_reason: None,
                    exit_code: None,
                    ready_events: Vec::new(),
                    stop_events: Vec::new(),
                }
            }
            fn lifecycle_poll_events(&mut self) -> Vec<LifecycleEvent> {
                Vec::new()
            }
            fn lifecycle_teardown(&mut self) -> LifecycleTeardownReport {
                LifecycleTeardownReport {
                    already_closed: true,
                    ..LifecycleTeardownReport::default()
                }
            }
            fn lifecycle_cancel(&mut self) -> Result<(), LifecycleCommandError> {
                Err(LifecycleCommandError::no_active_lifecycle())
            }
            fn read_file_bytes(&mut self, path: &Path) -> Result<Vec<u8>, String> {
                self.mock_fs
                    .get(path)
                    .cloned()
                    .ok_or_else(|| format!("failed to read '{}': not found", path.display()))
            }
            fn write_file_bytes(&mut self, path: &Path, data: &[u8]) -> Result<(), String> {
                self.mock_fs.insert(path.to_path_buf(), data.to_vec());
                Ok(())
            }
            fn write_stdout(&mut self, bytes: &[u8]) {
                self.stdout.extend_from_slice(bytes);
            }
            fn flush_stdout(&mut self) {}
            fn flush_all_streams(&mut self) {}
        }

        let host_state = Rc::new(RefCell::new(E2eHostState::new()));
        let host_backend = E2eHostBackend(Rc::clone(&host_state));

        with_mock(host_backend, || {
            let mut cli = RealSessionCliBackend::new();

            // 1. Open by executable name (auto-appends `.exe` via `nt::process::find_pid_by_name`).
            assert_eq!(process_with(&mut cli, "sopen TargetApp"), 0);
            let open_out = cli.take_stdout();
            assert!(open_out.contains("session opened: pid=4242 cr3=0x0000000142420000"));
            assert!(open_out.contains("main='TargetApp.exe'"));

            // 2. Module & PE32+ export lookup through real `sys::dump::run` + `pe::ImageRef`.
            assert_eq!(process_with(&mut cli, "smod kernel32.dll"), 0);
            assert!(
                cli.take_stdout()
                    .contains("'kernel32.dll' base=0x00007FF820000000 size=0x3000")
            );

            assert_eq!(process_with(&mut cli, "sexp kernel32.dll!TargetApi"), 0);
            assert_eq!(
                cli.take_stdout(),
                "kernel32.dll!TargetApi = 0x00007FF820001450\n"
            );

            // Session aliases are exposed to TREQ commands (`gva`).
            assert_eq!(process_with(&mut cli, "gva session_cr3"), 0);
            assert_eq!(cli.take_stdout(), "alias value: 0x142420000\n");

            // 3. Allocate a tracked region, verify listing, protect subrange, write & read hex + file.
            assert_eq!(process_with(&mut cli, "salloc 0x2000 rw"), 0);
            assert!(
                cli.take_stdout()
                    .contains("allocated region: base=0x0000020000000000 size=0x2000 protect=rw (0x04)")
            );

            assert_eq!(process_with(&mut cli, "sallocs"), 0);
            assert!(
                cli.take_stdout()
                    .contains("[0] base=0x0000020000000000 size=0x2000 protect=rw (0x04)")
            );

            assert_eq!(
                process_with(&mut cli, "swrite 0x0000020000000000 48 83 ec 20 c3"),
                0
            );
            assert_eq!(
                cli.take_stdout(),
                "wrote 5 byte(s) to 0x0000020000000000\n"
            );

            assert_eq!(
                process_with(&mut cli, "sread 0x0000020000000000 5 --compact"),
                0
            );
            assert_eq!(cli.take_stdout(), "hex: 4883ec20c3\n");

            assert_eq!(
                process_with(&mut cli, r"sread 0x0000020000000000 5 --out C:\dump.bin"),
                0
            );
            assert!(
                cli.take_stdout()
                    .contains("read 5 byte(s) from 0x0000020000000000 -> 'C:\\dump.bin'")
            );
            assert_eq!(
                cli.mock_fs.get(Path::new(r"C:\dump.bin")).map(Vec::as_slice),
                Some([0x48, 0x83, 0xEC, 0x20, 0xC3].as_slice())
            );

            assert_eq!(
                process_with(&mut cli, r"swrite 0x0000020000000010 --file C:\dump.bin"),
                0
            );
            assert_eq!(
                cli.take_stdout(),
                "wrote 5 byte(s) to 0x0000020000000010\n"
            );

            assert_eq!(process_with(&mut cli, "sread 0x0000020000000010 5"), 0);
            assert_eq!(
                cli.take_stdout(),
                "0x0000020000000010: 48 83 ec 20 c3\n"
            );

            assert_eq!(
                process_with(&mut cli, "sprot 0x0000020000000000 0 0x1000 rx"),
                0
            );
            assert!(
                cli.take_stdout()
                    .contains("protected region: base=0x0000020000000000 old=rw (0x04) new=rx (0x20)")
            );
            assert_eq!(
                host_state.borrow().regions.get(&0x0000_0200_0000_0000),
                Some(&(0x2000, PAGE_EXECUTE_READ))
            );

            // 4. Load and unload a DLL via real `LoadLibraryW` / `FreeLibrary` export resolution.
            assert_eq!(
                process_with(&mut cli, r"sload C:\plugins\probe.dll --timeout 2000"),
                0
            );
            assert!(
                cli.take_stdout()
                    .contains("loaded module: 'probe.dll' handle=0x00007ff910000000")
            );

            assert_eq!(process_with(&mut cli, "slist loaded"), 0);
            assert!(cli.take_stdout().contains("loaded modules (1):"));

            assert_eq!(process_with(&mut cli, "sunload probe.dll"), 0);
            assert!(
                cli.take_stdout()
                    .contains("unloaded module: 'probe.dll' handle=0x00007ff910000000")
            );
            assert_eq!(host_state.borrow().freed_dll_handles, vec![0x0000_7FF9_1000_0000]);

            // 5. Free first region explicitly, allocate a second region left open for `sclose`.
            // Note: `sload` temporarily allocated and freed `0x0000_0200_0001_0000` for the
            // UTF-16LE DLL path staging buffer, so the second user allocation gets `0x0000_0200_0002_0000`.
            assert_eq!(process_with(&mut cli, "sfree 0x0000020000000000"), 0);
            assert_eq!(
                cli.take_stdout(),
                "freed region: base=0x0000020000000000\n"
            );

            assert_eq!(process_with(&mut cli, "salloc 0x1000 rw"), 0);
            let alloc2_out = cli.take_stdout();
            assert!(
                alloc2_out.contains("base=0x0000020000020000"),
                "alloc2_out={alloc2_out:?}"
            );
            assert_eq!(
                host_state.borrow().regions.get(&0x0000_0200_0002_0000),
                Some(&(0x1000, PAGE_READWRITE))
            );

            // 6. Close frees remaining region deterministically and closes process handle; second close is idempotent.
            assert_eq!(process_with(&mut cli, "sclose"), 0);
            assert_eq!(
                cli.take_stdout(),
                "session closed: process_alive=true skipped_remote_ops=false thread_restored=false mapped_modules=0 unloaded_modules=0 freed_regions=1\n"
            );
            assert_eq!(
                host_state.borrow().freed_bases,
                vec![
                    0x0000_0200_0001_0000, // sload UTF-16 path staging buffer
                    0x0000_0200_0000_0000, // explicit sfree
                    0x0000_0200_0002_0000, // sclose LIFO teardown
                ]
            );
            assert_eq!(host_state.borrow().closed_proc_handles, 1);

            assert_eq!(process_with(&mut cli, "sclose"), 0);
            assert_eq!(cli.take_stdout(), "session already closed\n");

            assert_eq!(process_with(&mut cli, "sread 0x0000020000020000 4"), 1);
            assert_eq!(cli.take_stdout(), "sread: no active target session\n");

            // 7. Re-open by numeric PID and complete a framed bridge-mode end-to-end cycle.
            let bridge_script = concat!(
                "e1\tsopen 4242\n",
                "e2\tsmod TargetApp.exe\n",
                "e3\tsalloc 0x1000 rw\n",
                "e4\tswrite 0x0000020000030000 cafebabe\n",
                "e5\tsread 0x0000020000030000 4 --compact\n",
                "e6\tsclose\n",
                "e7\texit\n",
            );
            let mut reader = Cursor::new(bridge_script.as_bytes());
            assert_eq!(run_bridge_with(&mut reader, &mut cli), 0);
            let bridge_out = cli.take_stdout();
            for expected in [
                "@hyperrev:begin:e1\nsession opened: pid=4242",
                "@hyperrev:end:e1:0\n",
                "@hyperrev:begin:e2\n'TargetApp.exe' base=0x00007FF610000000",
                "@hyperrev:end:e2:0\n",
                "@hyperrev:begin:e3\nallocated region: base=0x0000020000030000",
                "@hyperrev:end:e3:0\n",
                "@hyperrev:begin:e4\nwrote 4 byte(s) to 0x0000020000030000\n@hyperrev:end:e4:0\n",
                "@hyperrev:begin:e5\nhex: cafebabe\n@hyperrev:end:e5:0\n",
                "@hyperrev:begin:e6\nsession closed: process_alive=true skipped_remote_ops=false thread_restored=false mapped_modules=0 unloaded_modules=0 freed_regions=1\n@hyperrev:end:e6:0\n",
                "@hyperrev:begin:e7\n@hyperrev:end:e7:0\n",
            ] {
                assert!(
                    bridge_out.contains(expected),
                    "real-session bridge output missing {expected:?}\nfull output:\n{bridge_out}"
                );
            }
            assert_eq!(host_state.borrow().closed_proc_handles, 2);
            assert!(host_state.borrow().regions.is_empty());
        });
    }

    #[test]
    fn lifecycle_command_help_parse_errors_and_aliases() {
        let mut backend = MockBackend::new();
        backend
            .process_names
            .insert("target.exe".to_string(), Ok(4242));
        backend
            .process_names
            .insert("1234".to_string(), Ok(4243));

        // 1. Top-level `--help` and grouped `lifecycle` / `lc` / subcommand `-h` help paths.
        assert_eq!(process_with(&mut backend, "--help"), 0);
        for sub in [
            "lifecycle",
            "lclaunch",
            "lcattach",
            "lcload",
            "lcphase",
            "lcevents",
            "lcteardown",
            "lccancel",
        ] {
            assert!(
                backend.stdout_str().contains(sub),
                "top-level help missing {sub}"
            );
        }

        for help_cmd in [
            "lifecycle",
            "lc",
            "lifecycle -h",
            "lifecycle --help",
            "lifecycle launch -h",
            "lifecycle attach -h",
            "lifecycle load -h",
            "lifecycle phase -h",
            "lifecycle events -h",
            "lifecycle teardown -h",
            "lifecycle cancel -h",
            "lclaunch -h",
            "launch --help",
            "lcattach -h",
            "lcload -h",
            "lcphase -h",
            "lcstatus --help",
            "lcevents -h",
            "lcteardown -h",
            "teardown --help",
            "lccancel -h",
        ] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, help_cmd), 0, "help_cmd={help_cmd}");
            assert!(
                backend.stdout_str().contains("Usage:"),
                "help_cmd={help_cmd} output={:?}",
                backend.stdout_str()
            );
        }

        // 2. Parse error cases must return 1 and never invoke lifecycle backend operations.
        for bad in [
            "lifecycle bogus",
            "lc nope",
            "lclaunch",
            r#"lclaunch """#,
            r"lclaunch C:\app.exe --unknown",
            r"lclaunch C:\app.exe --timeout",
            r"lclaunch C:\app.exe --timeout nope",
            r"lclaunch C:\app.exe --timeout 0xffffffff",
            r"lclaunch C:\app.exe --timeout 100 --timeout 200",
            r"lclaunch C:\app.exe --stop-timeout 0xffffffff",
            r"lclaunch C:\app.exe --exit-code nope",
            r#"lclaunch C:\app.exe --cwd """#,
            r"lclaunch C:\app.exe --detach-on-close --terminate-on-close",
            r"lclaunch C:\app.exe --no-job=1",
            r"lclaunch C:\app.exe --new-console=1",
            "lcattach",
            "lcattach 0",
            "lcattach -5",
            "lcattach 1 2",
            "lcattach --pid 0",
            "lcattach --pid nope",
            r#"lcattach --name """#,
            "lcattach --pid 10 --name target.exe",
            "lcattach --name target.exe extra",
            "lcattach 4242 --timeout 0xffffffff",
            "lcattach 4242 --bogus",
            "lcload",
            r#"lcload """#,
            r"lcload C:\a.dll C:\b.dll",
            r"lcload C:\a.dll --sha256 short",
            &format!(r"lcload C:\a.dll --sha256 {}", "z".repeat(64)),
            r"lcload C:\a.dll --ready-timeout 0xffffffff",
            r"lcload C:\a.dll --timeout 100 --ready-timeout 200",
            r"lcload C:\a.dll --load-timeout 0xffffffff",
            r#"lcload C:\a.dll --ready-event """#,
            r#"lcload C:\a.dll --stop-event """#,
            r"lcload C:\a.dll --hijack 0",
            r"lcload C:\a.dll --unknown",
            "lcphase extra",
            "lcevents extra",
            "lcteardown extra",
            "lccancel extra",
        ] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, bad), 1, "bad={bad}");
            assert_eq!(
                backend.events,
                vec![Event::ParseModules],
                "parse error must not invoke backend for: {bad}"
            );
        }

        // 3. Aliases, options, ownership policy flags, and grouped forms dispatch identically.
        backend.clear_trace();
        assert_eq!(
            process_with(
                &mut backend,
                r"launch C:\Apps\TargetApp.exe --timeout 1200 --cwd C:\Apps --stop-timeout 300 --exit-code 7 --new-console -- --child-flag value"
            ),
            0
        );
        assert!(backend.events.contains(&Event::LifecycleLaunch {
            spec: LaunchSpec::new(r"C:\Apps\TargetApp.exe")
                .with_args(["--child-flag", "value"])
                .with_working_dir(r"C:\Apps")
                .with_kill_on_close_job(true)
                .with_extra_creation_flags(crate::nt::launch::CREATE_NEW_CONSOLE),
            policy: LifecyclePolicy::terminate_on_close()
                .with_stop_timeout_ms(300)
                .with_terminate_exit_code(7),
            attach_timeout_ms: 1200,
        }));
        assert!(
            backend
                .stdout_str()
                .contains("lifecycle launched: phase=SessionReady pid=6060")
        );
        assert!(
            backend
                .stdout_str()
                .contains("terminate_on_close=true job=true")
        );

        // `lcphase` aliases: `lcstatus`, `lcsnapshot`, `lcinfo`, `lifecycle status`, `lc phase`.
        for cmd in [
            "lcphase",
            "lcstatus",
            "lcsnapshot",
            "lcinfo",
            "lifecycle phase",
            "lifecycle status",
            "lc snapshot",
            "lc info",
        ] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, cmd), 0, "cmd={cmd}");
            assert!(backend.stdout_str().contains("phase=SessionReady"));
            assert!(backend.stdout_str().contains("launched=true pid=6060"));
        }

        // `lcevents` aliases drain queued events.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lcpoll"), 0);
        assert!(backend.stdout_str().contains("lifecycle events (2):"));
        assert!(backend.stdout_str().contains("process_launched: pid=6060"));
        assert!(
            backend
                .stdout_str()
                .contains("session_established: pid=6060")
        );

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lc events"), 0);
        assert_eq!(backend.stdout_str(), "lifecycle events: none\n");

        // `lifecycle load` with SHA-256, timeouts, custom events, and hijack mode.
        let sha_hex = "a".repeat(64);
        let expected_sha = [0xAAu8; 32];
        backend.clear_trace();
        assert_eq!(
            process_with(
                &mut backend,
                &format!(
                    r"lc load C:\mods\agent.dll --sha256 {sha_hex} --ready-timeout 2500 --load-timeout 1500 --ready-event Local\r1 --stop-event Local\s1 --hijack 777"
                )
            ),
            0
        );
        assert!(backend.events.contains(&Event::LifecycleLoad {
            spec: ModuleLoadSpec::new(r"C:\mods\agent.dll")
                .with_expected_sha256(expected_sha)
                .with_ready_event_name("Local\\r1")
                .with_stop_event_name("Local\\s1")
                .with_invoke_mode(InvokeMode::ThreadHijack { tid: 777 })
                .with_load_timeout_ms(1500)
                .with_ready_timeout_ms(2500),
        }));
        assert!(backend.stdout_str().contains("lifecycle module ready: 'agent.dll'"));
        assert!(backend.stdout_str().contains(&format!("sha256={sha_hex}")));

        // `teardown` alias closes launched target with job/terminate policy.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "teardown"), 0);
        assert!(backend.stdout_str().contains("terminated_target=true job_closed=true"));

        // `lifecycle launch --detach-on-close` sets both `terminate_on_close = false` and `kill_on_close_job = false`.
        backend.clear_trace();
        assert_eq!(
            process_with(
                &mut backend,
                r"lifecycle launch C:\Apps\TargetApp.exe --detach-on-close arg1 arg2"
            ),
            0
        );
        assert!(backend.events.contains(&Event::LifecycleLaunch {
            spec: LaunchSpec::new(r"C:\Apps\TargetApp.exe")
                .with_args(["arg1", "arg2"])
                .with_kill_on_close_job(false),
            policy: LifecyclePolicy::detach_on_close(),
            attach_timeout_ms: crate::sys::lifecycle::DEFAULT_ATTACH_TIMEOUT_MS,
        }));
        assert!(
            backend
                .stdout_str()
                .contains("terminate_on_close=false job=false")
        );

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lcclose"), 0);
        assert!(backend.stdout_str().contains("terminated_target=false job_closed=false"));

        // `lcattach` by PID, hex PID, name, and `--name=1234`.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lc attach 0x1092 --timeout 900"), 0);
        assert!(backend.events.contains(&Event::LifecycleAttach {
            target: AttachTarget::Pid(0x1092),
            attach_timeout_ms: 900,
        }));
        assert!(backend.stdout_str().contains("lifecycle attached: phase=SessionReady pid=4242"));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lifecycle cancel"), 0);
        assert_eq!(backend.stdout_str(), "lifecycle wait cancel signaled\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lc stop"), 0);

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lcattach --name=1234 -t 750"), 0);
        assert!(backend.events.contains(&Event::LifecycleAttach {
            target: AttachTarget::Name("1234".to_string()),
            attach_timeout_ms: 750,
        }));
        assert!(backend.stdout_str().contains("pid=4243"));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lcteardown"), 0);
    }

    #[test]
    fn lifecycle_dispatch_error_cases_and_idempotent_teardown() {
        let mut backend = MockBackend::new();
        backend.process_names.insert(
            "ambig.exe".to_string(),
            Err("ambiguous process name 'ambig.exe': matched pids 100, 200".to_string()),
        );

        // 1. Idle queries return 0; operations requiring an active lifecycle return 1.
        assert_eq!(process_with(&mut backend, "lcphase"), 0);
        assert!(backend.stdout_str().contains("lifecycle: phase=Idle"));
        assert!(backend.stdout_str().contains("session: none"));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lcevents"), 0);
        assert_eq!(backend.stdout_str(), "lifecycle events: none\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, r"lcload C:\mods\agent.dll"), 1);
        assert!(backend.stdout_str().contains("invalid lifecycle phase"));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lccancel"), 1);
        assert!(
            backend
                .stdout_str()
                .contains("lccancel: no active lifecycle to cancel")
        );

        // 2. Teardown on idle closes cleanly, and repeated teardown is idempotent (exit 0).
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lcteardown"), 0);
        assert!(backend.stdout_str().contains("lifecycle teardown:"));

        for _ in 0..2 {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, "lcteardown"), 0);
            assert_eq!(backend.stdout_str(), "lifecycle already closed\n");
        }

        // 3. Launch failure faults controller; subsequent launch fails until teardown resets it.
        backend.lifecycle_launch_err = Some("CreateProcessW failed: win32_error=2".to_string());
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, r"lclaunch C:\missing.exe"), 1);
        assert!(backend.stdout_str().contains("CreateProcessW failed"));
        backend.lifecycle_launch_err = None;

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, r"lclaunch C:\Apps\app.exe"), 1);
        assert!(backend.stdout_str().contains("Faulted"));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lcteardown"), 0);

        // 4. Attach errors: missing process, ambiguous name.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lcattach missing.exe"), 1);
        assert!(backend.stdout_str().contains("no running process found"));
        let _ = process_with(&mut backend, "lcteardown");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lcattach ambig.exe"), 1);
        assert!(backend.stdout_str().contains("ambiguous process name"));
        let _ = process_with(&mut backend, "lcteardown");

        // 5. Successful launch, duplicate launch rejected, load error, cancel -> load canceled/tainted.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, r"lclaunch C:\Apps\app.exe"), 0);

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, r"lclaunch C:\Apps\app2.exe"), 1);
        assert!(backend.stdout_str().contains("expected Idle"));

        backend.lifecycle_load_err = Some("SHA-256 mismatch".to_string());
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, r"lcload C:\mods\bad.dll"), 1);
        assert!(backend.stdout_str().contains("lcload: SHA-256 mismatch"));
        backend.lifecycle_load_err = None;

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lccancel"), 0);

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, r"lcload C:\mods\agent.dll"), 1);
        assert!(backend.stdout_str().contains("canceled"));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lcphase"), 0);
        assert!(backend.stdout_str().contains("tainted=true"));
        assert!(backend.stdout_str().contains("taint_reason:"));

        // 6. Teardown errors (both lifecycle & session) report clear errors and return exit 1;
        //    subsequent teardown is still idempotent and returns exit 0.
        backend.lifecycle_teardown_errors = vec!["terminate job: win32_error=5".to_string()];
        backend.lifecycle_teardown_session_errors =
            vec!["free region 0x20000000: win32_error=5".to_string()];
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lcteardown"), 1);
        assert!(
            backend
                .stdout_str()
                .contains("lcteardown: error: terminate job: win32_error=5")
        );
        assert!(
            backend
                .stdout_str()
                .contains("lcteardown: session error: free region 0x20000000: win32_error=5")
        );

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lcteardown"), 0);
        assert_eq!(backend.stdout_str(), "lifecycle already closed\n");
    }

    #[test]
    fn lifecycle_repl_and_bridge_mode_framed_output() {
        // 1. Interactive REPL flow.
        let mut repl_backend = MockBackend::new();
        let repl_input = concat!(
            "lclaunch C:\\Apps\\TargetApp.exe --timeout 500\n",
            "lcphase\n",
            "lcevents\n",
            "lcload C:\\mods\\agent.dll --timeout 1000\n",
            "lcphase\n",
            "lcevents\n",
            "lcteardown\n",
            "lcteardown\n",
            "exit\n",
        );
        let mut repl_cursor = Cursor::new(repl_input.as_bytes());
        run_with(&mut repl_cursor, &mut repl_backend);
        let repl_out = repl_backend.stdout_str();
        assert!(repl_out.contains("> lifecycle launched: phase=SessionReady pid=6060"));
        assert!(repl_out.contains("lifecycle: phase=SessionReady launched=true pid=6060"));
        assert!(repl_out.contains("process_launched: pid=6060"));
        assert!(repl_out.contains("lifecycle module ready: 'agent.dll'"));
        assert!(repl_out.contains("lifecycle: phase=Active launched=true pid=6060"));
        assert!(repl_out.contains("module_ready: 'agent.dll'"));
        assert!(repl_out.contains("lifecycle teardown: monitor_joined=true target_alive=true stop_signaled=true"));
        assert!(repl_out.contains("lifecycle already closed"));

        // 2. Framed bridge mode flow (success `:0` and error `:1` requests).
        let mut bridge_backend = MockBackend::new();
        bridge_backend
            .process_names
            .insert("target.exe".to_string(), Ok(4242));
        let bridge_stream = concat!(
            "l1\tlcattach target.exe --timeout 500\n",
            "l2\tlcphase\n",
            "l3\tlcload C:\\mods\\agent.dll --ready-timeout 1000\n",
            "l4\tlcevents\n",
            "l5\tlccancel\n",
            "l6\tlcteardown\n",
            "l7\tlcteardown\n",
            "l8\tlcload C:\\mods\\agent.dll\n",
            "l9\texit\n",
        );
        let mut bridge_reader = Cursor::new(bridge_stream.as_bytes());
        assert_eq!(run_bridge_with(&mut bridge_reader, &mut bridge_backend), 0);
        let out = bridge_backend.stdout_str();
        for expected in [
            "@hyperrev:begin:l1\nlifecycle attached: phase=SessionReady pid=4242",
            "@hyperrev:end:l1:0\n",
            "@hyperrev:begin:l2\nlifecycle: phase=SessionReady launched=false pid=4242",
            "@hyperrev:end:l2:0\n",
            "@hyperrev:begin:l3\nlifecycle module ready: 'agent.dll'",
            "@hyperrev:end:l3:0\n",
            "@hyperrev:begin:l4\nlifecycle events (2):",
            "@hyperrev:end:l4:0\n",
            "@hyperrev:begin:l5\nlifecycle wait cancel signaled\n@hyperrev:end:l5:0\n",
            "@hyperrev:begin:l6\nlifecycle teardown: monitor_joined=true target_alive=true stop_signaled=true",
            "@hyperrev:end:l6:0\n",
            "@hyperrev:begin:l7\nlifecycle already closed\n@hyperrev:end:l7:0\n",
            "@hyperrev:begin:l8\nlcload: invalid lifecycle phase: expected SessionReady or Active, got Closed\nerr_code=invalid_phase\n@hyperrev:end:l8:1\n",
            "@hyperrev:begin:l9\n@hyperrev:end:l9:0\n",
        ] {
            assert!(
                out.contains(expected),
                "lifecycle bridge output missing {expected:?}\nfull output:\n{out}"
            );
        }
    }

    #[test]
    fn host_mock_end_to_end_real_lifecycle_controller_cli_flow() {
        use std::rc::Rc;
        use std::sync::{Arc, Condvar, Mutex};
        use std::time::{Duration, Instant};

        use shared::hypercall::{HcMemStatus, MemOpResponse};
        use windows_sys::Win32::Foundation::{
            ERROR_NO_MORE_FILES, FILETIME, HANDLE, STILL_ACTIVE, WAIT_OBJECT_0, WAIT_TIMEOUT,
        };
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
        };
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_PRIVATE, PAGE_READWRITE,
        };
        use windows_sys::core::BOOL;

        use crate::hypercall::{MemOpError, MemOpErrorKind};
        use crate::nt::launch::{CreatedProcessInfo, LaunchBackend};
        use crate::nt::process::ProcessBackend;
        use crate::nt::remote_alloc::{RemoteAllocBackend, RemoteMemoryInfo};
        use crate::nt::sync::{INFINITE, SyncBackend};
        use crate::nt::thread::{AlignedContext, ThreadBackend};
        use crate::sys::lifecycle::{
            LifecycleBackend, LifecycleController, format_sha256_hex, sha256,
            test_backend::with_backends,
        };
        use crate::sys::process::{ProcessResolveError, ResolvedProcess};
        use crate::sys::session::{
            SessionBackend, SessionError, SessionManager, TargetSession, active_session_pid,
        };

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
        const PAGE_SZ: usize = 0x1000;

        const LAUNCH_PROC: HANDLE = core::ptr::without_provenance_mut(0x1010);
        const ATTACH_PROC: HANDLE = core::ptr::without_provenance_mut(0x1020);
        const PRIMARY_THREAD: HANDLE = core::ptr::without_provenance_mut(0x2010);
        const JOB_HANDLE: HANDLE = core::ptr::without_provenance_mut(0x3010);
        const MOD_SNAP: HANDLE = core::ptr::without_provenance_mut(0x4010);
        const PROC_SNAP: HANDLE = core::ptr::without_provenance_mut(0x4020);

        fn write_u16(buf: &mut [u8], off: usize, v: u16) {
            buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
        }
        fn write_u32(buf: &mut [u8], off: usize, v: u32) {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        fn write_i32(buf: &mut [u8], off: usize, v: i32) {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        fn copy_wide(dst: &mut [u16], s: &str) {
            dst.fill(0);
            for (slot, unit) in dst.iter_mut().zip(s.encode_utf16()) {
                *slot = unit;
            }
        }
        fn build_pe64(machine: u16, exports: &[(&[u8], u32)]) -> Vec<u8> {
            let mut img = vec![0u8; 0x3000];
            write_u16(&mut img, 0x00, 0x5A4D);
            let lfanew = 0x80usize;
            write_i32(&mut img, 0x3C, lfanew as i32);
            write_u32(&mut img, lfanew, 0x0000_4550);
            write_u16(&mut img, lfanew + 0x04, machine);
            write_u16(&mut img, lfanew + 0x06, 2);
            write_u16(&mut img, lfanew + 0x14, 0x00F0);
            write_u16(&mut img, lfanew + 0x16, 0x2022);
            let opt = lfanew + 0x18;
            write_u16(&mut img, opt, 0x020B);
            write_u32(&mut img, opt + 0x38, 0x3000);
            write_u32(&mut img, opt + 0x3C, 0x0400);
            write_u32(&mut img, opt + 0x6C, 16);
            let sec0 = opt + 0x00F0;
            img[sec0..sec0 + 8].copy_from_slice(b".text\0\0\0");
            write_u32(&mut img, sec0 + 0x08, 0x1000);
            write_u32(&mut img, sec0 + 0x0C, 0x1000);
            write_u32(&mut img, sec0 + 0x24, 0x6000_0020);
            let sec1 = sec0 + 40;
            img[sec1..sec1 + 8].copy_from_slice(b".rdata\0\0");
            write_u32(&mut img, sec1 + 0x08, 0x1000);
            write_u32(&mut img, sec1 + 0x0C, 0x2000);
            write_u32(&mut img, sec1 + 0x24, 0x4000_0040);
            if !exports.is_empty() {
                let exp_rva = 0x2000usize;
                write_u32(&mut img, opt + 0x70, exp_rva as u32);
                write_u32(&mut img, opt + 0x74, 0x0800);
                let count = exports.len();
                let funcs_rva = exp_rva + 0x40;
                let names_rva = funcs_rva + count * 4;
                let ords_rva = names_rva + count * 4;
                let mut str_cur = ords_rva + count * 2;
                write_u32(&mut img, exp_rva + 0x10, 1);
                write_u32(&mut img, exp_rva + 0x14, count as u32);
                write_u32(&mut img, exp_rva + 0x18, count as u32);
                write_u32(&mut img, exp_rva + 0x1C, funcs_rva as u32);
                write_u32(&mut img, exp_rva + 0x20, names_rva as u32);
                write_u32(&mut img, exp_rva + 0x24, ords_rva as u32);
                for (idx, (name, rva)) in exports.iter().enumerate() {
                    write_u32(&mut img, funcs_rva + idx * 4, *rva);
                    write_u32(&mut img, names_rva + idx * 4, str_cur as u32);
                    write_u16(&mut img, ords_rva + idx * 2, idx as u16);
                    img[str_cur..str_cur + name.len()].copy_from_slice(name);
                    img[str_cur + name.len()] = 0;
                    str_cur += name.len() + 1;
                }
            }
            img
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        enum HostOp {
            CreateJob,
            CreateProcess { cmd_line: String, flags: u32 },
            ResumePrimaryThread,
            OpenProcess(u32),
            SetEvent(String),
            LoadLibrary(String),
            FreeLibrary(u64),
            RemoteFree(u64),
            TerminateProcess(u32),
            TerminateJob(u32),
            CloseJob,
        }

        struct HostLcState {
            last_error: u32,
            alive: bool,
            signal_ready_on_load: bool,
            block_main_module: bool,
            proc_snap_calls: usize,
            modules: Vec<ProcessModule>,
            mod_cursor: usize,
            processes: Vec<(u32, String)>,
            proc_cursor: usize,
            pages: BTreeMap<u64, [u8; PAGE_SZ]>,
            local_files: HashMap<String, Vec<u8>>,
            next_sync_handle: usize,
            signaled: HashMap<usize, bool>,
            event_names: HashMap<usize, String>,
            last_ready_event_handle: Option<usize>,
            dup_proc_handles: Vec<usize>,
            regions: BTreeMap<u64, (usize, u32)>,
            next_alloc_base: u64,
            next_thread_handle: usize,
            thread_exits: HashMap<usize, u32>,
            next_dll_base: u64,
            ops: Vec<HostOp>,
        }

        impl HostLcState {
            fn new() -> Self {
                let mut st = Self {
                    last_error: 0,
                    alive: true,
                    signal_ready_on_load: true,
                    block_main_module: false,
                    proc_snap_calls: 0,
                    modules: vec![
                        ProcessModule {
                            base: MAIN_BASE,
                            size: 0x3000,
                            name: "TargetApp.exe".to_string(),
                            path: r"C:\Apps\TargetApp.exe".to_string(),
                        },
                        ProcessModule {
                            base: KERNEL32_BASE,
                            size: 0x3000,
                            name: "kernel32.dll".to_string(),
                            path: r"C:\Windows\System32\kernel32.dll".to_string(),
                        },
                    ],
                    mod_cursor: 0,
                    processes: vec![(TARGET_PID, "TargetApp.exe".to_string())],
                    proc_cursor: 0,
                    pages: BTreeMap::new(),
                    local_files: HashMap::new(),
                    next_sync_handle: 0x8000,
                    signaled: HashMap::new(),
                    event_names: HashMap::new(),
                    last_ready_event_handle: None,
                    dup_proc_handles: Vec::new(),
                    regions: BTreeMap::new(),
                    next_alloc_base: 0x0000_0200_0000_0000,
                    next_thread_handle: 0x6000,
                    thread_exits: HashMap::new(),
                    next_dll_base: 0x0000_7FF9_1000_0000,
                    ops: Vec::new(),
                };
                let main_pe = build_pe64(0x8664, &[]);
                let k32_pe = build_pe64(
                    0x8664,
                    &[
                        (b"LoadLibraryW", LOAD_LIBRARY_W_RVA),
                        (b"FreeLibrary", FREE_LIBRARY_RVA),
                    ],
                );
                let agent_pe = build_pe64(0x8664, &[]);
                st.map_image(MAIN_BASE, &main_pe);
                st.map_image(KERNEL32_BASE, &k32_pe);
                let mut pe32_wow = vec![0u8; 0x1000];
                pe32_wow[0x00..0x02].copy_from_slice(&0x5A4Du16.to_le_bytes());
                pe32_wow[0x3C..0x40].copy_from_slice(&0x80i32.to_le_bytes());
                pe32_wow[0x80..0x84].copy_from_slice(&0x0000_4550u32.to_le_bytes());
                pe32_wow[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes());
                pe32_wow[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
                pe32_wow[0x94..0x96].copy_from_slice(&0x00E0u16.to_le_bytes());
                pe32_wow[0x98..0x9A].copy_from_slice(&0x010Bu16.to_le_bytes());
                pe32_wow[0xD0..0xD4].copy_from_slice(&0x1000u32.to_le_bytes());
                st.local_files
                    .insert(r"C:\Apps\TargetApp.exe".to_string(), main_pe);
                st.local_files
                    .insert(r"C:\Apps\WowApp.exe".to_string(), pe32_wow);
                st.local_files.insert(r"C:\mods\agent.dll".to_string(), agent_pe);
                st.local_files
                    .insert(r"C:\mods\bad.dll".to_string(), b"not-pe".to_vec());
                st.signaled.insert(LAUNCH_PROC.addr(), false);
                st.signaled.insert(ATTACH_PROC.addr(), false);
                st
            }

            fn map_image(&mut self, base: u64, bytes: &[u8]) {
                for (idx, chunk) in bytes.chunks(PAGE_SZ).enumerate() {
                    let mut page = [0u8; PAGE_SZ];
                    page[..chunk.len()].copy_from_slice(chunk);
                    self.pages.insert(base + (idx as u64) * PAGE_SZ as u64, page);
                }
            }

            fn read_wide_z(&self, addr: u64) -> String {
                let mut units = Vec::new();
                for i in 0..260u64 {
                    let va = addr + i * 2;
                    let page_va = va & !(PAGE_SZ as u64 - 1);
                    let off = (va as usize) & (PAGE_SZ - 1);
                    let Some(page) = self.pages.get(&page_va) else {
                        break;
                    };
                    let u = u16::from_le_bytes([page[off], page[off + 1]]);
                    if u == 0 {
                        break;
                    }
                    units.push(u);
                }
                String::from_utf16_lossy(&units)
            }

            fn is_proc_handle(&self, addr: usize) -> bool {
                addr == LAUNCH_PROC.addr()
                    || addr == ATTACH_PROC.addr()
                    || self.dup_proc_handles.contains(&addr)
            }
        }

        #[derive(Clone)]
        struct HostLcBackend {
            inner: Arc<Mutex<HostLcState>>,
            cv: Arc<Condvar>,
        }

        impl HostLcBackend {
            fn new() -> Self {
                Self {
                    inner: Arc::new(Mutex::new(HostLcState::new())),
                    cv: Arc::new(Condvar::new()),
                }
            }

            fn take_ops(&self) -> Vec<HostOp> {
                core::mem::take(&mut self.inner.lock().expect("lock").ops)
            }
        }

        impl LaunchBackend for HostLcBackend {
            fn create_process(
                &self,
                _application_name: Option<&str>,
                command_line: &str,
                _working_dir: Option<&str>,
                creation_flags: u32,
            ) -> Result<CreatedProcessInfo, u32> {
                let mut st = self.inner.lock().expect("lock");
                st.alive = true;
                st.signaled.insert(LAUNCH_PROC.addr(), false);
                st.ops.push(HostOp::CreateProcess {
                    cmd_line: command_line.to_string(),
                    flags: creation_flags,
                });
                Ok(CreatedProcessInfo {
                    process_handle: LAUNCH_PROC,
                    thread_handle: PRIMARY_THREAD,
                    pid: TARGET_PID,
                    primary_tid: TARGET_TID,
                })
            }

            fn create_job_object(&self) -> Result<HANDLE, u32> {
                self.inner.lock().expect("lock").ops.push(HostOp::CreateJob);
                Ok(JOB_HANDLE)
            }

            unsafe fn set_job_kill_on_close(&self, _job: HANDLE) -> Result<(), u32> {
                Ok(())
            }

            unsafe fn assign_process_to_job(&self, _job: HANDLE, _process: HANDLE) -> Result<(), u32> {
                Ok(())
            }

            unsafe fn get_process_creation_time(&self, _process: HANDLE) -> Result<u64, u32> {
                Ok(TARGET_CREATE_TIME)
            }

            unsafe fn resume_thread(&self, _thread: HANDLE) -> Result<u32, u32> {
                self.inner
                    .lock()
                    .expect("lock")
                    .ops
                    .push(HostOp::ResumePrimaryThread);
                Ok(1)
            }

            unsafe fn terminate_process(&self, _process: HANDLE, exit_code: u32) -> Result<(), u32> {
                let mut st = self.inner.lock().expect("lock");
                st.ops.push(HostOp::TerminateProcess(exit_code));
                st.alive = false;
                st.signaled.insert(LAUNCH_PROC.addr(), true);
                for &h in &st.dup_proc_handles.clone() {
                    st.signaled.insert(h, true);
                }
                self.cv.notify_all();
                Ok(())
            }

            unsafe fn terminate_job_object(&self, _job: HANDLE, exit_code: u32) -> Result<(), u32> {
                let mut st = self.inner.lock().expect("lock");
                st.ops.push(HostOp::TerminateJob(exit_code));
                st.alive = false;
                st.signaled.insert(LAUNCH_PROC.addr(), true);
                for &h in &st.dup_proc_handles.clone() {
                    st.signaled.insert(h, true);
                }
                self.cv.notify_all();
                Ok(())
            }

            unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
                if handle == JOB_HANDLE {
                    self.inner.lock().expect("lock").ops.push(HostOp::CloseJob);
                }
                1
            }
        }

        impl SyncBackend for HostLcBackend {
            fn create_event(
                &self,
                _manual_reset: bool,
                initial_state: bool,
                name: Option<&str>,
            ) -> Result<(HANDLE, bool), u32> {
                let mut st = self.inner.lock().expect("lock");
                let h = st.next_sync_handle;
                st.next_sync_handle += 0x10;
                st.signaled.insert(h, initial_state);
                if let Some(n) = name {
                    st.event_names.insert(h, n.to_string());
                    if n.contains("ready") {
                        st.last_ready_event_handle = Some(h);
                    }
                }
                Ok((core::ptr::without_provenance_mut(h), false))
            }

            unsafe fn set_event(&self, handle: HANDLE) -> Result<(), u32> {
                let mut st = self.inner.lock().expect("lock");
                st.signaled.insert(handle.addr(), true);
                if let Some(name) = st.event_names.get(&handle.addr()).cloned() {
                    st.ops.push(HostOp::SetEvent(name));
                }
                self.cv.notify_all();
                Ok(())
            }

            unsafe fn reset_event(&self, handle: HANDLE) -> Result<(), u32> {
                self.inner.lock().expect("lock").signaled.insert(handle.addr(), false);
                Ok(())
            }

            unsafe fn wait_for_single_object(
                &self,
                handle: HANDLE,
                timeout_ms: u32,
            ) -> Result<u32, u32> {
                // SAFETY: Delegates to `wait_for_multiple_objects` on the same mock.
                unsafe { self.wait_for_multiple_objects(&[handle], false, timeout_ms) }
            }

            unsafe fn wait_for_multiple_objects(
                &self,
                handles: &[HANDLE],
                _wait_all: bool,
                timeout_ms: u32,
            ) -> Result<u32, u32> {
                let mut st = self.inner.lock().expect("lock");
                let deadline = if timeout_ms == INFINITE {
                    None
                } else {
                    Some(Instant::now() + Duration::from_millis(u64::from(timeout_ms)))
                };
                loop {
                    for (idx, h) in handles.iter().enumerate() {
                        let addr = h.addr();
                        let is_sig = if st.is_proc_handle(addr) {
                            !st.alive
                        } else {
                            *st.signaled.get(&addr).unwrap_or(&false)
                        };
                        if is_sig {
                            return Ok(WAIT_OBJECT_0 + idx as u32);
                        }
                    }
                    match deadline {
                        None => {
                            st = self.cv.wait(st).expect("cv wait");
                        }
                        Some(dl) => {
                            let now = Instant::now();
                            if now >= dl {
                                return Ok(WAIT_TIMEOUT);
                            }
                            let (guard, _) = self.cv.wait_timeout(st, dl - now).expect("cv wait");
                            st = guard;
                        }
                    }
                }
            }

            unsafe fn duplicate_handle(
                &self,
                _source_handle: HANDLE,
                _desired_access: u32,
                _inherit_handle: bool,
                _options: u32,
            ) -> Result<HANDLE, u32> {
                let mut st = self.inner.lock().expect("lock");
                let h = st.next_sync_handle;
                st.next_sync_handle += 0x10;
                st.dup_proc_handles.push(h);
                let alive = st.alive;
                st.signaled.insert(h, !alive);
                Ok(core::ptr::without_provenance_mut(h))
            }

            unsafe fn get_exit_code_process(&self, _handle: HANDLE) -> Result<u32, u32> {
                let st = self.inner.lock().expect("lock");
                Ok(if st.alive { STILL_ACTIVE as u32 } else { 0 })
            }

            unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
                let mut st = self.inner.lock().expect("lock");
                st.signaled.remove(&handle.addr());
                st.dup_proc_handles.retain(|&h| h != handle.addr());
                1
            }
        }

        impl LifecycleBackend for HostLcBackend {
            fn read_local_file(&self, path: &Path) -> Result<Vec<u8>, io::Error> {
                let key = path.to_string_lossy().into_owned();
                self.inner
                    .lock()
                    .expect("lock")
                    .local_files
                    .get(&key)
                    .cloned()
                    .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "not found"))
            }

            fn sleep_ms(&self, _ms: u32) {}
        }

        impl ProcessBackend for HostLcBackend {
            fn open_process(&self, _access: u32, _inherit: bool, pid: u32) -> HANDLE {
                let mut st = self.inner.lock().expect("lock");
                st.ops.push(HostOp::OpenProcess(pid));
                if pid == TARGET_PID {
                    st.alive = true;
                    st.signaled.insert(ATTACH_PROC.addr(), false);
                    ATTACH_PROC
                } else {
                    st.last_error = 87;
                    core::ptr::null_mut()
                }
            }

            unsafe fn close_handle(&self, _handle: HANDLE) -> BOOL {
                1
            }

            unsafe fn get_exit_code_process(&self, _handle: HANDLE, exit_code: &mut u32) -> BOOL {
                let st = self.inner.lock().expect("lock");
                *exit_code = if st.alive { STILL_ACTIVE as u32 } else { 0 };
                1
            }

            unsafe fn wait_for_single_object(&self, _handle: HANDLE, _timeout_ms: u32) -> u32 {
                if self.inner.lock().expect("lock").alive {
                    WAIT_TIMEOUT
                } else {
                    WAIT_OBJECT_0
                }
            }

            unsafe fn get_process_times(
                &self,
                _handle: HANDLE,
                creation: &mut FILETIME,
                _exit: &mut FILETIME,
                _kernel: &mut FILETIME,
                _user: &mut FILETIME,
            ) -> BOOL {
                creation.dwLowDateTime = TARGET_CREATE_TIME as u32;
                creation.dwHighDateTime = (TARGET_CREATE_TIME >> 32) as u32;
                1
            }

            unsafe fn is_wow64_process(&self, _handle: HANDLE, is_wow64: &mut BOOL) -> BOOL {
                *is_wow64 = 0;
                1
            }

            fn get_current_process_id(&self) -> u32 {
                1000
            }

            fn create_toolhelp32_snapshot(&self, flags: u32, _pid: u32) -> HANDLE {
                let mut st = self.inner.lock().expect("lock");
                if flags == TH32CS_SNAPPROCESS {
                    st.proc_cursor = 0;
                    st.proc_snap_calls += 1;
                    PROC_SNAP
                } else {
                    st.mod_cursor = 0;
                    MOD_SNAP
                }
            }

            unsafe fn module32_first_w(
                &self,
                snapshot: HANDLE,
                entry: &mut MODULEENTRY32W,
            ) -> BOOL {
                if snapshot != MOD_SNAP {
                    return 0;
                }
                self.inner.lock().expect("lock").mod_cursor = 0;
                // SAFETY: Delegates to `module32_next_w` on the same mock.
                unsafe { self.module32_next_w(snapshot, entry) }
            }

            unsafe fn module32_next_w(
                &self,
                snapshot: HANDLE,
                entry: &mut MODULEENTRY32W,
            ) -> BOOL {
                if snapshot != MOD_SNAP {
                    return 0;
                }
                let mut st = self.inner.lock().expect("lock");
                if st.block_main_module || st.mod_cursor >= st.modules.len() {
                    st.last_error = ERROR_NO_MORE_FILES;
                    return 0;
                }
                let m = st.modules[st.mod_cursor].clone();
                st.mod_cursor += 1;
                entry.modBaseAddr = core::ptr::without_provenance_mut(m.base as usize);
                entry.modBaseSize = m.size;
                copy_wide(&mut entry.szModule, &m.name);
                copy_wide(&mut entry.szExePath, &m.path);
                1
            }

            unsafe fn process32_first_w(
                &self,
                snapshot: HANDLE,
                entry: &mut PROCESSENTRY32W,
            ) -> BOOL {
                if snapshot != PROC_SNAP {
                    return 0;
                }
                self.inner.lock().expect("lock").proc_cursor = 0;
                // SAFETY: Delegates to `process32_next_w` on the same mock.
                unsafe { self.process32_next_w(snapshot, entry) }
            }

            unsafe fn process32_next_w(
                &self,
                snapshot: HANDLE,
                entry: &mut PROCESSENTRY32W,
            ) -> BOOL {
                if snapshot != PROC_SNAP {
                    return 0;
                }
                let mut st = self.inner.lock().expect("lock");
                if st.proc_cursor >= st.processes.len() {
                    st.last_error = ERROR_NO_MORE_FILES;
                    return 0;
                }
                let (pid, name) = st.processes[st.proc_cursor].clone();
                st.proc_cursor += 1;
                entry.th32ProcessID = pid;
                entry.th32ParentProcessID = 4;
                copy_wide(&mut entry.szExeFile, &name);
                1
            }

            fn get_last_error(&self) -> u32 {
                self.inner.lock().expect("lock").last_error
            }
        }

        impl RemoteAllocBackend for HostLcBackend {
            unsafe fn virtual_alloc_ex(
                &self,
                _process: HANDLE,
                address: u64,
                size: usize,
                _alloc_type: u32,
                protect: u32,
            ) -> Result<u64, u32> {
                let mut st = self.inner.lock().expect("lock");
                let base = if address != 0 {
                    address
                } else {
                    let b = st.next_alloc_base;
                    st.next_alloc_base += ((size as u64).max(0x1000)).next_multiple_of(0x10000);
                    b
                };
                // Demand-zero committed region (pages fault into `st.pages` upon OS read/write).
                st.regions.insert(base, (size, protect));
                Ok(base)
            }

            unsafe fn virtual_protect_ex(
                &self,
                _process: HANDLE,
                address: u64,
                _size: usize,
                new_protect: u32,
            ) -> Result<u32, u32> {
                let mut st = self.inner.lock().expect("lock");
                let Some((_, (_, prot))) = st
                    .regions
                    .iter_mut()
                    .find(|&(&b, &mut (sz, _))| address >= b && address < b + sz as u64)
                else {
                    return Err(487);
                };
                let old = *prot;
                *prot = new_protect;
                Ok(old)
            }

            unsafe fn virtual_query_ex(
                &self,
                _process: HANDLE,
                address: u64,
            ) -> Result<RemoteMemoryInfo, u32> {
                let st = self.inner.lock().expect("lock");
                let Some((&base, &(size, protect))) = st
                    .regions
                    .iter()
                    .find(|&(&b, &(sz, _))| address >= b && address < b + sz as u64)
                else {
                    return Err(87);
                };
                Ok(RemoteMemoryInfo {
                    base_address: base,
                    allocation_base: base,
                    allocation_protect: protect,
                    region_size: size,
                    state: MEM_COMMIT,
                    protect,
                    mem_type: MEM_PRIVATE,
                })
            }

            unsafe fn virtual_free_ex(
                &self,
                _process: HANDLE,
                address: u64,
                _size: usize,
                _free_type: u32,
            ) -> Result<(), u32> {
                let mut st = self.inner.lock().expect("lock");
                let Some((size, _)) = st.regions.remove(&address) else {
                    return Err(487);
                };
                for p in 0..size.div_ceil(PAGE_SZ) {
                    st.pages.remove(&(address + (p as u64) * PAGE_SZ as u64));
                }
                st.ops.push(HostOp::RemoteFree(address));
                Ok(())
            }

            unsafe fn read_process_memory(
                &self,
                _process: HANDLE,
                address: u64,
                out: &mut [u8],
            ) -> Result<usize, u32> {
                let mut st = self.inner.lock().expect("lock");
                for (i, slot) in out.iter_mut().enumerate() {
                    let va = address + i as u64;
                    let page_va = va & !(PAGE_SZ as u64 - 1);
                    let off = (va as usize) & (PAGE_SZ - 1);
                    if let Some(page) = st.pages.get(&page_va) {
                        *slot = page[off];
                        continue;
                    }
                    let committed = st.regions.iter().find_map(|(&b, &(sz, prot))| {
                        let rounded = sz.next_multiple_of(PAGE_SZ) as u64;
                        (va >= b && va < b + rounded).then_some(prot)
                    });
                    let Some(prot) = committed else {
                        return Err(299);
                    };
                    if (prot & 0xFF) == 0x01 || (prot & 0x100) != 0 {
                        return Err(998);
                    }
                    let page = st.pages.entry(page_va).or_insert([0u8; PAGE_SZ]);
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
                let mut st = self.inner.lock().expect("lock");
                for (i, &byte) in data.iter().enumerate() {
                    let va = address + i as u64;
                    let page_va = va & !(PAGE_SZ as u64 - 1);
                    let off = (va as usize) & (PAGE_SZ - 1);
                    let committed = st.regions.iter().find_map(|(&b, &(sz, prot))| {
                        let rounded = sz.next_multiple_of(PAGE_SZ) as u64;
                        (va >= b && va < b + rounded).then_some(prot)
                    });
                    if let Some(prot) = committed {
                        if (prot & 0x100) != 0 || matches!(prot & 0xFF, 0x01 | 0x02) {
                            return Err(998);
                        }
                        let page = st.pages.entry(page_va).or_insert([0u8; PAGE_SZ]);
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

        impl ThreadBackend for HostLcBackend {
            fn open_thread(&self, _access: u32, _inherit: bool, _tid: u32) -> Result<HANDLE, u32> {
                Err(5)
            }
            unsafe fn close_handle(&self, _handle: HANDLE) -> BOOL {
                1
            }
            unsafe fn suspend_thread(&self, _handle: HANDLE) -> Result<u32, u32> {
                Err(5)
            }
            unsafe fn resume_thread(&self, _handle: HANDLE) -> Result<u32, u32> {
                Err(5)
            }
            unsafe fn get_thread_context(
                &self,
                _handle: HANDLE,
                _ctx: &mut AlignedContext,
            ) -> Result<(), u32> {
                Err(5)
            }
            unsafe fn set_thread_context(
                &self,
                _handle: HANDLE,
                _ctx: &AlignedContext,
            ) -> Result<(), u32> {
                Err(5)
            }
            unsafe fn create_remote_thread(
                &self,
                _process: HANDLE,
                _stack_size: usize,
                start_address: u64,
                parameter: u64,
                _creation_flags: u32,
            ) -> Result<(HANDLE, u32), u32> {
                let mut st = self.inner.lock().expect("lock");
                let h = st.next_thread_handle;
                st.next_thread_handle += 0x10;
                let exit_code = if start_address == KERNEL32_BASE + u64::from(LOAD_LIBRARY_W_RVA) {
                    let path = st.read_wide_z(parameter);
                    let name = path.rsplit(['\\', '/']).next().unwrap_or(&path).to_string();
                    let base = st.next_dll_base;
                    st.next_dll_base += 0x10000;
                    st.ops.push(HostOp::LoadLibrary(path.clone()));
                    st.modules.push(ProcessModule {
                        base,
                        size: 0x3000,
                        name,
                        path,
                    });
                    if st.signal_ready_on_load
                        && let Some(ev_h) = st.last_ready_event_handle
                    {
                        st.signaled.insert(ev_h, true);
                        self.cv.notify_all();
                    }
                    base as u32
                } else if start_address == KERNEL32_BASE + u64::from(FREE_LIBRARY_RVA) {
                    st.ops.push(HostOp::FreeLibrary(parameter));
                    st.modules.retain(|m| m.base != parameter);
                    1
                } else {
                    0
                };
                st.thread_exits.insert(h, exit_code);
                Ok((core::ptr::without_provenance_mut(h), 7000 + (h as u32)))
            }
            unsafe fn wait_for_single_object(
                &self,
                _handle: HANDLE,
                _timeout_ms: u32,
            ) -> Result<u32, u32> {
                Ok(WAIT_OBJECT_0)
            }
            unsafe fn get_exit_code_thread(&self, handle: HANDLE) -> Result<u32, u32> {
                Ok(*self
                    .inner
                    .lock()
                    .expect("lock")
                    .thread_exits
                    .get(&handle.addr())
                    .unwrap_or(&0))
            }
        }

        impl SessionBackend for HostLcBackend {
            unsafe fn resolve_process_cr3(
                &self,
                _kernel: &KernelState,
                pid: u32,
            ) -> Result<ResolvedProcess, ProcessResolveError> {
                if pid == TARGET_PID {
                    Ok(ResolvedProcess {
                        pid,
                        eprocess: TARGET_EPROCESS,
                        cr3: TARGET_CR3,
                        raw_directory_table_base: TARGET_CR3,
                    })
                } else {
                    Err(ProcessResolveError::ProcessNotFound { pid, visited: 0 })
                }
            }

            unsafe fn translate_va(&self, cr3: u64, va: u64) -> u64 {
                if cr3 != TARGET_CR3 {
                    return 0;
                }
                let page_va = va & !(PAGE_SZ as u64 - 1);
                if self.inner.lock().expect("lock").pages.contains_key(&page_va) {
                    0x0000_0002_0000_0000 | (va & 0x0FFF_FFFF)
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
                if target_cr3 != TARGET_CR3 {
                    return Err(MemOpError {
                        kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed),
                        status: Some(HcMemStatus::TargetTranslationFailed),
                        raw_response: MemOpResponse(0),
                        bytes_transferred: 0,
                    });
                }
                let st = self.inner.lock().expect("lock");
                for (i, slot) in out.iter_mut().enumerate() {
                    let va = target_addr + i as u64;
                    let page_va = va & !(PAGE_SZ as u64 - 1);
                    let off = (va as usize) & (PAGE_SZ - 1);
                    let Some(page) = st.pages.get(&page_va) else {
                        return Err(MemOpError {
                            kind: MemOpErrorKind::HypervisorStatus(
                                HcMemStatus::TargetTranslationFailed,
                            ),
                            status: Some(HcMemStatus::TargetTranslationFailed),
                            raw_response: MemOpResponse(0),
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
                if target_cr3 != TARGET_CR3 {
                    return Err(MemOpError {
                        kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed),
                        status: Some(HcMemStatus::TargetTranslationFailed),
                        raw_response: MemOpResponse(0),
                        bytes_transferred: 0,
                    });
                }
                let mut st = self.inner.lock().expect("lock");
                for (i, &b) in data.iter().enumerate() {
                    let va = target_addr + i as u64;
                    let page_va = va & !(PAGE_SZ as u64 - 1);
                    let off = (va as usize) & (PAGE_SZ - 1);
                    let Some(page) = st.pages.get_mut(&page_va) else {
                        return Err(MemOpError {
                            kind: MemOpErrorKind::HypervisorStatus(
                                HcMemStatus::TargetTranslationFailed,
                            ),
                            status: Some(HcMemStatus::TargetTranslationFailed),
                            raw_response: MemOpResponse(0),
                            bytes_transferred: i,
                        });
                    };
                    page[off] = b;
                }
                Ok(())
            }

            fn sleep_ms(&self, _ms: u32) {}
        }

        // CommandBackend wiring REAL `SessionManager` + REAL `LifecycleController` exactly like `NativeBackend`.
        struct RealLifecycleCliBackend {
            sessions: SessionManager,
            lifecycle: LifecycleController,
            kernel: KernelState,
            stdout: Vec<u8>,
        }

        impl RealLifecycleCliBackend {
            fn new() -> Self {
                let mut kernel = KernelState::new();
                kernel.user_cr3 = WRITER_CR3;
                kernel.kernel_cr3 = WRITER_CR3;
                Self {
                    sessions: SessionManager::new(),
                    lifecycle: LifecycleController::new(),
                    kernel,
                    stdout: Vec::new(),
                }
            }

            fn take_stdout(&mut self) -> String {
                String::from_utf8(core::mem::take(&mut self.stdout))
                    .expect("CLI stdout must be valid UTF-8")
            }

            fn active_session(&self) -> Option<&TargetSession> {
                if let Some(s) = self.sessions.active() {
                    Some(s)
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

        impl CommandBackend for RealLifecycleCliBackend {
            fn curr_cr3(&mut self) -> u64 {
                WRITER_CR3
            }
            fn translate_va(&mut self, _cr3: u64, _va: u64) -> u64 {
                0
            }
            fn phys_copy(&mut self, _s: u64, _d: u64, _n: u64) -> bool {
                false
            }
            fn virt_copy(&mut self, _sc: u64, _sv: u64, _dc: u64, _dv: u64, _n: u64) -> bool {
                false
            }
            fn hide_page(&mut self, _gpa: u64) -> bool {
                false
            }
            fn rem_heap_size(&mut self) -> usize {
                0
            }
            fn flush_logs(&mut self, _out: &mut [LogEntry]) -> usize {
                0
            }
            fn parse_modules(&mut self) {}
            fn kernel_state(&self) -> &KernelState {
                &self.kernel
            }
            fn ensure_hooks_init(&mut self) -> bool {
                false
            }
            fn hook_install(&mut self, _va: usize, _pre: &[u8], _post: &[u8], _mon: bool) -> bool {
                false
            }
            fn hook_remove(&mut self, _va: usize) -> bool {
                false
            }
            fn dump_to_disk(&mut self, _path: &Path, _mod_va: u64) -> bool {
                false
            }
            fn script_compile(&mut self, _src: &str, _aliases: &super::alias::AliasMap) -> Vec<u8> {
                Vec::new()
            }
            fn script_compile_file(
                &mut self,
                _path: &Path,
                _aliases: &super::alias::AliasMap,
            ) -> Vec<u8> {
                Vec::new()
            }
            fn resolve_process_name(&mut self, name: &str) -> Result<u32, String> {
                crate::nt::process::find_pid_by_name(name).map_err(|e| e.to_string())
            }
            fn session_open(&mut self, pid: u32) -> Result<SessionStatus, String> {
                self.sessions
                    .open(&self.kernel, pid)
                    .map_err(|e| e.to_string())
            }
            fn session_close(&mut self) -> TeardownReport {
                self.sessions.close()
            }
            fn session_status(&self) -> Option<SessionStatus> {
                self.active_session().map(TargetSession::status)
            }
            fn session_modules(&self) -> Result<Vec<ProcessModule>, String> {
                let s = self
                    .active_session()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                Ok(s.modules().to_vec())
            }
            fn session_refresh_modules(&mut self) -> Result<Vec<ProcessModule>, String> {
                let s = self
                    .active_session_mut()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                s.refresh_modules()
                    .map(|m| m.to_vec())
                    .map_err(|e| e.to_string())
            }
            fn session_resolve_module(&self, name: &str) -> Result<ProcessModule, String> {
                let s = self
                    .active_session()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                s.resolve_module(name)
                    .cloned()
                    .ok_or_else(|| SessionError::ModuleNotFound { name: name.to_owned() }.to_string())
            }
            fn session_resolve_export(&self, module: &str, symbol: &str) -> Result<u64, String> {
                let s = self
                    .active_session()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                s.resolve_export(module, symbol).map_err(|e| e.to_string())
            }
            fn session_read_memory(&self, addr: u64, out: &mut [u8]) -> Result<(), String> {
                let s = self
                    .active_session()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                s.read_memory(addr, out).map_err(|e| e.to_string())
            }
            fn session_write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), String> {
                let s = self
                    .active_session_mut()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                s.write_memory(addr, data).map_err(|e| e.to_string())
            }
            fn session_alloc_region(
                &mut self,
                preferred_base: u64,
                size: usize,
                protect: u32,
            ) -> Result<u64, String> {
                let s = self
                    .active_session_mut()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                s.alloc_region_at(preferred_base, size, protect)
                    .map_err(|e| e.to_string())
            }
            fn session_protect_region(
                &mut self,
                base: u64,
                offset: usize,
                len: Option<usize>,
                new_protect: u32,
            ) -> Result<u32, String> {
                let s = self
                    .active_session_mut()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                s.protect_region(base, offset, len, new_protect)
                    .map_err(|e| e.to_string())
            }
            fn session_free_region(&mut self, base: u64) -> Result<(), String> {
                let s = self
                    .active_session_mut()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                s.free_region(base).map_err(|e| e.to_string())
            }
            fn session_regions(&self) -> Result<Vec<RegionSnapshot>, String> {
                let s = self
                    .active_session()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                Ok(s.region_snapshots())
            }
            fn session_load_module(
                &mut self,
                path: &str,
                mode: InvokeMode,
                timeout_ms: u32,
            ) -> Result<LoadedModuleRecord, String> {
                let s = self
                    .active_session_mut()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                s.load_module_with(path, mode, timeout_ms)
                    .map_err(|e| e.to_string())
            }
            fn session_unload_module(
                &mut self,
                name: &str,
                mode: InvokeMode,
                timeout_ms: u32,
            ) -> Result<LoadedModuleRecord, String> {
                let s = self
                    .active_session_mut()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                s.unload_module_with(name, mode, timeout_ms)
                    .map_err(|e| e.to_string())
            }
            fn session_loaded_modules(&self) -> Result<Vec<LoadedModuleRecord>, String> {
                let s = self
                    .active_session()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                Ok(s.loaded_modules().to_vec())
            }
            fn session_map_image(
                &mut self,
                path: &str,
                pe_bytes: &[u8],
                opts: MapImageOptions,
            ) -> Result<MappedModuleInfo, String> {
                let s = self
                    .active_session_mut()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                s.map_image(path, pe_bytes, opts).map_err(|e| e.to_string())
            }
            fn session_unmap_image(
                &mut self,
                target: UnmapTarget<'_>,
                opts: UnmapImageOptions,
            ) -> Result<MappedModuleInfo, String> {
                let s = self
                    .active_session_mut()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                s.unmap_image_with(target, opts).map_err(|e| e.to_string())
            }
            fn session_mapped_modules(&self) -> Result<Vec<MappedModuleInfo>, String> {
                let s = self
                    .active_session()
                    .ok_or_else(|| SessionError::NoActiveSession.to_string())?;
                Ok(s.mapped_module_infos())
            }
            fn lifecycle_launch(
                &mut self,
                spec: &LaunchSpec,
                policy: LifecyclePolicy,
                attach_timeout_ms: u32,
            ) -> Result<LifecycleSnapshot, LifecycleCommandError> {
                let _ = self.lifecycle.reset_if_closed();
                self.lifecycle
                    .launch_and_establish(&self.kernel, spec, policy, attach_timeout_ms)
                    .map_err(LifecycleCommandError::from)
            }
            fn lifecycle_attach(
                &mut self,
                target: &AttachTarget,
                attach_timeout_ms: u32,
            ) -> Result<LifecycleSnapshot, LifecycleCommandError> {
                let _ = self.lifecycle.reset_if_closed();
                self.lifecycle
                    .attach_and_establish(&self.kernel, target, attach_timeout_ms)
                    .map_err(LifecycleCommandError::from)
            }
            fn lifecycle_load(
                &mut self,
                spec: &ModuleLoadSpec,
            ) -> Result<LoadedModuleReady, LifecycleCommandError> {
                self.lifecycle
                    .load_and_await_ready(spec)
                    .map_err(LifecycleCommandError::from)
            }
            fn lifecycle_dry_run_launch(
                &self,
                spec: &LaunchSpec,
                policy: LifecyclePolicy,
                attach_timeout_ms: u32,
            ) -> Result<LaunchDryRunPlan, LifecycleCommandError> {
                self.lifecycle
                    .dry_run_launch(spec, policy, attach_timeout_ms)
                    .map_err(LifecycleCommandError::from)
            }
            fn lifecycle_dry_run_attach(
                &self,
                target: &AttachTarget,
                attach_timeout_ms: u32,
            ) -> Result<AttachDryRunPlan, LifecycleCommandError> {
                self.lifecycle
                    .dry_run_attach(target, attach_timeout_ms)
                    .map_err(LifecycleCommandError::from)
            }
            fn lifecycle_dry_run_load(
                &self,
                spec: &ModuleLoadSpec,
            ) -> Result<LoadDryRunPlan, LifecycleCommandError> {
                self.lifecycle
                    .dry_run_load(spec)
                    .map_err(LifecycleCommandError::from)
            }
            fn lifecycle_procs(
                &self,
                filter: Option<&str>,
                include_all: bool,
            ) -> Result<Vec<InspectedProcess>, LifecycleCommandError> {
                crate::nt::process::enumerate_inspected_processes(filter, include_all)
                    .map_err(LifecycleCommandError::from)
            }
            fn lifecycle_snapshot(&self) -> LifecycleSnapshot {
                self.lifecycle.snapshot()
            }
            fn lifecycle_poll_events(&mut self) -> Vec<LifecycleEvent> {
                self.lifecycle.poll_events()
            }
            fn lifecycle_teardown(&mut self) -> LifecycleTeardownReport {
                self.lifecycle.teardown()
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
            fn read_file_bytes(&mut self, _path: &Path) -> Result<Vec<u8>, String> {
                Err("unused".to_string())
            }
            fn write_file_bytes(&mut self, _path: &Path, _data: &[u8]) -> Result<(), String> {
                Ok(())
            }
            fn write_stdout(&mut self, bytes: &[u8]) {
                self.stdout.extend_from_slice(bytes);
            }
            fn flush_stdout(&mut self) {}
            fn flush_all_streams(&mut self) {}
        }

        let host = HostLcBackend::new();
        let agent_sha = format_sha256_hex(&sha256(
            host.inner
                .lock()
                .expect("lock")
                .local_files
                .get(r"C:\mods\agent.dll")
                .expect("agent bytes"),
        ));

        with_backends(Arc::new(host.clone()), Rc::new(host.clone()), || {
            let mut cli = RealLifecycleCliBackend::new();

            // 1. Launch target with default controller ownership (kill-on-close job + terminate policy)
            //    and child arguments passed after `--`.
            assert_eq!(
                process_with(
                    &mut cli,
                    r"lclaunch C:\Apps\TargetApp.exe --timeout 500 --stop-timeout 10 -- --child-opt 1"
                ),
                0
            );
            let out = cli.take_stdout();
            assert!(out.contains("lifecycle launched: phase=SessionReady pid=6060"));
            assert!(out.contains("terminate_on_close=true job=true"));
            assert!(cli.lifecycle.has_kill_on_close_job());

            let launch_ops = host.take_ops();
            assert!(launch_ops.contains(&HostOp::CreateJob));
            assert!(launch_ops.iter().any(|op| matches!(
                op,
                HostOp::CreateProcess { cmd_line, .. } if cmd_line.contains("--child-opt")
            )));
            assert!(launch_ops.contains(&HostOp::ResumePrimaryThread));
            assert!(
                !launch_ops.iter().any(|op| matches!(op, HostOp::OpenProcess(_))),
                "launch must open session via open_with_handle without OpenProcess"
            );

            // 2. Session commands seamlessly inspect and mutate the lifecycle-owned session.
            assert_eq!(process_with(&mut cli, "gva session_cr3"), 0);
            assert_eq!(cli.take_stdout(), "alias value: 0x160600000\n");

            assert_eq!(process_with(&mut cli, "salloc 0x1000 rw"), 0);
            let alloc_out = cli.take_stdout();
            assert!(alloc_out.contains("allocated region: base=0x0000020000000000"));
            assert_eq!(
                process_with(&mut cli, "swrite 0x0000020000000000 deadbeef"),
                0
            );
            let _ = cli.take_stdout();
            assert_eq!(
                process_with(&mut cli, "sread 0x0000020000000000 4 --compact"),
                0
            );
            assert_eq!(cli.take_stdout(), "hex: deadbeef\n");

            // 3. Local pre-validation errors fail with exit 1 without leaving SessionReady.
            assert_eq!(process_with(&mut cli, r"lcload C:\mods\bad.dll"), 1);
            assert!(cli.take_stdout().contains("PE32+ x64 validation"));
            assert_eq!(
                process_with(
                    &mut cli,
                    &format!(r"lcload C:\mods\agent.dll --sha256 {}", "0".repeat(64))
                ),
                1
            );
            assert!(cli.take_stdout().contains("SHA-256 mismatch"));

            // 4. Valid `lcload` with matching SHA-256 and named ready/stop events reaches Active.
            assert_eq!(
                process_with(
                    &mut cli,
                    &format!(
                        r"lcload C:\mods\agent.dll --sha256 {agent_sha} --ready-event Local\cli_ready --stop-event Local\cli_stop --ready-timeout 1000"
                    )
                ),
                0
            );
            let load_out = cli.take_stdout();
            assert!(load_out.contains("lifecycle module ready: 'agent.dll'"));
            assert!(load_out.contains("ready_event='Local\\cli_ready'"));
            assert!(load_out.contains("stop_event='Local\\cli_stop'"));

            assert_eq!(process_with(&mut cli, "lcphase"), 0);
            let phase_out = cli.take_stdout();
            assert!(phase_out.contains("lifecycle: phase=Active launched=true pid=6060"));
            assert!(phase_out.contains("stop_events (1): Local\\cli_stop"));

            assert_eq!(process_with(&mut cli, "lcevents"), 0);
            let ev_out = cli.take_stdout();
            assert!(ev_out.contains("process_launched: pid=6060"));
            assert!(ev_out.contains("session_established: pid=6060"));
            assert!(ev_out.contains("module_ready: 'agent.dll'"));

            // 5. Teardown signals stop event, unloads DLL, frees region, and terminates + closes job.
            let _ = host.take_ops();
            assert_eq!(process_with(&mut cli, "lcteardown"), 0);
            let td_out = cli.take_stdout();
            assert!(td_out.contains(
                "lifecycle teardown: monitor_joined=true target_alive=true stop_signaled=true stop_wait=timeout terminated_target=true job_closed=true"
            ));
            assert!(td_out.contains("unloaded_modules=1 freed_regions=1"));
            assert_eq!(active_session_pid(), None);

            let td_ops = host.take_ops();
            assert!(td_ops.contains(&HostOp::SetEvent("Local\\cli_stop".to_string())));
            assert!(td_ops.iter().any(|op| matches!(op, HostOp::FreeLibrary(_))));
            assert!(td_ops.contains(&HostOp::RemoteFree(0x0000_0200_0000_0000)));
            assert!(td_ops.contains(&HostOp::TerminateJob(1)));
            assert!(td_ops.contains(&HostOp::CloseJob));

            // Second teardown is strictly idempotent with zero backend ops.
            assert_eq!(process_with(&mut cli, "lcteardown"), 0);
            assert_eq!(cli.take_stdout(), "lifecycle already closed\n");
            assert!(host.take_ops().is_empty());

            // 6. Attach by name + `lccancel` + ready wait cancellation -> taint + detach teardown.
            host.inner.lock().expect("lock").signal_ready_on_load = false;
            assert_eq!(process_with(&mut cli, "lcattach TargetApp --timeout 500"), 0);
            assert!(
                cli.take_stdout()
                    .contains("lifecycle attached: phase=SessionReady pid=6060")
            );
            assert_eq!(process_with(&mut cli, "lccancel"), 0);
            assert_eq!(cli.take_stdout(), "lifecycle wait cancel signaled\n");

            assert_eq!(
                process_with(&mut cli, r"lcload C:\mods\agent.dll --ready-timeout 500"),
                1
            );
            assert!(cli.take_stdout().contains("canceled"));

            assert_eq!(process_with(&mut cli, "lcphase"), 0);
            let fault_phase = cli.take_stdout();
            assert!(fault_phase.contains("phase=Faulted"));
            assert!(fault_phase.contains("tainted=true"));

            let _ = host.take_ops();
            assert_eq!(process_with(&mut cli, "lcteardown"), 0);
            let detach_td = cli.take_stdout();
            assert!(detach_td.contains("terminated_target=false job_closed=false"));
            assert!(detach_td.contains("skipped_tainted=true"));
            let detach_ops = host.take_ops();
            assert!(!detach_ops.iter().any(|op| matches!(
                op,
                HostOp::FreeLibrary(_) | HostOp::TerminateProcess(_) | HostOp::TerminateJob(_)
            )));
            host.inner.lock().expect("lock").signal_ready_on_load = true;

            // 7. Launch with `--detach-on-close` creates no job and leaves process running on teardown.
            let _ = host.take_ops();
            assert_eq!(
                process_with(
                    &mut cli,
                    r"lclaunch C:\Apps\TargetApp.exe --detach-on-close --timeout 500"
                ),
                0
            );
            let _ = cli.take_stdout();
            assert!(!cli.lifecycle.has_kill_on_close_job());
            assert!(!host.take_ops().contains(&HostOp::CreateJob));
            assert_eq!(process_with(&mut cli, "lcteardown"), 0);
            assert!(
                cli.take_stdout()
                    .contains("terminated_target=false job_closed=false")
            );
            assert!(!host.take_ops().iter().any(|op| matches!(
                op,
                HostOp::TerminateProcess(_) | HostOp::TerminateJob(_) | HostOp::CloseJob
            )));

            // 8. Launch with `--no-job --exit-code 42` uses duplicated terminate handle on teardown.
            let _ = host.take_ops();
            assert_eq!(
                process_with(
                    &mut cli,
                    r"lclaunch C:\Apps\TargetApp.exe --no-job --exit-code 42 --timeout 500"
                ),
                0
            );
            let _ = cli.take_stdout();
            assert!(!cli.lifecycle.has_kill_on_close_job());
            assert!(!host.take_ops().contains(&HostOp::CreateJob));
            assert_eq!(process_with(&mut cli, "lcteardown"), 0);
            assert!(
                cli.take_stdout()
                    .contains("terminated_target=true job_closed=false")
            );
            assert!(host.take_ops().contains(&HostOp::TerminateProcess(42)));

            // 9. Framed bridge-mode end-to-end flow driving real `LifecycleController`.
            let bridge_script = format!(
                concat!(
                    "lc1\tlclaunch C:\\Apps\\TargetApp.exe --timeout 500 --stop-timeout 0\n",
                    "lc2\tlcload C:\\mods\\agent.dll --sha256 {sha} --ready-timeout 1000\n",
                    "lc3\tlcphase\n",
                    "lc4\tlcevents\n",
                    "lc5\tlcteardown\n",
                    "lc6\tlcteardown\n",
                    "lc7\texit\n",
                ),
                sha = agent_sha
            );
            let mut reader = Cursor::new(bridge_script.as_bytes());
            assert_eq!(run_bridge_with(&mut reader, &mut cli), 0);
            let bridge_out = cli.take_stdout();
            for expected in [
                "@hyperrev:begin:lc1\nlifecycle launched: phase=SessionReady pid=6060",
                "@hyperrev:end:lc1:0\n",
                "@hyperrev:begin:lc2\nlifecycle module ready: 'agent.dll'",
                "@hyperrev:end:lc2:0\n",
                "@hyperrev:begin:lc3\nlifecycle: phase=Active launched=true pid=6060",
                "@hyperrev:end:lc3:0\n",
                "@hyperrev:begin:lc4\nlifecycle events (",
                "@hyperrev:end:lc4:0\n",
                "@hyperrev:begin:lc5\nlifecycle teardown: monitor_joined=true target_alive=true stop_signaled=true",
                "@hyperrev:end:lc5:0\n",
                "@hyperrev:begin:lc6\nlifecycle already closed\n@hyperrev:end:lc6:0\n",
                "@hyperrev:begin:lc7\n@hyperrev:end:lc7:0\n",
            ] {
                assert!(
                    bridge_out.contains(expected),
                    "real-lifecycle bridge output missing {expected:?}\nfull output:\n{bridge_out}"
                );
            }
            assert_eq!(active_session_pid(), None);

            // 10. `--dry-run` on lclaunch, lcattach, lcload + `lcprocs` execute read-only with zero
            //     process spawn / session mutation / DLL load, emitting `err_code=` on errors.
            let _ = host.take_ops();
            assert_eq!(
                process_with(
                    &mut cli,
                    r"lclaunch C:\Apps\TargetApp.exe --dry-run --timeout 1500"
                ),
                0
            );
            let dry_launch = cli.take_stdout();
            assert!(
                dry_launch.contains(
                    "dry-run lclaunch: ok exe='C:\\Apps\\TargetApp.exe' arch=x64"
                ),
                "unexpected dry-run launch output: {dry_launch}"
            );
            assert!(host.take_ops().is_empty());

            assert_eq!(
                process_with(&mut cli, r"lclaunch C:\Apps\WowApp.exe --dry-run"),
                1
            );
            let wow_err = cli.take_stdout();
            assert!(wow_err.contains("err_code=unsupported_architecture\n"), "got: {wow_err}");
            assert!(host.take_ops().is_empty());

            assert_eq!(
                process_with(&mut cli, "lcattach TargetApp --dry-run --timeout 800"),
                0
            );
            let dry_attach = cli.take_stdout();
            assert!(
                dry_attach.contains(
                    "dry-run lcattach: ok pid=6060 name='TargetApp.exe' arch=x64 access=ok timeout_ms=800"
                ),
                "unexpected dry-run attach output: {dry_attach}"
            );
            assert_eq!(active_session_pid(), None);

            assert_eq!(
                process_with(
                    &mut cli,
                    &format!(
                        r"lcload C:\mods\agent.dll --sha256 {agent_sha} --no-ready-wait --dry-run"
                    )
                ),
                0
            );
            let dry_load = cli.take_stdout();
            assert!(
                dry_load.contains("dry-run lcload: ok module='agent.dll' arch=x64")
                    && dry_load.contains(&format!("sha256={agent_sha}"))
                    && dry_load.contains("sha256_verified=true")
                    && dry_load.contains("ready_wait=false"),
                "unexpected dry-run load output: {dry_load}"
            );

            assert_eq!(process_with(&mut cli, "lcprocs target"), 0);
            let procs_out = cli.take_stdout();
            assert!(procs_out.contains("processes (1):\n"), "got: {procs_out}");
            assert!(
                procs_out.contains("pid=6060 ppid=4 arch=x64 access=ok name='TargetApp.exe'\n"),
                "got: {procs_out}"
            );

            // 11. `lcload --no-ready-wait` transitions LoadingModule -> Active without waiting on
            //     any ready event (even when `signal_ready_on_load == false`) and unloads cleanly.
            host.inner.lock().expect("lock").signal_ready_on_load = false;
            assert_eq!(process_with(&mut cli, "lcattach TargetApp --timeout 500"), 0);
            let _ = cli.take_stdout();
            let _ = host.take_ops();
            assert_eq!(
                process_with(
                    &mut cli,
                    &format!(r"lcload C:\mods\agent.dll --sha256 {agent_sha} --no-ready-wait")
                ),
                0
            );
            let nrw_out = cli.take_stdout();
            assert!(nrw_out.contains("lifecycle module ready: 'agent.dll'"), "got: {nrw_out}");
            assert!(nrw_out.contains("ready_wait=false"), "got: {nrw_out}");
            assert_eq!(process_with(&mut cli, "lcphase"), 0);
            assert!(cli.take_stdout().contains("phase=Active"));
            assert_eq!(process_with(&mut cli, "lcteardown"), 0);
            let nrw_td = cli.take_stdout();
            assert!(nrw_td.contains("unloaded_modules=1"), "got: {nrw_td}");
            assert!(host.take_ops().iter().any(|op| matches!(op, HostOp::FreeLibrary(_))));

            // Helper: channel-backed streaming `Read + Send` for concurrent `--bridge` cancellation tests.
            struct ChannelReader {
                rx: std::sync::mpsc::Receiver<Vec<u8>>,
                buf: Vec<u8>,
                pos: usize,
            }
            impl Read for ChannelReader {
                fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                    while self.pos >= self.buf.len() {
                        match self.rx.recv() {
                            Ok(chunk) => {
                                self.buf = chunk;
                                self.pos = 0;
                            }
                            Err(_) => return Ok(0),
                        }
                    }
                    let n = (self.buf.len() - self.pos).min(out.len());
                    out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                    self.pos += n;
                    Ok(n)
                }
            }

            // Helper: verifies strictly non-interleaved `@hyperrev:begin:<id>` / `@hyperrev:end:<id>:<st>`
            // frames in exact expected ID order.
            let assert_non_interleaved_frames = |output: &str, expected_ids: &[&str]| {
                let mut active: Option<String> = None;
                let mut completed: Vec<String> = Vec::new();
                for line in output.lines() {
                    if let Some(id) = line.strip_prefix("@hyperrev:begin:") {
                        assert!(
                            active.is_none(),
                            "interleaved begin:{id} while {:?} still open\nfull:\n{output}",
                            active
                        );
                        active = Some(id.to_string());
                    } else if let Some(rest) = line.strip_prefix("@hyperrev:end:") {
                        let (id, _status) = rest.rsplit_once(':').expect("end status");
                        assert_eq!(
                            active.as_deref(),
                            Some(id),
                            "mismatched end:{id} while {:?} open\nfull:\n{output}",
                            active
                        );
                        active = None;
                        completed.push(id.to_string());
                    }
                }
                assert!(active.is_none(), "unclosed frame {:?}\nfull:\n{output}", active);
                let expected_vec: Vec<String> =
                    expected_ids.iter().map(|s| (*s).to_string()).collect();
                assert_eq!(completed, expected_vec, "frame order mismatch\nfull:\n{output}");
            };

            // 12. Bridge concurrent `lccancel` interrupts blocked `lcload --ready-timeout 30000`
            //     immediately without blocking stdin or interleaving frames.
            host.inner.lock().expect("lock").signal_ready_on_load = false;
            let _ = host.take_ops();
            let (tx12, rx12) = std::sync::mpsc::channel::<Vec<u8>>();
            let host12 = host.clone();
            let writer12 = std::thread::spawn(move || {
                tx12.send(b"c1\tlcattach TargetApp --timeout 500\n".to_vec())
                    .expect("send c1");
                tx12.send(b"c2\tlcload C:\\mods\\agent.dll --ready-timeout 30000\n".to_vec())
                    .expect("send c2");
                let deadline = Instant::now() + Duration::from_secs(3);
                while Instant::now() < deadline {
                    let loaded = host12
                        .inner
                        .lock()
                        .expect("lock")
                        .ops
                        .iter()
                        .any(|op| matches!(op, HostOp::LoadLibrary(_)));
                    if loaded {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                tx12.send(b"c3\tlccancel\n".to_vec()).expect("send c3");
                tx12.send(b"c4\tlcteardown\n".to_vec()).expect("send c4");
                tx12.send(b"c5\texit\n".to_vec()).expect("send c5");
            });

            let mut reader12 = ChannelReader {
                rx: rx12,
                buf: Vec::new(),
                pos: 0,
            };
            let start12 = Instant::now();
            assert_eq!(run_bridge_with(&mut reader12, &mut cli), 0);
            let elapsed12 = start12.elapsed();
            writer12.join().expect("join writer12");
            let out12 = cli.take_stdout();
            assert!(
                elapsed12 < Duration::from_secs(3),
                "bridge lcload must wake promptly on concurrent lccancel (took {elapsed12:?})"
            );
            assert_non_interleaved_frames(&out12, &["c1", "c2", "c3", "c4", "c5"]);
            assert!(out12.contains("@hyperrev:end:c1:0\n"), "got:\n{out12}");
            assert!(
                out12.contains("err_code=canceled tainted=true\n@hyperrev:end:c2:1\n"),
                "got:\n{out12}"
            );
            assert!(
                out12.contains("@hyperrev:begin:c3\nlifecycle wait cancel signaled\n@hyperrev:end:c3:0\n"),
                "got:\n{out12}"
            );
            assert!(out12.contains("skipped_tainted=true"), "got:\n{out12}");
            assert!(out12.contains("@hyperrev:end:c4:0\n"), "got:\n{out12}");

            // 13a. Bridge concurrent `lccancel` interrupts blocked `lcattach NeverAppears.exe`
            //      even when another command (`lcphase`) is queued ahead of `lccancel`!
            host.inner.lock().expect("lock").proc_snap_calls = 0;
            let (tx13a, rx13a) = std::sync::mpsc::channel::<Vec<u8>>();
            let host13a = host.clone();
            let writer13a = std::thread::spawn(move || {
                tx13a
                    .send(b"a1\tlcattach NeverAppears.exe --timeout 30000\n".to_vec())
                    .expect("send a1");
                let deadline = Instant::now() + Duration::from_secs(3);
                while Instant::now() < deadline {
                    if host13a.inner.lock().expect("lock").proc_snap_calls >= 2 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                tx13a.send(b"a2\tlcphase\n".to_vec()).expect("send a2");
                tx13a.send(b"a3\tlccancel\n".to_vec()).expect("send a3");
                tx13a.send(b"a4\tlcteardown\n".to_vec()).expect("send a4");
                tx13a.send(b"a5\texit\n".to_vec()).expect("send a5");
            });

            let mut reader13a = ChannelReader {
                rx: rx13a,
                buf: Vec::new(),
                pos: 0,
            };
            let start13a = Instant::now();
            assert_eq!(run_bridge_with(&mut reader13a, &mut cli), 0);
            let elapsed13a = start13a.elapsed();
            writer13a.join().expect("join writer13a");
            let out13a = cli.take_stdout();
            assert!(
                elapsed13a < Duration::from_secs(3),
                "bridge lcattach must wake promptly on concurrent lccancel (took {elapsed13a:?})"
            );
            assert_non_interleaved_frames(&out13a, &["a1", "a2", "a3", "a4", "a5"]);
            assert!(
                out13a.contains("err_code=canceled\n@hyperrev:end:a1:1\n"),
                "establish cancel must NOT be tainted; got:\n{out13a}"
            );
            assert!(
                out13a.contains("@hyperrev:begin:a2\nlifecycle: phase=Faulted")
                    && out13a.contains("tainted=false"),
                "got:\n{out13a}"
            );
            assert!(
                out13a.contains("@hyperrev:begin:a3\nlifecycle wait cancel signaled\n@hyperrev:end:a3:0\n"),
                "got:\n{out13a}"
            );

            // 13b. Bridge concurrent `lccancel` interrupts blocked `lclaunch` main-image wait,
            //      terminating/closing the job cleanly without tainting the controller.
            host.inner.lock().expect("lock").block_main_module = true;
            let _ = host.take_ops();
            let (tx13b, rx13b) = std::sync::mpsc::channel::<Vec<u8>>();
            let host13b = host.clone();
            let writer13b = std::thread::spawn(move || {
                tx13b
                    .send(b"m1\tlclaunch C:\\Apps\\TargetApp.exe --timeout 30000\n".to_vec())
                    .expect("send m1");
                let deadline = Instant::now() + Duration::from_secs(3);
                while Instant::now() < deadline {
                    let spawned = host13b
                        .inner
                        .lock()
                        .expect("lock")
                        .ops
                        .iter()
                        .any(|op| matches!(op, HostOp::CreateProcess { .. }));
                    if spawned {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                tx13b.send(b"m2\tlccancel\n".to_vec()).expect("send m2");
                tx13b.send(b"m3\tlcteardown\n".to_vec()).expect("send m3");
                tx13b.send(b"m4\texit\n".to_vec()).expect("send m4");
            });

            let mut reader13b = ChannelReader {
                rx: rx13b,
                buf: Vec::new(),
                pos: 0,
            };
            let start13b = Instant::now();
            assert_eq!(run_bridge_with(&mut reader13b, &mut cli), 0);
            let elapsed13b = start13b.elapsed();
            writer13b.join().expect("join writer13b");
            host.inner.lock().expect("lock").block_main_module = false;
            host.inner.lock().expect("lock").signal_ready_on_load = true;
            let out13b = cli.take_stdout();
            assert!(
                elapsed13b < Duration::from_secs(3),
                "bridge lclaunch must wake promptly on concurrent lccancel (took {elapsed13b:?})"
            );
            assert_non_interleaved_frames(&out13b, &["m1", "m2", "m3", "m4"]);
            assert!(
                out13b.contains("err_code=canceled\n@hyperrev:end:m1:1\n"),
                "launch establish cancel must NOT be tainted; got:\n{out13b}"
            );
            assert!(
                out13b.contains("@hyperrev:begin:m2\nlifecycle wait cancel signaled\n@hyperrev:end:m2:0\n"),
                "got:\n{out13b}"
            );
            let ops13b = host.take_ops();
            assert!(ops13b.iter().any(|op| matches!(op, HostOp::TerminateJob(_))));
            assert!(ops13b.contains(&HostOp::CloseJob));
        });
    }

    #[test]
    fn lifecycle_new_options_parsing_lcprocs_and_err_code_lines() {
        let mut backend = MockBackend::new();

        // 1. Help text includes new flags and `lcprocs` command.
        assert_eq!(process_with(&mut backend, "--help"), 0);
        let help_out = backend.take_stdout();
        assert!(help_out.contains("lcprocs"), "root help missing lcprocs");

        assert_eq!(process_with(&mut backend, "lifecycle --help"), 0);
        assert!(backend.take_stdout().contains("lcprocs"));

        assert_eq!(process_with(&mut backend, "lcprocs --help"), 0);
        let lcprocs_help = backend.take_stdout();
        assert!(lcprocs_help.contains("--filter") && lcprocs_help.contains("--all"));

        assert_eq!(process_with(&mut backend, "lcload --help"), 0);
        let lcload_help = backend.take_stdout();
        assert!(lcload_help.contains("--no-ready-wait") && lcload_help.contains("--dry-run"));

        assert_eq!(process_with(&mut backend, "lclaunch --help"), 0);
        assert!(backend.take_stdout().contains("--dry-run"));

        assert_eq!(process_with(&mut backend, "lcattach --help"), 0);
        assert!(backend.take_stdout().contains("--dry-run"));

        // 2. Parse validation errors for new options emit `err_code=invalid_arguments`.
        for bad_cmd in [
            r"lclaunch C:\Apps\TargetApp.exe --dry-run=1",
            "lcattach TargetApp --dry-run=true",
            r"lcload C:\mods\agent.dll --dry-run=yes",
            r"lcload C:\mods\agent.dll --no-ready-wait=1",
            r"lcload C:\mods\agent.dll --no-ready-wait --ready-event Local\r",
            "lcprocs a b",
            "lcprocs --all=1",
            "lcprocs --filter",
            "lcprocs --unknown",
            "lccancel extra",
        ] {
            assert_eq!(process_with(&mut backend, bad_cmd), 1, "expected error for {bad_cmd}");
            let out = backend.take_stdout();
            assert!(
                out.contains("err_code=invalid_arguments\n"),
                "missing err_code=invalid_arguments for {bad_cmd:?}; got:\n{out}"
            );
        }

        // 3. `lcprocs` empty and populated formatting, filtering, `--all`, and aliases.
        assert_eq!(process_with(&mut backend, "lcprocs"), 0);
        assert_eq!(backend.take_stdout(), "processes: none\n");

        backend.lifecycle_procs_list = vec![
            InspectedProcess {
                pid: 100,
                parent_pid: 4,
                name: "TargetApp.exe".to_string(),
                arch: ProcessArchitecture::X64,
                access: ProcessAccessHint::Ok,
            },
            InspectedProcess {
                pid: 200,
                parent_pid: 100,
                name: "Protected.exe".to_string(),
                arch: ProcessArchitecture::X64,
                access: ProcessAccessHint::Denied { win32_error: 5 },
            },
            InspectedProcess {
                pid: 300,
                parent_pid: 100,
                name: "Legacy32.exe".to_string(),
                arch: ProcessArchitecture::Wow64,
                access: ProcessAccessHint::Ok,
            },
            InspectedProcess {
                pid: 400,
                parent_pid: 4,
                name: "PplService.exe".to_string(),
                arch: ProcessArchitecture::Unknown,
                access: ProcessAccessHint::Denied { win32_error: 5 },
            },
        ];

        assert_eq!(process_with(&mut backend, "lcprocs"), 0);
        assert_eq!(
            backend.take_stdout(),
            concat!(
                "processes (3):\n",
                "  pid=100 ppid=4 arch=x64 access=ok name='TargetApp.exe'\n",
                "  pid=200 ppid=100 arch=x64 access=denied win32=5 name='Protected.exe'\n",
                "  pid=400 ppid=4 arch=unknown access=denied win32=5 name='PplService.exe'\n",
            )
        );

        assert_eq!(process_with(&mut backend, "lcps --all"), 0);
        let all_out = backend.take_stdout();
        assert!(all_out.contains("processes (4):\n"));
        assert!(all_out.contains("pid=300 ppid=100 arch=wow64 access=ok name='Legacy32.exe'\n"));

        assert_eq!(process_with(&mut backend, "lifecycle procs target"), 0);
        assert_eq!(
            backend.take_stdout(),
            "processes (1):\n  pid=100 ppid=4 arch=x64 access=ok name='TargetApp.exe'\n"
        );

        assert_eq!(process_with(&mut backend, "lc ps --filter=200"), 0);
        assert_eq!(
            backend.take_stdout(),
            "processes (1):\n  pid=200 ppid=100 arch=x64 access=denied win32=5 name='Protected.exe'\n"
        );

        // `lcprocs` backend error emits `err_code=`.
        backend.lifecycle_procs_err = Some(LifecycleCommandError::from(
            crate::nt::process::ProcessError::SnapshotFailed {
                pid: 0,
                win32_error: 5,
            },
        ));
        assert_eq!(process_with(&mut backend, "lcprocs"), 1);
        assert!(
            backend
                .take_stdout()
                .contains("err_code=access_denied win32=5\n")
        );
        backend.lifecycle_procs_err = None;

        // 4. Dry-run compact plan line formats via `MockBackend`.
        assert_eq!(
            process_with(
                &mut backend,
                r"lclaunch C:\Apps\TargetApp.exe --dry-run --detach-on-close --timeout 2000"
            ),
            0
        );
        let dry_l = backend.take_stdout();
        assert!(
            dry_l.contains("dry-run lclaunch: ok exe='C:\\Apps\\TargetApp.exe' arch=x64")
                && dry_l.contains("terminate_on_close=false")
                && dry_l.contains("timeout_ms=2000")
                && dry_l.contains("phase=Idle"),
            "got: {dry_l}"
        );

        assert_eq!(process_with(&mut backend, "lcattach 4242 --dry-run"), 0);
        let dry_a = backend.take_stdout();
        assert!(
            dry_a.contains("dry-run lcattach: ok pid=4242 name='target.exe' arch=x64 access=ok"),
            "got: {dry_a}"
        );

        assert_eq!(
            process_with(
                &mut backend,
                r"lcload C:\mods\agent.dll --no-ready-wait --dry-run"
            ),
            0
        );
        let dry_m = backend.take_stdout();
        assert!(
            dry_m.contains("dry-run lcload: ok module='agent.dll' arch=x64")
                && dry_m.contains("ready_wait=false"),
            "got: {dry_m}"
        );

        // 5. Machine-readable `err_code=` lines for lifecycle errors (including pids, win32, tainted,
        //    no_active_lifecycle, and teardown_error).
        assert_eq!(process_with(&mut backend, "lccancel"), 1);
        let cancel_err = backend.take_stdout();
        assert!(cancel_err.contains("lccancel: no active lifecycle to cancel\n"));
        assert!(cancel_err.contains("err_code=no_active_lifecycle\n"));

        backend.lifecycle_attach_err = Some(
            "process error: process name 'dup.exe' is ambiguous (matched pids: [100, 200])"
                .to_string(),
        );
        assert_eq!(process_with(&mut backend, "lcattach dup.exe"), 1);
        let ambig_err = backend.take_stdout();
        assert!(
            ambig_err.contains("err_code=ambiguous_process_name pids=100,200\n"),
            "got:\n{ambig_err}"
        );

        backend.lifecycle_phase = LifecyclePhase::Idle;
        backend.lifecycle_attach_err = Some(
            "process error: OpenProcess failed for pid=900 (access=0x1f0fff, win32_error=5)"
                .to_string(),
        );
        assert_eq!(process_with(&mut backend, "lcattach 900"), 1);
        let denied_err = backend.take_stdout();
        assert!(
            denied_err.contains("err_code=access_denied win32=5\n"),
            "got:\n{denied_err}"
        );
        backend.lifecycle_attach_err = None;
        backend.lifecycle_phase = LifecyclePhase::Idle;

        // Teardown errors emit `err_code=teardown_error` with extracted `win32=` when present.
        assert_eq!(process_with(&mut backend, "lcattach 4242"), 0);
        let _ = backend.take_stdout();
        backend.lifecycle_teardown_errors =
            vec!["terminate process: TerminateProcess failed: win32_error=5".to_string()];
        assert_eq!(process_with(&mut backend, "lcteardown"), 1);
        let td_err = backend.take_stdout();
        assert!(
            td_err.contains("err_code=teardown_error win32=5\n"),
            "got:\n{td_err}"
        );
    }

    #[test]
    fn split_cr3_aliases_expose_kernel_and_user_cr3_while_stack_slots_stay_on_user_cr3() {
        const USER_CR3: u64 = 0x0000_0001_1111_0001;
        const KERNEL_CR3: u64 = 0x0000_0001_4455_6000;

        let mut backend = MockBackend::new();
        backend.kernel.user_cr3 = USER_CR3;
        backend.kernel.kernel_cr3 = KERNEL_CR3;
        backend.curr_cr3_val = USER_CR3;
        backend.local_mem_io = true;
        backend.virt_read_payload = 0x1122_3344_5566_7788u64.to_le_bytes().to_vec();
        backend.phys_read_payload = 0xAABB_CCDDu32.to_le_bytes().to_vec();

        // 1. `compile_aliases` maps `current_cr3` -> `kernel_cr3` and `user_cr3` -> `user_cr3`.
        let aliases = compile_aliases(&backend.kernel);
        assert_eq!(aliases.get(b"current_cr3".as_slice()), Some(&KERNEL_CR3));
        assert_eq!(aliases.get(b"user_cr3".as_slice()), Some(&USER_CR3));

        // 2. `gva` resolves both `current_cr3` and `user_cr3` case-insensitively.
        assert_eq!(process_with(&mut backend, "gva current_cr3"), 0);
        assert_eq!(backend.take_stdout(), "alias value: 0x144556000\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "gva USER_CR3"), 0);
        assert_eq!(backend.take_stdout(), "alias value: 0x111110001\n");

        // 3. `rgvm ntoskrnl.exe current_cr3 8` reads from `KERNEL_CR3` into the local stack
        //    slot under `USER_CR3` (`backend.curr_cr3()`).
        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, "rgvm ntoskrnl.exe current_cr3 8"),
            0
        );
        assert_eq!(backend.take_stdout(), "value: 0x1122334455667788\n");
        assert!(backend.events.iter().any(|ev| matches!(
            *ev,
            Event::VirtCopy {
                src_cr3,
                src_va,
                dst_cr3,
                size: 8,
                ..
            } if src_cr3 == KERNEL_CR3
                && src_va == 0xFFFF_F800_0100_0000
                && dst_cr3 == USER_CR3
        )));

        // 4. `wgvm ntoskrnl.exe current_cr3 0x42 1` writes from the local stack slot under
        //    `USER_CR3` (`backend.curr_cr3()`) to `KERNEL_CR3`.
        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, "wgvm ntoskrnl.exe current_cr3 0x42 1"),
            0
        );
        assert_eq!(backend.captured_write_bytes, vec![0x42]);
        assert!(backend.events.iter().any(|ev| matches!(
            *ev,
            Event::VirtCopy {
                src_cr3,
                dst_cr3,
                dst_va,
                size: 1,
                ..
            } if src_cr3 == USER_CR3
                && dst_cr3 == KERNEL_CR3
                && dst_va == 0xFFFF_F800_0100_0000
        )));

        // 5. `rgpm` and `wgpm` translate local stack slots using `USER_CR3` (`backend.curr_cr3()`).
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "rgpm 0x2000 4"), 0);
        assert_eq!(backend.take_stdout(), "value: 0xaabbccdd\n");
        assert!(backend.events.iter().any(|ev| matches!(
            *ev,
            Event::TranslateVa { cr3, .. } if cr3 == USER_CR3
        )));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "wgpm 0x2000 0x99 1"), 0);
        assert_eq!(backend.captured_write_bytes, vec![0x99]);
        assert!(backend.events.iter().any(|ev| matches!(
            *ev,
            Event::TranslateVa { cr3, .. } if cr3 == USER_CR3
        )));
    }

    #[test]
    fn interactive_repl_defers_real_hook_arena_pad_shadow_until_first_akh() {
        use core::cell::RefCell;
        use std::rc::Rc;

        use pe::SectionCharacteristics;

        use crate::arch::PAGE_SIZE;
        use crate::hook::shadow::{Shadow, TestShadowOps, TestShadowPage};
        use crate::hook::{HookArena, HookManager};
        use crate::sys::session::SessionManager;

        const NTOS_BASE: u64 = 0xFFFF_F800_0100_0000;
        const KERNEL_CR3: u64 = 0x0000_0001_5555_0000;
        const PAD2_RVA: u32 = 0x3000;
        const PAD2_VSIZE: u32 = 0x2000;
        const PAD_GPA: u64 = 0x0000_0000_4444_0000;
        const TARGET1_VA: u64 = NTOS_BASE + 0x1000;
        const TARGET1_GPA: u64 = 0x0000_0000_5555_1000;
        const TARGET2_VA: u64 = NTOS_BASE + 0x2000;
        const TARGET2_GPA: u64 = 0x0000_0000_5555_2000;

        fn build_pe_with_sections(sections: &[([u8; 8], u32, u32, u32, u32)]) -> [u8; 4096] {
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

        fn make_real_test_shadow(
            page_va: u64,
            gpa: u64,
            off: usize,
            patch: &[u8],
            fill_byte: u8,
            log: &Rc<RefCell<Vec<(&'static str, u64)>>>,
        ) -> Option<Shadow> {
            let log_add = Rc::clone(log);
            let log_rem = Rc::clone(log);
            let log_swap = Rc::clone(log);
            let mut shadow = Shadow::create_with(
                KERNEL_CR3,
                page_va,
                off,
                patch,
                |size| TestShadowPage::new(size, None, None),
                |_cr3, _va, dst| {
                    dst.fill(fill_byte);
                    true
                },
                |_cr3, va| {
                    assert_eq!(va, page_va);
                    gpa
                },
                move |target_gpa, _staging_va, staging_len| {
                    assert_eq!(staging_len, PAGE_SIZE);
                    log_add.borrow_mut().push(("hook_add", target_gpa));
                    true
                },
                Some(Box::new(move |removed_gpa| {
                    log_rem.borrow_mut().push(("hook_remove", removed_gpa));
                    true
                })),
            )?;
            shadow.set_test_ops(TestShadowOps {
                alloc_staging: Box::new(|size| TestShadowPage::new(size, None, None)),
                hook_swap: Box::new(move |target_gpa, _staging_va, staging_len| {
                    assert_eq!(staging_len, PAGE_SIZE);
                    log_swap.borrow_mut().push(("hook_swap", target_gpa));
                    true
                }),
                hook_swap_pair: None,
            });
            Some(shadow)
        }

        struct RealHookReplBackend<'a> {
            hooks: &'a mut HookManager,
            arena: &'a mut HookArena,
            sessions: &'a mut SessionManager,
            kernel: &'a mut KernelState,
            pe_probe: [u8; 4096],
            shadow_log: Rc<RefCell<Vec<(&'static str, u64)>>>,
            stdout: Vec<u8>,
        }

        impl CommandBackend for RealHookReplBackend<'_> {
            fn curr_cr3(&mut self) -> u64 {
                self.kernel.user_cr3
            }
            fn translate_va(&mut self, _cr3: u64, va: u64) -> u64 {
                match va {
                    TARGET1_VA => TARGET1_GPA,
                    TARGET2_VA => TARGET2_GPA,
                    _ => 0,
                }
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
                4096 * 8
            }
            fn flush_logs(&mut self, _out: &mut [LogEntry]) -> usize {
                0
            }
            fn parse_modules(&mut self) {}
            fn kernel_state(&self) -> &KernelState {
                self.kernel
            }
            fn ensure_hooks_init(&mut self) -> bool {
                let probe = self.pe_probe;
                let log = Rc::clone(&self.shadow_log);
                self.arena.ensure_init_with(
                    self.kernel,
                    |va, out| {
                        if va == NTOS_BASE {
                            out.copy_from_slice(&probe);
                        }
                        true
                    },
                    |_cr3, page_va, off, patch| {
                        make_real_test_shadow(page_va, PAD_GPA, off, patch, 0xCC, &log)
                    },
                )
            }
            fn hook_install(
                &mut self,
                target_va: usize,
                pre: &[u8],
                post: &[u8],
                monitor: bool,
            ) -> bool {
                let log = Rc::clone(&self.shadow_log);
                self.hooks.install_with(
                    self.arena,
                    target_va,
                    pre,
                    post,
                    monitor,
                    |_va, out| {
                        // Valid 1-byte `nop` instructions so orig-bytes decoder collects 14 bytes.
                        out.fill(0x90);
                        true
                    },
                    |page_va| match page_va {
                        TARGET1_VA => TARGET1_GPA,
                        TARGET2_VA => TARGET2_GPA,
                        _ => 0,
                    },
                    |page_va, page_gpa, off, patch| {
                        make_real_test_shadow(page_va, page_gpa, off, patch, 0x90, &log)
                    },
                )
            }
            fn hook_remove(&mut self, target_va: usize) -> bool {
                self.hooks.remove(self.arena, target_va)
            }
            fn dump_to_disk(&mut self, _path: &Path, _mod_va: u64) -> bool {
                false
            }
            fn script_compile(
                &mut self,
                src: &str,
                aliases: &super::alias::AliasMap,
            ) -> Vec<u8> {
                crate::script::compile(src, aliases)
            }
            fn script_compile_file(
                &mut self,
                path: &Path,
                aliases: &super::alias::AliasMap,
            ) -> Vec<u8> {
                crate::script::compile_file(path, aliases)
            }
            fn resolve_process_name(&mut self, _name: &str) -> Result<u32, String> {
                Err("not used".to_string())
            }
            fn session_open(&mut self, _pid: u32) -> Result<SessionStatus, String> {
                Err("not used".to_string())
            }
            fn session_close(&mut self) -> TeardownReport {
                self.sessions.close()
            }
            fn session_status(&self) -> Option<SessionStatus> {
                self.sessions.active().map(|s| s.status())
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
                LifecycleSnapshot {
                    phase: LifecyclePhase::Idle,
                    launched_by_controller: false,
                    pid: None,
                    primary_tid: None,
                    creation_time: None,
                    session: None,
                    tainted: false,
                    taint_reason: None,
                    exit_code: None,
                    ready_events: Vec::new(),
                    stop_events: Vec::new(),
                }
            }
            fn lifecycle_poll_events(&mut self) -> Vec<LifecycleEvent> {
                Vec::new()
            }
            fn lifecycle_teardown(&mut self) -> LifecycleTeardownReport {
                LifecycleTeardownReport {
                    already_closed: true,
                    ..LifecycleTeardownReport::default()
                }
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

        let make_kernel = || KernelState {
            user_cr3: KERNEL_CR3,
            kernel_cr3: KERNEL_CR3,
            modules_list: HashMap::from([(
                b"ntoskrnl.exe".to_vec(),
                KernelModule {
                    base: NTOS_BASE,
                    size: 0x6000,
                    exports: HashMap::from([
                        (b"NtClose".to_vec(), TARGET1_VA),
                        (b"PsGetCurrentProcess".to_vec(), TARGET2_VA),
                    ]),
                },
            )]),
        };

        let code_pad_chars = SectionCharacteristics::MEM_EXECUTE
            | SectionCharacteristics::MEM_READ
            | SectionCharacteristics::MEM_DISCARDABLE
            | SectionCharacteristics::CNT_CODE;
        let real_pad2_chars = SectionCharacteristics::MEM_EXECUTE
            | SectionCharacteristics::MEM_READ
            | SectionCharacteristics::MEM_DISCARDABLE
            | SectionCharacteristics::CNT_UNINIT_DATA;

        let pe_valid = build_pe_with_sections(&[
            (*b"PadCode\0", 0x1000, 0x1000, 0x1000, code_pad_chars),
            (*b"Pad2\0\0\0\0", PAD2_VSIZE, PAD2_RVA, 0, real_pad2_chars),
        ]);
        let pe_code_only = build_pe_with_sections(&[(
            *b"PadCode\0",
            0x1000,
            0x1000,
            0x1000,
            code_pad_chars,
        )]);

        // 1. Before any `akh`, running non-hook / session / lifecycle / `rkh` / bad `akh`
        //    commands through `cmd::run_with` leaves real `HookArena` uninitialized with ZERO
        //    Pad `hook_add` calls. Then first valid `akh` lazily installs `Pad2` ONCE, second
        //    `akh` reuses it, `rkh` detaches hook 1, and drop order removes hook 2 before `Pad2`.
        let shadow_log = Rc::new(RefCell::new(Vec::<(&'static str, u64)>::new()));
        {
            let mut arena = HookArena::new();
            let mut hooks = HookManager::new();
            let mut sessions = SessionManager::new();
            let mut kernel = make_kernel();

            {
                let mut backend = RealHookReplBackend {
                    hooks: &mut hooks,
                    arena: &mut arena,
                    sessions: &mut sessions,
                    kernel: &mut kernel,
                    pe_probe: pe_valid,
                    shadow_log: Rc::clone(&shadow_log),
                    stdout: Vec::new(),
                };

                // Phase A: non-hook commands only -> zero Pad shadow installed.
                let mut phase_a = Cursor::new(
                    b"lkm\nkme ntoskrnl.exe\ngva ntoskrnl.exe!NtClose\nrkh ntoskrnl.exe!NtClose\nakh\nsstatus\nlcphase\nlcevents\nlcteardown\nexit\n"
                        .as_slice(),
                );
                run_with(&mut phase_a, &mut backend);
                assert!(
                    shadow_log.borrow().is_empty(),
                    "non-hook REPL commands must not install any shadow hook: {:?}",
                    shadow_log.borrow()
                );
                assert!(!backend.arena.is_initialized());
                assert!(backend.hooks.is_empty());

                // Phase B: first valid `akh` lazily initializes Pad2 ONCE, second `akh` reuses
                // it, `rkh` removes hook 1 cleanly while leaving hook 2 and Pad2 active.
                backend.stdout.clear();
                let mut phase_b = Cursor::new(
                    b"akh ntoskrnl.exe!NtClose --asmbytes 0x90\nakh ntoskrnl.exe!PsGetCurrentProcess\nrkh ntoskrnl.exe!NtClose\nexit\n"
                        .as_slice(),
                );
                run_with(&mut phase_b, &mut backend);
                let out_b = String::from_utf8(backend.stdout.clone()).expect("UTF-8 stdout");
                assert_eq!(out_b.matches("success in hook\n").count(), 2, "out_b={out_b}");
                assert!(out_b.contains("success in hook removal\n"), "out_b={out_b}");
                assert!(backend.arena.is_initialized());
                assert_eq!(
                    backend.arena.base_va(),
                    (NTOS_BASE + u64::from(PAD2_RVA)) as usize
                );
                assert!(!backend.hooks.is_hooked(TARGET1_VA as usize));
                assert!(backend.hooks.is_hooked(TARGET2_VA as usize));
            }

            // Verify Pad2 was added exactly once, published via HookSwap before each target
            // HookAdd, and `rkh` removed TARGET1_GPA without touching PAD_GPA.
            assert_eq!(
                *shadow_log.borrow(),
                vec![
                    ("hook_add", PAD_GPA),
                    ("hook_swap", PAD_GPA),
                    ("hook_add", TARGET1_GPA),
                    ("hook_swap", PAD_GPA),
                    ("hook_add", TARGET2_GPA),
                    ("hook_remove", TARGET1_GPA),
                ]
            );
            // Reverse declaration order drops `hooks` strictly before `arena`.
        }
        assert_eq!(
            *shadow_log.borrow(),
            vec![
                ("hook_add", PAD_GPA),
                ("hook_swap", PAD_GPA),
                ("hook_add", TARGET1_GPA),
                ("hook_swap", PAD_GPA),
                ("hook_add", TARGET2_GPA),
                ("hook_remove", TARGET1_GPA),
                ("hook_remove", TARGET2_GPA),
                ("hook_remove", PAD_GPA),
            ]
        );

        // 2. When `ntoskrnl.exe` only has a real-code `PadCode` section, `akh` fails closed on
        //    lazy init with zero shadow hooks installed and subsequent REPL commands still work.
        let rejected_log = Rc::new(RefCell::new(Vec::<(&'static str, u64)>::new()));
        let mut arena = HookArena::new();
        let mut hooks = HookManager::new();
        let mut sessions = SessionManager::new();
        let mut kernel = make_kernel();
        let mut backend = RealHookReplBackend {
            hooks: &mut hooks,
            arena: &mut arena,
            sessions: &mut sessions,
            kernel: &mut kernel,
            pe_probe: pe_code_only,
            shadow_log: Rc::clone(&rejected_log),
            stdout: Vec::new(),
        };
        let mut script = Cursor::new(b"akh ntoskrnl.exe!NtClose\nlkm\nsstatus\nexit\n".as_slice());
        run_with(&mut script, &mut backend);
        let out = String::from_utf8(backend.stdout.clone()).expect("UTF-8 stdout");
        assert!(
            out.contains("akh: hook subsystem initialization failed\n"),
            "out={out}"
        );
        assert!(out.contains("'ntoskrnl.exe'"), "out={out}");
        assert!(out.contains("session: none (closed)"), "out={out}");
        assert!(rejected_log.borrow().is_empty());
        assert!(!backend.arena.is_initialized());
        assert!(backend.hooks.is_empty());
    }

    #[test]
    fn session_map_unmap_parsing_flags_help_and_bad_args() {
        // 1. `parse_list_kind` supports mapped/maps/map/images case-insensitively.
        for tok in ["mapped", "MAPPED", "maps", "Maps", "map", "images"] {
            assert_eq!(parse_list_kind(tok), Some(SessionListKind::Mapped), "tok={tok}");
        }
        assert_eq!(parse_list_kind("not_a_list_kind"), None);

        // 2. Direct `parse_smap` unit checks (flags, inline values, alias resolution, `--`, help, errors).
        let aliases = super::alias::AliasMap::from([(b"hint_va".to_vec(), 0x0000_0200_4000_0000)]);
        let args = |xs: &[&str]| -> Vec<String> { xs.iter().map(|s| (*s).to_string()).collect() };

        let basic = parse_smap(&args(&[r"C:\mods\a.dll"]), &aliases)
            .expect("basic smap")
            .expect("not help");
        assert_eq!(basic.path, r"C:\mods\a.dll");
        assert_eq!(basic.opts.preferred_base, None);
        assert!(!basic.opts.strict_base);

        let with_base_and_strict = parse_smap(
            &args(&["--strict-base", "--base", "hint_va", r"C:\mods\b.dll"]),
            &aliases,
        )
        .expect("smap with base alias and strict")
        .expect("not help");
        assert_eq!(with_base_and_strict.path, r"C:\mods\b.dll");
        assert_eq!(
            with_base_and_strict.opts.preferred_base,
            Some(0x0000_0200_4000_0000)
        );
        assert!(with_base_and_strict.opts.strict_base);

        let inline_base = parse_smap(&args(&[r"C:\mods\c.dll", "--base=0x180000000"]), &aliases)
            .expect("inline --base")
            .expect("not help");
        assert_eq!(inline_base.opts.preferred_base, Some(0x0000_0001_8000_0000));
        assert!(!inline_base.opts.strict_base);

        let os_chosen = parse_smap(&args(&[r"C:\mods\d.dll", "--base", "0"]), &aliases)
            .expect("--base 0 allowed without --strict-base")
            .expect("not help");
        assert_eq!(os_chosen.opts.preferred_base, Some(0));
        assert!(!os_chosen.opts.strict_base);

        let strict_pe_base = parse_smap(&args(&[r"C:\mods\e.dll", "--strict-base"]), &aliases)
            .expect("--strict-base alone uses PE preferred base")
            .expect("not help");
        assert_eq!(strict_pe_base.opts.preferred_base, None);
        assert!(strict_pe_base.opts.strict_base);
        assert!(strict_pe_base.opts.run_entry);

        let no_entry_and_invoke = parse_smap(
            &args(&[
                r"C:\mods\f.dll",
                "--no-entry",
                "--timeout",
                "1250",
                "--hijack=777",
            ]),
            &aliases,
        )
        .expect("--no-entry, --timeout, --hijack")
        .expect("not help");
        assert!(!no_entry_and_invoke.opts.run_entry);
        assert_eq!(no_entry_and_invoke.opts.timeout_ms, 1250);
        assert_eq!(
            no_entry_and_invoke.opts.invoke_mode,
            InvokeMode::ThreadHijack { tid: 777 }
        );

        let dash_name = parse_smap(&args(&["--", "-weird.dll"]), &aliases)
            .expect("-- escapes leading dash")
            .expect("not help");
        assert_eq!(dash_name.path, "-weird.dll");
        assert!(dash_name.opts.run_entry);

        assert_eq!(parse_smap(&args(&["-h"]), &aliases), Ok(None));
        assert_eq!(parse_smap(&args(&[r"C:\a.dll", "--help"]), &aliases), Ok(None));

        for bad in [
            &[][..],
            &[""][..],
            &[r"C:\a.dll", r"C:\b.dll"][..],
            &[r"C:\a.dll", "--base"][..],
            &[r"C:\a.dll", "--base", "not_a_va"][..],
            &[r"C:\a.dll", "--base", "0x1000", "--base=0x2000"][..],
            &[r"C:\a.dll", "--strict-base=true"][..],
            &[r"C:\a.dll", "--no-entry=1"][..],
            &[r"C:\a.dll", "--base", "0", "--strict-base"][..],
            &[r"C:\a.dll", "--timeout"][..],
            &[r"C:\a.dll", "--timeout", "0xffffffff"][..],
            &[r"C:\a.dll", "--timeout", "100", "--timeout=200"][..],
            &[r"C:\a.dll", "--hijack"][..],
            &[r"C:\a.dll", "--hijack", "0"][..],
            &[r"C:\a.dll", "--hijack", "7", "--hijack=8"][..],
            &[r"C:\a.dll", "--unknown"][..],
            &[r"C:\a.dll", "-x"][..],
        ] {
            assert!(
                parse_smap(&args(bad), &aliases).is_err(),
                "expected parse_smap error for {bad:?}"
            );
        }

        // 3. Direct `parse_sunmap` unit checks (base, name, path, flags, `--`, help, errors).
        assert_eq!(
            parse_sunmap(&args(&["0x0000020010000000"])),
            Ok(Some(ParsedSunmap {
                target: SessionUnmapTarget::Base(0x0000_0200_1000_0000),
                opts: UnmapImageOptions::default(),
            }))
        );
        assert_eq!(
            parse_sunmap(&args(&["65536"])),
            Ok(Some(ParsedSunmap {
                target: SessionUnmapTarget::Base(65536),
                opts: UnmapImageOptions::default(),
            }))
        );
        assert_eq!(
            parse_sunmap(&args(&["plugin.dll", "--no-detach"])),
            Ok(Some(ParsedSunmap {
                target: SessionUnmapTarget::Name("plugin.dll".to_string()),
                opts: UnmapImageOptions::no_detach(),
            }))
        );
        assert_eq!(
            parse_sunmap(&args(&[
                r"C:\mods\plugin.dll",
                "--timeout=333",
                "--hijack",
                "42"
            ])),
            Ok(Some(ParsedSunmap {
                target: SessionUnmapTarget::Name(r"C:\mods\plugin.dll".to_string()),
                opts: UnmapImageOptions {
                    run_detach: true,
                    invoke_mode: InvokeMode::ThreadHijack { tid: 42 },
                    timeout_ms: 333,
                },
            }))
        );
        assert_eq!(
            parse_sunmap(&args(&["--", "-weird.dll"])),
            Ok(Some(ParsedSunmap {
                target: SessionUnmapTarget::Name("-weird.dll".to_string()),
                opts: UnmapImageOptions::default(),
            }))
        );
        assert_eq!(parse_sunmap(&args(&["-h"])), Ok(None));
        assert_eq!(parse_sunmap(&args(&["--help"])), Ok(None));

        for bad in [
            &[][..],
            &[""][..],
            &["a.dll", "extra"][..],
            &["a.dll", "--no-detach=true"][..],
            &["a.dll", "--timeout"][..],
            &["a.dll", "--timeout", "0xffffffff"][..],
            &["a.dll", "--timeout", "10", "--timeout=20"][..],
            &["a.dll", "--hijack"][..],
            &["a.dll", "--hijack", "0"][..],
            &["a.dll", "--hijack", "1", "--hijack=2"][..],
            &["--bad", "a.dll"][..],
            &["-x", "a.dll"][..],
        ] {
            assert!(
                parse_sunmap(&args(bad)).is_err(),
                "expected parse_sunmap error for {bad:?}"
            );
        }

        // 4. Help output via `process_with`, grouped forms, non-colliding aliases (`sm` stays `smod`).
        let mut backend = MockBackend::new();
        for help_cmd in [
            "smap -h",
            "smap --help",
            "smp -h",
            "session map -h",
            "sunmap -h",
            "sunmap --help",
            "sum -h",
            "session unmap -h",
            "session mapped -h",
            "session maps -h",
        ] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, help_cmd), 0, "help_cmd={help_cmd}");
            assert!(
                backend.stdout_str().contains("Usage:"),
                "help_cmd={help_cmd} stdout={:?}",
                backend.stdout_str()
            );
        }

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "session -h"), 0);
        let sess_help = backend.take_stdout();
        assert!(sess_help.contains("smap"), "session help missing smap: {sess_help}");
        assert!(sess_help.contains("sunmap"), "session help missing sunmap: {sess_help}");
        assert!(sess_help.contains("map|unmap"), "session usage missing map|unmap: {sess_help}");
        assert!(sess_help.contains("mapped"), "session help missing mapped: {sess_help}");

        // Confirm `sm` still belongs exclusively to `smod` (no alias collision with `smap`).
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sm -h"), 0);
        assert!(
            backend.stdout_str().contains("Usage: smod"),
            "sm must still resolve to smod, got: {:?}",
            backend.stdout_str()
        );

        // 5. Parse errors via `process_with` never invoke backend session/file methods.
        for bad in [
            "smap",
            r#"smap """#,
            "smap a.dll extra",
            "smap a.dll --base",
            "smap a.dll --base nope",
            "smap a.dll --base 0x1000 --base 0x2000",
            "smap a.dll --strict-base=1",
            "smap a.dll --base 0 --strict-base",
            "smap a.dll --bogus",
            "session map",
            "session map a.dll --bad",
            "smp",
            "sunmap",
            r#"sunmap """#,
            "sunmap a.dll extra",
            "sunmap --bogus",
            "session unmap",
            "sum a.dll extra",
            "session mapped extra",
            "session maps extra",
            "slist mapped extra",
        ] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, bad), 1, "expected parse error: {bad}");
            assert!(
                !backend.stdout.is_empty(),
                "expected error message for: {bad}"
            );
            assert_eq!(
                backend.events,
                vec![Event::ParseModules],
                "parse error must not touch backend for: {bad}"
            );
        }
    }

    #[test]
    fn session_map_unmap_dispatch_outputs_list_status_teardown_and_errors() {
        let mut backend = MockBackend::new();
        backend.mock_fs = Some(HashMap::from([
            (PathBuf::from(r"C:\mods\plugin.dll"), vec![0x4Du8; 0x1200]),
            (PathBuf::from(r"C:\mods\pinned.dll"), vec![0x4Du8; 0x1000]),
            (PathBuf::from(r"C:\mods\noentry.dll"), vec![0x4Du8; 0x0A00]),
            (PathBuf::from(r"C:\mods\empty.dll"), Vec::new()),
        ]));

        // 1. Closed-session error messages (zero file reads performed).
        for cmd in [
            r"smap C:\mods\plugin.dll",
            "sunmap plugin.dll",
            "slist mapped",
            "slist maps",
            "session mapped",
        ] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, cmd), 1, "closed cmd={cmd}");
            assert!(
                backend.stdout_str().contains("no active target session"),
                "closed cmd={cmd} stdout={:?}",
                backend.stdout_str()
            );
            assert!(
                !backend.events.iter().any(|e| matches!(e, Event::ReadFile(_))),
                "closed cmd={cmd} must not read local files"
            );
        }

        // 2. Open session and verify empty mapped state in `slist mapped` and `sstatus`.
        assert_eq!(process_with(&mut backend, "sopen 4242"), 0);
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "slist mapped"), 0);
        assert_eq!(backend.stdout_str(), "mapped images: none\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sstatus"), 0);
        assert!(
            backend
                .stdout_str()
                .contains("counts: modules=2 regions=0 mapped_modules=0 loaded_modules=0 thread_guard=none"),
            "sstatus={:?}",
            backend.stdout_str()
        );

        // 3. File read / empty-file error paths for `smap`.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, r"smap C:\mods\missing.dll"), 1);
        assert!(
            backend.stdout_str().starts_with("smap:") && backend.stdout_str().contains("not found"),
            "missing file stdout={:?}",
            backend.stdout_str()
        );

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, r"smap C:\mods\empty.dll"), 1);
        assert_eq!(
            backend.stdout_str(),
            "smap: input file 'C:\\mods\\empty.dll' is empty\n"
        );

        // 4. Default `smap` success output with `initialized=true` and `entry_result=0x1`.
        backend.mock_map_entry_rva = 0x1000;
        backend.mock_map_entry_result = 1;
        backend.mock_map_relocs = 4;
        backend.mock_map_imports = 7;
        backend.mock_map_tls_callbacks = vec![0x0000_0200_1000_1020, 0x0000_0200_1000_1040];
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, r"smap C:\mods\plugin.dll"), 0);
        assert_eq!(
            backend.stdout_str(),
            "mapped image: 'plugin.dll' base=0x0000020010000000 size=0x2000 entry=0x0000020010001000 relocs=4 imports=7 tls_callbacks=2 initialized=true entry_result=0x1 path='C:\\mods\\plugin.dll'\n"
        );
        assert!(
            backend
                .events
                .contains(&Event::ReadFile(PathBuf::from(r"C:\mods\plugin.dll")))
        );
        assert!(backend.events.contains(&Event::SessionMapImage {
            path: r"C:\mods\plugin.dll".to_string(),
            byte_len: 0x1200,
            opts: MapImageOptions::default(),
        }));

        // 5. Grouped `session map` with `--base`, `--strict-base`, and `--no-entry` -> `initialized=false`,
        //    plus `smp` with `/NOENTRY` (zero TLS) -> `initialized=false`.
        backend.mock_map_relocs = 0;
        backend.mock_map_imports = 1;
        backend.mock_map_tls_callbacks.clear();
        backend.clear_trace();
        assert_eq!(
            process_with(
                &mut backend,
                r"session map C:\mods\pinned.dll --base 0x0000020050000000 --strict-base --no-entry"
            ),
            0
        );
        assert_eq!(
            backend.stdout_str(),
            "mapped image: 'pinned.dll' base=0x0000020050000000 size=0x1000 entry=0x0000020050001000 relocs=0 imports=1 tls_callbacks=0 initialized=false path='C:\\mods\\pinned.dll'\n"
        );
        assert!(backend.events.contains(&Event::SessionMapImage {
            path: r"C:\mods\pinned.dll".to_string(),
            byte_len: 0x1000,
            opts: MapImageOptions {
                preferred_base: Some(0x0000_0200_5000_0000),
                strict_base: true,
                run_entry: false,
                ..MapImageOptions::default()
            },
        }));

        backend.mock_map_entry_rva = 0;
        backend.mock_map_imports = 0;
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, r"smp C:\mods\noentry.dll"), 0);
        assert_eq!(
            backend.stdout_str(),
            "mapped image: 'noentry.dll' base=0x0000020010010000 size=0x1000 entry=0x0000000000000000 relocs=0 imports=0 tls_callbacks=0 initialized=false path='C:\\mods\\noentry.dll'\n"
        );

        // 6. `sstatus`, `slist sessions`, `slist mapped`, `slist maps`, `session mapped`, and `slist all`.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sstatus"), 0);
        assert!(
            backend
                .stdout_str()
                .contains("counts: modules=2 regions=0 mapped_modules=3 loaded_modules=0 thread_guard=none"),
            "sstatus={:?}",
            backend.stdout_str()
        );

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "slist sessions"), 0);
        assert!(
            backend
                .stdout_str()
                .contains("regions=0 mapped=3 loaded=0"),
            "slist sessions={:?}",
            backend.stdout_str()
        );

        let expected_mapped_block = concat!(
            "mapped images (3):\n",
            "  [0] 'plugin.dll' base=0x0000020010000000 size=0x2000 entry=0x0000020010001000 initialized=true path='C:\\mods\\plugin.dll'\n",
            "  [1] 'pinned.dll' base=0x0000020050000000 size=0x1000 entry=0x0000020050001000 initialized=false path='C:\\mods\\pinned.dll'\n",
            "  [2] 'noentry.dll' base=0x0000020010010000 size=0x1000 entry=0x0000000000000000 initialized=false path='C:\\mods\\noentry.dll'\n",
        );
        for list_cmd in ["slist mapped", "slist maps", "session mapped", "session maps"] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, list_cmd), 0, "cmd={list_cmd}");
            assert_eq!(backend.stdout_str(), expected_mapped_block, "cmd={list_cmd}");
        }

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "slist all"), 0);
        let all_out = backend.take_stdout();
        assert!(all_out.contains("mapped_modules=3"), "slist all={all_out}");
        assert!(all_out.contains(expected_mapped_block), "slist all={all_out}");
        assert!(all_out.contains("allocations: none\n"), "slist all={all_out}");
        assert!(all_out.contains("loaded modules: none\n"), "slist all={all_out}");

        // 7. `sunmap` by name (initialized -> `detached=true`), `session unmap` by full path
        //    (uninitialized -> `detached=false`), `sum` by exact base with `--no-detach`.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sunmap plugin.dll"), 0);
        assert_eq!(
            backend.stdout_str(),
            "unmapped image: 'plugin.dll' base=0x0000020010000000 detached=true\n"
        );
        assert!(backend.events.contains(&Event::SessionUnmapImage {
            target: SessionUnmapTarget::Name("plugin.dll".to_string()),
            opts: UnmapImageOptions::default(),
        }));

        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, r"session unmap C:\mods\pinned.dll"),
            0
        );
        assert_eq!(
            backend.stdout_str(),
            "unmapped image: 'pinned.dll' base=0x0000020050000000 detached=false\n"
        );

        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, "sum 0x0000020010010000 --no-detach"),
            0
        );
        assert_eq!(
            backend.stdout_str(),
            "unmapped image: 'noentry.dll' base=0x0000020010010000 detached=false\n"
        );
        assert!(backend.events.contains(&Event::SessionUnmapImage {
            target: SessionUnmapTarget::Base(0x0000_0200_1001_0000),
            opts: UnmapImageOptions::no_detach(),
        }));

        // Verify initialized image unmapped with `--no-detach` reports `detached=false`.
        backend.mock_map_entry_rva = 0x1000;
        backend.mock_map_entry_result = 0x42;
        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, r"smap C:\mods\plugin.dll --hijack 777 --timeout 250"),
            0
        );
        assert!(
            backend
                .stdout_str()
                .contains("initialized=true entry_result=0x42"),
            "stdout={:?}",
            backend.stdout_str()
        );
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sunmap plugin.dll --no-detach"), 0);
        assert!(
            backend.stdout_str().contains("detached=false"),
            "stdout={:?}",
            backend.stdout_str()
        );

        // 8. Backend error propagation for `smap` and `sunmap`.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sunmap nonexistent.dll"), 1);
        assert!(
            backend.stdout_str().starts_with("sunmap:")
                && backend
                    .stdout_str()
                    .contains("mapped module nonexistent.dll is not recorded in this session"),
            "sunmap not found stdout={:?}",
            backend.stdout_str()
        );

        backend.clear_trace();
        backend.session_map_err = Some("strict preferred base mismatch".to_string());
        assert_eq!(process_with(&mut backend, r"smap C:\mods\plugin.dll"), 1);
        assert_eq!(backend.stdout_str(), "smap: strict preferred base mismatch\n");
        backend.session_map_err = None;

        backend.clear_trace();
        backend.session_unmap_err = Some("VirtualFreeEx failed".to_string());
        assert_eq!(process_with(&mut backend, "sunmap 0x20010000000"), 1);
        assert_eq!(backend.stdout_str(), "sunmap: VirtualFreeEx failed\n");
        backend.session_unmap_err = None;

        // 9. `sclose` reports `mapped_modules=N` when mapped images remain resident at teardown.
        assert_eq!(process_with(&mut backend, r"smap C:\mods\plugin.dll"), 0);
        assert_eq!(process_with(&mut backend, r"smap C:\mods\pinned.dll"), 0);
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sclose"), 0);
        assert_eq!(
            backend.stdout_str(),
            "session closed: process_alive=true skipped_remote_ops=false thread_restored=false mapped_modules=2 unloaded_modules=0 freed_regions=0\n"
        );

        // 10. `lcteardown` reports `mapped_modules=N` from the underlying session teardown report.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lcattach 4242"), 0);
        backend.lifecycle_teardown_mapped.push(MappedModuleInfo {
            path: r"C:\mods\plugin.dll".to_string(),
            name: "plugin.dll".to_string(),
            size: 0x2000,
            base: 0x0000_0200_1000_0000,
            alloc_size: 0x2000,
            preferred_base: 0x0000_0001_8000_0000,
            entry_rva: 0x1000,
            entry_va: Some(0x0000_0200_1000_1000),
            tls_callbacks: Vec::new(),
            reloc_count: 0,
            import_count: 0,
            attached: false,
            entry_result: None,
        });
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "lcteardown"), 0);
        assert!(
            backend
                .stdout_str()
                .contains("mapped_modules=1 unloaded_modules=0 freed_regions=0"),
            "lcteardown={:?}",
            backend.stdout_str()
        );
    }

    #[test]
    fn session_mapped_alias_injection_and_os_module_non_override() {
        let mut backend = MockBackend::new();
        backend.session_modules = vec![
            ProcessModule {
                base: 0x0000_7FF6_1000_0000,
                size: 0x3000,
                name: "target.exe".to_string(),
                path: r"C:\Apps\target.exe".to_string(),
            },
            ProcessModule {
                base: 0x0000_7FF8_2000_0000,
                size: 0x3000,
                name: "Kernel32.dll".to_string(),
                path: r"C:\Windows\System32\Kernel32.dll".to_string(),
            },
        ];
        backend.mock_fs = Some(HashMap::from([
            (PathBuf::from(r"C:\mods\v1\plugin.dll"), vec![0x4Du8; 0x1000]),
            (PathBuf::from(r"C:\mods\v2\plugin.dll"), vec![0x4Du8; 0x1000]),
            (PathBuf::from(r"C:\custom\kernel32.dll"), vec![0x4Du8; 0x1000]),
        ]));
        backend.session_exports.insert(
            ("plugin.dll".to_string(), "PluginEntry".to_string()),
            0x0000_0200_1000_1234,
        );
        // Distinct bytes at OS Kernel32 vs mapped plugin v1, v2, and colliding custom kernel32.
        for (idx, b) in [0xAAu8, 0xBB, 0xCC, 0xDD].into_iter().enumerate() {
            backend
                .session_mem
                .insert(0x0000_7FF8_2000_0000 + idx as u64, b);
        }
        for (idx, b) in [0x4Du8, 0x5A, 0x90, 0x01].into_iter().enumerate() {
            backend
                .session_mem
                .insert(0x0000_0200_1000_0000 + idx as u64, b);
        }
        for (idx, b) in [0x4Du8, 0x5A, 0x90, 0x02].into_iter().enumerate() {
            backend
                .session_mem
                .insert(0x0000_0200_2000_0000 + idx as u64, b);
        }
        for (idx, b) in [0x11u8, 0x22, 0x33, 0x44].into_iter().enumerate() {
            backend
                .session_mem
                .insert(0x0000_0200_3000_0000 + idx as u64, b);
        }

        assert_eq!(process_with(&mut backend, "sopen 4242"), 0);

        // 1. Map `plugin.dll` -> injected alias allows `gva`, `sread`, `sexp`, and `sunmap` by name.
        assert_eq!(
            process_with(
                &mut backend,
                r"smap C:\mods\v1\plugin.dll --base 0x0000020010000000"
            ),
            0
        );

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "gva plugin.dll"), 0);
        assert_eq!(backend.stdout_str(), "alias value: 0x20010000000\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sread plugin.dll 4 --compact"), 0);
        assert_eq!(backend.stdout_str(), "hex: 4d5a9001\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sexp plugin.dll!PluginEntry"), 0);
        assert_eq!(
            backend.stdout_str(),
            "plugin.dll!PluginEntry = 0x0000020010001234\n"
        );

        // 2. Second mapping with same basename shadows alias LIFO; `sunmap plugin.dll` pops LIFO.
        assert_eq!(
            process_with(
                &mut backend,
                r"smap C:\mods\v2\plugin.dll --base 0x0000020020000000"
            ),
            0
        );
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sread plugin.dll 4 --compact"), 0);
        assert_eq!(backend.stdout_str(), "hex: 4d5a9002\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sunmap plugin.dll"), 0);
        assert_eq!(
            backend.stdout_str(),
            "unmapped image: 'plugin.dll' base=0x0000020020000000 detached=true\n"
        );
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sread plugin.dll 4 --compact"), 0);
        assert_eq!(backend.stdout_str(), "hex: 4d5a9001\n");

        // 3. Mapped module sharing an OS module name (even with different ASCII case) MUST NOT
        //    override the OS module alias, while `sunmap kernel32.dll` still unmaps the mapped copy.
        assert_eq!(
            process_with(
                &mut backend,
                r"smap C:\custom\kernel32.dll --base 0x0000020030000000"
            ),
            0
        );
        for query in ["gva kernel32.dll", "gva Kernel32.dll", "gva KERNEL32.DLL"] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, query), 0, "query={query}");
            assert_eq!(
                backend.stdout_str(),
                "alias value: 0x7FF820000000\n",
                "mapped module must not override OS module alias for {query}"
            );
        }
        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, "sread kernel32.dll 4 --compact"),
            0
        );
        assert_eq!(backend.stdout_str(), "hex: aabbccdd\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "sunmap kernel32.dll"), 0);
        assert_eq!(
            backend.stdout_str(),
            "unmapped image: 'kernel32.dll' base=0x0000020030000000 detached=true\n"
        );

        // 4. Unmapping the remaining `plugin.dll` removes its alias on subsequent commands.
        assert_eq!(process_with(&mut backend, "sunmap plugin.dll"), 0);
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "gva plugin.dll"), 1);
        assert!(backend.stdout_str().contains("invalid alias_name"));
    }

    #[test]
    fn session_mapped_end_to_end_real_session_manager_cli_flow() {
        use core::cell::RefCell;
        use std::rc::Rc;

        use pe::{
            DataDirectory, DosHeader, FileHeader, NtHeaders, OptionalHeader64, RelocBlock,
            RelocEntry, RelocType, SectionHeader,
        };
        use shared::hypercall::{HcMemStatus, MemOpResponse};
        use windows_sys::Win32::Foundation::{
            ERROR_NO_MORE_FILES, FILETIME, HANDLE, STILL_ACTIVE, WAIT_TIMEOUT,
        };
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            MODULEENTRY32W, PROCESSENTRY32W,
        };
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE_READ, PAGE_READONLY, PAGE_READWRITE,
        };
        use windows_sys::core::BOOL;

        use crate::hypercall::{MemOpError, MemOpErrorKind};
        use crate::nt::process::ProcessBackend;
        use crate::nt::remote_alloc::{RemoteAllocBackend, RemoteMemoryInfo};
        use crate::nt::thread::{AlignedContext, ThreadBackend};
        use crate::sys::process::{ProcessResolveError, ResolvedProcess};
        use crate::sys::session::{
            SessionBackend, SessionManager, THREE_ARG_ADAPTER_STUB, ThreeArgParamBlock,
            test_backend::with_mock,
        };
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;

        const TARGET_PID: u32 = 4242;
        const TARGET_CR3: u64 = 0x0000_0001_4242_0000;
        const WRITER_CR3: u64 = 0x0000_0001_1111_0000;
        const TARGET_EPROCESS: u64 = 0xFFFF_B400_1234_0000;
        const MAIN_BASE: u64 = 0x0000_7FF6_1000_0000;
        const DLL_PREF_BASE: u64 = 0x0000_0001_8000_0000;
        const DLL_MAPPED_BASE: u64 = 0x0000_0200_4000_0000;
        const PROC_HANDLE: HANDLE = core::ptr::without_provenance_mut(0x1010);
        const MOD_SNAP_HANDLE: HANDLE = core::ptr::without_provenance_mut(0x2020);

        fn put_u16(buf: &mut [u8], off: usize, v: u16) {
            buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
        }
        fn put_u32(buf: &mut [u8], off: usize, v: u32) {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        fn put_i32(buf: &mut [u8], off: usize, v: i32) {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        fn put_u64(buf: &mut [u8], off: usize, v: u64) {
            buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
        }
        fn copy_wide(dst: &mut [u16], s: &str) {
            dst.fill(0);
            for (slot, unit) in dst.iter_mut().zip(s.encode_utf16()) {
                *slot = unit;
            }
        }

        // Minimal mapped-layout main executable image for `sopen` header verification.
        fn build_main_exe() -> Vec<u8> {
            let mut img = vec![0u8; 0x2000];
            put_u16(&mut img, 0x00, DosHeader::DOS_MAGIC);
            let lfanew = 0x80usize;
            put_i32(&mut img, 0x3C, lfanew as i32);
            put_u32(&mut img, lfanew, NtHeaders::NT_SIGNATURE);
            put_u16(&mut img, lfanew + 0x04, FileHeader::MACHINE_X64);
            put_u16(&mut img, lfanew + 0x06, 1);
            put_u16(&mut img, lfanew + 0x14, 0x00F0);
            put_u16(&mut img, lfanew + 0x16, 0x0022);
            let opt = lfanew + NtHeaders::OPTIONAL_HEADER_OFFSET;
            put_u16(&mut img, opt, OptionalHeader64::HDR64_MAGIC);
            put_u32(&mut img, opt + 0x38, 0x2000);
            put_u32(&mut img, opt + 0x3C, 0x0400);
            put_u32(&mut img, opt + 0x6C, 16);
            let sec0 = opt + 0x00F0;
            img[sec0..sec0 + 8].copy_from_slice(b".text\0\0\0");
            put_u32(&mut img, sec0 + 0x08, 0x1000);
            put_u32(&mut img, sec0 + 0x0C, 0x1000);
            put_u32(&mut img, sec0 + 0x10, 0x1000);
            put_u32(&mut img, sec0 + 0x14, 0x1000);
            put_u32(&mut img, sec0 + 0x24, 0x6000_0020);
            img
        }

        // Valid disk-layout PE32+ x64 DLL with `.text` (entry + exported fn), `.rdata` (export
        // directory for `MappedFn`), `.data` (1 DIR64 pointer), and `.reloc` (1 DIR64 fixup).
        fn build_synth_disk_dll() -> Vec<u8> {
            let lfanew = 0x80usize;
            let opt_size = 0x00F0u16;
            let file_align = 0x200u32;
            let sec_align = 0x1000u32;
            let size_of_headers = 0x400u32;

            let mut text = vec![0xC3u8; 0x200];
            text[0] = 0xB8; // mov eax, 1; ret
            text[1] = 0x01;
            text[2] = 0x00;
            text[3] = 0x00;
            text[4] = 0x00;
            text[5] = 0xC3;

            let mut rdata = vec![0u8; 0x200];
            let exp_rva = 0x2000u32;
            put_u32(&mut rdata, 0x10, 1); // Base
            put_u32(&mut rdata, 0x14, 1); // NumberOfFunctions
            put_u32(&mut rdata, 0x18, 1); // NumberOfNames
            put_u32(&mut rdata, 0x1C, exp_rva + 0x40); // AddressOfFunctions
            put_u32(&mut rdata, 0x20, exp_rva + 0x44); // AddressOfNames
            put_u32(&mut rdata, 0x24, exp_rva + 0x48); // AddressOfNameOrdinals
            put_u32(&mut rdata, 0x40, 0x1010); // MappedFn RVA
            put_u32(&mut rdata, 0x44, exp_rva + 0x50); // "MappedFn"
            put_u16(&mut rdata, 0x48, 0);
            rdata[0x50..0x59].copy_from_slice(b"MappedFn\0");

            let mut data = vec![0u8; 0x200];
            put_u64(&mut data, 0x00, DLL_PREF_BASE + 0x1010);

            let mut reloc = vec![0u8; 0x200];
            let block_size = (RelocBlock::SIZE + 4) as u32;
            put_u32(&mut reloc, 0x00, 0x3000); // .data page RVA
            put_u32(&mut reloc, 0x04, block_size);
            put_u16(&mut reloc, 0x08, RelocEntry::new(RelocType::Dir64, 0x00).raw());
            put_u16(&mut reloc, 0x0A, RelocEntry::new(RelocType::Absolute, 0).raw());

            let sections: [([u8; 8], u32, u32, u32, &[u8]); 4] = [
                (*b".text\0\0\0", 0x1000, 0x100, 0x6000_0020, &text),
                (*b".rdata\0\0", 0x2000, 0x200, 0x4000_0040, &rdata),
                (*b".data\0\0\0", 0x3000, 0x100, 0xC000_0040, &data),
                (*b".reloc\0\0", 0x4000, block_size, 0x4200_0040, &reloc),
            ];

            let mut buf = vec![0u8; size_of_headers as usize + sections.len() * 0x200];
            put_u16(&mut buf, 0x00, DosHeader::DOS_MAGIC);
            put_i32(&mut buf, 0x3C, lfanew as i32);
            put_u32(&mut buf, lfanew, NtHeaders::NT_SIGNATURE);
            put_u16(&mut buf, lfanew + 0x04, FileHeader::MACHINE_X64);
            put_u16(&mut buf, lfanew + 0x06, sections.len() as u16);
            put_u16(&mut buf, lfanew + 0x14, opt_size);
            put_u16(
                &mut buf,
                lfanew + 0x16,
                FileHeader::CHAR_EXECUTABLE_IMAGE | FileHeader::CHAR_DLL,
            );

            let opt = lfanew + NtHeaders::OPTIONAL_HEADER_OFFSET;
            put_u16(&mut buf, opt, OptionalHeader64::HDR64_MAGIC);
            put_u32(&mut buf, opt + 0x10, 0x1000); // AddressOfEntryPoint
            put_u32(&mut buf, opt + 0x14, 0x1000);
            put_u64(&mut buf, opt + 0x18, DLL_PREF_BASE);
            put_u32(&mut buf, opt + 0x20, sec_align);
            put_u32(&mut buf, opt + 0x24, file_align);
            put_u32(&mut buf, opt + 0x38, 0x5000); // SizeOfImage
            put_u32(&mut buf, opt + 0x3C, size_of_headers);
            put_u16(&mut buf, opt + 0x44, 3);
            put_u16(&mut buf, opt + 0x46, 0x0160);
            put_u32(&mut buf, opt + 0x6C, DataDirectory::COUNT as u32);

            // Export dir + BaseReloc dir
            let dirs_off = opt + OptionalHeader64::FIXED_SIZE;
            put_u32(&mut buf, dirs_off + DataDirectory::EXPORT_INDEX * 8, exp_rva);
            put_u32(&mut buf, dirs_off + DataDirectory::EXPORT_INDEX * 8 + 4, 0x200);
            put_u32(&mut buf, dirs_off + DataDirectory::BASERELOC_INDEX * 8, 0x4000);
            put_u32(
                &mut buf,
                dirs_off + DataDirectory::BASERELOC_INDEX * 8 + 4,
                block_size,
            );

            let sec_table = opt + usize::from(opt_size);
            for (idx, &(name, va, vsize, chars, raw)) in sections.iter().enumerate() {
                let raw_ptr = size_of_headers + (idx as u32) * 0x200;
                let sh = sec_table + idx * SectionHeader::SIZE;
                buf[sh..sh + 8].copy_from_slice(&name);
                put_u32(&mut buf, sh + 0x08, vsize);
                put_u32(&mut buf, sh + 0x0C, va);
                put_u32(&mut buf, sh + 0x10, 0x200);
                put_u32(&mut buf, sh + 0x14, raw_ptr);
                put_u32(&mut buf, sh + 0x24, chars);
                buf[raw_ptr as usize..raw_ptr as usize + raw.len()].copy_from_slice(raw);
            }
            buf
        }

        struct HostState {
            last_error: u32,
            pages: BTreeMap<u64, [u8; 0x1000]>,
            regions: BTreeMap<u64, (usize, u32)>,
            page_prots: BTreeMap<u64, u32>,
            next_alloc: u64,
            freed_bases: Vec<u64>,
            remote_thread_calls: usize,
            three_arg_calls: Vec<(u64, u64, u64, u64)>,
            mod_enum_idx: usize,
        }

        struct RealMapBackend(Rc<RefCell<HostState>>);

        impl ProcessBackend for RealMapBackend {
            fn open_process(&self, _access: u32, _inherit: bool, pid: u32) -> HANDLE {
                if pid == TARGET_PID {
                    PROC_HANDLE
                } else {
                    self.0.borrow_mut().last_error = 87;
                    core::ptr::null_mut()
                }
            }
            unsafe fn close_handle(&self, _handle: HANDLE) -> BOOL {
                1
            }
            unsafe fn get_exit_code_process(&self, _handle: HANDLE, exit_code: &mut u32) -> BOOL {
                *exit_code = STILL_ACTIVE as u32;
                1
            }
            unsafe fn wait_for_single_object(&self, _handle: HANDLE, _timeout_ms: u32) -> u32 {
                WAIT_TIMEOUT
            }
            unsafe fn get_process_times(
                &self,
                _handle: HANDLE,
                creation: &mut FILETIME,
                _exit: &mut FILETIME,
                _kernel: &mut FILETIME,
                _user: &mut FILETIME,
            ) -> BOOL {
                creation.dwLowDateTime = 0x0000_0001;
                creation.dwHighDateTime = 0x01DB_0000;
                1
            }
            unsafe fn is_wow64_process(&self, _handle: HANDLE, is_wow64: &mut BOOL) -> BOOL {
                *is_wow64 = 0;
                1
            }
            fn get_current_process_id(&self) -> u32 {
                1000
            }
            fn create_toolhelp32_snapshot(&self, _flags: u32, _pid: u32) -> HANDLE {
                self.0.borrow_mut().mod_enum_idx = 0;
                MOD_SNAP_HANDLE
            }
            unsafe fn process32_first_w(
                &self,
                _snap: HANDLE,
                _entry: &mut PROCESSENTRY32W,
            ) -> BOOL {
                self.0.borrow_mut().last_error = ERROR_NO_MORE_FILES;
                0
            }
            unsafe fn process32_next_w(
                &self,
                _snap: HANDLE,
                _entry: &mut PROCESSENTRY32W,
            ) -> BOOL {
                self.0.borrow_mut().last_error = ERROR_NO_MORE_FILES;
                0
            }
            unsafe fn module32_first_w(&self, snap: HANDLE, entry: &mut MODULEENTRY32W) -> BOOL {
                self.0.borrow_mut().mod_enum_idx = 0;
                // SAFETY: Delegates to `module32_next_w` in the same test backend.
                unsafe { self.module32_next_w(snap, entry) }
            }
            unsafe fn module32_next_w(&self, _snap: HANDLE, entry: &mut MODULEENTRY32W) -> BOOL {
                let mut st = self.0.borrow_mut();
                if st.mod_enum_idx > 0 {
                    st.last_error = ERROR_NO_MORE_FILES;
                    return 0;
                }
                st.mod_enum_idx = 1;
                entry.modBaseAddr = core::ptr::without_provenance_mut(MAIN_BASE as usize);
                entry.modBaseSize = 0x2000;
                copy_wide(&mut entry.szModule, "TargetApp.exe");
                copy_wide(&mut entry.szExePath, r"C:\Apps\TargetApp.exe");
                1
            }
            fn get_last_error(&self) -> u32 {
                self.0.borrow().last_error
            }
        }

        impl RemoteAllocBackend for RealMapBackend {
            unsafe fn virtual_alloc_ex(
                &self,
                _process: HANDLE,
                address: u64,
                size: usize,
                _alloc_type: u32,
                protect: u32,
            ) -> Result<u64, u32> {
                let mut st = self.0.borrow_mut();
                let alloc_len = size.max(0x1000).next_multiple_of(0x1000);
                let base = if address != 0 {
                    address
                } else {
                    let b = st.next_alloc;
                    st.next_alloc += (alloc_len as u64).next_multiple_of(0x10000);
                    b
                };
                st.regions.insert(base, (alloc_len, protect));
                for off in (0..alloc_len).step_by(0x1000) {
                    let page = base + off as u64;
                    st.page_prots.insert(page, protect);
                    st.pages.entry(page).or_insert([0u8; 0x1000]);
                }
                Ok(base)
            }
            unsafe fn virtual_protect_ex(
                &self,
                _process: HANDLE,
                address: u64,
                size: usize,
                new_protect: u32,
            ) -> Result<u32, u32> {
                let mut st = self.0.borrow_mut();
                let start_page = address & !0xFFF;
                let end = address.saturating_add(size as u64);
                let old = st
                    .page_prots
                    .get(&start_page)
                    .copied()
                    .unwrap_or(PAGE_READWRITE);
                let mut cur = start_page;
                while cur < end {
                    st.page_prots.insert(cur, new_protect);
                    cur += 0x1000;
                }
                Ok(old)
            }
            unsafe fn virtual_free_ex(
                &self,
                _process: HANDLE,
                address: u64,
                _size: usize,
                _free_type: u32,
            ) -> Result<(), u32> {
                let mut st = self.0.borrow_mut();
                if let Some((len, _)) = st.regions.remove(&address) {
                    for off in (0..len).step_by(0x1000) {
                        let page = address + off as u64;
                        st.pages.remove(&page);
                        st.page_prots.remove(&page);
                    }
                    st.freed_bases.push(address);
                    Ok(())
                } else {
                    Err(87)
                }
            }
            unsafe fn virtual_query_ex(
                &self,
                _process: HANDLE,
                address: u64,
            ) -> Result<RemoteMemoryInfo, u32> {
                let st = self.0.borrow();
                for (&base, &(len, prot)) in &st.regions {
                    if address >= base && address < base + len as u64 {
                        return Ok(RemoteMemoryInfo {
                            base_address: address & !0xFFF,
                            allocation_base: base,
                            allocation_protect: prot,
                            region_size: len,
                            state: MEM_COMMIT,
                            protect: st
                                .page_prots
                                .get(&(address & !0xFFF))
                                .copied()
                                .unwrap_or(prot),
                            mem_type: MEM_PRIVATE,
                        });
                    }
                }
                Err(87)
            }
            unsafe fn read_process_memory(
                &self,
                _process: HANDLE,
                address: u64,
                out: &mut [u8],
            ) -> Result<usize, u32> {
                let st = self.0.borrow();
                for (i, slot) in out.iter_mut().enumerate() {
                    let va = address + i as u64;
                    let page = va & !0xFFF;
                    let off = (va as usize) & 0xFFF;
                    let Some(buf) = st.pages.get(&page) else {
                        return Err(299);
                    };
                    *slot = buf[off];
                }
                Ok(out.len())
            }
            unsafe fn write_process_memory(
                &self,
                _process: HANDLE,
                address: u64,
                data: &[u8],
            ) -> Result<usize, u32> {
                let mut st = self.0.borrow_mut();
                for (i, &b) in data.iter().enumerate() {
                    let va = address + i as u64;
                    let page = va & !0xFFF;
                    let off = (va as usize) & 0xFFF;
                    let Some(buf) = st.pages.get_mut(&page) else {
                        return Err(299);
                    };
                    buf[off] = b;
                }
                Ok(data.len())
            }
        }

        impl ThreadBackend for RealMapBackend {
            fn open_thread(&self, _access: u32, _inherit: bool, _tid: u32) -> Result<HANDLE, u32> {
                self.0.borrow_mut().remote_thread_calls += 1;
                Err(5)
            }
            unsafe fn close_handle(&self, _handle: HANDLE) -> BOOL {
                1
            }
            unsafe fn suspend_thread(&self, _handle: HANDLE) -> Result<u32, u32> {
                Err(5)
            }
            unsafe fn resume_thread(&self, _handle: HANDLE) -> Result<u32, u32> {
                Err(5)
            }
            unsafe fn get_thread_context(
                &self,
                _handle: HANDLE,
                _ctx: &mut AlignedContext,
            ) -> Result<(), u32> {
                Err(5)
            }
            unsafe fn set_thread_context(
                &self,
                _handle: HANDLE,
                _ctx: &AlignedContext,
            ) -> Result<(), u32> {
                Err(5)
            }
            unsafe fn create_remote_thread(
                &self,
                _process: HANDLE,
                _stack_size: usize,
                start: u64,
                param: u64,
                _flags: u32,
            ) -> Result<(HANDLE, u32), u32> {
                let mut st = self.0.borrow_mut();
                st.remote_thread_calls += 1;
                let stub_page = start & !0xFFF;
                let stub_ok = st
                    .pages
                    .get(&stub_page)
                    .is_some_and(|p| &p[..THREE_ARG_ADAPTER_STUB.len()] == &THREE_ARG_ADAPTER_STUB);
                assert!(stub_ok, "expected THREE_ARG_ADAPTER_STUB at 0x{start:x}");
                let param_page = param & !0xFFF;
                let raw = st
                    .pages
                    .get(&param_page)
                    .expect("param page mapped")[..ThreeArgParamBlock::SIZE]
                    .try_into()
                    .expect("ThreeArgParamBlock size");
                let mut block = ThreeArgParamBlock::from_le_bytes(&raw);
                st.three_arg_calls
                    .push((block.target_va, block.arg1, block.arg2, block.arg3));
                block.completed = 1;
                block.result = 1;
                let page_buf = st.pages.get_mut(&param_page).expect("param page mapped");
                page_buf[..ThreeArgParamBlock::SIZE].copy_from_slice(&block.to_le_bytes());
                Ok((core::ptr::without_provenance_mut(0x5050), 9001))
            }
            unsafe fn wait_for_single_object(
                &self,
                _handle: HANDLE,
                _timeout_ms: u32,
            ) -> Result<u32, u32> {
                Ok(WAIT_OBJECT_0)
            }
            unsafe fn get_exit_code_thread(&self, _handle: HANDLE) -> Result<u32, u32> {
                Ok(1)
            }
        }

        impl SessionBackend for RealMapBackend {
            unsafe fn resolve_process_cr3(
                &self,
                _kernel: &KernelState,
                pid: u32,
            ) -> Result<ResolvedProcess, ProcessResolveError> {
                if pid == TARGET_PID {
                    Ok(ResolvedProcess {
                        pid,
                        eprocess: TARGET_EPROCESS,
                        cr3: TARGET_CR3,
                        raw_directory_table_base: TARGET_CR3,
                    })
                } else {
                    Err(ProcessResolveError::ProcessNotFound { pid, visited: 0 })
                }
            }
            unsafe fn translate_va(&self, cr3: u64, va: u64) -> u64 {
                if cr3 == TARGET_CR3 {
                    let page = va & !0xFFF;
                    if self.0.borrow().pages.contains_key(&page) {
                        0x0000_0003_0000_0000 | (va & 0x0FFF_FFFF)
                    } else {
                        0
                    }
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
                assert_eq!(target_cr3, TARGET_CR3);
                let st = self.0.borrow();
                for (i, slot) in out.iter_mut().enumerate() {
                    let va = target_addr + i as u64;
                    let page = va & !0xFFF;
                    let off = (va as usize) & 0xFFF;
                    let Some(buf) = st.pages.get(&page) else {
                        return Err(MemOpError {
                            kind: MemOpErrorKind::HypervisorStatus(
                                HcMemStatus::TargetTranslationFailed,
                            ),
                            status: Some(HcMemStatus::TargetTranslationFailed),
                            raw_response: MemOpResponse(0),
                            bytes_transferred: i,
                        });
                    };
                    *slot = buf[off];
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
                assert_eq!(target_cr3, TARGET_CR3);
                let mut st = self.0.borrow_mut();
                for (i, &b) in data.iter().enumerate() {
                    let va = target_addr + i as u64;
                    let page = va & !0xFFF;
                    let off = (va as usize) & 0xFFF;
                    let Some(buf) = st.pages.get_mut(&page) else {
                        return Err(MemOpError {
                            kind: MemOpErrorKind::HypervisorStatus(
                                HcMemStatus::TargetTranslationFailed,
                            ),
                            status: Some(HcMemStatus::TargetTranslationFailed),
                            raw_response: MemOpResponse(0),
                            bytes_transferred: i,
                        });
                    };
                    buf[off] = b;
                }
                Ok(())
            }
            fn sleep_ms(&self, _ms: u32) {}
        }

        struct RealSessionMapCli {
            kernel: KernelState,
            sessions: SessionManager,
            files: HashMap<PathBuf, Vec<u8>>,
            stdout: Vec<u8>,
        }

        impl RealSessionMapCli {
            fn take_stdout(&mut self) -> String {
                String::from_utf8(core::mem::take(&mut self.stdout)).expect("UTF-8 stdout")
            }
        }

        impl CommandBackend for RealSessionMapCli {
            fn curr_cr3(&mut self) -> u64 {
                WRITER_CR3
            }
            fn translate_va(&mut self, _cr3: u64, _va: u64) -> u64 {
                0
            }
            fn phys_copy(&mut self, _src: u64, _dst: u64, _size: u64) -> bool {
                false
            }
            fn virt_copy(&mut self, _sc: u64, _sv: u64, _dc: u64, _dv: u64, _sz: u64) -> bool {
                false
            }
            fn hide_page(&mut self, _gpa: u64) -> bool {
                false
            }
            fn rem_heap_size(&mut self) -> usize {
                0
            }
            fn flush_logs(&mut self, _out: &mut [LogEntry]) -> usize {
                0
            }
            fn parse_modules(&mut self) {}
            fn kernel_state(&self) -> &KernelState {
                &self.kernel
            }
            fn ensure_hooks_init(&mut self) -> bool {
                false
            }
            fn hook_install(&mut self, _va: usize, _pre: &[u8], _post: &[u8], _mon: bool) -> bool {
                false
            }
            fn hook_remove(&mut self, _va: usize) -> bool {
                false
            }
            fn dump_to_disk(&mut self, _path: &Path, _va: u64) -> bool {
                false
            }
            fn script_compile(&mut self, _src: &str, _aliases: &super::alias::AliasMap) -> Vec<u8> {
                Vec::new()
            }
            fn script_compile_file(
                &mut self,
                _path: &Path,
                _aliases: &super::alias::AliasMap,
            ) -> Vec<u8> {
                Vec::new()
            }
            fn resolve_process_name(&mut self, _name: &str) -> Result<u32, String> {
                Err("not used".to_string())
            }
            fn session_open(&mut self, pid: u32) -> Result<SessionStatus, String> {
                self.sessions.open(&self.kernel, pid).map_err(|e| e.to_string())
            }
            fn session_close(&mut self) -> TeardownReport {
                self.sessions.close()
            }
            fn session_status(&self) -> Option<SessionStatus> {
                self.sessions.status()
            }
            fn session_modules(&self) -> Result<Vec<ProcessModule>, String> {
                self.sessions
                    .modules()
                    .map(|m| m.to_vec())
                    .map_err(|e| e.to_string())
            }
            fn session_refresh_modules(&mut self) -> Result<Vec<ProcessModule>, String> {
                self.sessions
                    .refresh_modules()
                    .map(|m| m.to_vec())
                    .map_err(|e| e.to_string())
            }
            fn session_resolve_module(&self, name: &str) -> Result<ProcessModule, String> {
                self.sessions
                    .resolve_module(name)
                    .cloned()
                    .map_err(|e| e.to_string())
            }
            fn session_resolve_export(&self, module: &str, symbol: &str) -> Result<u64, String> {
                self.sessions
                    .resolve_export(module, symbol)
                    .map_err(|e| e.to_string())
            }
            fn session_read_memory(&self, addr: u64, out: &mut [u8]) -> Result<(), String> {
                self.sessions.read_memory(addr, out).map_err(|e| e.to_string())
            }
            fn session_write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), String> {
                self.sessions
                    .write_memory(addr, data)
                    .map_err(|e| e.to_string())
            }
            fn session_alloc_region(
                &mut self,
                preferred_base: u64,
                size: usize,
                protect: u32,
            ) -> Result<u64, String> {
                self.sessions
                    .alloc_region_at(preferred_base, size, protect)
                    .map_err(|e| e.to_string())
            }
            fn session_protect_region(
                &mut self,
                base: u64,
                offset: usize,
                len: Option<usize>,
                new_protect: u32,
            ) -> Result<u32, String> {
                self.sessions
                    .protect_region(base, offset, len, new_protect)
                    .map_err(|e| e.to_string())
            }
            fn session_free_region(&mut self, base: u64) -> Result<(), String> {
                self.sessions.free_region(base).map_err(|e| e.to_string())
            }
            fn session_regions(&self) -> Result<Vec<RegionSnapshot>, String> {
                self.sessions.regions().map_err(|e| e.to_string())
            }
            fn session_load_module(
                &mut self,
                path: &str,
                mode: InvokeMode,
                timeout_ms: u32,
            ) -> Result<LoadedModuleRecord, String> {
                self.sessions
                    .load_module_with(path, mode, timeout_ms)
                    .map_err(|e| e.to_string())
            }
            fn session_unload_module(
                &mut self,
                name: &str,
                mode: InvokeMode,
                timeout_ms: u32,
            ) -> Result<LoadedModuleRecord, String> {
                self.sessions
                    .unload_module_with(name, mode, timeout_ms)
                    .map_err(|e| e.to_string())
            }
            fn session_loaded_modules(&self) -> Result<Vec<LoadedModuleRecord>, String> {
                self.sessions
                    .loaded_modules()
                    .map(|m| m.to_vec())
                    .map_err(|e| e.to_string())
            }
            fn session_map_image(
                &mut self,
                path: &str,
                pe_bytes: &[u8],
                opts: MapImageOptions,
            ) -> Result<MappedModuleInfo, String> {
                self.sessions
                    .map_image(path, pe_bytes, opts)
                    .map_err(|e| e.to_string())
            }
            fn session_unmap_image(
                &mut self,
                target: UnmapTarget<'_>,
                opts: UnmapImageOptions,
            ) -> Result<MappedModuleInfo, String> {
                self.sessions
                    .unmap_image_with(target, opts)
                    .map_err(|e| e.to_string())
            }
            fn session_mapped_modules(&self) -> Result<Vec<MappedModuleInfo>, String> {
                self.sessions.mapped_modules().map_err(|e| e.to_string())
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
                LifecycleSnapshot {
                    phase: LifecyclePhase::Idle,
                    launched_by_controller: false,
                    pid: None,
                    primary_tid: None,
                    creation_time: None,
                    session: None,
                    tainted: false,
                    taint_reason: None,
                    exit_code: None,
                    ready_events: Vec::new(),
                    stop_events: Vec::new(),
                }
            }
            fn lifecycle_poll_events(&mut self) -> Vec<LifecycleEvent> {
                Vec::new()
            }
            fn lifecycle_teardown(&mut self) -> LifecycleTeardownReport {
                LifecycleTeardownReport::default()
            }
            fn lifecycle_cancel(&mut self) -> Result<(), LifecycleCommandError> {
                Err(LifecycleCommandError::no_active_lifecycle())
            }
            fn read_file_bytes(&mut self, path: &Path) -> Result<Vec<u8>, String> {
                self.files
                    .get(path)
                    .cloned()
                    .ok_or_else(|| format!("file not found: '{}'", path.display()))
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

        let mut pages = BTreeMap::new();
        for (i, chunk) in build_main_exe().chunks(0x1000).enumerate() {
            let mut page = [0u8; 0x1000];
            page[..chunk.len()].copy_from_slice(chunk);
            pages.insert(MAIN_BASE + (i as u64) * 0x1000, page);
        }
        let state = Rc::new(RefCell::new(HostState {
            last_error: 0,
            pages,
            regions: BTreeMap::new(),
            page_prots: BTreeMap::new(),
            next_alloc: 0x0000_0200_1000_0000,
            freed_bases: Vec::new(),
            remote_thread_calls: 0,
            three_arg_calls: Vec::new(),
            mod_enum_idx: 0,
        }));
        let dll_bytes = build_synth_disk_dll();

        with_mock(RealMapBackend(Rc::clone(&state)), || {
            let mut cli = RealSessionMapCli {
                kernel: KernelState {
                    user_cr3: WRITER_CR3,
                    kernel_cr3: WRITER_CR3,
                    modules_list: HashMap::new(),
                },
                sessions: SessionManager::new(),
                files: HashMap::from([(PathBuf::from(r"C:\mods\synth.dll"), dll_bytes)]),
                stdout: Vec::new(),
            };

            assert_eq!(process_with(&mut cli, "sopen 4242"), 0);
            let _ = cli.take_stdout();

            // 1. `--no-entry`: map PE32+ DLL with explicit relocated base & `--strict-base`
            //    (zero code execution).
            assert_eq!(
                process_with(
                    &mut cli,
                    r"smap C:\mods\synth.dll --base 0x0000020040000000 --strict-base --no-entry"
                ),
                0
            );
            assert_eq!(
                cli.take_stdout(),
                "mapped image: 'synth.dll' base=0x0000020040000000 size=0x5000 entry=0x0000020040001000 relocs=1 imports=0 tls_callbacks=0 initialized=false path='C:\\mods\\synth.dll'\n"
            );
            assert_eq!(state.borrow().remote_thread_calls, 0);
            assert_eq!(
                state.borrow().page_prots.get(&(DLL_MAPPED_BASE + 0x1000)),
                Some(&PAGE_EXECUTE_READ)
            );
            assert_eq!(
                state.borrow().page_prots.get(&(DLL_MAPPED_BASE + 0x2000)),
                Some(&PAGE_READONLY)
            );
            assert_eq!(
                state.borrow().page_prots.get(&(DLL_MAPPED_BASE + 0x3000)),
                Some(&PAGE_READWRITE)
            );

            // Injected alias enables `sread synth.dll ...`, real `sexp synth.dll!MappedFn`, `sstatus`, `slist mapped`.
            assert_eq!(process_with(&mut cli, "sread synth.dll 2 --compact"), 0);
            assert_eq!(cli.take_stdout(), "hex: 4d5a\n");

            assert_eq!(process_with(&mut cli, "sexp synth.dll!MappedFn"), 0);
            assert_eq!(
                cli.take_stdout(),
                "synth.dll!MappedFn = 0x0000020040001010\n"
            );

            assert_eq!(process_with(&mut cli, "sstatus"), 0);
            assert!(cli.take_stdout().contains("mapped_modules=1"));

            assert_eq!(process_with(&mut cli, "slist mapped"), 0);
            assert_eq!(
                cli.take_stdout(),
                concat!(
                    "mapped images (1):\n",
                    "  [0] 'synth.dll' base=0x0000020040000000 size=0x5000 entry=0x0000020040001000 initialized=false path='C:\\mods\\synth.dll'\n"
                )
            );

            // `sunmap synth.dll` skips detach (uninitialized) and frees allocation.
            assert_eq!(process_with(&mut cli, "sunmap synth.dll"), 0);
            assert_eq!(
                cli.take_stdout(),
                "unmapped image: 'synth.dll' base=0x0000020040000000 detached=false\n"
            );
            assert_eq!(state.borrow().freed_bases, vec![DLL_MAPPED_BASE]);
            assert_eq!(state.borrow().remote_thread_calls, 0);

            // 2. Default `smap` runs initializer (`DLL_PROCESS_ATTACH=1`), prints
            //    `initialized=true entry_result=0x1`, and `sunmap` runs `DLL_PROCESS_DETACH=0`.
            state.borrow_mut().freed_bases.clear();
            assert_eq!(
                process_with(
                    &mut cli,
                    r"smap C:\mods\synth.dll --base 0x0000020040000000 --strict-base"
                ),
                0
            );
            assert_eq!(
                cli.take_stdout(),
                "mapped image: 'synth.dll' base=0x0000020040000000 size=0x5000 entry=0x0000020040001000 relocs=1 imports=0 tls_callbacks=0 initialized=true entry_result=0x1 path='C:\\mods\\synth.dll'\n"
            );
            assert_eq!(
                state.borrow().three_arg_calls,
                vec![(DLL_MAPPED_BASE + 0x1000, DLL_MAPPED_BASE, 1, 0)]
            );
            assert_eq!(process_with(&mut cli, "slist mapped"), 0);
            assert_eq!(
                cli.take_stdout(),
                concat!(
                    "mapped images (1):\n",
                    "  [0] 'synth.dll' base=0x0000020040000000 size=0x5000 entry=0x0000020040001000 initialized=true path='C:\\mods\\synth.dll'\n"
                )
            );

            assert_eq!(process_with(&mut cli, "sunmap synth.dll"), 0);
            assert_eq!(
                cli.take_stdout(),
                "unmapped image: 'synth.dll' base=0x0000020040000000 detached=true\n"
            );
            assert_eq!(
                state.borrow().three_arg_calls,
                vec![
                    (DLL_MAPPED_BASE + 0x1000, DLL_MAPPED_BASE, 1, 0),
                    (DLL_MAPPED_BASE + 0x1000, DLL_MAPPED_BASE, 0, 0),
                ]
            );
            assert!(state.borrow().freed_bases.contains(&DLL_MAPPED_BASE));

            // 3. Re-map (initialized) and verify `sunmap --no-detach` skips detach.
            state.borrow_mut().three_arg_calls.clear();
            assert_eq!(process_with(&mut cli, r"smap C:\mods\synth.dll"), 0);
            let _ = cli.take_stdout();
            assert_eq!(process_with(&mut cli, "sunmap synth.dll --no-detach"), 0);
            assert_eq!(
                cli.take_stdout(),
                format!("unmapped image: 'synth.dll' base=0x{DLL_PREF_BASE:016x} detached=false\n")
            );
            assert_eq!(
                state.borrow().three_arg_calls,
                vec![(DLL_PREF_BASE + 0x1000, DLL_PREF_BASE, 1, 0)]
            );

            // 4. Re-map (initialized) and verify `sclose` invokes detach before freeing and
            //    reports `mapped_modules=1`.
            state.borrow_mut().three_arg_calls.clear();
            state.borrow_mut().freed_bases.clear();
            assert_eq!(process_with(&mut cli, r"smap C:\mods\synth.dll"), 0);
            let _ = cli.take_stdout();
            assert_eq!(process_with(&mut cli, "sclose"), 0);
            assert_eq!(
                cli.take_stdout(),
                "session closed: process_alive=true skipped_remote_ops=false thread_restored=false mapped_modules=1 unloaded_modules=0 freed_regions=0\n"
            );
            assert_eq!(
                state.borrow().three_arg_calls,
                vec![
                    (DLL_PREF_BASE + 0x1000, DLL_PREF_BASE, 1, 0),
                    (DLL_PREF_BASE + 0x1000, DLL_PREF_BASE, 0, 0),
                ]
            );
            assert!(state.borrow().freed_bases.contains(&DLL_PREF_BASE));
        });
    }
}
