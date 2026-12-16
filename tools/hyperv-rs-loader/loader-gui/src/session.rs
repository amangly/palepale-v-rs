//! Phase 1 GUI Session page: 4-node lifecycle rail (`TARGET -> SESSION ->
//! MODULE -> ACTIVE`), phase-scoped context card, local PE32+ x64 validation,
//! two-step dry-run/confirm execution, concurrent `lccancel`, and collapsed
//! LOG drawer backed by `UsermodeBridgeSession`.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

use gpui::{
    Context, Div, FontWeight, PathPromptOptions, ScrollHandle, SharedString, Stateful, div,
    prelude::*, px, rgb,
};

use crate::app::{
    ARMED_CONFIRM_TIMEOUT, ConsoleLine, LineKind, LoaderApp, ProbeState, STREAM_POLL_INTERVAL,
    append_output_line, badge, column, message, meta, row,
};
use crate::bridge::{
    BridgeEvent, HelperOverlap, UsermodeBridgeSession, quote_bridge_arg,
};
use crate::embedded::EMBEDDED_ARTIFACTS;
use crate::theme::{
    ACCENT, ACCENT_SURFACE, BORDER, CANVAS, CAUTION, DANGER, FONT_MONO, MUTED, SURFACE,
    SURFACE_HOVER, TEXT, TEXT_SECONDARY,
};

const MAX_LOCAL_SHA_BYTES: u64 = 64 * 1024 * 1024;
const EVENT_POLL_INTERVAL_TICKS: u32 = 24; // 24 * 25ms = 600ms
const BRIDGE_WAIT_CHECK_TIMEOUT: Duration = Duration::from_secs(3);

// ── Phase Rail & Lifecycle Domain Model ─────────────────────────────────────

/// Target acquisition mode on the Session Idle/Closed screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SessionMode {
    #[default]
    Launch,
    Attach,
}

/// Exact mirror of `crates/usermode`'s `LifecyclePhase` reported by `lcphase` / `lcevents`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SessionPhase {
    #[default]
    Idle,
    Launching,
    Establishing,
    SessionReady,
    LoadingModule,
    WaitingReady,
    Active,
    TargetExited,
    Faulted,
    TearingDown,
    Closed,
}

impl SessionPhase {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "Idle" => Some(Self::Idle),
            "Launching" => Some(Self::Launching),
            "Establishing" => Some(Self::Establishing),
            "SessionReady" => Some(Self::SessionReady),
            "LoadingModule" => Some(Self::LoadingModule),
            "WaitingReady" => Some(Self::WaitingReady),
            "Active" => Some(Self::Active),
            "TargetExited" => Some(Self::TargetExited),
            "Faulted" => Some(Self::Faulted),
            "TearingDown" => Some(Self::TearingDown),
            "Closed" => Some(Self::Closed),
            _ => None,
        }
    }

    /// Returns `true` whenever a target lifecycle is live, establishing, waiting,
    /// exited/faulted awaiting cleanup, or tearing down (anything except `Idle`/`Closed`).
    pub(crate) const fn is_active_lifecycle(self) -> bool {
        !matches!(self, Self::Idle | Self::Closed)
    }

    pub(crate) const fn is_idle_or_closed(self) -> bool {
        matches!(self, Self::Idle | Self::Closed)
    }

    pub(crate) const fn is_waiting(self) -> bool {
        matches!(
            self,
            Self::Launching
                | Self::Establishing
                | Self::LoadingModule
                | Self::WaitingReady
                | Self::TearingDown
        )
    }

    pub(crate) const fn badge_label(self) -> &'static str {
        match self {
            Self::Idle => "IDLE",
            Self::Launching => "LAUNCHING…",
            Self::Establishing => "ATTACHING…",
            Self::SessionReady => "SESSION READY",
            Self::LoadingModule => "LOADING…",
            Self::WaitingReady => "WAIT READY…",
            Self::Active => "ACTIVE",
            Self::TargetExited => "TARGET EXITED",
            Self::Faulted => "FAULTED",
            Self::TearingDown => "CLEANING…",
            Self::Closed => "CLOSED",
        }
    }

    pub(crate) const fn badge_color(self) -> u32 {
        match self {
            Self::Idle | Self::Closed => MUTED,
            Self::Launching
            | Self::Establishing
            | Self::LoadingModule
            | Self::WaitingReady
            | Self::TearingDown => CAUTION,
            Self::SessionReady | Self::Active => ACCENT,
            Self::TargetExited => CAUTION,
            Self::Faulted => DANGER,
        }
    }
}

/// Four fixed stages rendered in the top lifecycle rail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RailNode {
    Target,
    Session,
    Module,
    Active,
}

impl RailNode {
    #[cfg(test)]
    pub(crate) const ALL: [Self; 4] = [Self::Target, Self::Session, Self::Module, Self::Active];

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Target => "TARGET",
            Self::Session => "SESSION",
            Self::Module => "MODULE",
            Self::Active => "ACTIVE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RailNodeState {
    Pending,
    Current,
    Done,
    Warning,
    Error,
}

/// Derives the 4-node phase rail (`TARGET -> SESSION -> MODULE -> ACTIVE`)
/// purely from the observed backend lifecycle phase and loaded-module state.
pub(crate) fn phase_rail_states(
    phase: SessionPhase,
    has_loaded_module: bool,
) -> [(RailNode, RailNodeState); 4] {
    use RailNodeState::{Current, Done, Error, Pending, Warning};
    let states = match phase {
        SessionPhase::Idle | SessionPhase::Closed => [Current, Pending, Pending, Pending],
        SessionPhase::Launching | SessionPhase::Establishing => [Done, Current, Pending, Pending],
        SessionPhase::SessionReady => [Done, Done, Current, Pending],
        SessionPhase::LoadingModule | SessionPhase::WaitingReady => [Done, Done, Current, Pending],
        SessionPhase::Active => [Done, Done, Done, Done],
        SessionPhase::TargetExited => {
            let mod_state = if has_loaded_module { Done } else { Pending };
            [Done, Done, mod_state, Warning]
        }
        SessionPhase::Faulted => {
            let mod_state = if has_loaded_module { Done } else { Pending };
            [Done, Done, mod_state, Error]
        }
        SessionPhase::TearingDown => {
            let mod_state = if has_loaded_module { Done } else { Pending };
            [Done, Done, mod_state, Warning]
        }
    };
    [
        (RailNode::Target, states[0]),
        (RailNode::Session, states[1]),
        (RailNode::Module, states[2]),
        (RailNode::Active, states[3]),
    ]
}

// ── Local PE32+ x64 Pre-Validation ──────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LocalPeCheck {
    Valid {
        is_dll: bool,
        file_size: u64,
        sha256_hex: Option<String>,
    },
    Invalid {
        chip: &'static str,
        detail: String,
    },
}

impl LocalPeCheck {
    pub(crate) fn is_valid(&self) -> bool {
        matches!(self, Self::Valid { .. })
    }

    pub(crate) fn chip(&self) -> &'static str {
        match self {
            Self::Valid { .. } => "PE64 OK",
            Self::Invalid { chip, .. } => chip,
        }
    }

    pub(crate) fn sha_prefix(&self) -> Option<&str> {
        match self {
            Self::Valid {
                sha256_hex: Some(hex),
                ..
            } if hex.len() >= 8 => Some(&hex[..8]),
            _ => None,
        }
    }
}

/// Validates PE32+ x64 headers from an in-memory buffer (overflow-safe).
#[cfg(test)]
pub(crate) fn validate_pe64_slice(bytes: &[u8], expect_dll: bool) -> Result<bool, &'static str> {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return Err("NOT PE IMAGE");
    }
    let lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    let Some(hdr_end) = lfanew.checked_add(26) else {
        return Err("NOT PE IMAGE");
    };
    if hdr_end > bytes.len() {
        return Err("NOT PE IMAGE");
    }
    validate_pe64_nt_header(&bytes[lfanew..hdr_end], expect_dll)
}

fn validate_pe64_nt_header(hdr: &[u8], expect_dll: bool) -> Result<bool, &'static str> {
    if hdr.len() < 26 || &hdr[0..4] != b"PE\0\0" {
        return Err("NOT PE IMAGE");
    }
    let machine = u16::from_le_bytes([hdr[4], hdr[5]]);
    match machine {
        0x8664 => {}
        0x014C => return Err("X86 UNSUPPORTED"),
        0xAA64 => return Err("ARM64 UNSUPPORTED"),
        _ => return Err("UNSUPPORTED ARCH"),
    }
    let size_of_opt = u16::from_le_bytes([hdr[20], hdr[21]]);
    let characteristics = u16::from_le_bytes([hdr[22], hdr[23]]);
    let opt_magic = u16::from_le_bytes([hdr[24], hdr[25]]);
    if size_of_opt < 2 || opt_magic != 0x020B {
        return Err("NOT PE32+");
    }
    let is_dll = (characteristics & 0x2000) != 0;
    if expect_dll && !is_dll {
        return Err("NOT A DLL");
    }
    if !expect_dll && is_dll {
        return Err("NOT AN EXE");
    }
    Ok(is_dll)
}

/// Validates a local file as a PE32+ x64 EXE (`expect_dll == false`) or DLL
/// (`expect_dll == true`) using bounded seek reads so large EXEs verify fast.
pub(crate) fn validate_local_pe64(path: &Path, expect_dll: bool, compute_sha: bool) -> LocalPeCheck {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(err) => {
            let chip = if err.kind() == std::io::ErrorKind::NotFound {
                "FILE NOT FOUND"
            } else if err.kind() == std::io::ErrorKind::PermissionDenied {
                "ACCESS DENIED"
            } else {
                "READ FAILED"
            };
            return LocalPeCheck::Invalid {
                chip,
                detail: format!("{}: {err}", path.display()),
            };
        }
    };
    if !meta.is_file() {
        return LocalPeCheck::Invalid {
            chip: "NOT A FILE",
            detail: format!("{} is not a regular file", path.display()),
        };
    }
    let file_size = meta.len();
    if file_size < 0x40 {
        return LocalPeCheck::Invalid {
            chip: "NOT PE IMAGE",
            detail: format!("file too small ({file_size} B)"),
        };
    }

    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(err) => {
            return LocalPeCheck::Invalid {
                chip: "READ FAILED",
                detail: format!("{}: {err}", path.display()),
            };
        }
    };

    let mut dos = [0u8; 0x40];
    if let Err(err) = file.read_exact(&mut dos) {
        return LocalPeCheck::Invalid {
            chip: "READ FAILED",
            detail: format!("DOS header read failed: {err}"),
        };
    }
    if &dos[..2] != b"MZ" {
        return LocalPeCheck::Invalid {
            chip: "NOT PE IMAGE",
            detail: "missing MZ signature".to_string(),
        };
    }

    let lfanew = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as u64;
    let Some(hdr_end) = lfanew.checked_add(26) else {
        return LocalPeCheck::Invalid {
            chip: "NOT PE IMAGE",
            detail: "e_lfanew overflow".to_string(),
        };
    };
    if hdr_end > file_size {
        return LocalPeCheck::Invalid {
            chip: "NOT PE IMAGE",
            detail: format!("e_lfanew 0x{lfanew:x} out of bounds"),
        };
    }

    let mut nt_hdr = [0u8; 26];
    if let Err(err) = file
        .seek(SeekFrom::Start(lfanew))
        .and_then(|_| file.read_exact(&mut nt_hdr))
    {
        return LocalPeCheck::Invalid {
            chip: "READ FAILED",
            detail: format!("NT header read failed: {err}"),
        };
    }

    let is_dll = match validate_pe64_nt_header(&nt_hdr, expect_dll) {
        Ok(flag) => flag,
        Err(chip) => {
            return LocalPeCheck::Invalid {
                chip,
                detail: format!("{} failed PE32+ x64 validation ({chip})", path.display()),
            };
        }
    };

    let sha256_hex = if compute_sha && file_size <= MAX_LOCAL_SHA_BYTES {
        std::fs::read(path)
            .ok()
            .map(|bytes| loader_core::sha256_hex(&loader_core::sha256(&bytes)))
    } else {
        None
    };

    LocalPeCheck::Valid {
        is_dll,
        file_size,
        sha256_hex,
    }
}

// ── Bridge CLI Parsers & Error Code Mapping ─────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessRow {
    pub(crate) pid: u32,
    pub(crate) ppid: u32,
    pub(crate) arch: String,
    pub(crate) access: String,
    pub(crate) win32: Option<u32>,
    pub(crate) name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AttachChoice {
    Pid { pid: u32, name: String },
    Name { name: String, path: Option<PathBuf> },
}

impl AttachChoice {
    pub(crate) fn display_short(&self) -> String {
        match self {
            Self::Pid { pid, name } => format!("{pid} · {}", truncate_chars(name, 22)),
            Self::Name { name, .. } => truncate_chars(name, 28),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LifecyclePhaseSnapshot {
    pub(crate) phase: SessionPhase,
    pub(crate) launched_by_controller: bool,
    pub(crate) pid: Option<u32>,
    pub(crate) tainted: bool,
    pub(crate) taint_reason: Option<String>,
    pub(crate) exit_code: Option<String>,
    pub(crate) cr3: Option<String>,
    pub(crate) main_module: Option<String>,
    pub(crate) loaded_module_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParsedLifecycleEvent {
    PhaseChanged {
        from: SessionPhase,
        to: SessionPhase,
    },
    ProcessLaunched {
        pid: u32,
    },
    SessionEstablished {
        pid: u32,
        cr3: String,
        main_module: String,
    },
    ModuleReady {
        name: String,
        handle: String,
    },
    TargetExited {
        pid: u32,
        exit_code: Option<String>,
    },
    Tainted(String),
    Faulted(String),
    TeardownCompleted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DryRunSummary {
    pub(crate) arch: String,
    pub(crate) policy: String,
    pub(crate) module_sha_prefix: Option<String>,
    pub(crate) module_sha_full: Option<String>,
    pub(crate) ready_wait: Option<bool>,
}

impl DryRunSummary {
    pub(crate) fn preview_badges(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(4);
        out.push(self.arch.to_ascii_uppercase());
        if let Some(ref prefix) = self.module_sha_prefix {
            out.push(format!("SHA {prefix}"));
        }
        out.push(self.policy.clone());
        if let Some(wait) = self.ready_wait {
            out.push(if wait {
                "WAIT-RDY".to_string()
            } else {
                "NO-WAIT".to_string()
            });
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedErrCode {
    pub(crate) code: String,
    pub(crate) tainted: bool,
    pub(crate) pids: Vec<u32>,
    pub(crate) win32: Option<u32>,
}

fn find_kv_token<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("{key}=");
    for tok in line.split_whitespace() {
        if let Some(val) = tok.strip_prefix(&needle) {
            return Some(val);
        }
    }
    None
}

fn find_single_quoted_after<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    let idx = line.find(prefix)?;
    let rest = &line[idx + prefix.len()..];
    let end = rest.find('\'')?;
    Some(&rest[..end])
}

/// Parses `err_code=<snake_case>[ tainted=true][ pids=...][ win32=N]` from command output lines.
pub(crate) fn parse_err_code_line(lines: &[String]) -> Option<ParsedErrCode> {
    for line in lines.iter().rev() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("err_code=") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let code = parts.next()?.to_string();
        let mut tainted = false;
        let mut pids = Vec::new();
        let mut win32 = None;

        for tok in parts {
            if let Some(v) = tok.strip_prefix("tainted=") {
                tainted = v == "true";
            } else if let Some(v) = tok.strip_prefix("pids=") {
                for p in v.split(',') {
                    if let Ok(pid) = p.parse::<u32>() {
                        pids.push(pid);
                    }
                }
            } else if let Some(v) = tok.strip_prefix("win32=")
                && let Ok(code) = v.parse::<u32>()
            {
                win32 = Some(code);
            }
        }

        return Some(ParsedErrCode {
            code,
            tainted,
            pids,
            win32,
        });
    }
    None
}

/// Maps any machine-readable `err_code=` into a short status chip (<= 24 chars,
/// zero trailing period).
pub(crate) fn map_err_code_chip(code: &str) -> &'static str {
    match code {
        "terminating" => "CLOSING",
        "no_active_lifecycle" => "NO ACTIVE SESSION",
        "invalid_phase" => "INVALID PHASE",
        "ambiguous_process_name" => "MULTIPLE PIDS MATCH",
        "process_not_found" => "PROCESS NOT FOUND",
        "sha256_mismatch" => "SHA-256 MISMATCH",
        "unsupported_architecture" => "NOT X64 (UNSUPPORTED)",
        "invalid_pe_image" => "INVALID PE64 IMAGE",
        "canceled" => "CANCELED",
        "ready_timeout" => "READY TIMEOUT",
        "module_load_timeout" => "LOAD TIMEOUT",
        "attach_timeout" => "ATTACH TIMEOUT",
        "invoke_timeout" => "INVOKE TIMEOUT",
        "target_exited_during_wait" | "target_exited" => "TARGET EXITED",
        "target_exited_early" => "TARGET EXITED EARLY",
        "target_not_found" => "TARGET NOT FOUND",
        "target_read_failed" => "TARGET READ FAILED",
        "module_not_found" => "MODULE NOT FOUND",
        "module_read_failed" => "MODULE READ FAILED",
        "invalid_module_path" => "INVALID MODULE PATH",
        "module_load_failed" => "MODULE LOAD FAILED",
        "module_unload_failed" => "UNLOAD FAILED",
        "access_denied" => "ACCESS DENIED",
        "elevation_required" => "ADMIN REQUIRED",
        "create_process_failed" => "LAUNCH FAILED",
        "open_process_failed" => "OPEN PROCESS FAILED",
        "invalid_timeout" => "INVALID TIMEOUT",
        "invalid_pid" => "INVALID PID",
        "invalid_arguments" => "INVALID ARGUMENTS",
        "invalid_executable_path" => "INVALID TARGET PATH",
        "no_active_session" => "NO ACTIVE SESSION",
        "session_already_active" => "SESSION ACTIVE",
        "session_not_active" => "SESSION CLOSED",
        "process_identity_mismatch" => "PID REUSED",
        "cr3_resolve_failed" => "CR3 RESOLVE FAILED",
        "main_module_not_found" => "MAIN MODULE MISSING",
        "remote_alloc_failed" => "REMOTE ALLOC FAILED",
        "teardown_error" => "CLEANUP ERROR",
        "monitor_spawn_failed" => "MONITOR FAILED",
        "process_enumeration_failed" => "PROC SCAN FAILED",
        "process_limit_exceeded" => "TOO MANY PROCS",
        _ => "COMMAND FAILED",
    }
}

/// Maps a bridge startup error message into a short chip (<= 24 chars, no period).
pub(crate) fn map_bridge_startup_error_chip(err: &str) -> &'static str {
    let lower = err.to_ascii_lowercase();
    if lower.contains("elevation required") || lower.contains("boot key") || lower.contains("740") {
        "ADMIN REQUIRED"
    } else if lower.contains("session binding failed")
        || lower.contains("probe returned")
        || lower.contains("attachment not loaded")
    {
        "HV NOT LOADED"
    } else if lower.contains("kernel initialization") {
        "KERNEL INIT FAILED"
    } else if lower.contains("timed out") {
        "BRIDGE TIMEOUT"
    } else if lower.contains("not found") {
        "HELPER MISSING"
    } else {
        "BRIDGE FAILED"
    }
}

/// Parses `lcphase` output into a [`LifecyclePhaseSnapshot`].
pub(crate) fn parse_lcphase_output(lines: &[String]) -> Option<LifecyclePhaseSnapshot> {
    let mut snap: Option<LifecyclePhaseSnapshot> = None;

    for line in lines {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("lifecycle:") {
            let phase = find_kv_token(rest, "phase").and_then(SessionPhase::parse)?;
            let launched = find_kv_token(rest, "launched") == Some("true");
            let pid = find_kv_token(rest, "pid")
                .filter(|&v| v != "none")
                .and_then(|v| v.parse::<u32>().ok());
            let tainted = find_kv_token(rest, "tainted") == Some("true");
            let exit_code = find_kv_token(rest, "exit_code")
                .filter(|&v| v != "none")
                .map(str::to_string);

            snap = Some(LifecyclePhaseSnapshot {
                phase,
                launched_by_controller: launched,
                pid,
                tainted,
                taint_reason: None,
                exit_code,
                cr3: None,
                main_module: None,
                loaded_module_count: 0,
            });
        } else if let Some(s) = snap.as_mut() {
            if let Some(reason) = trimmed.strip_prefix("taint_reason:") {
                s.taint_reason = Some(reason.trim().to_string());
            } else if let Some(rest) = trimmed.strip_prefix("session: active") {
                if let Some(cr3) = find_kv_token(rest, "cr3") {
                    s.cr3 = Some(cr3.to_string());
                }
                if s.pid.is_none() {
                    s.pid = find_kv_token(rest, "pid").and_then(|v| v.parse::<u32>().ok());
                }
            } else if trimmed.starts_with("main_module:") {
                if let Some(name) = find_single_quoted_after(trimmed, "main_module: '") {
                    s.main_module = Some(name.to_string());
                }
            } else if let Some(rest) = trimmed.strip_prefix("counts:")
                && let Some(cnt) = find_kv_token(rest, "loaded_modules")
                && let Ok(n) = cnt.parse::<usize>()
            {
                s.loaded_module_count = n;
            }
        }
    }

    snap
}

/// Parses `lcevents` output lines into structured [`ParsedLifecycleEvent`] items.
pub(crate) fn parse_lcevents_output(lines: &[String]) -> Vec<ParsedLifecycleEvent> {
    let mut out = Vec::new();
    for line in lines {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix('[') else {
            continue;
        };
        let Some((_, body)) = rest.split_once("] ") else {
            continue;
        };
        if let Some(p) = body.strip_prefix("phase_changed: ") {
            if let Some((from_s, to_s)) = p.split_once(" -> ")
                && let (Some(from), Some(to)) =
                    (SessionPhase::parse(from_s), SessionPhase::parse(to_s))
            {
                out.push(ParsedLifecycleEvent::PhaseChanged { from, to });
            }
        } else if let Some(p) = body.strip_prefix("process_launched: ") {
            if let Some(pid) = find_kv_token(p, "pid").and_then(|v| v.parse::<u32>().ok()) {
                out.push(ParsedLifecycleEvent::ProcessLaunched { pid });
            }
        } else if let Some(p) = body.strip_prefix("session_established: ") {
            if let Some(pid) = find_kv_token(p, "pid").and_then(|v| v.parse::<u32>().ok()) {
                let cr3 = find_kv_token(p, "cr3").unwrap_or("").to_string();
                let main_module = find_single_quoted_after(p, "main='")
                    .unwrap_or("")
                    .to_string();
                out.push(ParsedLifecycleEvent::SessionEstablished {
                    pid,
                    cr3,
                    main_module,
                });
            }
        } else if let Some(p) = body.strip_prefix("module_ready: ") {
            let name = find_single_quoted_after(p, "'").unwrap_or("").to_string();
            let handle = find_kv_token(p, "handle").unwrap_or("").to_string();
            out.push(ParsedLifecycleEvent::ModuleReady { name, handle });
        } else if let Some(p) = body.strip_prefix("target_exited: ") {
            if let Some(pid) = find_kv_token(p, "pid").and_then(|v| v.parse::<u32>().ok()) {
                let exit_code = find_kv_token(p, "exit_code")
                    .filter(|&v| v != "none")
                    .map(str::to_string);
                out.push(ParsedLifecycleEvent::TargetExited { pid, exit_code });
            }
        } else if let Some(reason) = body.strip_prefix("tainted: ") {
            out.push(ParsedLifecycleEvent::Tainted(reason.to_string()));
        } else if let Some(reason) = body.strip_prefix("faulted: ") {
            out.push(ParsedLifecycleEvent::Faulted(reason.to_string()));
        } else if body.starts_with("teardown_completed:") {
            out.push(ParsedLifecycleEvent::TeardownCompleted);
        }
    }
    out
}

/// Parses `lcprocs` rows (`pid=... ppid=... arch=... access=... [win32=...] name='...'`).
pub(crate) fn parse_lcprocs_output(lines: &[String]) -> Vec<ProcessRow> {
    let mut rows = Vec::new();
    for line in lines {
        let trimmed = line.trim();
        if !trimmed.starts_with("pid=") {
            continue;
        }
        let Some(name_idx) = trimmed.find("name='") else {
            continue;
        };
        let meta_part = &trimmed[..name_idx];
        let name_rest = &trimmed[name_idx + "name='".len()..];
        let name = name_rest
            .strip_suffix('\'')
            .unwrap_or(name_rest)
            .to_string();

        let Some(pid) = find_kv_token(meta_part, "pid").and_then(|v| v.parse::<u32>().ok()) else {
            continue;
        };
        let ppid = find_kv_token(meta_part, "ppid")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        let arch = find_kv_token(meta_part, "arch")
            .unwrap_or("?")
            .to_string();
        let access = find_kv_token(meta_part, "access")
            .unwrap_or("?")
            .to_string();
        let win32 = find_kv_token(meta_part, "win32").and_then(|v| v.parse::<u32>().ok());

        rows.push(ProcessRow {
            pid,
            ppid,
            arch,
            access,
            win32,
            name,
        });
    }
    rows
}

/// Parses `dry-run lclaunch: ok ...` output into [`DryRunSummary`].
pub(crate) fn parse_dry_run_launch(lines: &[String]) -> Option<DryRunSummary> {
    for line in lines {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("dry-run lclaunch: ok") else {
            continue;
        };
        let arch = find_kv_token(rest, "arch").unwrap_or("x64").to_string();
        let policy = if find_kv_token(rest, "terminate_on_close") == Some("false") {
            "DETACH".to_string()
        } else {
            "KILL-ON-CLOSE".to_string()
        };
        return Some(DryRunSummary {
            arch,
            policy,
            module_sha_prefix: None,
            module_sha_full: None,
            ready_wait: None,
        });
    }
    None
}

/// Parses `dry-run lcattach: ok ...` output into [`DryRunSummary`].
pub(crate) fn parse_dry_run_attach(lines: &[String]) -> Option<DryRunSummary> {
    for line in lines {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("dry-run lcattach: ok") else {
            continue;
        };
        let arch = find_kv_token(rest, "arch").unwrap_or("x64").to_string();
        return Some(DryRunSummary {
            arch,
            policy: "DETACH".to_string(),
            module_sha_prefix: None,
            module_sha_full: None,
            ready_wait: None,
        });
    }
    None
}

/// Parses `dry-run lcload: ok ...` output into `(arch, sha_full, ready_wait)`.
pub(crate) fn parse_dry_run_load(lines: &[String]) -> Option<(String, Option<String>, bool)> {
    for line in lines {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("dry-run lcload: ok") else {
            continue;
        };
        let arch = find_kv_token(rest, "arch").unwrap_or("x64").to_string();
        let sha_full = find_kv_token(rest, "sha256").map(str::to_string);
        let ready_wait = find_kv_token(rest, "ready_wait") == Some("true");
        return Some((arch, sha_full, ready_wait));
    }
    None
}

/// Builds a properly double-quoted `lclaunch` bridge command.
pub(crate) fn build_lclaunch_cmd(exe: &Path, dry_run: bool) -> Result<String, String> {
    let quoted = quote_bridge_arg(&exe.to_string_lossy())?;
    if dry_run {
        Ok(format!("lclaunch {quoted} --dry-run"))
    } else {
        Ok(format!("lclaunch {quoted}"))
    }
}

/// Builds a properly quoted `lcattach` bridge command.
pub(crate) fn build_lcattach_cmd(target: &AttachChoice, dry_run: bool) -> Result<String, String> {
    let base = match target {
        AttachChoice::Pid { pid, .. } => format!("lcattach --pid {pid}"),
        AttachChoice::Name { name, .. } => {
            let quoted = quote_bridge_arg(name)?;
            format!("lcattach --name {quoted}")
        }
    };
    if dry_run {
        Ok(format!("{base} --dry-run"))
    } else {
        Ok(base)
    }
}

/// Builds a properly double-quoted `lcload` bridge command (defaults to
/// `--no-ready-wait` when `wait_ready == false`).
pub(crate) fn build_lcload_cmd(
    dll: &Path,
    wait_ready: bool,
    expected_sha256: Option<&str>,
    dry_run: bool,
) -> Result<String, String> {
    let quoted = quote_bridge_arg(&dll.to_string_lossy())?;
    let mut cmd = format!("lcload {quoted}");
    if let Some(sha) = expected_sha256
        && sha.len() == 64
        && sha.bytes().all(|b| b.is_ascii_hexdigit())
    {
        cmd.push_str(" --sha256 ");
        cmd.push_str(sha);
    }
    if !wait_ready {
        cmd.push_str(" --no-ready-wait");
    }
    if dry_run {
        cmd.push_str(" --dry-run");
    }
    Ok(cmd)
}

// ── Two-Step Inline Confirm State Machine for Session Actions ───────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionAction {
    StartTarget,
    LoadModule,
    StopTarget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionConfirmState {
    Idle,
    Previewing {
        action: SessionAction,
        generation: u64,
    },
    Armed {
        action: SessionAction,
        preview: Option<DryRunSummary>,
        generation: u64,
    },
    Running {
        action: SessionAction,
        generation: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionClickDecision {
    Ignore,
    StartDryRun {
        action: SessionAction,
        generation: u64,
    },
    ArmDirectly {
        action: SessionAction,
        generation: u64,
    },
    StartExecute {
        action: SessionAction,
        preview: Option<DryRunSummary>,
        generation: u64,
    },
}

/// Generation-guarded two-step confirmation machine for Session actions:
/// - `StartTarget` / `LoadModule`: `Idle -> Previewing (--dry-run) -> Armed (RUN, 15s) -> Running -> Idle`
/// - `StopTarget` (destructive): `Idle -> Armed (CONFIRM STOP, 15s) -> Running -> Idle`
#[derive(Debug, Clone)]
pub(crate) struct SessionConfirm {
    state: SessionConfirmState,
    generation: u64,
}

impl Default for SessionConfirm {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionConfirm {
    pub(crate) fn new() -> Self {
        Self {
            state: SessionConfirmState::Idle,
            generation: 0,
        }
    }

    fn next_generation(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.generation
    }

    pub(crate) fn is_running_any(&self) -> bool {
        matches!(self.state, SessionConfirmState::Running { .. })
    }

    pub(crate) fn is_previewing(&self, action: SessionAction) -> bool {
        matches!(
            self.state,
            SessionConfirmState::Previewing { action: a, .. } if a == action
        )
    }

    pub(crate) fn is_armed(&self, action: SessionAction) -> bool {
        matches!(
            self.state,
            SessionConfirmState::Armed { action: a, .. } if a == action
        )
    }

    #[cfg(test)]
    pub(crate) fn is_pending(&self) -> bool {
        matches!(
            self.state,
            SessionConfirmState::Previewing { .. } | SessionConfirmState::Armed { .. }
        )
    }

    pub(crate) fn is_pending_for(&self, action: SessionAction) -> bool {
        matches!(
            self.state,
            SessionConfirmState::Previewing { action: a, .. }
                | SessionConfirmState::Armed { action: a, .. }
                if a == action
        )
    }

    pub(crate) fn is_active_generation(&self, generation: u64) -> bool {
        match self.state {
            SessionConfirmState::Idle => false,
            SessionConfirmState::Previewing { generation: g, .. }
            | SessionConfirmState::Armed { generation: g, .. }
            | SessionConfirmState::Running { generation: g, .. } => g == generation,
        }
    }

    pub(crate) fn armed_preview(&self) -> Option<&DryRunSummary> {
        match &self.state {
            SessionConfirmState::Armed { preview, .. } => preview.as_ref(),
            _ => None,
        }
    }

    pub(crate) fn click(&mut self, action: SessionAction) -> SessionClickDecision {
        if self.is_running_any() {
            return SessionClickDecision::Ignore;
        }
        match &self.state {
            SessionConfirmState::Idle => self.begin_first_step(action),
            SessionConfirmState::Previewing { action: cur, .. } => {
                if *cur == action {
                    SessionClickDecision::Ignore
                } else {
                    self.begin_first_step(action)
                }
            }
            SessionConfirmState::Armed {
                action: armed_action,
                preview,
                ..
            } => {
                if *armed_action == action {
                    let preview = preview.clone();
                    let generation = self.next_generation();
                    self.state = SessionConfirmState::Running { action, generation };
                    SessionClickDecision::StartExecute {
                        action,
                        preview,
                        generation,
                    }
                } else {
                    self.begin_first_step(action)
                }
            }
            SessionConfirmState::Running { .. } => SessionClickDecision::Ignore,
        }
    }

    fn begin_first_step(&mut self, action: SessionAction) -> SessionClickDecision {
        let generation = self.next_generation();
        match action {
            SessionAction::StartTarget | SessionAction::LoadModule => {
                self.state = SessionConfirmState::Previewing { action, generation };
                SessionClickDecision::StartDryRun { action, generation }
            }
            SessionAction::StopTarget => {
                self.state = SessionConfirmState::Armed {
                    action,
                    preview: None,
                    generation,
                };
                SessionClickDecision::ArmDirectly { action, generation }
            }
        }
    }

    /// Completes a dry-run preview; returns `Some(armed_generation)` if armed.
    pub(crate) fn finish_dry_run(
        &mut self,
        generation: u64,
        preview: Option<DryRunSummary>,
    ) -> Option<u64> {
        let SessionConfirmState::Previewing {
            action,
            generation: cur_gen,
        } = self.state
        else {
            return None;
        };
        if cur_gen != generation {
            return None;
        }
        if let Some(summary) = preview {
            let armed_gen = self.next_generation();
            self.state = SessionConfirmState::Armed {
                action,
                preview: Some(summary),
                generation: armed_gen,
            };
            Some(armed_gen)
        } else {
            let _ = self.next_generation();
            self.state = SessionConfirmState::Idle;
            None
        }
    }

    /// Cancels `Previewing` or `Armed` without touching an in-flight `Running` op.
    pub(crate) fn cancel_pending(&mut self) -> Option<SessionAction> {
        match self.state {
            SessionConfirmState::Previewing { action, .. }
            | SessionConfirmState::Armed { action, .. } => {
                let _ = self.next_generation();
                self.state = SessionConfirmState::Idle;
                Some(action)
            }
            SessionConfirmState::Idle | SessionConfirmState::Running { .. } => None,
        }
    }

    pub(crate) fn expire_armed(&mut self, generation: u64) -> Option<SessionAction> {
        match self.state {
            SessionConfirmState::Armed {
                action,
                generation: cur_gen,
                ..
            } if cur_gen == generation => {
                let _ = self.next_generation();
                self.state = SessionConfirmState::Idle;
                Some(action)
            }
            _ => None,
        }
    }

    pub(crate) fn finish_run(&mut self, generation: u64) -> bool {
        match self.state {
            SessionConfirmState::Running {
                generation: cur_gen,
                ..
            } if cur_gen == generation => {
                let _ = self.next_generation();
                self.state = SessionConfirmState::Idle;
                true
            }
            _ => false,
        }
    }

    pub(crate) fn reset_all(&mut self) {
        let _ = self.next_generation();
        self.state = SessionConfirmState::Idle;
    }
}

// ── Pending Request Correlation & Session State ─────────────────────────────

#[derive(Debug, Clone)]
pub(crate) enum PendingRequestKind {
    DryRunTarget {
        generation: u64,
        with_module: Option<PathBuf>,
        wait_ready: bool,
    },
    DryRunModule {
        generation: u64,
        target_summary: DryRunSummary,
    },
    DryRunLoadOnly {
        generation: u64,
    },
    ExecTarget {
        generation: u64,
        with_module: Option<PathBuf>,
        module_sha: Option<String>,
        wait_ready: bool,
    },
    ExecLoad {
        generation: u64,
    },
    ExecTeardown {
        generation: Option<u64>,
    },
    ExecCancel,
    QueryPhase {
        silent: bool,
    },
    QueryEvents {
        silent: bool,
    },
    QueryProcs,
}

#[derive(Debug, Clone)]
pub(crate) enum PendingAfterConnect {
    StartDryRun {
        action: SessionAction,
        generation: u64,
    },
    ScanProcs,
}

pub(crate) struct SessionState {
    pub(crate) mode: SessionMode,
    pub(crate) phase: SessionPhase,
    pub(crate) launched_by_controller: bool,
    pub(crate) pid: Option<u32>,
    pub(crate) cr3: Option<String>,
    pub(crate) main_module: Option<String>,
    pub(crate) loaded_module_name: Option<String>,
    pub(crate) loaded_module_handle: Option<String>,
    pub(crate) loaded_module_count: usize,
    pub(crate) exit_code: Option<String>,
    pub(crate) tainted: bool,
    pub(crate) taint_reason: Option<String>,
    pub(crate) target_exe: Option<PathBuf>,
    pub(crate) target_exe_check: Option<LocalPeCheck>,
    pub(crate) attach_target: Option<AttachChoice>,
    pub(crate) procs: Vec<ProcessRow>,
    pub(crate) procs_loading: bool,
    pub(crate) module_dll: Option<PathBuf>,
    pub(crate) module_dll_check: Option<LocalPeCheck>,
    pub(crate) wait_ready: bool,
    pub(crate) options_expanded: bool,
    pub(crate) confirm: SessionConfirm,
    pub(crate) bridge_connecting: bool,
    pub(crate) bridge_connected: bool,
    pub(crate) pending_after_connect: Option<PendingAfterConnect>,
    pub(crate) status_chip: Option<(String, u32)>,
    pub(crate) cancel_sent: bool,
    pub(crate) teardown_in_flight: bool,
    pub(crate) log_expanded: bool,
    pub(crate) log_lines: Vec<ConsoleLine>,
    pub(crate) log_scroll: ScrollHandle,
    pub(crate) procs_scroll: ScrollHandle,
    pub(crate) pending_requests: HashMap<String, PendingRequestKind>,
    pub(crate) active_stream_id: Option<String>,
    pub(crate) poll_ticks: u32,
}

impl Default for SessionState {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionState {
    pub(crate) fn new() -> Self {
        Self {
            mode: SessionMode::Launch,
            phase: SessionPhase::Idle,
            launched_by_controller: false,
            pid: None,
            cr3: None,
            main_module: None,
            loaded_module_name: None,
            loaded_module_handle: None,
            loaded_module_count: 0,
            exit_code: None,
            tainted: false,
            taint_reason: None,
            target_exe: None,
            target_exe_check: None,
            attach_target: None,
            procs: Vec::new(),
            procs_loading: false,
            module_dll: None,
            module_dll_check: None,
            wait_ready: false,
            options_expanded: false,
            confirm: SessionConfirm::new(),
            bridge_connecting: false,
            bridge_connected: false,
            pending_after_connect: None,
            status_chip: None,
            cancel_sent: false,
            teardown_in_flight: false,
            log_expanded: false,
            log_lines: Vec::new(),
            log_scroll: ScrollHandle::new(),
            procs_scroll: ScrollHandle::new(),
            pending_requests: HashMap::new(),
            active_stream_id: None,
            poll_ticks: 0,
        }
    }

    /// Returns `true` while a target lifecycle is active or a mutating lifecycle
    /// command is in flight (blocks Setup/Undo and triggers close interception).
    pub(crate) fn is_lifecycle_active(&self) -> bool {
        self.phase.is_active_lifecycle()
            || self.confirm.is_running_any()
            || self.teardown_in_flight
    }

    pub(crate) fn has_loaded_module(&self) -> bool {
        self.loaded_module_count > 0 || self.loaded_module_name.is_some()
    }

    pub(crate) fn can_start_target(&self) -> bool {
        if !self.phase.is_idle_or_closed()
            || self.confirm.is_running_any()
            || self.teardown_in_flight
        {
            return false;
        }
        let target_ok = match self.mode {
            SessionMode::Launch => {
                self.target_exe.is_some()
                    && self
                        .target_exe_check
                        .as_ref()
                        .is_some_and(LocalPeCheck::is_valid)
            }
            SessionMode::Attach => {
                self.attach_target.is_some()
                    && self
                        .target_exe_check
                        .as_ref()
                        .is_none_or(LocalPeCheck::is_valid)
            }
        };
        let module_ok = self.module_dll.is_none()
            || self
                .module_dll_check
                .as_ref()
                .is_some_and(LocalPeCheck::is_valid);
        target_ok && module_ok
    }

    pub(crate) fn can_load_module(&self) -> bool {
        self.phase == SessionPhase::SessionReady
            && !self.confirm.is_running_any()
            && !self.teardown_in_flight
            && self.module_dll.is_some()
            && self
                .module_dll_check
                .as_ref()
                .is_some_and(LocalPeCheck::is_valid)
    }

    pub(crate) fn push_log(&mut self, kind: LineKind, text: impl Into<String>) {
        append_output_line(&mut self.log_lines, kind, text);
        self.log_scroll.scroll_to_bottom();
    }

    pub(crate) fn apply_snapshot(&mut self, snap: LifecyclePhaseSnapshot) {
        self.phase = snap.phase;
        self.launched_by_controller = snap.launched_by_controller;
        self.pid = snap.pid;
        self.tainted = snap.tainted;
        self.taint_reason = snap.taint_reason;
        self.exit_code = snap.exit_code;
        if snap.cr3.is_some() {
            self.cr3 = snap.cr3;
        }
        if snap.main_module.is_some() {
            self.main_module = snap.main_module;
        }
        self.loaded_module_count = snap.loaded_module_count;
        if snap.phase.is_idle_or_closed() {
            self.cr3 = None;
            self.main_module = None;
            self.loaded_module_name = None;
            self.loaded_module_handle = None;
            self.loaded_module_count = 0;
            self.cancel_sent = false;
            self.teardown_in_flight = false;
        }
    }

    pub(crate) fn apply_events(&mut self, events: &[ParsedLifecycleEvent]) {
        for ev in events {
            match ev {
                ParsedLifecycleEvent::PhaseChanged { to, .. } => {
                    self.phase = *to;
                    if to.is_idle_or_closed() {
                        self.loaded_module_name = None;
                        self.loaded_module_handle = None;
                        self.loaded_module_count = 0;
                    }
                }
                ParsedLifecycleEvent::ProcessLaunched { pid } => {
                    self.pid = Some(*pid);
                    self.launched_by_controller = true;
                }
                ParsedLifecycleEvent::SessionEstablished {
                    pid,
                    cr3,
                    main_module,
                } => {
                    self.pid = Some(*pid);
                    if !cr3.is_empty() {
                        self.cr3 = Some(cr3.clone());
                    }
                    if !main_module.is_empty() {
                        self.main_module = Some(main_module.clone());
                    }
                }
                ParsedLifecycleEvent::ModuleReady { name, handle } => {
                    if !name.is_empty() {
                        self.loaded_module_name = Some(name.clone());
                    }
                    if !handle.is_empty() {
                        self.loaded_module_handle = Some(handle.clone());
                    }
                    self.loaded_module_count = self.loaded_module_count.max(1);
                }
                ParsedLifecycleEvent::TargetExited { pid, exit_code } => {
                    self.pid = Some(*pid);
                    self.exit_code = exit_code.clone();
                    self.phase = SessionPhase::TargetExited;
                    self.status_chip = Some(("TARGET EXITED".to_string(), CAUTION));
                }
                ParsedLifecycleEvent::Tainted(reason) => {
                    self.tainted = true;
                    self.taint_reason = Some(reason.clone());
                }
                ParsedLifecycleEvent::Faulted(_) => {
                    self.phase = SessionPhase::Faulted;
                    self.status_chip = Some(("FAULTED".to_string(), DANGER));
                }
                ParsedLifecycleEvent::TeardownCompleted => {
                    self.phase = SessionPhase::Closed;
                    self.teardown_in_flight = false;
                    self.cancel_sent = false;
                }
            }
        }
    }

    fn is_silent_request(&self, id: &str) -> bool {
        matches!(
            self.pending_requests.get(id),
            Some(
                PendingRequestKind::QueryPhase { silent: true }
                    | PendingRequestKind::QueryEvents { silent: true }
            )
        )
    }

    fn clear_session_runtime_fields(&mut self) {
        self.phase = SessionPhase::Idle;
        self.launched_by_controller = false;
        self.pid = None;
        self.cr3 = None;
        self.main_module = None;
        self.loaded_module_name = None;
        self.loaded_module_handle = None;
        self.loaded_module_count = 0;
        self.exit_code = None;
        self.tainted = false;
        self.taint_reason = None;
        self.cancel_sent = false;
        self.teardown_in_flight = false;
    }
}

fn path_basename(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string)
        .unwrap_or_else(|| path.display().to_string())
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        text.to_string()
    } else {
        let keep = max_chars.saturating_sub(1);
        let mut s: String = text.chars().take(keep).collect();
        s.push('…');
        s
    }
}

// ── LoaderApp Session Controller & GPUI Pump ────────────────────────────────

impl LoaderApp {
    pub(crate) fn session_cancel_pending(&mut self, cx: &mut Context<Self>) -> bool {
        if self.session.confirm.cancel_pending().is_some() {
            self.session.pending_after_connect = None;
            cx.notify();
            true
        } else {
            false
        }
    }

    pub(crate) fn on_enter_session_page(&mut self, cx: &mut Context<Self>) {
        if self.bridge_session.is_none()
            && !self.session.bridge_connecting
            && matches!(self.probe_state, ProbeState::Live { .. })
        {
            self.connect_bridge(None, cx);
        }
    }

    pub(crate) fn connect_bridge(
        &mut self,
        after: Option<PendingAfterConnect>,
        cx: &mut Context<Self>,
    ) {
        if self.bridge_session.is_some() {
            if let Some(pending) = after {
                self.dispatch_after_connect(pending, cx);
            }
            return;
        }
        if self.session.bridge_connecting {
            if after.is_some() {
                self.session.pending_after_connect = after;
            }
            return;
        }

        self.session.bridge_connecting = true;
        self.session.pending_after_connect = after;
        self.session.status_chip = Some(("CONNECTING…".to_string(), MUTED));
        self.session
            .push_log(LineKind::System, "[bridge] spawning palepale-v-rs.exe --bridge");
        cx.notify();

        let gate = self.helper_gate.clone();
        let port_root = self.port_root.clone();

        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    let lease = gate
                        .acquire_bridge_waiting_for_check(BRIDGE_WAIT_CHECK_TIMEOUT)
                        .map_err(|ov| format!("helper busy: {}", ov.short_label()))?;
                    UsermodeBridgeSession::spawn_embedded_with_lease(
                        &port_root,
                        Some(&EMBEDDED_ARTIFACTS),
                        lease,
                    )
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.session.bridge_connecting = false;
                let pending = view.session.pending_after_connect.take();

                if let Some(close_win) = view.pending_close_window.take() {
                    if let Ok(bridge) = res {
                        view.spawn_async_bridge_shutdown(bridge, false, close_win, cx);
                    } else {
                        view.closing_bridge = false;
                        let _ = close_win.update(cx, |_, window, _| window.remove_window());
                    }
                    return;
                }

                match res {
                    Ok(bridge) => {
                        for line in bridge.startup_lines() {
                            view.session.push_log(LineKind::System, line.clone());
                        }
                        view.session
                            .push_log(LineKind::Success, "[bridge] @hyperrev:ready:1");
                        view.session.bridge_connected = true;
                        view.session.status_chip = None;
                        if !matches!(view.probe_state, ProbeState::Live { .. }) {
                            view.probe_state = ProbeState::Live { guest_cr3: None };
                        }
                        view.bridge_session = Some(bridge);
                        view.spawn_bridge_pump(cx);
                        view.send_bridge_request("lcphase", PendingRequestKind::QueryPhase { silent: true });
                        if view.session.mode == SessionMode::Attach && view.session.procs.is_empty() {
                            view.request_procs_scan(cx);
                        }
                        if let Some(act) = pending {
                            view.dispatch_after_connect(act, cx);
                        }
                    }
                    Err(err) => {
                        let chip = if err.contains("helper busy:") {
                            HelperOverlap::CheckInProgress.short_label()
                        } else {
                            map_bridge_startup_error_chip(&err)
                        };
                        view.session.bridge_connected = false;
                        view.session.status_chip = Some((chip.to_string(), DANGER));
                        view.session
                            .push_log(LineKind::Error, format!("[bridge] {err}"));
                        if let Some(PendingAfterConnect::StartDryRun { generation, .. }) = pending {
                            view.session.confirm.finish_dry_run(generation, None);
                        }
                        view.session.procs_loading = false;
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn dispatch_after_connect(&mut self, pending: PendingAfterConnect, cx: &mut Context<Self>) {
        match pending {
            PendingAfterConnect::StartDryRun { action, generation } => {
                if self.session.confirm.is_active_generation(generation) {
                    self.start_session_dry_run(action, generation, cx);
                }
            }
            PendingAfterConnect::ScanProcs => {
                self.request_procs_scan(cx);
            }
        }
    }

    pub(crate) fn disconnect_idle_bridge(&mut self, cx: &mut Context<Self>) {
        if self.session.is_lifecycle_active() || self.session.bridge_connecting {
            return;
        }
        let Some(mut bridge) = self.bridge_session.take() else {
            return;
        };
        self.session.bridge_connected = false;
        self.session.pending_requests.clear();
        self.session.active_stream_id = None;
        self.session.confirm.reset_all();
        self.session.status_chip = None;
        self.session
            .push_log(LineKind::System, "[bridge] shutting down");
        cx.notify();

        cx.spawn(async move |this, cx| {
            let code = cx
                .background_executor()
                .spawn(async move { bridge.shutdown_bounded(false, Duration::from_secs(2)) })
                .await;
            let _ = this.update(cx, |view, cx| {
                let msg = match code {
                    Some(c) => format!("[bridge] exited ({c})"),
                    None => "[bridge] closed".to_string(),
                };
                view.session.push_log(LineKind::System, msg);
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn spawn_async_bridge_shutdown(
        &mut self,
        mut bridge: UsermodeBridgeSession,
        teardown: bool,
        window_handle: gpui::AnyWindowHandle,
        cx: &mut Context<Self>,
    ) {
        self.closing_bridge = true;
        self.session.bridge_connected = false;
        self.window_notice = "Closing…".into();
        cx.notify();

        cx.spawn(async move |this, cx| {
            let _ = cx
                .background_executor()
                .spawn(async move {
                    bridge.shutdown_bounded(teardown, Duration::from_secs(4))
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.closing_bridge = false;
                view.session.clear_session_runtime_fields();
                view.session.confirm.reset_all();
                view.session.pending_requests.clear();
                cx.notify();
            });
            let _ = window_handle.update(cx, |_, window, _| window.remove_window());
        })
        .detach();
    }

    fn spawn_bridge_pump(&mut self, cx: &mut Context<Self>) {
        self.bridge_pump_generation = self.bridge_pump_generation.wrapping_add(1);
        let pump_gen = self.bridge_pump_generation;

        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(STREAM_POLL_INTERVAL).await;

                let keep_going = this
                    .update(cx, |view, cx| {
                        if view.bridge_pump_generation != pump_gen {
                            return false;
                        }
                        let Some(bridge) = view.bridge_session.as_ref() else {
                            return false;
                        };
                        let (events, disconnected) = bridge.drain_events();
                        let changed = !events.is_empty();
                        let mut saw_closed = disconnected;

                        for ev in events {
                            if matches!(ev, BridgeEvent::Closed { .. }) {
                                saw_closed = true;
                            }
                            view.handle_bridge_event(ev, cx);
                        }

                        if saw_closed {
                            if let Some(mut dead) = view.bridge_session.take() {
                                cx.background_executor()
                                    .spawn(async move {
                                        dead.shutdown_bounded(false, Duration::from_millis(250));
                                    })
                                    .detach();
                            }
                            view.session.bridge_connected = false;
                            view.session.procs_loading = false;
                            view.session.confirm.reset_all();
                            view.session.pending_requests.clear();
                            view.session.active_stream_id = None;
                            view.session.teardown_in_flight = false;
                            view.session.cancel_sent = false;
                            if view.session.phase.is_active_lifecycle() {
                                view.session.phase = SessionPhase::Closed;
                            }
                            view.session.status_chip = Some(("BRIDGE CLOSED".to_string(), CAUTION));
                            cx.notify();
                            return false;
                        }

                        // Lightweight periodic `lcevents` poll while live target is running
                        // and no bridge command is currently in flight.
                        if view.session.pending_requests.is_empty()
                            && matches!(
                                view.session.phase,
                                SessionPhase::SessionReady | SessionPhase::Active
                            )
                        {
                            view.session.poll_ticks = view.session.poll_ticks.wrapping_add(1);
                            if view.session.poll_ticks >= EVENT_POLL_INTERVAL_TICKS {
                                view.session.poll_ticks = 0;
                                view.send_bridge_request(
                                    "lcevents",
                                    PendingRequestKind::QueryEvents { silent: true },
                                );
                            }
                        } else {
                            view.session.poll_ticks = 0;
                        }

                        if changed {
                            cx.notify();
                        }
                        true
                    })
                    .unwrap_or(false);

                if !keep_going {
                    break;
                }
            }
        })
        .detach();
    }

    pub(crate) fn send_bridge_request(
        &mut self,
        command: &str,
        kind: PendingRequestKind,
    ) -> Option<String> {
        let silent = matches!(
            kind,
            PendingRequestKind::QueryPhase { silent: true }
                | PendingRequestKind::QueryEvents { silent: true }
        );
        let bridge = self.bridge_session.as_mut()?;
        match bridge.send_command(command) {
            Ok(id) => {
                if !silent {
                    self.session
                        .push_log(LineKind::System, format!("$ [{id}] {command}"));
                }
                self.session.pending_requests.insert(id.clone(), kind);
                Some(id)
            }
            Err(err) => {
                self.session.push_log(LineKind::Error, format!("[bridge] {err}"));
                self.session.status_chip = Some(("BRIDGE WRITE ERR".to_string(), DANGER));
                None
            }
        }
    }

    fn handle_bridge_event(&mut self, event: BridgeEvent, cx: &mut Context<Self>) {
        match event {
            BridgeEvent::Ready { .. } => {}
            BridgeEvent::StartupLine(line) => {
                self.session.push_log(LineKind::System, line);
            }
            BridgeEvent::CommandStarted { id } => {
                self.session.active_stream_id = Some(id);
            }
            BridgeEvent::OutputLine { id, text } => {
                let silent = id
                    .as_deref()
                    .is_some_and(|req_id| self.session.is_silent_request(req_id));
                if !silent {
                    let kind = if text.starts_with("err_code=") {
                        LineKind::Error
                    } else {
                        LineKind::Stdout
                    };
                    self.session.push_log(kind, text);
                }
            }
            BridgeEvent::StderrLine(text) => {
                self.session
                    .push_log(LineKind::Stderr, format!("[stderr] {text}"));
            }
            BridgeEvent::ProtocolError { detail, .. } => {
                self.session
                    .push_log(LineKind::Error, format!("[protocol] {detail}"));
                self.session.status_chip = Some(("PROTOCOL ERROR".to_string(), DANGER));
            }
            BridgeEvent::CommandFinished { id, status, lines } => {
                if self.session.active_stream_id.as_deref() == Some(id.as_str()) {
                    self.session.active_stream_id = None;
                }
                if let Some(kind) = self.session.pending_requests.remove(&id) {
                    self.handle_command_finished(kind, status, lines, cx);
                }
            }
            BridgeEvent::Closed { reason } => {
                let msg = match reason {
                    Some(r) => format!("[bridge] disconnected: {r}"),
                    None => "[bridge] process exited".to_string(),
                };
                self.session.push_log(LineKind::System, msg);
            }
        }
    }

    fn handle_command_finished(
        &mut self,
        kind: PendingRequestKind,
        status: i32,
        lines: Vec<String>,
        cx: &mut Context<Self>,
    ) {
        match kind {
            PendingRequestKind::DryRunTarget {
                generation,
                with_module,
                wait_ready,
            } => {
                if !self.session.confirm.is_active_generation(generation) {
                    return;
                }
                if status != 0 {
                    self.apply_command_error(&lines);
                    self.session.confirm.finish_dry_run(generation, None);
                    return;
                }
                let summary = parse_dry_run_launch(&lines)
                    .or_else(|| parse_dry_run_attach(&lines))
                    .unwrap_or(DryRunSummary {
                        arch: "x64".to_string(),
                        policy: if self.session.mode == SessionMode::Launch {
                            "KILL-ON-CLOSE".to_string()
                        } else {
                            "DETACH".to_string()
                        },
                        module_sha_prefix: None,
                        module_sha_full: None,
                        ready_wait: None,
                    });

                if let Some(dll) = with_module {
                    match build_lcload_cmd(&dll, wait_ready, None, true) {
                        Ok(cmd) => {
                            if self
                                .send_bridge_request(
                                    &cmd,
                                    PendingRequestKind::DryRunModule {
                                        generation,
                                        target_summary: summary,
                                    },
                                )
                                .is_none()
                            {
                                self.session.confirm.finish_dry_run(generation, None);
                            }
                        }
                        Err(err) => {
                            self.session.push_log(LineKind::Error, err);
                            self.session.status_chip =
                                Some(("INVALID MODULE PATH".to_string(), DANGER));
                            self.session.confirm.finish_dry_run(generation, None);
                        }
                    }
                } else if let Some(armed_gen) =
                    self.session.confirm.finish_dry_run(generation, Some(summary))
                {
                    self.session.status_chip = None;
                    self.spawn_session_armed_timeout(armed_gen, cx);
                }
            }
            PendingRequestKind::DryRunModule {
                generation,
                mut target_summary,
            } => {
                if !self.session.confirm.is_active_generation(generation) {
                    return;
                }
                if status != 0 {
                    self.apply_command_error(&lines);
                    self.session.confirm.finish_dry_run(generation, None);
                    return;
                }
                if let Some((_arch, sha_full, ready_wait)) = parse_dry_run_load(&lines) {
                    target_summary.module_sha_prefix = sha_full
                        .as_deref()
                        .filter(|s| s.len() >= 8)
                        .map(|s| s[..8].to_string());
                    target_summary.module_sha_full = sha_full;
                    target_summary.ready_wait = Some(ready_wait);
                }
                if let Some(armed_gen) = self
                    .session
                    .confirm
                    .finish_dry_run(generation, Some(target_summary))
                {
                    self.session.status_chip = None;
                    self.spawn_session_armed_timeout(armed_gen, cx);
                }
            }
            PendingRequestKind::DryRunLoadOnly { generation } => {
                if !self.session.confirm.is_active_generation(generation) {
                    return;
                }
                if status != 0 {
                    self.apply_command_error(&lines);
                    self.session.confirm.finish_dry_run(generation, None);
                    return;
                }
                let (arch, sha_full, ready_wait) = parse_dry_run_load(&lines)
                    .unwrap_or_else(|| ("x64".to_string(), None, self.session.wait_ready));
                let summary = DryRunSummary {
                    arch,
                    policy: "LOAD".to_string(),
                    module_sha_prefix: sha_full
                        .as_deref()
                        .filter(|s| s.len() >= 8)
                        .map(|s| s[..8].to_string()),
                    module_sha_full: sha_full,
                    ready_wait: Some(ready_wait),
                };
                if let Some(armed_gen) =
                    self.session.confirm.finish_dry_run(generation, Some(summary))
                {
                    self.session.status_chip = None;
                    self.spawn_session_armed_timeout(armed_gen, cx);
                }
            }
            PendingRequestKind::ExecTarget {
                generation,
                with_module,
                module_sha,
                wait_ready,
            } => {
                self.session.cancel_sent = false;
                if status != 0 {
                    self.session.confirm.finish_run(generation);
                    self.apply_command_error(&lines);
                    self.refresh_lifecycle_state(true);
                    return;
                }
                self.apply_exec_target_summary(&lines);
                self.session.phase = SessionPhase::SessionReady;
                if let Some(dll) = with_module {
                    self.session.phase = if wait_ready {
                        SessionPhase::WaitingReady
                    } else {
                        SessionPhase::LoadingModule
                    };
                    self.session.status_chip = Some((
                        if wait_ready {
                            "WAIT READY…".to_string()
                        } else {
                            "LOADING MODULE…".to_string()
                        },
                        CAUTION,
                    ));
                    match build_lcload_cmd(&dll, wait_ready, module_sha.as_deref(), false) {
                        Ok(cmd) => {
                            if self
                                .send_bridge_request(
                                    &cmd,
                                    PendingRequestKind::ExecLoad { generation },
                                )
                                .is_none()
                            {
                                self.session.confirm.finish_run(generation);
                                self.refresh_lifecycle_state(true);
                            }
                        }
                        Err(err) => {
                            self.session.push_log(LineKind::Error, err);
                            self.session.status_chip =
                                Some(("INVALID MODULE PATH".to_string(), DANGER));
                            self.session.confirm.finish_run(generation);
                            self.refresh_lifecycle_state(true);
                        }
                    }
                } else {
                    self.session.confirm.finish_run(generation);
                    self.session.status_chip = Some(("SESSION READY".to_string(), ACCENT));
                    self.refresh_lifecycle_state(true);
                }
            }
            PendingRequestKind::ExecLoad { generation } => {
                self.session.cancel_sent = false;
                self.session.confirm.finish_run(generation);
                if status == 0 {
                    self.session.phase = SessionPhase::Active;
                    self.session.status_chip = Some(("MODULE ACTIVE".to_string(), ACCENT));
                } else {
                    self.apply_command_error(&lines);
                }
                self.refresh_lifecycle_state(true);
            }
            PendingRequestKind::ExecTeardown { generation } => {
                self.session.teardown_in_flight = false;
                self.session.cancel_sent = false;
                if let Some(run_gen) = generation {
                    self.session.confirm.finish_run(run_gen);
                }
                if status == 0 {
                    self.session.status_chip = Some(("SESSION CLOSED".to_string(), MUTED));
                } else {
                    self.apply_command_error(&lines);
                }
                self.refresh_lifecycle_state(true);
            }
            PendingRequestKind::ExecCancel => {
                if status != 0 && self.session.status_chip.is_none() {
                    self.apply_command_error(&lines);
                }
            }
            PendingRequestKind::QueryPhase { .. } => {
                if status == 0
                    && let Some(snap) = parse_lcphase_output(&lines)
                {
                    self.session.apply_snapshot(snap);
                }
            }
            PendingRequestKind::QueryEvents { silent } => {
                if status == 0 {
                    let parsed = parse_lcevents_output(&lines);
                    if !parsed.is_empty() {
                        if silent {
                            for line in &lines {
                                let t = line.trim();
                                if t.starts_with('[') {
                                    self.session
                                        .push_log(LineKind::System, format!("[event] {t}"));
                                }
                            }
                        }
                        self.session.apply_events(&parsed);
                        // Re-sync full snapshot after any phase/exit/fault transition.
                        self.send_bridge_request(
                            "lcphase",
                            PendingRequestKind::QueryPhase { silent: true },
                        );
                    }
                }
            }
            PendingRequestKind::QueryProcs => {
                self.session.procs_loading = false;
                if status == 0 {
                    self.session.procs = parse_lcprocs_output(&lines);
                    // Clear stale PID selection if that PID disappeared from the scan.
                    if let Some(AttachChoice::Pid { pid, .. }) = &self.session.attach_target
                        && !self.session.procs.iter().any(|p| p.pid == *pid)
                    {
                        self.session.attach_target = None;
                    }
                } else {
                    self.apply_command_error(&lines);
                }
            }
        }
    }

    fn apply_exec_target_summary(&mut self, lines: &[String]) {
        for line in lines {
            let trimmed = line.trim();
            let rest = if let Some(r) = trimmed.strip_prefix("lifecycle launched:") {
                self.session.launched_by_controller = true;
                r
            } else if let Some(r) = trimmed.strip_prefix("lifecycle attached:") {
                self.session.launched_by_controller = false;
                r
            } else {
                continue;
            };
            if let Some(pid) = find_kv_token(rest, "pid").and_then(|v| v.parse::<u32>().ok()) {
                self.session.pid = Some(pid);
            }
            if let Some(cr3) = find_kv_token(rest, "cr3") {
                self.session.cr3 = Some(cr3.to_string());
            }
            if let Some(main_name) = find_single_quoted_after(rest, "main='") {
                self.session.main_module = Some(main_name.to_string());
            }
            break;
        }
    }

    fn apply_command_error(&mut self, lines: &[String]) {
        if let Some(err) = parse_err_code_line(lines) {
            if err.tainted {
                self.session.tainted = true;
            }
            let chip = map_err_code_chip(&err.code);
            let color = if err.code == "canceled" {
                CAUTION
            } else {
                DANGER
            };
            self.session.status_chip = Some((chip.to_string(), color));
        } else {
            self.session.status_chip = Some(("COMMAND FAILED".to_string(), DANGER));
        }
    }

    fn refresh_lifecycle_state(&mut self, silent: bool) {
        self.send_bridge_request("lcevents", PendingRequestKind::QueryEvents { silent });
        self.send_bridge_request("lcphase", PendingRequestKind::QueryPhase { silent });
    }

    fn spawn_session_armed_timeout(&self, generation: u64, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(ARMED_CONFIRM_TIMEOUT).await;
            let _ = this.update(cx, |view, cx| {
                if view.session.confirm.expire_armed(generation).is_some() {
                    view.session.status_chip = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    // ── Session UI Actions ──────────────────────────────────────────────────

    fn set_session_mode(&mut self, mode: SessionMode, cx: &mut Context<Self>) {
        if self.session.mode == mode || self.session.confirm.is_running_any() {
            return;
        }
        self.session.confirm.cancel_pending();
        self.session.mode = mode;
        self.session.status_chip = None;
        if mode == SessionMode::Attach && self.session.procs.is_empty() {
            if self.bridge_session.is_some() {
                self.request_procs_scan(cx);
            } else if matches!(self.probe_state, ProbeState::Live { .. })
                && !self.session.bridge_connecting
            {
                self.connect_bridge(Some(PendingAfterConnect::ScanProcs), cx);
            }
        }
        cx.notify();
    }

    fn request_procs_scan(&mut self, cx: &mut Context<Self>) {
        if self.session.procs_loading || self.session.confirm.is_running_any() {
            return;
        }
        if self.bridge_session.is_none() {
            self.session.procs_loading = true;
            self.connect_bridge(Some(PendingAfterConnect::ScanProcs), cx);
            return;
        }
        self.session.procs_loading = true;
        if self
            .send_bridge_request("lcprocs", PendingRequestKind::QueryProcs)
            .is_none()
        {
            self.session.procs_loading = false;
        }
        cx.notify();
    }

    fn select_attach_proc(&mut self, row: &ProcessRow, cx: &mut Context<Self>) {
        if self.session.confirm.is_running_any() {
            return;
        }
        self.session.confirm.cancel_pending();
        self.session.target_exe_check = None;
        self.session.attach_target = Some(AttachChoice::Pid {
            pid: row.pid,
            name: row.name.clone(),
        });
        self.session.status_chip = None;
        cx.notify();
    }

    fn browse_target_exe(&mut self, cx: &mut Context<Self>) {
        if self.session.confirm.is_running_any() {
            return;
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Select x64 EXE".into()),
        });
        cx.spawn(async move |this, cx| {
            let picked = match rx.await {
                Ok(Ok(Some(paths))) => paths.into_iter().next(),
                _ => None,
            };
            let Some(path) = picked else {
                return;
            };
            let check_path = path.clone();
            let check = cx
                .background_executor()
                .spawn(async move { validate_local_pe64(&check_path, false, false) })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.session.confirm.cancel_pending();
                if let LocalPeCheck::Invalid { chip, ref detail } = check {
                    view.session.status_chip = Some((chip.to_string(), DANGER));
                    view.session
                        .push_log(LineKind::Error, format!("[pe64] {detail}"));
                } else {
                    view.session.status_chip = None;
                }
                match view.session.mode {
                    SessionMode::Launch => {
                        view.session.target_exe = Some(path);
                        view.session.target_exe_check = Some(check);
                    }
                    SessionMode::Attach => {
                        let name = path_basename(&path);
                        view.session.attach_target = Some(AttachChoice::Name {
                            name,
                            path: Some(path),
                        });
                        view.session.target_exe_check = Some(check);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn browse_module_dll(&mut self, cx: &mut Context<Self>) {
        if self.session.confirm.is_running_any() {
            return;
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Select x64 DLL".into()),
        });
        cx.spawn(async move |this, cx| {
            let picked = match rx.await {
                Ok(Ok(Some(paths))) => paths.into_iter().next(),
                _ => None,
            };
            let Some(path) = picked else {
                return;
            };
            let check_path = path.clone();
            let check = cx
                .background_executor()
                .spawn(async move { validate_local_pe64(&check_path, true, true) })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.session.confirm.cancel_pending();
                if let LocalPeCheck::Invalid { chip, ref detail } = check {
                    view.session.status_chip = Some((chip.to_string(), DANGER));
                    view.session
                        .push_log(LineKind::Error, format!("[pe64] {detail}"));
                } else {
                    view.session.status_chip = None;
                }
                view.session.module_dll = Some(path);
                view.session.module_dll_check = Some(check);
                cx.notify();
            });
        })
        .detach();
    }

    fn clear_module_dll(&mut self, cx: &mut Context<Self>) {
        if self.session.confirm.is_running_any() {
            return;
        }
        self.session.confirm.cancel_pending();
        self.session.module_dll = None;
        self.session.module_dll_check = None;
        self.session.status_chip = None;
        cx.notify();
    }

    fn toggle_wait_ready(&mut self, cx: &mut Context<Self>) {
        if self.session.confirm.is_running_any() {
            return;
        }
        self.session.confirm.cancel_pending();
        self.session.wait_ready = !self.session.wait_ready;
        cx.notify();
    }

    fn on_session_confirm_clicked(&mut self, action: SessionAction, cx: &mut Context<Self>) {
        self.window_notice.clear();
        match self.session.confirm.click(action) {
            SessionClickDecision::Ignore => {}
            SessionClickDecision::StartDryRun { action, generation } => {
                self.start_session_dry_run(action, generation, cx);
            }
            SessionClickDecision::ArmDirectly { generation, .. } => {
                self.session.status_chip = Some(("CONFIRM STOP".to_string(), DANGER));
                self.spawn_session_armed_timeout(generation, cx);
                cx.notify();
            }
            SessionClickDecision::StartExecute {
                action,
                preview,
                generation,
            } => {
                self.start_session_execute(action, preview, generation, cx);
            }
        }
    }

    fn start_session_dry_run(
        &mut self,
        action: SessionAction,
        generation: u64,
        cx: &mut Context<Self>,
    ) {
        if self.bridge_session.is_none() {
            self.connect_bridge(
                Some(PendingAfterConnect::StartDryRun { action, generation }),
                cx,
            );
            return;
        }

        self.session.status_chip = Some(("DRY-RUN…".to_string(), MUTED));
        match action {
            SessionAction::StartTarget => {
                let cmd_res = match self.session.mode {
                    SessionMode::Launch => self
                        .session
                        .target_exe
                        .as_deref()
                        .ok_or_else(|| "no target executable selected".to_string())
                        .and_then(|p| build_lclaunch_cmd(p, true)),
                    SessionMode::Attach => self
                        .session
                        .attach_target
                        .as_ref()
                        .ok_or_else(|| "no attach target selected".to_string())
                        .and_then(|t| build_lcattach_cmd(t, true)),
                };
                match cmd_res {
                    Ok(cmd) => {
                        let with_module = self.session.module_dll.clone();
                        let wait_ready = self.session.wait_ready;
                        if self
                            .send_bridge_request(
                                &cmd,
                                PendingRequestKind::DryRunTarget {
                                    generation,
                                    with_module,
                                    wait_ready,
                                },
                            )
                            .is_none()
                        {
                            self.session.confirm.finish_dry_run(generation, None);
                        }
                    }
                    Err(err) => {
                        self.session.push_log(LineKind::Error, err);
                        self.session.status_chip =
                            Some(("INVALID TARGET PATH".to_string(), DANGER));
                        self.session.confirm.finish_dry_run(generation, None);
                    }
                }
            }
            SessionAction::LoadModule => {
                let cmd_res = self
                    .session
                    .module_dll
                    .as_deref()
                    .ok_or_else(|| "no module DLL selected".to_string())
                    .and_then(|p| build_lcload_cmd(p, self.session.wait_ready, None, true));
                match cmd_res {
                    Ok(cmd) => {
                        if self
                            .send_bridge_request(
                                &cmd,
                                PendingRequestKind::DryRunLoadOnly { generation },
                            )
                            .is_none()
                        {
                            self.session.confirm.finish_dry_run(generation, None);
                        }
                    }
                    Err(err) => {
                        self.session.push_log(LineKind::Error, err);
                        self.session.status_chip =
                            Some(("INVALID MODULE PATH".to_string(), DANGER));
                        self.session.confirm.finish_dry_run(generation, None);
                    }
                }
            }
            SessionAction::StopTarget => {
                self.session.confirm.finish_dry_run(generation, None);
            }
        }
        cx.notify();
    }

    fn start_session_execute(
        &mut self,
        action: SessionAction,
        preview: Option<DryRunSummary>,
        generation: u64,
        cx: &mut Context<Self>,
    ) {
        if self.bridge_session.is_none() {
            self.session.confirm.finish_run(generation);
            self.session.status_chip = Some(("BRIDGE OFFLINE".to_string(), DANGER));
            cx.notify();
            return;
        }

        match action {
            SessionAction::StartTarget => {
                let cmd_res = match self.session.mode {
                    SessionMode::Launch => self
                        .session
                        .target_exe
                        .as_deref()
                        .ok_or_else(|| "no target executable selected".to_string())
                        .and_then(|p| build_lclaunch_cmd(p, false)),
                    SessionMode::Attach => self
                        .session
                        .attach_target
                        .as_ref()
                        .ok_or_else(|| "no attach target selected".to_string())
                        .and_then(|t| build_lcattach_cmd(t, false)),
                };
                match cmd_res {
                    Ok(cmd) => {
                        self.session.cancel_sent = false;
                        self.session.phase = match self.session.mode {
                            SessionMode::Launch => SessionPhase::Launching,
                            SessionMode::Attach => SessionPhase::Establishing,
                        };
                        self.session.status_chip = Some((
                            self.session.phase.badge_label().to_string(),
                            CAUTION,
                        ));
                        let module_sha = preview.and_then(|p| p.module_sha_full);
                        let with_module = self.session.module_dll.clone();
                        let wait_ready = self.session.wait_ready;
                        if self
                            .send_bridge_request(
                                &cmd,
                                PendingRequestKind::ExecTarget {
                                    generation,
                                    with_module,
                                    module_sha,
                                    wait_ready,
                                },
                            )
                            .is_none()
                        {
                            self.session.confirm.finish_run(generation);
                            self.session.phase = SessionPhase::Idle;
                        }
                    }
                    Err(err) => {
                        self.session.push_log(LineKind::Error, err);
                        self.session.status_chip =
                            Some(("INVALID TARGET PATH".to_string(), DANGER));
                        self.session.confirm.finish_run(generation);
                    }
                }
            }
            SessionAction::LoadModule => {
                let sha = preview.and_then(|p| p.module_sha_full);
                let wait_ready = self.session.wait_ready;
                let cmd_res = self
                    .session
                    .module_dll
                    .as_deref()
                    .ok_or_else(|| "no module DLL selected".to_string())
                    .and_then(|p| build_lcload_cmd(p, wait_ready, sha.as_deref(), false));
                match cmd_res {
                    Ok(cmd) => {
                        self.session.cancel_sent = false;
                        self.session.phase = if wait_ready {
                            SessionPhase::WaitingReady
                        } else {
                            SessionPhase::LoadingModule
                        };
                        self.session.status_chip = Some((
                            self.session.phase.badge_label().to_string(),
                            CAUTION,
                        ));
                        if self
                            .send_bridge_request(&cmd, PendingRequestKind::ExecLoad { generation })
                            .is_none()
                        {
                            self.session.confirm.finish_run(generation);
                            self.refresh_lifecycle_state(true);
                        }
                    }
                    Err(err) => {
                        self.session.push_log(LineKind::Error, err);
                        self.session.status_chip =
                            Some(("INVALID MODULE PATH".to_string(), DANGER));
                        self.session.confirm.finish_run(generation);
                    }
                }
            }
            SessionAction::StopTarget => {
                self.execute_teardown(Some(generation), cx);
            }
        }
        cx.notify();
    }

    fn execute_teardown(&mut self, generation: Option<u64>, cx: &mut Context<Self>) {
        if self.session.teardown_in_flight {
            return;
        }
        self.session.confirm.cancel_pending();
        self.session.teardown_in_flight = true;
        self.session.phase = SessionPhase::TearingDown;
        self.session.status_chip = Some(("CLEANING…".to_string(), CAUTION));
        if self
            .send_bridge_request("lcteardown", PendingRequestKind::ExecTeardown { generation })
            .is_none()
        {
            self.session.teardown_in_flight = false;
            if let Some(run_gen) = generation {
                self.session.confirm.finish_run(run_gen);
            }
        }
        cx.notify();
    }

    fn send_live_cancel(&mut self, cx: &mut Context<Self>) {
        if self.session.cancel_sent || self.bridge_session.is_none() {
            return;
        }
        self.session.cancel_sent = true;
        self.session.status_chip = Some(("CANCELING…".to_string(), CAUTION));
        let _ = self.send_bridge_request("lccancel", PendingRequestKind::ExecCancel);
        cx.notify();
    }

    // ── Session Page Rendering ──────────────────────────────────────────────

    pub(crate) fn render_session(&self, cx: &Context<Self>) -> Div {
        let context_card = if self.session.phase.is_waiting() {
            self.render_session_waiting_card(cx)
        } else {
            match self.session.phase {
                SessionPhase::Idle | SessionPhase::Closed => self.render_session_idle_card(cx),
                SessionPhase::SessionReady => self.render_session_ready_card(cx),
                SessionPhase::Active => self.render_session_active_card(cx),
                SessionPhase::TargetExited | SessionPhase::Faulted => {
                    self.render_session_terminal_card(cx)
                }
                _ => self.render_session_waiting_card(cx),
            }
        };

        column()
            .flex_1()
            .min_h_0()
            .gap(px(8.0))
            .child(self.render_phase_rail())
            .child(self.render_session_status_strip(cx))
            .child(
                div()
                    .id("session-card-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(context_card),
            )
            .child(self.render_session_log_drawer(cx))
    }

    fn render_phase_rail(&self) -> Div {
        let nodes = phase_rail_states(self.session.phase, self.session.has_loaded_module());
        let mut strip = row()
            .flex_none()
            .w_full()
            .px(px(8.0))
            .py(px(6.0))
            .border_1()
            .border_color(rgb(BORDER))
            .bg(rgb(SURFACE))
            .gap(px(6.0));

        for (idx, (node, state)) in nodes.into_iter().enumerate() {
            if idx > 0 {
                let conn_color = match state {
                    RailNodeState::Done | RailNodeState::Current => ACCENT,
                    RailNodeState::Warning => CAUTION,
                    RailNodeState::Error => DANGER,
                    RailNodeState::Pending => BORDER,
                };
                strip = strip.child(div().flex_1().h(px(1.0)).bg(rgb(conn_color)));
            }

            let (dot_color, text_color, bg_color, border_color) = match state {
                RailNodeState::Done => (ACCENT, TEXT, SURFACE, SURFACE),
                RailNodeState::Current => (ACCENT, ACCENT, ACCENT_SURFACE, ACCENT),
                RailNodeState::Pending => (BORDER, MUTED, SURFACE, SURFACE),
                RailNodeState::Warning => (CAUTION, CAUTION, SURFACE, CAUTION),
                RailNodeState::Error => (DANGER, DANGER, SURFACE, DANGER),
            };

            strip = strip.child(
                row()
                    .flex_none()
                    .gap(px(4.0))
                    .px(px(4.0))
                    .py(px(2.0))
                    .border_1()
                    .border_color(rgb(border_color))
                    .bg(rgb(bg_color))
                    .child(div().flex_none().size(px(5.0)).bg(rgb(dot_color)))
                    .child(
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(9.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(text_color))
                            .child(node.label()),
                    ),
            );
        }

        strip
    }

    fn render_session_status_strip(&self, cx: &Context<Self>) -> Div {
        let mut left = row()
            .flex_1()
            .min_w_0()
            .flex_wrap()
            .gap(px(4.0))
            .child(badge(
                self.session.phase.badge_label(),
                self.session.phase.badge_color(),
            ));

        if self.session.tainted {
            left = left.child(badge("TAINTED", DANGER));
        }

        if let Some((chip, color)) = &self.session.status_chip {
            left = left.child(badge(chip.clone(), *color));
        }

        let right = if self.session.bridge_connecting {
            badge("BRIDGE…", MUTED).into_any_element()
        } else if self.session.bridge_connected {
            if self.session.is_lifecycle_active() {
                badge("BRIDGE ON", ACCENT).into_any_element()
            } else {
                self.compact_button(
                    "session-bridge-off",
                    "BRIDGE ON",
                    false,
                    false,
                    true,
                    |view, _, cx| view.disconnect_idle_bridge(cx),
                    cx,
                )
                .h(px(20.0))
                .px(px(6.0))
                .font_family(FONT_MONO)
                .text_size(px(9.0))
                .text_color(rgb(ACCENT))
                .into_any_element()
            }
        } else {
            self.compact_button(
                "session-bridge-connect",
                "CONNECT",
                false,
                false,
                !self.closing_bridge,
                |view, _, cx| view.connect_bridge(None, cx),
                cx,
            )
            .h(px(20.0))
            .px(px(6.0))
            .font_family(FONT_MONO)
            .text_size(px(9.0))
            .into_any_element()
        };

        row()
            .flex_none()
            .justify_between()
            .gap(px(6.0))
            .child(left)
            .child(right)
    }

    fn render_session_idle_card(&self, cx: &Context<Self>) -> Div {
        let launch_active = self.session.mode == SessionMode::Launch;
        let attach_active = self.session.mode == SessionMode::Attach;
        let controls_enabled = !self.session.confirm.is_running_any() && !self.closing_bridge;

        let mode_row = row()
            .gap(px(6.0))
            .child(
                self.compact_button(
                    "session-mode-launch",
                    "LAUNCH",
                    launch_active,
                    false,
                    controls_enabled,
                    |view, _, cx| view.set_session_mode(SessionMode::Launch, cx),
                    cx,
                )
                .flex_1()
                .h(px(26.0))
                .font_family(FONT_MONO)
                .text_size(px(10.0)),
            )
            .child(
                self.compact_button(
                    "session-mode-attach",
                    "ATTACH",
                    attach_active,
                    false,
                    controls_enabled,
                    |view, _, cx| view.set_session_mode(SessionMode::Attach, cx),
                    cx,
                )
                .flex_1()
                .h(px(26.0))
                .font_family(FONT_MONO)
                .text_size(px(10.0)),
            );

        let target_section = if launch_active {
            let exe_text = self
                .session
                .target_exe
                .as_deref()
                .map(|p| truncate_chars(&path_basename(p), 28))
                .unwrap_or_else(|| "NONE".to_string());
            let pe_badge = self.session.target_exe_check.as_ref().map(|c| {
                badge(c.chip(), if c.is_valid() { ACCENT } else { DANGER })
            });

            column()
                .gap(px(4.0))
                .child(
                    row()
                        .justify_between()
                        .gap(px(6.0))
                        .child(meta("TARGET EXE"))
                        .when_some(pe_badge, |r, b| r.child(b)),
                )
                .child(
                    row()
                        .gap(px(6.0))
                        .child(value_box(exe_text))
                        .child(
                            self.compact_button(
                                "session-browse-exe",
                                "BROWSE",
                                false,
                                false,
                                controls_enabled,
                                |view, _, cx| view.browse_target_exe(cx),
                                cx,
                            )
                            .h(px(26.0))
                            .px(px(8.0))
                            .font_family(FONT_MONO)
                            .text_size(px(10.0)),
                        ),
                )
        } else {
            let selected_text = self
                .session
                .attach_target
                .as_ref()
                .map(AttachChoice::display_short)
                .unwrap_or_else(|| "NONE".to_string());
            let pe_badge = self.session.target_exe_check.as_ref().map(|c| {
                badge(c.chip(), if c.is_valid() { ACCENT } else { DANGER })
            });

            let proc_list = self.render_attach_proc_list(cx);

            column()
                .gap(px(4.0))
                .child(
                    row()
                        .justify_between()
                        .gap(px(6.0))
                        .child(meta("TARGET PROCESS"))
                        .child(
                            row()
                                .gap(px(4.0))
                                .when_some(pe_badge, |r, b| r.child(b))
                                .child(
                                    self.compact_button(
                                        "session-scan-procs",
                                        if self.session.procs_loading {
                                            "SCAN…"
                                        } else {
                                            "PROCS"
                                        },
                                        false,
                                        false,
                                        controls_enabled && !self.session.procs_loading,
                                        |view, _, cx| view.request_procs_scan(cx),
                                        cx,
                                    )
                                    .h(px(20.0))
                                    .px(px(6.0))
                                    .font_family(FONT_MONO)
                                    .text_size(px(9.0)),
                                )
                                .child(
                                    self.compact_button(
                                        "session-browse-attach",
                                        "BROWSE",
                                        false,
                                        false,
                                        controls_enabled,
                                        |view, _, cx| view.browse_target_exe(cx),
                                        cx,
                                    )
                                    .h(px(20.0))
                                    .px(px(6.0))
                                    .font_family(FONT_MONO)
                                    .text_size(px(9.0)),
                                ),
                        ),
                )
                .child(value_box(selected_text))
                .child(proc_list)
        };

        let module_section = self.render_module_picker_section(controls_enabled, cx);

        let armed = self.session.confirm.is_armed(SessionAction::StartTarget);
        let previewing = self.session.confirm.is_previewing(SessionAction::StartTarget);
        let pending = self.session.confirm.is_pending_for(SessionAction::StartTarget);
        let action_enabled =
            self.session.can_start_target() && !previewing && !self.closing_bridge;

        let action_label = if previewing {
            "DRY-RUN…"
        } else if armed {
            "RUN"
        } else if launch_active {
            "LAUNCH"
        } else {
            "ATTACH"
        };

        let preview_strip = self
            .session
            .confirm
            .armed_preview()
            .filter(|_| armed)
            .map(render_dry_run_preview_strip);

        let primary_btn = self
            .compact_button(
                "session-primary-action",
                action_label,
                true,
                false,
                action_enabled,
                |view, _, cx| view.on_session_confirm_clicked(SessionAction::StartTarget, cx),
                cx,
            )
            .w_full();

        column()
            .p(px(10.0))
            .border_1()
            .border_color(rgb(BORDER))
            .bg(rgb(SURFACE))
            .gap(px(8.0))
            .child(mode_row)
            .child(target_section)
            .child(module_section)
            .when_some(preview_strip, |card, strip| card.child(strip))
            .child(
                div()
                    .w_full()
                    .when(pending, |d| {
                        d.on_mouse_down_out(cx.listener(|this, _, _, cx| {
                            this.session_cancel_pending(cx);
                        }))
                    })
                    .child(primary_btn),
            )
    }

    fn render_attach_proc_list(&self, cx: &Context<Self>) -> Stateful<Div> {
        let selected_pid = match self.session.attach_target {
            Some(AttachChoice::Pid { pid, .. }) => Some(pid),
            _ => None,
        };

        let mut list = div()
            .id("session-procs-list")
            .h(px(84.0))
            .w_full()
            .overflow_y_scroll()
            .track_scroll(&self.session.procs_scroll)
            .border_1()
            .border_color(rgb(0x1a1a1a))
            .bg(rgb(0x050505))
            .flex()
            .flex_col();

        if self.session.procs.is_empty() {
            let empty_text = if self.session.procs_loading {
                "Scanning…"
            } else if self.session.bridge_connected {
                "No x64 processes"
            } else {
                "Press PROCS or BROWSE"
            };
            list = list.child(div().p(px(6.0)).child(meta(empty_text)));
            return list;
        }

        for (idx, proc_row) in self.session.procs.iter().enumerate() {
            let is_sel = selected_pid == Some(proc_row.pid);
            let row_clone = proc_row.clone();
            let access_color = if proc_row.access == "ok" {
                ACCENT
            } else {
                CAUTION
            };

            list = list.child(
                div()
                    .id(("session-proc-row", idx))
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(6.0))
                    .px(px(6.0))
                    .py(px(3.0))
                    .bg(rgb(if is_sel { ACCENT_SURFACE } else { 0x050505 }))
                    .border_b_1()
                    .border_color(rgb(0x141414))
                    .cursor_pointer()
                    .hover(move |s| {
                        s.bg(rgb(if is_sel {
                            ACCENT_SURFACE
                        } else {
                            SURFACE_HOVER
                        }))
                    })
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.select_attach_proc(&row_clone, cx);
                    }))
                    .child(
                        row()
                            .flex_1()
                            .min_w_0()
                            .gap(px(6.0))
                            .child(
                                meta(format!("{:>6}", proc_row.pid))
                                    .flex_none()
                                    .text_color(rgb(if is_sel { ACCENT } else { MUTED })),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .font_family(FONT_MONO)
                                    .text_size(px(10.0))
                                    .text_color(rgb(if is_sel { ACCENT } else { TEXT }))
                                    .child(truncate_chars(&proc_row.name, 26)),
                            ),
                    )
                    .child(
                        meta(proc_row.access.to_ascii_uppercase())
                            .flex_none()
                            .text_color(rgb(access_color)),
                    ),
            );
        }

        list
    }

    fn render_module_picker_section(&self, enabled: bool, cx: &Context<Self>) -> Div {
        let dll_text = self
            .session
            .module_dll
            .as_deref()
            .map(|p| truncate_chars(&path_basename(p), 24))
            .unwrap_or_else(|| "OPTIONAL".to_string());
        let has_dll = self.session.module_dll.is_some();

        let mut badges = row().gap(px(4.0));
        if let Some(ref check) = self.session.module_dll_check {
            badges = badges.child(badge(
                check.chip(),
                if check.is_valid() { ACCENT } else { DANGER },
            ));
            if let Some(sha) = check.sha_prefix() {
                badges = badges.child(badge(format!("SHA {sha}"), MUTED));
            }
        }
        if self.session.wait_ready {
            badges = badges.child(badge("WAIT-RDY", CAUTION));
        }

        let opt_toggle_label = if self.session.options_expanded {
            "▾ WAIT READY"
        } else {
            "▸ WAIT READY"
        };

        column()
            .gap(px(4.0))
            .child(
                row()
                    .justify_between()
                    .gap(px(6.0))
                    .child(meta("MODULE DLL"))
                    .child(badges),
            )
            .child(
                row()
                    .gap(px(6.0))
                    .child(value_box(dll_text))
                    .child(
                        self.compact_button(
                            "session-browse-dll",
                            "BROWSE",
                            false,
                            false,
                            enabled,
                            |view, _, cx| view.browse_module_dll(cx),
                            cx,
                        )
                        .h(px(26.0))
                        .px(px(8.0))
                        .font_family(FONT_MONO)
                        .text_size(px(10.0)),
                    )
                    .when(has_dll, |r| {
                        r.child(
                            self.compact_button(
                                "session-clear-dll",
                                "×",
                                false,
                                false,
                                enabled,
                                |view, _, cx| view.clear_module_dll(cx),
                                cx,
                            )
                            .h(px(26.0))
                            .w(px(26.0))
                            .px(px(0.0)),
                        )
                    }),
            )
            .child(
                row()
                    .justify_between()
                    .gap(px(6.0))
                    .child(
                        self.compact_button(
                            "session-options-toggle",
                            opt_toggle_label,
                            false,
                            false,
                            enabled,
                            |view, _, cx| {
                                view.session.options_expanded = !view.session.options_expanded;
                                cx.notify();
                            },
                            cx,
                        )
                        .h(px(20.0))
                        .px(px(0.0))
                        .border_0()
                        .bg(rgb(SURFACE))
                        .font_family(FONT_MONO)
                        .text_size(px(9.0))
                        .text_color(rgb(MUTED)),
                    )
                    .when(self.session.options_expanded, |r| {
                        r.child(
                            self.compact_button(
                                "session-wait-ready-btn",
                                if self.session.wait_ready {
                                    "WAIT READY: ON"
                                } else {
                                    "WAIT READY: OFF"
                                },
                                false,
                                false,
                                enabled,
                                |view, _, cx| view.toggle_wait_ready(cx),
                                cx,
                            )
                            .h(px(20.0))
                            .px(px(6.0))
                            .font_family(FONT_MONO)
                            .text_size(px(9.0))
                            .text_color(rgb(if self.session.wait_ready {
                                CAUTION
                            } else {
                                TEXT_SECONDARY
                            })),
                        )
                    }),
            )
    }

    fn render_session_waiting_card(&self, cx: &Context<Self>) -> Div {
        let can_cancel = !self.session.cancel_sent
            && self.session.phase != SessionPhase::TearingDown
            && self.bridge_session.is_some();

        let target_label = self
            .session
            .pid
            .map(|p| format!("PID {p}"))
            .or_else(|| {
                self.session
                    .target_exe
                    .as_deref()
                    .map(|p| truncate_chars(&path_basename(p), 28))
            })
            .or_else(|| {
                self.session
                    .attach_target
                    .as_ref()
                    .map(AttachChoice::display_short)
            })
            .unwrap_or_else(|| "—".to_string());

        column()
            .p(px(10.0))
            .border_1()
            .border_color(rgb(BORDER))
            .bg(rgb(SURFACE))
            .gap(px(8.0))
            .child(meta("IN PROGRESS"))
            .child(
                column()
                    .border_1()
                    .border_color(rgb(0x1a1a1a))
                    .bg(rgb(0x050505))
                    .child(kv_row("PHASE", self.session.phase.badge_label(), true))
                    .child(kv_row("TARGET", target_label, false)),
            )
            .child(
                self.compact_button(
                    "session-cancel-wait",
                    if self.session.cancel_sent {
                        "CANCELING…"
                    } else {
                        "CANCEL"
                    },
                    false,
                    true,
                    can_cancel,
                    |view, _, cx| view.send_live_cancel(cx),
                    cx,
                )
                .w_full(),
            )
    }

    fn render_session_ready_card(&self, cx: &Context<Self>) -> Div {
        let controls_enabled =
            !self.session.confirm.is_running_any() && !self.session.teardown_in_flight;

        let load_armed = self.session.confirm.is_armed(SessionAction::LoadModule);
        let load_previewing = self.session.confirm.is_previewing(SessionAction::LoadModule);
        let load_pending = self.session.confirm.is_pending_for(SessionAction::LoadModule);
        let load_enabled = self.session.can_load_module() && !load_previewing;
        let load_label = if load_previewing {
            "DRY-RUN…"
        } else if load_armed {
            "RUN"
        } else {
            "LOAD"
        };

        let preview_strip = self
            .session
            .confirm
            .armed_preview()
            .filter(|_| load_armed)
            .map(render_dry_run_preview_strip);

        let load_btn = self
            .compact_button(
                "session-load-module",
                load_label,
                true,
                false,
                load_enabled,
                |view, _, cx| view.on_session_confirm_clicked(SessionAction::LoadModule, cx),
                cx,
            )
            .w_full();

        let stop_or_detach = self.render_stop_or_detach_control(controls_enabled, cx);

        column()
            .p(px(10.0))
            .border_1()
            .border_color(rgb(BORDER))
            .bg(rgb(SURFACE))
            .gap(px(8.0))
            .child(meta("SESSION READY"))
            .child(self.render_live_session_kv_table(false))
            .child(self.render_module_picker_section(controls_enabled, cx))
            .when_some(preview_strip, |card, strip| card.child(strip))
            .child(
                row()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .when(load_pending, |d| {
                                d.on_mouse_down_out(cx.listener(|this, _, _, cx| {
                                    this.session_cancel_pending(cx);
                                }))
                            })
                            .child(load_btn),
                    )
                    .child(stop_or_detach),
            )
    }

    fn render_session_active_card(&self, cx: &Context<Self>) -> Div {
        let controls_enabled =
            !self.session.confirm.is_running_any() && !self.session.teardown_in_flight;
        let stop_or_detach = self.render_stop_or_detach_control(controls_enabled, cx);

        column()
            .p(px(10.0))
            .border_1()
            .border_color(rgb(BORDER))
            .bg(rgb(SURFACE))
            .gap(px(8.0))
            .child(meta("ACTIVE SESSION"))
            .child(self.render_live_session_kv_table(true))
            .child(stop_or_detach)
    }

    fn render_session_terminal_card(&self, cx: &Context<Self>) -> Div {
        let is_faulted = self.session.phase == SessionPhase::Faulted;
        let pid_str = self
            .session
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "—".to_string());
        let exit_str = self
            .session
            .exit_code
            .clone()
            .unwrap_or_else(|| "—".to_string());

        column()
            .p(px(10.0))
            .border_1()
            .border_color(rgb(if is_faulted { DANGER } else { CAUTION }))
            .bg(rgb(SURFACE))
            .gap(px(8.0))
            .child(meta(if is_faulted {
                "SESSION FAULTED"
            } else {
                "TARGET EXITED"
            }))
            .child(
                column()
                    .border_1()
                    .border_color(rgb(0x1a1a1a))
                    .bg(rgb(0x050505))
                    .child(kv_row("PID", pid_str, true))
                    .child(kv_row("EXIT CODE", exit_str, false)),
            )
            .child(
                self.compact_button(
                    "session-cleanup",
                    "CLEANUP",
                    true,
                    false,
                    !self.session.teardown_in_flight && self.bridge_session.is_some(),
                    |view, _, cx| view.execute_teardown(None, cx),
                    cx,
                )
                .w_full(),
            )
    }

    fn render_stop_or_detach_control(&self, enabled: bool, cx: &Context<Self>) -> Div {
        if self.session.launched_by_controller {
            let stop_armed = self.session.confirm.is_armed(SessionAction::StopTarget);
            let stop_pending = self.session.confirm.is_pending_for(SessionAction::StopTarget);
            let btn = self
                .compact_button(
                    "session-stop",
                    if stop_armed { "CONFIRM STOP" } else { "STOP" },
                    stop_armed,
                    true,
                    enabled,
                    |view, _, cx| view.on_session_confirm_clicked(SessionAction::StopTarget, cx),
                    cx,
                )
                .min_w(px(96.0));
            div()
                .flex_none()
                .when(stop_pending, |d| {
                    d.on_mouse_down_out(cx.listener(|this, _, _, cx| {
                        this.session_cancel_pending(cx);
                    }))
                })
                .child(btn)
        } else {
            let btn = self
                .compact_button(
                    "session-detach",
                    "DETACH",
                    false,
                    false,
                    enabled,
                    |view, _, cx| view.execute_teardown(None, cx),
                    cx,
                )
                .min_w(px(88.0));
            div().flex_none().child(btn)
        }
    }

    fn render_live_session_kv_table(&self, include_module: bool) -> Div {
        let pid_str = self
            .session
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "—".to_string());
        let cr3_str = self
            .session
            .cr3
            .clone()
            .unwrap_or_else(|| "—".to_string());
        let main_str = self
            .session
            .main_module
            .as_deref()
            .map(|s| truncate_chars(s, 28))
            .unwrap_or_else(|| "—".to_string());
        let origin_str = if self.session.launched_by_controller {
            "LAUNCHED"
        } else {
            "ATTACHED"
        };

        let mut table = column()
            .border_1()
            .border_color(rgb(0x1a1a1a))
            .bg(rgb(0x050505))
            .child(kv_row("PID", pid_str, true))
            .child(kv_row("CR3", cr3_str, true))
            .child(kv_row("MAIN", main_str, true))
            .child(kv_row("ORIGIN", origin_str, include_module));

        if include_module {
            let mod_str = self
                .session
                .loaded_module_name
                .as_deref()
                .map(|n| truncate_chars(n, 28))
                .unwrap_or_else(|| format!("{} loaded", self.session.loaded_module_count));
            table = table.child(kv_row("MODULE", mod_str, false));
        }

        table
    }

    fn render_session_log_drawer(&self, cx: &Context<Self>) -> Div {
        let count = self.session.log_lines.len();
        let toggle_label = if self.session.log_expanded {
            format!("▾ LOG ({count})")
        } else {
            format!("▸ LOG ({count})")
        };

        let header = row()
            .justify_between()
            .gap(px(6.0))
            .child(
                self.compact_button(
                    "session-log-toggle",
                    toggle_label,
                    false,
                    false,
                    true,
                    |view, _, cx| {
                        view.session.log_expanded = !view.session.log_expanded;
                        cx.notify();
                    },
                    cx,
                )
                .h(px(22.0))
                .px(px(0.0))
                .border_0()
                .bg(rgb(CANVAS))
                .font_family(FONT_MONO)
                .text_size(px(10.0))
                .text_color(rgb(MUTED)),
            )
            .when(self.session.log_expanded && count > 0, |r| {
                r.child(
                    self.compact_button(
                        "session-log-clear",
                        "CLEAR",
                        false,
                        false,
                        true,
                        |view, _, cx| {
                            view.session.log_lines.clear();
                            cx.notify();
                        },
                        cx,
                    )
                    .h(px(20.0))
                    .px(px(6.0))
                    .font_family(FONT_MONO)
                    .text_size(px(9.0))
                    .text_color(rgb(MUTED)),
                )
            });

        let mut drawer = column()
            .flex_none()
            .gap(px(4.0))
            .pt(px(4.0))
            .border_t_1()
            .border_color(rgb(0x1a1a1a))
            .child(header);

        if self.session.log_expanded {
            let pane = div()
                .id("session-log-scroll")
                .h(px(110.0))
                .w_full()
                .overflow_y_scroll()
                .track_scroll(&self.session.log_scroll)
                .border_1()
                .border_color(rgb(BORDER))
                .bg(rgb(0x050505))
                .px(px(8.0))
                .py(px(6.0))
                .flex()
                .flex_col()
                .gap(px(2.0))
                .font_family(FONT_MONO)
                .text_size(px(10.0))
                .line_height(px(14.0))
                .when(self.session.log_lines.is_empty(), |p| {
                    p.child(message("No bridge logs", MUTED).font_family(FONT_MONO).text_size(px(10.0)))
                })
                .children(self.session.log_lines.iter().map(|line| {
                    let color = match line.kind {
                        LineKind::Stdout => TEXT,
                        LineKind::Stderr | LineKind::Error => DANGER,
                        LineKind::System => MUTED,
                        LineKind::Success => ACCENT,
                    };
                    div()
                        .w_full()
                        .text_color(rgb(color))
                        .child(if line.text.is_empty() {
                            " ".to_string()
                        } else {
                            line.text.clone()
                        })
                }));
            drawer = drawer.child(pane);
        }

        drawer
    }
}

fn value_box(text: String) -> Div {
    div()
        .flex_1()
        .min_w_0()
        .h(px(26.0))
        .px(px(8.0))
        .flex()
        .items_center()
        .border_1()
        .border_color(rgb(BORDER))
        .bg(rgb(0x050505))
        .font_family(FONT_MONO)
        .text_size(px(10.0))
        .text_color(rgb(TEXT_SECONDARY))
        .child(text)
}

fn kv_row(label: &'static str, value: impl Into<SharedString>, border_bottom: bool) -> Div {
    row()
        .gap(px(8.0))
        .px(px(8.0))
        .py(px(4.0))
        .when(border_bottom, |r| {
            r.border_b_1().border_color(rgb(0x1a1a1a))
        })
        .child(meta(label).flex_none().w(px(72.0)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .font_family(FONT_MONO)
                .text_size(px(10.0))
                .text_color(rgb(TEXT))
                .child(value.into()),
        )
}

fn render_dry_run_preview_strip(summary: &DryRunSummary) -> Div {
    row()
        .flex_wrap()
        .gap(px(4.0))
        .px(px(6.0))
        .py(px(4.0))
        .border_1()
        .border_color(rgb(CAUTION))
        .bg(rgb(0x050505))
        .child(badge("DRY-RUN OK", CAUTION))
        .children(
            summary
                .preview_badges()
                .into_iter()
                .map(|tok| badge(tok, TEXT_SECONDARY)),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_pe(machine: u16, opt_magic: u16, characteristics: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 0x100];
        buf[0] = b'M';
        buf[1] = b'Z';
        let lfanew: u32 = 0x80;
        buf[0x3C..0x40].copy_from_slice(&lfanew.to_le_bytes());
        let off = lfanew as usize;
        buf[off..off + 4].copy_from_slice(b"PE\0\0");
        buf[off + 4..off + 6].copy_from_slice(&machine.to_le_bytes());
        buf[off + 20..off + 22].copy_from_slice(&0x00F0u16.to_le_bytes());
        buf[off + 22..off + 24].copy_from_slice(&characteristics.to_le_bytes());
        buf[off + 24..off + 26].copy_from_slice(&opt_magic.to_le_bytes());
        buf
    }

    #[test]
    fn local_pe64_validation_distinguishes_exe_dll_x86_and_corrupt_images() {
        let x64_exe = synthetic_pe(0x8664, 0x020B, 0x0022);
        let x64_dll = synthetic_pe(0x8664, 0x020B, 0x2022);
        let x86_exe = synthetic_pe(0x014C, 0x010B, 0x0102);
        let arm64_exe = synthetic_pe(0xAA64, 0x020B, 0x0022);
        let pe32_amd64 = synthetic_pe(0x8664, 0x010B, 0x0022);

        assert_eq!(validate_pe64_slice(&x64_exe, false), Ok(false));
        assert_eq!(validate_pe64_slice(&x64_exe, true), Err("NOT A DLL"));
        assert_eq!(validate_pe64_slice(&x64_dll, true), Ok(true));
        assert_eq!(validate_pe64_slice(&x64_dll, false), Err("NOT AN EXE"));
        assert_eq!(validate_pe64_slice(&x86_exe, false), Err("X86 UNSUPPORTED"));
        assert_eq!(
            validate_pe64_slice(&arm64_exe, false),
            Err("ARM64 UNSUPPORTED")
        );
        assert_eq!(validate_pe64_slice(&pe32_amd64, false), Err("NOT PE32+"));
        assert_eq!(validate_pe64_slice(b"not a pe", false), Err("NOT PE IMAGE"));

        // Verify disk seek validator on the real embedded palepale-v-rs.exe and hyperv-attachment.dll.
        let staged_exe = crate::embedded::EMBEDDED_ARTIFACTS
            .stage_usermode_exe()
            .expect("stage embedded palepale-v-rs.exe");
        assert!(validate_local_pe64(&staged_exe, false, false).is_valid());
        assert_eq!(
            validate_local_pe64(&staged_exe, true, false).chip(),
            "NOT A DLL"
        );
    }

    #[test]
    fn session_confirm_transitions_dry_run_preview_armed_running_and_stop() {
        let mut sm = SessionConfirm::new();
        assert!(!sm.is_pending());
        assert!(!sm.is_running_any());

        // 1. StartTarget: Click 1 -> Previewing (--dry-run).
        let SessionClickDecision::StartDryRun {
            action,
            generation: g1,
        } = sm.click(SessionAction::StartTarget)
        else {
            panic!("first StartTarget click must trigger dry-run");
        };
        assert_eq!(action, SessionAction::StartTarget);
        assert!(sm.is_previewing(SessionAction::StartTarget));
        // Duplicate click while previewing is ignored.
        assert_eq!(
            sm.click(SessionAction::StartTarget),
            SessionClickDecision::Ignore
        );

        // Failed dry-run returns to Idle without arming.
        assert_eq!(sm.finish_dry_run(g1, None), None);
        assert!(!sm.is_pending());

        // Successful dry-run arms with preview summary.
        let SessionClickDecision::StartDryRun { generation: g2, .. } =
            sm.click(SessionAction::StartTarget)
        else {
            panic!("StartTarget click must preview");
        };
        let summary = DryRunSummary {
            arch: "x64".to_string(),
            policy: "KILL-ON-CLOSE".to_string(),
            module_sha_prefix: Some("deadbeef".to_string()),
            module_sha_full: Some("deadbeef".repeat(8)),
            ready_wait: Some(false),
        };
        let armed_gen = sm
            .finish_dry_run(g2, Some(summary.clone()))
            .expect("dry-run success must arm");
        assert!(sm.is_armed(SessionAction::StartTarget));
        assert_eq!(sm.armed_preview(), Some(&summary));
        assert_eq!(
            summary.preview_badges(),
            vec!["X64", "SHA deadbeef", "KILL-ON-CLOSE", "NO-WAIT"]
        );

        // 2nd click while armed transitions to Running and hands back the preview.
        let SessionClickDecision::StartExecute {
            action: exec_act,
            preview: exec_prev,
            generation: run_gen,
        } = sm.click(SessionAction::StartTarget)
        else {
            panic!("second click while armed must execute");
        };
        assert_eq!(exec_act, SessionAction::StartTarget);
        assert_eq!(exec_prev, Some(summary));
        assert!(sm.is_running_any());
        // Cannot cancel or expire while Running.
        assert_eq!(sm.cancel_pending(), None);
        assert_eq!(sm.expire_armed(armed_gen), None);
        assert!(sm.finish_run(run_gen));
        assert!(!sm.is_running_any());

        // Destructive StopTarget arms immediately on click 1, executes on click 2.
        let SessionClickDecision::ArmDirectly {
            action: stop_act,
            generation: stop_arm,
        } = sm.click(SessionAction::StopTarget)
        else {
            panic!("first StopTarget click must arm destructive confirm");
        };
        assert_eq!(stop_act, SessionAction::StopTarget);
        assert!(sm.is_armed(SessionAction::StopTarget));

        // Expiry disarms cleanly.
        assert_eq!(sm.expire_armed(stop_arm), Some(SessionAction::StopTarget));
        assert!(!sm.is_armed(SessionAction::StopTarget));

        // Re-arm and confirm executes StopTarget.
        let SessionClickDecision::ArmDirectly { .. } = sm.click(SessionAction::StopTarget) else {
            panic!("re-arm stop");
        };
        let SessionClickDecision::StartExecute {
            action: stop_exec,
            generation: stop_run,
            ..
        } = sm.click(SessionAction::StopTarget)
        else {
            panic!("second stop click must execute");
        };
        assert_eq!(stop_exec, SessionAction::StopTarget);
        assert!(sm.finish_run(stop_run));
    }

    #[test]
    fn phase_rail_and_lcphase_lcevents_lcprocs_parsers_update_state_accurately() {
        let mut st = SessionState::new();
        assert!(!st.is_lifecycle_active());
        assert_eq!(
            phase_rail_states(st.phase, false),
            [
                (RailNode::Target, RailNodeState::Current),
                (RailNode::Session, RailNodeState::Pending),
                (RailNode::Module, RailNodeState::Pending),
                (RailNode::Active, RailNodeState::Pending),
            ]
        );

        let lcphase_lines = vec![
            "lifecycle: phase=SessionReady launched=true pid=4242 primary_tid=4244 creation_time=0x1122 tainted=false exit_code=none".to_string(),
            "session: active pid=4242 cr3=0x0000000123456000 eprocess=0xfffffa8000112233 creation_time=0x1122".to_string(),
            "main_module: 'TargetApp.exe' base=0x00007FF700000000 size=0x40000 path='C:\\Apps\\TargetApp.exe'".to_string(),
            "counts: modules=12 regions=0 loaded_modules=0 thread_guard=none".to_string(),
            "ready_events: none".to_string(),
            "stop_events: none".to_string(),
        ];
        let snap = parse_lcphase_output(&lcphase_lines).expect("parse lcphase");
        st.apply_snapshot(snap);
        assert!(st.is_lifecycle_active());
        assert_eq!(st.phase, SessionPhase::SessionReady);
        assert!(st.launched_by_controller);
        assert_eq!(st.pid, Some(4242));
        assert_eq!(st.cr3.as_deref(), Some("0x0000000123456000"));
        assert_eq!(st.main_module.as_deref(), Some("TargetApp.exe"));
        assert_eq!(
            phase_rail_states(st.phase, st.has_loaded_module()),
            [
                (RailNode::Target, RailNodeState::Done),
                (RailNode::Session, RailNodeState::Done),
                (RailNode::Module, RailNodeState::Current),
                (RailNode::Active, RailNodeState::Pending),
            ]
        );

        let events_lines = vec![
            "lifecycle events (2):".to_string(),
            "  [0] module_ready: 'agent.dll' handle=0x00007ff800100000 ready_event='Local\\r' stop_event='Local\\s'".to_string(),
            "  [1] phase_changed: WaitingReady -> Active".to_string(),
        ];
        let events = parse_lcevents_output(&events_lines);
        assert_eq!(events.len(), 2);
        st.apply_events(&events);
        assert_eq!(st.phase, SessionPhase::Active);
        assert_eq!(st.loaded_module_name.as_deref(), Some("agent.dll"));
        assert_eq!(st.loaded_module_handle.as_deref(), Some("0x00007ff800100000"));
        assert_eq!(
            phase_rail_states(st.phase, st.has_loaded_module()),
            [
                (RailNode::Target, RailNodeState::Done),
                (RailNode::Session, RailNodeState::Done),
                (RailNode::Module, RailNodeState::Done),
                (RailNode::Active, RailNodeState::Done),
            ]
        );

        // Target exit event updates phase rail to Warning.
        let exit_lines = vec![
            "lifecycle events (1):".to_string(),
            "  [0] target_exited: pid=4242 exit_code=0x0".to_string(),
        ];
        st.apply_events(&parse_lcevents_output(&exit_lines));
        assert_eq!(st.phase, SessionPhase::TargetExited);
        assert_eq!(st.exit_code.as_deref(), Some("0x0"));
        assert!(st.is_lifecycle_active());
        assert_eq!(
            phase_rail_states(st.phase, st.has_loaded_module())[3],
            (RailNode::Active, RailNodeState::Warning)
        );

        // lcprocs parsing handles spaces in names and optional win32 code.
        let proc_lines = vec![
            "processes (2):".to_string(),
            "  pid=100 ppid=4 arch=x64 access=ok name='My Target App.exe'".to_string(),
            "  pid=200 ppid=4 arch=x64 access=denied win32=5 name='protected.exe'".to_string(),
        ];
        let procs = parse_lcprocs_output(&proc_lines);
        assert_eq!(procs.len(), 2);
        assert_eq!(procs[0].pid, 100);
        assert_eq!(procs[0].name, "My Target App.exe");
        assert_eq!(procs[0].win32, None);
        assert_eq!(procs[1].pid, 200);
        assert_eq!(procs[1].win32, Some(5));

        // Dry-run parsers and err_code parser.
        let launch_dry = parse_dry_run_launch(&[
            "dry-run lclaunch: ok exe='C:\\a.exe' arch=x64 size=4096 terminate_on_close=true job=true timeout_ms=5000 phase=Idle".to_string(),
        ])
        .expect("launch dry-run");
        assert_eq!(launch_dry.arch, "x64");
        assert_eq!(launch_dry.policy, "KILL-ON-CLOSE");

        let load_dry = parse_dry_run_load(&[
            "dry-run lcload: ok module='a.dll' arch=x64 size=2048 sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef sha256_verified=false ready_wait=false invoke=remote_thread load_timeout_ms=10000 ready_timeout_ms=10000 phase=Idle pid=none".to_string(),
        ])
        .expect("load dry-run");
        assert_eq!(load_dry.0, "x64");
        assert!(!load_dry.2);

        let err = parse_err_code_line(&[
            "lcattach: ambiguous process name".to_string(),
            "err_code=ambiguous_process_name tainted=true pids=100,200 win32=5".to_string(),
        ])
        .expect("parse err_code");
        assert_eq!(err.code, "ambiguous_process_name");
        assert!(err.tainted);
        assert_eq!(err.pids, vec![100, 200]);
        assert_eq!(err.win32, Some(5));
        assert_eq!(map_err_code_chip(&err.code), "MULTIPLE PIDS MATCH");

        // Command builders quote paths and default to --no-ready-wait.
        let cmd_load_default = build_lcload_cmd(
            Path::new(r"C:\My Mods\agent.dll"),
            false,
            None,
            true,
        )
        .expect("lcload cmd");
        assert_eq!(
            cmd_load_default,
            r#"lcload "C:\\My Mods\\agent.dll" --no-ready-wait --dry-run"#
        );
        let cmd_load_wait = build_lcload_cmd(
            Path::new(r"C:\My Mods\agent.dll"),
            true,
            None,
            false,
        )
        .expect("lcload wait cmd");
        assert_eq!(cmd_load_wait, r#"lcload "C:\\My Mods\\agent.dll""#);
    }

    fn extract_fn_body<'a>(source: &'a str, signature_prefix: &str) -> &'a str {
        let start = source
            .find(signature_prefix)
            .unwrap_or_else(|| panic!("missing function `{signature_prefix}`"));
        let rest = &source[start..];
        let bytes = rest.as_bytes();
        let mut i = 0;
        let mut depth = 0usize;
        let mut entered = false;
        while i < bytes.len() {
            match bytes[i] {
                b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                    i += 2;
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                }
                b'"' => {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == b'"' {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                }
                b'\'' => {
                    if i + 2 < bytes.len()
                        && bytes[i + 1] == b'\\'
                        && i + 3 < bytes.len()
                        && bytes[i + 3] == b'\''
                    {
                        i += 4;
                    } else if i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
                        i += 3;
                    } else {
                        i += 1;
                    }
                }
                b'{' => {
                    depth += 1;
                    entered = true;
                    i += 1;
                }
                b'}' if entered => {
                    depth -= 1;
                    i += 1;
                    if depth == 0 {
                        return &rest[..i];
                    }
                }
                _ => i += 1,
            }
        }
        panic!("unterminated function body for `{signature_prefix}`");
    }

    fn extract_double_quoted_literals(snippet: &str) -> Vec<String> {
        let mut literals = Vec::new();
        let bytes = snippet.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i] == b'"' {
                i += 1;
                let mut buf = String::new();
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        buf.push(bytes[i + 1] as char);
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    let ch = snippet[i..].chars().next().expect("valid utf-8 char");
                    buf.push(ch);
                    i += ch.len_utf8();
                }
                literals.push(buf);
                continue;
            }
            i += 1;
        }
        literals
    }

    #[test]
    fn session_ui_labels_and_error_chips_stay_within_24_chars_without_trailing_periods() {
        const MAX_UI_LABEL_CHARS: usize = 24;
        let assert_short_label = |context: &str, text: &str| {
            let len = text.chars().count();
            assert!(
                len <= MAX_UI_LABEL_CHARS,
                "{context}: label exceeds {MAX_UI_LABEL_CHARS} chars ({len}): `{text}`"
            );
            assert!(
                !text.ends_with('.'),
                "{context}: label must not end with a period: `{text}`"
            );
        };

        for node in RailNode::ALL {
            assert_short_label("rail node", node.label());
        }

        for phase in [
            SessionPhase::Idle,
            SessionPhase::Launching,
            SessionPhase::Establishing,
            SessionPhase::SessionReady,
            SessionPhase::LoadingModule,
            SessionPhase::WaitingReady,
            SessionPhase::Active,
            SessionPhase::TargetExited,
            SessionPhase::Faulted,
            SessionPhase::TearingDown,
            SessionPhase::Closed,
        ] {
            assert_short_label("phase badge", phase.badge_label());
        }

        for code in [
            "terminating",
            "no_active_lifecycle",
            "invalid_phase",
            "ambiguous_process_name",
            "process_not_found",
            "sha256_mismatch",
            "unsupported_architecture",
            "invalid_pe_image",
            "canceled",
            "ready_timeout",
            "module_load_timeout",
            "attach_timeout",
            "invoke_timeout",
            "target_exited_during_wait",
            "target_exited_early",
            "target_exited",
            "target_not_found",
            "target_read_failed",
            "module_not_found",
            "module_read_failed",
            "invalid_module_path",
            "module_load_failed",
            "module_unload_failed",
            "access_denied",
            "elevation_required",
            "create_process_failed",
            "open_process_failed",
            "invalid_timeout",
            "invalid_pid",
            "invalid_arguments",
            "invalid_executable_path",
            "no_active_session",
            "session_already_active",
            "session_not_active",
            "process_identity_mismatch",
            "cr3_resolve_failed",
            "main_module_not_found",
            "remote_alloc_failed",
            "teardown_error",
            "monitor_spawn_failed",
            "process_enumeration_failed",
            "process_limit_exceeded",
            "unknown_code",
        ] {
            assert_short_label(code, map_err_code_chip(code));
        }

        for sample_err in [
            "Elevation required (run palepale-v as Administrator)",
            "bridge startup: hyper-v session binding failed",
            "bridge startup: kernel initialization failed",
            "Bridge startup timed out",
            "usermode binary not found",
            "other failure",
        ] {
            assert_short_label("bridge startup chip", map_bridge_startup_error_chip(sample_err));
        }

        let prod = include_str!("session.rs")
            .split("\n#[cfg(test)]\nmod tests")
            .next()
            .expect("session.rs production section");
        for fn_sig in [
            "fn render_phase_rail(",
            "fn render_session_status_strip(",
            "fn render_session_idle_card(",
            "fn render_attach_proc_list(",
            "fn render_module_picker_section(",
            "fn render_session_waiting_card(",
            "fn render_session_ready_card(",
            "fn render_session_active_card(",
            "fn render_session_terminal_card(",
            "fn render_stop_or_detach_control(",
            "fn render_live_session_kv_table(",
            "fn render_session_log_drawer(",
            "fn render_dry_run_preview_strip(",
        ] {
            let body = extract_fn_body(prod, fn_sig);
            for lit in extract_double_quoted_literals(body) {
                if !lit.contains('{') {
                    assert_short_label(fn_sig, &lit);
                }
            }
        }
    }

    #[test]
    fn active_lifecycle_flag_covers_all_eleven_phases_accurately() {
        for inactive in [SessionPhase::Idle, SessionPhase::Closed] {
            assert!(!inactive.is_active_lifecycle(), "{inactive:?} must be inactive");
        }
        for active in [
            SessionPhase::Launching,
            SessionPhase::Establishing,
            SessionPhase::SessionReady,
            SessionPhase::LoadingModule,
            SessionPhase::WaitingReady,
            SessionPhase::Active,
            SessionPhase::TargetExited,
            SessionPhase::Faulted,
            SessionPhase::TearingDown,
        ] {
            assert!(active.is_active_lifecycle(), "{active:?} must be active");
        }
    }
}
