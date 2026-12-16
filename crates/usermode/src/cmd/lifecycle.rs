//! Pure argument parsers, error classifiers, and output formatters for target lifecycle CLI commands.

use core::fmt;

use crate::nt::launch::{CREATE_NEW_CONSOLE, LaunchSpec};
use crate::nt::process::{InspectedProcess, ProcessError};
use crate::nt::sync::{INFINITE, SyncError, WaitOutcome};
use crate::sys::lifecycle::{
    AttachDryRunPlan, AttachTarget, DEFAULT_ATTACH_TIMEOUT_MS, DEFAULT_READY_TIMEOUT_MS,
    LaunchDryRunPlan, LifecycleError, LifecycleErrorMeta, LifecycleEvent, LifecyclePhase,
    LifecyclePolicy, LoadDryRunPlan, ModuleLoadSpec, format_sha256_hex, parse_sha256_hex,
    process_error_meta, sync_error_meta,
};
use crate::sys::session::{DEFAULT_INVOKE_TIMEOUT_MS, InvokeMode};

use super::{is_help_flag, parse_u64_radix};

/// Structured lifecycle CLI error pairing human-readable text with stable machine-readable
/// [`LifecycleErrorMeta`] (`err_code=<snake_case> [tainted=true] [pids=...] [win32=N]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleCommandError {
    pub message: String,
    pub meta: LifecycleErrorMeta,
}

impl LifecycleCommandError {
    /// Creates a structured lifecycle command error with explicit metadata.
    pub fn new(message: impl Into<String>, meta: LifecycleErrorMeta) -> Self {
        Self {
            message: message.into(),
            meta,
        }
    }

    /// Creates a structured error from plain text (used by mock backends or fallback paths).
    pub fn from_message(message: impl Into<String>, tainted: bool) -> Self {
        let message = message.into();
        let meta = classify_lifecycle_error_text(&message, tainted);
        Self { message, meta }
    }

    /// Standard error when a console Ctrl+C / close handler has begun emergency teardown.
    pub fn terminating() -> Self {
        Self::new(
            "console termination in progress",
            LifecycleErrorMeta::new("terminating"),
        )
    }

    /// Standard error when `lccancel` is invoked without an active lifecycle cancel event.
    pub fn no_active_lifecycle() -> Self {
        Self::new(
            "no active lifecycle to cancel",
            LifecycleErrorMeta::new("no_active_lifecycle"),
        )
    }

    /// Formats the machine-readable `err_code=...` line, merging controller taint state.
    pub fn format_err_code_line(&self, controller_tainted: bool) -> String {
        let mut meta = self.meta.clone();
        if controller_tainted {
            meta.tainted = true;
        }
        meta.format_line()
    }
}

impl fmt::Display for LifecycleCommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LifecycleCommandError {}

impl From<LifecycleError> for LifecycleCommandError {
    fn from(err: LifecycleError) -> Self {
        let meta = err.error_meta();
        Self {
            message: err.to_string(),
            meta,
        }
    }
}

impl From<ProcessError> for LifecycleCommandError {
    fn from(err: ProcessError) -> Self {
        let meta = process_error_meta(&err);
        Self {
            message: err.to_string(),
            meta,
        }
    }
}

impl From<SyncError> for LifecycleCommandError {
    fn from(err: SyncError) -> Self {
        let meta = sync_error_meta(&err);
        Self {
            message: err.to_string(),
            meta,
        }
    }
}

/// Extracts `win32_error=<N>` or `os error <N>` from an error message when present.
pub fn extract_win32_error(text: &str) -> Option<u32> {
    for needle in ["win32_error=", "os error "] {
        if let Some(idx) = text.find(needle) {
            let rest = &text[idx + needle.len()..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty()
                && let Ok(code) = digits.parse::<u32>()
            {
                return Some(code);
            }
        }
    }
    None
}

fn extract_matched_pids(text: &str) -> Vec<u32> {
    let rest = if let Some(idx) = text.find("matched pids:") {
        &text[idx + "matched pids:".len()..]
    } else if let Some(idx) = text.find("matched pids ") {
        &text[idx + "matched pids ".len()..]
    } else {
        return Vec::new();
    };
    let rest = rest.trim_start_matches([' ', '[']);
    let mut pids = Vec::new();
    let mut cur = String::new();
    for ch in rest.chars() {
        if ch.is_ascii_digit() {
            cur.push(ch);
        } else if ch == ',' || ch == ' ' {
            if !cur.is_empty() {
                if let Ok(pid) = cur.parse::<u32>() {
                    pids.push(pid);
                }
                cur.clear();
            }
        } else {
            break;
        }
    }
    if !cur.is_empty()
        && let Ok(pid) = cur.parse::<u32>()
    {
        pids.push(pid);
    }
    pids
}

/// Classifies a plain lifecycle error message into stable [`LifecycleErrorMeta`].
pub fn classify_lifecycle_error_text(msg: &str, tainted: bool) -> LifecycleErrorMeta {
    let lower = msg.to_ascii_lowercase();
    let win32_error = extract_win32_error(msg);
    let pids = extract_matched_pids(msg);
    let is_tainted = tainted || lower.contains("tainted");

    let code = if lower.contains("console termination in progress") {
        "terminating"
    } else if lower.contains("no active lifecycle to cancel") {
        "no_active_lifecycle"
    } else if lower.contains("invalid lifecycle phase") {
        "invalid_phase"
    } else if lower.contains("ambiguous process name")
        || (lower.contains("process name") && lower.contains("ambiguous"))
    {
        "ambiguous_process_name"
    } else if lower.contains("no running process found") {
        "process_not_found"
    } else if lower.contains("sha-256 mismatch") {
        "sha256_mismatch"
    } else if lower.contains("not a native 64-bit")
        || lower.contains("wow64")
        || lower.contains("not x64")
    {
        "unsupported_architecture"
    } else if lower.contains("pe32+ x64 validation") || lower.contains("invalid pe") {
        "invalid_pe_image"
    } else if lower.contains("canceled") {
        "canceled"
    } else if lower.contains("did not signal ready") || lower.contains("ready event timed out") {
        "ready_timeout"
    } else if lower.contains("module load") && lower.contains("timed out") {
        "module_load_timeout"
    } else if lower.contains("timed out") {
        "attach_timeout"
    } else if lower.contains("exited while waiting") {
        "target_exited_during_wait"
    } else if lower.contains("exited early") {
        "target_exited_early"
    } else if lower.contains("has exited") || lower.contains("is not alive") {
        "target_exited"
    } else if lower.contains("createprocessw") {
        match win32_error {
            Some(2 | 3) => "target_not_found",
            Some(5) => "access_denied",
            Some(740) => "elevation_required",
            _ => "create_process_failed",
        }
    } else if lower.contains("openprocess") {
        match win32_error {
            Some(5) => "access_denied",
            Some(87) => "process_not_found",
            _ => "open_process_failed",
        }
    } else if lower.contains("failed to read target executable") {
        match win32_error {
            Some(2 | 3) => "target_not_found",
            Some(5) => "access_denied",
            _ => "target_read_failed",
        }
    } else if lower.contains("failed to read local module") {
        "module_read_failed"
    } else if lower.contains("invalid unbounded timeout") {
        "invalid_timeout"
    } else if lower.contains("invalid target process id") {
        "invalid_pid"
    } else if lower.contains("no active target session") {
        "no_active_session"
    } else if win32_error == Some(5) || lower.contains("access denied") {
        "access_denied"
    } else {
        "lifecycle_error"
    };

    LifecycleErrorMeta {
        code,
        tainted: is_tainted,
        pids,
        win32_error,
    }
}

/// Parsed arguments for `lclaunch` / `lifecycle launch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLcLaunch {
    pub spec: LaunchSpec,
    pub policy: LifecyclePolicy,
    pub attach_timeout_ms: u32,
    pub dry_run: bool,
}

/// Parsed arguments for `lcattach` / `lifecycle attach`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLcAttach {
    pub target: AttachTarget,
    pub attach_timeout_ms: u32,
    pub dry_run: bool,
}

/// Parsed arguments for `lcload` / `lifecycle load`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLcLoad {
    pub spec: ModuleLoadSpec,
    pub dry_run: bool,
}

/// Parsed arguments for `lcprocs` / `lifecycle procs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLcProcs {
    pub filter: Option<String>,
    pub include_all: bool,
}

fn take_opt_value<'a>(
    sub: &str,
    opt_label: &str,
    inline: Option<&'a str>,
    args: &'a [String],
    idx: &mut usize,
) -> Result<&'a str, String> {
    if let Some(v) = inline {
        *idx += 1;
        Ok(v)
    } else if *idx + 1 < args.len() {
        let v = args[*idx + 1].as_str();
        *idx += 2;
        Ok(v)
    } else {
        Err(format!("{sub}: option {opt_label} requires a value"))
    }
}

fn is_option_like(tok: &str) -> bool {
    tok.starts_with("--")
        || (tok.starts_with('-') && tok.len() > 1 && !tok.as_bytes()[1].is_ascii_digit())
}

fn parse_bounded_timeout(sub: &str, opt_label: &str, val: &str) -> Result<u32, String> {
    let ms = parse_u64_radix(val)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| format!("{sub}: invalid {opt_label}: '{val}'"))?;
    if ms == INFINITE {
        return Err(format!(
            "{sub}: unbounded {opt_label} (0x{INFINITE:x}) is not allowed"
        ));
    }
    Ok(ms)
}

/// Parses `lclaunch <exe_path> [args...] [--timeout <ms>] [--cwd <dir>] [--stop-timeout <ms>]
/// [--exit-code <code>] [--terminate-on-close | --detach-on-close] [--no-job] [--new-console]
/// [-- <child_args...>]`.
///
/// Defaults to controller-owned launch semantics (`kill_on_close_job = true`,
/// `LifecyclePolicy::terminate_on_close()`), keeping `kill_on_close_job` consistent with policy.
/// Returns `Ok(None)` when `-h`/`--help` is encountered before `--`.
pub(super) fn parse_lclaunch(args: &[String]) -> Result<Option<ParsedLcLaunch>, String> {
    let mut positionals: Vec<String> = Vec::new();
    let mut attach_timeout_ms: Option<u32> = None;
    let mut stop_timeout_ms: Option<u32> = None;
    let mut exit_code: Option<u32> = None;
    let mut working_dir: Option<String> = None;
    let mut opt_terminate: Option<bool> = None;
    let mut no_job = false;
    let mut new_console = false;
    let mut dry_run = false;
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
                return Ok(None);
            }
            if let Some(rest) = tok.strip_prefix("--") {
                let (opt, inline) = match rest.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (rest, None),
                };
                if opt.eq_ignore_ascii_case("timeout") || opt.eq_ignore_ascii_case("attach-timeout")
                {
                    if attach_timeout_ms.is_some() {
                        return Err("lclaunch: duplicate --timeout option".to_string());
                    }
                    let val =
                        take_opt_value("lclaunch", &format!("--{opt}"), inline, args, &mut i)?;
                    attach_timeout_ms =
                        Some(parse_bounded_timeout("lclaunch", "--timeout", val)?);
                    continue;
                }
                if opt.eq_ignore_ascii_case("stop-timeout") {
                    if stop_timeout_ms.is_some() {
                        return Err("lclaunch: duplicate --stop-timeout option".to_string());
                    }
                    let val =
                        take_opt_value("lclaunch", "--stop-timeout", inline, args, &mut i)?;
                    stop_timeout_ms =
                        Some(parse_bounded_timeout("lclaunch", "--stop-timeout", val)?);
                    continue;
                }
                if opt.eq_ignore_ascii_case("exit-code") {
                    if exit_code.is_some() {
                        return Err("lclaunch: duplicate --exit-code option".to_string());
                    }
                    let val = take_opt_value("lclaunch", "--exit-code", inline, args, &mut i)?;
                    let parsed = parse_u64_radix(val)
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| format!("lclaunch: invalid --exit-code: '{val}'"))?;
                    exit_code = Some(parsed);
                    continue;
                }
                if opt.eq_ignore_ascii_case("cwd") || opt.eq_ignore_ascii_case("workdir") {
                    if working_dir.is_some() {
                        return Err("lclaunch: duplicate --cwd option".to_string());
                    }
                    let val =
                        take_opt_value("lclaunch", &format!("--{opt}"), inline, args, &mut i)?;
                    if val.is_empty() {
                        return Err("lclaunch: --cwd value cannot be empty".to_string());
                    }
                    working_dir = Some(val.to_string());
                    continue;
                }
                if opt.eq_ignore_ascii_case("detach-on-close") {
                    if inline.is_some() {
                        return Err(
                            "lclaunch: --detach-on-close does not accept a value".to_string()
                        );
                    }
                    if opt_terminate == Some(true) {
                        return Err(
                            "lclaunch: cannot combine --detach-on-close and --terminate-on-close"
                                .to_string(),
                        );
                    }
                    opt_terminate = Some(false);
                    i += 1;
                    continue;
                }
                if opt.eq_ignore_ascii_case("terminate-on-close") {
                    if inline.is_some() {
                        return Err(
                            "lclaunch: --terminate-on-close does not accept a value".to_string()
                        );
                    }
                    if opt_terminate == Some(false) {
                        return Err(
                            "lclaunch: cannot combine --detach-on-close and --terminate-on-close"
                                .to_string(),
                        );
                    }
                    opt_terminate = Some(true);
                    i += 1;
                    continue;
                }
                if opt.eq_ignore_ascii_case("no-job") {
                    if inline.is_some() {
                        return Err("lclaunch: --no-job does not accept a value".to_string());
                    }
                    no_job = true;
                    i += 1;
                    continue;
                }
                if opt.eq_ignore_ascii_case("new-console") {
                    if inline.is_some() {
                        return Err("lclaunch: --new-console does not accept a value".to_string());
                    }
                    new_console = true;
                    i += 1;
                    continue;
                }
                if opt.eq_ignore_ascii_case("dry-run") {
                    if inline.is_some() {
                        return Err("lclaunch: --dry-run does not accept a value".to_string());
                    }
                    dry_run = true;
                    i += 1;
                    continue;
                }
                return Err(format!("lclaunch: unknown option: '{tok}'"));
            }
            if tok.eq_ignore_ascii_case("-t") || tok.starts_with("-t=") || tok.starts_with("-T=") {
                if attach_timeout_ms.is_some() {
                    return Err("lclaunch: duplicate --timeout option".to_string());
                }
                let inline = tok.split_once('=').map(|(_, v)| v);
                let val = take_opt_value("lclaunch", "-t", inline, args, &mut i)?;
                attach_timeout_ms = Some(parse_bounded_timeout("lclaunch", "-t", val)?);
                continue;
            }
            if is_option_like(tok) {
                return Err(format!("lclaunch: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok.to_string());
        i += 1;
    }

    if positionals.is_empty() {
        return Err("lclaunch: missing required argument: <exe_path>".to_string());
    }
    let executable = positionals.remove(0);
    if executable.is_empty() {
        return Err("lclaunch: exe_path cannot be empty".to_string());
    }

    let terminate_on_close = opt_terminate.unwrap_or(true);
    let mut policy = if terminate_on_close {
        LifecyclePolicy::terminate_on_close()
    } else {
        LifecyclePolicy::detach_on_close()
    };
    if let Some(ms) = stop_timeout_ms {
        policy = policy.with_stop_timeout_ms(ms);
    }
    if let Some(code) = exit_code {
        policy = policy.with_terminate_exit_code(code);
    }

    // Keep kill-on-close job strictly consistent with policy: if the policy is detach-on-close,
    // never bind the child to a kill-on-close job (closing the job handle would kill it).
    let kill_on_close_job = terminate_on_close && !no_job;

    let mut spec = LaunchSpec::new(executable)
        .with_args(positionals)
        .with_kill_on_close_job(kill_on_close_job);
    if let Some(dir) = working_dir {
        spec = spec.with_working_dir(dir);
    }
    if new_console {
        spec = spec.with_extra_creation_flags(CREATE_NEW_CONSOLE);
    }

    Ok(Some(ParsedLcLaunch {
        spec,
        policy,
        attach_timeout_ms: attach_timeout_ms.unwrap_or(DEFAULT_ATTACH_TIMEOUT_MS),
        dry_run,
    }))
}

/// Parses `lcattach <pid|process_name> [--timeout <ms>] [--dry-run]`,
/// `lcattach --name <process_name> [--timeout <ms>] [--dry-run]`,
/// or `lcattach --pid <pid> [--timeout <ms>] [--dry-run]`.
///
/// Returns `Ok(None)` when `-h`/`--help` is encountered before `--`.
pub(super) fn parse_lcattach(args: &[String]) -> Result<Option<ParsedLcAttach>, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut explicit_name: Option<String> = None;
    let mut explicit_pid: Option<u32> = None;
    let mut attach_timeout_ms: Option<u32> = None;
    let mut dry_run = false;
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
                return Ok(None);
            }
            if let Some(rest) = tok.strip_prefix("--") {
                let (opt, inline) = match rest.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (rest, None),
                };
                if opt.eq_ignore_ascii_case("name") {
                    if explicit_name.is_some() {
                        return Err("lcattach: duplicate --name option".to_string());
                    }
                    if explicit_pid.is_some() {
                        return Err("lcattach: cannot combine --name and --pid".to_string());
                    }
                    let val = take_opt_value("lcattach", "--name", inline, args, &mut i)?;
                    if val.is_empty() {
                        return Err("lcattach: --name value cannot be empty".to_string());
                    }
                    explicit_name = Some(val.to_string());
                    continue;
                }
                if opt.eq_ignore_ascii_case("pid") {
                    if explicit_pid.is_some() {
                        return Err("lcattach: duplicate --pid option".to_string());
                    }
                    if explicit_name.is_some() {
                        return Err("lcattach: cannot combine --name and --pid".to_string());
                    }
                    let val = take_opt_value("lcattach", "--pid", inline, args, &mut i)?;
                    let pid = parse_u64_radix(val)
                        .and_then(|v| u32::try_from(v).ok())
                        .filter(|&p| p != 0)
                        .ok_or_else(|| format!("lcattach: invalid --pid: '{val}'"))?;
                    explicit_pid = Some(pid);
                    continue;
                }
                if opt.eq_ignore_ascii_case("timeout") || opt.eq_ignore_ascii_case("attach-timeout")
                {
                    if attach_timeout_ms.is_some() {
                        return Err("lcattach: duplicate --timeout option".to_string());
                    }
                    let val =
                        take_opt_value("lcattach", &format!("--{opt}"), inline, args, &mut i)?;
                    attach_timeout_ms =
                        Some(parse_bounded_timeout("lcattach", "--timeout", val)?);
                    continue;
                }
                if opt.eq_ignore_ascii_case("dry-run") {
                    if inline.is_some() {
                        return Err("lcattach: --dry-run does not accept a value".to_string());
                    }
                    dry_run = true;
                    i += 1;
                    continue;
                }
                return Err(format!("lcattach: unknown option: '{tok}'"));
            }
            if tok.eq_ignore_ascii_case("-t") || tok.starts_with("-t=") || tok.starts_with("-T=") {
                if attach_timeout_ms.is_some() {
                    return Err("lcattach: duplicate --timeout option".to_string());
                }
                let inline = tok.split_once('=').map(|(_, v)| v);
                let val = take_opt_value("lcattach", "-t", inline, args, &mut i)?;
                attach_timeout_ms = Some(parse_bounded_timeout("lcattach", "-t", val)?);
                continue;
            }
            if is_option_like(tok) {
                return Err(format!("lcattach: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
        i += 1;
    }

    let timeout = attach_timeout_ms.unwrap_or(DEFAULT_ATTACH_TIMEOUT_MS);

    if let Some(name) = explicit_name {
        if let Some(extra) = positionals.first() {
            return Err(format!("lcattach: unexpected extra argument: '{extra}'"));
        }
        return Ok(Some(ParsedLcAttach {
            target: AttachTarget::Name(name),
            attach_timeout_ms: timeout,
            dry_run,
        }));
    }

    if let Some(pid) = explicit_pid {
        if let Some(extra) = positionals.first() {
            return Err(format!("lcattach: unexpected extra argument: '{extra}'"));
        }
        return Ok(Some(ParsedLcAttach {
            target: AttachTarget::Pid(pid),
            attach_timeout_ms: timeout,
            dry_run,
        }));
    }

    if positionals.is_empty() {
        return Err("lcattach: missing required argument: <pid|process_name>".to_string());
    }
    if positionals.len() > 1 {
        return Err(format!(
            "lcattach: unexpected extra argument: '{}'",
            positionals[1]
        ));
    }

    let raw = positionals[0];
    if raw.is_empty() {
        return Err("lcattach: target pid or process name cannot be empty".to_string());
    }
    if raw.starts_with('-') {
        return Err(format!("lcattach: invalid pid: '{raw}'"));
    }

    let target = if let Some(val) = parse_u64_radix(raw) {
        let pid = u32::try_from(val)
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| format!("lcattach: invalid pid: '{raw}'"))?;
        AttachTarget::Pid(pid)
    } else {
        AttachTarget::Name(raw.to_string())
    };

    Ok(Some(ParsedLcAttach {
        target,
        attach_timeout_ms: timeout,
        dry_run,
    }))
}

/// Parses `lcload <dll_path> [--sha256 <hex64>] [--ready-timeout <ms> | --timeout <ms>]
/// [--load-timeout <ms>] [--ready-event <name>] [--stop-event <name>] [--hijack <tid>]
/// [--no-ready-wait] [--dry-run]`.
///
/// Returns `Ok(None)` when `-h`/`--help` is encountered before `--`.
pub(super) fn parse_lcload(args: &[String]) -> Result<Option<ParsedLcLoad>, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut expected_sha256: Option<[u8; 32]> = None;
    let mut ready_timeout_ms: Option<u32> = None;
    let mut load_timeout_ms: Option<u32> = None;
    let mut ready_event_name: Option<String> = None;
    let mut stop_event_name: Option<String> = None;
    let mut hijack_tid: Option<u32> = None;
    let mut no_ready_wait = false;
    let mut dry_run = false;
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
                return Ok(None);
            }
            if let Some(rest) = tok.strip_prefix("--") {
                let (opt, inline) = match rest.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (rest, None),
                };
                if opt.eq_ignore_ascii_case("sha256") {
                    if expected_sha256.is_some() {
                        return Err("lcload: duplicate --sha256 option".to_string());
                    }
                    let val = take_opt_value("lcload", "--sha256", inline, args, &mut i)?;
                    let digest = parse_sha256_hex(val).ok_or_else(|| {
                        format!("lcload: invalid --sha256 digest: '{val}' (expected 64 hex chars)")
                    })?;
                    expected_sha256 = Some(digest);
                    continue;
                }
                if opt.eq_ignore_ascii_case("ready-timeout") || opt.eq_ignore_ascii_case("timeout")
                {
                    if ready_timeout_ms.is_some() {
                        return Err("lcload: duplicate --ready-timeout/--timeout option".to_string());
                    }
                    let val =
                        take_opt_value("lcload", &format!("--{opt}"), inline, args, &mut i)?;
                    ready_timeout_ms =
                        Some(parse_bounded_timeout("lcload", &format!("--{opt}"), val)?);
                    continue;
                }
                if opt.eq_ignore_ascii_case("load-timeout") {
                    if load_timeout_ms.is_some() {
                        return Err("lcload: duplicate --load-timeout option".to_string());
                    }
                    let val = take_opt_value("lcload", "--load-timeout", inline, args, &mut i)?;
                    load_timeout_ms =
                        Some(parse_bounded_timeout("lcload", "--load-timeout", val)?);
                    continue;
                }
                if opt.eq_ignore_ascii_case("ready-event") {
                    if ready_event_name.is_some() {
                        return Err("lcload: duplicate --ready-event option".to_string());
                    }
                    let val = take_opt_value("lcload", "--ready-event", inline, args, &mut i)?;
                    if val.is_empty() {
                        return Err("lcload: --ready-event cannot be empty".to_string());
                    }
                    ready_event_name = Some(val.to_string());
                    continue;
                }
                if opt.eq_ignore_ascii_case("stop-event") {
                    if stop_event_name.is_some() {
                        return Err("lcload: duplicate --stop-event option".to_string());
                    }
                    let val = take_opt_value("lcload", "--stop-event", inline, args, &mut i)?;
                    if val.is_empty() {
                        return Err("lcload: --stop-event cannot be empty".to_string());
                    }
                    stop_event_name = Some(val.to_string());
                    continue;
                }
                if opt.eq_ignore_ascii_case("hijack") {
                    if hijack_tid.is_some() {
                        return Err("lcload: duplicate --hijack option".to_string());
                    }
                    let val = take_opt_value("lcload", "--hijack", inline, args, &mut i)?;
                    let tid = parse_u64_radix(val)
                        .and_then(|v| u32::try_from(v).ok())
                        .filter(|&t| t != 0)
                        .ok_or_else(|| format!("lcload: invalid --hijack thread id: '{val}'"))?;
                    hijack_tid = Some(tid);
                    continue;
                }
                if opt.eq_ignore_ascii_case("no-ready-wait") {
                    if inline.is_some() {
                        return Err("lcload: --no-ready-wait does not accept a value".to_string());
                    }
                    no_ready_wait = true;
                    i += 1;
                    continue;
                }
                if opt.eq_ignore_ascii_case("dry-run") {
                    if inline.is_some() {
                        return Err("lcload: --dry-run does not accept a value".to_string());
                    }
                    dry_run = true;
                    i += 1;
                    continue;
                }
                return Err(format!("lcload: unknown option: '{tok}'"));
            }
            if tok.eq_ignore_ascii_case("-t") || tok.starts_with("-t=") || tok.starts_with("-T=") {
                if ready_timeout_ms.is_some() {
                    return Err("lcload: duplicate --ready-timeout/--timeout option".to_string());
                }
                let inline = tok.split_once('=').map(|(_, v)| v);
                let val = take_opt_value("lcload", "-t", inline, args, &mut i)?;
                ready_timeout_ms = Some(parse_bounded_timeout("lcload", "-t", val)?);
                continue;
            }
            if is_option_like(tok) {
                return Err(format!("lcload: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
        i += 1;
    }

    if positionals.is_empty() {
        return Err("lcload: missing required argument: <dll_path>".to_string());
    }
    if positionals.len() > 1 {
        return Err(format!(
            "lcload: unexpected extra argument: '{}'",
            positionals[1]
        ));
    }
    if positionals[0].is_empty() {
        return Err("lcload: dll_path cannot be empty".to_string());
    }

    if no_ready_wait && ready_event_name.is_some() {
        return Err("lcload: cannot combine --no-ready-wait and --ready-event".to_string());
    }

    let invoke_mode = match hijack_tid {
        Some(tid) => InvokeMode::ThreadHijack { tid },
        None => InvokeMode::RemoteThread,
    };

    let mut spec = ModuleLoadSpec::new(positionals[0])
        .with_invoke_mode(invoke_mode)
        .with_load_timeout_ms(load_timeout_ms.unwrap_or(DEFAULT_INVOKE_TIMEOUT_MS))
        .with_ready_timeout_ms(ready_timeout_ms.unwrap_or(DEFAULT_READY_TIMEOUT_MS))
        .with_wait_for_ready(!no_ready_wait);
    if let Some(digest) = expected_sha256 {
        spec = spec.with_expected_sha256(digest);
    }
    if let Some(name) = ready_event_name {
        spec = spec.with_ready_event_name(name);
    }
    if let Some(name) = stop_event_name {
        spec = spec.with_stop_event_name(name);
    }

    Ok(Some(ParsedLcLoad { spec, dry_run }))
}

/// Parses `lcprocs [filter] [--filter <pattern>] [--all]`.
///
/// Returns `Ok(None)` when `-h`/`--help` is encountered before `--`.
pub(super) fn parse_lcprocs(args: &[String]) -> Result<Option<ParsedLcProcs>, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut explicit_filter: Option<String> = None;
    let mut include_all = false;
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
                return Ok(None);
            }
            if let Some(rest) = tok.strip_prefix("--") {
                let (opt, inline) = match rest.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (rest, None),
                };
                if opt.eq_ignore_ascii_case("all") {
                    if inline.is_some() {
                        return Err("lcprocs: --all does not accept a value".to_string());
                    }
                    include_all = true;
                    i += 1;
                    continue;
                }
                if opt.eq_ignore_ascii_case("filter") {
                    if explicit_filter.is_some() {
                        return Err("lcprocs: duplicate --filter option".to_string());
                    }
                    let val = take_opt_value("lcprocs", "--filter", inline, args, &mut i)?;
                    if val.is_empty() {
                        return Err("lcprocs: --filter value cannot be empty".to_string());
                    }
                    explicit_filter = Some(val.to_string());
                    continue;
                }
                return Err(format!("lcprocs: unknown option: '{tok}'"));
            }
            if is_option_like(tok) {
                return Err(format!("lcprocs: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
        i += 1;
    }

    if let Some(pat) = explicit_filter {
        if let Some(extra) = positionals.first() {
            return Err(format!("lcprocs: unexpected extra argument: '{extra}'"));
        }
        return Ok(Some(ParsedLcProcs {
            filter: Some(pat),
            include_all,
        }));
    }

    if positionals.len() > 1 {
        return Err(format!(
            "lcprocs: unexpected extra argument: '{}'",
            positionals[1]
        ));
    }

    let filter = match positionals.first().copied() {
        Some("") => return Err("lcprocs: filter cannot be empty".to_string()),
        Some(f) => Some(f.to_string()),
        None => None,
    };

    Ok(Some(ParsedLcProcs {
        filter,
        include_all,
    }))
}

/// Formats a single [`InspectedProcess`] row for `lcprocs`.
pub fn format_inspected_process(proc: &InspectedProcess) -> String {
    match proc.access.win32_error() {
        Some(code) => format!(
            "  pid={} ppid={} arch={} access={} win32={} name='{}'",
            proc.pid,
            proc.parent_pid,
            proc.arch.as_str(),
            proc.access.as_str(),
            code,
            proc.name
        ),
        None => format!(
            "  pid={} ppid={} arch={} access={} name='{}'",
            proc.pid,
            proc.parent_pid,
            proc.arch.as_str(),
            proc.access.as_str(),
            proc.name
        ),
    }
}

/// Formats a compact single-line dry-run plan for `lclaunch --dry-run`.
pub fn format_launch_dry_run_plan(plan: &LaunchDryRunPlan) -> String {
    format!(
        "dry-run lclaunch: ok exe='{}' arch={} size={} terminate_on_close={} job={} timeout_ms={} phase={}",
        plan.executable,
        plan.arch.as_str(),
        plan.file_size,
        plan.policy.terminate_on_close,
        plan.kill_on_close_job,
        plan.attach_timeout_ms,
        format_lifecycle_phase(plan.current_phase)
    )
}

/// Formats a compact single-line dry-run plan for `lcattach --dry-run`.
pub fn format_attach_dry_run_plan(plan: &AttachDryRunPlan) -> String {
    let name = plan.name.as_deref().unwrap_or("<unknown>");
    format!(
        "dry-run lcattach: ok pid={} name='{}' arch={} access={} timeout_ms={} phase={}",
        plan.pid,
        name,
        plan.arch.as_str(),
        plan.access.as_str(),
        plan.attach_timeout_ms,
        format_lifecycle_phase(plan.current_phase)
    )
}

/// Formats a compact single-line dry-run plan for `lcload --dry-run`.
pub fn format_load_dry_run_plan(plan: &LoadDryRunPlan) -> String {
    let sha = format_sha256_hex(&plan.sha256);
    let invoke = match plan.invoke_mode {
        InvokeMode::RemoteThread => "remote_thread".to_string(),
        InvokeMode::ThreadHijack { tid } => format!("hijack:{tid}"),
    };
    let pid_desc = plan
        .pid
        .map_or_else(|| "none".to_string(), |p| p.to_string());
    format!(
        "dry-run lcload: ok module='{}' arch={} size={} sha256={sha} sha256_verified={} ready_wait={} invoke={invoke} load_timeout_ms={} ready_timeout_ms={} phase={} pid={pid_desc}",
        plan.name,
        plan.arch.as_str(),
        plan.file_size,
        plan.sha256_verified,
        plan.wait_for_ready,
        plan.load_timeout_ms,
        plan.ready_timeout_ms,
        format_lifecycle_phase(plan.current_phase)
    )
}

/// Formats a [`LifecyclePhase`] as a stable PascalCase label.
#[inline]
pub const fn format_lifecycle_phase(phase: LifecyclePhase) -> &'static str {
    match phase {
        LifecyclePhase::Idle => "Idle",
        LifecyclePhase::Launching => "Launching",
        LifecyclePhase::Establishing => "Establishing",
        LifecyclePhase::SessionReady => "SessionReady",
        LifecyclePhase::LoadingModule => "LoadingModule",
        LifecyclePhase::WaitingReady => "WaitingReady",
        LifecyclePhase::Active => "Active",
        LifecyclePhase::TargetExited => "TargetExited",
        LifecyclePhase::Faulted => "Faulted",
        LifecyclePhase::TearingDown => "TearingDown",
        LifecyclePhase::Closed => "Closed",
    }
}

/// Formats a [`WaitOutcome`] for CLI teardown reports.
pub fn format_wait_outcome(outcome: WaitOutcome) -> String {
    match outcome {
        WaitOutcome::Signaled(idx) => format!("signaled({idx})"),
        WaitOutcome::Timeout => "timeout".to_string(),
        WaitOutcome::Abandoned(idx) => format!("abandoned({idx})"),
    }
}

/// Formats a [`LifecycleEvent`] into a single human- and machine-readable line.
pub fn format_lifecycle_event(event: &LifecycleEvent) -> String {
    match event {
        LifecycleEvent::PhaseChanged { from, to } => format!(
            "phase_changed: {} -> {}",
            format_lifecycle_phase(*from),
            format_lifecycle_phase(*to)
        ),
        LifecycleEvent::ProcessLaunched {
            pid,
            primary_tid,
            creation_time,
        } => format!(
            "process_launched: pid={pid} primary_tid={primary_tid} creation_time=0x{creation_time:016x}"
        ),
        LifecycleEvent::SessionEstablished {
            pid,
            cr3,
            main_module,
        } => format!(
            "session_established: pid={pid} cr3=0x{cr3:016x} main='{main_module}'"
        ),
        LifecycleEvent::ModuleReady {
            name,
            handle,
            ready_event,
            stop_event,
        } => format!(
            "module_ready: '{name}' handle=0x{handle:016x} ready_event='{ready_event}' stop_event='{stop_event}'"
        ),
        LifecycleEvent::TargetExited { pid, exit_code } => match exit_code {
            Some(code) => format!("target_exited: pid={pid} exit_code=0x{code:x}"),
            None => format!("target_exited: pid={pid} exit_code=none"),
        },
        LifecycleEvent::Tainted { reason } => format!("tainted: {reason}"),
        LifecycleEvent::Faulted { reason } => format!("faulted: {reason}"),
        LifecycleEvent::TeardownCompleted { report } => format!(
            "teardown_completed: already_closed={} monitor_joined={} target_alive={} stop_signaled={} terminated_target={} job_closed={} errors={}",
            report.already_closed,
            report.monitor_joined,
            report.target_alive,
            report.stop_signaled,
            report.terminated_target,
            report.job_closed,
            report.errors.len()
        ),
    }
}
