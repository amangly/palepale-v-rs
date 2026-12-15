//! Pure argument parsers and output formatters for target lifecycle CLI commands.

use crate::nt::launch::{CREATE_NEW_CONSOLE, LaunchSpec};
use crate::nt::sync::{INFINITE, WaitOutcome};
use crate::sys::lifecycle::{
    AttachTarget, DEFAULT_ATTACH_TIMEOUT_MS, DEFAULT_READY_TIMEOUT_MS, LifecycleEvent,
    LifecyclePhase, LifecyclePolicy, ModuleLoadSpec, parse_sha256_hex,
};
use crate::sys::session::{DEFAULT_INVOKE_TIMEOUT_MS, InvokeMode};

use super::{is_help_flag, parse_u64_radix};

/// Parsed arguments for `lclaunch` / `lifecycle launch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLcLaunch {
    pub spec: LaunchSpec,
    pub policy: LifecyclePolicy,
    pub attach_timeout_ms: u32,
}

/// Parsed arguments for `lcattach` / `lifecycle attach`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLcAttach {
    pub target: AttachTarget,
    pub attach_timeout_ms: u32,
}

/// Parsed arguments for `lcload` / `lifecycle load`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLcLoad {
    pub spec: ModuleLoadSpec,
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
    }))
}

/// Parses `lcattach <pid|process_name> [--timeout <ms>]`, `lcattach --name <process_name> [--timeout <ms>]`,
/// or `lcattach --pid <pid> [--timeout <ms>]`.
///
/// Returns `Ok(None)` when `-h`/`--help` is encountered before `--`.
pub(super) fn parse_lcattach(args: &[String]) -> Result<Option<ParsedLcAttach>, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut explicit_name: Option<String> = None;
    let mut explicit_pid: Option<u32> = None;
    let mut attach_timeout_ms: Option<u32> = None;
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
        }));
    }

    if let Some(pid) = explicit_pid {
        if let Some(extra) = positionals.first() {
            return Err(format!("lcattach: unexpected extra argument: '{extra}'"));
        }
        return Ok(Some(ParsedLcAttach {
            target: AttachTarget::Pid(pid),
            attach_timeout_ms: timeout,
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
    }))
}

/// Parses `lcload <dll_path> [--sha256 <hex64>] [--ready-timeout <ms> | --timeout <ms>]
/// [--load-timeout <ms>] [--ready-event <name>] [--stop-event <name>] [--hijack <tid>]`.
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

    let invoke_mode = match hijack_tid {
        Some(tid) => InvokeMode::ThreadHijack { tid },
        None => InvokeMode::RemoteThread,
    };

    let mut spec = ModuleLoadSpec::new(positionals[0])
        .with_invoke_mode(invoke_mode)
        .with_load_timeout_ms(load_timeout_ms.unwrap_or(DEFAULT_INVOKE_TIMEOUT_MS))
        .with_ready_timeout_ms(ready_timeout_ms.unwrap_or(DEFAULT_READY_TIMEOUT_MS));
    if let Some(digest) = expected_sha256 {
        spec = spec.with_expected_sha256(digest);
    }
    if let Some(name) = ready_event_name {
        spec = spec.with_ready_event_name(name);
    }
    if let Some(name) = stop_event_name {
        spec = spec.with_stop_event_name(name);
    }

    Ok(Some(ParsedLcLoad { spec }))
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
