//! Windows integrity-level & UAC self-elevation bootstrap for `hyper-v-rs-loader`.
//!
//! When `hyper-v-rs-loader.exe` resides under a Low-integrity NTFS directory
//! (such as a `dist\` folder carrying `Mandatory Label\Low Mandatory Level:(OI)(CI)`),
//! Windows caps the process token to Low integrity even when the executable's
//! manifest requests `requireAdministrator` and the user runs as Administrator.
//!
//! At startup (GUI mode and privileged CLI subcommands), this module:
//! 1. Queries the current process token (`TokenIntegrityLevel`, `TokenElevation`,
//!    and `BUILTIN\Administrators` group membership).
//! 2. If already High (or System) integrity with admin elevation, proceeds directly
//!    with zero copying or relaunching.
//! 3. Otherwise (unless guarded by `HVRS_ELEVATED=1` or `--hvrs-elevated`), stages
//!    a SHA-256-verified copy of the running executable into a normal-integrity
//!    directory (`%LOCALAPPDATA%\hyper-v-rs-loader\hyper-v-rs-loader.exe`, shedding
//!    any inherited Low Mandatory Label) and relaunches that copy elevated via
//!    `ShellExecuteExW(lpVerb = "runas")`, forwarding argv and (for CLI) exit code
//!    and stdout/stderr.

use crate::embedded::{sha256, sha256_hex};
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

/// Environment variable anti-loop sentinel checked at startup.
pub const ELEVATED_ENV_VAR: &str = "HVRS_ELEVATED";

/// Internal argv anti-loop sentinel forwarded across UAC (`ShellExecuteExW("runas")`)
/// because Windows Appinfo does not inherit custom parent environment variables
/// across an elevation boundary. Stripped before GUI/CLI dispatch.
pub const ELEVATED_ARG_SENTINEL: &str = "--hvrs-elevated";

/// Internal argv prefix used in CLI mode to relay elevated child stdout/stderr
/// back to the calling terminal across the UAC boundary.
pub const CLI_CAPTURE_ARG_PREFIX: &str = "--hvrs-capture-nonce=";

/// Subdirectory under `%LOCALAPPDATA%` used for the normal-integrity staged copy.
pub const STAGING_DIR_NAME: &str = "hyper-v-rs-loader";

/// Staged executable filename inside `%LOCALAPPDATA%\hyper-v-rs-loader\`.
pub const STAGING_EXE_NAME: &str = "hyper-v-rs-loader.exe";

/// Subdirectory under `%LOCALAPPDATA%\hyper-v-rs-loader\` used for CLI output relay.
const CLI_OUT_DIR_NAME: &str = "cli-out";

/// Windows Mandatory Integrity Control RID constants (`winnt.h`).
pub const SECURITY_MANDATORY_UNTRUSTED_RID: u32 = 0x0000;
pub const SECURITY_MANDATORY_LOW_RID: u32 = 0x1000;
pub const SECURITY_MANDATORY_MEDIUM_RID: u32 = 0x2000;
pub const SECURITY_MANDATORY_MEDIUM_PLUS_RID: u32 = 0x2100;
pub const SECURITY_MANDATORY_HIGH_RID: u32 = 0x3000;
pub const SECURITY_MANDATORY_SYSTEM_RID: u32 = 0x4000;
pub const SECURITY_MANDATORY_PROTECTED_PROCESS_RID: u32 = 0x5000;

static STAGE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Parsed Windows mandatory integrity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IntegrityLevel {
    Untrusted,
    Low,
    Medium,
    MediumPlus,
    High,
    System,
    ProtectedProcess,
    Unknown(u32),
}

impl IntegrityLevel {
    /// Maps a Windows mandatory label RID (e.g. `0x1000`, `0x2000`, `0x3000`) to [`IntegrityLevel`].
    pub const fn from_rid(rid: u32) -> Self {
        match rid {
            SECURITY_MANDATORY_UNTRUSTED_RID => Self::Untrusted,
            SECURITY_MANDATORY_LOW_RID => Self::Low,
            SECURITY_MANDATORY_MEDIUM_RID => Self::Medium,
            SECURITY_MANDATORY_MEDIUM_PLUS_RID => Self::MediumPlus,
            SECURITY_MANDATORY_HIGH_RID => Self::High,
            SECURITY_MANDATORY_SYSTEM_RID => Self::System,
            SECURITY_MANDATORY_PROTECTED_PROCESS_RID => Self::ProtectedProcess,
            other => Self::Unknown(other),
        }
    }

    /// Returns the numeric Windows RID associated with this integrity level.
    pub const fn rid(self) -> u32 {
        match self {
            Self::Untrusted => SECURITY_MANDATORY_UNTRUSTED_RID,
            Self::Low => SECURITY_MANDATORY_LOW_RID,
            Self::Medium => SECURITY_MANDATORY_MEDIUM_RID,
            Self::MediumPlus => SECURITY_MANDATORY_MEDIUM_PLUS_RID,
            Self::High => SECURITY_MANDATORY_HIGH_RID,
            Self::System => SECURITY_MANDATORY_SYSTEM_RID,
            Self::ProtectedProcess => SECURITY_MANDATORY_PROTECTED_PROCESS_RID,
            Self::Unknown(raw) => raw,
        }
    }

    /// Returns `true` when this integrity level is `High` (`0x3000`) or above.
    pub const fn is_at_least_high(self) -> bool {
        self.rid() >= SECURITY_MANDATORY_HIGH_RID
    }

    /// Formats the integrity level name matching `loader_core::detect`.
    pub fn as_name(self) -> String {
        match self {
            Self::Untrusted => "Untrusted".to_string(),
            Self::Low => "Low".to_string(),
            Self::Medium => "Medium".to_string(),
            Self::MediumPlus => "Medium Plus".to_string(),
            Self::High => "High".to_string(),
            Self::System => "System".to_string(),
            Self::ProtectedProcess => "Protected Process".to_string(),
            Self::Unknown(u32::MAX) => "Unknown".to_string(),
            Self::Unknown(other) => format!("0x{other:04X}"),
        }
    }
}

/// Snapshot of the current process token's elevation, admin-group membership,
/// and mandatory integrity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenPrivilegeInfo {
    pub is_elevated: bool,
    pub is_admin_group: bool,
    pub integrity_level: IntegrityLevel,
}

impl TokenPrivilegeInfo {
    /// Returns `true` when the process already runs at `High` (or `System` /
    /// `Protected Process`) integrity with Administrator elevation.
    pub const fn is_high_admin(&self) -> bool {
        if self.integrity_level.rid() >= SECURITY_MANDATORY_SYSTEM_RID
            && self.integrity_level.rid() != u32::MAX
        {
            return true;
        }
        self.integrity_level.is_at_least_high()
            && self.integrity_level.rid() != u32::MAX
            && self.is_elevated
            && self.is_admin_group
    }

    /// Returns `true` when the process is below High integrity (Low / Medium /
    /// Untrusted) OR is not elevated / lacks enabled Administrator group membership.
    pub const fn needs_elevation(&self) -> bool {
        !self.is_high_admin()
    }

    /// Human-readable integrity level string (`"High"`, `"Medium"`, `"Low"`, etc.).
    pub fn integrity_name(&self) -> String {
        self.integrity_level.as_name()
    }
}

/// High-level invocation mode of `hyper-v-rs-loader.exe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchMode {
    Gui,
    Cli,
}

/// Pure decision produced by [`decide_elevation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElevationDecision {
    /// Already High (or System) integrity + elevated Admin — no copy or relaunch.
    ProceedDirectly,
    /// CLI subcommand does not require High integrity (e.g., `--help`, `self-check`).
    ProceedUnprivilegedCli,
    /// Anti-loop sentinel (`HVRS_ELEVATED=1` or `--hvrs-elevated`) is already active.
    ProceedSentinelGuard,
    /// Below High integrity or not elevated — stage verified copy and relaunch via `runas`.
    RelaunchElevated,
}

/// Parsed internal sentinel flags stripped from raw argv before dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentinelParseResult {
    pub clean_args: Vec<String>,
    pub sentinel_active: bool,
    pub from_relaunch_arg: bool,
    pub capture_nonce: Option<String>,
}

/// Parses and strips internal self-elevation sentinels (`--hvrs-elevated` and
/// `--hvrs-capture-nonce=<hex>`) from `raw_args`, combining them with the
/// `HVRS_ELEVATED` environment variable value.
pub fn parse_sentinel_args(
    raw_args: &[String],
    env_sentinel: Option<&str>,
) -> SentinelParseResult {
    let mut clean_args = Vec::with_capacity(raw_args.len());
    let mut from_relaunch_arg = false;
    let mut capture_nonce = None;

    for arg in raw_args {
        if arg == ELEVATED_ARG_SENTINEL {
            from_relaunch_arg = true;
            continue;
        }
        if let Some(nonce) = arg.strip_prefix(CLI_CAPTURE_ARG_PREFIX)
            && is_valid_capture_nonce(nonce)
        {
            capture_nonce = Some(nonce.to_string());
            continue;
        }
        clean_args.push(arg.clone());
    }

    let env_active = env_sentinel.is_some_and(|v| {
        let t = v.trim();
        t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes")
    });

    SentinelParseResult {
        clean_args,
        sentinel_active: from_relaunch_arg || env_active,
        from_relaunch_arg,
        capture_nonce,
    }
}

/// Validates that a CLI output-capture nonce is strictly 16..=64 ASCII hex digits
/// (preventing path traversal or invalid filename characters).
pub fn is_valid_capture_nonce(nonce: &str) -> bool {
    (16..=64).contains(&nonce.len()) && nonce.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns `true` for CLI subcommands that issue privileged queries (such as
/// `bcdedit /enum all`, `Confirm-SecureBootUEFI`, or TPM/CIM queries) and
/// therefore require High integrity.
pub fn cli_subcommand_needs_elevation(clean_args: &[String]) -> bool {
    if clean_args.is_empty() {
        return true;
    }
    if clean_args
        .iter()
        .any(|a| a == "-h" || a == "--help" || a == "help")
    {
        return false;
    }

    let mut idx = 0;
    let mut subcmd: Option<&str> = None;
    while idx < clean_args.len() {
        match clean_args[idx].as_str() {
            "--port-root" | "--dist" => {
                idx += 2;
                continue;
            }
            other if other.starts_with('-') => {
                idx += 1;
                continue;
            }
            other => {
                subcmd = Some(other);
                break;
            }
        }
    }

    matches!(
        subcmd,
        Some("detect" | "status" | "plan-install" | "sc-detect" | "sc-plan-install" | "sc-plan-revert")
    )
}

/// Pure elevation-decision function evaluated at startup.
pub fn decide_elevation(
    mode: LaunchMode,
    clean_args: &[String],
    token: TokenPrivilegeInfo,
    sentinel_active: bool,
) -> ElevationDecision {
    if !token.needs_elevation() {
        return ElevationDecision::ProceedDirectly;
    }
    if mode == LaunchMode::Cli && !cli_subcommand_needs_elevation(clean_args) {
        return ElevationDecision::ProceedUnprivilegedCli;
    }
    if sentinel_active {
        return ElevationDecision::ProceedSentinelGuard;
    }
    ElevationDecision::RelaunchElevated
}

/// Information about how the current process reached startup after bootstrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevationStatus {
    /// Already running at High integrity + Admin without relaunching.
    DirectHigh,
    /// Running inside the self-elevated child instance (`--hvrs-elevated` / `HVRS_ELEVATED=1`).
    SelfElevated { token: TokenPrivilegeInfo },
    /// Unprivileged CLI subcommand ran without needing elevation.
    UnprivilegedCli,
    /// Elevation was declined by the user (UAC cancelled) or could not complete;
    /// continuing in the current process so the GUI/CLI can accurately report Low/Medium.
    DeclinedOrUnavailable {
        token: TokenPrivilegeInfo,
        reason: String,
    },
}

/// Result of [`bootstrap_self_elevation`].
#[derive(Debug)]
pub enum BootstrapOutcome {
    /// Proceed executing the current process with `clean_args` and optional
    /// CLI stdout/stderr capture guard.
    Continue {
        clean_args: Vec<String>,
        status: ElevationStatus,
        cli_capture: Option<CliCaptureGuard>,
    },
    /// The elevated child was launched (and waited on in CLI mode); the current
    /// low/medium process should exit immediately with this [`ExitCode`].
    ExitParent(ExitCode),
}

/// Result of staging a verified copy of the running executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedExe {
    pub path: PathBuf,
    pub sha256: [u8; 32],
    pub copied: bool,
}

/// Structured error returned by [`stage_verified_copy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageError {
    /// Writing to the destination directory failed with `PermissionDenied`
    /// (expected when a Low-IL process attempts to write into Medium-IL `%LOCALAPPDATA%`).
    PermissionDenied(String),
    /// Any other I/O or integrity-verification failure.
    Other(String),
}

impl std::fmt::Display for StageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PermissionDenied(msg) | Self::Other(msg) => f.write_str(msg),
        }
    }
}

/// Returns the default normal-integrity staging path:
/// `%LOCALAPPDATA%\hyper-v-rs-loader\hyper-v-rs-loader.exe`.
pub fn default_staging_exe_path() -> Result<PathBuf, String> {
    let base = default_staging_dir()?;
    Ok(base.join(STAGING_EXE_NAME))
}

/// Returns `%LOCALAPPDATA%\hyper-v-rs-loader` (falling back to `%TEMP%\hyper-v-rs-loader`
/// only when `LOCALAPPDATA` is unset).
pub fn default_staging_dir() -> Result<PathBuf, String> {
    if let Ok(local) = env::var("LOCALAPPDATA")
        && !local.trim().is_empty()
    {
        return Ok(PathBuf::from(local).join(STAGING_DIR_NAME));
    }
    Ok(env::temp_dir().join(STAGING_DIR_NAME))
}

/// Copies `src_exe` bytes to `dest_exe` (creating parent directories as needed
/// so the newly created file inherits the destination's normal/Medium integrity
/// label and sheds any Low Mandatory Label) and verifies that the on-disk copy's
/// SHA-256 equals the source executable's SHA-256.
///
/// If `dest_exe` already exists with matching length and SHA-256, it is reused
/// without requiring write access (which also succeeds from a Low-IL process).
pub fn stage_verified_copy(src_exe: &Path, dest_exe: &Path) -> Result<StagedExe, StageError> {
    let src_bytes = fs::read(src_exe).map_err(|e| {
        StageError::Other(format!(
            "failed to read running executable {}: {e}",
            src_exe.display()
        ))
    })?;
    if src_bytes.is_empty() {
        return Err(StageError::Other(format!(
            "running executable {} is empty",
            src_exe.display()
        )));
    }
    let src_hash = sha256(&src_bytes);

    // Fast path: destination already holds the exact byte-for-byte verified copy.
    // Reading Medium-IL files is allowed even from a Low-IL process (MIC is NO_WRITE_UP).
    if let Ok(existing) = fs::read(dest_exe)
        && existing.len() == src_bytes.len()
        && sha256(&existing) == src_hash
    {
        return Ok(StagedExe {
            path: dest_exe.to_path_buf(),
            sha256: src_hash,
            copied: false,
        });
    }

    let parent = dest_exe.parent().ok_or_else(|| {
        StageError::Other(format!(
            "staging path {} has no parent directory",
            dest_exe.display()
        ))
    })?;

    fs::create_dir_all(parent).map_err(|e| classify_io_err("create staging directory", parent, e))?;

    // Write to a fresh temporary file first so NTFS assigns a fresh security
    // descriptor inheriting the destination directory's Medium integrity label.
    let seq = STAGE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!("{STAGING_EXE_NAME}.tmp.{}.{seq}", std::process::id());
    let tmp_path = parent.join(tmp_name);
    fs::write(&tmp_path, &src_bytes)
        .map_err(|e| classify_io_err("write temporary staged exe", &tmp_path, e))?;

    // Verify temporary copy before moving into place.
    let tmp_check = fs::read(&tmp_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        StageError::Other(format!(
            "failed to re-read temporary staged exe {}: {e}",
            tmp_path.display()
        ))
    })?;
    if tmp_check.len() != src_bytes.len() || sha256(&tmp_check) != src_hash {
        let _ = fs::remove_file(&tmp_path);
        return Err(StageError::Other(format!(
            "SHA-256 verification failed on temporary staged exe {}",
            tmp_path.display()
        )));
    }

    // Replace destination atomically/cleanly (removing stale dest first on Windows).
    if let Err(rename_err) = fs::rename(&tmp_path, dest_exe) {
        if dest_exe.exists() {
            let _ = fs::remove_file(dest_exe);
        }
        if let Err(retry_err) = fs::rename(&tmp_path, dest_exe) {
            let _ = fs::remove_file(&tmp_path);
            // If another instance already placed the exact same bytes, accept it.
            if let Ok(existing) = fs::read(dest_exe)
                && existing.len() == src_bytes.len()
                && sha256(&existing) == src_hash
            {
                return Ok(StagedExe {
                    path: dest_exe.to_path_buf(),
                    sha256: src_hash,
                    copied: false,
                });
            }
            if retry_err.kind() == io::ErrorKind::PermissionDenied
                || rename_err.kind() == io::ErrorKind::PermissionDenied
            {
                return Err(StageError::PermissionDenied(format!(
                    "permission denied placing staged exe {} (rename: {rename_err}; retry: {retry_err})",
                    dest_exe.display()
                )));
            }
            return Err(StageError::Other(format!(
                "failed to place staged exe {} (rename: {rename_err}; retry: {retry_err})",
                dest_exe.display()
            )));
        }
    }

    // Final post-placement SHA-256 verification on the destination path itself.
    let dest_bytes = fs::read(dest_exe).map_err(|e| {
        StageError::Other(format!(
            "failed to re-read staged exe {} for SHA-256 verification: {e}",
            dest_exe.display()
        ))
    })?;
    let dest_hash = sha256(&dest_bytes);
    if dest_bytes.len() != src_bytes.len() || dest_hash != src_hash {
        let _ = fs::remove_file(dest_exe);
        return Err(StageError::Other(format!(
            "staged exe {} SHA-256 mismatch: actual {} != source {}",
            dest_exe.display(),
            sha256_hex(&dest_hash),
            sha256_hex(&src_hash)
        )));
    }

    Ok(StagedExe {
        path: dest_exe.to_path_buf(),
        sha256: src_hash,
        copied: true,
    })
}

fn classify_io_err(action: &str, path: &Path, err: io::Error) -> StageError {
    let msg = format!("failed to {action} {}: {err}", path.display());
    if err.kind() == io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(5) {
        StageError::PermissionDenied(msg)
    } else {
        StageError::Other(msg)
    }
}

/// Formats one argument according to standard Windows `CommandLineToArgvW`
/// quoting rules.
pub fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Builds the full `lpParameters` string passed to the elevated child process,
/// prepending `--hvrs-elevated` and (for CLI mode) `--hvrs-capture-nonce=<nonce>`.
pub fn build_relaunch_parameters(
    clean_args: &[String],
    capture_nonce: Option<&str>,
) -> String {
    let mut parts = Vec::with_capacity(clean_args.len() + 2);
    parts.push(ELEVATED_ARG_SENTINEL.to_string());
    if let Some(nonce) = capture_nonce {
        parts.push(format!("{CLI_CAPTURE_ARG_PREFIX}{nonce}"));
    }
    for arg in clean_args {
        parts.push(quote_win32_arg(arg));
    }
    parts.join(" ")
}

/// Builds the elevated PowerShell bootstrap script used ONLY when the current
/// process is at Low integrity and Windows MIC (`NO_WRITE_UP`) denies writing
/// the first-time staged copy into `%LOCALAPPDATA%\hyper-v-rs-loader\`.
///
/// The script is run via `ShellExecuteExW("runas", "%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", ...)`
/// (System32 has no Low Mandatory Label), copies `src_exe` bytes freshly to
/// `dest_exe` (shedding the Low label), verifies SHA-256 == `expected_sha256_hex`,
/// sets `HVRS_ELEVATED=1`, and launches `dest_exe` at High integrity.
pub fn build_low_il_bootstrap_script(
    src_exe: &Path,
    dest_exe: &Path,
    expected_sha256_hex: &str,
    child_args: &str,
    wait_for_exit: bool,
) -> String {
    let src_ps = ps_single_quote(&src_exe.display().to_string());
    let dst_ps = ps_single_quote(&dest_exe.display().to_string());
    let hash_ps = ps_single_quote(expected_sha256_hex);
    let args_ps = ps_single_quote(child_args);

    let launch_block = if wait_for_exit {
        "$p = Start-Process -FilePath $dst -ArgumentList $argLine -WindowStyle Hidden -Wait -PassThru\nexit $p.ExitCode"
    } else {
        "Start-Process -FilePath $dst -ArgumentList $argLine | Out-Null\nexit 0"
    };

    format!(
        "\
$ErrorActionPreference = 'Stop'
$src = {src_ps}
$dst = {dst_ps}
$exp = {hash_ps}
$argLine = {args_ps}
$dir = [System.IO.Path]::GetDirectoryName($dst)
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$bytes = [System.IO.File]::ReadAllBytes($src)
$tmp = \"$dst.tmp.$PID\"
[System.IO.File]::WriteAllBytes($tmp, $bytes)
$sha = [System.Security.Cryptography.SHA256]::Create()
try {{
    $actual = ([System.BitConverter]::ToString($sha.ComputeHash([System.IO.File]::ReadAllBytes($tmp))) -replace '-', '').ToLowerInvariant()
}} finally {{ $sha.Dispose() }}
if ($actual -ne $exp) {{
    Remove-Item -Force -LiteralPath $tmp -ErrorAction SilentlyContinue
    exit 97
}}
Move-Item -Force -LiteralPath $tmp -Destination $dst
$sha2 = [System.Security.Cryptography.SHA256]::Create()
try {{
    $final = ([System.BitConverter]::ToString($sha2.ComputeHash([System.IO.File]::ReadAllBytes($dst))) -replace '-', '').ToLowerInvariant()
}} finally {{ $sha2.Dispose() }}
if ($final -ne $exp) {{
    Remove-Item -Force -LiteralPath $dst -ErrorAction SilentlyContinue
    exit 98
}}
$env:HVRS_ELEVATED = '1'
{launch_block}
"
    )
}

fn ps_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn encode_utf16le_base64(input: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::with_capacity(input.len() * 2);
    for unit in input.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Entry-point bootstrap called at the very start of `hyper-v-rs-loader.exe`.
///
/// Handles both GUI mode (empty `raw_args`) and CLI mode (non-empty `raw_args`).
/// When already running at High integrity with Admin elevation, or when running
/// an unprivileged CLI subcommand or guarded by `HVRS_ELEVATED=1` / `--hvrs-elevated`,
/// returns [`BootstrapOutcome::Continue`] with zero copying or relaunching.
pub fn bootstrap_self_elevation(raw_args: &[String]) -> BootstrapOutcome {
    let env_sentinel = env::var(ELEVATED_ENV_VAR).ok();
    let parsed = parse_sentinel_args(raw_args, env_sentinel.as_deref());
    let mode = if parsed.clean_args.is_empty() {
        LaunchMode::Gui
    } else {
        LaunchMode::Cli
    };

    let cli_capture = parsed
        .capture_nonce
        .as_deref()
        .and_then(|nonce| activate_cli_capture(nonce).ok());

    let token = query_token_privilege_info();
    match decide_elevation(mode, &parsed.clean_args, token, parsed.sentinel_active) {
        ElevationDecision::ProceedDirectly => {
            let status = if parsed.from_relaunch_arg || parsed.sentinel_active {
                ElevationStatus::SelfElevated { token }
            } else {
                ElevationStatus::DirectHigh
            };
            BootstrapOutcome::Continue {
                clean_args: parsed.clean_args,
                status,
                cli_capture,
            }
        }
        ElevationDecision::ProceedUnprivilegedCli => BootstrapOutcome::Continue {
            clean_args: parsed.clean_args,
            status: ElevationStatus::UnprivilegedCli,
            cli_capture,
        },
        ElevationDecision::ProceedSentinelGuard => BootstrapOutcome::Continue {
            clean_args: parsed.clean_args,
            status: ElevationStatus::SelfElevated { token },
            cli_capture,
        },
        ElevationDecision::RelaunchElevated => {
            match relaunch_staged_elevated(mode, &parsed.clean_args) {
                Ok(exit_code) => BootstrapOutcome::ExitParent(exit_code),
                Err(reason) => {
                    if mode == LaunchMode::Cli {
                        eprintln!(
                            "warning: self-elevation to High integrity did not complete ({reason}); continuing at {} integrity",
                            token.integrity_name()
                        );
                    }
                    BootstrapOutcome::Continue {
                        clean_args: parsed.clean_args,
                        status: ElevationStatus::DeclinedOrUnavailable { token, reason },
                        cli_capture,
                    }
                }
            }
        }
    }
}

/// RAII guard that redirects the elevated child's stdout/stderr to private
/// capture files under `%LOCALAPPDATA%\hyper-v-rs-loader\cli-out\` and flushes
/// & restores standard handles on drop.
#[derive(Debug)]
pub struct CliCaptureGuard {
    #[cfg(windows)]
    prev_stdout: *mut core::ffi::c_void,
    #[cfg(windows)]
    prev_stderr: *mut core::ffi::c_void,
    #[cfg(windows)]
    _out_file: fs::File,
    #[cfg(windows)]
    _err_file: fs::File,
}

#[cfg(windows)]
impl Drop for CliCaptureGuard {
    fn drop(&mut self) {
        use std::io::Write;
        let _ = io::stdout().flush();
        let _ = io::stderr().flush();
        // SAFETY: Restoring original standard handles obtained from GetStdHandle.
        unsafe {
            let _ = win32::SetStdHandle(win32::STD_OUTPUT_HANDLE, self.prev_stdout);
            let _ = win32::SetStdHandle(win32::STD_ERROR_HANDLE, self.prev_stderr);
        }
    }
}

#[cfg(windows)]
fn cli_capture_paths(nonce: &str) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    if !is_valid_capture_nonce(nonce) {
        return Err(format!("invalid capture nonce '{nonce}'"));
    }
    let dir = default_staging_dir()?.join(CLI_OUT_DIR_NAME);
    let out_path = dir.join(format!("{nonce}.out"));
    let err_path = dir.join(format!("{nonce}.err"));
    Ok((dir, out_path, err_path))
}

#[cfg(windows)]
fn activate_cli_capture(nonce: &str) -> Result<CliCaptureGuard, String> {
    use std::os::windows::io::AsRawHandle;

    let (dir, out_path, err_path) = cli_capture_paths(nonce)?;
    fs::create_dir_all(&dir)
        .map_err(|e| format!("failed to create cli capture dir {}: {e}", dir.display()))?;
    cleanup_stale_cli_captures(&dir);

    let out_file = fs::File::create(&out_path)
        .map_err(|e| format!("failed to create {}: {e}", out_path.display()))?;
    let err_file = fs::File::create(&err_path)
        .map_err(|e| format!("failed to create {}: {e}", err_path.display()))?;

    // SAFETY: Standard handle query and redirection to valid open file handles
    // kept alive for the entire lifetime of `CliCaptureGuard`.
    let (prev_stdout, prev_stderr) = unsafe {
        let prev_out = win32::GetStdHandle(win32::STD_OUTPUT_HANDLE);
        let prev_err = win32::GetStdHandle(win32::STD_ERROR_HANDLE);
        let _ = win32::SetStdHandle(win32::STD_OUTPUT_HANDLE, out_file.as_raw_handle());
        let _ = win32::SetStdHandle(win32::STD_ERROR_HANDLE, err_file.as_raw_handle());
        (prev_out, prev_err)
    };

    Ok(CliCaptureGuard {
        prev_stdout,
        prev_stderr,
        _out_file: out_file,
        _err_file: err_file,
    })
}

#[cfg(not(windows))]
fn activate_cli_capture(_nonce: &str) -> Result<CliCaptureGuard, String> {
    Err("CLI capture relay is Windows-only".to_string())
}

#[cfg(windows)]
fn cleanup_stale_cli_captures(dir: &Path) {
    use std::time::{Duration, SystemTime};
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(120))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(meta) = entry.metadata()
            && let Ok(modified) = meta.modified()
            && modified < cutoff
        {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(windows)]
fn generate_capture_nonce() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = STAGE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{pid:08x}{nanos:016x}{seq:04x}")
}

#[cfg(windows)]
fn replay_cli_capture(nonce: &str) -> bool {
    use std::io::Write;
    let Ok((_, out_path, err_path)) = cli_capture_paths(nonce) else {
        return false;
    };
    let mut saw_capture = false;
    if let Ok(bytes) = fs::read(&out_path) {
        saw_capture = true;
        if !bytes.is_empty() {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(&bytes);
            let _ = stdout.flush();
        }
    }
    if let Ok(bytes) = fs::read(&err_path) {
        saw_capture = true;
        if !bytes.is_empty() {
            let mut stderr = io::stderr().lock();
            let _ = stderr.write_all(&bytes);
            let _ = stderr.flush();
        }
    }
    let _ = fs::remove_file(&out_path);
    let _ = fs::remove_file(&err_path);
    saw_capture
}

#[cfg(windows)]
fn relaunch_staged_elevated(mode: LaunchMode, clean_args: &[String]) -> Result<ExitCode, String> {
    let src_exe =
        env::current_exe().map_err(|e| format!("failed to determine current_exe: {e}"))?;
    let dest_exe = default_staging_exe_path()?;

    let capture_nonce = if mode == LaunchMode::Cli {
        Some(generate_capture_nonce())
    } else {
        None
    };
    let child_params = build_relaunch_parameters(clean_args, capture_nonce.as_deref());
    let wait_for_exit = mode == LaunchMode::Cli;

    let exit_u32 = match stage_verified_copy(&src_exe, &dest_exe) {
        Ok(staged) => {
            let show = if mode == LaunchMode::Cli {
                win32::SW_HIDE
            } else {
                win32::SW_SHOWNORMAL
            };
            win32::shell_execute_runas(&staged.path, &child_params, show, wait_for_exit)?
        }
        Err(StageError::PermissionDenied(_)) => {
            // Current process is Low-IL and cannot directly write into Medium-IL %LOCALAPPDATA%.
            // Launch System32 Windows PowerShell (which carries no Low Mandatory Label) via
            // ShellExecuteExW("runas") to perform the byte-for-byte SHA-256-verified staging
            // copy into %LOCALAPPDATA%\hyper-v-rs-loader\hyper-v-rs-loader.exe and execute it
            // at High integrity in a single UAC consent step.
            let src_bytes = fs::read(&src_exe).map_err(|e| {
                format!(
                    "failed to read {} for Low-IL elevated bootstrap: {e}",
                    src_exe.display()
                )
            })?;
            let src_hash_hex = sha256_hex(&sha256(&src_bytes));
            let script = build_low_il_bootstrap_script(
                &src_exe,
                &dest_exe,
                &src_hash_hex,
                &child_params,
                wait_for_exit,
            );
            let encoded = encode_utf16le_base64(&script);
            let ps_exe = system_powershell_path();
            let ps_params = format!(
                "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand {encoded}"
            );
            // Always wait for the short-lived PowerShell bootstrap wrapper so we detect
            // MIC write denial (e.g., when Windows skips Appinfo for an already-elevated
            // Low-IL caller) rather than silently exiting the parent.
            let ps_exit = win32::shell_execute_runas(&ps_exe, &ps_params, win32::SW_HIDE, true)?;
            if ps_exit != 0 && capture_nonce.is_none() {
                return Err(format!(
                    "Low-IL staging bootstrap exited with code {ps_exit} (Windows MIC blocked writing to %LOCALAPPDATA%); run in an elevated shell: icacls \"{}\" /setintegritylevel High",
                    src_exe.display()
                ));
            }
            ps_exit
        }
        Err(StageError::Other(msg)) => return Err(msg),
    };

    if let Some(nonce) = capture_nonce.as_deref() {
        let saw_capture = replay_cli_capture(nonce);
        if !saw_capture {
            return Err(format!(
                "relaunched child exited ({exit_u32}) without High-IL CLI capture output (Windows inherited Low integrity from already-elevated Low-IL caller); run in an elevated shell: icacls \"{}\" /setintegritylevel High",
                src_exe.display()
            ));
        }
    }

    Ok(u32_to_exit_code(exit_u32))
}

#[cfg(not(windows))]
fn relaunch_staged_elevated(_mode: LaunchMode, _clean_args: &[String]) -> Result<ExitCode, String> {
    Err("Windows self-elevation is unavailable on this platform".to_string())
}

#[cfg(windows)]
fn system_powershell_path() -> PathBuf {
    let sys_root = env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    PathBuf::from(sys_root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

/// Converts a Win32 `u32` process exit code to Rust's [`ExitCode`], ensuring
/// non-zero codes whose low byte is `0` (such as `256`) still report failure.
pub fn u32_to_exit_code(code: u32) -> ExitCode {
    if code == 0 {
        ExitCode::SUCCESS
    } else {
        let low = (code & 0xFF) as u8;
        if low == 0 {
            ExitCode::FAILURE
        } else {
            ExitCode::from(low)
        }
    }
}

/// Queries the current process token for `TokenElevation`, `TokenIntegrityLevel`,
/// and enabled `BUILTIN\Administrators` group membership.
#[cfg(windows)]
pub fn query_token_privilege_info() -> TokenPrivilegeInfo {
    win32::query_token_privilege_info()
}

#[cfg(not(windows))]
pub fn query_token_privilege_info() -> TokenPrivilegeInfo {
    TokenPrivilegeInfo {
        is_elevated: false,
        is_admin_group: false,
        integrity_level: IntegrityLevel::Unknown(u32::MAX),
    }
}

#[cfg(windows)]
mod win32 {
    use super::{IntegrityLevel, TokenPrivilegeInfo};
    use core::ffi::c_void;
    use core::mem::{offset_of, size_of};
    use core::ptr;
    use std::path::Path;

    pub type Handle = *mut c_void;
    pub type Bool = i32;

    pub const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    pub const STD_ERROR_HANDLE: u32 = (-12i32) as u32;
    pub const SW_HIDE: i32 = 0;
    pub const SW_SHOWNORMAL: i32 = 1;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    const TOKEN_INTEGRITY_LEVEL_CLASS: u32 = 25;

    const SECURITY_BUILTIN_DOMAIN_RID: u32 = 0x0000_0020;
    const DOMAIN_ALIAS_RID_ADMINS: u32 = 0x0000_0220;

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SEE_MASK_NOASYNC: u32 = 0x0000_0100;
    const SEE_MASK_FLAG_NO_UI: u32 = 0x0000_0400;
    const INFINITE: u32 = 0xFFFF_FFFF;
    const ERROR_CANCELLED: u32 = 1223;

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenMandatoryLabel {
        label: SidAndAttributes,
    }

    #[repr(C)]
    struct SidIdentifierAuthority {
        value: [u8; 6],
    }

    #[repr(C)]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: Handle,
        lp_verb: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show: i32,
        h_inst_app: Handle,
        lp_id_list: *mut c_void,
        lp_class: *const u16,
        hkey_class: Handle,
        dw_hot_key: u32,
        h_icon_or_monitor: Handle,
        h_process: Handle,
    }

    // Compile-time ABI layout verification for all external Win32 structs.
    const _: () = {
        assert!(size_of::<TokenElevation>() == 4);
        assert!(offset_of!(TokenElevation, token_is_elevated) == 0);
        assert!(size_of::<SidIdentifierAuthority>() == 6);
        assert!(offset_of!(SidIdentifierAuthority, value) == 0);
    };

    #[cfg(target_pointer_width = "64")]
    const _: () = {
        assert!(size_of::<SidAndAttributes>() == 16);
        assert!(offset_of!(SidAndAttributes, sid) == 0);
        assert!(offset_of!(SidAndAttributes, attributes) == 8);

        assert!(size_of::<TokenMandatoryLabel>() == 16);
        assert!(offset_of!(TokenMandatoryLabel, label) == 0);

        assert!(size_of::<ShellExecuteInfoW>() == 112);
        assert!(offset_of!(ShellExecuteInfoW, cb_size) == 0);
        assert!(offset_of!(ShellExecuteInfoW, f_mask) == 4);
        assert!(offset_of!(ShellExecuteInfoW, hwnd) == 8);
        assert!(offset_of!(ShellExecuteInfoW, lp_verb) == 16);
        assert!(offset_of!(ShellExecuteInfoW, lp_file) == 24);
        assert!(offset_of!(ShellExecuteInfoW, lp_parameters) == 32);
        assert!(offset_of!(ShellExecuteInfoW, lp_directory) == 40);
        assert!(offset_of!(ShellExecuteInfoW, n_show) == 48);
        assert!(offset_of!(ShellExecuteInfoW, h_inst_app) == 56);
        assert!(offset_of!(ShellExecuteInfoW, lp_id_list) == 64);
        assert!(offset_of!(ShellExecuteInfoW, lp_class) == 72);
        assert!(offset_of!(ShellExecuteInfoW, hkey_class) == 80);
        assert!(offset_of!(ShellExecuteInfoW, dw_hot_key) == 88);
        assert!(offset_of!(ShellExecuteInfoW, h_icon_or_monitor) == 96);
        assert!(offset_of!(ShellExecuteInfoW, h_process) == 104);
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(h_object: Handle) -> Bool;
        fn GetLastError() -> u32;
        fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut u32) -> Bool;
        pub fn GetStdHandle(n_std_handle: u32) -> Handle;
        pub fn SetStdHandle(n_std_handle: u32, h_handle: Handle) -> Bool;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: Handle,
            desired_access: u32,
            token_handle: *mut Handle,
        ) -> Bool;
        fn GetTokenInformation(
            token_handle: Handle,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> Bool;
        fn GetSidSubAuthorityCount(p_sid: *mut c_void) -> *mut u8;
        fn GetSidSubAuthority(p_sid: *mut c_void, n_sub_authority: u32) -> *mut u32;
        fn AllocateAndInitializeSid(
            p_identifier_authority: *const SidIdentifierAuthority,
            n_sub_authority_count: u8,
            n_sub_authority0: u32,
            n_sub_authority1: u32,
            n_sub_authority2: u32,
            n_sub_authority3: u32,
            n_sub_authority4: u32,
            n_sub_authority5: u32,
            n_sub_authority6: u32,
            n_sub_authority7: u32,
            p_sid: *mut *mut c_void,
        ) -> Bool;
        fn CheckTokenMembership(
            token_handle: Handle,
            sid_to_check: *mut c_void,
            is_member: *mut Bool,
        ) -> Bool;
        fn FreeSid(p_sid: *mut c_void) -> *mut c_void;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> Bool;
    }

    struct HandleGuard(Handle);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Valid Win32 handle owned by this guard.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    pub fn query_token_privilege_info() -> TokenPrivilegeInfo {
        let mut token: Handle = ptr::null_mut();
        // SAFETY: Read-only query of current process token with TOKEN_QUERY.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if opened == 0 || token.is_null() {
            return TokenPrivilegeInfo {
                is_elevated: false,
                is_admin_group: false,
                integrity_level: IntegrityLevel::Unknown(u32::MAX),
            };
        }
        let _token_guard = HandleGuard(token);

        // 1. TokenElevation
        let mut elev = TokenElevation {
            token_is_elevated: 0,
        };
        let mut ret_len: u32 = 0;
        // SAFETY: Output buffer matches `TokenElevation` size and alignment.
        let elev_ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                (&mut elev as *mut TokenElevation).cast::<c_void>(),
                size_of::<TokenElevation>() as u32,
                &mut ret_len,
            )
        };
        let is_elevated = elev_ok != 0 && elev.token_is_elevated != 0;

        // 2. TokenIntegrityLevel
        let mut needed: u32 = 0;
        // SAFETY: Probing required buffer length with null pointer and zero size.
        unsafe {
            let _ = GetTokenInformation(
                token,
                TOKEN_INTEGRITY_LEVEL_CLASS,
                ptr::null_mut(),
                0,
                &mut needed,
            );
        }

        let integrity_level = if (needed as usize) >= size_of::<TokenMandatoryLabel>() {
            let words = (needed as usize).div_ceil(size_of::<usize>());
            let mut buf = vec![0usize; words];
            let mut actual: u32 = 0;
            // SAFETY: `buf` is pointer-aligned and holds at least `needed` bytes.
            let ok = unsafe {
                GetTokenInformation(
                    token,
                    TOKEN_INTEGRITY_LEVEL_CLASS,
                    buf.as_mut_ptr().cast::<c_void>(),
                    (buf.len() * size_of::<usize>()) as u32,
                    &mut actual,
                )
            };
            if ok != 0 && (actual as usize) >= size_of::<TokenMandatoryLabel>() {
                // SAFETY: `buf` contains a valid `TokenMandatoryLabel` populated by Windows.
                let label = unsafe { &*(buf.as_ptr().cast::<TokenMandatoryLabel>()) };
                if !label.label.sid.is_null() {
                    // SAFETY: `label.label.sid` points to the SID inside `buf`.
                    let count_ptr = unsafe { GetSidSubAuthorityCount(label.label.sid) };
                    if !count_ptr.is_null() {
                        let count = unsafe { *count_ptr };
                        if count > 0 {
                            // SAFETY: `count - 1` is the final sub-authority RID of the label SID.
                            let rid_ptr = unsafe {
                                GetSidSubAuthority(label.label.sid, u32::from(count - 1))
                            };
                            if !rid_ptr.is_null() {
                                IntegrityLevel::from_rid(unsafe { *rid_ptr })
                            } else {
                                IntegrityLevel::Unknown(u32::MAX)
                            }
                        } else {
                            IntegrityLevel::Unknown(u32::MAX)
                        }
                    } else {
                        IntegrityLevel::Unknown(u32::MAX)
                    }
                } else {
                    IntegrityLevel::Unknown(u32::MAX)
                }
            } else {
                IntegrityLevel::Unknown(u32::MAX)
            }
        } else {
            IntegrityLevel::Unknown(u32::MAX)
        };

        // 3. Enabled BUILTIN\Administrators membership
        let is_admin_group = check_builtin_admins_member();

        TokenPrivilegeInfo {
            is_elevated,
            is_admin_group,
            integrity_level,
        }
    }

    fn check_builtin_admins_member() -> bool {
        let nt_authority = SidIdentifierAuthority {
            value: [0, 0, 0, 0, 0, 5],
        };
        let mut admin_sid: *mut c_void = ptr::null_mut();
        // SAFETY: Valid authority struct and output pointer; freed by `SidGuard`.
        let ok = unsafe {
            AllocateAndInitializeSid(
                &nt_authority,
                2,
                SECURITY_BUILTIN_DOMAIN_RID,
                DOMAIN_ALIAS_RID_ADMINS,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut admin_sid,
            )
        };
        if ok == 0 || admin_sid.is_null() {
            return false;
        }

        struct SidGuard(*mut c_void);
        impl Drop for SidGuard {
            fn drop(&mut self) {
                // SAFETY: Valid SID allocated by `AllocateAndInitializeSid`.
                unsafe {
                    let _ = FreeSid(self.0);
                }
            }
        }
        let _sid_guard = SidGuard(admin_sid);

        let mut is_member: Bool = 0;
        // SAFETY: Passing NULL token checks the calling thread/process effective token.
        let checked = unsafe { CheckTokenMembership(ptr::null_mut(), admin_sid, &mut is_member) };
        checked != 0 && is_member != 0
    }

    pub fn shell_execute_runas(
        exe_path: &Path,
        parameters: &str,
        n_show: i32,
        wait_for_exit: bool,
    ) -> Result<u32, String> {
        let verb_w = to_wide_nul("runas");
        let file_w = to_wide_nul(&exe_path.display().to_string());
        let params_w = to_wide_nul(parameters);
        let dir_w = exe_path
            .parent()
            .map(|p| to_wide_nul(&p.display().to_string()));

        let mut sei = ShellExecuteInfoW {
            cb_size: size_of::<ShellExecuteInfoW>() as u32,
            f_mask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            hwnd: ptr::null_mut(),
            lp_verb: verb_w.as_ptr(),
            lp_file: file_w.as_ptr(),
            lp_parameters: if parameters.is_empty() {
                ptr::null()
            } else {
                params_w.as_ptr()
            },
            lp_directory: dir_w.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
            n_show,
            h_inst_app: ptr::null_mut(),
            lp_id_list: ptr::null_mut(),
            lp_class: ptr::null(),
            hkey_class: ptr::null_mut(),
            dw_hot_key: 0,
            h_icon_or_monitor: ptr::null_mut(),
            h_process: ptr::null_mut(),
        };

        // SAFETY: All wide-string buffers live until after `ShellExecuteExW` returns,
        // and `cb_size` matches `size_of::<ShellExecuteInfoW>()`.
        let ok = unsafe { ShellExecuteExW(&mut sei) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_CANCELLED {
                return Err("UAC elevation prompt was cancelled by the user (ERROR_CANCELLED)".to_string());
            }
            return Err(format!(
                "ShellExecuteExW(runas, {}) failed with Win32 error {err}",
                exe_path.display()
            ));
        }

        let _proc_guard = HandleGuard(sei.h_process);
        if !wait_for_exit || sei.h_process.is_null() {
            return Ok(0);
        }

        // SAFETY: `sei.h_process` is a valid process handle owned by `_proc_guard`.
        unsafe {
            let _ = WaitForSingleObject(sei.h_process, INFINITE);
        }
        let mut exit_code: u32 = 0;
        // SAFETY: Valid process handle and writable `u32` out-parameter.
        let got_code = unsafe { GetExitCodeProcess(sei.h_process, &mut exit_code) };
        if got_code == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("GetExitCodeProcess failed with Win32 error {err}"));
        }
        Ok(exit_code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(integrity: IntegrityLevel, is_elevated: bool, is_admin_group: bool) -> TokenPrivilegeInfo {
        TokenPrivilegeInfo {
            is_elevated,
            is_admin_group,
            integrity_level: integrity,
        }
    }

    #[test]
    fn integrity_level_rid_mapping_and_threshold() {
        assert_eq!(IntegrityLevel::from_rid(0x0000), IntegrityLevel::Untrusted);
        assert_eq!(IntegrityLevel::from_rid(0x1000), IntegrityLevel::Low);
        assert_eq!(IntegrityLevel::from_rid(0x2000), IntegrityLevel::Medium);
        assert_eq!(IntegrityLevel::from_rid(0x2100), IntegrityLevel::MediumPlus);
        assert_eq!(IntegrityLevel::from_rid(0x3000), IntegrityLevel::High);
        assert_eq!(IntegrityLevel::from_rid(0x4000), IntegrityLevel::System);
        assert_eq!(
            IntegrityLevel::from_rid(0x5000),
            IntegrityLevel::ProtectedProcess
        );

        assert!(!IntegrityLevel::Untrusted.is_at_least_high());
        assert!(!IntegrityLevel::Low.is_at_least_high());
        assert!(!IntegrityLevel::Medium.is_at_least_high());
        assert!(!IntegrityLevel::MediumPlus.is_at_least_high());
        assert!(IntegrityLevel::High.is_at_least_high());
        assert!(IntegrityLevel::System.is_at_least_high());
        assert!(IntegrityLevel::ProtectedProcess.is_at_least_high());

        assert_eq!(IntegrityLevel::Low.as_name(), "Low");
        assert_eq!(IntegrityLevel::Medium.as_name(), "Medium");
        assert_eq!(IntegrityLevel::High.as_name(), "High");
        assert_eq!(IntegrityLevel::System.as_name(), "System");
        assert_eq!(IntegrityLevel::Unknown(u32::MAX).as_name(), "Unknown");
    }

    #[test]
    fn token_privilege_detects_admin_low_il_and_standard_medium_il() {
        // The exact dist\ Low-IL bug: Admin group + TokenElevation=1, but Low integrity!
        let admin_low = token(IntegrityLevel::Low, true, true);
        assert!(!admin_low.is_high_admin());
        assert!(admin_low.needs_elevation());

        // Standard non-elevated Medium token
        let std_med = token(IntegrityLevel::Medium, false, false);
        assert!(!std_med.is_high_admin());
        assert!(std_med.needs_elevation());

        // High integrity without elevation/admin group
        let high_non_admin = token(IntegrityLevel::High, false, false);
        assert!(high_non_admin.needs_elevation());

        // Proper High integrity + elevated Admin
        let high_admin = token(IntegrityLevel::High, true, true);
        assert!(high_admin.is_high_admin());
        assert!(!high_admin.needs_elevation());

        // System integrity
        let sys = token(IntegrityLevel::System, true, true);
        assert!(sys.is_high_admin());
        assert!(!sys.needs_elevation());
    }

    #[test]
    fn no_relaunch_when_high_integrity_admin() {
        let high = token(IntegrityLevel::High, true, true);
        assert_eq!(
            decide_elevation(LaunchMode::Gui, &[], high, false),
            ElevationDecision::ProceedDirectly
        );
        assert_eq!(
            decide_elevation(
                LaunchMode::Cli,
                &["detect".to_string(), "--json".to_string()],
                high,
                false
            ),
            ElevationDecision::ProceedDirectly
        );
        assert_eq!(
            decide_elevation(
                LaunchMode::Cli,
                &["plan-install".to_string()],
                high,
                false
            ),
            ElevationDecision::ProceedDirectly
        );
    }

    #[test]
    fn relaunches_when_low_or_medium_for_gui_and_privileged_cli() {
        let low_admin = token(IntegrityLevel::Low, true, true);
        let medium = token(IntegrityLevel::Medium, false, false);

        assert_eq!(
            decide_elevation(LaunchMode::Gui, &[], low_admin, false),
            ElevationDecision::RelaunchElevated
        );
        assert_eq!(
            decide_elevation(LaunchMode::Gui, &[], medium, false),
            ElevationDecision::RelaunchElevated
        );
        for sub in [
            "detect",
            "status",
            "plan-install",
            "sc-detect",
            "sc-plan-install",
            "sc-plan-revert",
        ] {
            assert_eq!(
                decide_elevation(
                    LaunchMode::Cli,
                    &[sub.to_string(), "--json".to_string()],
                    low_admin,
                    false
                ),
                ElevationDecision::RelaunchElevated,
                "expected {sub} to trigger self-elevation at Low IL"
            );
        }

        // Unprivileged CLI commands proceed without triggering UAC
        for unpriv in ["--help", "self-check", "print-script", "verify", "plan-uninstall"] {
            assert_eq!(
                decide_elevation(LaunchMode::Cli, &[unpriv.to_string()], low_admin, false),
                ElevationDecision::ProceedUnprivilegedCli,
                "expected {unpriv} not to force UAC relaunch"
            );
        }
    }

    #[test]
    fn sentinel_anti_loop_guard_blocks_relaunch_via_env_or_argv() {
        let low_admin = token(IntegrityLevel::Low, true, true);

        // 1. Env var sentinel (`HVRS_ELEVATED=1`)
        let parsed_env = parse_sentinel_args(&["detect".to_string()], Some("1"));
        assert!(parsed_env.sentinel_active);
        assert!(!parsed_env.from_relaunch_arg);
        assert_eq!(parsed_env.clean_args, vec!["detect"]);
        assert_eq!(
            decide_elevation(
                LaunchMode::Cli,
                &parsed_env.clean_args,
                low_admin,
                parsed_env.sentinel_active
            ),
            ElevationDecision::ProceedSentinelGuard
        );

        // 2. Argv sentinel (`--hvrs-elevated`) + capture nonce stripped cleanly
        let nonce = "0123456789abcdef0123456789abcdef";
        let raw = vec![
            ELEVATED_ARG_SENTINEL.to_string(),
            format!("{CLI_CAPTURE_ARG_PREFIX}{nonce}"),
            "detect".to_string(),
            "--json".to_string(),
        ];
        let parsed_arg = parse_sentinel_args(&raw, None);
        assert!(parsed_arg.sentinel_active);
        assert!(parsed_arg.from_relaunch_arg);
        assert_eq!(parsed_arg.capture_nonce.as_deref(), Some(nonce));
        assert_eq!(parsed_arg.clean_args, vec!["detect", "--json"]);
        assert_eq!(
            decide_elevation(
                LaunchMode::Cli,
                &parsed_arg.clean_args,
                low_admin,
                parsed_arg.sentinel_active
            ),
            ElevationDecision::ProceedSentinelGuard
        );

        // 3. GUI mode with argv sentinel yields empty clean_args (still GUI) and never loops
        let parsed_gui = parse_sentinel_args(&[ELEVATED_ARG_SENTINEL.to_string()], None);
        assert!(parsed_gui.clean_args.is_empty());
        assert!(parsed_gui.sentinel_active);
        assert_eq!(
            decide_elevation(
                LaunchMode::Gui,
                &parsed_gui.clean_args,
                low_admin,
                parsed_gui.sentinel_active
            ),
            ElevationDecision::ProceedSentinelGuard
        );

        // 4. Malformed capture nonce (path traversal) is rejected
        let bad = vec![format!("{CLI_CAPTURE_ARG_PREFIX}../../evil")];
        let parsed_bad = parse_sentinel_args(&bad, None);
        assert!(parsed_bad.capture_nonce.is_none());
    }

    #[test]
    fn stage_verified_copy_hashes_reuses_and_replaces_stale_files() {
        let base = env::temp_dir().join(format!(
            "loader_core_elevate_stage_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create test root");

        let src = base.join("src_low").join("hyper-v-rs-loader.exe");
        fs::create_dir_all(src.parent().unwrap()).expect("create src dir");
        let payload = b"MZ_FAKE_LOADER_EXE_PAYLOAD_FOR_SHA256_TEST_0123456789";
        fs::write(&src, payload).expect("write src");
        let expected_hash = sha256(payload);

        let dest = base.join("localappdata_sim").join("hyper-v-rs-loader").join("hyper-v-rs-loader.exe");

        // First stage creates parent dir, copies bytes, verifies SHA-256
        let first = stage_verified_copy(&src, &dest).expect("first stage copy");
        assert!(first.copied);
        assert_eq!(first.path, dest);
        assert_eq!(first.sha256, expected_hash);
        assert_eq!(fs::read(&dest).expect("read dest"), payload);

        // Second stage sees matching SHA-256 and reuses without copying
        let second = stage_verified_copy(&src, &dest).expect("reuse verified copy");
        assert!(!second.copied);
        assert_eq!(second.sha256, expected_hash);

        // Corrupt destination and ensure stage_verified_copy replaces and re-verifies
        fs::write(&dest, b"STALE_OR_TAMPERED_BYTES").expect("corrupt dest");
        let third = stage_verified_copy(&src, &dest).expect("re-stage after tamper");
        assert!(third.copied);
        assert_eq!(third.sha256, expected_hash);
        assert_eq!(fs::read(&dest).expect("read restored dest"), payload);

        // Missing source fails cleanly
        let missing = base.join("does_not_exist.exe");
        assert!(stage_verified_copy(&missing, &dest).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn win32_quoting_and_relaunch_parameters_preserve_argv() {
        assert_eq!(quote_win32_arg("detect"), "detect");
        assert_eq!(quote_win32_arg("--json"), "--json");
        assert_eq!(quote_win32_arg(r"C:\My Path\dir\"), r#""C:\My Path\dir\\""#);
        assert_eq!(quote_win32_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_win32_arg(""), r#""""#);

        let params = build_relaunch_parameters(
            &[
                "plan-install".to_string(),
                "--port-root".to_string(),
                r"C:\My Repo\hyper-v-rs".to_string(),
                "--json".to_string(),
            ],
            Some("0123456789abcdef0123456789abcdef"),
        );
        assert_eq!(
            params,
            r#"--hvrs-elevated --hvrs-capture-nonce=0123456789abcdef0123456789abcdef plan-install --port-root "C:\My Repo\hyper-v-rs" --json"#
        );
    }

    #[test]
    fn low_il_bootstrap_script_verifies_hash_and_sets_sentinel() {
        let script = build_low_il_bootstrap_script(
            Path::new(r"C:\repo\dist\hyper-v-rs-loader.exe"),
            Path::new(r"C:\Users\Admin\AppData\Local\hyper-v-rs-loader\hyper-v-rs-loader.exe"),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--hvrs-elevated detect --json",
            true,
        );
        assert!(script.contains("SHA256"));
        assert!(script.contains("HVRS_ELEVATED = '1'"));
        assert!(script.contains("-Wait -PassThru"));
        assert!(script.contains("exit $p.ExitCode"));
    }

    #[cfg(windows)]
    #[test]
    fn live_windows_token_query_returns_known_integrity_level() {
        let info = query_token_privilege_info();
        assert_ne!(
            info.integrity_level,
            IntegrityLevel::Unknown(u32::MAX),
            "Windows OpenProcessToken + TokenIntegrityLevel must resolve a real integrity level"
        );
        assert!(!info.integrity_name().is_empty());
    }
}
