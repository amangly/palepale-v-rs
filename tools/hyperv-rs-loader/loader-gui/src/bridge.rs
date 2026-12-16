//! Thin, explicit adapter between `loader-gui`, `loader-core`, and the
//! `palepale-v-rs.exe` usermode binary.
//!
//! All calls into `loader-core` live here so reviewers can verify at a glance
//! that every boot-mutating action defaults to [`ExecMode::DryRun`] and that
//! [`ExecMode::Execute`] is only reachable on the second click after a
//! successful dry-run preview.

use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub use loader_core::{
    EmbeddedArtifacts, ExecMode, ExistingEntry, LOADER_REL_PATH, SetupAllConfig, SetupAllOutcome,
    SetupEvent, SigResult, SystemStatus,
};
#[cfg(test)]
pub use loader_core::{
    CREATE_NO_WINDOW, CreationFlagsExt, SetupStepFailure, SetupStepId, apply_no_window_flags,
    setup_step_labels,
};

/// Shared child-process command helper used by every `loader-gui` spawn site so
/// child processes never create or flash a console window on Windows.
pub fn no_window_command<S: AsRef<OsStr>>(program: S) -> Command {
    loader_core::command_no_window(program)
}

/// Reboot command executed after `boot_once(..., Execute)` succeeds for
/// "Deploy & Reboot".
pub const REBOOT_COMMAND_DISPLAY: &str =
    r#"shutdown /r /t 5 /c "palepale-v one-shot clean-BCD boot""#;

/// Identifies one of the boot-mutating actions gated behind inline two-step
/// dry-run confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutatingAction {
    /// Runs the full end-to-end deployment sequence behind two-step confirm:
    /// verify local build artifacts & checksums, apply FV insert, flash &
    /// readback-verify BIOS region via FPTW64, stage ESP payloads (removing
    /// stale attempt file), and reboot.
    SetupAll,
    /// Builds (`detect().arch_feature`), stages clean BCD + ESP files,
    /// schedules one-shot `{fwbootmgr} bootsequence`, and reboots.
    #[allow(dead_code)]
    DeployAndReboot,
    /// Removes the `palepale-v` clean-BCD entry, `\EFI\hyper-reV\`, and any
    /// `Setup All`-staged ESP files (`bootmgfw.efi` untouched).
    Revert,
}

impl MutatingAction {
    pub fn title(self) -> &'static str {
        match self {
            Self::SetupAll => "Setup All",
            Self::DeployAndReboot => "Deploy & Reboot",
            Self::Revert => "Revert",
        }
    }
}

/// Preview generated in [`ExecMode::DryRun`] on the first click before arming execution.
#[derive(Debug, Clone)]
pub struct DryRunPreview {
    #[allow(dead_code)]
    pub action: MutatingAction,
    pub feature: String,
    pub commands: Vec<String>,
    pub notes: Vec<String>,
}

/// Result returned when the user clicks the armed action a second time to run [`ExecMode::Execute`].
#[derive(Debug, Clone)]
pub struct ExecuteOutcome {
    pub commands: Vec<String>,
    pub summary: String,
}

/// Result of running read-only `palepale-v-rs.exe --check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    pub is_live: bool,
    pub probe_value: Option<String>,
    pub guest_cr3: Option<String>,
    pub exit_code: Option<i32>,
    pub raw_lines: Vec<String>,
    pub subline: String,
}

impl ProbeResult {
    /// Returns `true` only when the read-only `--check` probe exited with code
    /// `0`, reported the live `0x1337` sentinel, and observed a non-zero guest
    /// CR3 indicating a healthy attachment.
    pub fn is_healthy_attachment(&self) -> bool {
        self.exit_code == Some(0)
            && self.is_live
            && has_nonzero_hex_u64(self.guest_cr3.as_deref())
    }
}

fn has_nonzero_hex_u64(value: Option<&str>) -> bool {
    let Some(raw) = value else {
        return false;
    };
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    !hex.is_empty()
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && u64::from_str_radix(hex, 16).is_ok_and(|cr3| cr3 != 0)
}

/// Discovers the `palepale-v` repository root containing `Cargo.toml` and
/// `crates/uefi-boot/Cargo.toml`.
pub fn discover_port_root() -> PathBuf {
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.to_path_buf());
    }
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")));

    for start in candidates {
        for ancestor in start.ancestors() {
            if ancestor.join("Cargo.toml").is_file()
                && ancestor
                    .join("crates")
                    .join("uefi-boot")
                    .join("Cargo.toml")
                    .is_file()
            {
                return ancestor.to_path_buf();
            }
        }
    }

    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Canonical path to the port's release usermode binary:
/// `<port_root>\target\release\palepale-v-rs.exe`.
pub fn usermode_exe_path(port_root: &Path) -> PathBuf {
    port_root
        .join("target")
        .join("release")
        .join("palepale-v-rs.exe")
}

/// Read-only host environment detection (`loader_core::detect`).
pub fn detect_system() -> SystemStatus {
    loader_core::detect()
}

/// Read-only System32 boot-chain signature scan (`loader_core::verify_signatures`).
pub fn scan_signatures() -> Vec<SigResult> {
    loader_core::verify_signatures()
}

/// Read-only query for existing BCD entries whose `path` matches [`LOADER_REL_PATH`].
pub fn detect_existing_bcd_entries() -> Result<Vec<ExistingEntry>, String> {
    loader_core::detect_existing_entries()
}

/// Resolves `palepale-v-rs.exe`: when embedded companion artifacts are present,
/// verifies and stages the embedded `palepale-v-rs.exe` into a content-addressed
/// temp path (requiring no sibling file); otherwise falls back to the repo
/// release build path.
pub fn resolve_usermode_exe(
    port_root: &Path,
    embedded: Option<&EmbeddedArtifacts>,
) -> Result<PathBuf, String> {
    if let Some(emb) = embedded {
        return emb.stage_usermode_exe();
    }
    let exe = usermode_exe_path(port_root);
    if exe.is_file() {
        Ok(exe)
    } else {
        Err(format!(
            "usermode binary not found at {} (build release usermode first)",
            exe.display()
        ))
    }
}

/// Read-only probe via `<port_root>\target\release\palepale-v-rs.exe --check`.
///
/// Treats the hypervisor as LIVE when the probe line reports `0x1337`.
#[allow(dead_code)]
pub fn probe_hypervisor(port_root: &Path) -> ProbeResult {
    probe_hypervisor_with_embedded(port_root, None)
}

/// Read-only probe via embedded (staged to temp) or local `palepale-v-rs.exe --check`.
pub fn probe_hypervisor_with_embedded(
    port_root: &Path,
    embedded: Option<&EmbeddedArtifacts>,
) -> ProbeResult {
    let exe = match resolve_usermode_exe(port_root, embedded) {
        Ok(path) => path,
        Err(msg) => {
            return ProbeResult {
                is_live: false,
                probe_value: None,
                guest_cr3: None,
                exit_code: None,
                raw_lines: vec![msg.clone()],
                subline: msg,
            };
        }
    };

    let mut cmd = no_window_command(&exe);
    cmd.arg("--check");

    match cmd.output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            parse_probe_output(&stdout, &stderr, out.status.code())
        }
        Err(err) => {
            let msg = if err.raw_os_error() == Some(740) {
                "Elevation required (run palepale-v as Administrator)".to_string()
            } else {
                format!("Failed to run {}: {err}", exe.display())
            };
            ProbeResult {
                is_live: false,
                probe_value: None,
                guest_cr3: None,
                exit_code: None,
                raw_lines: vec![msg.clone()],
                subline: msg,
            }
        }
    }
}

/// Parses `palepale-v-rs.exe --check` output without false-matching `(expected 0x1337)`.
pub fn parse_probe_output(stdout: &str, stderr: &str, exit_code: Option<i32>) -> ProbeResult {
    let mut raw_lines = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim_end();
        if !trimmed.is_empty() {
            raw_lines.push(trimmed.to_string());
        }
    }
    for line in stderr.lines() {
        let trimmed = line.trim_end();
        if !trimmed.is_empty() {
            raw_lines.push(format!("[stderr] {trimmed}"));
        }
    }

    let mut probe_value: Option<String> = None;
    let mut guest_cr3: Option<String> = None;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("hyper-v probe:")
            .or_else(|| trimmed.strip_prefix("hyper-reV probe:"))
            && let Some(token) = rest.split_whitespace().next()
        {
            probe_value = Some(token.to_string());
        } else if let Some(rest) = trimmed.strip_prefix("guest CR3:")
            && let Some(token) = rest.split_whitespace().next()
        {
            guest_cr3 = Some(token.to_string());
        }
    }

    let is_live = probe_value
        .as_deref()
        .is_some_and(|val| val.eq_ignore_ascii_case("0x1337"));

    let subline = if is_live {
        match &guest_cr3 {
            Some(cr3) => format!("Guest CR3: {cr3}"),
            None => "Probe returned 0x1337".to_string(),
        }
    } else if let Some(val) = &probe_value {
        format!("Probe returned {val} (expected 0x1337)")
    } else if let Some(code) = exit_code {
        format!("Probe exited with code {code}")
    } else {
        "Hypervisor did not respond".to_string()
    };

    ProbeResult {
        is_live,
        probe_value,
        guest_cr3,
        exit_code,
        raw_lines,
        subline,
    }
}

/// Computes the [`ExecMode::DryRun`] command preview for any mutating action.
/// Always passes [`ExecMode::DryRun`] to `loader-core`.
#[allow(dead_code)]
pub fn preview_dry_run(
    action: MutatingAction,
    port_root: &Path,
    feature: &str,
) -> Result<DryRunPreview, String> {
    let arch = if feature.eq_ignore_ascii_case("amd") {
        "amd"
    } else {
        "intel"
    };
    let mut notes = Vec::new();

    match action {
        MutatingAction::SetupAll => {
            let cfg = SetupAllConfig::self_contained(arch);
            let plan = loader_core::plan_setup_all(&cfg, None)?;
            Ok(DryRunPreview {
                action,
                feature: arch.to_string(),
                commands: plan.commands,
                notes: plan.notes,
            })
        }
        MutatingAction::DeployAndReboot => {
            let expected = loader_core::expected_build_output(port_root, arch);
            let install_plan = loader_core::install_clean(&expected, ExecMode::DryRun)?;
            let boot_cmds = loader_core::boot_once(&install_plan, ExecMode::DryRun)?;

            if let Ok(entries) = detect_existing_bcd_entries()
                && let Some(first) = entries.first()
            {
                notes.push(format!(
                    "Reuses existing BCD entry {} (\"{}\") matching {LOADER_REL_PATH} instead of /copy {{bootmgr}}.",
                    first.guid, first.description
                ));
            }

            let mut commands = Vec::with_capacity(install_plan.commands.len() + boot_cmds.len() + 3);
            commands.push("cargo build-uefi --features standalone-boot".to_string());
            commands.push(format!("cargo build-hva-{arch}"));
            commands.extend(install_plan.commands);
            commands.extend(boot_cmds);
            commands.push(REBOOT_COMMAND_DISPLAY.to_string());

            Ok(DryRunPreview {
                action,
                feature: arch.to_string(),
                commands,
                notes,
            })
        }
        MutatingAction::Revert => {
            let mut commands = loader_core::uninstall_clean(ExecMode::DryRun)?;
            commands.extend(loader_core::plan_revert_setup_all_esp(None));
            notes.push(
                "Removes both clean-BCD / \\EFI\\hyper-reV\\ and Setup All ESP files (\\EFI\\BOOT\\jonas.efi, jonas.cnt, \\ib-hva.dll). SPI firmware rollback uses your untouched baseline dump1.rom."
                    .to_string(),
            );
            Ok(DryRunPreview {
                action,
                feature: arch.to_string(),
                commands,
                notes,
            })
        }
    }
}

/// Computes the [`ExecMode::DryRun`] command preview using the embedded
/// verified companion binaries (requiring no repo checkout or external scripts).
pub fn preview_dry_run_embedded(
    action: MutatingAction,
    embedded: &EmbeddedArtifacts,
    feature: &str,
) -> Result<DryRunPreview, String> {
    let arch = if feature.eq_ignore_ascii_case("amd") {
        "amd"
    } else {
        "intel"
    };
    let mut notes = Vec::new();

    match action {
        MutatingAction::SetupAll => {
            let cfg = SetupAllConfig::self_contained(arch);
            let plan = loader_core::plan_setup_all(&cfg, Some(embedded))?;
            Ok(DryRunPreview {
                action,
                feature: arch.to_string(),
                commands: plan.commands,
                notes: plan.notes,
            })
        }
        MutatingAction::DeployAndReboot => {
            let install_plan =
                loader_core::install_clean_embedded(embedded, arch, ExecMode::DryRun)?;
            let boot_cmds = loader_core::boot_once(&install_plan, ExecMode::DryRun)?;
            let hva = embedded.hva_for_feature(arch)?;

            notes.push(format!(
                "Self-contained embedded bundle verified: {} ({} B, sha256={}…), {} ({} B, sha256={}…).",
                embedded.uefi_boot_standalone.name,
                embedded.uefi_boot_standalone.expected_len,
                &embedded.uefi_boot_standalone.expected_sha256_hex()[..12],
                hva.name,
                hva.expected_len,
                &hva.expected_sha256_hex()[..12],
            ));

            if let Ok(entries) = detect_existing_bcd_entries()
                && let Some(first) = entries.first()
            {
                notes.push(format!(
                    "Reuses existing BCD entry {} (\"{}\") matching {LOADER_REL_PATH} instead of /copy {{bootmgr}}.",
                    first.guid, first.description
                ));
            }

            let mut commands = Vec::with_capacity(install_plan.commands.len() + boot_cmds.len() + 1);
            commands.extend(install_plan.commands);
            commands.extend(boot_cmds);
            commands.push(REBOOT_COMMAND_DISPLAY.to_string());

            Ok(DryRunPreview {
                action,
                feature: arch.to_string(),
                commands,
                notes,
            })
        }
        MutatingAction::Revert => {
            let mut commands = loader_core::uninstall_clean(ExecMode::DryRun)?;
            commands.extend(loader_core::plan_revert_setup_all_esp(None));
            notes.push(
                "Removes both clean-BCD / \\EFI\\hyper-reV\\ and Setup All ESP files (\\EFI\\BOOT\\jonas.efi, jonas.cnt, \\ib-hva.dll). SPI firmware rollback uses your untouched BIOS backup."
                    .to_string(),
            );
            Ok(DryRunPreview {
                action,
                feature: arch.to_string(),
                commands,
                notes,
            })
        }
    }
}

/// Executes a mutating action in [`ExecMode::Execute`] using the embedded
/// verified companion binaries (no Cargo build or sibling files needed).
///
/// Must ONLY be called on the second click after a successful Dry-Run preview.
pub fn execute_confirmed_embedded(
    action: MutatingAction,
    embedded: &EmbeddedArtifacts,
    feature: &str,
) -> Result<ExecuteOutcome, String> {
    let arch = if feature.eq_ignore_ascii_case("amd") {
        "amd"
    } else {
        "intel"
    };

    match action {
        MutatingAction::SetupAll => Err(
            "Setup All must be executed via SetupRunSession::spawn_execute so step output streams live into the console"
                .to_string(),
        ),
        MutatingAction::DeployAndReboot => {
            // 1. Clean-BCD install directly from verified embedded companion bytes
            let plan = loader_core::install_clean_embedded(embedded, arch, ExecMode::Execute)?;

            // 2. One-shot firmware bootsequence (auto-reverts after next boot)
            let boot_cmds = loader_core::boot_once(&plan, ExecMode::Execute)?;

            // 3. Trigger Windows reboot (5-second delay)
            let status = no_window_command("shutdown")
            .args(["/r", "/t", "5", "/c", "palepale-v one-shot clean-BCD boot"])
                .status()
                .map_err(|e| {
                    format!("install/boot_once succeeded, but failed to invoke shutdown: {e}")
                })?;
            if !status.success() {
                return Err(format!(
                    "install/boot_once succeeded, but shutdown /r returned {status}"
                ));
            }

            let guid_str = plan.bcd_guid.as_deref().unwrap_or("(unknown)");
            let mut commands = plan.commands;
            commands.extend(boot_cmds);
            commands.push(REBOOT_COMMAND_DISPLAY.to_string());

            Ok(ExecuteOutcome {
                commands,
                summary: format!(
                    "Deployed embedded bundle ({arch}, GUID={guid_str}) and scheduled 5-second one-shot reboot."
                ),
            })
        }
        MutatingAction::Revert => {
            let mut commands = loader_core::uninstall_clean(ExecMode::Execute)?;
            let setup_esp_cmds = loader_core::revert_setup_all_esp(ExecMode::Execute, None)?;
            commands.extend(setup_esp_cmds);
            Ok(ExecuteOutcome {
                commands,
                summary: "Reverted clean-BCD entry, \\EFI\\hyper-reV\\, and Setup All ESP files."
                    .to_string(),
            })
        }
    }
}

/// Streaming background runner for `Setup All` so every step header, command,
/// stdout line, stderr line, and failure report streams into the GUI console
/// pane in real time.
pub struct SetupRunSession {
    rx: Receiver<SetupEvent>,
}

impl SetupRunSession {
    /// Spawns self-contained `Setup All` in [`ExecMode::DryRun`] on a background
    /// thread so the first click streams the full 5-step dry-run plan into the
    /// output pane without mutating files, SPI flash, or the ESP.
    pub fn spawn_dry_run(
        embedded: &'static EmbeddedArtifacts,
        feature: String,
    ) -> Self {
        let config = SetupAllConfig::self_contained(&feature);
        Self::spawn_with_config(config, Some(embedded), ExecMode::DryRun)
    }

    /// Spawns self-contained `Setup All` in [`ExecMode::Execute`] on a background thread.
    ///
    /// Must ONLY be called on the second click after the Dry-Run preview succeeds.
    pub fn spawn_execute(
        embedded: &'static EmbeddedArtifacts,
        feature: String,
    ) -> Self {
        let config = SetupAllConfig::self_contained(&feature);
        Self::spawn_with_config(config, Some(embedded), ExecMode::Execute)
    }

    /// Spawns `Setup All` with an explicit [`SetupAllConfig`] and [`ExecMode`].
    pub fn spawn_with_config(
        config: SetupAllConfig,
        embedded: Option<&'static EmbeddedArtifacts>,
        mode: ExecMode,
    ) -> Self {
        let (tx, rx) = mpsc::channel();
        let _ = thread::Builder::new()
            .name("setup-all-runner".to_string())
            .spawn(move || {
                let _outcome: SetupAllOutcome =
                    loader_core::run_setup_all(&config, embedded, mode, |ev| {
                        let _ = tx.send(ev);
                    });
            });
        Self { rx }
    }

    /// Non-blockingly drains all pending [`SetupEvent`] items.
    /// Returns `(events, channel_closed)`.
    pub fn drain_events(&self) -> (Vec<SetupEvent>, bool) {
        let mut events = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(ev) => events.push(ev),
                Err(TryRecvError::Empty) => return (events, false),
                Err(TryRecvError::Disconnected) => return (events, true),
            }
        }
    }
}

/// Executes a mutating action in [`ExecMode::Execute`].
///
/// Must ONLY be called on the second click after a successful Dry-Run preview.
#[allow(dead_code)]
pub fn execute_confirmed(
    action: MutatingAction,
    port_root: &Path,
    feature: &str,
) -> Result<ExecuteOutcome, String> {
    let arch = if feature.eq_ignore_ascii_case("amd") {
        "amd"
    } else {
        "intel"
    };

    match action {
        MutatingAction::SetupAll => Err(
            "Setup All must be executed via SetupRunSession::spawn_execute so step output streams live into the console"
                .to_string(),
        ),
        MutatingAction::DeployAndReboot => {
            // 1. Build standalone UEFI bootloader + arch-specific HVA DLL
            let build_out = loader_core::build(port_root, arch)?;

            // 2. Clean-BCD install (ESP copy + BCD reuse/create + hypervisorlaunchtype auto)
            let plan = loader_core::install_clean(&build_out, ExecMode::Execute)?;

            // 3. One-shot firmware bootsequence (auto-reverts after next boot)
            let boot_cmds = loader_core::boot_once(&plan, ExecMode::Execute)?;

            // 4. Trigger Windows reboot (5-second delay)
            let status = no_window_command("shutdown")
            .args(["/r", "/t", "5", "/c", "palepale-v one-shot clean-BCD boot"])
                .status()
                .map_err(|e| {
                    format!("build/install/boot_once succeeded, but failed to invoke shutdown: {e}")
                })?;
            if !status.success() {
                return Err(format!(
                    "build/install/boot_once succeeded, but shutdown /r returned {status}"
                ));
            }

            let guid_str = plan.bcd_guid.as_deref().unwrap_or("(unknown)");
            let mut commands = vec![
                "cargo build-uefi --features standalone-boot".to_string(),
                format!("cargo build-hva-{arch}"),
            ];
            commands.extend(plan.commands);
            commands.extend(boot_cmds);
            commands.push(REBOOT_COMMAND_DISPLAY.to_string());

            Ok(ExecuteOutcome {
                commands,
                summary: format!(
                    "Deployed ({arch}, GUID={guid_str}) and scheduled 5-second one-shot reboot."
                ),
            })
        }
        MutatingAction::Revert => {
            let mut commands = loader_core::uninstall_clean(ExecMode::Execute)?;
            let setup_esp_cmds = loader_core::revert_setup_all_esp(ExecMode::Execute, None)?;
            commands.extend(setup_esp_cmds);
            Ok(ExecuteOutcome {
                commands,
                summary: "Reverted clean-BCD entry, \\EFI\\hyper-reV\\, and Setup All ESP files."
                    .to_string(),
            })
        }
    }
}

// ── Single-Helper Gate & Persistent `--bridge` Session ──────────────────────

pub const BRIDGE_READY_PREFIX: &str = "@hyperrev:ready:";
pub const BRIDGE_BEGIN_PREFIX: &str = "@hyperrev:begin:";
pub const BRIDGE_END_PREFIX: &str = "@hyperrev:end:";
pub const BRIDGE_ERROR_PREFIX: &str = "@hyperrev:error:";
pub const BRIDGE_MAX_ID_BYTES: usize = 64;
pub const BRIDGE_MAX_COMMAND_BYTES: usize = 16_384;
pub const BRIDGE_DEFAULT_READY_TIMEOUT: Duration = Duration::from_secs(10);
pub const BRIDGE_DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(4);

/// Tracks whether a `palepale-v-rs.exe` helper process is currently active.
///
/// Only one helper process may run at a time: Ring -1 binds a single controller
/// `CR3` via `BindSession`, so running a one-shot `--check` while `--bridge` is
/// alive would rebind and steal the active bridge session's `CR3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperActivity {
    Idle,
    OneShotCheck,
    BridgeAlive,
}

/// Reason a helper acquisition was refused by [`HelperGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperOverlap {
    CheckInProgress,
    BridgeActive,
}

impl HelperOverlap {
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::CheckInProgress => "PROBE BUSY",
            Self::BridgeActive => "BRIDGE ACTIVE",
        }
    }
}

/// Process-local mutual exclusion gate ensuring `--check` and `--bridge` helper
/// invocations never overlap.
#[derive(Debug, Clone)]
pub struct HelperGate {
    state: Arc<Mutex<HelperActivity>>,
}

impl Default for HelperGate {
    fn default() -> Self {
        Self::new()
    }
}

impl HelperGate {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(HelperActivity::Idle)),
        }
    }

    pub fn activity(&self) -> HelperActivity {
        *self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn is_bridge_active(&self) -> bool {
        self.activity() == HelperActivity::BridgeAlive
    }

    #[allow(dead_code)]
    pub fn is_busy(&self) -> bool {
        self.activity() != HelperActivity::Idle
    }

    /// Acquires exclusive ownership for a one-shot `--check` probe.
    /// Immediately refuses if a bridge is alive or another probe is in flight.
    pub fn try_acquire_check(&self) -> Result<HelperLease, HelperOverlap> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match *guard {
            HelperActivity::Idle => {
                *guard = HelperActivity::OneShotCheck;
                Ok(HelperLease {
                    state: Arc::clone(&self.state),
                    kind: HelperActivity::OneShotCheck,
                })
            }
            HelperActivity::OneShotCheck => Err(HelperOverlap::CheckInProgress),
            HelperActivity::BridgeAlive => Err(HelperOverlap::BridgeActive),
        }
    }

    /// Acquires exclusive ownership for a persistent `--bridge` helper session.
    pub fn try_acquire_bridge(&self) -> Result<HelperLease, HelperOverlap> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match *guard {
            HelperActivity::Idle => {
                *guard = HelperActivity::BridgeAlive;
                Ok(HelperLease {
                    state: Arc::clone(&self.state),
                    kind: HelperActivity::BridgeAlive,
                })
            }
            HelperActivity::OneShotCheck => Err(HelperOverlap::CheckInProgress),
            HelperActivity::BridgeAlive => Err(HelperOverlap::BridgeActive),
        }
    }

    /// Acquires a `--bridge` lease, waiting up to `timeout` if a short one-shot
    /// `--check` probe is currently finishing, but failing immediately if another
    /// `--bridge` process is already active.
    pub fn acquire_bridge_waiting_for_check(
        &self,
        timeout: Duration,
    ) -> Result<HelperLease, HelperOverlap> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.try_acquire_bridge() {
                Ok(lease) => return Ok(lease),
                Err(HelperOverlap::BridgeActive) => return Err(HelperOverlap::BridgeActive),
                Err(HelperOverlap::CheckInProgress) => {
                    if Instant::now() >= deadline {
                        return Err(HelperOverlap::CheckInProgress);
                    }
                    thread::sleep(Duration::from_millis(15));
                }
            }
        }
    }
}

/// RAII lease releasing [`HelperGate`] strictly after the helper process exits.
#[derive(Debug)]
pub struct HelperLease {
    state: Arc<Mutex<HelperActivity>>,
    kind: HelperActivity,
}

impl Drop for HelperLease {
    fn drop(&mut self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *guard == self.kind {
            *guard = HelperActivity::Idle;
        }
    }
}

/// Runs the one-shot `--check` probe only when no bridge or other probe holds
/// `gate`. Returns `Err(HelperOverlap)` without spawning a child when busy.
pub fn probe_hypervisor_guarded(
    gate: &HelperGate,
    port_root: &Path,
    embedded: Option<&EmbeddedArtifacts>,
) -> Result<ProbeResult, HelperOverlap> {
    let _lease = gate.try_acquire_check()?;
    Ok(probe_hypervisor_with_embedded(port_root, embedded))
}

/// Double-quotes a path or argument so `crates/usermode/src/cmd/mod.rs::tokenize`
/// reconstructs the exact original string, including spaces, apostrophes, UNC
/// prefixes (`\\server\share`), `\\?\` paths, trailing backslashes, and quotes.
///
/// Inside double quotes, the CLI tokenizer treats `\\` as `\` and `\"` as `"`
/// (while leaving `\x` literal for other `x`), so doubling every `\` and escaping
/// every `"` round-trips every valid single-line UTF-8 string losslessly.
pub fn quote_bridge_arg(arg: &str) -> Result<String, String> {
    if arg.contains('\0') || arg.contains('\r') || arg.contains('\n') {
        return Err("bridge argument contains NUL, CR, or LF".to_string());
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    out.push('"');
    Ok(out)
}

/// Validates `<id>` against `[A-Za-z0-9_-]{1,64}` (matching `bridge_protocol::valid_id`).
pub fn is_valid_bridge_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= BRIDGE_MAX_ID_BYTES
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Formats a single framed bridge request line `<id>\t<command>\n`, enforcing
/// the protocol byte limits and single-line constraints.
pub fn format_bridge_request(id: &str, command: &str) -> Result<String, String> {
    if !is_valid_bridge_id(id) {
        return Err(format!("invalid bridge request id: '{id}'"));
    }
    if command.is_empty() {
        return Err("bridge command cannot be empty".to_string());
    }
    if command.len() > BRIDGE_MAX_COMMAND_BYTES {
        return Err(format!(
            "bridge command exceeds {BRIDGE_MAX_COMMAND_BYTES} byte limit"
        ));
    }
    if command.contains('\0') || command.contains('\r') || command.contains('\n') {
        return Err("bridge command contains NUL, CR, or LF".to_string());
    }
    Ok(format!("{id}\t{command}\n"))
}

/// Single parsed stdout line from `palepale-v-rs.exe --bridge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeFrameLine {
    Ready { version: u32 },
    Begin { id: String },
    End { id: String, status: i32 },
    ProtocolError { detail: String },
    Output(String),
}

/// Parses one stdout line from `palepale-v-rs.exe --bridge` into a typed marker
/// or plain output payload line.
pub fn parse_bridge_line(raw: &str) -> BridgeFrameLine {
    let line = raw.trim_end_matches(['\r', '\n']);

    if let Some(rest) = line.strip_prefix(BRIDGE_READY_PREFIX)
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
        && let Ok(version) = rest.parse::<u32>()
    {
        return BridgeFrameLine::Ready { version };
    }

    if let Some(id) = line.strip_prefix(BRIDGE_BEGIN_PREFIX)
        && is_valid_bridge_id(id)
    {
        return BridgeFrameLine::Begin { id: id.to_string() };
    }

    if let Some(rest) = line.strip_prefix(BRIDGE_END_PREFIX)
        && let Some((id, status_str)) = rest.rsplit_once(':')
        && is_valid_bridge_id(id)
        && let Ok(status) = status_str.parse::<i32>()
    {
        return BridgeFrameLine::End {
            id: id.to_string(),
            status,
        };
    }

    if let Some(detail) = line.strip_prefix(BRIDGE_ERROR_PREFIX) {
        return BridgeFrameLine::ProtocolError {
            detail: detail.to_string(),
        };
    }

    BridgeFrameLine::Output(line.to_string())
}

/// Events streamed from the background bridge reader threads to GPUI's 25ms pump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeEvent {
    Ready {
        version: u32,
    },
    StartupLine(String),
    CommandStarted {
        id: String,
    },
    OutputLine {
        id: Option<String>,
        text: String,
    },
    StderrLine(String),
    CommandFinished {
        id: String,
        status: i32,
        lines: Vec<String>,
    },
    ProtocolError {
        id: Option<String>,
        detail: String,
    },
    Closed {
        reason: Option<String>,
    },
}

/// Pure incremental state machine turning bridge stdout lines into [`BridgeEvent`]s.
#[derive(Debug, Default)]
pub struct BridgeStreamParser {
    ready_seen: bool,
    active_id: Option<String>,
    active_lines: Vec<String>,
}

impl BridgeStreamParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed_line(&mut self, raw: &str) -> Vec<BridgeEvent> {
        let mut out = Vec::new();
        let frame = parse_bridge_line(raw);

        if !self.ready_seen {
            match frame {
                BridgeFrameLine::Ready { version } => {
                    self.ready_seen = true;
                    out.push(BridgeEvent::Ready { version });
                }
                BridgeFrameLine::ProtocolError { detail } => {
                    out.push(BridgeEvent::ProtocolError { id: None, detail });
                }
                BridgeFrameLine::Begin { .. }
                | BridgeFrameLine::End { .. }
                | BridgeFrameLine::Output(_) => {
                    let trimmed = raw.trim_end_matches(['\r', '\n']);
                    if !trimmed.is_empty() {
                        out.push(BridgeEvent::StartupLine(trimmed.to_string()));
                    }
                }
            }
            return out;
        }

        match frame {
            BridgeFrameLine::Begin { id } => {
                self.active_id = Some(id.clone());
                self.active_lines.clear();
                out.push(BridgeEvent::CommandStarted { id });
            }
            BridgeFrameLine::End { id, status } => {
                let lines = if self.active_id.as_deref() == Some(id.as_str()) {
                    self.active_id = None;
                    std::mem::take(&mut self.active_lines)
                } else {
                    Vec::new()
                };
                out.push(BridgeEvent::CommandFinished { id, status, lines });
            }
            BridgeFrameLine::ProtocolError { detail } => {
                if self.active_id.is_some() {
                    self.active_lines.push(format!("{BRIDGE_ERROR_PREFIX}{detail}"));
                }
                out.push(BridgeEvent::ProtocolError {
                    id: self.active_id.clone(),
                    detail,
                });
            }
            BridgeFrameLine::Output(text) => {
                if self.active_id.is_some() {
                    self.active_lines.push(text.clone());
                }
                out.push(BridgeEvent::OutputLine {
                    id: self.active_id.clone(),
                    text,
                });
            }
            BridgeFrameLine::Ready { version } => {
                let text = format!("{BRIDGE_READY_PREFIX}{version}");
                if self.active_id.is_some() {
                    self.active_lines.push(text.clone());
                }
                out.push(BridgeEvent::OutputLine {
                    id: self.active_id.clone(),
                    text,
                });
            }
        }

        out
    }
}

/// Persistent `palepale-v-rs.exe --bridge` child process with framed I/O,
/// background stdout/stderr reader threads, non-blocking `mpsc` event drain for
/// GPUI's 25ms pump, and exclusive [`HelperLease`] ownership.
pub struct UsermodeBridgeSession {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    rx: Receiver<BridgeEvent>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<()>>,
    next_id: u64,
    shutdown_done: bool,
    last_exit_code: Option<i32>,
    startup_lines: Vec<String>,
    // Field order guarantees `_lease` drops strictly AFTER child exit and thread joins.
    _lease: Option<HelperLease>,
}

impl UsermodeBridgeSession {
    /// Resolves and spawns staged embedded (or local) `palepale-v-rs.exe --bridge`,
    /// waiting up to [`BRIDGE_DEFAULT_READY_TIMEOUT`] for `@hyperrev:ready:1`.
    ///
    /// Caller must hold a [`HelperLease`] acquired from [`HelperGate`] so no
    /// concurrent `--check` or second `--bridge` process can overlap.
    pub fn spawn_embedded_with_lease(
        port_root: &Path,
        embedded: Option<&EmbeddedArtifacts>,
        lease: HelperLease,
    ) -> Result<Self, String> {
        let exe = resolve_usermode_exe(port_root, embedded)?;
        let mut cmd = no_window_command(&exe);
        cmd.arg("--bridge");
        Self::spawn_with_command(cmd, BRIDGE_DEFAULT_READY_TIMEOUT, lease)
    }

    /// Spawns a bridge child process from `cmd`, starts background stdout/stderr
    /// reader threads, and waits up to `ready_timeout` for `@hyperrev:ready:1`.
    pub fn spawn_with_command(
        mut cmd: Command,
        ready_timeout: Duration,
        lease: HelperLease,
    ) -> Result<Self, String> {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|err| {
            if err.raw_os_error() == Some(740) {
                "Elevation required (run palepale-v as Administrator)".to_string()
            } else {
                format!("Failed to start bridge helper: {err}")
            }
        })?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "Bridge helper stdin pipe unavailable".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Bridge helper stdout pipe unavailable".to_string())?;
        let stderr = child.stderr.take();

        let (tx, rx) = mpsc::channel::<BridgeEvent>();
        let tx_out = tx.clone();
        let stdout_thread = thread::Builder::new()
            .name("bridge-stdout-reader".to_string())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut parser = BridgeStreamParser::new();
                let mut raw = Vec::<u8>::new();
                let mut closed_reason = None;
                loop {
                    raw.clear();
                    match reader.read_until(b'\n', &mut raw) {
                        Ok(0) => break,
                        Ok(_) => {
                            let line = String::from_utf8_lossy(&raw);
                            for ev in parser.feed_line(&line) {
                                if tx_out.send(ev).is_err() {
                                    return;
                                }
                            }
                        }
                        Err(err) => {
                            closed_reason = Some(format!("stdout read error: {err}"));
                            break;
                        }
                    }
                }
                let _ = tx_out.send(BridgeEvent::Closed {
                    reason: closed_reason,
                });
            })
            .map_err(|err| format!("Failed to spawn bridge stdout reader: {err}"))?;

        let stderr_thread = stderr.and_then(|err_pipe| {
            let tx_err = tx;
            thread::Builder::new()
                .name("bridge-stderr-reader".to_string())
                .spawn(move || {
                    let mut reader = BufReader::new(err_pipe);
                    let mut raw = Vec::<u8>::new();
                    loop {
                        raw.clear();
                        match reader.read_until(b'\n', &mut raw) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                let text = String::from_utf8_lossy(&raw)
                                    .trim_end_matches(['\r', '\n'])
                                    .to_string();
                                if !text.is_empty()
                                    && tx_err.send(BridgeEvent::StderrLine(text)).is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                })
                .ok()
        });

        let mut session = Self {
            child: Some(child),
            stdin: Some(stdin),
            rx,
            stdout_thread: Some(stdout_thread),
            stderr_thread,
            next_id: 0,
            shutdown_done: false,
            last_exit_code: None,
            startup_lines: Vec::new(),
            _lease: Some(lease),
        };

        let deadline = Instant::now() + ready_timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let startup = session.startup_lines.join(" | ");
                session.shutdown_bounded(false, Duration::from_millis(500));
                return Err(if startup.is_empty() {
                    "Bridge startup timed out waiting for @hyperrev:ready:1".to_string()
                } else {
                    format!("Bridge startup timed out: {startup}")
                });
            }

            match session.rx.recv_timeout(remaining) {
                Ok(BridgeEvent::Ready { version: 1 }) => return Ok(session),
                Ok(BridgeEvent::Ready { version }) => {
                    session.shutdown_bounded(false, Duration::from_millis(500));
                    return Err(format!("Unsupported bridge protocol version: {version}"));
                }
                Ok(BridgeEvent::StartupLine(line)) => {
                    session.startup_lines.push(line);
                }
                Ok(BridgeEvent::StderrLine(line)) => {
                    session.startup_lines.push(format!("[stderr] {line}"));
                }
                Ok(BridgeEvent::ProtocolError { detail, .. }) => {
                    session.startup_lines.push(format!("[error] {detail}"));
                }
                Ok(BridgeEvent::Closed { reason }) => {
                    let exit_code = session.shutdown_bounded(false, Duration::from_millis(500));
                    let detail = if !session.startup_lines.is_empty() {
                        session.startup_lines.join(" | ")
                    } else if let Some(r) = reason {
                        r
                    } else if let Some(code) = exit_code {
                        format!("Bridge helper exited with code {code}")
                    } else {
                        "Bridge helper exited before ready".to_string()
                    };
                    return Err(detail);
                }
                Ok(_) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let startup = session.startup_lines.join(" | ");
                    session.shutdown_bounded(false, Duration::from_millis(500));
                    return Err(if startup.is_empty() {
                        "Bridge startup timed out waiting for @hyperrev:ready:1".to_string()
                    } else {
                        format!("Bridge startup timed out: {startup}")
                    });
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let exit_code = session.shutdown_bounded(false, Duration::from_millis(500));
                    let detail = if !session.startup_lines.is_empty() {
                        session.startup_lines.join(" | ")
                    } else if let Some(code) = exit_code {
                        format!("Bridge helper exited with code {code}")
                    } else {
                        "Bridge helper channel closed before ready".to_string()
                    };
                    return Err(detail);
                }
            }
        }
    }

    pub fn startup_lines(&self) -> &[String] {
        &self.startup_lines
    }

    /// Sends `<id>\t<command>\n` to the running bridge process and flushes stdin
    /// immediately (safe to call with `"lccancel"` while a lifecycle wait command
    /// is blocked, because the bridge reads stdin on a dedicated thread).
    pub fn send_command(&mut self, command: &str) -> Result<String, String> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err("Bridge stdin is closed".to_string());
        };
        self.next_id = self.next_id.wrapping_add(1);
        let id = format!("r{}", self.next_id);
        let line = format_bridge_request(&id, command)?;
        stdin
            .write_all(line.as_bytes())
            .and_then(|_| stdin.flush())
            .map_err(|err| format!("Failed to write bridge command: {err}"))?;
        Ok(id)
    }

    /// Non-blockingly drains pending [`BridgeEvent`]s for GPUI's 25ms pump.
    /// Returns `(events, channel_closed)`.
    pub fn drain_events(&self) -> (Vec<BridgeEvent>, bool) {
        let mut events = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(ev) => events.push(ev),
                Err(TryRecvError::Empty) => return (events, false),
                Err(TryRecvError::Disconnected) => return (events, true),
            }
        }
    }

    /// Cleanly shuts down the persistent bridge helper: optionally queues
    /// `lccancel` + `lcteardown`, sends `exit`, closes stdin, waits up to
    /// `timeout` (killing only if the deadline expires), joins reader threads,
    /// and releases the [`HelperLease`]. Idempotent.
    pub fn shutdown_bounded(&mut self, teardown_lifecycle: bool, timeout: Duration) -> Option<i32> {
        if self.shutdown_done {
            return self.last_exit_code;
        }
        self.shutdown_done = true;

        if teardown_lifecycle {
            let _ = self.send_command("lccancel");
            let _ = self.send_command("lcteardown");
        }
        let _ = self.send_command("exit");
        drop(self.stdin.take());

        if let Some(mut child) = self.child.take() {
            let deadline = Instant::now() + timeout;
            let status = loop {
                match child.try_wait() {
                    Ok(Some(st)) => break Some(st),
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            let _ = child.kill();
                            break child.wait().ok();
                        }
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break None,
                }
            };
            self.last_exit_code = status.and_then(|s| s.code());
        }

        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }

        // Release HelperGate strictly after child exit and thread joins.
        self._lease = None;
        self.last_exit_code
    }

    /// Cleanly shuts down the bridge helper with [`BRIDGE_DEFAULT_SHUTDOWN_TIMEOUT`].
    #[allow(dead_code)]
    pub fn shutdown(&mut self) -> Option<i32> {
        self.shutdown_bounded(false, BRIDGE_DEFAULT_SHUTDOWN_TIMEOUT)
    }
}

impl Drop for UsermodeBridgeSession {
    fn drop(&mut self) {
        self.shutdown_bounded(false, Duration::from_secs(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_probe_live_extracts_cr3() {
        let out = "\
hyper-v probe: 0x1337 (expected 0x1337)
guest CR3: 0x2cd07000
hyper-v attachment is loaded and responding
";
        let res = parse_probe_output(out, "", Some(0));
        assert!(res.is_live);
        assert_eq!(res.probe_value.as_deref(), Some("0x1337"));
        assert_eq!(res.guest_cr3.as_deref(), Some("0x2cd07000"));
        assert_eq!(res.subline, "Guest CR3: 0x2cd07000");
    }

    #[test]
    fn parse_probe_not_loaded_does_not_false_match_expected() {
        let out = "\
hyper-v probe: 0x0 (expected 0x1337)
hyper-v attachment did not respond to the presence probe
";
        let res = parse_probe_output(out, "", Some(2));
        assert!(!res.is_live);
        assert_eq!(res.probe_value.as_deref(), Some("0x0"));
        assert_eq!(res.guest_cr3, None);
        assert!(res.subline.contains("0x0"));
    }

    #[test]
    fn probe_result_healthy_attachment_requires_exit_zero_sentinel_and_nonzero_cr3() {
        let healthy = parse_probe_output(
            "hyper-v probe: 0x1337 (expected 0x1337)\nguest CR3: 0x2cd07000\nhyper-v attachment is loaded and responding\n",
            "",
            Some(0),
        );
        assert!(healthy.is_healthy_attachment());

        // Presence probe passed (0x1337), but CR3 query returned zero (exit code 3).
        let zero_cr3 = parse_probe_output(
            "hyper-v probe: 0x1337 (expected 0x1337)\nguest CR3: 0x0\nhyper-v presence probe passed, but the CR3 query returned zero\n",
            "",
            Some(3),
        );
        assert!(!zero_cr3.is_healthy_attachment());

        // Exit code 0 without a non-zero CR3 must not count as healthy.
        let zero_cr3_exit_zero = parse_probe_output(
            "hyper-v probe: 0x1337 (expected 0x1337)\nguest CR3: 0x0\n",
            "",
            Some(0),
        );
        assert!(!zero_cr3_exit_zero.is_healthy_attachment());

        let missing_cr3 =
            parse_probe_output("hyper-v probe: 0x1337 (expected 0x1337)\n", "", Some(0));
        assert!(!missing_cr3.is_healthy_attachment());

        // Non-zero exit code fails even if output contained a valid CR3.
        let nonzero_exit = parse_probe_output(
            "hyper-v probe: 0x1337 (expected 0x1337)\nguest CR3: 0x2cd07000\n",
            "",
            Some(1),
        );
        assert!(!nonzero_exit.is_healthy_attachment());

        // Not loaded and failed-to-spawn cases are never healthy.
        let not_loaded = parse_probe_output(
            "hyper-v probe: 0x0 (expected 0x1337)\nhyper-v attachment did not respond to the presence probe\n",
            "",
            Some(2),
        );
        assert!(!not_loaded.is_healthy_attachment());

        let spawn_failed = ProbeResult {
            is_live: false,
            probe_value: None,
            guest_cr3: None,
            exit_code: None,
            raw_lines: vec!["Elevation required".to_string()],
            subline: "Elevation required".to_string(),
        };
        assert!(!spawn_failed.is_healthy_attachment());
    }

    #[test]
    fn dry_run_deploy_preview_includes_install_and_boot_once() {
        let preview = preview_dry_run(
            MutatingAction::DeployAndReboot,
            Path::new(r"C:\repo\hyper-v-rs"),
            "intel",
        )
        .expect("dry-run preview");
        assert!(preview.commands.iter().any(|c| c.contains("build-uefi")));
        assert!(preview.commands.iter().any(|c| c.contains("build-hva-intel")));
        assert!(preview.commands.iter().any(|c| c.contains("mountvol")));
        assert!(preview.commands.iter().any(|c| c.contains("bootsequence")));
        assert!(preview.commands.iter().any(|c| c.contains("shutdown /r")));
    }

    #[test]
    fn dry_run_embedded_deploy_preview_uses_embedded_sources_without_cargo() {
        let preview = preview_dry_run_embedded(
            MutatingAction::DeployAndReboot,
            &crate::embedded::EMBEDDED_ARTIFACTS,
            "intel",
        )
        .expect("embedded dry-run preview");
        assert!(preview.commands.iter().all(|c| !c.contains("cargo ")));
        assert!(preview
            .commands
            .iter()
            .any(|c| c.contains("embedded:uefi-boot-standalone.efi")));
        assert!(preview
            .commands
            .iter()
            .any(|c| c.contains("embedded:hyperv-attachment.dll")));
        assert!(preview.commands.iter().any(|c| c.contains("mountvol")));
        assert!(preview.commands.iter().any(|c| c.contains("bootsequence")));
        assert!(preview.commands.iter().any(|c| c.contains("shutdown /r")));
        assert!(preview
            .notes
            .iter()
            .any(|n| n.contains("Self-contained embedded bundle verified")));

        let amd_preview = preview_dry_run_embedded(
            MutatingAction::DeployAndReboot,
            &crate::embedded::EMBEDDED_ARTIFACTS,
            "amd",
        )
        .expect("embedded amd dry-run preview");
        assert!(amd_preview
            .commands
            .iter()
            .any(|c| c.contains("embedded:hyperv-attachment.amd.dll")));
    }

    #[test]
    fn dry_run_setup_all_preview_includes_all_five_steps_and_calls_no_external_scripts() {
        let preview = preview_dry_run_embedded(
            MutatingAction::SetupAll,
            &crate::embedded::EMBEDDED_ARTIFACTS,
            "intel",
        )
        .expect("setup-all dry-run preview");
        assert_eq!(preview.action, MutatingAction::SetupAll);
        assert!(preview.commands.iter().any(|c| c.starts_with("[1/5]")));
        assert!(preview.commands.iter().any(|c| c.contains("embedded:jonas_dxe_rust.efi")));
        assert!(preview.commands.iter().any(|c| c.contains("embedded:uefi-boot-ib-payload.efi")));
        assert!(preview.commands.iter().any(|c| c.contains(r"\EFI\BOOT\jonas.efi")));
        assert!(preview.commands.iter().any(|c| c.contains(r"\ib-hva.dll")));
        assert!(
            preview
                .commands
                .iter()
                .all(|c| !c.contains("uefi-boot-standalone.efi")),
            "Setup All preview must stage ib-payload, never standalone: {:?}",
            preview.commands
        );
        assert!(preview.commands.iter().any(|c| c.contains("embedded:FPTW64.exe")));
        assert!(preview.commands.iter().any(|c| c.contains("[in-process]")));
        assert!(preview.commands.iter().any(|c| c.contains("-BIOS")));
        assert!(preview.commands.iter().any(|c| c.contains("jonas.cnt")));
        assert!(preview.commands.iter().any(|c| {
            c.starts_with("[5/5]")
                && c.contains("shutdown")
                && c.contains("palepale-v Setup All complete")
        }));
        assert!(
            preview
                .notes
                .iter()
                .all(|n| !n.contains("Missing prerequisite")),
            "self-contained Setup All must report zero missing prerequisites: {:?}",
            preview.notes
        );
        assert!(
            preview
                .commands
                .iter()
                .all(|c| !c.to_ascii_lowercase().contains("bootmgfw"))
        );
        for forbidden in ["fv_scan.py", "fv_patch.py", "apply.ps1", "python", "powershell"] {
            assert!(
                preview
                    .commands
                    .iter()
                    .all(|c| !c.to_ascii_lowercase().contains(forbidden)),
                "Setup All dry-run must never reference external script/interpreter '{forbidden}': {:?}",
                preview.commands
            );
        }
    }

    #[test]
    fn dry_run_revert_preview_covers_clean_bcd_and_setup_all_esp_without_bootmgfw() {
        let preview = preview_dry_run_embedded(
            MutatingAction::Revert,
            &crate::embedded::EMBEDDED_ARTIFACTS,
            "intel",
        )
        .expect("revert dry-run preview");
        assert!(preview.commands.iter().any(|c| c.contains("hyper-reV")));
        assert!(preview.commands.iter().any(|c| c.contains("jonas.efi")));
        assert!(preview.commands.iter().any(|c| c.contains("jonas.cnt")));
        assert!(preview.commands.iter().any(|c| c.contains("ib-hva.dll")));
        assert!(
            preview
                .commands
                .iter()
                .all(|c| !c.to_ascii_lowercase().contains("bootmgfw"))
        );
    }

    #[test]
    fn execute_confirmed_rejects_non_streaming_setup_all() {
        let err = execute_confirmed_embedded(
            MutatingAction::SetupAll,
            &crate::embedded::EMBEDDED_ARTIFACTS,
            "intel",
        )
        .expect_err("SetupAll must stream via SetupRunSession");
        assert!(err.contains("SetupRunSession"));
    }

    #[test]
    fn setup_run_session_dry_run_streams_all_five_steps_without_mutations() {
        let session = SetupRunSession::spawn_dry_run(
            &crate::embedded::EMBEDDED_ARTIFACTS,
            "intel".to_string(),
        );
        let mut all_events = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let (batch, closed) = session.drain_events();
            all_events.extend(batch);
            if closed {
                break;
            }
            assert!(Instant::now() < deadline, "SetupRunSession dry-run timed out");
            thread::sleep(Duration::from_millis(10));
        }

        assert!(all_events.iter().any(|e| matches!(
            e,
            SetupEvent::PlanAnnounced { mode: ExecMode::DryRun, steps, .. }
            if *steps == setup_step_labels()
        )));
        let started_count = all_events
            .iter()
            .filter(|e| matches!(e, SetupEvent::StepStarted { .. }))
            .count();
        assert_eq!(started_count, 5);
        assert!(all_events.iter().any(|e| matches!(
            e,
            SetupEvent::Finished { mode: ExecMode::DryRun, completed_steps: 5, total_steps: 5, .. }
        )));
    }

    #[test]
    fn no_window_spawn_helper_sets_create_no_window_flag() {
        #[derive(Default)]
        struct RecordingCommand {
            flags: Option<u32>,
        }

        impl CreationFlagsExt for RecordingCommand {
            fn set_creation_flags(&mut self, flags: u32) -> &mut Self {
                self.flags = Some(flags);
                self
            }
        }

        let mut rec = RecordingCommand::default();
        apply_no_window_flags(&mut rec);
        assert_eq!(
            rec.flags,
            Some(CREATE_NO_WINDOW),
            "spawn helper must set Windows CREATE_NO_WINDOW (0x08000000)"
        );
        assert_eq!(CREATE_NO_WINDOW, 0x0800_0000);

        #[cfg(windows)]
        {
            let out = no_window_command("cmd")
                .args(["/C", "echo bridge-no-window-ok"])
                .output()
                .expect("no_window_command must execute child cleanly with piped stdio");
            assert!(out.status.success());
            assert!(
                String::from_utf8_lossy(&out.stdout).contains("bridge-no-window-ok"),
                "stdout capture must stay intact with CREATE_NO_WINDOW"
            );
        }
    }

    #[test]
    fn usermode_exe_lookup_and_embedded_staging_use_palepale_v_rs_exe() {
        let path = usermode_exe_path(Path::new(r"C:\repo\palepale-v-rs"));
        assert_eq!(
            path,
            Path::new(r"C:\repo\palepale-v-rs\target\release\palepale-v-rs.exe")
        );

        let staged = resolve_usermode_exe(
            Path::new(r"C:\nonexistent"),
            Some(&crate::embedded::EMBEDDED_ARTIFACTS),
        )
        .expect("stage embedded palepale-v-rs.exe");
        assert_eq!(
            staged.file_name().and_then(|s| s.to_str()),
            Some("palepale-v-rs.exe")
        );
        assert!(staged.is_file());
        let bytes = std::fs::read(&staged).expect("read staged palepale-v-rs.exe");
        assert_eq!(bytes.len(), crate::embedded::PALEPALE_V_RS_EXE_LEN);
        assert_eq!(
            loader_core::sha256(&bytes),
            crate::embedded::PALEPALE_V_RS_EXE_SHA256
        );

        #[cfg(windows)]
        {
            let probe = probe_hypervisor_with_embedded(
                Path::new(r"C:\nonexistent"),
                Some(&crate::embedded::EMBEDDED_ARTIFACTS),
            );
            assert!(
                probe.exit_code.is_some() || probe.subline.contains("Elevation required"),
                "embedded palepale-v-rs.exe --check should execute cleanly: {probe:?}"
            );
        }
    }

    /// Mirror of `crates/usermode/src/cmd/mod.rs::tokenize` used to verify
    /// exact quote/escape round-trip compatibility.
    fn mirror_cli_tokenize(input: &str) -> Result<Vec<String>, String> {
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
                    if matches!(ch, ' ' | '\t' | '\n' | '\r' | '\x0B' | '\x0C') {
                        if in_token {
                            tokens.push(std::mem::take(&mut current));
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

    #[test]
    fn bridge_quote_arg_round_trips_windows_paths_through_cli_tokenizer() {
        let samples = [
            r"C:\Apps\target.exe",
            r"C:\Program Files (x86)\My Game\Binaries\Win64\Target-Win64-Shipping.exe",
            r"\\server\share\builds\agent.dll",
            r"\\?\C:\Very Long Path\module.dll",
            r"C:\TrailingSlash\",
            r#"C:\Weird "Quoted" Path\a's\test.dll"#,
            r"C:\Dir\foo\\bar\baz.exe",
            "",
        ];

        for path in samples {
            let quoted = quote_bridge_arg(path).expect("valid single-line path quotes cleanly");
            let cmd = format!("lcload {quoted} --no-ready-wait --dry-run");
            let tokens = mirror_cli_tokenize(&cmd).expect("tokenizer must parse quoted command");
            assert_eq!(
                tokens,
                vec![
                    "lcload".to_string(),
                    path.to_string(),
                    "--no-ready-wait".to_string(),
                    "--dry-run".to_string(),
                ],
                "round-trip mismatch for path={path:?}, quoted={quoted:?}"
            );
        }

        // Control characters rejected.
        assert!(quote_bridge_arg("a\nb").is_err());
        assert!(quote_bridge_arg("a\rb").is_err());
        assert!(quote_bridge_arg("a\0b").is_err());
    }

    #[test]
    fn bridge_request_and_frame_parser_handle_ready_frames_errors_and_status() {
        assert_eq!(
            format_bridge_request("r1", "lcphase").expect("valid request"),
            "r1\tlcphase\n"
        );
        assert!(format_bridge_request("", "lcphase").is_err());
        assert!(format_bridge_request("bad id", "lcphase").is_err());
        assert!(format_bridge_request("r1", "").is_err());
        assert!(format_bridge_request("r1", "lcphase\nextra").is_err());
        assert!(format_bridge_request("r1", &"a".repeat(BRIDGE_MAX_COMMAND_BYTES + 1)).is_err());

        let mut parser = BridgeStreamParser::new();
        assert_eq!(
            parser.feed_line("booting helper\r\n"),
            vec![BridgeEvent::StartupLine("booting helper".to_string())]
        );
        assert_eq!(
            parser.feed_line("@hyperrev:ready:1\n"),
            vec![BridgeEvent::Ready { version: 1 }]
        );

        assert_eq!(
            parser.feed_line("@hyperrev:begin:r1\n"),
            vec![BridgeEvent::CommandStarted {
                id: "r1".to_string()
            }]
        );
        assert_eq!(
            parser.feed_line("lifecycle: phase=Idle launched=false pid=none\n"),
            vec![BridgeEvent::OutputLine {
                id: Some("r1".to_string()),
                text: "lifecycle: phase=Idle launched=false pid=none".to_string(),
            }]
        );
        assert_eq!(
            parser.feed_line("session: none\r\n"),
            vec![BridgeEvent::OutputLine {
                id: Some("r1".to_string()),
                text: "session: none".to_string(),
            }]
        );
        assert_eq!(
            parser.feed_line("@hyperrev:end:r1:0\n"),
            vec![BridgeEvent::CommandFinished {
                id: "r1".to_string(),
                status: 0,
                lines: vec![
                    "lifecycle: phase=Idle launched=false pid=none".to_string(),
                    "session: none".to_string(),
                ],
            }]
        );

        // Non-zero and negative statuses + protocol errors inside and outside frames.
        assert_eq!(
            parser.feed_line("@hyperrev:error:expected <id> TAB <commandline> size=3 max_command=16384\n"),
            vec![BridgeEvent::ProtocolError {
                id: None,
                detail: "expected <id> TAB <commandline> size=3 max_command=16384".to_string(),
            }]
        );
        assert_eq!(
            parser.feed_line("@hyperrev:begin:r2\n"),
            vec![BridgeEvent::CommandStarted {
                id: "r2".to_string()
            }]
        );
        assert_eq!(
            parser.feed_line("lcload: canceled\n"),
            vec![BridgeEvent::OutputLine {
                id: Some("r2".to_string()),
                text: "lcload: canceled".to_string(),
            }]
        );
        assert_eq!(
            parser.feed_line("err_code=canceled tainted=true\n"),
            vec![BridgeEvent::OutputLine {
                id: Some("r2".to_string()),
                text: "err_code=canceled tainted=true".to_string(),
            }]
        );
        assert_eq!(
            parser.feed_line("@hyperrev:end:r2:1\n"),
            vec![BridgeEvent::CommandFinished {
                id: "r2".to_string(),
                status: 1,
                lines: vec![
                    "lcload: canceled".to_string(),
                    "err_code=canceled tainted=true".to_string(),
                ],
            }]
        );
        assert_eq!(
            parse_bridge_line("@hyperrev:end:r99:-7\r\n"),
            BridgeFrameLine::End {
                id: "r99".to_string(),
                status: -7,
            }
        );
    }

    #[test]
    fn helper_gate_prevents_check_and_bridge_overlap() {
        let gate = HelperGate::new();
        assert_eq!(gate.activity(), HelperActivity::Idle);
        assert!(!gate.is_busy());
        assert!(!gate.is_bridge_active());

        // While bridge lease is held, both --check and a second --bridge are blocked.
        let bridge_lease = gate.try_acquire_bridge().expect("first bridge lease");
        assert!(gate.is_bridge_active());
        assert!(gate.is_busy());
        assert_eq!(
            gate.try_acquire_check().unwrap_err(),
            HelperOverlap::BridgeActive
        );
        assert_eq!(
            gate.try_acquire_bridge().unwrap_err(),
            HelperOverlap::BridgeActive
        );
        assert_eq!(
            gate.acquire_bridge_waiting_for_check(Duration::from_millis(50))
                .unwrap_err(),
            HelperOverlap::BridgeActive
        );
        assert_eq!(
            probe_hypervisor_guarded(&gate, Path::new(r"C:\nonexistent"), None).unwrap_err(),
            HelperOverlap::BridgeActive
        );

        // Dropping the bridge lease restores Idle.
        drop(bridge_lease);
        assert_eq!(gate.activity(), HelperActivity::Idle);
        assert!(!gate.is_bridge_active());

        // While --check lease is held, neither a second --check nor a --bridge may start immediately.
        let check_lease = gate.try_acquire_check().expect("check lease");
        assert_eq!(gate.activity(), HelperActivity::OneShotCheck);
        assert_eq!(
            gate.try_acquire_check().unwrap_err(),
            HelperOverlap::CheckInProgress
        );
        assert_eq!(
            gate.try_acquire_bridge().unwrap_err(),
            HelperOverlap::CheckInProgress
        );

        // Bridge acquisition waiting for check succeeds as soon as the check finishes.
        let gate_bg = gate.clone();
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(35));
            drop(check_lease);
        });
        let acquired = gate_bg
            .acquire_bridge_waiting_for_check(Duration::from_secs(1))
            .expect("bridge acquires once short --check completes");
        releaser.join().expect("join releaser");
        assert!(gate.is_bridge_active());
        drop(acquired);
        assert_eq!(gate.activity(), HelperActivity::Idle);
    }

    #[cfg(windows)]
    #[test]
    fn usermode_bridge_session_round_trips_frames_and_releases_gate_on_shutdown() {
        // Lightweight mock bridge process via cmd /C echoing @hyperrev:ready:1,
        // framing one echoed request, and exiting cleanly on `exit`.
        let gate = HelperGate::new();
        let lease = gate.try_acquire_bridge().expect("acquire bridge lease");

        let mut cmd = no_window_command("powershell");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            concat!(
                "[Console]::Out.WriteLine('@hyperrev:ready:1'); [Console]::Out.Flush(); ",
                "while (($line = [Console]::In.ReadLine()) -ne $null) { ",
                "  $parts = $line.Split([char]9, 2); ",
                "  $id = $parts[0]; $c = $parts[1]; ",
                "  [Console]::Out.WriteLine('@hyperrev:begin:' + $id); ",
                "  if ($c -eq 'exit') { [Console]::Out.WriteLine('@hyperrev:end:' + $id + ':0'); [Console]::Out.Flush(); break } ",
                "  [Console]::Out.WriteLine('echo:' + $c); ",
                "  [Console]::Out.WriteLine('@hyperrev:end:' + $id + ':0'); ",
                "  [Console]::Out.Flush(); ",
                "}"
            ),
        ]);

        let mut session = UsermodeBridgeSession::spawn_with_command(
            cmd,
            Duration::from_secs(10),
            lease,
        )
        .expect("mock bridge must emit @hyperrev:ready:1");

        // While bridge session is live, one-shot --check must be refused by HelperGate.
        assert_eq!(
            probe_hypervisor_guarded(&gate, Path::new(r"C:\nonexistent"), None).unwrap_err(),
            HelperOverlap::BridgeActive
        );

        let req_id = session.send_command("lcphase").expect("send lcphase");
        assert_eq!(req_id, "r1");

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut finished = None;
        while Instant::now() < deadline {
            let (events, _) = session.drain_events();
            for ev in events {
                if let BridgeEvent::CommandFinished { id, status, lines } = ev {
                    finished = Some((id, status, lines));
                }
            }
            if finished.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }

        assert_eq!(
            finished,
            Some(("r1".to_string(), 0, vec!["echo:lcphase".to_string()]))
        );

        let exit_code = session.shutdown_bounded(false, Duration::from_secs(3));
        assert_eq!(exit_code, Some(0));
        assert_eq!(
            gate.activity(),
            HelperActivity::Idle,
            "HelperGate must release strictly after bridge exits and joins"
        );
    }

    #[cfg(windows)]
    #[test]
    fn usermode_bridge_session_teardown_shutdown_sends_cancel_teardown_exit_in_order() {
        let gate = HelperGate::new();
        let lease = gate.try_acquire_bridge().expect("acquire bridge lease");

        let mut cmd = no_window_command("powershell");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            concat!(
                "[Console]::Out.WriteLine('@hyperrev:ready:1'); [Console]::Out.Flush(); ",
                "while (($line = [Console]::In.ReadLine()) -ne $null) { ",
                "  $parts = $line.Split([char]9, 2); ",
                "  $id = $parts[0]; $c = $parts[1]; ",
                "  [Console]::Out.WriteLine('@hyperrev:begin:' + $id); ",
                "  [Console]::Out.WriteLine('got:' + $c); ",
                "  [Console]::Out.WriteLine('@hyperrev:end:' + $id + ':0'); ",
                "  [Console]::Out.Flush(); ",
                "  if ($c -eq 'exit') { break } ",
                "}"
            ),
        ]);

        let mut session = UsermodeBridgeSession::spawn_with_command(
            cmd,
            Duration::from_secs(10),
            lease,
        )
        .expect("mock bridge must start");

        let exit_code = session.shutdown_bounded(true, Duration::from_secs(4));
        assert_eq!(exit_code, Some(0));
        assert_eq!(gate.activity(), HelperActivity::Idle);

        let (events, _) = session.drain_events();
        let seen_cmds: Vec<String> = events
            .into_iter()
            .filter_map(|ev| match ev {
                BridgeEvent::OutputLine { text, .. } => text.strip_prefix("got:").map(str::to_string),
                _ => None,
            })
            .collect();
        assert_eq!(seen_cmds, vec!["lccancel", "lcteardown", "exit"]);
    }
}
