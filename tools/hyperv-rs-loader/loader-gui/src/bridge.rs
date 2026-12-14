//! Thin, explicit adapter between `loader-gui`, `loader-core`, and the
//! `palepale-v-rs.exe` usermode binary.
//!
//! All calls into `loader-core` live here so reviewers can verify at a glance
//! that every boot-mutating action defaults to [`ExecMode::DryRun`] and that
//! [`ExecMode::Execute`] is only reachable on the second click after a
//! successful dry-run preview.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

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
}
