//! Thin, explicit adapter between `loader-gui`, `loader-core`, and the
//! `hyper-v-rs.exe` usermode binary.
//!
//! All calls into `loader-core` live here so reviewers can verify at a glance
//! that every boot-mutating action defaults to [`ExecMode::DryRun`] and that
//! [`ExecMode::Execute`] is only reachable via an explicit modal confirmation.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

pub use loader_core::secure_chain::{SetupByteProbe, probe_setup_byte_at_readonly};
#[cfg(test)]
pub use loader_core::secure_chain::SetupTcgSpecByte;
pub use loader_core::{
    DEFAULT_SECURE_CHAIN_DIST, DEFAULT_SETUP_OFFSET, EmbeddedArtifacts, ExecMode, ExistingEntry,
    LITE_PROFILE_SENTINEL, LOADER_REL_PATH, SECURE_CHAIN_MOK_PASSWORD, SecureChainExecuteOptions,
    SecureChainPrereqs, SigResult, SystemStatus,
};

/// Typed confirmation phrase required in the Secure-Chain modal before arming Execute.
pub const SECURE_CHAIN_CONFIRM_PHRASE: &str = "DEPLOY";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Reboot command executed after `boot_once(..., Execute)` succeeds when the
/// user confirms the "Deploy & Reboot" modal.
pub const REBOOT_COMMAND_DISPLAY: &str =
    r#"shutdown /r /t 5 /c "hyper-v-rs one-shot clean-BCD boot""#;

/// Identifies one of the boot-mutating actions gated behind in-GUI
/// confirmation modals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutatingAction {
    /// Builds (`detect().arch_feature`), stages clean BCD + ESP files,
    /// schedules one-shot `{fwbootmgr} bootsequence`, and reboots.
    DeployAndReboot,
    /// Runs the Phase H Secure-Chain pipeline (`ib-tcg-dump.exe`, genuine-backup
    /// guard, `ib-install.exe`, `\ib-hva.dll` staging, saving `{fwbootmgr} displayorder`
    /// to `\ib-bootorder.sav` and promoting `{bootmgr}` first persistently plus
    /// one-shot `bootsequence {bootmgr}`, reboot).
    DeploySecureChainAndReboot,
    /// Removes the `hyper-v-rs` clean-BCD entry and `\EFI\hyper-reV\`.
    Revert,
}

impl MutatingAction {
    pub fn title(self) -> &'static str {
        match self {
            Self::DeployAndReboot => "Deploy & Reboot",
            Self::DeploySecureChainAndReboot => "Deploy Secure-Chain & Reboot",
            Self::Revert => "Revert Clean-BCD Entry",
        }
    }

    pub fn risk_summary(self) -> &'static str {
        match self {
            Self::DeployAndReboot => {
                "Builds uefi-boot + hyperv-attachment, mounts the physical ESP, stages \
                 \\EFI\\hyper-reV\\uefi-boot-standalone.efi and hyperv-attachment.dll, \
                 reuses or creates the clean BCD entry, schedules a ONE-SHOT {fwbootmgr} \
                 bootsequence (auto-reverts to Windows Boot Manager on the following boot), \
                 and initiates a 5-second Windows reboot. Microsoft's bootmgfw.efi is NOT \
                 modified, but physical-boot errors or active Secure Boot can block boot \
                 until power-cycled."
            }
            Self::DeploySecureChainAndReboot => {
                "Runs ib-tcg-dump.exe to record tcglog.ib on this machine, verifies \
                 \\EFI\\Microsoft\\Boot\\bootmgfw.efi is a genuine Windows Boot Manager \
                 (preserving any existing genuine \\ib-bootmgfw.efi backup instead of \
                 overwriting it with shim), invokes ib-install.exe with the AMI Setup \
                 offset to sign ib-loader.efi, write MokNew/MokAuth NVRAM variables, \
                 back up genuine bootmgfw.efi to \\ib-bootmgfw.efi, and stage shimx64.efi \
                 + mmx64.efi + grubx64.efi + \\ib-load.efi + \\ib-config.bin + \\tcglog.ib \
                 onto the ESP, copies the arch-matching HVA DLL to \\ib-hva.dll, sets \
                 hypervisorlaunchtype auto, saves the current {fwbootmgr} displayorder \
                 to \\ib-bootorder.sav and moves {bootmgr} first persistently (preserving \
                 all existing entries as fallbacks so both Boot 1 and Boot 2 launch shim) \
                 plus one-shot {fwbootmgr} bootsequence {bootmgr}, and schedules a \
                 5-second reboot. On next boot you MUST complete one-time MokManager \
                 firmware-screen enrollment with password \"1234\"."
            }
            Self::Revert => {
                "Deletes the fallback \"hyper-v-rs (clean)\" BCD entry and removes \
                 \\EFI\\hyper-reV\\ from the physical EFI System Partition (ESP). \
                 Microsoft's Windows Boot Manager remains untouched."
            }
        }
    }

    pub fn confirm_label(self) -> &'static str {
        match self {
            Self::DeployAndReboot => "Confirm & Reboot",
            Self::DeploySecureChainAndReboot => "Confirm Secure-Chain & Reboot",
            Self::Revert => "Confirm Revert",
        }
    }
}

/// Asynchronous read-only verification state for the candidate AMI `Setup`
/// NVRAM byte offset displayed in the Secure-Chain confirmation modal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupOffsetProbeState {
    /// Background read of `Setup[offset]` is currently in flight.
    Probing { offset: u16 },
    /// Background read completed with a decoded, out-of-range, or unreadable outcome.
    Ready(SetupByteProbe),
}

/// Formats a `u16` AMI `Setup` offset for display/default input (e.g. `0x1B`).
pub fn format_setup_offset(offset: u16) -> String {
    format!("0x{offset:X}")
}

/// Parses an AMI `Setup` byte offset entered as hex (`0x..` / `0X..`) or decimal into `u16`.
pub fn parse_setup_offset(raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("enter a hex (0x..) or decimal byte offset (0..=65535)".to_string());
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hex.is_empty() {
            return Err("missing hex digits after 0x".to_string());
        }
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid hex offset '{trimmed}'"));
        }
        return u16::from_str_radix(hex, 16)
            .map_err(|_| format!("offset '{trimmed}' exceeds u16 max (0xFFFF / 65535)"));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid offset '{trimmed}' (expected hex 0x.. or decimal)"
        ));
    }
    trimmed
        .parse::<u16>()
        .map_err(|_| format!("offset '{trimmed}' exceeds u16 max (0xFFFF / 65535)"))
}

/// Detected prerequisite states and enrollment details for the Secure-Chain modal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureChainPreviewInfo {
    pub dist_dir: PathBuf,
    pub setup_offset: u16,
    pub offset_input: String,
    pub parsed_offset: Result<u16, String>,
    pub setup_byte_probe: SetupOffsetProbeState,
    pub mok_password: String,
    pub lite: bool,
    pub prereqs: SecureChainPrereqs,
    pub missing_gates: Vec<String>,
    pub normal_commands: Vec<String>,
    pub lite_commands: Vec<String>,
}

impl SecureChainPreviewInfo {
    /// Returns `true` when the Setup offset gate is satisfied for Execute:
    /// always `true` in lite mode, and in normal mode ONLY when `offset_input`
    /// parses to a `u16` matching `setup_offset`/`prereqs.setup_offset` AND the
    /// read-only `Setup` byte probe for that exact offset decoded `0x01` or `0x02`.
    pub fn is_offset_ready_for_execute(&self) -> bool {
        if self.lite {
            return true;
        }
        let Ok(offset) = self.parsed_offset else {
            return false;
        };
        if self.prereqs.setup_offset != Some(offset) || self.setup_offset != offset {
            return false;
        }
        matches!(
            &self.setup_byte_probe,
            SetupOffsetProbeState::Ready(probe)
                if probe.offset() == offset && probe.is_valid_tcg_spec()
        )
    }
}

/// Resolved arguments passed from a confirmed Secure-Chain modal into
/// [`execute_secure_chain_confirmed_embedded_with_profile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSecureChainExecArgs {
    pub dist_dir: PathBuf,
    pub feature: String,
    pub setup_offset: u16,
    pub lite: bool,
}

/// Preview generated in [`ExecMode::DryRun`] before displaying the confirmation modal.
#[derive(Debug, Clone)]
pub struct DryRunPreview {
    pub action: MutatingAction,
    pub feature: String,
    pub commands: Vec<String>,
    pub notes: Vec<String>,
    pub secure_chain: Option<SecureChainPreviewInfo>,
}

/// Result returned when the user explicitly confirms [`ExecMode::Execute`] in the modal.
#[derive(Debug, Clone)]
pub struct ExecuteOutcome {
    pub commands: Vec<String>,
    pub summary: String,
}

/// Result of running read-only `hyper-v-rs.exe --check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    pub is_live: bool,
    pub probe_value: Option<String>,
    pub guest_cr3: Option<String>,
    pub exit_code: Option<i32>,
    pub raw_lines: Vec<String>,
    pub subline: String,
}

/// Discovers the `hyper-v-rs` repository root containing `Cargo.toml` and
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
/// `<port_root>\target\release\hyper-v-rs.exe`.
pub fn usermode_exe_path(port_root: &Path) -> PathBuf {
    port_root
        .join("target")
        .join("release")
        .join("hyper-v-rs.exe")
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

/// Resolves `hyper-v-rs.exe`: when embedded companion artifacts are present,
/// verifies and stages the embedded `hyper-v-rs.exe` into a content-addressed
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

/// Read-only probe via `<port_root>\target\release\hyper-v-rs.exe --check`.
///
/// Treats the hypervisor as LIVE when the probe line reports `0x1337`.
#[allow(dead_code)]
pub fn probe_hypervisor(port_root: &Path) -> ProbeResult {
    probe_hypervisor_with_embedded(port_root, None)
}

/// Read-only probe via embedded (staged to temp) or local `hyper-v-rs.exe --check`.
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

    let mut cmd = Command::new(&exe);
    cmd.arg("--check");
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    match cmd.output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            parse_probe_output(&stdout, &stderr, out.status.code())
        }
        Err(err) => {
            let msg = if err.raw_os_error() == Some(740) {
                "Elevation required (run loader-gui as Administrator)".to_string()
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

/// Parses `hyper-v-rs.exe --check` output without false-matching `(expected 0x1337)`.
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
        if let Some(rest) = trimmed.strip_prefix("hyper-reV probe:")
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
                secure_chain: None,
            })
        }
        MutatingAction::DeploySecureChainAndReboot => preview_secure_chain_dry_run(
            Path::new(DEFAULT_SECURE_CHAIN_DIST),
            None,
            arch,
            DEFAULT_SETUP_OFFSET,
        ),
        MutatingAction::Revert => {
            let commands = loader_core::uninstall_clean(ExecMode::DryRun)?;
            Ok(DryRunPreview {
                action,
                feature: arch.to_string(),
                commands,
                notes,
                secure_chain: None,
            })
        }
    }
}

fn format_plan_steps(plan: &loader_core::SecureChainPlan) -> Vec<String> {
    plan.steps
        .iter()
        .map(|step| match &step.command {
            Some(cmd) => format!("[Step {}] {} — {cmd}", step.ordinal, step.description),
            None => format!(
                "[Step {}] {} (<manual firmware step>)",
                step.ordinal, step.description
            ),
        })
        .collect()
}

/// Returns `Some(reason)` when the editable Setup offset or its live read-only
/// byte verification blocks Secure-Chain Execute in normal mode, or `None` when
/// satisfied (or skipped in lite mode).
pub fn setup_offset_blocking_reason(sc: &SecureChainPreviewInfo) -> Option<String> {
    if sc.lite {
        return None;
    }
    let offset = match &sc.parsed_offset {
        Ok(off) => *off,
        Err(err) => return Some(format!("AMI Setup offset input is invalid: {err}")),
    };
    if sc.prereqs.setup_offset.is_none() {
        return None;
    }
    match &sc.setup_byte_probe {
        SetupOffsetProbeState::Probing { .. } => Some(format!(
            "verifying AMI Setup byte at 0x{offset:X} (read-only)…"
        )),
        SetupOffsetProbeState::Ready(probe) if probe.offset() != offset => Some(format!(
            "verifying AMI Setup byte at 0x{offset:X} (read-only)…"
        )),
        SetupOffsetProbeState::Ready(probe) => probe.blocking_reason(),
    }
}

/// Recomputes `sc.missing_gates` from `sc.prereqs` plus the editable Setup offset
/// parse and live read-only byte-decode gate.
pub fn recompute_secure_chain_missing_gates(sc: &mut SecureChainPreviewInfo) {
    let mut gates = sc.prereqs.missing_gates_for_profile(sc.lite);
    if !sc.lite {
        if let Err(err) = &sc.parsed_offset {
            gates.retain(|g| !g.starts_with("AMI Setup offset not provided"));
            gates.push(format!("AMI Setup offset input is invalid: {err}"));
        } else if let Some(reason) = setup_offset_blocking_reason(sc) {
            gates.push(reason);
        }
    }
    sc.missing_gates = gates;
}

/// Updates `sc.offset_input`, parses it into `u16`, updates `sc.setup_offset` /
/// `sc.prereqs.setup_offset`, marks `setup_byte_probe` as `Probing` when the
/// parsed offset needs a fresh read-only probe, and recomputes `sc.missing_gates`.
///
/// Returns `Some(offset)` when the caller should spawn an async read-only probe
/// for `offset`.
pub fn update_secure_chain_offset_input(
    sc: &mut SecureChainPreviewInfo,
    new_input: String,
) -> Option<u16> {
    sc.offset_input = new_input;
    sc.parsed_offset = parse_setup_offset(&sc.offset_input);
    let need_probe = match sc.parsed_offset {
        Ok(offset) => {
            sc.setup_offset = offset;
            sc.prereqs.setup_offset = Some(offset);
            let already_probed = matches!(
                &sc.setup_byte_probe,
                SetupOffsetProbeState::Ready(probe) if probe.offset() == offset
            );
            if already_probed {
                None
            } else {
                sc.setup_byte_probe = SetupOffsetProbeState::Probing { offset };
                Some(offset)
            }
        }
        Err(_) => {
            sc.prereqs.setup_offset = None;
            None
        }
    };
    recompute_secure_chain_missing_gates(sc);
    need_probe
}

/// Marks the currently parsed Setup offset as `Probing` (used for manual Verify /
/// Enter re-read) and recomputes `sc.missing_gates`, returning `Some(offset)` to
/// re-probe on the background executor.
pub fn mark_secure_chain_offset_probing(sc: &mut SecureChainPreviewInfo) -> Option<u16> {
    let Ok(offset) = sc.parsed_offset else {
        return None;
    };
    sc.setup_offset = offset;
    sc.prereqs.setup_offset = Some(offset);
    sc.setup_byte_probe = SetupOffsetProbeState::Probing { offset };
    recompute_secure_chain_missing_gates(sc);
    Some(offset)
}

/// Applies a completed read-only `SetupByteProbe` if it still matches the
/// currently parsed offset, and recomputes `sc.missing_gates`.
pub fn apply_secure_chain_offset_probe(sc: &mut SecureChainPreviewInfo, probe: SetupByteProbe) {
    if sc.parsed_offset == Ok(probe.offset()) {
        sc.setup_byte_probe = SetupOffsetProbeState::Ready(probe);
        recompute_secure_chain_missing_gates(sc);
    }
}

/// Resolves and validates the final Secure-Chain execution arguments from `sc`
/// so the user-edited, live-verified `u16` offset flows to
/// [`execute_secure_chain_confirmed_embedded_with_profile`].
pub fn resolve_secure_chain_exec_args(
    sc: &SecureChainPreviewInfo,
    feature: &str,
) -> Result<ResolvedSecureChainExecArgs, String> {
    let setup_offset = if sc.lite {
        sc.setup_offset
    } else {
        let offset = sc
            .parsed_offset
            .clone()
            .map_err(|err| format!("invalid AMI Setup offset: {err}"))?;
        if !sc.is_offset_ready_for_execute() {
            let reason = setup_offset_blocking_reason(sc)
                .unwrap_or_else(|| "AMI Setup offset byte has not been verified".to_string());
            return Err(reason);
        }
        offset
    };
    Ok(ResolvedSecureChainExecArgs {
        dist_dir: sc.dist_dir.clone(),
        feature: feature.to_string(),
        setup_offset,
        lite: sc.lite,
    })
}

/// Toggles an already-computed Secure-Chain [`DryRunPreview`] between the
/// standard (`lite = false`) and lite (`lite = true`) profiles, updating the
/// displayed command plan and active prerequisite gates without re-probing.
pub fn set_secure_chain_preview_lite(preview: &mut DryRunPreview, lite: bool) {
    if let Some(sc) = preview.secure_chain.as_mut() {
        sc.lite = lite;
        recompute_secure_chain_missing_gates(sc);
        preview.commands = if lite {
            sc.lite_commands.clone()
        } else {
            sc.normal_commands.clone()
        };
    }
}

/// Computes the read-only [`ExecMode::DryRun`] preview and prerequisite snapshot
/// for the Secure-Chain profile (against `dist_dir` and optional `embedded` bundle).
pub fn preview_secure_chain_dry_run(
    dist_dir: &Path,
    embedded: Option<&EmbeddedArtifacts>,
    feature: &str,
    setup_offset: u16,
) -> Result<DryRunPreview, String> {
    let arch = if feature.eq_ignore_ascii_case("amd") {
        "amd"
    } else {
        "intel"
    };
    let plan = loader_core::plan_secure_chain_install_with_embedded(
        dist_dir,
        embedded,
        ExecMode::DryRun,
    )?;
    let lite_plan = loader_core::plan_secure_chain_install_lite_with_embedded(
        dist_dir,
        embedded,
        ExecMode::DryRun,
    )?;
    let prereqs = loader_core::evaluate_secure_chain_prereqs(
        dist_dir,
        embedded,
        arch,
        Some(setup_offset),
    );
    let setup_byte_probe = SetupOffsetProbeState::Ready(probe_setup_byte_at_readonly(setup_offset));

    let normal_commands = format_plan_steps(&plan);
    let lite_commands = format_plan_steps(&lite_plan);
    let commands = normal_commands.clone();

    let mut sc_info = SecureChainPreviewInfo {
        dist_dir: dist_dir.to_path_buf(),
        setup_offset,
        offset_input: format_setup_offset(setup_offset),
        parsed_offset: Ok(setup_offset),
        setup_byte_probe,
        mok_password: SECURE_CHAIN_MOK_PASSWORD.to_string(),
        lite: false,
        prereqs,
        missing_gates: Vec::new(),
        normal_commands,
        lite_commands,
    };
    recompute_secure_chain_missing_gates(&mut sc_info);

    let sb_label = match sc_info.prereqs.secure_boot {
        Some(true) => "ON",
        Some(false) => "OFF",
        None => "Unknown",
    };
    let tpm_label = if sc_info.prereqs.tpm_present {
        match sc_info.prereqs.tpm_spec_version.as_deref() {
            Some(ver) => format!("Present ({ver})"),
            None => "Present".to_string(),
        }
    } else {
        "Missing".to_string()
    };

    let mut notes = vec![
        format!(
            "Prerequisites — Integrity: {} (elevated={}), Secure Boot: {sb_label}, TPM: {tpm_label}, Setup offset: 0x{setup_offset:X}, shimx64.efi: {}, mmx64.efi: {}, tcglog.ib: {}.",
            sc_info.prereqs.integrity_level,
            sc_info.prereqs.is_elevated,
            if sc_info.prereqs.shim_path.is_some() {
                "present"
            } else {
                "MISSING"
            },
            if sc_info.prereqs.mokmanager_path.is_some() {
                "present"
            } else {
                "MISSING"
            },
            if sc_info.prereqs.tcglog_path.is_some() {
                "present"
            } else {
                "MISSING"
            },
        ),
        format!(
            "Reboot notice: this machine will reboot; complete the one-time MokManager firmware-screen enrollment on next boot using enrollment password \"{SECURE_CHAIN_MOK_PASSWORD}\"."
        ),
    ];
    for gap in &sc_info.missing_gates {
        notes.push(format!("Blocked: {gap}"));
    }

    Ok(DryRunPreview {
        action: MutatingAction::DeploySecureChainAndReboot,
        feature: arch.to_string(),
        commands,
        notes,
        secure_chain: Some(sc_info),
    })
}

/// Computes the [`ExecMode::DryRun`] command preview using the embedded
/// verified companion binaries (requiring no Cargo build or sibling files).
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
                secure_chain: None,
            })
        }
        MutatingAction::DeploySecureChainAndReboot => preview_secure_chain_dry_run(
            Path::new(DEFAULT_SECURE_CHAIN_DIST),
            Some(embedded),
            arch,
            DEFAULT_SETUP_OFFSET,
        ),
        MutatingAction::Revert => {
            let commands = loader_core::uninstall_clean(ExecMode::DryRun)?;
            Ok(DryRunPreview {
                action,
                feature: arch.to_string(),
                commands,
                notes,
                secure_chain: None,
            })
        }
    }
}

/// Executes the confirmed Secure-Chain deployment using the verified embedded
/// companion bundle and caller-supplied `dist_dir` / `setup_offset`.
///
/// Must ONLY be called after Dry-Run preview, all prerequisite checks passing,
/// and the user typing [`SECURE_CHAIN_CONFIRM_PHRASE`] (`"DEPLOY"`).
#[allow(dead_code)]
pub fn execute_secure_chain_confirmed_embedded(
    dist_dir: &Path,
    embedded: &EmbeddedArtifacts,
    feature: &str,
    setup_offset: u16,
    confirm: bool,
) -> Result<ExecuteOutcome, String> {
    execute_secure_chain_confirmed_embedded_with_profile(
        dist_dir,
        embedded,
        feature,
        setup_offset,
        false,
        confirm,
    )
}

/// Executes the confirmed Secure-Chain deployment for either the standard
/// (`lite = false`) or lite compatibility (`lite = true`) profile.
///
/// Must ONLY be called after Dry-Run preview, all active prerequisite checks
/// passing, and the user typing [`SECURE_CHAIN_CONFIRM_PHRASE`] (`"DEPLOY"`).
pub fn execute_secure_chain_confirmed_embedded_with_profile(
    dist_dir: &Path,
    embedded: &EmbeddedArtifacts,
    feature: &str,
    setup_offset: u16,
    lite: bool,
    confirm: bool,
) -> Result<ExecuteOutcome, String> {
    let arch = if feature.eq_ignore_ascii_case("amd") {
        "amd"
    } else {
        "intel"
    };
    let opts = SecureChainExecuteOptions {
        dist_dir,
        embedded: Some(embedded),
        feature: arch,
        setup_offset: if lite { None } else { Some(setup_offset) },
        lite,
        confirm,
    };
    let res = loader_core::execute_secure_chain_install(&opts, ExecMode::Execute)?;
    let mut commands = res.logs;
    commands.extend(res.commands);
    let profile_note = if lite {
        format!("lite profile, sentinel=0x{LITE_PROFILE_SENTINEL:X}")
    } else {
        format!("offset=0x{setup_offset:X}")
    };
    Ok(ExecuteOutcome {
        commands,
        summary: format!(
            "Deployed Secure-Chain ({arch}, ESP={}, {profile_note}) and scheduled 5-second reboot. Complete one-time MokManager enrollment on next boot (password: \"{SECURE_CHAIN_MOK_PASSWORD}\").",
            res.esp_letter
        ),
    })
}

/// Executes a mutating action in [`ExecMode::Execute`] using the embedded
/// verified companion binaries (no Cargo build or sibling files needed).
///
/// Must ONLY be called from the confirmation modal's confirmed button after
/// the user reviews the Dry-Run preview and checks the risk acknowledgement.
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
        MutatingAction::DeployAndReboot => {
            // 1. Clean-BCD install directly from verified embedded companion bytes
            let plan = loader_core::install_clean_embedded(embedded, arch, ExecMode::Execute)?;

            // 2. One-shot firmware bootsequence (auto-reverts after next boot)
            let boot_cmds = loader_core::boot_once(&plan, ExecMode::Execute)?;

            // 3. Trigger Windows reboot (5-second delay)
            let status = Command::new("shutdown")
                .args(["/r", "/t", "5", "/c", "hyper-v-rs one-shot clean-BCD boot"])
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
        MutatingAction::DeploySecureChainAndReboot => Err(format!(
            "{}: use execute_secure_chain_confirmed_embedded via the typed-DEPLOY modal",
            loader_core::EXECUTE_USER_GATED_ERR
        )),
        MutatingAction::Revert => {
            let commands = loader_core::uninstall_clean(ExecMode::Execute)?;
            Ok(ExecuteOutcome {
                commands,
                summary: "Reverted clean-BCD entry and removed \\EFI\\hyper-reV\\.".to_string(),
            })
        }
    }
}

/// Executes a mutating action in [`ExecMode::Execute`].
///
/// Must ONLY be called from the confirmation modal's confirmed button after
/// the user reviews the Dry-Run preview and checks the risk acknowledgement.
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
        MutatingAction::DeployAndReboot => {
            // 1. Build standalone UEFI bootloader + arch-specific HVA DLL
            let build_out = loader_core::build(port_root, arch)?;

            // 2. Clean-BCD install (ESP copy + BCD reuse/create + hypervisorlaunchtype auto)
            let plan = loader_core::install_clean(&build_out, ExecMode::Execute)?;

            // 3. One-shot firmware bootsequence (auto-reverts after next boot)
            let boot_cmds = loader_core::boot_once(&plan, ExecMode::Execute)?;

            // 4. Trigger Windows reboot (5-second delay)
            let status = Command::new("shutdown")
                .args(["/r", "/t", "5", "/c", "hyper-v-rs one-shot clean-BCD boot"])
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
        MutatingAction::DeploySecureChainAndReboot => Err(format!(
            "{}: use execute_secure_chain_confirmed_embedded via the typed-DEPLOY modal",
            loader_core::EXECUTE_USER_GATED_ERR
        )),
        MutatingAction::Revert => {
            let commands = loader_core::uninstall_clean(ExecMode::Execute)?;
            Ok(ExecuteOutcome {
                commands,
                summary: "Reverted clean-BCD entry and removed \\EFI\\hyper-reV\\.".to_string(),
            })
        }
    }
}

// ── Persistent Usermode REPL Session ────────────────────────────────────────

/// Event streamed from the persistent `hyper-v-rs.exe` child's stdout/stderr.
#[derive(Debug, Clone)]
pub enum ReplEvent {
    Stdout(String),
    Stderr(String),
    Ready,
}

/// Persistent interactive `hyper-v-rs.exe` subprocess with piped stdio.
pub struct ReplSession {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: Receiver<ReplEvent>,
    exe_path: PathBuf,
}

impl ReplSession {
    /// Spawns `<port_root>\target\release\hyper-v-rs.exe` with no arguments
    /// (interactive REPL mode) and background reader threads for stdout/stderr.
    #[allow(dead_code)]
    pub fn spawn(port_root: &Path) -> Result<Self, String> {
        Self::spawn_with_embedded(port_root, None)
    }

    /// Spawns embedded (staged to verified temp path) or local `hyper-v-rs.exe`
    /// with no arguments (interactive REPL mode).
    pub fn spawn_with_embedded(
        port_root: &Path,
        embedded: Option<&EmbeddedArtifacts>,
    ) -> Result<Self, String> {
        let exe_path = resolve_usermode_exe(port_root, embedded)?;

        let mut cmd = Command::new(&exe_path);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|err| {
            if err.raw_os_error() == Some(740) {
                "Elevation required — launch loader-gui as Administrator to run hyper-v-rs.exe"
                    .to_string()
            } else {
                format!("Failed to spawn {}: {err}", exe_path.display())
            }
        })?;

        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let (tx, rx) = mpsc::channel();
        if let Some(out) = stdout {
            let tx_out = tx.clone();
            let _ = thread::Builder::new()
                .name("repl-stdout".to_string())
                .spawn(move || stream_pipe(out, tx_out, false));
        }
        if let Some(err) = stderr {
            let tx_err = tx.clone();
            let _ = thread::Builder::new()
                .name("repl-stderr".to_string())
                .spawn(move || stream_pipe(err, tx_err, true));
        }
        drop(tx);

        Ok(Self {
            child,
            stdin,
            rx,
            exe_path,
        })
    }

    pub fn exe_path(&self) -> &Path {
        &self.exe_path
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Writes a single command line + `\n` to the child's piped stdin and flushes.
    pub fn send_line(&mut self, line: &str) -> Result<(), String> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err("REPL stdin is closed".to_string());
        };
        stdin
            .write_all(line.as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .and_then(|_| stdin.flush())
            .map_err(|e| format!("Failed writing to REPL stdin: {e}"))
    }

    /// Non-blockingly drains all pending stdout/stderr events.
    /// Returns `(events, channel_closed)`.
    pub fn drain_events(&self) -> (Vec<ReplEvent>, bool) {
        let mut events = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(ev) => events.push(ev),
                Err(TryRecvError::Empty) => return (events, false),
                Err(TryRecvError::Disconnected) => return (events, true),
            }
        }
    }

    /// Non-blocking exit check for reaping a child that already terminated.
    pub fn try_exit_status(&mut self) -> Option<String> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(format!("{status}")),
            Ok(None) => None,
            Err(err) => Some(format!("wait error: {err}")),
        }
    }

    /// Gracefully requests exit (`"exit\n"` + closing stdin) so `AppState::drop`
    /// can disarm any active SLAT hooks, then force-kills after a short timeout.
    pub fn stop_and_reap(mut self) -> String {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.write_all(b"exit\n");
            let _ = stdin.flush();
            drop(stdin);
        }

        let deadline = Instant::now() + Duration::from_millis(350);
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                return format!("stopped cleanly ({status})");
            }
            thread::sleep(Duration::from_millis(20));
        }

        let _ = self.child.kill();
        match self.child.wait() {
            Ok(status) => format!("terminated ({status})"),
            Err(err) => format!("terminated (wait error: {err})"),
        }
    }
}

impl Drop for ReplSession {
    fn drop(&mut self) {
        self.stdin.take();
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Streams a pipe into newline-delimited events while gracefully consuming
/// `hyper-v-rs.exe`'s unbuffered `"> "` prompt without blocking for `\n`.
fn stream_pipe<R: Read>(mut reader: R, tx: Sender<ReplEvent>, is_stderr: bool) {
    let mut buf = [0u8; 2048];
    let mut pending = String::new();

    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = String::from_utf8_lossy(&buf[..n]);
                pending.push_str(&chunk);

                while let Some(nl_pos) = pending.find('\n') {
                    let mut line = pending[..nl_pos].to_string();
                    pending.drain(..=nl_pos);
                    if line.ends_with('\r') {
                        line.pop();
                    }
                    let ev = if is_stderr {
                        ReplEvent::Stderr(line)
                    } else {
                        ReplEvent::Stdout(line)
                    };
                    if tx.send(ev).is_err() {
                        return;
                    }
                }

                // `hyper-v-rs.exe` interactive mode prints `"> "` and flushes
                // before blocking on `stdin.read_line`. Consume bare prompts as
                // a Ready marker so they do not prefix the next command's output.
                if !is_stderr && pending == "> " {
                    pending.clear();
                    if tx.send(ReplEvent::Ready).is_err() {
                        return;
                    }
                }
            }
            Err(_) => break,
        }
    }

    let trailing = pending.trim_end_matches('\r');
    if !trailing.is_empty() && !(!is_stderr && trailing == "> ") {
        let ev = if is_stderr {
            ReplEvent::Stderr(trailing.to_string())
        } else {
            ReplEvent::Stdout(trailing.to_string())
        };
        let _ = tx.send(ev);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_probe_live_extracts_cr3() {
        let out = "\
hyper-reV probe: 0x1337 (expected 0x1337)
guest CR3: 0x2cd07000
hyper-reV attachment is loaded and responding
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
hyper-reV probe: 0x0 (expected 0x1337)
hyper-reV attachment did not respond to the presence probe
";
        let res = parse_probe_output(out, "", Some(2));
        assert!(!res.is_live);
        assert_eq!(res.probe_value.as_deref(), Some("0x0"));
        assert_eq!(res.guest_cr3, None);
        assert!(res.subline.contains("0x0"));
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
    fn dry_run_embedded_secure_chain_preview_includes_ordered_plan_prereqs_and_password() {
        let preview = preview_dry_run_embedded(
            MutatingAction::DeploySecureChainAndReboot,
            &crate::embedded::EMBEDDED_ARTIFACTS,
            "intel",
        )
        .expect("embedded secure-chain dry-run preview");

        assert_eq!(preview.action, MutatingAction::DeploySecureChainAndReboot);
        assert_eq!(preview.feature, "intel");
        assert_eq!(preview.commands.len(), 6);
        assert!(preview.commands[0].contains("ib-tcg-dump.exe"));
        assert!(preview.commands[1].contains("ib-install.exe"));
        assert!(preview.commands[2].contains("MokManager"));
        assert!(preview.commands[3].contains(r"\ib-hva.dll"));
        assert!(preview.commands[5].contains("shutdown /r"));

        let sc = preview
            .secure_chain
            .as_ref()
            .expect("secure_chain preview metadata must be populated");
        assert_eq!(sc.setup_offset, DEFAULT_SETUP_OFFSET);
        assert_eq!(sc.mok_password, SECURE_CHAIN_MOK_PASSWORD);
        assert!(preview
            .notes
            .iter()
            .any(|n| n.contains(SECURE_CHAIN_MOK_PASSWORD)));
        assert!(preview.notes.iter().any(|n| n.contains("0x1B")));
        assert!(preview.notes.iter().any(|n| n.contains("shimx64.efi")));
        assert!(preview.notes.iter().any(|n| n.contains("tcglog.ib")));
    }

    #[test]
    fn execute_secure_chain_embedded_refuses_without_confirm() {
        let err = execute_secure_chain_confirmed_embedded(
            Path::new(DEFAULT_SECURE_CHAIN_DIST),
            &crate::embedded::EMBEDDED_ARTIFACTS,
            "intel",
            DEFAULT_SETUP_OFFSET,
            false,
        )
        .expect_err("confirm=false must be rejected");
        assert_eq!(err, loader_core::EXECUTE_USER_GATED_ERR);

        let err_lite = execute_secure_chain_confirmed_embedded_with_profile(
            Path::new(DEFAULT_SECURE_CHAIN_DIST),
            &crate::embedded::EMBEDDED_ARTIFACTS,
            "intel",
            DEFAULT_SETUP_OFFSET,
            true,
            false,
        )
        .expect_err("lite confirm=false must also be rejected");
        assert_eq!(err_lite, loader_core::EXECUTE_USER_GATED_ERR);
    }

    #[test]
    fn toggling_secure_chain_preview_lite_switches_dry_run_plan_and_preserves_normal() {
        let mut preview = preview_dry_run_embedded(
            MutatingAction::DeploySecureChainAndReboot,
            &crate::embedded::EMBEDDED_ARTIFACTS,
            "intel",
        )
        .expect("embedded secure-chain dry-run preview");

        let normal_cmds = preview.commands.clone();
        assert_eq!(normal_cmds.len(), 6);
        assert!(normal_cmds[0].contains("ib-tcg-dump.exe"));
        assert!(!preview.secure_chain.as_ref().expect("sc").lite);

        set_secure_chain_preview_lite(&mut preview, true);
        assert!(preview.secure_chain.as_ref().expect("sc").lite);
        assert_eq!(preview.commands.len(), 4);
        assert!(preview.commands.iter().all(|c| {
            c.split_once(" — ")
                .is_none_or(|(_, cmd)| !cmd.contains("ib-tcg-dump.exe"))
        }));
        assert!(
            preview.commands[0].contains("ib-install.exe")
                && preview.commands[0].contains("--lite")
        );

        set_secure_chain_preview_lite(&mut preview, false);
        assert!(!preview.secure_chain.as_ref().expect("sc").lite);
        assert_eq!(preview.commands, normal_cmds);
    }

    #[test]
    fn execute_confirmed_helpers_reject_secure_chain_action() {
        let err_emb = execute_confirmed_embedded(
            MutatingAction::DeploySecureChainAndReboot,
            &crate::embedded::EMBEDDED_ARTIFACTS,
            "intel",
        )
        .expect_err("execute_confirmed_embedded must reject DeploySecureChainAndReboot");
        assert!(err_emb.contains(loader_core::EXECUTE_USER_GATED_ERR));
        assert!(err_emb.contains("typed-DEPLOY"));

        let err_plain = execute_confirmed(
            MutatingAction::DeploySecureChainAndReboot,
            Path::new(r"C:\repo\hyper-v-rs"),
            "intel",
        )
        .expect_err("execute_confirmed must reject DeploySecureChainAndReboot");
        assert!(err_plain.contains(loader_core::EXECUTE_USER_GATED_ERR));
        assert!(err_plain.contains("typed-DEPLOY"));
    }

    #[test]
    fn parse_setup_offset_accepts_hex_and_decimal_and_rejects_invalid() {
        assert_eq!(parse_setup_offset("0x1B"), Ok(0x1B));
        assert_eq!(parse_setup_offset("0x1f"), Ok(0x1F));
        assert_eq!(parse_setup_offset(" 0X001F "), Ok(0x1F));
        assert_eq!(parse_setup_offset("0x0"), Ok(0));
        assert_eq!(parse_setup_offset("0xFFFF"), Ok(0xFFFF));
        assert_eq!(parse_setup_offset("27"), Ok(27));
        assert_eq!(parse_setup_offset(" 31 "), Ok(31));
        assert_eq!(parse_setup_offset("0"), Ok(0));
        assert_eq!(parse_setup_offset("65535"), Ok(65535));

        for bad in [
            "",
            "   ",
            "0x",
            "0X",
            "0x10000",
            "65536",
            "-1",
            "+31",
            "0x+1F",
            "0x1G",
            "1F",
            "abc",
        ] {
            assert!(
                parse_setup_offset(bad).is_err(),
                "expected parse_setup_offset({bad:?}) to fail"
            );
        }
    }

    #[test]
    fn edited_setup_offset_updates_preview_gates_and_resolves_to_execute_args() {
        let prereqs = SecureChainPrereqs {
            is_elevated: true,
            integrity_level: "High".to_string(),
            integrity_at_least_high: true,
            secure_boot: Some(true),
            tpm_present: true,
            tpm_spec_version: Some("2.0".to_string()),
            setup_offset: Some(DEFAULT_SETUP_OFFSET),
            shim_path: Some(PathBuf::from("shimx64.efi")),
            mokmanager_path: Some(PathBuf::from("mmx64.efi")),
            tcglog_path: Some(PathBuf::from("tcglog.ib")),
            arch_feature: "intel".to_string(),
            missing_artifacts: Vec::new(),
        };
        let mut sc = SecureChainPreviewInfo {
            dist_dir: PathBuf::from(r"C:\dist"),
            setup_offset: DEFAULT_SETUP_OFFSET,
            offset_input: format_setup_offset(DEFAULT_SETUP_OFFSET),
            parsed_offset: Ok(DEFAULT_SETUP_OFFSET),
            setup_byte_probe: SetupOffsetProbeState::Ready(SetupByteProbe::Decoded {
                offset: DEFAULT_SETUP_OFFSET,
                setup_len: 64,
                decoded: SetupTcgSpecByte::Invalid(0x00),
            }),
            mok_password: SECURE_CHAIN_MOK_PASSWORD.to_string(),
            lite: false,
            prereqs,
            missing_gates: Vec::new(),
            normal_commands: vec!["normal".to_string()],
            lite_commands: vec!["lite".to_string()],
        };
        recompute_secure_chain_missing_gates(&mut sc);

        // Default 0x1B holds 0x00 -> blocked.
        assert!(!sc.is_offset_ready_for_execute());
        assert!(sc.missing_gates.iter().any(|g| g.contains("0x1B") && g.contains("INVALID")));
        assert!(resolve_secure_chain_exec_args(&sc, "intel").is_err());

        // User enters board's verified offset 0x1F -> triggers async probe and stays blocked until Ready.
        let need_probe = update_secure_chain_offset_input(&mut sc, "0x1F".to_string());
        assert_eq!(need_probe, Some(0x1F));
        assert_eq!(sc.setup_offset, 0x1F);
        assert_eq!(sc.prereqs.setup_offset, Some(0x1F));
        assert_eq!(sc.setup_byte_probe, SetupOffsetProbeState::Probing { offset: 0x1F });
        assert!(!sc.is_offset_ready_for_execute());
        assert!(resolve_secure_chain_exec_args(&sc, "intel").is_err());

        // Stale probe for old offset 0x1B must be ignored.
        apply_secure_chain_offset_probe(
            &mut sc,
            SetupByteProbe::Decoded {
                offset: 0x1B,
                setup_len: 64,
                decoded: SetupTcgSpecByte::Tcg20,
            },
        );
        assert_eq!(sc.setup_byte_probe, SetupOffsetProbeState::Probing { offset: 0x1F });
        assert!(!sc.is_offset_ready_for_execute());

        // Matching probe for 0x1F with 0x02 (TCG 2.0) unblocks and flows 0x1F to execute args.
        apply_secure_chain_offset_probe(
            &mut sc,
            SetupByteProbe::Decoded {
                offset: 0x1F,
                setup_len: 64,
                decoded: SetupTcgSpecByte::Tcg20,
            },
        );
        assert!(sc.is_offset_ready_for_execute());
        assert!(sc.missing_gates.is_empty(), "unexpected gates: {:?}", sc.missing_gates);
        let args = resolve_secure_chain_exec_args(&sc, "intel")
            .expect("verified offset 0x1F must resolve");
        assert_eq!(args.setup_offset, 0x1F);
        assert_eq!(args.feature, "intel");
        assert!(!args.lite);

        // Equivalent decimal input "31" reuses the already-verified probe for 0x1F without extra probe.
        assert_eq!(update_secure_chain_offset_input(&mut sc, "31".to_string()), None);
        assert!(sc.is_offset_ready_for_execute());
        assert_eq!(
            resolve_secure_chain_exec_args(&sc, "intel")
                .expect("decimal 31 resolves to 0x1F")
                .setup_offset,
            0x1F
        );

        // Invalid input blocks execute and reports parse error.
        assert_eq!(
            update_secure_chain_offset_input(&mut sc, "0xZZ".to_string()),
            None
        );
        assert!(sc.parsed_offset.is_err());
        assert!(!sc.is_offset_ready_for_execute());
        assert!(sc.missing_gates.iter().any(|g| g.contains("invalid")));
        assert!(resolve_secure_chain_exec_args(&sc, "intel").is_err());

        // Manual re-probe on valid offset transitions to Probing and blocks until Ready.
        assert_eq!(
            update_secure_chain_offset_input(&mut sc, "0x1F".to_string()),
            None
        );
        assert_eq!(mark_secure_chain_offset_probing(&mut sc), Some(0x1F));
        assert!(!sc.is_offset_ready_for_execute());
        apply_secure_chain_offset_probe(
            &mut sc,
            SetupByteProbe::OutOfRange {
                offset: 0x1F,
                setup_len: 16,
            },
        );
        assert!(!sc.is_offset_ready_for_execute());
        assert!(sc.missing_gates.iter().any(|g| g.contains("out of range")));
    }
}
