//! End-to-end self-contained `Setup All` orchestration for the `JonasDxe`
//! firmware-first + `palepale-v` ESP deployment pipeline.
//!
//! Safety contract:
//! - Every mutating operation defaults to [`ExecMode::DryRun`], computing and
//!   streaming the exact step/command list without writing files, extracting
//!   tools, flashing SPI, modifying the ESP, or rebooting.
//! - Zero external scripts (`fv_scan.py`, `apply.ps1`, `fv_patch.py`), zero
//!   Python/PowerShell interpreters, and zero repository checkouts are required:
//!   all firmware volume operations run in-process in pure Rust via [`crate::fv`],
//!   and every binary payload (`jonas_dxe_rust.efi`, `uefi-boot-ib-payload.efi`,
//!   `uefi-boot-standalone.efi` [opt-in], `hyperv-attachment*.dll`, `FPTW64.exe`
//!   + any companion DLLs) is served directly from [`EmbeddedArtifacts`].
//! - [`ExecMode::Execute`] runs the five steps in strict order:
//!   1. Verify embedded/configured artifacts, SHA-256 checksums, and PE32+ headers.
//!   2. Acquire the baseline BIOS region (live dump via runtime-extracted
//!      embedded `FPTW64.exe -D ... -BIOS` with untouched backup, or caller-supplied
//!      baseline ROM) and perform the firmware volume work strictly in-process:
//!      locate & extract the target DXE FV, insert the driver FFS record
//!      (`EFI_SECTION_DXE_DEPEX` + `EFI_SECTION_PE32`), recompute FFS and FV
//!      header checksums, validate, diff/compare, and splice back.
//!   3. Extract the embedded vendor region-write tool (`FPTW64.exe` + any
//!      companion DLLs) to a temporary directory at runtime, write the BIOS
//!      region (`-F <bios_patched> -BIOS`), read it back (`-D <bios_readback> -BIOS`),
//!      compare byte-for-byte, and stop immediately on any difference.
//!   4. Stage the hook-mode `ib-payload` child image (`\EFI\BOOT\jonas.efi`)
//!      and matching attachment (`\ib-hva.dll`) to the EFI System Partition,
//!      removing the stale attempt file (`\EFI\BOOT\jonas.cnt`) if present
//!      (never modifying `\EFI\Microsoft\Boot\bootmgfw.efi`, and never writing
//!      the standalone child image to `\EFI\BOOT\jonas.efi`).
//!   5. Reboot.
//! - Any failing step immediately stops every subsequent step and returns a
//!   structured [`SetupStepFailure`] carrying the failing step identity,
//!   command, exit code, reason, captured output lines, and skipped steps.

use crate::bcd::{ExecMode, pick_unused_drive_letter};
use crate::detect::detect_token_info;
use crate::embedded::{
    ChildImageMode, EmbeddedArtifacts, EmbeddedFile, ExtractedToolDir, sha256, sha256_hex,
};
use crate::fv::{
    self, DepexMode, FvInsertAction, derive_driver_guid, extract_fv, find_target_dxe_fv_for_guid,
    insert_driver_in_fv, parse_guid, required_insert_alloc_bytes, splice_fv_into_image,
};
use crate::process::command_no_window;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc;
use std::thread;

/// Historical default target uncompressed DXE Firmware Volume offset in full
/// 32 MiB B660 F35 SPI ROM (`FV #8`). Self-contained mode auto-locates the
/// DXE FV in-process when `fv_offset` is `None`.
pub const DEFAULT_FV_OFFSET: u64 = 0x01d8_0070;

/// ESP-relative path loaded by `JonasDxe` (`\EFI\BOOT\jonas.efi`).
pub const JONAS_CHILD_REL_PATH: &str = r"\EFI\BOOT\jonas.efi";

/// ESP-relative stale boot-attempt counter file removed before reboot (`\EFI\BOOT\jonas.cnt`).
pub const JONAS_ATTEMPT_REL_PATH: &str = r"\EFI\BOOT\jonas.cnt";

/// ESP-relative HVA attachment path read by `uefi-boot` (`ib-payload` / `bs-startimage-hook`).
pub const IB_HVA_REL_PATH: &str = r"\ib-hva.dll";

/// ESP-relative HVA attachment path read by `uefi-boot` (`standalone-boot`).
pub const STANDALONE_HVA_REL_PATH: &str = r"\EFI\hyper-reV\hyperv-attachment.dll";

/// Display form of the final reboot command executed by Step 5.
pub const SETUP_REBOOT_COMMAND_DISPLAY: &str =
    r#"shutdown /r /t 5 /c "palepale-v Setup All complete""#;

/// Ordered identifiers for the five `Setup All` steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SetupStepId {
    VerifyArtifacts,
    FirmwareInsert,
    FlashAndVerify,
    StageEsp,
    Reboot,
}

/// Canonical execution order for all five `Setup All` steps.
pub const ALL_SETUP_STEPS: [SetupStepId; 5] = [
    SetupStepId::VerifyArtifacts,
    SetupStepId::FirmwareInsert,
    SetupStepId::FlashAndVerify,
    SetupStepId::StageEsp,
    SetupStepId::Reboot,
];

impl SetupStepId {
    /// 1-based step index (`1..=5`).
    pub const fn index(self) -> usize {
        match self {
            Self::VerifyArtifacts => 1,
            Self::FirmwareInsert => 2,
            Self::FlashAndVerify => 3,
            Self::StageEsp => 4,
            Self::Reboot => 5,
        }
    }

    /// Total number of steps (`5`).
    pub const fn total() -> usize {
        ALL_SETUP_STEPS.len()
    }

    /// Concise human-readable step title.
    pub const fn title(self) -> &'static str {
        match self {
            Self::VerifyArtifacts => "Verify embedded artifacts and checksums",
            Self::FirmwareInsert => {
                "Patch firmware volume in-process (extract, insert, checksum, splice, validate, compare)"
            }
            Self::FlashAndVerify => "Write BIOS region with embedded FPTW64 and verify readback",
            Self::StageEsp => {
                "Stage child image and attachment to ESP (clean stale attempt file)"
            }
            Self::Reboot => "Reboot system",
        }
    }

    /// Short busy-pill label shown in the GUI status bar while this step runs.
    pub const fn busy_label(self) -> &'static str {
        match self {
            Self::VerifyArtifacts => "Setup All [1/5] Verifying artifacts…",
            Self::FirmwareInsert => "Setup All [2/5] Patching FV in-process…",
            Self::FlashAndVerify => "Setup All [3/5] Writing & verifying SPI…",
            Self::StageEsp => "Setup All [4/5] Staging ESP payloads…",
            Self::Reboot => "Setup All [5/5] Scheduling reboot…",
        }
    }

    /// Canonical console header format: `"[N/5] <title>"`.
    pub fn display_label(self) -> String {
        format!("[{}/{}] {}", self.index(), Self::total(), self.title())
    }

    /// Remaining steps strictly after `self` (used when reporting skipped steps on failure).
    pub fn remaining_after(self) -> &'static [SetupStepId] {
        &ALL_SETUP_STEPS[self.index()..]
    }
}

/// Returns the canonical numbered step list shown in the console and confirmation modal.
pub fn setup_step_labels() -> Vec<String> {
    ALL_SETUP_STEPS
        .iter()
        .map(|s| s.display_label())
        .collect()
}

/// Parsed BIOS region (`FLREG1`) byte range from an Intel Flash Descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BiosRegionRange {
    pub base: u64,
    pub limit: u64,
    pub length: u64,
}

/// Result of verifying a single artifact in Step 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupArtifactDigest {
    pub role: String,
    pub source: String,
    pub size: u64,
    pub sha256: String,
    pub expected_sha256: Option<String>,
    pub ok: bool,
    pub detail: String,
}

/// Detailed byte-comparison mismatch returned when SPI readback differs from
/// the written BIOS region image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteCompareMismatch {
    pub expected_len: usize,
    pub actual_len: usize,
    pub first_diff_offset: usize,
    pub expected_byte: Option<u8>,
    pub actual_byte: Option<u8>,
    pub total_diff_bytes: usize,
    pub expected_sha256: String,
    pub actual_sha256: String,
}

impl std::fmt::Display for ByteCompareMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.expected_len != self.actual_len {
            write!(
                f,
                "BIOS region readback length mismatch: expected {} bytes (sha256={}), got {} bytes (sha256={}); first divergence at 0x{:08x}",
                self.expected_len,
                self.expected_sha256,
                self.actual_len,
                self.actual_sha256,
                self.first_diff_offset
            )
        } else {
            write!(
                f,
                "BIOS region readback mismatch: {} byte(s) differ; first diff at 0x{:08x} (expected 0x{:02x}, readback 0x{:02x}); expected sha256={} != readback sha256={}",
                self.total_diff_bytes,
                self.first_diff_offset,
                self.expected_byte.unwrap_or(0),
                self.actual_byte.unwrap_or(0),
                self.expected_sha256,
                self.actual_sha256
            )
        }
    }
}

/// Structured failure report emitted when any `Setup All` step fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupStepFailure {
    pub step: SetupStepId,
    pub step_index: usize,
    pub step_total: usize,
    pub step_name: String,
    pub command: Option<String>,
    pub exit_code: Option<i32>,
    pub reason: String,
    pub output_lines: Vec<String>,
    pub skipped_steps: Vec<String>,
}

impl SetupStepFailure {
    fn new(
        step: SetupStepId,
        command: Option<String>,
        exit_code: Option<i32>,
        reason: impl Into<String>,
        output_lines: Vec<String>,
    ) -> Self {
        let skipped_steps = step
            .remaining_after()
            .iter()
            .map(|s| s.display_label())
            .collect();
        Self {
            step,
            step_index: step.index(),
            step_total: SetupStepId::total(),
            step_name: step.title().to_string(),
            command,
            exit_code,
            reason: reason.into(),
            output_lines,
            skipped_steps,
        }
    }

    /// Formats a deterministic, human-readable diagnostic report for console
    /// or log output covering the failing step, command, exit code, reason,
    /// captured output lines, and all skipped downstream steps.
    pub fn format_report(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "[FAIL] Step [{}/{}] {} failed: {}",
            self.step_index, self.step_total, self.step_name, self.reason
        ));
        if let Some(cmd) = &self.command {
            lines.push(format!("  command: {cmd}"));
        }
        if let Some(code) = self.exit_code {
            lines.push(format!("  exit code: {code}"));
        }
        if !self.output_lines.is_empty() {
            lines.push(format!(
                "  captured output ({} line(s)):",
                self.output_lines.len()
            ));
            for out in &self.output_lines {
                lines.push(format!("    {out}"));
            }
        }
        if !self.skipped_steps.is_empty() {
            lines.push(format!(
                "[STOP] Halted Setup All; skipped remaining steps: {}",
                self.skipped_steps.join(", ")
            ));
        } else {
            lines.push("[STOP] Halted Setup All at final step.".to_string());
        }
        lines.join("\n")
    }
}

/// Real-time streaming event emitted during [`run_setup_all`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupEvent {
    /// Emitted once at the start with the ordered 5-step checklist.
    PlanAnnounced {
        mode: ExecMode,
        arch_feature: String,
        steps: Vec<String>,
    },
    /// Emitted as each step begins.
    StepStarted { step: SetupStepId },
    /// Emitted immediately before launching a subprocess or in-process stage.
    CommandStarted { step: SetupStepId, command: String },
    /// Single line streamed from a subprocess's stdout.
    Stdout { step: SetupStepId, line: String },
    /// Single line streamed from a subprocess's stderr.
    Stderr { step: SetupStepId, line: String },
    /// Structured informational line emitted by the runner itself.
    Info { step: SetupStepId, message: String },
    /// Emitted when a step completes cleanly.
    StepSucceeded { step: SetupStepId, summary: String },
    /// Emitted when a step fails; no subsequent step runs after this event.
    StepFailed(SetupStepFailure),
    /// Emitted when all 5 steps succeed (both DryRun and Execute).
    Finished {
        mode: ExecMode,
        completed_steps: usize,
        total_steps: usize,
        summary: String,
    },
}

/// Complete self-contained configuration for the `Setup All` deployment pipeline.
///
/// Defaults constructed by [`SetupAllConfig::self_contained`] require zero
/// external scripts, zero repo checkouts, and zero separately supplied files:
/// every payload comes from [`EmbeddedArtifacts`], firmware volume work runs
/// in-process via [`crate::fv`], and the vendor region-write tool (`FPTW64.exe`
/// + any companion DLLs) is extracted to a temporary directory at runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupAllConfig {
    /// Target architecture feature (`"intel"` or `"amd"`).
    pub arch_feature: String,
    /// Dedicated working directory for intermediate FV / BIOS region / backup / readback files.
    pub work_dir: PathBuf,
    /// Optional parent directory for extracting the embedded vendor tool at runtime
    /// (`None` uses `std::env::temp_dir()`).
    pub tool_temp_dir: Option<PathBuf>,
    /// Optional override path to a vendor tool executable (used by mock unit tests;
    /// `None` extracts embedded `FPTW64.exe` + companion DLLs at runtime).
    pub fpt_exe_override: Option<PathBuf>,
    /// Optional untouched baseline SPI ROM or BIOS-region dump file (never modified
    /// in place). When `None`, Step 2 dumps the live BIOS region with the embedded
    /// vendor tool (`-D <bios_region_orig.bin> -BIOS`) and keeps an untouched backup.
    pub base_rom: Option<PathBuf>,
    /// Optional peer/backup SPI dumps cross-checked against `base_rom` SHA-256 in Step 1.
    pub backup_rom_compare: Vec<PathBuf>,
    /// Optional explicit target uncompressed DXE FV offset inside `base_rom` / BIOS region.
    /// When `None`, the in-process FV scanner locates the unique uncompressed DXE FV.
    pub fv_offset: Option<u64>,
    /// Optional explicit FFS Name GUID for the inserted driver (`None` derives a
    /// deterministic RFC 4122 v5 GUID from the driver's SHA-256).
    pub driver_guid: Option<String>,
    /// DEPEX section mode prepended before `EFI_SECTION_PE32` (`DepexMode::Sfs` by default).
    pub depex_mode: DepexMode,
    /// Selected embedded UEFI child image mode (`ChildImageMode::IbPayload` by default).
    ///
    /// [`ChildImageMode::Standalone`] is available strictly as a deliberate opt-in
    /// (see [`SetupAllConfig::with_standalone_child_opt_in`]); the pipeline refuses
    /// to write a standalone-mode child image to `\EFI\BOOT\jonas.efi`.
    pub child_mode: ChildImageMode,
    /// Optional file override for the DXE driver (`None` uses embedded `jonas_dxe_rust.efi`).
    pub driver_efi_override: Option<PathBuf>,
    /// Optional file override for the child UEFI image (`None` selects the embedded child
    /// matching `child_mode`, which defaults to `uefi-boot-ib-payload.efi`).
    pub child_efi_override: Option<PathBuf>,
    /// Optional file override for the Hyper-V attachment DLL (`None` uses embedded intel/amd HVA).
    pub attachment_dll_override: Option<PathBuf>,
    /// ESP-relative destination for the child image (default `\EFI\BOOT\jonas.efi`).
    pub esp_child_rel_path: String,
    /// Explicit ESP-relative destination for the attachment DLL, or `None` to
    /// auto-detect from the child image (`\ib-hva.dll` for default `ib-payload`,
    /// or `\EFI\hyper-reV\hyperv-attachment.dll` for deliberate `standalone` opt-in).
    pub esp_attachment_rel_path: Option<String>,
    /// ESP-relative stale attempt file removed if present (default `\EFI\BOOT\jonas.cnt`).
    pub esp_attempt_rel_path: String,
    /// Optional local directory substituted for mounting the live ESP (used by tests).
    pub esp_root_override: Option<PathBuf>,
    /// Optional `(role_or_filename, expected_sha256_hex)` pairs enforced in Step 1.
    pub expected_sha256: Vec<(String, String)>,
    /// Reboot executable invoked in Step 5 (default `"shutdown"`).
    pub reboot_program: String,
    /// Arguments passed to `reboot_program` in Step 5.
    pub reboot_args: Vec<String>,
    /// Enforce Administrator elevation before live SPI / ESP / reboot operations in Execute mode (default `true`).
    pub require_elevation: bool,
}

impl SetupAllConfig {
    /// Constructs a completely self-contained configuration requiring zero
    /// external scripts, zero repo checkouts, and zero separately supplied files.
    pub fn self_contained(arch_feature: &str) -> Self {
        let arch = if arch_feature.eq_ignore_ascii_case("amd") {
            "amd".to_string()
        } else {
            "intel".to_string()
        };

        Self {
            arch_feature: arch,
            work_dir: env::temp_dir().join("hyper-v-rs-setup-all"),
            tool_temp_dir: None,
            fpt_exe_override: None,
            base_rom: None,
            backup_rom_compare: Vec::new(),
            fv_offset: None,
            driver_guid: None,
            depex_mode: DepexMode::Sfs,
            child_mode: ChildImageMode::IbPayload,
            driver_efi_override: None,
            child_efi_override: None,
            attachment_dll_override: None,
            esp_child_rel_path: JONAS_CHILD_REL_PATH.to_string(),
            esp_attachment_rel_path: None,
            esp_attempt_rel_path: JONAS_ATTEMPT_REL_PATH.to_string(),
            esp_root_override: None,
            expected_sha256: Vec::new(),
            reboot_program: "shutdown".to_string(),
            reboot_args: vec![
                "/r".to_string(),
                "/t".to_string(),
                "5".to_string(),
                "/c".to_string(),
                "palepale-v Setup All complete".to_string(),
            ],
            require_elevation: true,
        }
    }

    /// Deliberate opt-in to select the standalone-boot UEFI child variant
    /// (`uefi-boot-standalone.efi`, paired with `\EFI\hyper-reV\hyperv-attachment.dll`)
    /// instead of the default hook-mode `ib-payload` variant.
    ///
    /// Because a standalone-mode child image must NEVER be written to
    /// `\EFI\BOOT\jonas.efi`, this opt-in automatically retargets
    /// `esp_child_rel_path` away from `\EFI\BOOT\jonas.efi` to
    /// [`crate::bcd::LOADER_REL_PATH`] (`\EFI\hyper-reV\uefi-boot-standalone.efi`).
    pub fn with_standalone_child_opt_in(mut self) -> Self {
        self.child_mode = ChildImageMode::Standalone;
        if is_jonas_child_rel_path(&self.esp_child_rel_path) {
            self.esp_child_rel_path = crate::bcd::LOADER_REL_PATH.to_string();
        }
        self
    }

    /// Returns the embedded UEFI child artifact selected by `self.child_mode`
    /// (`uefi-boot-ib-payload.efi` by default).
    pub fn selected_embedded_child<'a>(
        &self,
        embedded: &'a EmbeddedArtifacts,
    ) -> &'a EmbeddedFile {
        embedded.child_for_mode(self.child_mode)
    }

    /// Resolves the ESP-relative attachment path by explicit override, by
    /// inspecting the selected child UEFI image for its embedded UTF-16LE HVA
    /// path, or from `self.child_mode` (`\ib-hva.dll` by default).
    pub fn resolved_esp_attachment_rel_path(
        &self,
        embedded: Option<&EmbeddedArtifacts>,
    ) -> String {
        if let Some(explicit) = &self.esp_attachment_rel_path
            && !explicit.trim().is_empty()
        {
            return explicit.clone();
        }
        if let Some(path) = &self.child_efi_override
            && let Ok(bytes) = fs::read(path)
        {
            if let Some(mode) = detect_child_image_mode(&bytes) {
                return mode.expected_hva_rel_path().to_string();
            }
            return self.child_mode.expected_hva_rel_path().to_string();
        }
        if let Some(emb) = embedded {
            let child = self.selected_embedded_child(emb);
            if let Some(mode) = detect_child_image_mode(child.bytes) {
                return mode.expected_hva_rel_path().to_string();
            }
            if let Some(mode) = child.child_mode {
                return mode.expected_hva_rel_path().to_string();
            }
        }
        self.child_mode.expected_hva_rel_path().to_string()
    }

    fn work_paths(&self) -> SetupWorkPaths {
        SetupWorkPaths {
            bios_orig: self.work_dir.join("bios_region_orig.bin"),
            bios_backup: self.work_dir.join("bios_region_orig.backup.bin"),
            extracted_fv: self.work_dir.join("dxefv.fv"),
            extracted_fv_backup: self.work_dir.join("dxefv_patched.fv.orig.bin"),
            patched_fv: self.work_dir.join("dxefv_patched.fv"),
            spliced_rom: self.work_dir.join("patched_final.rom"),
            spliced_fv_check: self.work_dir.join("dxefv_spliced.fv"),
            bios_patched: self.work_dir.join("bios_region_patched.bin"),
            bios_readback: self.work_dir.join("bios_region_readback.bin"),
        }
    }

    fn reboot_command_display(&self) -> String {
        format_command_display(&self.reboot_program, &self.reboot_args)
    }
}

struct SetupWorkPaths {
    bios_orig: PathBuf,
    bios_backup: PathBuf,
    extracted_fv: PathBuf,
    extracted_fv_backup: PathBuf,
    patched_fv: PathBuf,
    spliced_rom: PathBuf,
    spliced_fv_check: PathBuf,
    bios_patched: PathBuf,
    bios_readback: PathBuf,
}

/// Read-only [`ExecMode::DryRun`] plan produced before confirming `Setup All`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupAllPlan {
    pub mode: ExecMode,
    pub arch_feature: String,
    pub child_mode: ChildImageMode,
    pub child_source: String,
    pub steps: Vec<String>,
    pub commands: Vec<String>,
    pub notes: Vec<String>,
    pub esp_letter: String,
    pub esp_child_rel_path: String,
    pub esp_attachment_rel_path: String,
    pub bootmgfw_untouched: bool,
}

/// Final outcome returned by [`run_setup_all`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupAllOutcome {
    pub mode: ExecMode,
    pub completed_steps: Vec<SetupStepId>,
    pub verified_artifacts: Vec<SetupArtifactDigest>,
    pub commands: Vec<String>,
    pub failure: Option<SetupStepFailure>,
    pub summary: String,
}

impl SetupAllOutcome {
    /// Returns `true` when every step completed with no failure.
    pub fn is_ok(&self) -> bool {
        self.failure.is_none()
    }
}

/// Returns `true` when `rel` targets the DXE-loaded `\EFI\BOOT\jonas.efi` slot
/// (case-insensitive, normalizing `/` and `\`).
pub fn is_jonas_child_rel_path(rel: &str) -> bool {
    let norm: String = rel
        .trim()
        .trim_start_matches(['\\', '/'])
        .replace('/', "\\")
        .to_ascii_lowercase();
    norm == r"efi\boot\jonas.efi"
}

/// Inspects `child_bytes` for the embedded UTF-16LE HVA path compiled into
/// `uefi-boot` and returns the detected [`ChildImageMode`], if recognized.
pub fn detect_child_image_mode(child_bytes: &[u8]) -> Option<ChildImageMode> {
    let ib_needle = encode_utf16le(IB_HVA_REL_PATH);
    if contains_subslice(child_bytes, &ib_needle) {
        return Some(ChildImageMode::IbPayload);
    }
    let standalone_needle = encode_utf16le(STANDALONE_HVA_REL_PATH);
    if contains_subslice(child_bytes, &standalone_needle) {
        return Some(ChildImageMode::Standalone);
    }
    None
}

/// Inspects `child_bytes` for the embedded UTF-16LE HVA path compiled into `uefi-boot`.
/// Defaults to [`IB_HVA_REL_PATH`] (`\ib-hva.dll`) when no marker is present.
pub fn detect_child_hva_rel_path(child_bytes: &[u8]) -> &'static str {
    detect_child_image_mode(child_bytes)
        .unwrap_or(ChildImageMode::IbPayload)
        .expected_hva_rel_path()
}

fn encode_utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Parses an Intel Flash Descriptor from `rom` and returns the validated BIOS
/// region (`FLREG1`) byte range `[base..=limit]`.
pub fn parse_ifd_bios_region(rom: &[u8]) -> Result<BiosRegionRange, String> {
    const IFD_SIG: [u8; 4] = [0x5A, 0xA5, 0xF0, 0x0F];
    if rom.len() < 0x100 {
        return Err(format!(
            "ROM image too small ({} bytes) to contain an Intel Flash Descriptor",
            rom.len()
        ));
    }

    let sig_offset = if rom[0x10..0x14] == IFD_SIG {
        0x10usize
    } else if rom[0x00..0x04] == IFD_SIG {
        0x00usize
    } else {
        return Err(
            "Intel Flash Descriptor signature (5A A5 F0 0F) not found at 0x10 or 0x00".to_string(),
        );
    };

    let flmap0_off = sig_offset + 4;
    let flmap0 = read_u32_le(rom, flmap0_off)?;
    let frba = (((flmap0 >> 16) & 0xFF) as usize) << 4;
    let flreg1_off = frba
        .checked_add(4)
        .ok_or_else(|| "IFD FRBA overflow computing FLREG1 offset".to_string())?;
    let flreg1 = read_u32_le(rom, flreg1_off)?;

    let base = u64::from(flreg1 & 0x7FFF) << 12;
    let limit = (u64::from((flreg1 >> 16) & 0x7FFF) << 12) | 0x0FFF;
    if base > limit {
        return Err(format!(
            "IFD FLREG1 (0x{flreg1:08x}) marks BIOS region as unused (base 0x{base:08x} > limit 0x{limit:08x})"
        ));
    }
    let length = (limit - base)
        .checked_add(1)
        .ok_or_else(|| "IFD FLREG1 length overflow".to_string())?;
    let end = base
        .checked_add(length)
        .ok_or_else(|| "IFD FLREG1 end overflow".to_string())?;
    if end > rom.len() as u64 {
        return Err(format!(
            "IFD FLREG1 BIOS region 0x{base:08x}..0x{limit:08x} exceeds ROM length ({} bytes)",
            rom.len()
        ));
    }

    Ok(BiosRegionRange {
        base,
        limit,
        length,
    })
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| format!("offset overflow at 0x{off:x}"))?;
    let slice = buf
        .get(off..end)
        .ok_or_else(|| format!("truncated buffer reading u32 at 0x{off:x}"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, String> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| format!("offset overflow at 0x{off:x}"))?;
    let slice = buf
        .get(off..end)
        .ok_or_else(|| format!("truncated buffer reading u16 at 0x{off:x}"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

/// Validates basic PE32+ (`X64`) headers and returns `(machine, subsystem)`.
fn inspect_pe32plus_header(bytes: &[u8], label: &str) -> Result<(u16, u16), String> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return Err(format!("{label}: missing MZ DOS header"));
    }
    let lfanew = read_u32_le(bytes, 0x3C)? as usize;
    let sig_end = lfanew
        .checked_add(4)
        .ok_or_else(|| format!("{label}: invalid e_lfanew"))?;
    if bytes.get(lfanew..sig_end) != Some(b"PE\0\0") {
        return Err(format!("{label}: missing PE\\0\\0 signature at 0x{lfanew:x}"));
    }
    let machine = read_u16_le(bytes, lfanew + 4)?;
    let opt_magic = read_u16_le(bytes, lfanew + 24)?;
    if machine != 0x8664 || opt_magic != 0x020B {
        return Err(format!(
            "{label}: expected X64 PE32+ (machine=0x8664, magic=0x020b), got machine=0x{machine:04x}, magic=0x{opt_magic:04x}"
        ));
    }
    let subsystem = read_u16_le(bytes, lfanew + 24 + 68)?;
    Ok((machine, subsystem))
}

/// Compares two byte slices completely and returns [`ByteCompareMismatch`] on
/// the slightest length or content difference.
pub fn compare_buffers_exact(expected: &[u8], actual: &[u8]) -> Result<(), ByteCompareMismatch> {
    if expected == actual {
        return Ok(());
    }
    let common = expected.len().min(actual.len());
    let mut first_diff = None;
    let mut total_diff = 0usize;
    for i in 0..common {
        if expected[i] != actual[i] {
            if first_diff.is_none() {
                first_diff = Some(i);
            }
            total_diff += 1;
        }
    }
    let len_delta = expected.len().abs_diff(actual.len());
    total_diff += len_delta;
    let first_diff_offset = first_diff.unwrap_or(common);

    Err(ByteCompareMismatch {
        expected_len: expected.len(),
        actual_len: actual.len(),
        first_diff_offset,
        expected_byte: expected.get(first_diff_offset).copied(),
        actual_byte: actual.get(first_diff_offset).copied(),
        total_diff_bytes: total_diff,
        expected_sha256: sha256_hex(&sha256(expected)),
        actual_sha256: sha256_hex(&sha256(actual)),
    })
}

/// Parses a `<file>.sha256` sidecar text (bare 64-char hex or `sha256sum` line).
pub fn parse_sha256_sidecar(text: &str) -> Option<String> {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let token = line.split_whitespace().next()?;
        let normalized = token.trim().to_ascii_lowercase();
        if normalized.len() == 64 && normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(normalized);
        }
    }
    None
}

fn sidecar_sha256_for(path: &Path) -> Result<Option<(PathBuf, String)>, String> {
    let mut os = path.as_os_str().to_os_string();
    os.push(".sha256");
    let sidecar = PathBuf::from(os);
    if !sidecar.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(&sidecar)
        .map_err(|e| format!("failed to read checksum sidecar {}: {e}", sidecar.display()))?;
    let parsed = parse_sha256_sidecar(&text).ok_or_else(|| {
        format!(
            "checksum sidecar {} does not contain a valid 64-character hex SHA-256 digest",
            sidecar.display()
        )
    })?;
    Ok(Some((sidecar, parsed)))
}

fn expected_sha256_for(
    config: &SetupAllConfig,
    role: &str,
    file_name: &str,
    file_path: Option<&Path>,
) -> Result<Option<(String, String)>, String> {
    for (key, hex) in &config.expected_sha256 {
        if key.eq_ignore_ascii_case(role)
            || (!file_name.is_empty() && key.eq_ignore_ascii_case(file_name))
        {
            let norm = hex.trim().to_ascii_lowercase();
            if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "invalid expected SHA-256 configured for '{key}': '{hex}'"
                ));
            }
            return Ok(Some(("config".to_string(), norm)));
        }
    }
    if let Some(path) = file_path
        && let Some((sidecar, digest)) = sidecar_sha256_for(path)?
    {
        return Ok(Some((
            format!("sidecar {}", sidecar.display()),
            digest,
        )));
    }
    Ok(None)
}

fn describe_source(override_path: Option<&Path>, embedded_file: Option<&EmbeddedFile>) -> String {
    if let Some(p) = override_path {
        p.display().to_string()
    } else if let Some(f) = embedded_file {
        format!("embedded:{}", f.name)
    } else {
        "(missing)".to_string()
    }
}

/// Computes the strictly read-only [`ExecMode::DryRun`] plan for `Setup All`.
///
/// Never creates directories, extracts tools, modifies files, runs FPTW64,
/// mounts the ESP, or reboots.
pub fn plan_setup_all(
    config: &SetupAllConfig,
    embedded: Option<&EmbeddedArtifacts>,
) -> Result<SetupAllPlan, String> {
    let wp = config.work_paths();
    let esp_letter = match &config.esp_root_override {
        Some(dir) => dir.display().to_string(),
        None => pick_unused_drive_letter(),
    };
    let esp_attachment_rel = config.resolved_esp_attachment_rel_path(embedded);

    let selected_emb_child = embedded.map(|e| config.selected_embedded_child(e));

    // Enforce the critical safety invariant: the standalone child image must NEVER
    // be written to `\EFI\BOOT\jonas.efi` (JonasDxe requires hook-mode `ib-payload`).
    if is_jonas_child_rel_path(&config.esp_child_rel_path) {
        if config.child_efi_override.is_none() && config.child_mode != ChildImageMode::IbPayload {
            return Err(format!(
                "refusing to stage '{}' child image to {}; {} requires hook-mode 'ib-payload' (uefi-boot-ib-payload.efi + {})",
                config.child_mode.as_str(),
                config.esp_child_rel_path,
                JONAS_CHILD_REL_PATH,
                IB_HVA_REL_PATH,
            ));
        }
        if let Some(override_path) = &config.child_efi_override
            && let Ok(bytes) = fs::read(override_path)
            && detect_child_image_mode(&bytes) == Some(ChildImageMode::Standalone)
        {
            return Err(format!(
                "refusing to stage standalone-mode child override ({}) to {}; {} requires hook-mode 'ib-payload'",
                override_path.display(),
                config.esp_child_rel_path,
                JONAS_CHILD_REL_PATH,
            ));
        }
        if config.child_efi_override.is_none()
            && let Some(child) = selected_emb_child
        {
            if child.child_mode != Some(ChildImageMode::IbPayload) {
                return Err(format!(
                    "refusing to stage embedded child '{}' (mode={:?}) to {}; expected child_mode=ib-payload",
                    child.name,
                    child.child_mode.map(ChildImageMode::as_str),
                    config.esp_child_rel_path,
                ));
            }
            if detect_child_image_mode(child.bytes) == Some(ChildImageMode::Standalone) {
                return Err(format!(
                    "embedded child '{}' carries standalone-mode marker and must not be staged to {}",
                    child.name, config.esp_child_rel_path,
                ));
            }
        }
    }

    let emb_hva = embedded.and_then(|e| e.hva_for_feature(&config.arch_feature).ok());
    let driver_label = describe_source(
        config.driver_efi_override.as_deref(),
        embedded.map(|e| &e.jonas_dxe_efi),
    );
    let child_label = describe_source(
        config.child_efi_override.as_deref(),
        selected_emb_child,
    );
    let att_label = describe_source(config.attachment_dll_override.as_deref(), emb_hva);
    let fpt_label = describe_source(
        config.fpt_exe_override.as_deref(),
        embedded.map(|e| &e.fpt_exe),
    );
    let fpt_exec_display = match &config.fpt_exe_override {
        Some(p) => p.display().to_string(),
        None => "<temp-dir>\\FPTW64.exe".to_string(),
    };
    let fv_target_desc = match config.fv_offset {
        Some(off) => format!("0x{off:08x}"),
        None => "auto-locate DXE FV".to_string(),
    };

    let fpt_dump_cmd = format_command_display(
        &fpt_exec_display,
        &[
            "-D".to_string(),
            wp.bios_orig.display().to_string(),
            "-BIOS".to_string(),
        ],
    );
    let fpt_write_cmd = format_command_display(
        &fpt_exec_display,
        &[
            "-F".to_string(),
            wp.bios_patched.display().to_string(),
            "-BIOS".to_string(),
        ],
    );
    let fpt_read_cmd = format_command_display(
        &fpt_exec_display,
        &[
            "-D".to_string(),
            wp.bios_readback.display().to_string(),
            "-BIOS".to_string(),
        ],
    );

    let child_dest = format!("{esp_letter}{}", config.esp_child_rel_path);
    let att_dest = format!("{esp_letter}{esp_attachment_rel}");
    let cnt_dest = format!("{esp_letter}{}", config.esp_attempt_rel_path);

    let mut commands = Vec::new();
    commands.push(format!(
        "[1/5] verify artifacts + SHA-256 + PE32+ headers: driver={driver_label}, child={child_label}, attachment={att_label}, fpt={fpt_label}"
    ));
    if let Some(base_rom) = &config.base_rom {
        commands.push(format!(
            "[2/5] [in-process] read baseline firmware image {} (untouched)",
            base_rom.display()
        ));
    } else {
        commands.push(format!(
            "[2/5] extract {fpt_label} to temp dir && {fpt_dump_cmd} (save untouched backup {})",
            wp.bios_backup.display()
        ));
    }
    commands.push(format!(
        "[2/5] [in-process] extract target DXE FV ({fv_target_desc}) -> insert {driver_label} (depex={}) -> recompute FFS/FV checksums -> validate -> diff/compare -> splice back -> {}",
        config.depex_mode.as_str(),
        wp.bios_patched.display()
    ));
    if config.fpt_exe_override.is_none() {
        commands.push(format!(
            "[3/5] extract {fpt_label} (+ companion DLLs) to verified temporary directory"
        ));
    }
    commands.push(format!("[3/5] {fpt_write_cmd}"));
    commands.push(format!("[3/5] {fpt_read_cmd}"));
    commands.push(format!(
        "[3/5] compare byte-for-byte {} == {} (stop on any difference)",
        wp.bios_patched.display(),
        wp.bios_readback.display()
    ));

    if config.esp_root_override.is_none() {
        commands.push(format!("[4/5] mountvol {esp_letter} /S"));
    }
    commands.push(format!(r#"[4/5] if exist "{cnt_dest}" del /F "{cnt_dest}""#));
    commands.push(format!(
        r#"[4/5] write "{child_label}" -> "{child_dest}" (verify SHA-256)"#
    ));
    commands.push(format!(
        r#"[4/5] write "{att_label}" -> "{att_dest}" (verify SHA-256)"#
    ));
    if config.esp_root_override.is_none() {
        commands.push(format!("[4/5] mountvol {esp_letter} /D"));
    }
    commands.push(format!("[5/5] {}", config.reboot_command_display()));

    let mut notes = Vec::new();
    notes.push(format!(
        "In-process pure-Rust FV pipeline (zero external scripts) | Target FV: {fv_target_desc} | DEPEX: {} | Work dir: {}",
        config.depex_mode.as_str(),
        config.work_dir.display()
    ));
    notes.push(format!(
        "Child image mode: {} ({}) | ESP destinations: child -> {} | attachment -> {} | stale attempt cleanup -> {} | bootmgfw.efi UNTOUCHED",
        config.child_mode.as_str(),
        child_label,
        config.esp_child_rel_path,
        esp_attachment_rel,
        config.esp_attempt_rel_path
    ));
    if config.child_mode == ChildImageMode::Standalone {
        notes.push(
            "OPT-IN ONLY: standalone child mode explicitly selected (never written to \\EFI\\BOOT\\jonas.efi)."
                .to_string(),
        );
    }

    if let Some(emb) = embedded {
        let emb_child = config.selected_embedded_child(emb);
        match emb.verify_all() {
            Ok(reports) => notes.push(format!(
                "Self-contained embedded bundle verified ({} artifact(s): driver={}, fpt={}, child={} [mode={}], hva={}).",
                reports.len(),
                emb.jonas_dxe_efi.name,
                emb.fpt_exe.name,
                emb_child.name,
                emb_child
                    .child_mode
                    .map_or("untagged", ChildImageMode::as_str),
                emb_hva.map_or("?", |f| f.name),
            )),
            Err(err) => notes.push(format!("Embedded companion bundle warning: {err}")),
        }
    }

    let mut missing = Vec::new();
    if config.driver_efi_override.as_ref().is_some_and(|p| !p.is_file()) {
        missing.push(format!(
            "driver_efi ({})",
            config.driver_efi_override.as_ref().unwrap().display()
        ));
    } else if config.driver_efi_override.is_none() && embedded.is_none() {
        missing.push("driver_efi (no embedded bundle and no override)".to_string());
    }
    if config.child_efi_override.as_ref().is_some_and(|p| !p.is_file()) {
        missing.push(format!(
            "child_efi ({})",
            config.child_efi_override.as_ref().unwrap().display()
        ));
    } else if config.child_efi_override.is_none() && embedded.is_none() {
        missing.push("child_efi (no embedded bundle and no override)".to_string());
    }
    if config
        .attachment_dll_override
        .as_ref()
        .is_some_and(|p| !p.is_file())
    {
        missing.push(format!(
            "attachment_dll ({})",
            config.attachment_dll_override.as_ref().unwrap().display()
        ));
    } else if config.attachment_dll_override.is_none() && emb_hva.is_none() {
        missing.push("attachment_dll (no embedded bundle and no override)".to_string());
    }
    if config.fpt_exe_override.as_ref().is_some_and(|p| !p.is_file()) {
        missing.push(format!(
            "fpt_exe ({})",
            config.fpt_exe_override.as_ref().unwrap().display()
        ));
    } else if config.fpt_exe_override.is_none() && embedded.is_none() {
        missing.push("fpt_exe (no embedded bundle and no override)".to_string());
    }
    if let Some(base_rom) = &config.base_rom {
        if !base_rom.is_file() {
            missing.push(format!("base_rom ({})", base_rom.display()));
        } else if let Ok(rom_hdr) = read_prefix(base_rom, 4096)
            && let Ok(bios) = parse_ifd_bios_region(&rom_hdr)
        {
            notes.push(format!(
                "Baseline ROM IFD FLREG1 BIOS region: 0x{:08x}..0x{:08x} ({} B); vendor write is scoped to -BIOS only.",
                bios.base, bios.limit, bios.length
            ));
        }
    } else {
        notes.push(
            "Baseline firmware: live BIOS region will be dumped via embedded FPTW64 (-BIOS) and backed up before patching."
                .to_string(),
        );
    }

    if !missing.is_empty() {
        notes.push(format!(
            "Missing prerequisite(s) — Step [1/5] will fail fast: {}",
            missing.join(", ")
        ));
    }

    Ok(SetupAllPlan {
        mode: ExecMode::DryRun,
        arch_feature: config.arch_feature.clone(),
        child_mode: config.child_mode,
        child_source: child_label,
        steps: setup_step_labels(),
        commands,
        notes,
        esp_letter,
        esp_child_rel_path: config.esp_child_rel_path.clone(),
        esp_attachment_rel_path: esp_attachment_rel,
        bootmgfw_untouched: true,
    })
}

fn read_prefix(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut f = fs::File::open(path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let meta_len = f.metadata().map(|m| m.len() as usize).unwrap_or(max_bytes);
    let mut buf = vec![0u8; meta_len.min(max_bytes)];
    let n = f
        .read(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    buf.truncate(n);
    Ok(buf)
}

/// Runs the five-step self-contained `Setup All` deployment pipeline, streaming
/// every step's status and output through `on_event`.
///
/// - When `mode == ExecMode::DryRun` (the default): performs zero writes, zero
///   tool extractions, zero flashing, zero ESP mounts, and zero reboots.
/// - When `mode == ExecMode::Execute`: runs Steps 1–5 in strict order and halts
///   immediately on the first failure without running any subsequent step.
pub fn run_setup_all<F>(
    config: &SetupAllConfig,
    embedded: Option<&EmbeddedArtifacts>,
    mode: ExecMode,
    mut on_event: F,
) -> SetupAllOutcome
where
    F: FnMut(SetupEvent),
{
    let step_labels = setup_step_labels();
    on_event(SetupEvent::PlanAnnounced {
        mode,
        arch_feature: config.arch_feature.clone(),
        steps: step_labels,
    });

    if mode == ExecMode::DryRun {
        return run_setup_all_dry_run(config, embedded, &mut on_event);
    }

    let mut completed_steps = Vec::new();
    let mut commands = Vec::new();

    // ── Step 1/5: Verify artifacts and checksums ────────────────────────────
    on_event(SetupEvent::StepStarted {
        step: SetupStepId::VerifyArtifacts,
    });
    let resolved = match step1_verify_artifacts(config, embedded, &mut on_event) {
        Ok(v) => v,
        Err(fail) => {
            on_event(SetupEvent::StepFailed(fail.clone()));
            return SetupAllOutcome {
                mode,
                completed_steps,
                verified_artifacts: Vec::new(),
                commands,
                summary: format!(
                    "Setup All stopped at [1/5] {}: {}",
                    SetupStepId::VerifyArtifacts.title(),
                    fail.reason
                ),
                failure: Some(fail),
            };
        }
    };
    let verified_artifacts = resolved.digests.clone();
    completed_steps.push(SetupStepId::VerifyArtifacts);
    on_event(SetupEvent::StepSucceeded {
        step: SetupStepId::VerifyArtifacts,
        summary: format!(
            "{} artifact(s) and checksums verified",
            verified_artifacts.len()
        ),
    });

    // ── Step 2/5: In-process FV extract, insert, checksum, splice, validate, compare ──
    on_event(SetupEvent::StepStarted {
        step: SetupStepId::FirmwareInsert,
    });
    let step2_res = match step2_firmware_insert(config, embedded, &resolved, &mut on_event) {
        Ok(r) => r,
        Err(fail) => {
            on_event(SetupEvent::StepFailed(fail.clone()));
            return SetupAllOutcome {
                mode,
                completed_steps,
                verified_artifacts,
                commands,
                summary: format!(
                    "Setup All stopped at [2/5] {}: {}",
                    SetupStepId::FirmwareInsert.title(),
                    fail.reason
                ),
                failure: Some(fail),
            };
        }
    };
    commands.extend(step2_res.commands);
    completed_steps.push(SetupStepId::FirmwareInsert);
    on_event(SetupEvent::StepSucceeded {
        step: SetupStepId::FirmwareInsert,
        summary: step2_res.summary,
    });

    // ── Step 3/5: Write BIOS region with embedded FPTW64 + readback compare ─
    on_event(SetupEvent::StepStarted {
        step: SetupStepId::FlashAndVerify,
    });
    let step3_cmds = match step3_flash_and_verify(
        config,
        embedded,
        &step2_res.backup_notice_path,
        &mut on_event,
    ) {
        Ok(c) => c,
        Err(fail) => {
            on_event(SetupEvent::StepFailed(fail.clone()));
            return SetupAllOutcome {
                mode,
                completed_steps,
                verified_artifacts,
                commands,
                summary: format!(
                    "Setup All stopped at [3/5] {}: {}",
                    SetupStepId::FlashAndVerify.title(),
                    fail.reason
                ),
                failure: Some(fail),
            };
        }
    };
    commands.extend(step3_cmds);
    completed_steps.push(SetupStepId::FlashAndVerify);
    on_event(SetupEvent::StepSucceeded {
        step: SetupStepId::FlashAndVerify,
        summary: "BIOS region written and readback verified byte-for-byte identical".to_string(),
    });

    // ── Step 4/5: Copy child + attachment to ESP, remove stale attempt file ─
    on_event(SetupEvent::StepStarted {
        step: SetupStepId::StageEsp,
    });
    let step4_cmds = match step4_stage_esp(config, &resolved, &mut on_event) {
        Ok(c) => c,
        Err(fail) => {
            on_event(SetupEvent::StepFailed(fail.clone()));
            return SetupAllOutcome {
                mode,
                completed_steps,
                verified_artifacts,
                commands,
                summary: format!(
                    "Setup All stopped at [4/5] {}: {}",
                    SetupStepId::StageEsp.title(),
                    fail.reason
                ),
                failure: Some(fail),
            };
        }
    };
    commands.extend(step4_cmds);
    completed_steps.push(SetupStepId::StageEsp);
    on_event(SetupEvent::StepSucceeded {
        step: SetupStepId::StageEsp,
        summary: format!(
            "Staged {} and {} on ESP (stale {} cleaned; bootmgfw.efi untouched)",
            config.esp_child_rel_path, resolved.hva_rel_path, config.esp_attempt_rel_path
        ),
    });

    // ── Step 5/5: Reboot ────────────────────────────────────────────────────
    on_event(SetupEvent::StepStarted {
        step: SetupStepId::Reboot,
    });
    let step5_cmds = match step5_reboot(config, &mut on_event) {
        Ok(c) => c,
        Err(fail) => {
            on_event(SetupEvent::StepFailed(fail.clone()));
            return SetupAllOutcome {
                mode,
                completed_steps,
                verified_artifacts,
                commands,
                summary: format!(
                    "Setup All stopped at [5/5] {}: {}",
                    SetupStepId::Reboot.title(),
                    fail.reason
                ),
                failure: Some(fail),
            };
        }
    };
    commands.extend(step5_cmds);
    completed_steps.push(SetupStepId::Reboot);
    on_event(SetupEvent::StepSucceeded {
        step: SetupStepId::Reboot,
        summary: "Reboot scheduled cleanly".to_string(),
    });

    let summary = format!(
        "Setup All complete ({}/{} steps succeeded).",
        completed_steps.len(),
        SetupStepId::total()
    );
    on_event(SetupEvent::Finished {
        mode,
        completed_steps: completed_steps.len(),
        total_steps: SetupStepId::total(),
        summary: summary.clone(),
    });

    SetupAllOutcome {
        mode,
        completed_steps,
        verified_artifacts,
        commands,
        failure: None,
        summary,
    }
}

fn run_setup_all_dry_run<F>(
    config: &SetupAllConfig,
    embedded: Option<&EmbeddedArtifacts>,
    on_event: &mut F,
) -> SetupAllOutcome
where
    F: FnMut(SetupEvent),
{
    let plan = match plan_setup_all(config, embedded) {
        Ok(p) => p,
        Err(err) => {
            let fail = SetupStepFailure::new(
                SetupStepId::VerifyArtifacts,
                None,
                None,
                err.clone(),
                vec![err],
            );
            on_event(SetupEvent::StepFailed(fail.clone()));
            return SetupAllOutcome {
                mode: ExecMode::DryRun,
                completed_steps: Vec::new(),
                verified_artifacts: Vec::new(),
                commands: Vec::new(),
                summary: format!("Dry-run planning failed: {}", fail.reason),
                failure: Some(fail),
            };
        }
    };

    for step in ALL_SETUP_STEPS {
        on_event(SetupEvent::StepStarted { step });
        let prefix = format!("[{}/{}] ", step.index(), SetupStepId::total());
        for cmd in &plan.commands {
            if let Some(rest) = cmd.strip_prefix(&prefix) {
                on_event(SetupEvent::CommandStarted {
                    step,
                    command: format!("[dry-run] {rest}"),
                });
            }
        }
        on_event(SetupEvent::StepSucceeded {
            step,
            summary: "dry-run planned (no mutations performed)".to_string(),
        });
    }

    let summary =
        "Dry-run preview complete (5/5 steps planned; no files, SPI flash, or ESP modified)."
            .to_string();
    on_event(SetupEvent::Finished {
        mode: ExecMode::DryRun,
        completed_steps: SetupStepId::total(),
        total_steps: SetupStepId::total(),
        summary: summary.clone(),
    });

    SetupAllOutcome {
        mode: ExecMode::DryRun,
        completed_steps: ALL_SETUP_STEPS.to_vec(),
        verified_artifacts: Vec::new(),
        commands: plan.commands,
        failure: None,
        summary,
    }
}

// ── Step 1: Verify artifacts and checksums ──────────────────────────────────

struct ResolvedPayloads {
    digests: Vec<SetupArtifactDigest>,
    driver_bytes: Vec<u8>,
    child_mode: ChildImageMode,
    child_source: String,
    child_bytes: Vec<u8>,
    child_sha256: [u8; 32],
    att_source: String,
    att_bytes: Vec<u8>,
    att_sha256: [u8; 32],
    hva_rel_path: String,
    explicit_driver_guid: Option<[u8; 16]>,
}

fn load_payload_bytes(
    role: &str,
    override_path: Option<&Path>,
    embedded_file: Option<&EmbeddedFile>,
) -> Result<(String, String, Option<PathBuf>, Vec<u8>, Option<String>), String> {
    if let Some(path) = override_path {
        if !path.is_file() {
            return Err(format!("required artifact '{role}' not found at {}", path.display()));
        }
        let bytes = fs::read(path)
            .map_err(|e| format!("failed to read artifact '{role}' ({}): {e}", path.display()))?;
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        return Ok((
            path.display().to_string(),
            fname,
            Some(path.to_path_buf()),
            bytes,
            None,
        ));
    }
    if let Some(emb) = embedded_file {
        emb.verify()?;
        return Ok((
            format!("embedded:{}", emb.name),
            emb.name.to_string(),
            None,
            emb.bytes.to_vec(),
            Some(emb.expected_sha256_hex()),
        ));
    }
    Err(format!(
        "required artifact '{role}' unavailable (no embedded bundle and no override path configured)"
    ))
}

fn emit_step_info<F: FnMut(SetupEvent)>(
    step: SetupStepId,
    captured: &mut Vec<String>,
    on_event: &mut F,
    msg: String,
) {
    captured.push(msg.clone());
    on_event(SetupEvent::Info { step, message: msg });
}

fn fail_step_with<F: FnMut(SetupEvent)>(
    step: SetupStepId,
    captured: &mut Vec<String>,
    on_event: &mut F,
    cmd: Option<String>,
    reason: String,
) -> SetupStepFailure {
    captured.push(reason.clone());
    on_event(SetupEvent::Stderr {
        step,
        line: reason.clone(),
    });
    SetupStepFailure::new(step, cmd, None, reason, captured.clone())
}

fn step1_verify_artifacts<F>(
    config: &SetupAllConfig,
    embedded: Option<&EmbeddedArtifacts>,
    on_event: &mut F,
) -> Result<ResolvedPayloads, SetupStepFailure>
where
    F: FnMut(SetupEvent),
{
    let step = SetupStepId::VerifyArtifacts;
    let mut captured = Vec::new();
    let mut digests = Vec::new();

    let explicit_driver_guid = match &config.driver_guid {
        Some(g) if !g.trim().is_empty() => match parse_guid(g) {
            Ok(parsed) => Some(parsed),
            Err(err) => return Err(fail_step_with(step, &mut captured, on_event, None, err)),
        },
        _ => None,
    };

    if let Some(emb) = embedded {
        match emb.verify_all() {
            Ok(reports) => {
                emit_step_info(
                    step,
                    &mut captured,
                    on_event,
                    format!(
                        "Embedded bundle integrity self-check passed ({} artifact(s)):",
                        reports.len()
                    ),
                );
                for r in &reports {
                    let mode_tag = r
                        .child_mode
                        .as_deref()
                        .map(|m| format!(" [mode={m}]"))
                        .unwrap_or_default();
                    emit_step_info(
                        step,
                        &mut captured,
                        on_event,
                        format!(
                            "  [embedded] {:<28} {:>10} B  sha256={}  OK{mode_tag}",
                            r.name, r.size, r.sha256
                        ),
                    );
                }
            }
            Err(err) => return Err(fail_step_with(step, &mut captured, on_event, None, err)),
        }
    }

    let emb_hva = match embedded {
        Some(e) => match e.hva_for_feature(&config.arch_feature) {
            Ok(f) => Some(f),
            Err(err) => return Err(fail_step_with(step, &mut captured, on_event, None, err)),
        },
        None => None,
    };

    let mut resolved_hva_rel = config.esp_attachment_rel_path.clone();

    // 1. DXE driver (PE32+ X64, subsystem 11 = EFI_BOOT_SERVICE_DRIVER)
    let (drv_src, drv_fname, drv_path, drv_bytes, drv_emb_sha) = match load_payload_bytes(
        "driver_efi",
        config.driver_efi_override.as_deref(),
        embedded.map(|e| &e.jonas_dxe_efi),
    ) {
        Ok(v) => v,
        Err(err) => return Err(fail_step_with(step, &mut captured, on_event, None, err)),
    };
    let drv_digest = verify_one_payload(
        config,
        "driver_efi",
        &drv_src,
        &drv_fname,
        drv_path.as_deref(),
        &drv_bytes,
        drv_emb_sha,
        |bytes| {
            let (_, subsys) = inspect_pe32plus_header(bytes, "driver_efi")?;
            if subsys != 11 {
                return Err(format!(
                    "driver_efi ({drv_src}) has PE subsystem {subsys}, expected 11 (EFI_BOOT_SERVICE_DRIVER)"
                ));
            }
            Ok(format!(
                "PE32+ X64 subsys={subsys} (EFI_BOOT_SERVICE_DRIVER)"
            ))
        },
    )
    .map_err(|err| fail_step_with(step, &mut captured, on_event, None, err))?;
    emit_step_info(step, &mut captured, on_event, format_digest_line(&drv_digest));
    digests.push(drv_digest);

    // 2. Child UEFI image (PE32+ X64; default hook-mode `ib-payload`)
    let selected_emb_child = embedded.map(|e| config.selected_embedded_child(e));
    if config.child_efi_override.is_none() {
        if is_jonas_child_rel_path(&config.esp_child_rel_path)
            && config.child_mode != ChildImageMode::IbPayload
        {
            return Err(fail_step_with(
                step,
                &mut captured,
                on_event,
                None,
                format!(
                    "refusing to stage '{}' child image to {}; {} requires hook-mode 'ib-payload' (uefi-boot-ib-payload.efi + {})",
                    config.child_mode.as_str(),
                    config.esp_child_rel_path,
                    JONAS_CHILD_REL_PATH,
                    IB_HVA_REL_PATH,
                ),
            ));
        }
        if let Some(emb_child) = selected_emb_child
            && emb_child.child_mode != Some(config.child_mode)
        {
            return Err(fail_step_with(
                step,
                &mut captured,
                on_event,
                None,
                format!(
                    "embedded child '{}' has child_mode={:?}, expected '{}'",
                    emb_child.name,
                    emb_child.child_mode.map(ChildImageMode::as_str),
                    config.child_mode.as_str(),
                ),
            ));
        }
    }

    let (child_src, child_fname, child_path, child_bytes, child_emb_sha) =
        match load_payload_bytes(
            "child_efi",
            config.child_efi_override.as_deref(),
            selected_emb_child,
        ) {
            Ok(v) => v,
            Err(err) => return Err(fail_step_with(step, &mut captured, on_event, None, err)),
        };
    let mut effective_child_mode = config.child_mode;
    let mut detected_hva_path = config.child_mode.expected_hva_rel_path().to_string();
    let child_digest = verify_one_payload(
        config,
        "child_efi",
        &child_src,
        &child_fname,
        child_path.as_deref(),
        &child_bytes,
        child_emb_sha,
        |bytes| {
            let (_, subsys) = inspect_pe32plus_header(bytes, "child_efi")?;
            let detected_mode = detect_child_image_mode(bytes);
            if config.child_efi_override.is_none()
                && let Some(det) = detected_mode
                && det != config.child_mode
            {
                return Err(format!(
                    "child_efi ({child_src}) binary marker indicates mode '{}', conflicting with configured child_mode '{}'",
                    det.as_str(),
                    config.child_mode.as_str(),
                ));
            }
            effective_child_mode = detected_mode.unwrap_or(config.child_mode);
            if is_jonas_child_rel_path(&config.esp_child_rel_path) {
                if effective_child_mode != ChildImageMode::IbPayload {
                    return Err(format!(
                        "refusing to stage '{}' child image ({child_src}) to {}; {} requires hook-mode 'ib-payload' paired with {}",
                        effective_child_mode.as_str(),
                        config.esp_child_rel_path,
                        JONAS_CHILD_REL_PATH,
                        IB_HVA_REL_PATH,
                    ));
                }
                if config.child_efi_override.is_none()
                    && detected_mode != Some(ChildImageMode::IbPayload)
                {
                    return Err(format!(
                        "child_efi ({child_src}) is missing expected '{}' marker required for {}",
                        IB_HVA_REL_PATH, JONAS_CHILD_REL_PATH,
                    ));
                }
            }
            detected_hva_path = effective_child_mode.expected_hva_rel_path().to_string();
            Ok(format!(
                "PE32+ X64 subsys={subsys} mode={} hva_path={detected_hva_path}",
                effective_child_mode.as_str()
            ))
        },
    )
    .map_err(|err| fail_step_with(step, &mut captured, on_event, None, err))?;
    if resolved_hva_rel.is_none() {
        resolved_hva_rel = Some(detected_hva_path);
    }
    emit_step_info(step, &mut captured, on_event, format_digest_line(&child_digest));
    digests.push(child_digest);
    let child_sha256 = sha256(&child_bytes);

    // 3. Hyper-V attachment DLL (PE32+ X64)
    let (att_src, att_fname, att_path, att_bytes, att_emb_sha) = match load_payload_bytes(
        "attachment_dll",
        config.attachment_dll_override.as_deref(),
        emb_hva,
    ) {
        Ok(v) => v,
        Err(err) => return Err(fail_step_with(step, &mut captured, on_event, None, err)),
    };
    let att_digest = verify_one_payload(
        config,
        "attachment_dll",
        &att_src,
        &att_fname,
        att_path.as_deref(),
        &att_bytes,
        att_emb_sha,
        |bytes| {
            let (_, subsys) = inspect_pe32plus_header(bytes, "attachment_dll")?;
            Ok(format!("PE32+ X64 subsys={subsys}"))
        },
    )
    .map_err(|err| fail_step_with(step, &mut captured, on_event, None, err))?;
    emit_step_info(step, &mut captured, on_event, format_digest_line(&att_digest));
    digests.push(att_digest);
    let att_sha256 = sha256(&att_bytes);

    // 4. Vendor region-write tool (FPTW64.exe + any companion DLLs)
    let (fpt_src, fpt_fname, fpt_path, fpt_bytes, fpt_emb_sha) = match load_payload_bytes(
        "fpt_exe",
        config.fpt_exe_override.as_deref(),
        embedded.map(|e| &e.fpt_exe),
    ) {
        Ok(v) => v,
        Err(err) => return Err(fail_step_with(step, &mut captured, on_event, None, err)),
    };
    let fpt_is_batch = fpt_path
        .as_deref()
        .and_then(|p| p.extension())
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"));
    let fpt_digest = verify_one_payload(
        config,
        "fpt_exe",
        &fpt_src,
        &fpt_fname,
        fpt_path.as_deref(),
        &fpt_bytes,
        fpt_emb_sha,
        |bytes| {
            if fpt_is_batch {
                Ok("batch test wrapper".to_string())
            } else {
                let (_, subsys) = inspect_pe32plus_header(bytes, "fpt_exe")?;
                Ok(format!("PE32+ X64 subsys={subsys} (vendor flash tool)"))
            }
        },
    )
    .map_err(|err| fail_step_with(step, &mut captured, on_event, None, err))?;
    emit_step_info(step, &mut captured, on_event, format_digest_line(&fpt_digest));
    digests.push(fpt_digest);

    // 5. Optional caller-supplied baseline ROM (and backup peers)
    if let Some(base_rom) = &config.base_rom {
        let (rom_src, rom_fname, rom_path, rom_bytes, _) =
            match load_payload_bytes("base_rom", Some(base_rom.as_path()), None) {
                Ok(v) => v,
                Err(err) => return Err(fail_step_with(step, &mut captured, on_event, None, err)),
            };
        let rom_digest = verify_one_payload(
            config,
            "base_rom",
            &rom_src,
            &rom_fname,
            rom_path.as_deref(),
            &rom_bytes,
            None,
            |bytes| {
                let ifd_note = match parse_ifd_bios_region(bytes) {
                    Ok(range) => {
                        if let Some(fv_off) = config.fv_offset {
                            if fv_off < range.base || fv_off > range.limit {
                                return Err(format!(
                                    "target fv_offset 0x{fv_off:08x} falls outside IFD BIOS region 0x{:08x}..0x{:08x}",
                                    range.base, range.limit
                                ));
                            }
                            fv::parse_fv_header_at(bytes, fv_off as usize)?;
                        }
                        format!(
                            "IFD VALID, BIOS=0x{:08x}..0x{:08x} ({} B)",
                            range.base, range.limit, range.length
                        )
                    }
                    Err(_) => {
                        if let Some(fv_off) = config.fv_offset {
                            fv::parse_fv_header_at(bytes, fv_off as usize)?;
                        }
                        format!("BIOS region image ({} B, no IFD)", bytes.len())
                    }
                };
                Ok(ifd_note)
            },
        )
        .map_err(|err| fail_step_with(step, &mut captured, on_event, None, err))?;
        let base_hash = rom_digest.sha256.clone();
        emit_step_info(step, &mut captured, on_event, format_digest_line(&rom_digest));
        digests.push(rom_digest);

        for peer in &config.backup_rom_compare {
            if !peer.is_file() {
                continue;
            }
            let peer_bytes = match fs::read(peer) {
                Ok(b) => b,
                Err(e) => {
                    return Err(fail_step_with(
                        step,
                        &mut captured,
                        on_event,
                        None,
                        format!("failed to read baseline comparison dump {}: {e}", peer.display()),
                    ));
                }
            };
            let peer_hash = sha256_hex(&sha256(&peer_bytes));
            if peer_hash != base_hash {
                return Err(fail_step_with(
                    step,
                    &mut captured,
                    on_event,
                    None,
                    format!(
                        "baseline SPI dump mismatch: {} ({base_hash}) != {} ({peer_hash})",
                        base_rom.display(),
                        peer.display()
                    ),
                ));
            }
            emit_step_info(
                step,
                &mut captured,
                on_event,
                format!(
                    "  [baseline-match] {} matches base_rom sha256={peer_hash}",
                    peer.display()
                ),
            );
        }
    } else {
        emit_step_info(
            step,
            &mut captured,
            on_event,
            "  base_rom        (live)     will be read from SPI BIOS region in Step [2/5] via embedded FPTW64 (-BIOS)"
                .to_string(),
        );
    }

    Ok(ResolvedPayloads {
        digests,
        driver_bytes: drv_bytes,
        child_mode: effective_child_mode,
        child_source: child_src,
        child_bytes,
        child_sha256,
        att_source: att_src,
        att_bytes,
        att_sha256,
        hva_rel_path: resolved_hva_rel
            .unwrap_or_else(|| effective_child_mode.expected_hva_rel_path().to_string()),
        explicit_driver_guid,
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_one_payload<V>(
    config: &SetupAllConfig,
    role: &str,
    source: &str,
    file_name: &str,
    file_path: Option<&Path>,
    bytes: &[u8],
    embedded_expected_sha: Option<String>,
    validate: V,
) -> Result<SetupArtifactDigest, String>
where
    V: FnOnce(&[u8]) -> Result<String, String>,
{
    if bytes.is_empty() {
        return Err(format!("artifact '{role}' ({source}) is empty (0 bytes)"));
    }
    let actual_sha256 = sha256_hex(&sha256(bytes));
    let expected = match expected_sha256_for(config, role, file_name, file_path)? {
        Some(pair) => Some(pair),
        None => embedded_expected_sha.map(|h| ("embedded-table".to_string(), h)),
    };
    if let Some((exp_src, exp_hex)) = &expected
        && actual_sha256 != *exp_hex
    {
        return Err(format!(
            "SHA-256 mismatch for '{role}' ({source}, source={exp_src}): actual {actual_sha256} != expected {exp_hex}"
        ));
    }
    let detail = validate(bytes)?;
    Ok(SetupArtifactDigest {
        role: role.to_string(),
        source: source.to_string(),
        size: bytes.len() as u64,
        sha256: actual_sha256,
        expected_sha256: expected.map(|(_, h)| h),
        ok: true,
        detail,
    })
}

fn format_digest_line(d: &SetupArtifactDigest) -> String {
    let chk = if d.expected_sha256.is_some() {
        "MATCH"
    } else {
        "SHA-256 recorded"
    };
    format!(
        "  {:<15} {:>10} B  sha256={}  {}  [{}] ({})",
        d.role, d.size, d.sha256, chk, d.detail, d.source
    )
}

// ── Vendor Tool Runtime Resolution Helper ───────────────────────────────────

enum ActiveVendorTool {
    Override(PathBuf),
    Extracted(ExtractedToolDir),
}

impl ActiveVendorTool {
    fn acquire(
        config: &SetupAllConfig,
        embedded: Option<&EmbeddedArtifacts>,
    ) -> Result<Self, String> {
        if let Some(p) = &config.fpt_exe_override {
            return Ok(Self::Override(p.clone()));
        }
        let emb = embedded.ok_or_else(|| {
            "embedded vendor tool unavailable (no embedded bundle and no fpt_exe_override)"
                .to_string()
        })?;
        let extracted = emb.extract_fpt_tool_temp(config.tool_temp_dir.as_deref())?;
        Ok(Self::Extracted(extracted))
    }

    fn exe_path(&self) -> &Path {
        match self {
            Self::Override(p) => p.as_path(),
            Self::Extracted(t) => t.exe_path(),
        }
    }

    fn cwd(&self) -> Option<&Path> {
        match self {
            Self::Override(p) => p.parent(),
            Self::Extracted(t) => Some(t.dir()),
        }
    }
}

// ── Step 2: In-process FV extract, insert, checksum, splice, validate, compare ──

struct Step2Result {
    commands: Vec<String>,
    summary: String,
    backup_notice_path: PathBuf,
}

fn step2_firmware_insert<F>(
    config: &SetupAllConfig,
    embedded: Option<&EmbeddedArtifacts>,
    resolved: &ResolvedPayloads,
    on_event: &mut F,
) -> Result<Step2Result, SetupStepFailure>
where
    F: FnMut(SetupEvent),
{
    let step = SetupStepId::FirmwareInsert;
    let wp = config.work_paths();
    let mut ran_cmds = Vec::new();
    let mut captured = Vec::new();

    if let Err(e) = fs::create_dir_all(&config.work_dir) {
        return Err(fail_step_with(
            step,
            &mut captured,
            on_event,
            None,
            format!(
                "failed to create firmware work dir {}: {e}",
                config.work_dir.display()
            ),
        ));
    }

    // Remove stale intermediates so we never consume output from a prior run.
    for stale in [
        &wp.extracted_fv,
        &wp.extracted_fv_backup,
        &wp.patched_fv,
        &wp.spliced_rom,
        &wp.spliced_fv_check,
        &wp.bios_patched,
    ] {
        if stale.exists() {
            let _ = fs::remove_file(stale);
        }
    }

    // 2a. Obtain untouched baseline firmware image (file or live BIOS region dump)
    let (orig_image, backup_notice_path) = if let Some(base_rom) = &config.base_rom {
        let cmd = format!("[in-process] read baseline image {}", base_rom.display());
        on_event(SetupEvent::CommandStarted {
            step,
            command: cmd.clone(),
        });
        ran_cmds.push(cmd.clone());
        let bytes = fs::read(base_rom).map_err(|e| {
            fail_step_with(
                step,
                &mut captured,
                on_event,
                Some(cmd),
                format!("failed to read baseline image {}: {e}", base_rom.display()),
            )
        })?;
        (bytes, base_rom.clone())
    } else {
        if config.require_elevation {
            require_elevated_step(step, "live BIOS region dump (FPTW64 -D -BIOS)", on_event)?;
        }
        if wp.bios_orig.exists() {
            let _ = fs::remove_file(&wp.bios_orig);
        }
        let tool = ActiveVendorTool::acquire(config, embedded).map_err(|err| {
            fail_step_with(
                step,
                &mut captured,
                on_event,
                None,
                format!("failed to extract embedded FPTW64 for live BIOS dump: {err}"),
            )
        })?;
        emit_step_info(
            step,
            &mut captured,
            on_event,
            format!(
                "Extracted embedded vendor tool to {} for live BIOS region read",
                tool.exe_path().display()
            ),
        );
        let dump_args = vec![
            "-D".to_string(),
            wp.bios_orig.display().to_string(),
            "-BIOS".to_string(),
        ];
        let dump_cmd = run_streaming_command(
            step,
            &tool.exe_path().display().to_string(),
            &dump_args,
            tool.cwd(),
            on_event,
        )?;
        ran_cmds.push(dump_cmd);
        drop(tool);

        let bytes = fs::read(&wp.bios_orig).map_err(|e| {
            fail_step_with(
                step,
                &mut captured,
                on_event,
                None,
                format!(
                    "failed to read live BIOS region dump {}: {e}",
                    wp.bios_orig.display()
                ),
            )
        })?;
        if bytes.is_empty() {
            return Err(fail_step_with(
                step,
                &mut captured,
                on_event,
                None,
                format!("live BIOS region dump {} is empty", wp.bios_orig.display()),
            ));
        }
        fs::write(&wp.bios_backup, &bytes).map_err(|e| {
            fail_step_with(
                step,
                &mut captured,
                on_event,
                None,
                format!(
                    "failed to save untouched BIOS backup {}: {e}",
                    wp.bios_backup.display()
                ),
            )
        })?;
        let orig_sha = sha256_hex(&sha256(&bytes));
        let bak_bytes = fs::read(&wp.bios_backup).map_err(|e| {
            fail_step_with(
                step,
                &mut captured,
                on_event,
                None,
                format!(
                    "failed to verify BIOS backup {}: {e}",
                    wp.bios_backup.display()
                ),
            )
        })?;
        compare_buffers_exact(&bytes, &bak_bytes).map_err(|mm| {
            fail_step_with(
                step,
                &mut captured,
                on_event,
                None,
                format!("BIOS backup verification failed: {mm}"),
            )
        })?;
        emit_step_info(
            step,
            &mut captured,
            on_event,
            format!(
                "Saved untouched live BIOS region backup: {} ({} B, sha256={orig_sha})",
                wp.bios_backup.display(),
                bytes.len()
            ),
        );
        (bytes, wp.bios_backup.clone())
    };

    // 2b. Parse IFD (if full SPI ROM) and resolve target DXE FV offset in-process
    let bios_range = parse_ifd_bios_region(&orig_image).ok();
    let region_bounds = bios_range.map(|r| (r.base as usize, (r.base + r.length) as usize));
    let req_alloc = required_insert_alloc_bytes(resolved.driver_bytes.len(), config.depex_mode)
        .map_err(|e| fail_step_with(step, &mut captured, on_event, None, e))?;

    let fv_offset: usize = match config.fv_offset {
        Some(off) => {
            let off_usize = usize::try_from(off).map_err(|_| {
                fail_step_with(
                    step,
                    &mut captured,
                    on_event,
                    None,
                    format!("fv_offset 0x{off:x} exceeds usize"),
                )
            })?;
            if let Some((b_start, b_end)) = region_bounds
                && (off_usize < b_start || off_usize >= b_end)
            {
                return Err(fail_step_with(
                    step,
                    &mut captured,
                    on_event,
                    None,
                    format!(
                        "target fv_offset 0x{off_usize:08x} falls outside IFD BIOS region 0x{b_start:08x}..0x{b_end:08x}"
                    ),
                ));
            }
            off_usize
        }
        None => {
            let locate_cmd = "[in-process] fv::find_target_dxe_fv".to_string();
            on_event(SetupEvent::CommandStarted {
                step,
                command: locate_cmd.clone(),
            });
            ran_cmds.push(locate_cmd.clone());
            let target_guid = resolved
                .explicit_driver_guid
                .unwrap_or_else(|| derive_driver_guid(&resolved.driver_bytes));
            let found = find_target_dxe_fv_for_guid(
                &orig_image,
                req_alloc,
                region_bounds,
                Some(target_guid),
            )
            .map_err(|err| {
                fail_step_with(step, &mut captured, on_event, Some(locate_cmd), err)
            })?;
            emit_step_info(
                step,
                &mut captured,
                on_event,
                format!(
                    "Located target uncompressed DXE FV at 0x{:08x} (len=0x{:x}, dxe_files={}, free={} B)",
                    found.header.offset,
                    found.header.fv_length,
                    found.dxe_file_count,
                    found.free_bytes
                ),
            );
            found.header.offset
        }
    };

    // 2c. Extract FV in-process
    let extract_cmd = format!("[in-process] fv::extract_fv offset=0x{fv_offset:08x}");
    on_event(SetupEvent::CommandStarted {
        step,
        command: extract_cmd.clone(),
    });
    ran_cmds.push(extract_cmd.clone());
    let (orig_fv, orig_fv_hdr) = extract_fv(&orig_image, fv_offset).map_err(|err| {
        fail_step_with(step, &mut captured, on_event, Some(extract_cmd.clone()), err)
    })?;
    fs::write(&wp.extracted_fv, &orig_fv).map_err(|e| {
        fail_step_with(
            step,
            &mut captured,
            on_event,
            Some(extract_cmd.clone()),
            format!("failed to write extracted FV {}: {e}", wp.extracted_fv.display()),
        )
    })?;
    fs::write(&wp.extracted_fv_backup, &orig_fv).map_err(|e| {
        fail_step_with(
            step,
            &mut captured,
            on_event,
            Some(extract_cmd),
            format!(
                "failed to write untouched FV backup {}: {e}",
                wp.extracted_fv_backup.display()
            ),
        )
    })?;
    emit_step_info(
        step,
        &mut captured,
        on_event,
        format!(
            "Extracted FV 0x{fv_offset:08x}..0x{:08x} ({} B, {}, chk=0x{:04x} VALID, sha256={})",
            fv_offset + orig_fv.len(),
            orig_fv.len(),
            orig_fv_hdr.fs_label(),
            orig_fv_hdr.stored_checksum,
            sha256_hex(&sha256(&orig_fv))
        ),
    );

    // 2d. Insert DXE driver FFS record, recompute FFS/FV checksums, verify & diff in-process
    let insert_cmd = format!(
        "[in-process] fv::insert_driver_in_fv driver={} B depex={}",
        resolved.driver_bytes.len(),
        config.depex_mode.as_str()
    );
    on_event(SetupEvent::CommandStarted {
        step,
        command: insert_cmd.clone(),
    });
    ran_cmds.push(insert_cmd.clone());
    let (patched_fv, ins) = insert_driver_in_fv(
        &orig_fv,
        &resolved.driver_bytes,
        resolved.explicit_driver_guid,
        config.depex_mode,
    )
    .map_err(|err| fail_step_with(step, &mut captured, on_event, Some(insert_cmd.clone()), err))?;

    fs::write(&wp.patched_fv, &patched_fv).map_err(|e| {
        fail_step_with(
            step,
            &mut captured,
            on_event,
            Some(insert_cmd),
            format!("failed to write patched FV {}: {e}", wp.patched_fv.display()),
        )
    })?;
    match ins.action {
        FvInsertAction::Inserted => {
            emit_step_info(
                step,
                &mut captured,
                on_event,
                format!(
                    "Inserted DXE driver {} ({}) @ +0x{:08x}: ffs={} B (alloc={} B, depex={} B), free {} B -> {} B, \
                     ffs_chk=0x{:02x}/0x{:02x}, fv_chk=0x{:04x} (sum16=0x{:04x}), diff={} B in {} run(s), sha256={}",
                    ins.guid_string,
                    ins.guid_source,
                    ins.append_offset,
                    ins.ffs_size,
                    ins.alloc_size,
                    ins.depex_aligned_bytes,
                    ins.free_before,
                    ins.free_after,
                    ins.ffs_header_checksum,
                    ins.ffs_file_checksum,
                    ins.fv_header_checksum,
                    ins.fv_header_sum16,
                    ins.changed_bytes,
                    ins.changed_runs,
                    ins.patched_sha256
                ),
            );
        }
        FvInsertAction::AlreadyUpToDate => {
            emit_step_info(
                step,
                &mut captured,
                on_event,
                format!(
                    "Firmware driver already up to date: DXE driver {} ({}) @ +0x{:08x} already exists in FV with identical \
                     size (ffs={} B), PE payload ({} B), and DEPEX section (mode={}, {} B); no FV modification needed \
                     (fv_chk=0x{:04x}, sum16=0x{:04x}, sha256={})",
                    ins.guid_string,
                    ins.guid_source,
                    ins.append_offset,
                    ins.ffs_size,
                    ins.driver_size,
                    ins.depex_mode.as_str(),
                    ins.depex_raw_bytes,
                    ins.fv_header_checksum,
                    ins.fv_header_sum16,
                    ins.patched_sha256
                ),
            );
        }
        FvInsertAction::Replaced => {
            emit_step_info(
                step,
                &mut captured,
                on_event,
                format!(
                    "Replaced existing DXE driver {} ({}) [old @ +0x{:08x} ({} B) -> new @ +0x{:08x} (ffs={} B, alloc={} B, depex={} B); reason: {}]: \
                     free {} B -> {} B, ffs_chk=0x{:02x}/0x{:02x}, fv_chk=0x{:04x} (sum16=0x{:04x}), diff={} B in {} run(s), sha256={}",
                    ins.guid_string,
                    ins.guid_source,
                    ins.replaced_offset.unwrap_or(ins.append_offset),
                    ins.replaced_size.unwrap_or(0),
                    ins.append_offset,
                    ins.ffs_size,
                    ins.alloc_size,
                    ins.depex_aligned_bytes,
                    ins.replacement_reason
                        .as_deref()
                        .unwrap_or("existing record differed"),
                    ins.free_before,
                    ins.free_after,
                    ins.ffs_header_checksum,
                    ins.ffs_file_checksum,
                    ins.fv_header_checksum,
                    ins.fv_header_sum16,
                    ins.changed_bytes,
                    ins.changed_runs,
                    ins.patched_sha256
                ),
            );
        }
    }

    // 2e. Splice patched FV back into image copy, validate & compare byte-for-byte
    let splice_cmd = format!(
        "[in-process] fv::splice_fv_into_image offset=0x{fv_offset:08x} len={} B",
        patched_fv.len()
    );
    on_event(SetupEvent::CommandStarted {
        step,
        command: splice_cmd.clone(),
    });
    ran_cmds.push(splice_cmd.clone());
    let (spliced_image, splice_sum) = splice_fv_into_image(&orig_image, fv_offset, &patched_fv)
        .map_err(|err| {
            fail_step_with(step, &mut captured, on_event, Some(splice_cmd.clone()), err)
        })?;

    let fv_end = fv_offset + patched_fv.len();
    fs::write(&wp.spliced_fv_check, &spliced_image[fv_offset..fv_end]).map_err(|e| {
        fail_step_with(
            step,
            &mut captured,
            on_event,
            Some(splice_cmd.clone()),
            format!(
                "failed to write spliced FV verification copy {}: {e}",
                wp.spliced_fv_check.display()
            ),
        )
    })?;

    // 2f. Produce final BIOS region image for Step 3 vendor write
    let bios_slice: &[u8] = if let Some(range) = bios_range {
        fs::write(&wp.spliced_rom, &spliced_image).map_err(|e| {
            fail_step_with(
                step,
                &mut captured,
                on_event,
                Some(splice_cmd.clone()),
                format!("failed to write spliced ROM {}: {e}", wp.spliced_rom.display()),
            )
        })?;
        let bios_start = range.base as usize;
        let bios_end = (range.base + range.length) as usize;
        if bios_end > spliced_image.len() || fv_offset < bios_start || fv_end > bios_end {
            return Err(fail_step_with(
                step,
                &mut captured,
                on_event,
                Some(splice_cmd),
                format!(
                    "target FV 0x{fv_offset:08x}..0x{fv_end:08x} is not contained within BIOS region 0x{bios_start:08x}..0x{bios_end:08x}"
                ),
            ));
        }
        &spliced_image[bios_start..bios_end]
    } else {
        &spliced_image[..]
    };

    fs::write(&wp.bios_patched, bios_slice).map_err(|e| {
        fail_step_with(
            step,
            &mut captured,
            on_event,
            None,
            format!(
                "failed to write patched BIOS region {}: {e}",
                wp.bios_patched.display()
            ),
        )
    })?;

    let bios_sha = sha256_hex(&sha256(bios_slice));
    let splice_status_label = match ins.action {
        FvInsertAction::AlreadyUpToDate => "Verified up-to-date BIOS region (already up to date)",
        FvInsertAction::Inserted | FvInsertAction::Replaced => "Spliced & validated BIOS region",
    };
    emit_step_info(
        step,
        &mut captured,
        on_event,
        format!(
            "{splice_status_label} ({} B, changed={} B inside FV, outer_fvs_verified={}, sha256={}) -> {}",
            bios_slice.len(),
            splice_sum.inside_changed_bytes,
            splice_sum.enclosing_fvs_verified,
            bios_sha,
            wp.bios_patched.display()
        ),
    );

    let step_summary = match ins.action {
        FvInsertAction::Inserted => format!(
            "In-process FV extract, insert ({}), checksum, validate, diff ({} B), and splice complete",
            ins.guid_string, ins.changed_bytes
        ),
        FvInsertAction::AlreadyUpToDate => format!(
            "Target FV already up to date: driver {} matches size ({} B), PE payload, and DEPEX ({}); validated and continuing",
            ins.guid_string,
            ins.ffs_size,
            ins.depex_mode.as_str()
        ),
        FvInsertAction::Replaced => format!(
            "In-process FV extract, replace ({}), checksum, validate, diff ({} B), and splice complete",
            ins.guid_string, ins.changed_bytes
        ),
    };

    Ok(Step2Result {
        commands: ran_cmds,
        summary: step_summary,
        backup_notice_path,
    })
}

// ── Step 3: Write BIOS region with embedded FPTW64, read back, compare ──────

fn step3_flash_and_verify<F>(
    config: &SetupAllConfig,
    embedded: Option<&EmbeddedArtifacts>,
    backup_notice_path: &Path,
    on_event: &mut F,
) -> Result<Vec<String>, SetupStepFailure>
where
    F: FnMut(SetupEvent),
{
    let step = SetupStepId::FlashAndVerify;
    if config.require_elevation {
        require_elevated_step(step, "FPTW64 SPI write/readback", on_event)?;
    }

    let wp = config.work_paths();
    let mut ran_cmds = Vec::new();

    if !wp.bios_patched.is_file() {
        let msg = format!(
            "missing patched BIOS region image from Step 2: {}",
            wp.bios_patched.display()
        );
        on_event(SetupEvent::Stderr {
            step,
            line: msg.clone(),
        });
        return Err(SetupStepFailure::new(step, None, None, msg, vec![]));
    }

    // Extract embedded FPTW64.exe (+ any companion DLLs) to a temporary directory at runtime.
    let tool = ActiveVendorTool::acquire(config, embedded).map_err(|err| {
        let msg = format!("failed to extract embedded vendor tool: {err}");
        on_event(SetupEvent::Stderr {
            step,
            line: msg.clone(),
        });
        SetupStepFailure::new(step, None, None, msg, vec![])
    })?;
    let fpt_str = tool.exe_path().display().to_string();
    let fpt_cwd = tool.cwd();
    on_event(SetupEvent::Info {
        step,
        message: format!("Using vendor flash tool: {fpt_str}"),
    });

    // 3a. Write BIOS region with vendor tool
    let write_args = vec![
        "-F".to_string(),
        wp.bios_patched.display().to_string(),
        "-BIOS".to_string(),
    ];
    let cmd_str = run_streaming_command(step, &fpt_str, &write_args, fpt_cwd, on_event)?;
    ran_cmds.push(cmd_str);

    // Clear any stale readback before reading back from SPI flash.
    if wp.bios_readback.exists()
        && let Err(e) = fs::remove_file(&wp.bios_readback)
    {
        let msg = format!(
            "failed to remove stale readback file {}: {e}",
            wp.bios_readback.display()
        );
        on_event(SetupEvent::Stderr {
            step,
            line: msg.clone(),
        });
        return Err(SetupStepFailure::new(step, None, None, msg, vec![]));
    }

    // 3b. Read BIOS region back from SPI flash
    let read_args = vec![
        "-D".to_string(),
        wp.bios_readback.display().to_string(),
        "-BIOS".to_string(),
    ];
    let cmd_str = run_streaming_command(step, &fpt_str, &read_args, fpt_cwd, on_event)?;
    ran_cmds.push(cmd_str);

    // Explicitly drop tool guard now so temporary tool directory is cleaned up promptly.
    drop(tool);

    // 3c. Compare written region vs readback byte-for-byte; stop on ANY difference
    let expected = fs::read(&wp.bios_patched).map_err(|e| {
        let msg = format!(
            "failed to read written BIOS region {}: {e}",
            wp.bios_patched.display()
        );
        on_event(SetupEvent::Stderr {
            step,
            line: msg.clone(),
        });
        SetupStepFailure::new(step, None, None, msg, vec![])
    })?;
    let actual = fs::read(&wp.bios_readback).map_err(|e| {
        let msg = format!(
            "failed to read SPI readback image {}: {e}",
            wp.bios_readback.display()
        );
        on_event(SetupEvent::Stderr {
            step,
            line: msg.clone(),
        });
        SetupStepFailure::new(step, None, None, msg, vec![])
    })?;

    if let Err(mismatch) = compare_buffers_exact(&expected, &actual) {
        let detail = mismatch.to_string();
        let warning = format!(
            "DO NOT REBOOT: restore baseline backup {} before rebooting.",
            backup_notice_path.display()
        );
        on_event(SetupEvent::Stderr {
            step,
            line: detail.clone(),
        });
        on_event(SetupEvent::Stderr {
            step,
            line: warning.clone(),
        });
        return Err(SetupStepFailure::new(
            step,
            Some(format!(
                "compare {} == {}",
                wp.bios_patched.display(),
                wp.bios_readback.display()
            )),
            None,
            detail.clone(),
            vec![detail, warning],
        ));
    }

    let digest = sha256_hex(&sha256(&actual));
    on_event(SetupEvent::Info {
        step,
        message: format!(
            "SPI readback verified byte-for-byte identical: {} bytes (sha256={digest})",
            actual.len()
        ),
    });

    Ok(ran_cmds)
}

// ── Step 4: Copy child image + attachment to ESP, remove stale attempt file ─

fn step4_stage_esp<F>(
    config: &SetupAllConfig,
    resolved: &ResolvedPayloads,
    on_event: &mut F,
) -> Result<Vec<String>, SetupStepFailure>
where
    F: FnMut(SetupEvent),
{
    let step = SetupStepId::StageEsp;
    if config.require_elevation && config.esp_root_override.is_none() {
        require_elevated_step(step, "ESP staging (mountvol)", on_event)?;
    }

    let mut ran_cmds = Vec::new();
    let (esp_root, _guard): (PathBuf, Option<SetupEspMountGuard>) =
        if let Some(override_root) = &config.esp_root_override {
            (override_root.clone(), None)
        } else {
            let letter = pick_unused_drive_letter();
            let mount_cmd = format!("mountvol {letter} /S");
            on_event(SetupEvent::CommandStarted {
                step,
                command: mount_cmd.clone(),
            });
            let guard = SetupEspMountGuard::mount(&letter).map_err(|err| {
                on_event(SetupEvent::Stderr {
                    step,
                    line: err.clone(),
                });
                SetupStepFailure::new(step, Some(mount_cmd.clone()), None, err.clone(), vec![err])
            })?;
            ran_cmds.push(mount_cmd);
            (PathBuf::from(format!(r"{letter}\")), Some(guard))
        };

    // 4a. Remove stale attempt file if present (\EFI\BOOT\jonas.cnt)
    let attempt_dest = join_esp_rel(&esp_root, &config.esp_attempt_rel_path);
    if attempt_dest.exists() {
        fs::remove_file(&attempt_dest).map_err(|e| {
            let msg = format!(
                "failed to remove stale attempt file {}: {e}",
                attempt_dest.display()
            );
            on_event(SetupEvent::Stderr {
                step,
                line: msg.clone(),
            });
            SetupStepFailure::new(step, None, None, msg, vec![])
        })?;
        let cmd_rec = format!(r#"del /F "{}""#, attempt_dest.display());
        ran_cmds.push(cmd_rec);
        on_event(SetupEvent::Info {
            step,
            message: format!("Removed stale attempt file: {}", attempt_dest.display()),
        });
    } else {
        on_event(SetupEvent::Info {
            step,
            message: format!(
                "Stale attempt file not present (nothing to remove): {}",
                attempt_dest.display()
            ),
        });
    }

    // 4b. Write child image -> <ESP>\EFI\BOOT\jonas.efi and verify SHA-256
    if is_jonas_child_rel_path(&config.esp_child_rel_path)
        && (resolved.child_mode != ChildImageMode::IbPayload
            || detect_child_image_mode(&resolved.child_bytes) == Some(ChildImageMode::Standalone))
    {
        let msg = format!(
            "refusing to write non-ib-payload child '{}' (mode={}) to {}",
            resolved.child_source,
            resolved.child_mode.as_str(),
            config.esp_child_rel_path,
        );
        on_event(SetupEvent::Stderr {
            step,
            line: msg.clone(),
        });
        return Err(SetupStepFailure::new(step, None, None, msg, vec![]));
    }
    let child_dest = join_esp_rel(&esp_root, &config.esp_child_rel_path);
    stage_bytes_and_verify(
        step,
        &resolved.child_source,
        &resolved.child_bytes,
        &resolved.child_sha256,
        &child_dest,
        &mut ran_cmds,
        on_event,
    )?;

    // 4c. Write attachment -> <ESP><esp_attachment_rel> and verify SHA-256
    let att_dest = join_esp_rel(&esp_root, &resolved.hva_rel_path);
    stage_bytes_and_verify(
        step,
        &resolved.att_source,
        &resolved.att_bytes,
        &resolved.att_sha256,
        &att_dest,
        &mut ran_cmds,
        on_event,
    )?;

    if let Some(guard) = _guard {
        let unmount_cmd = format!("mountvol {} /D", guard.letter);
        drop(guard);
        ran_cmds.push(unmount_cmd.clone());
        on_event(SetupEvent::Info {
            step,
            message: format!("Unmounted ESP ({unmount_cmd})"),
        });
    }

    Ok(ran_cmds)
}

fn stage_bytes_and_verify<F>(
    step: SetupStepId,
    src_label: &str,
    src_bytes: &[u8],
    src_sha: &[u8; 32],
    dest_path: &Path,
    ran_cmds: &mut Vec<String>,
    on_event: &mut F,
) -> Result<(), SetupStepFailure>
where
    F: FnMut(SetupEvent),
{
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            let msg = format!(
                "failed to create ESP directory {}: {e}",
                parent.display()
            );
            on_event(SetupEvent::Stderr {
                step,
                line: msg.clone(),
            });
            SetupStepFailure::new(step, None, None, msg, vec![])
        })?;
    }

    let copy_cmd = format!(r#"write "{src_label}" -> "{}""#, dest_path.display());
    on_event(SetupEvent::CommandStarted {
        step,
        command: copy_cmd.clone(),
    });
    fs::write(dest_path, src_bytes).map_err(|e| {
        let msg = format!("failed to write {src_label} -> {}: {e}", dest_path.display());
        on_event(SetupEvent::Stderr {
            step,
            line: msg.clone(),
        });
        SetupStepFailure::new(step, Some(copy_cmd.clone()), None, msg, vec![])
    })?;

    let readback = fs::read(dest_path).map_err(|e| {
        let msg = format!(
            "failed to verify staged ESP file {}: {e}",
            dest_path.display()
        );
        on_event(SetupEvent::Stderr {
            step,
            line: msg.clone(),
        });
        SetupStepFailure::new(step, Some(copy_cmd.clone()), None, msg, vec![])
    })?;
    let rb_sha = sha256(&readback);
    if readback.len() != src_bytes.len() || rb_sha != *src_sha {
        let msg = format!(
            "ESP file verification mismatch for {}: wrote {} B ({}), read back {} B ({})",
            dest_path.display(),
            src_bytes.len(),
            sha256_hex(src_sha),
            readback.len(),
            sha256_hex(&rb_sha)
        );
        on_event(SetupEvent::Stderr {
            step,
            line: msg.clone(),
        });
        return Err(SetupStepFailure::new(
            step,
            Some(copy_cmd),
            None,
            msg,
            vec![],
        ));
    }

    ran_cmds.push(copy_cmd);
    on_event(SetupEvent::Info {
        step,
        message: format!(
            "Staged {} ({} B, sha256={} verified)",
            dest_path.display(),
            src_bytes.len(),
            sha256_hex(src_sha)
        ),
    });
    Ok(())
}

fn join_esp_rel(esp_root: &Path, rel: &str) -> PathBuf {
    let trimmed = rel.trim_start_matches(['\\', '/']);
    let mut out = esp_root.to_path_buf();
    for seg in trimmed.split(['\\', '/']).filter(|s| !s.is_empty()) {
        out.push(seg);
    }
    out
}

// ── Step 5: Reboot ──────────────────────────────────────────────────────────

fn step5_reboot<F>(
    config: &SetupAllConfig,
    on_event: &mut F,
) -> Result<Vec<String>, SetupStepFailure>
where
    F: FnMut(SetupEvent),
{
    let step = SetupStepId::Reboot;
    if config.require_elevation {
        require_elevated_step(step, "reboot", on_event)?;
    }

    let cmd_str = run_streaming_command(
        step,
        &config.reboot_program,
        &config.reboot_args,
        None,
        on_event,
    )?;
    Ok(vec![cmd_str])
}

// ── Revert Rollback Helper for Setup All ESP Files ──────────────────────────

/// Computes the dry-run rollback commands for `Setup All`-staged ESP files
/// (`\EFI\BOOT\jonas.efi`, `\EFI\BOOT\jonas.cnt`, `\ib-hva.dll`).
/// Microsoft's `\EFI\Microsoft\Boot\bootmgfw.efi` is NEVER touched.
pub fn plan_revert_setup_all_esp(esp_letter: Option<&str>) -> Vec<String> {
    let esp = esp_letter
        .map(ToOwned::to_owned)
        .unwrap_or_else(pick_unused_drive_letter);
    vec![
        format!("mountvol {esp} /S"),
        format!(r#"if exist "{esp}{JONAS_CHILD_REL_PATH}" del /F "{esp}{JONAS_CHILD_REL_PATH}""#),
        format!(
            r#"if exist "{esp}{JONAS_ATTEMPT_REL_PATH}" del /F "{esp}{JONAS_ATTEMPT_REL_PATH}""#
        ),
        format!(r#"if exist "{esp}{IB_HVA_REL_PATH}" del /F "{esp}{IB_HVA_REL_PATH}""#),
        format!("mountvol {esp} /D"),
    ]
}

/// Removes `Setup All`-staged ESP files (`\EFI\BOOT\jonas.efi`,
/// `\EFI\BOOT\jonas.cnt`, `\ib-hva.dll`) if present, leaving
/// `\EFI\Microsoft\Boot\bootmgfw.efi` untouched.
///
/// Defaults to [`ExecMode::DryRun`] — returns the planned command list without
/// mounting or modifying the ESP.
pub fn revert_setup_all_esp(
    mode: ExecMode,
    esp_root_override: Option<&Path>,
) -> Result<Vec<String>, String> {
    let esp_letter = match esp_root_override {
        Some(dir) => dir.display().to_string(),
        None => pick_unused_drive_letter(),
    };
    if mode == ExecMode::DryRun {
        return Ok(plan_revert_setup_all_esp(Some(&esp_letter)));
    }

    if esp_root_override.is_none() {
        let (elevated, _) = detect_token_info();
        if !elevated {
            return Err(
                "revert_setup_all_esp in Execute mode requires administrator elevation".to_string(),
            );
        }
    }

    let mut executed = Vec::new();
    let (esp_root, _guard): (PathBuf, Option<SetupEspMountGuard>) =
        if let Some(dir) = esp_root_override {
            (dir.to_path_buf(), None)
        } else {
            let guard = SetupEspMountGuard::mount(&esp_letter)?;
            executed.push(format!("mountvol {esp_letter} /S"));
            (PathBuf::from(format!(r"{esp_letter}\")), Some(guard))
        };

    for rel in [
        JONAS_CHILD_REL_PATH,
        JONAS_ATTEMPT_REL_PATH,
        IB_HVA_REL_PATH,
    ] {
        let target = join_esp_rel(&esp_root, rel);
        if target.exists() {
            fs::remove_file(&target)
                .map_err(|e| format!("failed to remove {}: {e}", target.display()))?;
            executed.push(format!(r#"del /F "{}""#, target.display()));
        }
    }

    if let Some(guard) = _guard {
        let letter = guard.letter.clone();
        drop(guard);
        executed.push(format!("mountvol {letter} /D"));
    }

    Ok(executed)
}

// ── Streaming OS Process Runner (std::process::Command, zero new deps) ──────

fn require_elevated_step<F>(
    step: SetupStepId,
    op: &str,
    on_event: &mut F,
) -> Result<(), SetupStepFailure>
where
    F: FnMut(SetupEvent),
{
    let (elevated, _) = detect_token_info();
    if !elevated {
        let msg = format!("{op} in Execute mode requires administrator elevation");
        on_event(SetupEvent::Stderr {
            step,
            line: msg.clone(),
        });
        return Err(SetupStepFailure::new(step, None, None, msg, vec![]));
    }
    Ok(())
}

enum PipeLine {
    Stdout(String),
    Stderr(String),
}

fn run_streaming_command<F>(
    step: SetupStepId,
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    on_event: &mut F,
) -> Result<String, SetupStepFailure>
where
    F: FnMut(SetupEvent),
{
    let cmd_display = format_command_display(program, args);
    on_event(SetupEvent::CommandStarted {
        step,
        command: cmd_display.clone(),
    });

    let mut cmd = command_no_window(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            let reason = format!("failed to spawn '{cmd_display}': {err}");
            on_event(SetupEvent::Stderr {
                step,
                line: reason.clone(),
            });
            return Err(SetupStepFailure::new(
                step,
                Some(cmd_display),
                None,
                reason.clone(),
                vec![reason],
            ));
        }
    };

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (tx, rx) = mpsc::channel::<PipeLine>();

    let out_handle = stdout.map(|pipe| {
        let tx_out = tx.clone();
        thread::spawn(move || stream_child_pipe(pipe, tx_out, false))
    });
    let err_handle = stderr.map(|pipe| {
        let tx_err = tx.clone();
        thread::spawn(move || stream_child_pipe(pipe, tx_err, true))
    });
    drop(tx);

    let mut captured_lines = Vec::new();
    while let Ok(item) = rx.recv() {
        match item {
            PipeLine::Stdout(line) => {
                captured_lines.push(line.clone());
                on_event(SetupEvent::Stdout { step, line });
            }
            PipeLine::Stderr(line) => {
                captured_lines.push(format!("[stderr] {line}"));
                on_event(SetupEvent::Stderr { step, line });
            }
        }
    }

    if let Some(h) = out_handle {
        let _ = h.join();
    }
    if let Some(h) = err_handle {
        let _ = h.join();
    }

    let status = match child.wait() {
        Ok(st) => st,
        Err(err) => {
            let reason = format!("failed waiting for '{cmd_display}': {err}");
            on_event(SetupEvent::Stderr {
                step,
                line: reason.clone(),
            });
            captured_lines.push(reason.clone());
            return Err(SetupStepFailure::new(
                step,
                Some(cmd_display),
                None,
                reason,
                captured_lines,
            ));
        }
    };

    if !status.success() {
        let code = status.code();
        let reason = match code {
            Some(c) => format!("command exited with code {c}"),
            None => format!("command terminated ({status})"),
        };
        return Err(SetupStepFailure::new(
            step,
            Some(cmd_display),
            code,
            reason,
            captured_lines,
        ));
    }

    Ok(cmd_display)
}

fn stream_child_pipe<R: Read>(mut reader: R, tx: mpsc::Sender<PipeLine>, is_stderr: bool) {
    let mut buf = [0u8; 2048];
    let mut pending = String::new();

    let emit = |line: String, tx: &mpsc::Sender<PipeLine>, is_stderr: bool| -> bool {
        let item = if is_stderr {
            PipeLine::Stderr(line)
        } else {
            PipeLine::Stdout(line)
        };
        tx.send(item).is_ok()
    };

    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = String::from_utf8_lossy(&buf[..n]);
                pending.push_str(&chunk);

                while let Some(pos) = pending.find(['\n', '\r']) {
                    let is_cr = pending.as_bytes()[pos] == b'\r';
                    if is_cr && pos + 1 == pending.len() {
                        break;
                    }
                    let line = pending[..pos].to_string();
                    if is_cr && pending.as_bytes().get(pos + 1) == Some(&b'\n') {
                        pending.drain(..=pos + 1);
                    } else {
                        pending.drain(..=pos);
                    }
                    if is_cr && line.trim().is_empty() {
                        continue;
                    }
                    if !emit(line, &tx, is_stderr) {
                        return;
                    }
                }
            }
            Err(_) => break,
        }
    }

    let trailing = pending.trim_end_matches(['\r', '\n']);
    if !trailing.is_empty() {
        let _ = emit(trailing.to_string(), &tx, is_stderr);
    }
}

fn format_command_display(program: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(quote_display_arg(program));
    for arg in args {
        parts.push(quote_display_arg(arg));
    }
    parts.join(" ")
}

fn quote_display_arg(s: &str) -> String {
    if !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || c == '"') {
        s.to_string()
    } else {
        format!("\"{}\"", s.replace('"', "\\\""))
    }
}

struct SetupEspMountGuard {
    letter: String,
}

impl SetupEspMountGuard {
    fn mount(letter: &str) -> Result<Self, String> {
        let mut cmd = command_no_window("mountvol");
        cmd.args([letter, "/S"]);
        let out = cmd
            .output()
            .map_err(|e| format!("failed to execute 'mountvol {letter} /S': {e}"))?;
        if !out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "command 'mountvol {letter} /S' failed ({}):\nstdout: {stdout}\nstderr: {stderr}",
                out.status
            ));
        }
        Ok(Self {
            letter: letter.to_string(),
        })
    }
}

impl Drop for SetupEspMountGuard {
    fn drop(&mut self) {
        let mut cmd = command_no_window("mountvol");
        cmd.args([self.letter.as_str(), "/D"]);
        let _ = cmd.output();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::embedded::EmbeddedCategory;
    use crate::fv::{
        EFI_FV_FILETYPE_DRIVER, FFS_DEFAULT_STATE, build_ffs_24, build_synthetic_fv, parse_guid,
        verify_fv, wrap_driver_as_sections,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_temp_dir(prefix: &str) -> PathBuf {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "hvrs_setup_all_{prefix}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn make_minimal_pe32plus(subsystem: u16, extra_utf16_marker: Option<&str>) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        buf[0] = b'M';
        buf[1] = b'Z';
        let lfanew: u32 = 0x80;
        buf[0x3C..0x40].copy_from_slice(&lfanew.to_le_bytes());
        let off = lfanew as usize;
        buf[off..off + 4].copy_from_slice(b"PE\0\0");
        buf[off + 4..off + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[off + 24..off + 26].copy_from_slice(&0x020Bu16.to_le_bytes());
        buf[off + 24 + 68..off + 24 + 70].copy_from_slice(&subsystem.to_le_bytes());
        if let Some(marker) = extra_utf16_marker {
            let encoded = encode_utf16le(marker);
            buf.extend_from_slice(&encoded);
            buf.extend_from_slice(&[0u8, 0u8]);
        }
        buf
    }

    /// Builds a real spec-compliant synthetic DXE Firmware Volume (matching UEFI PI Vol 3).
    fn make_real_synthetic_dxe_fv(fv_size: usize) -> Vec<u8> {
        let g1 = parse_guid("11111111-2222-3333-4444-555555555551").unwrap();
        let existing_drv = make_minimal_pe32plus(11, None);
        let sec = wrap_driver_as_sections(&existing_drv, DepexMode::Sfs).unwrap();
        let ffs_sz = 24 + sec.len();
        let (d1, _) = build_ffs_24(
            &sec,
            ffs_sz,
            &g1,
            EFI_FV_FILETYPE_DRIVER,
            0x00,
            !FFS_DEFAULT_STATE,
        )
        .unwrap();
        build_synthetic_fv(fv_size, 4096, &[d1], 1, None).unwrap()
    }

    /// Builds a 64 KiB synthetic SPI ROM with valid IFD (`FLREG1` = `0x4000..0xFFFF`)
    /// containing a real spec-compliant UEFI DXE Firmware Volume at `fv_offset` (`0x6000`).
    fn make_synthetic_rom_with_fv(fv_offset: usize, fv_size: usize) -> Vec<u8> {
        let mut rom = vec![0xFFu8; 0x10000];
        // IFD signature at 0x10
        rom[0x10..0x14].copy_from_slice(&[0x5A, 0xA5, 0xF0, 0x0F]);
        // FLMAP0 at 0x14: FRBA = 0x40
        let flmap0: u32 = 0x0004_0003;
        rom[0x14..0x18].copy_from_slice(&flmap0.to_le_bytes());
        // FLREG1 at 0x44: base = 0x4000, limit = 0xFFFF
        let flreg1: u32 = (0x000Fu32 << 16) | 0x0004u32;
        rom[0x44..0x48].copy_from_slice(&flreg1.to_le_bytes());
        let fv = make_real_synthetic_dxe_fv(fv_size);
        rom[fv_offset..fv_offset + fv.len()].copy_from_slice(&fv);
        rom
    }

    fn make_test_embedded_bundle() -> EmbeddedArtifacts {
        // Leak small static buffers only inside unit tests to build a valid EmbeddedArtifacts table.
        let mk = |name: &'static str,
                  category: EmbeddedCategory,
                  child_mode: Option<ChildImageMode>,
                  data: Vec<u8>|
         -> EmbeddedFile {
            let leaked: &'static [u8] = Box::leak(data.into_boxed_slice());
            EmbeddedFile {
                name,
                category,
                child_mode,
                bytes: leaked,
                expected_len: leaked.len(),
                expected_sha256: sha256(leaked),
            }
        };
        EmbeddedArtifacts {
            uefi_boot_ib_payload: mk(
                "uefi-boot-ib-payload.efi",
                EmbeddedCategory::ChildImage,
                Some(ChildImageMode::IbPayload),
                make_minimal_pe32plus(11, Some(IB_HVA_REL_PATH)),
            ),
            uefi_boot_standalone: mk(
                "uefi-boot-standalone.efi",
                EmbeddedCategory::ChildImage,
                Some(ChildImageMode::Standalone),
                make_minimal_pe32plus(11, Some(STANDALONE_HVA_REL_PATH)),
            ),
            hva_intel: mk(
                "hyperv-attachment.dll",
                EmbeddedCategory::Standalone,
                None,
                make_minimal_pe32plus(2, None),
            ),
            hva_amd: mk(
                "hyperv-attachment.amd.dll",
                EmbeddedCategory::Standalone,
                None,
                make_minimal_pe32plus(2, None),
            ),
            usermode_exe: mk(
                "hyper-v-rs.exe",
                EmbeddedCategory::Standalone,
                None,
                make_minimal_pe32plus(3, None),
            ),
            jonas_dxe_efi: mk(
                "jonas_dxe_rust.efi",
                EmbeddedCategory::Firmware,
                None,
                make_minimal_pe32plus(11, None),
            ),
            fpt_exe: mk(
                "FPTW64.exe",
                EmbeddedCategory::VendorTool,
                None,
                make_minimal_pe32plus(3, None),
            ),
            fpt_support_dlls: &[],
            load_bcd_ps1: None,
            unload_bcd_ps1: None,
        }
    }

    struct MockSetupFixture {
        root: PathBuf,
        config: SetupAllConfig,
        embedded: EmbeddedArtifacts,
        esp_dir: PathBuf,
        spi_backing: PathBuf,
        trace_log: PathBuf,
    }

    impl Drop for MockSetupFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    /// Creates a self-contained test fixture using the REAL in-process Rust FV
    /// engine (zero external FV scripts!) and minimal Windows `.cmd` mocks ONLY
    /// for the hardware SPI tool (`FPTW64.exe`) and `shutdown /r`.
    fn make_mock_fixture(
        name: &str,
        fv_size: usize,
        live_dump_mode: bool,
        fail_stage: Option<&str>,
        corrupt_readback: bool,
    ) -> MockSetupFixture {
        let root = make_temp_dir(name);
        let work_dir = root.join("work");
        let esp_dir = root.join("mock_esp");
        let trace_log = root.join("trace.log");
        let spi_backing = root.join("mock_spi_bios.bin");
        fs::create_dir_all(&esp_dir).unwrap();

        let embedded = make_test_embedded_bundle();

        // Pre-create stale attempt file on mock ESP to prove Step 4 deletes it.
        let stale_cnt = esp_dir.join("EFI").join("BOOT").join("jonas.cnt");
        fs::create_dir_all(stale_cnt.parent().unwrap()).unwrap();
        fs::write(&stale_cnt, b"1").unwrap();

        let (base_rom, backup_compare, fv_offset) = if live_dump_mode {
            // Seed mock SPI backing with a real 48 KiB BIOS region containing a real DXE FV at +0x2000.
            let mut bios = vec![0xFFu8; 0xC000];
            let fv = make_real_synthetic_dxe_fv(fv_size);
            bios[0x2000..0x2000 + fv.len()].copy_from_slice(&fv);
            fs::write(&spi_backing, &bios).unwrap();
            (None, Vec::new(), None)
        } else {
            let rom_bytes = make_synthetic_rom_with_fv(0x6000, fv_size);
            let rom1 = root.join("dump1.rom");
            let rom2 = root.join("dump2.rom");
            fs::write(&rom1, &rom_bytes).unwrap();
            fs::write(&rom2, &rom_bytes).unwrap();
            (Some(rom1), vec![rom2], Some(0x6000u64))
        };

        // Pure cmd.exe mock for FPTW64 (-F <file> -BIOS / -D <file> -BIOS); zero Python needed!
        let fail_token = fail_stage.unwrap_or("");
        let fpt_cmd = root.join("mock_fpt.cmd");
        let corrupt_line = if corrupt_readback {
            "echo X>>\"%~2\"\r\n"
        } else {
            ""
        };
        let fpt_src = format!(
            "@echo off\r\n\
             echo fpt:%~1>>\"{trace}\"\r\n\
             echo mock FPT %~1 %~2\r\n\
             if \"%~1\"==\"-F\" goto do_write\r\n\
             if \"%~1\"==\"-D\" goto do_read\r\n\
             >&2 echo unknown fpt flag %~1\r\n\
             exit /b 2\r\n\
             :do_write\r\n\
             if \"{fail}\"==\"fpt_write\" goto fail_write\r\n\
             copy /Y /B \"%~2\" \"{backing}\" >nul\r\n\
             echo FPT Write Complete.\r\n\
             exit /b 0\r\n\
             :fail_write\r\n\
             >&2 echo Error 280: BIOS region write protected - synthetic\r\n\
             exit /b 28\r\n\
             :do_read\r\n\
             if \"{fail}\"==\"fpt_read\" goto fail_read\r\n\
             copy /Y /B \"{backing}\" \"%~2\" >nul\r\n\
             {corrupt}\
             echo Memory Dump Complete\r\n\
             exit /b 0\r\n\
             :fail_read\r\n\
             >&2 echo Error 201: SPI read failure - synthetic\r\n\
             exit /b 29\r\n",
            trace = trace_log.display(),
            backing = spi_backing.display(),
            fail = fail_token,
            corrupt = corrupt_line,
        );
        fs::write(&fpt_cmd, fpt_src).unwrap();

        let reboot_cmd = root.join("mock_reboot.cmd");
        let reboot_src = format!(
            "@echo off\r\n\
             echo reboot>>\"{trace}\"\r\n\
             echo mock shutdown /r scheduled\r\n\
             if \"{fail}\"==\"reboot\" goto fail_reboot\r\n\
             exit /b 0\r\n\
             :fail_reboot\r\n\
             >&2 echo shutdown failed - synthetic\r\n\
             exit /b 5\r\n",
            trace = trace_log.display(),
            fail = fail_token,
        );
        fs::write(&reboot_cmd, reboot_src).unwrap();

        let mut config = SetupAllConfig::self_contained("intel");
        config.work_dir = work_dir;
        config.fpt_exe_override = Some(fpt_cmd);
        config.base_rom = base_rom;
        config.backup_rom_compare = backup_compare;
        config.fv_offset = fv_offset;
        config.esp_root_override = Some(esp_dir.clone());
        config.reboot_program = "cmd.exe".to_string();
        config.reboot_args = vec!["/C".to_string(), reboot_cmd.display().to_string()];
        config.require_elevation = false;

        MockSetupFixture {
            root,
            config,
            embedded,
            esp_dir,
            spi_backing,
            trace_log,
        }
    }

    #[test]
    fn dry_run_is_default_never_mutates_and_calls_no_external_scripts() {
        assert_eq!(ExecMode::default(), ExecMode::DryRun);
        let default_cfg = SetupAllConfig::self_contained("intel");
        assert_eq!(
            SETUP_REBOOT_COMMAND_DISPLAY,
            r#"shutdown /r /t 5 /c "palepale-v Setup All complete""#
        );
        assert_eq!(
            default_cfg.reboot_args.last().map(String::as_str),
            Some("palepale-v Setup All complete")
        );
        assert_eq!(
            default_cfg.reboot_command_display(),
            SETUP_REBOOT_COMMAND_DISPLAY
        );
        let fx = make_mock_fixture("dry_run", 16384, true, None, false);

        let plan = plan_setup_all(&fx.config, Some(&fx.embedded)).expect("dry-run plan succeeds");
        assert_eq!(plan.mode, ExecMode::DryRun);
        assert!(plan.bootmgfw_untouched);
        assert_eq!(plan.steps.len(), 5);
        assert_eq!(plan.child_mode, ChildImageMode::IbPayload);
        assert_eq!(plan.child_source, "embedded:uefi-boot-ib-payload.efi");
        assert_eq!(plan.esp_child_rel_path, JONAS_CHILD_REL_PATH);
        assert_eq!(plan.esp_attachment_rel_path, IB_HVA_REL_PATH);
        assert!(plan.commands.iter().any(|c| c.contains("[in-process]")));
        assert!(plan.commands.iter().any(|c| c.contains("-BIOS")));
        assert!(plan.commands.iter().any(|c| c.contains("jonas.cnt")));
        assert!(plan.commands.iter().all(|c| !c.to_ascii_lowercase().contains("bootmgfw")));
        for forbidden in ["fv_scan.py", "fv_patch.py", "apply.ps1", "python", "powershell"] {
            assert!(
                plan.commands
                    .iter()
                    .all(|c| !c.to_ascii_lowercase().contains(forbidden)),
                "dry-run plan must never invoke external script/interpreter '{forbidden}': {:?}",
                plan.commands
            );
        }

        let mut events = Vec::new();
        let outcome = run_setup_all(
            &fx.config,
            Some(&fx.embedded),
            ExecMode::default(),
            |ev| events.push(ev),
        );
        assert!(outcome.is_ok());
        assert_eq!(outcome.mode, ExecMode::DryRun);
        assert_eq!(outcome.completed_steps, ALL_SETUP_STEPS.to_vec());
        assert!(!fx.config.work_dir.exists());
        assert!(!fx.trace_log.exists());
        assert!(fx.esp_dir.join("EFI").join("BOOT").join("jonas.cnt").exists());
    }

    #[test]
    fn full_self_contained_live_dump_pipeline_runs_in_process_fv_and_stages_esp() {
        let fx = make_mock_fixture("full_live", 16384, true, None, false);
        let mut events = Vec::new();
        let outcome = run_setup_all(
            &fx.config,
            Some(&fx.embedded),
            ExecMode::Execute,
            |ev| events.push(ev),
        );

        assert!(
            outcome.is_ok(),
            "expected full self-contained pipeline to succeed, got failure: {:?}",
            outcome.failure
        );
        assert_eq!(outcome.completed_steps, ALL_SETUP_STEPS.to_vec());
        assert_eq!(outcome.verified_artifacts.len(), 4);

        // Verify execution order: live FPT -D -> in-process FV patch -> FPT -F -> FPT -D -> reboot
        let trace = fs::read_to_string(&fx.trace_log).expect("read trace log");
        let trace_lines: Vec<&str> = trace.lines().collect();
        assert_eq!(trace_lines, vec!["fpt:-D", "fpt:-F", "fpt:-D", "reboot"]);

        // Verify patched BIOS written to mock SPI backing contains a VALID FV with 2 FFS files!
        let written_bios = fs::read(&fx.spi_backing).unwrap();
        let fv_slice = &written_bios[0x2000..0x2000 + 16384];
        let ver = verify_fv(fv_slice).expect("verify flashed FV");
        assert!(ver.overall_valid, "flashed FV errors: {:?}", ver.errors);
        assert_eq!(ver.entries.len(), 2, "original driver + inserted jonas_dxe_rust");

        // Verify untouched live backup was saved
        assert!(fx.config.work_dir.join("bios_region_orig.backup.bin").is_file());

        // Verify Step 4 removed stale attempt file and staged verified embedded ib-payload child + \ib-hva.dll
        assert!(!fx.esp_dir.join("EFI").join("BOOT").join("jonas.cnt").exists());
        let staged_child = fs::read(fx.esp_dir.join("EFI").join("BOOT").join("jonas.efi")).unwrap();
        assert_eq!(staged_child, fx.embedded.uefi_boot_ib_payload.bytes);
        assert_ne!(staged_child, fx.embedded.uefi_boot_standalone.bytes);
        assert_eq!(
            fs::read(fx.esp_dir.join("ib-hva.dll")).unwrap(),
            fx.embedded.hva_intel.bytes
        );
        assert!(
            !fx.esp_dir
                .join("EFI")
                .join("hyper-reV")
                .join("hyperv-attachment.dll")
                .exists(),
            "default Setup All must stage attachment at \\ib-hva.dll, not \\EFI\\hyper-reV\\hyperv-attachment.dll"
        );

        // Confirm zero external scripts appear in recorded commands
        for forbidden in ["fv_scan.py", "fv_patch.py", "apply.ps1", "python", "powershell"] {
            assert!(
                outcome
                    .commands
                    .iter()
                    .all(|c| !c.to_ascii_lowercase().contains(forbidden)),
                "executed commands must never call '{forbidden}': {:?}",
                outcome.commands
            );
        }
    }

    #[test]
    fn full_base_rom_pipeline_slices_ifd_bios_region_and_verifies_readback() {
        let fx = make_mock_fixture("full_rom", 16384, false, None, false);
        let outcome = run_setup_all(&fx.config, Some(&fx.embedded), ExecMode::Execute, |_| {});
        assert!(outcome.is_ok(), "failure: {:?}", outcome.failure);
        assert_eq!(outcome.completed_steps, ALL_SETUP_STEPS.to_vec());
        assert_eq!(outcome.verified_artifacts.len(), 5);

        // In base_rom mode, FPT is only invoked for write (-F) and readback (-D)
        let trace = fs::read_to_string(&fx.trace_log).unwrap();
        assert_eq!(trace.lines().collect::<Vec<_>>(), vec!["fpt:-F", "fpt:-D", "reboot"]);
        // BIOS region slice length matches FLREG1 (0x4000..=0xFFFF = 0xC000)
        assert_eq!(fs::read(&fx.spi_backing).unwrap().len(), 0xC000);
    }

    #[test]
    fn step1_checksum_mismatch_stops_all_remaining_steps() {
        let mut fx = make_mock_fixture("step1_bad_sha", 16384, true, None, false);
        fx.config
            .expected_sha256
            .push(("driver_efi".to_string(), "0".repeat(64)));

        let outcome = run_setup_all(&fx.config, Some(&fx.embedded), ExecMode::Execute, |_| {});
        assert!(!outcome.is_ok());
        assert!(outcome.completed_steps.is_empty());
        let fail = outcome.failure.expect("step 1 failure");
        assert_eq!(fail.step, SetupStepId::VerifyArtifacts);
        assert_eq!(fail.step_index, 1);
        assert!(fail.reason.contains("SHA-256 mismatch"));
        assert_eq!(fail.skipped_steps.len(), 4);
        assert!(!fx.trace_log.exists());
        assert!(fx.esp_dir.join("EFI").join("BOOT").join("jonas.cnt").exists());
    }

    #[test]
    fn step2_in_process_size_gate_failure_stops_flash_esp_and_reboot() {
        // Use a tiny 4096 B FV and an oversized 4000 B driver override -> guaranteed size-gate abort
        let mut fx = make_mock_fixture("step2_size_gate", 4096, false, None, false);
        let mut big_drv = make_minimal_pe32plus(11, None);
        big_drv.resize(4000, 0x90);
        let big_path = fx.root.join("big_driver.efi");
        fs::write(&big_path, &big_drv).unwrap();
        fx.config.driver_efi_override = Some(big_path);

        let outcome = run_setup_all(&fx.config, Some(&fx.embedded), ExecMode::Execute, |_| {});
        assert!(!outcome.is_ok());
        assert_eq!(outcome.completed_steps, vec![SetupStepId::VerifyArtifacts]);
        let fail = outcome.failure.expect("step 2 size-gate failure");
        assert_eq!(fail.step, SetupStepId::FirmwareInsert);
        assert_eq!(fail.step_index, 2);
        assert!(fail.reason.contains("ABORT [size-gate]"), "reason: {}", fail.reason);
        assert!(fail.reason.contains("deficit="), "reason: {}", fail.reason);
        assert_eq!(fail.skipped_steps.len(), 3);
        assert!(!fx.trace_log.exists(), "FPT and reboot must NEVER run on Step 2 failure");
        assert!(fx.esp_dir.join("EFI").join("BOOT").join("jonas.cnt").exists());
    }

    #[test]
    fn step3_readback_mismatch_stops_esp_and_reboot() {
        let fx = make_mock_fixture("step3_readback_diff", 16384, false, None, true);
        let outcome = run_setup_all(&fx.config, Some(&fx.embedded), ExecMode::Execute, |_| {});

        assert!(!outcome.is_ok());
        assert_eq!(
            outcome.completed_steps,
            vec![SetupStepId::VerifyArtifacts, SetupStepId::FirmwareInsert]
        );
        let fail = outcome.failure.expect("step 3 readback failure");
        assert_eq!(fail.step, SetupStepId::FlashAndVerify);
        assert_eq!(fail.step_index, 3);
        assert!(fail.reason.contains("mismatch"), "reason: {}", fail.reason);
        assert_eq!(fail.skipped_steps.len(), 2);

        let trace = fs::read_to_string(&fx.trace_log).unwrap();
        assert!(!trace.contains("reboot"));
        assert!(fx.esp_dir.join("EFI").join("BOOT").join("jonas.cnt").exists());
        assert!(!fx.esp_dir.join("EFI").join("BOOT").join("jonas.efi").exists());
    }

    #[test]
    fn step3_fpt_write_failure_stops_readback_esp_and_reboot() {
        let fx = make_mock_fixture("step3_fpt_write_fail", 16384, false, Some("fpt_write"), false);
        let outcome = run_setup_all(&fx.config, Some(&fx.embedded), ExecMode::Execute, |_| {});

        assert!(!outcome.is_ok());
        assert_eq!(
            outcome.completed_steps,
            vec![SetupStepId::VerifyArtifacts, SetupStepId::FirmwareInsert]
        );
        let fail = outcome.failure.expect("step 3 write failure");
        assert_eq!(fail.step, SetupStepId::FlashAndVerify);
        assert_eq!(fail.exit_code, Some(28));
        assert!(
            fail.output_lines
                .iter()
                .any(|l| l.contains("Error 280: BIOS region write protected")),
            "expected FPT stderr: {:?}",
            fail.output_lines
        );
        assert_eq!(fail.skipped_steps.len(), 2);
        let trace = fs::read_to_string(&fx.trace_log).unwrap();
        let lines: Vec<&str> = trace.lines().collect();
        assert_eq!(lines, vec!["fpt:-F"]);
        assert!(fx.esp_dir.join("EFI").join("BOOT").join("jonas.cnt").exists());
    }

    #[test]
    fn step5_reboot_failure_reports_final_step_with_no_skipped_steps() {
        let fx = make_mock_fixture("step5_reboot_fail", 16384, false, Some("reboot"), false);
        let outcome = run_setup_all(&fx.config, Some(&fx.embedded), ExecMode::Execute, |_| {});

        assert!(!outcome.is_ok());
        assert_eq!(
            outcome.completed_steps,
            vec![
                SetupStepId::VerifyArtifacts,
                SetupStepId::FirmwareInsert,
                SetupStepId::FlashAndVerify,
                SetupStepId::StageEsp,
            ]
        );
        let fail = outcome.failure.expect("step 5 failure");
        assert_eq!(fail.step, SetupStepId::Reboot);
        assert_eq!(fail.exit_code, Some(5));
        assert!(fail.skipped_steps.is_empty());
        let report = fail.format_report();
        assert!(report.contains("[FAIL] Step [5/5]"));
        assert!(report.contains("[STOP] Halted Setup All at final step."));
    }

    #[test]
    fn revert_setup_all_esp_defaults_to_dry_run_and_removes_staged_files_on_execute() {
        let fx = make_mock_fixture("revert_esp", 16384, true, None, false);
        let jonas = fx.esp_dir.join("EFI").join("BOOT").join("jonas.efi");
        let hva = fx.esp_dir.join("ib-hva.dll");
        let bootmgfw = fx
            .esp_dir
            .join("EFI")
            .join("Microsoft")
            .join("Boot")
            .join("bootmgfw.efi");
        fs::create_dir_all(bootmgfw.parent().unwrap()).unwrap();
        fs::write(&jonas, b"child").unwrap();
        fs::write(&hva, b"hva").unwrap();
        fs::write(&bootmgfw, b"ms-bootmgfw").unwrap();

        let dry = revert_setup_all_esp(ExecMode::DryRun, Some(&fx.esp_dir)).expect("dry-run revert");
        assert!(dry.iter().all(|c| !c.to_ascii_lowercase().contains("bootmgfw")));
        assert!(jonas.exists());
        assert!(hva.exists());

        let exec =
            revert_setup_all_esp(ExecMode::Execute, Some(&fx.esp_dir)).expect("execute revert");
        assert!(!exec.is_empty());
        assert!(!jonas.exists());
        assert!(!hva.exists());
        assert!(!fx.esp_dir.join("EFI").join("BOOT").join("jonas.cnt").exists());
        assert_eq!(fs::read(&bootmgfw).unwrap(), b"ms-bootmgfw");
    }

    #[test]
    fn parse_ifd_and_compare_buffers_helpers() {
        let rom = make_synthetic_rom_with_fv(0x6000, 16384);
        let range = parse_ifd_bios_region(&rom).expect("valid synthetic IFD");
        assert_eq!(range.base, 0x4000);
        assert_eq!(range.limit, 0xFFFF);
        assert_eq!(range.length, 0xC000);

        assert!(compare_buffers_exact(b"abcdef", b"abcdef").is_ok());
        let mm = compare_buffers_exact(b"abcdef", b"abXdeY").expect_err("diff detected");
        assert_eq!(mm.first_diff_offset, 2);
        assert_eq!(mm.expected_byte, Some(b'c'));
        assert_eq!(mm.actual_byte, Some(b'X'));
        assert_eq!(mm.total_diff_bytes, 2);
    }

    #[test]
    fn sidecar_sha256_parsing_and_step1_enforcement() {
        let digest = "a".repeat(64);
        assert_eq!(
            parse_sha256_sidecar(&format!("# comment\n  {digest}  *jonas.efi\n")),
            Some(digest.clone())
        );
        assert_eq!(parse_sha256_sidecar("not-a-hash"), None);

        let mut fx = make_mock_fixture("sidecar_chk", 16384, false, None, false);
        let drv_path = fx.root.join("override_jonas.efi");
        fs::write(&drv_path, fx.embedded.jonas_dxe_efi.bytes).unwrap();
        fx.config.driver_efi_override = Some(drv_path.clone());

        let mut sidecar_os = drv_path.as_os_str().to_os_string();
        sidecar_os.push(".sha256");
        let sidecar_path = PathBuf::from(sidecar_os);

        let actual_hex = sha256_hex(&sha256(fx.embedded.jonas_dxe_efi.bytes));
        fs::write(&sidecar_path, format!("{actual_hex}  override_jonas.efi\n")).unwrap();
        let ok = run_setup_all(&fx.config, Some(&fx.embedded), ExecMode::Execute, |_| {});
        assert!(ok.is_ok(), "matching sidecar must pass: {:?}", ok.failure);

        fs::write(&sidecar_path, format!("{}  override_jonas.efi\n", "f".repeat(64))).unwrap();
        let bad = run_setup_all(&fx.config, Some(&fx.embedded), ExecMode::Execute, |_| {});
        assert!(!bad.is_ok());
        let fail = bad.failure.expect("sidecar mismatch");
        assert_eq!(fail.step, SetupStepId::VerifyArtifacts);
        assert!(fail.reason.contains("SHA-256 mismatch"));
    }

    #[test]
    fn default_pipeline_selects_ib_payload_child_and_stages_ib_hva_dll() {
        let fx = make_mock_fixture("ib_payload_default", 16384, true, None, false);

        assert_eq!(fx.config.child_mode, ChildImageMode::IbPayload);
        let chosen = fx.config.selected_embedded_child(&fx.embedded);
        assert_eq!(chosen.name, "uefi-boot-ib-payload.efi");
        assert_eq!(chosen.child_mode, Some(ChildImageMode::IbPayload));

        let plan = plan_setup_all(&fx.config, Some(&fx.embedded)).expect("default plan");
        assert_eq!(plan.child_mode, ChildImageMode::IbPayload);
        assert_eq!(plan.child_source, "embedded:uefi-boot-ib-payload.efi");
        assert_eq!(plan.esp_child_rel_path, r"\EFI\BOOT\jonas.efi");
        assert_eq!(plan.esp_attachment_rel_path, r"\ib-hva.dll");
        assert!(
            plan.commands
                .iter()
                .any(|c| c.contains("embedded:uefi-boot-ib-payload.efi") && c.contains(r"\EFI\BOOT\jonas.efi")),
            "dry-run plan must stage ib-payload child to \\EFI\\BOOT\\jonas.efi: {:?}",
            plan.commands
        );
        assert!(
            plan.commands
                .iter()
                .any(|c| c.contains("embedded:hyperv-attachment.dll") && c.contains(r"\ib-hva.dll")),
            "dry-run plan must stage attachment to \\ib-hva.dll: {:?}",
            plan.commands
        );
        assert!(
            plan.commands
                .iter()
                .all(|c| !c.contains("uefi-boot-standalone.efi")),
            "default Setup All must never reference standalone child image: {:?}",
            plan.commands
        );

        let outcome = run_setup_all(&fx.config, Some(&fx.embedded), ExecMode::Execute, |_| {});
        assert!(outcome.is_ok(), "pipeline failed: {:?}", outcome.failure);
        let child_digest = outcome
            .verified_artifacts
            .iter()
            .find(|d| d.role == "child_efi")
            .expect("child_efi digest");
        assert_eq!(child_digest.source, "embedded:uefi-boot-ib-payload.efi");
        assert!(child_digest.detail.contains("mode=ib-payload"));
        assert!(child_digest.detail.contains(r"hva_path=\ib-hva.dll"));

        let staged_child_path = fx.esp_dir.join("EFI").join("BOOT").join("jonas.efi");
        let staged_att_path = fx.esp_dir.join("ib-hva.dll");
        assert_eq!(
            staged_att_path.file_name().and_then(|s| s.to_str()),
            Some("ib-hva.dll")
        );
        assert_eq!(
            fs::read(&staged_child_path).unwrap(),
            fx.embedded.uefi_boot_ib_payload.bytes
        );
        assert_ne!(
            fs::read(&staged_child_path).unwrap(),
            fx.embedded.uefi_boot_standalone.bytes
        );
        assert_eq!(
            fs::read(&staged_att_path).unwrap(),
            fx.embedded.hva_intel.bytes
        );
    }

    #[test]
    fn standalone_child_cannot_be_written_to_jonas_efi_and_requires_deliberate_opt_in() {
        // 1. Selecting standalone child_mode while targeting \EFI\BOOT\jonas.efi must fail fast.
        let mut fx = make_mock_fixture("block_standalone_jonas", 16384, true, None, false);
        fx.config.child_mode = ChildImageMode::Standalone;
        assert_eq!(fx.config.esp_child_rel_path, JONAS_CHILD_REL_PATH);

        let plan_err = plan_setup_all(&fx.config, Some(&fx.embedded))
            .expect_err("plan_setup_all must refuse writing standalone child to \\EFI\\BOOT\\jonas.efi");
        assert!(plan_err.contains("refusing to stage"));

        let exec_outcome = run_setup_all(&fx.config, Some(&fx.embedded), ExecMode::Execute, |_| {});
        assert!(!exec_outcome.is_ok());
        assert_eq!(
            exec_outcome.failure.as_ref().map(|f| f.step),
            Some(SetupStepId::VerifyArtifacts)
        );
        assert!(!fx.esp_dir.join("EFI").join("BOOT").join("jonas.efi").exists());
        assert!(!fx.trace_log.exists());

        // 2. Passing standalone bytes via child_efi_override targeting \EFI\BOOT\jonas.efi must also fail fast.
        let mut fx_ov = make_mock_fixture("block_standalone_override", 16384, true, None, false);
        let standalone_path = fx_ov.root.join("standalone_override.efi");
        fs::write(&standalone_path, fx_ov.embedded.uefi_boot_standalone.bytes).unwrap();
        fx_ov.config.child_efi_override = Some(standalone_path);

        assert!(plan_setup_all(&fx_ov.config, Some(&fx_ov.embedded)).is_err());
        let ov_outcome = run_setup_all(&fx_ov.config, Some(&fx_ov.embedded), ExecMode::Execute, |_| {});
        assert!(!ov_outcome.is_ok());
        assert!(!fx_ov.esp_dir.join("EFI").join("BOOT").join("jonas.efi").exists());

        // 3. Deliberate opt-in via `with_standalone_child_opt_in()` retargets away from \EFI\BOOT\jonas.efi.
        let mut fx_opt = make_mock_fixture("standalone_opt_in", 16384, true, None, false);
        fx_opt.config = fx_opt.config.clone().with_standalone_child_opt_in();
        assert_eq!(fx_opt.config.child_mode, ChildImageMode::Standalone);
        assert_eq!(fx_opt.config.esp_child_rel_path, crate::bcd::LOADER_REL_PATH);
        assert!(!is_jonas_child_rel_path(&fx_opt.config.esp_child_rel_path));

        let opt_plan =
            plan_setup_all(&fx_opt.config, Some(&fx_opt.embedded)).expect("opt-in standalone plan");
        assert_eq!(opt_plan.child_mode, ChildImageMode::Standalone);
        assert_eq!(opt_plan.child_source, "embedded:uefi-boot-standalone.efi");
        assert_eq!(opt_plan.esp_child_rel_path, crate::bcd::LOADER_REL_PATH);
        assert_eq!(opt_plan.esp_attachment_rel_path, STANDALONE_HVA_REL_PATH);
        assert!(opt_plan.notes.iter().any(|n| n.contains("OPT-IN ONLY")));

        let opt_out = run_setup_all(&fx_opt.config, Some(&fx_opt.embedded), ExecMode::Execute, |_| {});
        assert!(opt_out.is_ok(), "opt-in standalone failed: {:?}", opt_out.failure);
        assert!(!fx_opt.esp_dir.join("EFI").join("BOOT").join("jonas.efi").exists());
        assert_eq!(
            fs::read(
                fx_opt
                    .esp_dir
                    .join("EFI")
                    .join("hyper-reV")
                    .join("uefi-boot-standalone.efi")
            )
            .unwrap(),
            fx_opt.embedded.uefi_boot_standalone.bytes
        );
        assert_eq!(
            fs::read(
                fx_opt
                    .esp_dir
                    .join("EFI")
                    .join("hyper-reV")
                    .join("hyperv-attachment.dll")
            )
            .unwrap(),
            fx_opt.embedded.hva_intel.bytes
        );
    }

    #[test]
    fn existing_identical_driver_in_fv_is_up_to_date_and_continues_pipeline() {
        let fx = make_mock_fixture("idem_identical", 16384, true, None, false);

        // Run 1: fresh install into mock SPI backing
        let run1 = run_setup_all(&fx.config, Some(&fx.embedded), ExecMode::Execute, |_| {});
        assert!(run1.is_ok(), "first run must succeed: {:?}", run1.failure);
        assert_eq!(run1.completed_steps, ALL_SETUP_STEPS.to_vec());

        let bios_after_run1 = fs::read(&fx.spi_backing).unwrap();
        let fv_after_run1 = bios_after_run1[0x2000..0x2000 + 16384].to_vec();
        let ver1 = verify_fv(&fv_after_run1).expect("verify FV after run 1");
        assert!(ver1.overall_valid, "run 1 FV errors: {:?}", ver1.errors);
        assert_eq!(ver1.entries.len(), 2);

        // Direct FV-layer check: identical driver reports AlreadyUpToDate with 0 changed bytes
        let (fv_recheck, recheck_sum) = insert_driver_in_fv(
            &fv_after_run1,
            fx.embedded.jonas_dxe_efi.bytes,
            None,
            fx.config.depex_mode,
        )
        .expect("identical driver must not fail");
        assert_eq!(recheck_sum.action, FvInsertAction::AlreadyUpToDate);
        assert_eq!(recheck_sum.changed_bytes, 0);
        assert_eq!(fv_recheck, fv_after_run1);

        // Reset ESP artifacts + stale attempt file + trace log to verify Run 2 executes Steps 3-5
        let stale_cnt = fx.esp_dir.join("EFI").join("BOOT").join("jonas.cnt");
        fs::write(&stale_cnt, b"2").unwrap();
        let _ = fs::remove_file(fx.esp_dir.join("EFI").join("BOOT").join("jonas.efi"));
        let _ = fs::remove_file(fx.esp_dir.join("ib-hva.dll"));
        let _ = fs::remove_file(&fx.trace_log);

        // Run 2: same pipeline against SPI backing that already contains the identical driver
        let mut events = Vec::new();
        let run2 = run_setup_all(
            &fx.config,
            Some(&fx.embedded),
            ExecMode::Execute,
            |ev| events.push(ev),
        );
        assert!(
            run2.is_ok(),
            "second run with identical driver must not fail: {:?}",
            run2.failure
        );
        assert!(run2.failure.is_none());
        assert_eq!(run2.completed_steps, ALL_SETUP_STEPS.to_vec());
        assert!(
            events.iter().all(|e| !matches!(e, SetupEvent::StepFailed(_))),
            "identical path must emit zero StepFailed events"
        );
        assert!(
            events.iter().any(|e| matches!(
                e,
                SetupEvent::Info { step: SetupStepId::FirmwareInsert, message }
                if message.to_ascii_lowercase().contains("already up to date")
                    && message.contains(&recheck_sum.guid_string)
            )),
            "streamed output must clearly report already up to date: {events:?}"
        );
        assert!(
            events.iter().any(|e| matches!(
                e,
                SetupEvent::StepSucceeded { step: SetupStepId::FirmwareInsert, summary }
                if summary.to_ascii_lowercase().contains("already up to date")
            )),
            "Step 2 StepSucceeded summary must clearly report already up to date"
        );

        // Steps 3 (write + readback compare), 4 (ESP staging + stale cnt cleanup), and 5 (reboot) all ran
        let trace2 = fs::read_to_string(&fx.trace_log).expect("read run 2 trace log");
        assert_eq!(
            trace2.lines().collect::<Vec<_>>(),
            vec!["fpt:-D", "fpt:-F", "fpt:-D", "reboot"]
        );
        let bios_after_run2 = fs::read(&fx.spi_backing).unwrap();
        assert_eq!(
            bios_after_run2, bios_after_run1,
            "BIOS image must remain byte-for-byte identical after up-to-date run"
        );
        let ver2 = verify_fv(&bios_after_run2[0x2000..0x2000 + 16384]).expect("verify FV after run 2");
        assert!(ver2.overall_valid, "run 2 FV errors: {:?}", ver2.errors);
        assert_eq!(ver2.entries.len(), 2, "must not duplicate existing driver entry");
        assert!(!stale_cnt.exists(), "Step 4 must remove stale jonas.cnt");
        assert_eq!(
            fs::read(fx.esp_dir.join("EFI").join("BOOT").join("jonas.efi")).unwrap(),
            fx.embedded.uefi_boot_ib_payload.bytes
        );
        assert_eq!(
            fs::read(fx.esp_dir.join("ib-hva.dll")).unwrap(),
            fx.embedded.hva_intel.bytes
        );
    }

    #[test]
    fn existing_differing_driver_in_fv_is_replaced_and_continues_pipeline() {
        // Case A: same explicit driver GUID, differing size and PE payload bytes (larger, then smaller)
        let mut fx = make_mock_fixture("idem_replace_pe", 16384, true, None, false);
        let explicit_guid_str = "22222222-3333-4444-5555-666666666666";
        let explicit_guid = parse_guid(explicit_guid_str).unwrap();
        fx.config.driver_guid = Some(explicit_guid_str.to_string());

        let run1 = run_setup_all(&fx.config, Some(&fx.embedded), ExecMode::Execute, |_| {});
        assert!(run1.is_ok(), "initial install must succeed: {:?}", run1.failure);
        let bios_v1 = fs::read(&fx.spi_backing).unwrap();
        let fv_v1 = &bios_v1[0x2000..0x2000 + 16384];
        let ver_v1 = verify_fv(fv_v1).unwrap();
        assert!(ver_v1.overall_valid);
        assert_eq!(ver_v1.entries.len(), 2);
        let orig_d1 = ver_v1.entries[0].clone();
        let orig_d1_bytes = fv_v1[orig_d1.offset..orig_d1.offset + orig_d1.size].to_vec();

        // Build a larger, modified PE32+ EFI_BOOT_SERVICE_DRIVER (v2) using the SAME GUID
        let mut drv_v2 = make_minimal_pe32plus(11, None);
        drv_v2.resize(768, 0xCC);
        drv_v2[0x120] = 0x42;
        let drv_v2_path = fx.root.join("jonas_v2.efi");
        fs::write(&drv_v2_path, &drv_v2).unwrap();
        fx.config.driver_efi_override = Some(drv_v2_path);

        let stale_cnt = fx.esp_dir.join("EFI").join("BOOT").join("jonas.cnt");
        fs::write(&stale_cnt, b"3").unwrap();
        let _ = fs::remove_file(fx.esp_dir.join("EFI").join("BOOT").join("jonas.efi"));
        let _ = fs::remove_file(fx.esp_dir.join("ib-hva.dll"));
        let _ = fs::remove_file(&fx.trace_log);

        let mut events = Vec::new();
        let run2 = run_setup_all(
            &fx.config,
            Some(&fx.embedded),
            ExecMode::Execute,
            |ev| events.push(ev),
        );
        assert!(
            run2.is_ok(),
            "replacement run with differing driver must not fail: {:?}",
            run2.failure
        );
        assert!(run2.failure.is_none());
        assert_eq!(run2.completed_steps, ALL_SETUP_STEPS.to_vec());
        assert!(
            events.iter().all(|e| !matches!(e, SetupEvent::StepFailed(_))),
            "replacement path must emit zero StepFailed events"
        );
        assert!(
            events.iter().any(|e| matches!(
                e,
                SetupEvent::Info { step: SetupStepId::FirmwareInsert, message }
                if message.contains("Replaced existing DXE driver")
                    && message.contains(explicit_guid_str)
            )),
            "streamed output must clearly report in-place replacement: {events:?}"
        );

        let trace2 = fs::read_to_string(&fx.trace_log).unwrap();
        assert_eq!(
            trace2.lines().collect::<Vec<_>>(),
            vec!["fpt:-D", "fpt:-F", "fpt:-D", "reboot"]
        );

        let bios_v2 = fs::read(&fx.spi_backing).unwrap();
        assert_ne!(bios_v2, bios_v1, "replaced BIOS image must differ from v1");
        let fv_v2 = &bios_v2[0x2000..0x2000 + 16384];
        let ver_v2 = verify_fv(fv_v2).expect("verify FV after replacement");
        assert!(ver_v2.overall_valid, "replaced FV errors: {:?}", ver_v2.errors);
        assert_eq!(ver_v2.entries.len(), 2, "old record removed and new record inserted without duplicates");
        // Pre-existing unrelated entry stays at its exact original offset and bytes
        assert_eq!(ver_v2.entries[0].offset, orig_d1.offset);
        assert_eq!(ver_v2.entries[0].size, orig_d1.size);
        assert_eq!(
            &fv_v2[orig_d1.offset..orig_d1.offset + orig_d1.size],
            orig_d1_bytes.as_slice()
        );
        // New driver record matches v2 PE payload and SFS DEPEX exactly
        let replaced_entry = &ver_v2.entries[1];
        assert_eq!(replaced_entry.name_guid, explicit_guid);
        let expected_v2_body = wrap_driver_as_sections(&drv_v2, DepexMode::Sfs).unwrap();
        assert_eq!(replaced_entry.size, fv::FFS_HEADER_SIZE + expected_v2_body.len());
        assert_eq!(
            &fv_v2[replaced_entry.offset + fv::FFS_HEADER_SIZE
                ..replaced_entry.offset + replaced_entry.size],
            expected_v2_body.as_slice()
        );
        assert!(!stale_cnt.exists());
        assert_eq!(
            fs::read(fx.esp_dir.join("EFI").join("BOOT").join("jonas.efi")).unwrap(),
            fx.embedded.uefi_boot_ib_payload.bytes
        );
        assert_eq!(
            fs::read(fx.esp_dir.join("ib-hva.dll")).unwrap(),
            fx.embedded.hva_intel.bytes
        );

        // Shrinking back to the smaller v1 driver reclaims trailing erased space cleanly
        fx.config.driver_efi_override = None;
        let run3 = run_setup_all(&fx.config, Some(&fx.embedded), ExecMode::Execute, |_| {});
        assert!(run3.is_ok(), "smaller replacement must succeed: {:?}", run3.failure);
        let bios_v3 = fs::read(&fx.spi_backing).unwrap();
        let fv_v3 = &bios_v3[0x2000..0x2000 + 16384];
        let ver_v3 = verify_fv(fv_v3).unwrap();
        assert!(ver_v3.overall_valid, "shrunk replacement FV errors: {:?}", ver_v3.errors);
        assert_eq!(ver_v3.entries.len(), 2);
        assert_eq!(ver_v3.non_erased_trailing, 0);
        assert!(ver_v3.free_bytes > ver_v2.free_bytes);

        // Same-size PE payload mutation (identical FFS size and DEPEX, 1 PE byte changed) must also replace
        let mut drv_same_size = fx.embedded.jonas_dxe_efi.bytes.to_vec();
        let last_idx = drv_same_size.len() - 1;
        drv_same_size[last_idx] ^= 0x5A;
        let same_size_path = fx.root.join("jonas_same_size.efi");
        fs::write(&same_size_path, &drv_same_size).unwrap();
        fx.config.driver_efi_override = Some(same_size_path);
        let mut same_size_events = Vec::new();
        let run4 = run_setup_all(
            &fx.config,
            Some(&fx.embedded),
            ExecMode::Execute,
            |ev| same_size_events.push(ev),
        );
        assert!(run4.is_ok(), "same-size PE replacement must succeed: {:?}", run4.failure);
        assert!(same_size_events.iter().any(|e| matches!(
            e,
            SetupEvent::Info { step: SetupStepId::FirmwareInsert, message }
            if message.contains("Replaced existing DXE driver")
                && message.contains("PE32 payload bytes differ")
        )));
        let bios_v4 = fs::read(&fx.spi_backing).unwrap();
        let fv_v4 = &bios_v4[0x2000..0x2000 + 16384];
        let ver_v4 = verify_fv(fv_v4).unwrap();
        assert!(ver_v4.overall_valid);
        assert_eq!(ver_v4.entries.len(), 2);
        let expected_v4_body = wrap_driver_as_sections(&drv_same_size, DepexMode::Sfs).unwrap();
        assert_eq!(
            &fv_v4[ver_v4.entries[1].offset + fv::FFS_HEADER_SIZE
                ..ver_v4.entries[1].offset + ver_v4.entries[1].size],
            expected_v4_body.as_slice()
        );

        // Case B: same PE bytes (same sha256-derived GUID), differing DEPEX section (None -> Sfs)
        let mut fx_depex = make_mock_fixture("idem_replace_depex", 16384, true, None, false);
        fx_depex.config.depex_mode = DepexMode::None;
        let depex_run1 =
            run_setup_all(&fx_depex.config, Some(&fx_depex.embedded), ExecMode::Execute, |_| {});
        assert!(depex_run1.is_ok(), "initial DepexMode::None install must succeed");

        let _ = fs::remove_file(&fx_depex.trace_log);
        fx_depex.config.depex_mode = DepexMode::Sfs;
        let mut depex_events = Vec::new();
        let depex_run2 = run_setup_all(
            &fx_depex.config,
            Some(&fx_depex.embedded),
            ExecMode::Execute,
            |ev| depex_events.push(ev),
        );
        assert!(
            depex_run2.is_ok(),
            "DEPEX upgrade replacement must not fail: {:?}",
            depex_run2.failure
        );
        assert_eq!(depex_run2.completed_steps, ALL_SETUP_STEPS.to_vec());
        assert!(
            depex_events.iter().any(|e| matches!(
                e,
                SetupEvent::Info { step: SetupStepId::FirmwareInsert, message }
                if message.contains("Replaced existing DXE driver") && message.contains("DEPEX")
            )),
            "streamed output must report DEPEX replacement: {depex_events:?}"
        );
        let depex_bios = fs::read(&fx_depex.spi_backing).unwrap();
        let depex_fv = &depex_bios[0x2000..0x2000 + 16384];
        let depex_ver = verify_fv(depex_fv).unwrap();
        assert!(depex_ver.overall_valid, "DEPEX-replaced FV errors: {:?}", depex_ver.errors);
        assert_eq!(depex_ver.entries.len(), 2);
        let expected_sfs_body =
            wrap_driver_as_sections(fx_depex.embedded.jonas_dxe_efi.bytes, DepexMode::Sfs).unwrap();
        let upgraded_entry = &depex_ver.entries[1];
        assert_eq!(
            &depex_fv[upgraded_entry.offset + fv::FFS_HEADER_SIZE
                ..upgraded_entry.offset + upgraded_entry.size],
            expected_sfs_body.as_slice()
        );
    }
}
