//! Detection, dry-run planning, and gated execution for the Phase H
//! Secure-Chain (`insecure-boot` + `uefi-boot` `ib-payload`) deployment
//! profile.
//!
//! - [`detect_secure_chain`], [`detect_secure_chain_with_embedded`],
//!   [`plan_secure_chain_install`], [`plan_secure_chain_install_with_embedded`],
//!   and [`plan_secure_chain_revert`] remain strictly read-only / dry-run
//!   (`ExecMode::Execute` on the planners is rejected with
//!   `EXECUTE_USER_GATED_ERR`).
//! - [`execute_secure_chain_install`] and [`execute_secure_chain_revert`]
//!   perform gated orchestration of the shipped helpers (`ib-tcg-dump.exe`,
//!   `ib-install.exe`), genuine `bootmgfw.efi` backup verification, ESP staging
//!   of `\ib-hva.dll`, persistent `{fwbootmgr} displayorder` promotion (saving
//!   the prior order to `\ib-bootorder.sav`) plus one-shot `bootsequence`, and
//!   reboot/revert only when [`ExecMode::Execute`], explicit `confirm == true`,
//!   and all platform/input prerequisite gates hold.

use crate::bcd::{ExecMode, pick_unused_drive_letter};
use crate::detect::{detect, secure_boot_fast};
use crate::elevate::query_token_privilege_info;
use crate::embedded::{EmbeddedArtifacts, sha256};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Default distribution directory holding Phase H P3 compiled build artifacts.
pub const DEFAULT_SECURE_CHAIN_DIST: &str = r"C:\Users\Administrator\hyper-v-rs-securechain-dist";

/// ESP-relative path for the self-erasing Hyper-V attachment staged for
/// `uefi-boot` built with `--features ib-payload` (`crates/uefi-boot/src/hva/mod.rs`
/// `HVA_PATH_IB_PAYLOAD`).
pub const SECURE_CHAIN_HVA_REL_PATH: &str = r"\ib-hva.dll";

/// ESP-relative path where `ib-install.exe` stages `uefi-boot-ib-payload.efi`
/// and `ib-loader.efi` reads & wipes it (`secure-chain/crates/ib-loader/src/main.rs`
/// `PAYLOAD_NAME`).
pub const SECURE_CHAIN_PAYLOAD_REL_PATH: &str = r"\ib-load.efi";

/// ESP-relative path of the Windows Boot Manager (`secure-chain/crates/ib-loader/src/bootmgfw.rs`
/// `PATH` and `secure-chain/host/ib-install/src/esp.rs`).
pub const SECURE_CHAIN_BOOTMGFW_REL_PATH: &str = r"\EFI\Microsoft\Boot\bootmgfw.efi";

/// ESP-relative backup path of the original Windows Boot Manager
/// (`secure-chain/crates/ib-loader/src/bootmgfw.rs` `BACKUP`).
pub const SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH: &str = r"\ib-bootmgfw.efi";

/// ESP-relative path where `ib-install.exe` stages MokManager next to shim
/// (`secure-chain/crates/ib-loader/src/bootmgfw.rs` `MOK_MANAGER`).
pub const SECURE_CHAIN_MOK_MANAGER_REL_PATH: &str = r"\EFI\Microsoft\Boot\mmx64.efi";

/// ESP-relative path where `ib-install.exe` stages signed `ib-loader.efi` for shim
/// (`secure-chain/crates/ib-loader/src/bootmgfw.rs` `RENAMED_LOADER`).
pub const SECURE_CHAIN_LOADER_REL_PATH: &str = r"\EFI\Microsoft\Boot\grubx64.efi";

/// ESP-relative path of `ib-config.bin` (`secure-chain/crates/ib-config/src/lib.rs`
/// `FILE_NAME`).
pub const SECURE_CHAIN_CONFIG_REL_PATH: &str = r"\ib-config.bin";

/// ESP-relative path of `tcglog.ib` (`secure-chain/crates/ib-tcglog/src/lib.rs`
/// `FILE_NAME`).
pub const SECURE_CHAIN_TCGLOG_REL_PATH: &str = r"\tcglog.ib";

/// ESP-relative path of the Boot-1 -> Boot-2 flip marker wiped by `ib-loader.efi`.
pub const SECURE_CHAIN_FLIP_FLAG_REL_PATH: &str = r"\ib-flip.flg";

/// ESP-relative path where `ib-install.exe` stages the MOK DER certificate when
/// OS-runtime `MokNew`/`MokAuth` writes fail with `ERROR_WRITE_PROTECT`
/// (wiped by `ib-loader.efi` on Boot 2).
pub const SECURE_CHAIN_MOK_DER_REL_PATH: &str = r"\ib-mok.der";

/// ESP-relative path where Secure-Chain Execute persists the original
/// `{fwbootmgr} displayorder` entry list before promoting `{bootmgr}` to first
/// priority, so revert/rollback (or `ib-loader`) can restore the prior firmware
/// boot order. Never wiped mid-chain; cleaned up by revert/rollback only after
/// restoring the saved order.
pub const SECURE_CHAIN_BOOTORDER_SAV_REL_PATH: &str = r"\ib-bootorder.sav";

/// Minimum plausible byte size for a genuine Microsoft Windows Boot Manager
/// (`\EFI\Microsoft\Boot\bootmgfw.efi`).
///
/// Genuine Windows 10/11 `bootmgfw.efi` images are ~1.5–3.2 MB whereas signed
/// `shimx64.efi` is ~966 KB. Combined with an exact length + SHA-256 comparison
/// against the staged `shimx64.efi`, this prevents a prior half-deploy from
/// overwriting `\ib-bootmgfw.efi` with shim.
pub const MIN_GENUINE_BOOTMGFW_BYTES: u64 = 1_200_000;

/// Canonical Windows BCD GUID alias for `{bootmgr}` (`GUID_WINDOWS_BOOTMGR`).
const BCD_BOOTMGR_CANONICAL_GUID: &str = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}";

/// AMI Aptio `Setup` UEFI NVRAM variable GUID (`{EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9}`).
pub const AMI_SETUP_GUID: &str = "{EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9}";

/// Error returned whenever [`ExecMode::Execute`] is requested without explicit confirmation
/// (or on the read-only dry-run planners).
pub const EXECUTE_USER_GATED_ERR: &str =
    "secure-chain Execute is user-gated and not implemented in this build";

/// Default byte offset within the AMI `Setup` NVRAM variable for "TPM UEFI Spec Version"
/// (`secure-chain/host/ib-install/src/main.rs` `DEFAULT_TCG_SPEC_OFFSET`).
pub const DEFAULT_SETUP_OFFSET: u16 = 0x1B;

/// Sentinel `tcg_spec_offset` value selecting the lite compatibility profile
/// (`secure-chain/crates/ib-config/src/lib.rs` `LITE_PROFILE_SENTINEL`).
pub const LITE_PROFILE_SENTINEL: u16 = 0xFFFF;

/// Password written into `MokAuth` by `ib-install.exe` and prompted by `MokManager`
/// on next boot (`secure-chain/host/ib-install/src/mok.rs` `MOK_PASSWORD`).
pub const SECURE_CHAIN_MOK_PASSWORD: &str = "1234";

/// Shim 16 `SHIM_LOCK_GUID` owning `MokNew` / `MokAuth` UEFI NVRAM variables
/// (`secure-chain/host/ib-install/src/mok.rs` `SHIM_LOCK`).
pub const SECURE_CHAIN_SHIM_LOCK_GUID: &str = "{605DAB50-E046-4300-ABB6-3DD810DD8B23}";

/// Reboot command scheduled after confirmed Secure-Chain staging succeeds,
/// matching the standalone profile's 5-second `shutdown /r` mechanism.
pub const SECURE_CHAIN_REBOOT_COMMAND_DISPLAY: &str =
    r#"shutdown /r /t 5 /c "hyper-v-rs secure-chain one-shot boot""#;

/// Ordered ESP-relative paths staged by `ib-install.exe` and Secure-Chain Execute
/// that are cleaned up by revert/rollback (after restoring `bootmgfw.efi` from
/// backup and restoring any saved `{fwbootmgr} displayorder` from
/// `\ib-bootorder.sav`). Never wiped mid-chain during install.
pub const SECURE_CHAIN_STAGED_ESP_FILES: &[&str] = &[
    SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH,
    SECURE_CHAIN_PAYLOAD_REL_PATH,
    SECURE_CHAIN_HVA_REL_PATH,
    SECURE_CHAIN_CONFIG_REL_PATH,
    SECURE_CHAIN_TCGLOG_REL_PATH,
    SECURE_CHAIN_FLIP_FLAG_REL_PATH,
    SECURE_CHAIN_MOK_DER_REL_PATH,
    SECURE_CHAIN_BOOTORDER_SAV_REL_PATH,
    SECURE_CHAIN_MOK_MANAGER_REL_PATH,
    SECURE_CHAIN_LOADER_REL_PATH,
];

static SC_WORKDIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Expected compiled build artifacts in a Secure-Chain distribution bundle.
const BUILD_ARTIFACTS: &[&str] = &[
    "ib-loader.efi",
    "uefi-boot-ib-payload.efi",
    "hyperv-attachment.dll",
    "hyperv-attachment.amd.dll",
    "ib-install.exe",
    "ib-tcg-dump.exe",
];

/// Presence status of a single expected build artifact under `dist_dir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactPresence {
    pub name: String,
    pub present: bool,
    pub path: String,
}

/// Read-only snapshot of host firmware/TPM readiness and Secure-Chain bundle inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureChainStatus {
    pub secure_boot: Option<bool>,
    pub tpm_present: bool,
    pub tpm_spec_version: Option<String>,
    pub shim_present: bool,
    pub mokmanager_present: bool,
    pub ib_config_present: bool,
    pub tcglog_recorded: bool,
    pub artifacts: Vec<ArtifactPresence>,
}

/// A single ordered step in a Secure-Chain dry-run install or revert plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    pub ordinal: u32,
    pub description: String,
    pub command: Option<String>,
}

/// Ordered dry-run plan and derived prerequisite gaps for Secure-Chain operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureChainPlan {
    pub steps: Vec<PlanStep>,
    pub missing_prereqs: Vec<String>,
}

/// Performs a strictly read-only inspection of host Secure Boot + TPM state and
/// expected Secure-Chain inputs/artifacts under `dist_dir`.
pub fn detect_secure_chain(dist_dir: &Path) -> SecureChainStatus {
    detect_secure_chain_with_embedded(dist_dir, None)
}

/// Read-only Secure-Chain inspection that also recognizes companion artifacts
/// embedded inside the single executable when not present on disk in `dist_dir`.
pub fn detect_secure_chain_with_embedded(
    dist_dir: &Path,
    embedded: Option<&EmbeddedArtifacts>,
) -> SecureChainStatus {
    let secure_boot = resolve_secure_boot_with_fallback(secure_boot_fast(), || detect().secure_boot);
    let (tpm_present, tpm_spec_version) = detect_tpm_info();
    detect_secure_chain_with_host_and_embedded(
        dist_dir,
        embedded,
        secure_boot,
        tpm_present,
        tpm_spec_version,
    )
}

#[cfg(test)]
fn detect_secure_chain_with_host(
    dist_dir: &Path,
    secure_boot: Option<bool>,
    tpm_present: bool,
    tpm_spec_version: Option<String>,
) -> SecureChainStatus {
    detect_secure_chain_with_host_and_embedded(
        dist_dir,
        None,
        secure_boot,
        tpm_present,
        tpm_spec_version,
    )
}

fn detect_secure_chain_with_host_and_embedded(
    dist_dir: &Path,
    embedded: Option<&EmbeddedArtifacts>,
    secure_boot: Option<bool>,
    tpm_present: bool,
    tpm_spec_version: Option<String>,
) -> SecureChainStatus {
    let shim_present = find_first_existing(
        dist_dir,
        &[
            "shimx64.efi",
            "shim.efi",
            r"shim\shimx64.efi",
            r"shim\shim.efi",
        ],
    )
    .is_some();

    let mokmanager_present = find_first_existing(
        dist_dir,
        &[
            "mmx64.efi",
            "MokManager.efi",
            r"shim\mmx64.efi",
            r"shim\MokManager.efi",
        ],
    )
    .is_some();

    let ib_config_present = dist_dir.join("ib-config.bin").is_file();
    let tcglog_recorded = dist_dir.join("tcglog.ib").is_file();

    let artifacts = BUILD_ARTIFACTS
        .iter()
        .map(|name| {
            let p = dist_dir.join(name);
            if p.is_file() {
                ArtifactPresence {
                    name: (*name).to_string(),
                    present: true,
                    path: p.display().to_string(),
                }
            } else if let Some(emb) = embedded
                && let Some(file) = emb.find(name)
                && file.verify().is_ok()
            {
                ArtifactPresence {
                    name: (*name).to_string(),
                    present: true,
                    path: format!("embedded:{}", file.name),
                }
            } else {
                ArtifactPresence {
                    name: (*name).to_string(),
                    present: false,
                    path: p.display().to_string(),
                }
            }
        })
        .collect();

    SecureChainStatus {
        secure_boot,
        tpm_present,
        tpm_spec_version,
        shim_present,
        mokmanager_present,
        ib_config_present,
        tcglog_recorded,
        artifacts,
    }
}

fn find_first_existing(base: &Path, candidates: &[&str]) -> Option<PathBuf> {
    candidates.iter().find_map(|rel| {
        let p = base.join(rel);
        if p.is_file() { Some(p) } else { None }
    })
}

/// Builds the ordered dry-run installation plan for the Phase H Secure-Chain
/// profile without mutating files, NVRAM, MOK, ESP, or BCD.
///
/// [`ExecMode::Execute`] is user-gated and returns an error in this build.
pub fn plan_secure_chain_install(
    dist_dir: &Path,
    mode: ExecMode,
) -> Result<SecureChainPlan, String> {
    plan_secure_chain_install_with_embedded(dist_dir, None, mode)
}

/// Same as [`plan_secure_chain_install`], recognizing embedded companion
/// artifacts when `dist_dir` does not hold sibling copies on disk.
pub fn plan_secure_chain_install_with_embedded(
    dist_dir: &Path,
    embedded: Option<&EmbeddedArtifacts>,
    mode: ExecMode,
) -> Result<SecureChainPlan, String> {
    if mode == ExecMode::Execute {
        return Err(EXECUTE_USER_GATED_ERR.to_string());
    }

    let status = detect_secure_chain_with_embedded(dist_dir, embedded);
    let esp_letter = pick_unused_drive_letter();
    Ok(plan_install_from_status(dist_dir, &status, &esp_letter))
}

/// Builds the ordered dry-run installation plan for the lite Secure-Chain
/// compatibility profile (no `ib-tcg-dump.exe`, no AMI `Setup` adjustment,
/// no PCR replay) without mutating files, NVRAM, MOK, ESP, or BCD.
///
/// [`ExecMode::Execute`] is user-gated and returns an error in this build.
pub fn plan_secure_chain_install_lite_with_embedded(
    dist_dir: &Path,
    embedded: Option<&EmbeddedArtifacts>,
    mode: ExecMode,
) -> Result<SecureChainPlan, String> {
    if mode == ExecMode::Execute {
        return Err(EXECUTE_USER_GATED_ERR.to_string());
    }

    let status = detect_secure_chain_with_embedded(dist_dir, embedded);
    let esp_letter = pick_unused_drive_letter();
    Ok(plan_install_lite_from_status(dist_dir, &status, &esp_letter))
}

/// Builds the ordered dry-run revert/uninstall plan for the Phase H Secure-Chain
/// profile without mutating files, NVRAM, MOK, ESP, or BCD.
///
/// [`ExecMode::Execute`] is user-gated and returns an error in this build.
pub fn plan_secure_chain_revert(
    dist_dir: &Path,
    mode: ExecMode,
) -> Result<SecureChainPlan, String> {
    if mode == ExecMode::Execute {
        return Err(EXECUTE_USER_GATED_ERR.to_string());
    }

    let status = detect_secure_chain(dist_dir);
    let esp_letter = pick_unused_drive_letter();
    Ok(plan_revert_from_status(dist_dir, &status, &esp_letter))
}

fn plan_install_from_status(
    dist_dir: &Path,
    status: &SecureChainStatus,
    esp_letter: &str,
) -> SecureChainPlan {
    let tcg_dump_exe = dist_dir.join("ib-tcg-dump.exe");
    let tcglog_path = dist_dir.join("tcglog.ib");
    let ib_install_exe = dist_dir.join("ib-install.exe");
    let payload_efi = dist_dir.join("uefi-boot-ib-payload.efi");
    let hva_dll = dist_dir.join("hyperv-attachment.dll");
    let dist_display = dist_dir.display();

    let steps = vec![
        PlanStep {
            ordinal: 1,
            description: "Record genuine TCG 2.0 event log (PCR0-PCR7) on a clean Secure Boot ON boot into tcglog.ib (elevated Admin required; ib-tcg-dump.exe takes optional positional [OUTPUT] defaulting to tcglog.ib and optional --log <PATH>)".to_string(),
            command: Some(format!(
                r#""{}" "{}""#,
                tcg_dump_exe.display(),
                tcglog_path.display()
            )),
        },
        PlanStep {
            ordinal: 2,
            description: format!(
                "Verify current {SECURE_CHAIN_BOOTMGFW_REL_PATH} is a genuine Windows Boot Manager (rejects byte-identical shimx64.efi by SHA-256 or files < 1.2 MB; preserves any existing genuine {SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH} backup instead of overwriting it with shim), generate/load RSA-2048 MOK (mok.key/mok.der), Authenticode-sign ib-loader.efi (uefi-boot-ib-payload.efi stays unsigned and is hand-mapped by ib-loader.efi), probe AMI Setup NVRAM writability, prompt for Setup offset (AMI default 0x1B) to emit ib-config.bin, write MokNew/MokAuth, back up genuine bootmgfw.efi -> {SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH}, and stage shimx64.efi ({SECURE_CHAIN_BOOTMGFW_REL_PATH}) + mmx64.efi ({SECURE_CHAIN_MOK_MANAGER_REL_PATH}) + signed grubx64.efi ({SECURE_CHAIN_LOADER_REL_PATH}) + {SECURE_CHAIN_PAYLOAD_REL_PATH} + {SECURE_CHAIN_TCGLOG_REL_PATH} + {SECURE_CHAIN_CONFIG_REL_PATH} via ib-install.exe (real CLI: single positional <PAYLOAD> arg; cwd \"{dist_display}\" must hold ib-loader.efi, shimx64.efi, mmx64.efi, tcglog.ib; note ib-install.exe leaves the ESP mounted)"
            ),
            command: Some(format!(
                r#"pushd "{dist_display}" && "{}" "{}" && popd"#,
                ib_install_exe.display(),
                payload_efi.display()
            )),
        },
        PlanStep {
            ordinal: 3,
            description: format!(
                "Enroll MOK via MokManager (mmx64.efi) on Boot 1 (after Step 4 stages {SECURE_CHAIN_HVA_REL_PATH} and Step 6 reboots): physical presence required to enter the MOK password and confirm key enrollment"
            ),
            command: None,
        },
        PlanStep {
            ordinal: 4,
            description: format!(
                "Stage hyperv-attachment.dll onto the ESP at {SECURE_CHAIN_HVA_REL_PATH} (use hyperv-attachment.amd.dll on AMD hosts; read and self-deleted by uefi-boot-ib-payload.efi on Boot 2) alongside the shim boot entry ({SECURE_CHAIN_BOOTMGFW_REL_PATH}), signed ib-loader.efi ({SECURE_CHAIN_LOADER_REL_PATH}), uefi-boot-ib-payload.efi ({SECURE_CHAIN_PAYLOAD_REL_PATH}), {SECURE_CHAIN_CONFIG_REL_PATH}, and {SECURE_CHAIN_TCGLOG_REL_PATH}; ensure Hyper-V autostart; record the current {{fwbootmgr}} displayorder to {SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}; unmount ESP {esp_letter}; and set persistent {{fwbootmgr}} displayorder with {{bootmgr}} first (preserving all existing entries after it as fallbacks so both Boot 1 and Boot 2 launch shim) plus one-shot {{fwbootmgr}} bootsequence {{bootmgr}}"
            ),
            command: Some(format!(
                r#"mountvol {esp_letter} /S && copy /Y "{}" "{esp_letter}{SECURE_CHAIN_HVA_REL_PATH}" && bcdedit /set hypervisorlaunchtype auto && (save current {{fwbootmgr}} displayorder -> "{esp_letter}{SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}") && mountvol {esp_letter} /D && bcdedit /set {{fwbootmgr}} displayorder {{bootmgr}} <existing_entries...> && bcdedit /set {{fwbootmgr}} bootsequence {{bootmgr}}"#,
                hva_dll.display()
            )),
        },
        PlanStep {
            ordinal: 5,
            description: "Firmware TPM UEFI Spec Version step (2.0 -> 1.2): ensure UEFI Variable Runtime Protection is disabled in UEFI Setup so ib-loader.efi can flip the AMI Setup NVRAM variable ({EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9}, default byte offset 0x1B per ib-config) from TCG 2.0 to TCG 1.2 and cold-reset on Boot 1, or set TPM UEFI Spec Version 2.0 -> 1.2 manually in UEFI Setup".to_string(),
            command: None,
        },
        PlanStep {
            ordinal: 6,
            description: "Reboot to execute Boot 1 (MokManager enrollment + TCG 2.0->1.2 flip) and Boot 2 (restore bootmgfw.efi, wipe staged ESP files, replay tcglog.ib into SHA-256 PCR0-PCR7, restore TCG 2.0, launch uefi-boot-ib-payload.efi, chainload hooked Windows)".to_string(),
            command: Some("shutdown /r /t 0".to_string()),
        },
    ];

    let missing_prereqs = derive_install_missing_prereqs(status);

    SecureChainPlan {
        steps,
        missing_prereqs,
    }
}

fn derive_install_missing_prereqs(status: &SecureChainStatus) -> Vec<String> {
    let mut missing = Vec::new();

    match status.secure_boot {
        Some(false) => {
            missing.push("secure boot currently OFF — turn ON for this chain".to_string());
        }
        None => {
            missing.push(
                "secure boot state unavailable — confirm Secure Boot is ON in UEFI firmware"
                    .to_string(),
            );
        }
        Some(true) => {}
    }

    if !status.tpm_present {
        missing.push("TPM not detected (TPM 2.0 required for PCR0-PCR7 replay)".to_string());
    } else {
        match status.tpm_spec_version.as_deref() {
            Some("1.2") => {
                missing.push(
                    "TPM spec version currently reports 1.2 — capture tcglog.ib on a genuine TPM 2.0 boot"
                        .to_string(),
                );
            }
            None => {
                missing.push(
                    "TPM spec version could not be determined — confirm TPM 2.0 is active"
                        .to_string(),
                );
            }
            Some(_) => {}
        }
    }

    if !status.shim_present {
        missing.push(
            "shim.efi / shimx64.efi not found (supply Microsoft-signed shim 16+ from rhboot/shim)"
                .to_string(),
        );
    }

    if !status.mokmanager_present {
        missing.push(
            "mmx64.efi / MokManager.efi not found (supply MokManager from rhboot/shim)".to_string(),
        );
    }

    if !status.tcglog_recorded {
        missing.push(
            "no recorded tcglog.ib found (run ib-tcg-dump.exe on a genuine TCG 2.0 boot)"
                .to_string(),
        );
    }

    if !status.ib_config_present {
        missing.push(
            "ib-config.bin not found (generated during ib-install.exe staging with firmware Setup offset, AMI default 0x1B)"
                .to_string(),
        );
    }

    for art in &status.artifacts {
        if !art.present {
            missing.push(format!("artifact {} not found ({})", art.name, art.path));
        }
    }

    missing
}

fn plan_install_lite_from_status(
    dist_dir: &Path,
    status: &SecureChainStatus,
    esp_letter: &str,
) -> SecureChainPlan {
    let ib_install_exe = dist_dir.join("ib-install.exe");
    let payload_efi = dist_dir.join("uefi-boot-ib-payload.efi");
    let hva_dll = dist_dir.join("hyperv-attachment.dll");
    let dist_display = dist_dir.display();

    let steps = vec![
        PlanStep {
            ordinal: 1,
            description: format!(
                "Lite profile: verify current {SECURE_CHAIN_BOOTMGFW_REL_PATH} is a genuine Windows Boot Manager (never overwrite existing genuine {SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH} with shimx64.efi), generate/load RSA-2048 MOK (mok.key/mok.der), Authenticode-sign ib-loader.efi, emit {SECURE_CHAIN_CONFIG_REL_PATH} with lite sentinel 0x{LITE_PROFILE_SENTINEL:X} (skips ib-tcg-dump.exe, skips AMI Setup validation/flip, does NOT stage {SECURE_CHAIN_TCGLOG_REL_PATH}), write MokNew/MokAuth (or stage {SECURE_CHAIN_MOK_DER_REL_PATH} fallback), back up genuine bootmgfw.efi -> {SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH}, and stage shimx64.efi ({SECURE_CHAIN_BOOTMGFW_REL_PATH}) + mmx64.efi ({SECURE_CHAIN_MOK_MANAGER_REL_PATH}) + signed grubx64.efi ({SECURE_CHAIN_LOADER_REL_PATH}) + {SECURE_CHAIN_PAYLOAD_REL_PATH} + {SECURE_CHAIN_CONFIG_REL_PATH} via ib-install.exe --lite (measured-boot attestation is not preserved)"
            ),
            command: Some(format!(
                r#"pushd "{dist_display}" && "{}" --lite "{}" && popd"#,
                ib_install_exe.display(),
                payload_efi.display()
            )),
        },
        PlanStep {
            ordinal: 2,
            description: format!(
                "Enroll MOK via MokManager (mmx64.efi) on next boot (after Step 3 stages {SECURE_CHAIN_HVA_REL_PATH} and Step 4 reboots): physical presence required to enter MOK password \"{SECURE_CHAIN_MOK_PASSWORD}\" or choose \"Enroll key from disk\" -> {SECURE_CHAIN_MOK_DER_REL_PATH}"
            ),
            command: None,
        },
        PlanStep {
            ordinal: 3,
            description: format!(
                "Stage hyperv-attachment.dll onto the ESP at {SECURE_CHAIN_HVA_REL_PATH} (use hyperv-attachment.amd.dll on AMD hosts; read and self-deleted by uefi-boot-ib-payload.efi), ensure Hyper-V autostart, record the current {{fwbootmgr}} displayorder to {SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}, unmount ESP {esp_letter}, and set persistent {{fwbootmgr}} displayorder with {{bootmgr}} first (preserving all existing entries as fallbacks) plus one-shot {{fwbootmgr}} bootsequence {{bootmgr}}"
            ),
            command: Some(format!(
                r#"mountvol {esp_letter} /S && copy /Y "{}" "{esp_letter}{SECURE_CHAIN_HVA_REL_PATH}" && bcdedit /set hypervisorlaunchtype auto && (save current {{fwbootmgr}} displayorder -> "{esp_letter}{SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}") && mountvol {esp_letter} /D && bcdedit /set {{fwbootmgr}} displayorder {{bootmgr}} <existing_entries...> && bcdedit /set {{fwbootmgr}} bootsequence {{bootmgr}}"#,
                hva_dll.display()
            )),
        },
        PlanStep {
            ordinal: 4,
            description: "Reboot to execute single-boot lite run (MokManager enrollment if needed, then ib-loader.efi skips Setup adjustment and PCR replay, restores bootmgfw.efi, wipes staged ESP files, clears MOK/SBAT residue without touching Setup, launches uefi-boot-ib-payload.efi, and chainloads hooked Windows)".to_string(),
            command: Some("shutdown /r /t 0".to_string()),
        },
    ];

    let missing_prereqs = derive_install_lite_missing_prereqs(status);

    SecureChainPlan {
        steps,
        missing_prereqs,
    }
}

fn derive_install_lite_missing_prereqs(status: &SecureChainStatus) -> Vec<String> {
    let mut missing = Vec::new();

    match status.secure_boot {
        Some(false) => {
            missing.push("secure boot currently OFF — turn ON for this chain".to_string());
        }
        None => {
            missing.push(
                "secure boot state unavailable — confirm Secure Boot is ON in UEFI firmware"
                    .to_string(),
            );
        }
        Some(true) => {}
    }

    if !status.shim_present {
        missing.push(
            "shim.efi / shimx64.efi not found (supply Microsoft-signed shim 16+ from rhboot/shim)"
                .to_string(),
        );
    }

    if !status.mokmanager_present {
        missing.push(
            "mmx64.efi / MokManager.efi not found (supply MokManager from rhboot/shim)".to_string(),
        );
    }

    for art in &status.artifacts {
        if art.name == "ib-tcg-dump.exe" {
            continue;
        }
        if !art.present {
            missing.push(format!("artifact {} not found ({})", art.name, art.path));
        }
    }

    missing
}

fn plan_revert_from_status(
    dist_dir: &Path,
    status: &SecureChainStatus,
    esp_letter: &str,
) -> SecureChainPlan {
    let steps = vec![
        PlanStep {
            ordinal: 1,
            description: format!(
                "Mount ESP at {esp_letter}, restore {SECURE_CHAIN_BOOTMGFW_REL_PATH} from {SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH} if backed up (post-Boot-2 runs restore bootmgfw.efi automatically), and read any saved {{fwbootmgr}} displayorder from {SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}"
            ),
            command: Some(format!(
                r#"mountvol {esp_letter} /S && if exist "{esp_letter}{SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH}" copy /Y "{esp_letter}{SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH}" "{esp_letter}{SECURE_CHAIN_BOOTMGFW_REL_PATH}""#
            )),
        },
        PlanStep {
            ordinal: 2,
            description: format!(
                "Restore the saved {{fwbootmgr}} displayorder from {SECURE_CHAIN_BOOTORDER_SAV_REL_PATH} if present (leaving firmware boot order unchanged if absent) and clear any pending {{fwbootmgr}} bootsequence — performed BEFORE the saved-order file is deleted so a failed restore keeps {SECURE_CHAIN_BOOTORDER_SAV_REL_PATH} for a retry"
            ),
            command: Some(
                "bcdedit /set {fwbootmgr} displayorder <saved_entries_from_ib-bootorder.sav> && bcdedit /deletevalue {fwbootmgr} bootsequence".to_string(),
            ),
        },
        PlanStep {
            ordinal: 3,
            description: format!(
                "Remove staged Secure-Chain ESP files ({SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH}, {SECURE_CHAIN_PAYLOAD_REL_PATH}, {SECURE_CHAIN_HVA_REL_PATH}, {SECURE_CHAIN_CONFIG_REL_PATH}, {SECURE_CHAIN_TCGLOG_REL_PATH}, {SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}, {SECURE_CHAIN_MOK_MANAGER_REL_PATH}, {SECURE_CHAIN_LOADER_REL_PATH}) and unmount ESP {esp_letter}; if the Step 2 boot-order restore failed, {SECURE_CHAIN_BOOTORDER_SAV_REL_PATH} is preserved for a retry"
            ),
            command: Some(format!(
                r#"del /F /Q "{esp_letter}{SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH}" "{esp_letter}{SECURE_CHAIN_PAYLOAD_REL_PATH}" "{esp_letter}{SECURE_CHAIN_HVA_REL_PATH}" "{esp_letter}{SECURE_CHAIN_CONFIG_REL_PATH}" "{esp_letter}{SECURE_CHAIN_TCGLOG_REL_PATH}" "{esp_letter}{SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}" "{esp_letter}{SECURE_CHAIN_MOK_MANAGER_REL_PATH}" "{esp_letter}{SECURE_CHAIN_LOADER_REL_PATH}" && mountvol {esp_letter} /D"#
            )),
        },
        PlanStep {
            ordinal: 4,
            description: "Clear or revert MOK enrollment via MokManager (mmx64.efi -> Delete MOK / Reset MOK; physical presence required at boot) and clear any pending MokNew/MokAuth NVRAM variables".to_string(),
            command: None,
        },
        PlanStep {
            ordinal: 5,
            description: "Verify or restore TPM UEFI Spec Version back to 2.0 in UEFI Firmware Setup (AMI Setup NVRAM variable {EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9}, default byte offset 0x1B)".to_string(),
            command: None,
        },
        PlanStep {
            ordinal: 6,
            description: "Reboot and verify genuine Windows Boot Manager starts cleanly with Secure Boot ON and TPM 2.0 active".to_string(),
            command: Some("shutdown /r /t 0".to_string()),
        },
    ];

    let mut missing_prereqs = Vec::new();
    if !dist_dir.exists() {
        missing_prereqs.push(format!(
            "dist directory not found ({}); revert can still proceed against ESP/firmware directly",
            dist_dir.display()
        ));
    }
    if status.tpm_spec_version.as_deref() == Some("1.2") {
        missing_prereqs.push(
            "TPM spec version currently reports 1.2 — make sure UEFI Setup is restored to 2.0"
                .to_string(),
        );
    }

    SecureChainPlan {
        steps,
        missing_prereqs,
    }
}

fn tpm_version_to_str(tpm_version: u32) -> Option<String> {
    match tpm_version {
        1 => Some("1.2".to_string()),
        2 => Some("2.0".to_string()),
        _ => None,
    }
}

/// Windows `TPM_DEVICE_INFO` structure filled by `Tbsi_GetDeviceInfo` (`tbs.dll`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct TpmDeviceInfo {
    struct_version: u32,
    tpm_version: u32,
    tpm_interface_type: u32,
    tpm_imp_revision: u32,
}

const _: () = {
    assert!(core::mem::size_of::<TpmDeviceInfo>() == 16);
    assert!(core::mem::offset_of!(TpmDeviceInfo, struct_version) == 0);
    assert!(core::mem::offset_of!(TpmDeviceInfo, tpm_version) == 4);
    assert!(core::mem::offset_of!(TpmDeviceInfo, tpm_interface_type) == 8);
    assert!(core::mem::offset_of!(TpmDeviceInfo, tpm_imp_revision) == 12);
};

#[cfg(windows)]
fn detect_tpm_info() -> (bool, Option<String>) {
    if let Some(res) = query_tpm_via_tbs() {
        return res;
    }
    query_tpm_via_registry()
}

#[cfg(not(windows))]
fn detect_tpm_info() -> (bool, Option<String>) {
    (false, None)
}

#[cfg(windows)]
fn query_tpm_via_tbs() -> Option<(bool, Option<String>)> {
    use core::ffi::c_void;
    use core::mem::size_of;

    type Hmodule = *mut c_void;
    type FarProc = *const c_void;
    type Bool = i32;
    type TbsiGetDeviceInfoFn = unsafe extern "system" fn(u32, *mut TpmDeviceInfo) -> u32;

    const TBS_SUCCESS: u32 = 0;
    const TBS_E_TPM_NOT_FOUND: u32 = 0x8028_400F;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryA(lp_lib_file_name: *const u8) -> Hmodule;
        fn GetProcAddress(h_module: Hmodule, lp_proc_name: *const u8) -> FarProc;
        fn FreeLibrary(h_lib_module: Hmodule) -> Bool;
    }

    // SAFETY: Loading the read-only system TBS library by NUL-terminated ASCII name.
    let module = unsafe { LoadLibraryA(b"tbs.dll\0".as_ptr()) };
    if module.is_null() {
        return None;
    }

    struct ModuleGuard(Hmodule);
    impl Drop for ModuleGuard {
        fn drop(&mut self) {
            // SAFETY: Valid module handle returned by LoadLibraryA.
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
    let _guard = ModuleGuard(module);

    // SAFETY: `module` is valid and the symbol name is NUL-terminated ASCII.
    let proc_addr = unsafe { GetProcAddress(module, b"Tbsi_GetDeviceInfo\0".as_ptr()) };
    if proc_addr.is_null() {
        return None;
    }

    // SAFETY: `Tbsi_GetDeviceInfo` has the exact `extern "system" fn(u32, *mut TpmDeviceInfo) -> u32` ABI.
    let func: TbsiGetDeviceInfoFn = unsafe { core::mem::transmute(proc_addr) };
    let mut info = TpmDeviceInfo::default();
    // SAFETY: `info` is a valid writable `TpmDeviceInfo` whose exact size is passed.
    let status = unsafe { func(size_of::<TpmDeviceInfo>() as u32, &mut info) };

    match status {
        TBS_SUCCESS => Some((true, tpm_version_to_str(info.tpm_version))),
        TBS_E_TPM_NOT_FOUND => Some((false, None)),
        _ => None,
    }
}

#[cfg(windows)]
fn query_tpm_via_registry() -> (bool, Option<String>) {
    use core::ffi::c_void;
    use core::ptr;

    type Hkey = *mut c_void;
    const HKEY_LOCAL_MACHINE: Hkey = 0x8000_0002usize as Hkey;
    const KEY_READ: u32 = 0x0002_0019;
    const REG_DWORD: u32 = 4;
    const REG_SZ: u32 = 1;
    const ERROR_SUCCESS: u32 = 0;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            h_key: Hkey,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut Hkey,
        ) -> u32;
        fn RegQueryValueExW(
            h_key: Hkey,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> u32;
        fn RegCloseKey(h_key: Hkey) -> u32;
    }

    struct KeyGuard(Hkey);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            // SAFETY: Valid HKEY returned by RegOpenKeyExW.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    let open_hklm = |subkey: &str| -> Option<KeyGuard> {
        let wide = to_wide(subkey);
        let mut hkey: Hkey = ptr::null_mut();
        // SAFETY: Read-only registry open with valid NUL-terminated UTF-16 subkey.
        let rc = unsafe {
            RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide.as_ptr(), 0, KEY_READ, &mut hkey)
        };
        if rc == ERROR_SUCCESS && !hkey.is_null() {
            Some(KeyGuard(hkey))
        } else {
            None
        }
    };

    let mut tpm_present = false;
    if let Some(enum_key) = open_hklm(r"SYSTEM\CurrentControlSet\Services\TPM\Enum") {
        let val_name = to_wide("Count");
        let mut reg_type: u32 = 0;
        let mut count: u32 = 0;
        let mut size: u32 = core::mem::size_of::<u32>() as u32;
        // SAFETY: Read-only registry DWORD query into properly sized stack buffer.
        let rc = unsafe {
            RegQueryValueExW(
                enum_key.0,
                val_name.as_ptr(),
                ptr::null_mut(),
                &mut reg_type,
                (&mut count as *mut u32).cast::<u8>(),
                &mut size,
            )
        };
        if rc == ERROR_SUCCESS && reg_type == REG_DWORD && count > 0 {
            tpm_present = true;
        }
    }

    // Best-effort read of SpecVersion string if published under TPM\WMI; never guess.
    let mut spec_version = None;
    if let Some(wmi_key) = open_hklm(r"SYSTEM\CurrentControlSet\Services\TPM\WMI") {
        let val_name = to_wide("SpecVersion");
        let mut reg_type: u32 = 0;
        let mut buf = [0u16; 64];
        let mut size: u32 = (buf.len() * core::mem::size_of::<u16>()) as u32;
        // SAFETY: Read-only registry REG_SZ query into aligned u16 buffer.
        let rc = unsafe {
            RegQueryValueExW(
                wmi_key.0,
                val_name.as_ptr(),
                ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr().cast::<u8>(),
                &mut size,
            )
        };
        if rc == ERROR_SUCCESS && reg_type == REG_SZ && size >= 2 {
            let units = (size as usize) / core::mem::size_of::<u16>();
            let trimmed_units = buf[..units.min(buf.len())]
                .iter()
                .take_while(|&&c| c != 0)
                .copied()
                .collect::<Vec<u16>>();
            let parsed = String::from_utf16_lossy(&trimmed_units).trim().to_string();
            if !parsed.is_empty() {
                spec_version = Some(parsed);
            }
        }
    }

    (tpm_present, spec_version)
}

// ── Gated Secure-Chain Execution & Revert ───────────────────────────────────

const SHIM_CANDIDATES: &[&str] = &[
    "shimx64.efi",
    "shim.efi",
    r"shim\shimx64.efi",
    r"shim\shim.efi",
];

const MOKMANAGER_CANDIDATES: &[&str] = &[
    "mmx64.efi",
    "MokManager.efi",
    r"shim\mmx64.efi",
    r"shim\MokManager.efi",
];

/// Snapshot of host and input prerequisites evaluated before Secure-Chain Execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureChainPrereqs {
    pub is_elevated: bool,
    pub integrity_level: String,
    pub integrity_at_least_high: bool,
    pub secure_boot: Option<bool>,
    pub tpm_present: bool,
    pub tpm_spec_version: Option<String>,
    pub setup_offset: Option<u16>,
    pub shim_path: Option<PathBuf>,
    pub mokmanager_path: Option<PathBuf>,
    pub tcglog_path: Option<PathBuf>,
    pub arch_feature: String,
    pub missing_artifacts: Vec<String>,
}

/// Returns `true` when `spec` explicitly reports TPM 2.0 (e.g. `"2.0"` from
/// `Tbsi_GetDeviceInfo`, or `"2.0, 0, 1.38"` from the WMI registry key).
fn is_tpm_2_0_spec(spec: Option<&str>) -> bool {
    match spec.map(str::trim) {
        Some(v) => v == "2.0" || v.starts_with("2.0,") || v.starts_with("2.0 "),
        None => false,
    }
}

impl SecureChainPrereqs {
    /// Returns `true` when a TPM is present and explicitly reports TPM 2.0.
    pub fn tpm_is_2_0(&self) -> bool {
        self.tpm_present && is_tpm_2_0_spec(self.tpm_spec_version.as_deref())
    }

    /// Returns human-readable descriptions of every unmet prerequisite gate
    /// for the standard (full measured-boot) Secure-Chain profile.
    pub fn missing_gates(&self) -> Vec<String> {
        self.missing_gates_for_profile(false)
    }

    /// Returns human-readable descriptions of every unmet prerequisite gate
    /// for the selected profile (`lite == true` drops TPM-2.0, `Setup` offset,
    /// `tcglog.ib`, and `ib-tcg-dump.exe` requirements while keeping elevation,
    /// Secure Boot ON, shim/MokManager, arch, and remaining companions).
    pub fn missing_gates_for_profile(&self, lite: bool) -> Vec<String> {
        let mut gaps = Vec::new();

        if !self.is_elevated || !self.integrity_at_least_high {
            gaps.push(format!(
                "process must be elevated at High integrity or above (current: elevated={}, integrity={})",
                self.is_elevated, self.integrity_level
            ));
        }

        match self.secure_boot {
            Some(true) => {}
            Some(false) => {
                gaps.push(
                    "Secure Boot is currently OFF — enable Secure Boot in UEFI firmware before Secure-Chain Execute"
                        .to_string(),
                );
            }
            None => {
                gaps.push(
                    "Secure Boot state is unavailable — confirm Secure Boot is ON in UEFI firmware before Secure-Chain Execute"
                        .to_string(),
                );
            }
        }

        if !lite {
            if !self.tpm_present {
                gaps.push(
                    "TPM not detected — TPM 2.0 hardware is required for Secure-Chain PCR0-PCR7 replay"
                        .to_string(),
                );
            } else if !is_tpm_2_0_spec(self.tpm_spec_version.as_deref()) {
                match self.tpm_spec_version.as_deref().map(str::trim) {
                    Some(v) if v == "1.2" || v.starts_with("1.2,") || v.starts_with("1.2 ") => {
                        gaps.push(
                            "TPM spec version currently reports 1.2 — capture tcglog.ib on a genuine TPM 2.0 boot before Secure-Chain Execute"
                                .to_string(),
                        );
                    }
                    Some(v) if !v.is_empty() => {
                        gaps.push(format!(
                            "TPM spec version currently reports {v} (not 2.0) — capture tcglog.ib on a genuine TPM 2.0 boot before Secure-Chain Execute"
                        ));
                    }
                    _ => {
                        gaps.push(
                            "TPM spec version could not be determined — confirm TPM 2.0 is active before Secure-Chain Execute"
                                .to_string(),
                        );
                    }
                }
            }

            if self.setup_offset.is_none() {
                gaps.push(format!(
                    "AMI Setup offset not provided — pass the Setup NVRAM byte offset (default 0x{DEFAULT_SETUP_OFFSET:X})"
                ));
            }

            if self.tcglog_path.is_none() {
                gaps.push(
                    "measurement log tcglog.ib is missing — run ib-tcg-dump.exe on this machine to produce tcglog.ib first"
                        .to_string(),
                );
            }
        }

        if self.shim_path.is_none() {
            gaps.push(
                "Microsoft-signed shimx64.efi not found in dist directory — supply shimx64.efi (or shim.efi) from rhboot/shim; it is not embedded and will not be fabricated"
                    .to_string(),
            );
        }

        if self.mokmanager_path.is_none() {
            gaps.push(
                "Microsoft-signed mmx64.efi not found in dist directory — supply mmx64.efi (or MokManager.efi) from rhboot/shim; it is not embedded and will not be fabricated"
                    .to_string(),
            );
        }

        if !matches!(self.arch_feature.as_str(), "intel" | "amd") {
            gaps.push(format!(
                "unsupported arch feature '{}'; expected 'intel' or 'amd'",
                self.arch_feature
            ));
        }

        for name in &self.missing_artifacts {
            if lite && name == "ib-tcg-dump.exe" {
                continue;
            }
            gaps.push(format!(
                "required Secure-Chain companion artifact '{name}' is missing from both dist directory and embedded bundle"
            ));
        }

        gaps
    }

    /// Returns `true` when every prerequisite gate is satisfied for the
    /// standard profile.
    pub fn all_satisfied(&self) -> bool {
        self.all_satisfied_for_profile(false)
    }

    /// Returns `true` when every prerequisite gate is satisfied for the
    /// selected profile (`lite` vs standard).
    pub fn all_satisfied_for_profile(&self, lite: bool) -> bool {
        self.missing_gates_for_profile(lite).is_empty()
    }

    /// Validates all prerequisite gates for the standard profile, returning a
    /// clear combined error if any fail.
    pub fn validate(&self) -> Result<(), String> {
        self.validate_for_profile(false)
    }

    /// Validates all prerequisite gates for the selected profile, returning a
    /// clear combined error if any fail.
    pub fn validate_for_profile(&self, lite: bool) -> Result<(), String> {
        let gaps = self.missing_gates_for_profile(lite);
        if gaps.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "secure-chain Execute blocked — unmet prerequisites:\n  - {}",
                gaps.join("\n  - ")
            ))
        }
    }
}

/// Configuration for confirmed Secure-Chain install execution.
#[derive(Debug, Clone)]
pub struct SecureChainExecuteOptions<'a> {
    pub dist_dir: &'a Path,
    pub embedded: Option<&'a EmbeddedArtifacts>,
    /// `"intel"` or `"amd"` (selects `hyperv-attachment.dll` vs `hyperv-attachment.amd.dll`).
    pub feature: &'a str,
    /// Required byte offset within AMI `Setup` NVRAM variable (e.g. `Some(0x1B)`) in normal mode;
    /// ignored when `lite == true`.
    pub setup_offset: Option<u16>,
    /// When `true`, runs the lite compatibility profile: skips `ib-tcg-dump.exe`,
    /// passes `--lite` (`0xFFFF` sentinel) to `ib-install.exe`, and relaxes TPM-2.0,
    /// `tcglog.ib`, and `Setup` offset prerequisites.
    pub lite: bool,
    /// Explicit confirmation flag; must be `true` alongside [`ExecMode::Execute`].
    pub confirm: bool,
}

/// Configuration for confirmed Secure-Chain revert execution (never reboots).
#[derive(Debug, Clone)]
pub struct SecureChainRevertOptions<'a> {
    pub dist_dir: &'a Path,
    /// Explicit confirmation flag; must be `true` alongside [`ExecMode::Execute`].
    pub confirm: bool,
}

/// Outcome of an executed Secure-Chain install or revert run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureChainExecResult {
    pub commands: Vec<String>,
    pub logs: Vec<String>,
    pub esp_letter: String,
    pub reboot_scheduled: bool,
}

fn resolve_secure_boot_with_fallback(
    fast: Option<bool>,
    fallback: impl FnOnce() -> Option<bool>,
) -> Option<bool> {
    fast.or_else(fallback)
}

/// Performs a strictly read-only evaluation of all Secure-Chain Execute
/// prerequisites for `dist_dir`, optional `embedded` bundle, `feature`, and
/// `setup_offset`.
pub fn evaluate_secure_chain_prereqs(
    dist_dir: &Path,
    embedded: Option<&EmbeddedArtifacts>,
    feature: &str,
    setup_offset: Option<u16>,
) -> SecureChainPrereqs {
    evaluate_secure_chain_prereqs_for_profile(dist_dir, embedded, feature, setup_offset, false)
}

/// Performs a strictly read-only evaluation of Secure-Chain Execute
/// prerequisites for either the standard (`lite == false`) or lite
/// (`lite == true`) profile.
pub fn evaluate_secure_chain_prereqs_for_profile(
    dist_dir: &Path,
    embedded: Option<&EmbeddedArtifacts>,
    feature: &str,
    setup_offset: Option<u16>,
    lite: bool,
) -> SecureChainPrereqs {
    let secure_boot =
        resolve_secure_boot_with_fallback(secure_boot_fast(), || detect().secure_boot);
    let token = query_token_privilege_info();
    let (tpm_present, tpm_spec_version) = detect_tpm_info();
    evaluate_secure_chain_prereqs_with_host(
        dist_dir,
        embedded,
        feature,
        setup_offset,
        lite,
        token.is_elevated,
        token.integrity_name(),
        token.integrity_level.is_at_least_high(),
        secure_boot,
        tpm_present,
        tpm_spec_version,
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_secure_chain_prereqs_with_host(
    dist_dir: &Path,
    embedded: Option<&EmbeddedArtifacts>,
    feature: &str,
    setup_offset: Option<u16>,
    lite: bool,
    is_elevated: bool,
    integrity_level: String,
    integrity_at_least_high: bool,
    secure_boot: Option<bool>,
    tpm_present: bool,
    tpm_spec_version: Option<String>,
) -> SecureChainPrereqs {
    let norm_feature = feature.trim().to_ascii_lowercase();
    let shim_path = find_first_existing(dist_dir, SHIM_CANDIDATES);
    let mokmanager_path = find_first_existing(dist_dir, MOKMANAGER_CANDIDATES);
    let tcglog_candidate = dist_dir.join("tcglog.ib");
    let tcglog_path = if tcglog_candidate.is_file() {
        Some(tcglog_candidate)
    } else {
        None
    };

    let hva_name = match norm_feature.as_str() {
        "amd" => Some("hyperv-attachment.amd.dll"),
        "intel" => Some("hyperv-attachment.dll"),
        _ => None,
    };

    let mut required: Vec<&str> = Vec::with_capacity(5);
    if !lite {
        required.push("ib-tcg-dump.exe");
    }
    required.extend([
        "ib-install.exe",
        "ib-loader.efi",
        "uefi-boot-ib-payload.efi",
    ]);
    if let Some(hva) = hva_name {
        required.push(hva);
    }

    let mut missing_artifacts = Vec::new();
    for name in required {
        let on_disk = dist_dir.join(name).is_file();
        let in_embedded = embedded
            .and_then(|emb| emb.find(name))
            .is_some_and(|file| file.verify().is_ok());
        if !on_disk && !in_embedded {
            missing_artifacts.push(name.to_string());
        }
    }

    SecureChainPrereqs {
        is_elevated,
        integrity_level,
        integrity_at_least_high,
        secure_boot,
        tpm_present,
        tpm_spec_version,
        setup_offset,
        shim_path,
        mokmanager_path,
        tcglog_path,
        arch_feature: norm_feature,
        missing_artifacts,
    }
}

/// Verdict of inspecting a candidate `bootmgfw.efi` image against the staged shim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootmgfwIdentity {
    /// Looks like a genuine Microsoft Windows Boot Manager: distinct from the
    /// staged `shimx64.efi` and at least [`MIN_GENUINE_BOOTMGFW_BYTES`] bytes.
    Genuine { len: u64, sha256: [u8; 32] },
    /// Byte-identical (same length and SHA-256) to the shim being staged.
    MatchesStagedShim { len: u64 },
    /// Smaller than [`MIN_GENUINE_BOOTMGFW_BYTES`] (consistent with shim or a
    /// truncated/non-Windows EFI image rather than genuine `bootmgfw.efi`).
    TooSmall { len: u64, min_bytes: u64 },
}

impl BootmgfwIdentity {
    /// Returns `true` only when the candidate image passed both the staged-shim
    /// SHA-256 check and the [`MIN_GENUINE_BOOTMGFW_BYTES`] size threshold.
    pub fn is_genuine(&self) -> bool {
        matches!(self, Self::Genuine { .. })
    }
}

/// Outcome of running the genuine-backup guard against a mounted ESP root
/// before staging `shimx64.efi` over `\EFI\Microsoft\Boot\bootmgfw.efi`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenuineBackupGuardOutcome {
    /// Current `\EFI\Microsoft\Boot\bootmgfw.efi` is a genuine Windows Boot
    /// Manager and was backed up to `\ib-bootmgfw.efi`.
    BackedUpGenuine { len: u64 },
    /// Current `\EFI\Microsoft\Boot\bootmgfw.efi` was NOT genuine (e.g. a prior
    /// half-deploy left shim there), while `\ib-bootmgfw.efi` already holds a
    /// verified genuine Windows Boot Manager. Kept the existing genuine
    /// `\ib-bootmgfw.efi` backup intact and restored it to
    /// `\EFI\Microsoft\Boot\bootmgfw.efi` before `ib-install.exe` runs so
    /// `\ib-bootmgfw.efi` is never overwritten with shim.
    PreservedExistingGenuineBackup {
        current_reason: String,
        backup_len: u64,
    },
}

/// Classifies candidate `bootmgfw.efi` bytes against the staged `shimx64.efi`
/// bytes without signature parsing: rejects images byte-identical to
/// `staged_shim` (exact length + SHA-256) or smaller than
/// [`MIN_GENUINE_BOOTMGFW_BYTES`].
pub fn classify_bootmgfw_bytes(candidate: &[u8], staged_shim: &[u8]) -> BootmgfwIdentity {
    let len = candidate.len() as u64;
    let cand_hash = sha256(candidate);
    if candidate.len() == staged_shim.len() && cand_hash == sha256(staged_shim) {
        return BootmgfwIdentity::MatchesStagedShim { len };
    }
    if len < MIN_GENUINE_BOOTMGFW_BYTES {
        return BootmgfwIdentity::TooSmall {
            len,
            min_bytes: MIN_GENUINE_BOOTMGFW_BYTES,
        };
    }
    BootmgfwIdentity::Genuine {
        len,
        sha256: cand_hash,
    }
}

/// Verifies `\EFI\Microsoft\Boot\bootmgfw.efi` under `esp_root` is a genuine
/// Windows Boot Manager (NOT `shimx64.efi`) before backing it up to
/// `\ib-bootmgfw.efi`.
///
/// - If `bootmgfw.efi` is genuine: backs it up to `\ib-bootmgfw.efi` and
///   returns [`GenuineBackupGuardOutcome::BackedUpGenuine`].
/// - If `bootmgfw.efi` is shim (matches `shim_path` by length+SHA-256) or
///   smaller than [`MIN_GENUINE_BOOTMGFW_BYTES`] (or missing): refuses to back
///   it up over `\ib-bootmgfw.efi`. If an existing `\ib-bootmgfw.efi` is
///   present and genuine, preserves it and copies it back to `bootmgfw.efi` so
///   `ib-install.exe`'s own backup step preserves the genuine binary instead of
///   overwriting `\ib-bootmgfw.efi` with shim.
/// - If neither `bootmgfw.efi` nor `\ib-bootmgfw.efi` is genuine: returns
///   `Err(...)` without touching `\ib-bootmgfw.efi`.
pub fn guard_genuine_bootmgfw_backup_in(
    esp_root: &Path,
    shim_path: &Path,
) -> Result<GenuineBackupGuardOutcome, String> {
    let shim_bytes = fs::read(shim_path).map_err(|e| {
        format!(
            "genuine-backup guard could not read staged shim {}: {e}",
            shim_path.display()
        )
    })?;
    if shim_bytes.is_empty() {
        return Err(format!(
            "genuine-backup guard rejected empty staged shim at {}",
            shim_path.display()
        ));
    }

    let bootmgfw_path = esp_root
        .join("EFI")
        .join("Microsoft")
        .join("Boot")
        .join("bootmgfw.efi");
    let backup_path = esp_root.join("ib-bootmgfw.efi");

    let current_reason = if bootmgfw_path.is_file() {
        let current_bytes = fs::read(&bootmgfw_path).map_err(|e| {
            format!(
                "genuine-backup guard could not read {}: {e}",
                bootmgfw_path.display()
            )
        })?;
        match classify_bootmgfw_bytes(&current_bytes, &shim_bytes) {
            BootmgfwIdentity::Genuine { len, .. } => {
                fs::copy(&bootmgfw_path, &backup_path).map_err(|e| {
                    format!(
                        "genuine-backup guard failed to back up {} -> {}: {e}",
                        bootmgfw_path.display(),
                        backup_path.display()
                    )
                })?;
                return Ok(GenuineBackupGuardOutcome::BackedUpGenuine { len });
            }
            BootmgfwIdentity::MatchesStagedShim { len } => {
                format!("matches staged shimx64.efi ({len} B, identical SHA-256)")
            }
            BootmgfwIdentity::TooSmall { len, min_bytes } => {
                format!(
                    "size {len} B is below genuine Windows Boot Manager threshold ({min_bytes} B)"
                )
            }
        }
    } else {
        format!("{SECURE_CHAIN_BOOTMGFW_REL_PATH} is missing")
    };

    // Current bootmgfw.efi is NOT genuine — NEVER copy it over \ib-bootmgfw.efi.
    // Check whether an existing genuine \ib-bootmgfw.efi backup can be preserved.
    if !backup_path.is_file() {
        return Err(format!(
            "refusing to back up {SECURE_CHAIN_BOOTMGFW_REL_PATH} ({current_reason}) and no genuine {SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH} backup exists on ESP"
        ));
    }
    let backup_bytes = fs::read(&backup_path).map_err(|e| {
        format!(
            "genuine-backup guard could not read existing backup {}: {e}",
            backup_path.display()
        )
    })?;
    match classify_bootmgfw_bytes(&backup_bytes, &shim_bytes) {
        BootmgfwIdentity::Genuine {
            len: backup_len, ..
        } => {
            if let Some(parent) = bootmgfw_path.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "genuine-backup guard failed to ensure directory {}: {e}",
                        parent.display()
                    )
                })?;
            }
            fs::copy(&backup_path, &bootmgfw_path).map_err(|e| {
                format!(
                    "genuine-backup guard failed to restore preserved genuine backup {} -> {}: {e}",
                    backup_path.display(),
                    bootmgfw_path.display()
                )
            })?;
            Ok(GenuineBackupGuardOutcome::PreservedExistingGenuineBackup {
                current_reason,
                backup_len,
            })
        }
        BootmgfwIdentity::MatchesStagedShim { len } => Err(format!(
            "refusing to proceed: {SECURE_CHAIN_BOOTMGFW_REL_PATH} is not genuine ({current_reason}) and existing {SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH} also matches staged shimx64.efi ({len} B)"
        )),
        BootmgfwIdentity::TooSmall { len, min_bytes } => Err(format!(
            "refusing to proceed: {SECURE_CHAIN_BOOTMGFW_REL_PATH} is not genuine ({current_reason}) and existing {SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH} is too small ({len} B < {min_bytes} B)"
        )),
    }
}

fn is_bootmgr_token(token: &str) -> bool {
    token.eq_ignore_ascii_case("{bootmgr}")
        || token.eq_ignore_ascii_case(BCD_BOOTMGR_CANONICAL_GUID)
}

/// Returns `true` when `token` is a well-formed `{fwbootmgr} displayorder`
/// entry identifier: a brace-delimited token `{...}` (`{bootmgr}`, a well-known
/// BCD alias such as `{legacy}`/`{memdiag}`/`{ramdiskoptions}`, or a BCD GUID).
/// The interior must be non-empty and free of braces and whitespace.
///
/// Accepting any brace token (not only `{bootmgr}` plus hex GUIDs) is
/// deliberate: it lets boot-order save/restore PRESERVE firmware entries we do
/// not otherwise recognize, instead of silently dropping them.
pub fn is_valid_fwbootmgr_entry_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() < 3 || bytes[0] != b'{' || bytes[bytes.len() - 1] != b'}' {
        return false;
    }
    token[1..token.len() - 1]
        .chars()
        .all(|c| c != '{' && c != '}' && !c.is_whitespace())
}

/// Parses the ordered `{fwbootmgr} displayorder` entry list from
/// `bcdedit /enum {fwbootmgr}` output.
///
/// FAILS CLOSED: if any token in the `displayorder` section is not a
/// well-formed `{...}` entry token, returns an EMPTY list so callers skip the
/// persistent boot-order change rather than ever emit a partial list that would
/// DROP firmware entries when fed to `bcdedit /set {fwbootmgr} displayorder`.
/// The first entry shares the `displayorder` key line; remaining entries are
/// indented continuation lines, and the section ends at the next column-0
/// property line, a blank line, or a separator.
pub fn parse_fwbootmgr_displayorder(enum_output: &str) -> Vec<String> {
    let mut entries = Vec::new();
    let mut in_displayorder = false;

    for raw_line in enum_output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.chars().all(|c| c == '-') {
            if in_displayorder {
                break;
            }
            continue;
        }

        let indented = raw_line.starts_with([' ', '\t']);

        if in_displayorder {
            if indented {
                for tok in trimmed.split_whitespace() {
                    if !is_valid_fwbootmgr_entry_token(tok) {
                        return Vec::new();
                    }
                    entries.push(tok.to_string());
                }
                continue;
            }
            break;
        }

        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let key = parts.next().unwrap_or("").trim();
        let val = parts.next().unwrap_or("").trim();
        if key.eq_ignore_ascii_case("displayorder") {
            in_displayorder = true;
            for tok in val.split_whitespace() {
                if !is_valid_fwbootmgr_entry_token(tok) {
                    return Vec::new();
                }
                entries.push(tok.to_string());
            }
        }
    }

    entries
}

/// Computes a persistent `{fwbootmgr} displayorder` with `{bootmgr}` placed
/// first and all other entries from `current_order` preserved in their
/// original relative order as fallbacks (no entries deleted; duplicates removed
/// case-insensitively).
pub fn compute_bootmgr_first_displayorder(current_order: &[String]) -> Vec<String> {
    let mut result = Vec::with_capacity(current_order.len().max(1));
    result.push("{bootmgr}".to_string());
    for entry in current_order {
        let trimmed = entry.trim();
        if !is_valid_fwbootmgr_entry_token(trimmed) || is_bootmgr_token(trimmed) {
            continue;
        }
        if !result
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            result.push(trimmed.to_string());
        }
    }
    result
}

/// Formats an ordered `{fwbootmgr} displayorder` token list for persistence in
/// `\ib-bootorder.sav` (one validated token per line).
pub fn format_saved_bootorder(order: &[String]) -> Result<String, String> {
    if order.is_empty() {
        return Err("cannot serialize empty {fwbootmgr} displayorder".to_string());
    }
    let mut out = String::new();
    for entry in order {
        let trimmed = entry.trim();
        if !is_valid_fwbootmgr_entry_token(trimmed) {
            return Err(format!(
                "invalid {{fwbootmgr}} displayorder entry token '{trimmed}'"
            ));
        }
        out.push_str(trimmed);
        out.push('\n');
    }
    Ok(out)
}

/// Parses a persisted `\ib-bootorder.sav` payload back into its ordered
/// `{fwbootmgr} displayorder` token list.
pub fn parse_saved_bootorder(content: &str) -> Result<Vec<String>, String> {
    let mut entries = Vec::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !is_valid_fwbootmgr_entry_token(trimmed) {
            return Err(format!(
                "invalid saved boot order entry '{trimmed}' in {SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}"
            ));
        }
        entries.push(trimmed.to_string());
    }
    if entries.is_empty() {
        return Err(format!(
            "{SECURE_CHAIN_BOOTORDER_SAV_REL_PATH} contains no boot order entries"
        ));
    }
    Ok(entries)
}

/// Persists `current_order` to `<esp_root>\ib-bootorder.sav`.
///
/// If `<esp_root>\ib-bootorder.sav` already holds a valid saved order AND
/// `current_order` already starts with `{bootmgr}` (e.g. a retry after a prior
/// deploy promoted `{bootmgr}`), preserves the existing saved order and returns
/// `Ok(false)`. Otherwise writes `current_order` and returns `Ok(true)`.
pub fn save_bootorder_file_in(esp_root: &Path, current_order: &[String]) -> Result<bool, String> {
    let serialized = format_saved_bootorder(current_order)?;
    let path = esp_root.join("ib-bootorder.sav");
    if path.is_file()
        && current_order
            .first()
            .is_some_and(|first| is_bootmgr_token(first.trim()))
        && let Ok(existing_text) = fs::read_to_string(&path)
        && parse_saved_bootorder(&existing_text).is_ok()
    {
        return Ok(false);
    }
    fs::write(&path, serialized.as_bytes()).map_err(|e| {
        format!(
            "failed to write saved boot order to {}: {e}",
            path.display()
        )
    })?;
    Ok(true)
}

/// Loads the saved `{fwbootmgr} displayorder` from `<esp_root>\ib-bootorder.sav`.
///
/// Returns `Ok(None)` when `\ib-bootorder.sav` is absent so callers leave the
/// current firmware boot order untouched instead of inventing one.
pub fn load_saved_bootorder_file_in(esp_root: &Path) -> Result<Option<Vec<String>>, String> {
    let path = esp_root.join("ib-bootorder.sav");
    if !path.is_file() {
        return Ok(None);
    }
    let content = fs::read_to_string(&path).map_err(|e| {
        format!(
            "failed to read saved boot order from {}: {e}",
            path.display()
        )
    })?;
    parse_saved_bootorder(&content).map(Some)
}

fn format_displayorder_set_cmd(entries: &[String]) -> String {
    format!(
        "bcdedit /set {{fwbootmgr}} displayorder {}",
        entries.join(" ")
    )
}

/// Executes the Phase H Secure-Chain deployment by orchestrating our shipped
/// helpers (`ib-tcg-dump.exe`, `ib-install.exe`), verifying genuine
/// `bootmgfw.efi` before backup, staging `\ib-hva.dll` onto the ESP, saving
/// the current `{fwbootmgr} displayorder` to `\ib-bootorder.sav` and promoting
/// `{bootmgr}` first (plus one-shot `bootsequence {bootmgr}`), and scheduling
/// a 5-second Windows reboot.
///
/// Strongly gated: returns `Err` with ZERO side effects unless:
/// - `mode == ExecMode::Execute` and `opts.confirm == true`
///   (otherwise returns [`EXECUTE_USER_GATED_ERR`]);
/// - the process is elevated at High integrity or above;
/// - Secure Boot is reported ON (`Some(true)`);
/// - a TPM is present;
/// - `opts.setup_offset` is `Some(offset)`;
/// - a measurement log (`tcglog.ib`) produced on this machine is present;
/// - Microsoft-signed `shimx64.efi` and `mmx64.efi` are present in `dist_dir`
///   (never fabricated);
/// - all required Secure-Chain companion binaries are available (on disk or
///   in `opts.embedded`).
pub fn execute_secure_chain_install(
    opts: &SecureChainExecuteOptions<'_>,
    mode: ExecMode,
) -> Result<SecureChainExecResult, String> {
    let mut backend = RealSecureChainBackend;
    execute_secure_chain_install_core(opts, mode, &mut backend)
}

/// Executes the Phase H Secure-Chain revert WITHOUT rebooting:
/// mounts the ESP, restores `\EFI\Microsoft\Boot\bootmgfw.efi` from
/// `\ib-bootmgfw.efi` if backed up, restores the saved `{fwbootmgr} displayorder`
/// from `\ib-bootorder.sav` if present, deletes staged Secure-Chain ESP files,
/// unmounts the ESP, and clears pending `MokNew`/`MokAuth` UEFI NVRAM values
/// and `{fwbootmgr} bootsequence`.
///
/// Returns `Err` with ZERO side effects unless `mode == ExecMode::Execute`,
/// `opts.confirm == true`, and the process is elevated at High integrity.
pub fn execute_secure_chain_revert(
    opts: &SecureChainRevertOptions<'_>,
    mode: ExecMode,
) -> Result<SecureChainExecResult, String> {
    let mut backend = RealSecureChainBackend;
    execute_secure_chain_revert_core(opts, mode, &mut backend)
}

#[derive(Debug, Clone)]
struct ResolvedInstallArtifacts {
    ib_tcg_dump_exe: Option<PathBuf>,
    ib_install_exe: PathBuf,
    ib_loader_efi: PathBuf,
    payload_efi: PathBuf,
    hva_dll: PathBuf,
    hva_label: String,
}

#[derive(Debug, Clone)]
struct IbInstallOutput {
    esp_letter: Option<String>,
    stdout: String,
}

#[derive(Debug, Clone)]
struct IbInstallFailure {
    message: String,
    mounted_esp_letter: Option<String>,
}

trait SecureChainExecBackend {
    fn probe_prereqs(
        &mut self,
        dist_dir: &Path,
        embedded: Option<&EmbeddedArtifacts>,
        feature: &str,
        setup_offset: Option<u16>,
        lite: bool,
    ) -> SecureChainPrereqs;

    fn probe_elevation(&mut self) -> (bool, String, bool);

    fn stage_artifacts(
        &mut self,
        dist_dir: &Path,
        embedded: Option<&EmbeddedArtifacts>,
        feature: &str,
        lite: bool,
    ) -> Result<ResolvedInstallArtifacts, String>;

    fn prepare_workdir(
        &mut self,
        dist_dir: &Path,
        shim_path: &Path,
        mokmanager_path: &Path,
        ib_loader_efi: &Path,
        existing_tcglog: Option<&Path>,
    ) -> Result<PathBuf, String>;

    fn run_tcg_dump(&mut self, exe: &Path, output_path: &Path) -> Result<String, String>;

    fn sync_file(&mut self, src: &Path, dst: &Path) -> Result<(), String>;

    fn guard_genuine_bootmgfw_backup(
        &mut self,
        shim_path: &Path,
    ) -> Result<GenuineBackupGuardOutcome, String>;

    fn run_ib_install(
        &mut self,
        exe: &Path,
        payload_efi: &Path,
        workdir: &Path,
        setup_offset: u16,
        lite: bool,
    ) -> Result<IbInstallOutput, IbInstallFailure>;

    fn sync_mok_back(&mut self, workdir: &Path, dist_dir: &Path) -> Result<(), String>;

    fn pick_unused_esp_letter(&mut self) -> String;

    fn mount_esp(&mut self, esp_letter: &str) -> Result<(), String>;

    fn unmount_esp(&mut self, esp_letter: &str) -> Result<(), String>;

    fn copy_hva_to_esp(&mut self, hva_src: &Path, esp_letter: &str) -> Result<(), String>;

    fn set_hypervisor_launch_auto(&mut self) -> Result<(), String>;

    fn query_fwbootmgr_displayorder(&mut self) -> Result<Vec<String>, String>;

    fn save_bootorder_to_esp(&mut self, esp_letter: &str, order: &[String])
    -> Result<bool, String>;

    fn load_saved_bootorder_from_esp(&mut self, esp_letter: &str)
    -> Result<Option<Vec<String>>, String>;

    fn set_fwbootmgr_displayorder(&mut self, order: &[String]) -> Result<(), String>;

    fn set_one_shot_boot_entry(&mut self) -> Result<(), String>;

    fn schedule_reboot(&mut self) -> Result<(), String>;

    fn restore_bootmgfw_from_backup(&mut self, esp_letter: &str) -> Result<bool, String>;

    fn remove_staged_esp_files(&mut self, esp_letter: &str) -> Result<Vec<String>, String>;

    fn clear_nvram_values(&mut self) -> Result<Vec<String>, String>;

    fn cleanup_workdir(&mut self, workdir: &Path);
}

fn execute_secure_chain_install_core<B: SecureChainExecBackend>(
    opts: &SecureChainExecuteOptions<'_>,
    mode: ExecMode,
    backend: &mut B,
) -> Result<SecureChainExecResult, String> {
    if mode != ExecMode::Execute || !opts.confirm {
        return Err(EXECUTE_USER_GATED_ERR.to_string());
    }

    let prereqs = backend.probe_prereqs(
        opts.dist_dir,
        opts.embedded,
        opts.feature,
        opts.setup_offset,
        opts.lite,
    );
    prereqs.validate_for_profile(opts.lite)?;

    let setup_offset = if opts.lite {
        LITE_PROFILE_SENTINEL
    } else {
        prereqs
            .setup_offset
            .ok_or_else(|| "AMI Setup offset not provided".to_string())?
    };
    let shim_path = prereqs
        .shim_path
        .clone()
        .ok_or_else(|| "Microsoft-signed shimx64.efi not found".to_string())?;
    let mokmanager_path = prereqs
        .mokmanager_path
        .clone()
        .ok_or_else(|| "Microsoft-signed mmx64.efi not found".to_string())?;
    let existing_tcglog = if opts.lite {
        None
    } else {
        Some(
            prereqs
                .tcglog_path
                .clone()
                .ok_or_else(|| "measurement log tcglog.ib not found".to_string())?,
        )
    };

    let mut commands = Vec::new();
    let mut logs = Vec::new();
    if opts.lite {
        logs.push(format!(
            "[prereq] Lite profile: verified elevation ({}), Secure Boot ON, and shim/mmx64 (skipping TPM 2.0, AMI Setup offset, and tcglog.ib; sentinel 0x{LITE_PROFILE_SENTINEL:X}).",
            prereqs.integrity_level
        ));
    } else {
        logs.push(format!(
            "[prereq] Verified elevation ({}), Secure Boot ON, TPM 2.0 present, Setup offset 0x{setup_offset:X} (carried in ib-config.bin for ib-loader at boot), shim/mmx64, and tcglog.ib.",
            prereqs.integrity_level
        ));
        if setup_offset == DEFAULT_SETUP_OFFSET {
            logs.push(format!(
                "[prereq] Note: Setup offset 0x{setup_offset:X} is the reference/VM default (UNVERIFIED on other boards); ib-install validates Setup[0x{setup_offset:X}] read-only before staging, and you can confirm your board's offset with `sc-dump-setup`."
            ));
        }
    }

    let resolved = backend.stage_artifacts(
        opts.dist_dir,
        opts.embedded,
        &prereqs.arch_feature,
        opts.lite,
    )?;
    logs.push(format!(
        "[stage] Resolved companions (arch={}, hva={}).",
        prereqs.arch_feature, resolved.hva_label
    ));

    let workdir = backend.prepare_workdir(
        opts.dist_dir,
        &shim_path,
        &mokmanager_path,
        &resolved.ib_loader_efi,
        existing_tcglog.as_deref(),
    )?;

    let mut preserve_workdir = false;
    let run_res = run_install_steps(
        opts,
        setup_offset,
        &shim_path,
        &resolved,
        &workdir,
        backend,
        &mut commands,
        &mut logs,
        &mut preserve_workdir,
    );
    if !preserve_workdir {
        backend.cleanup_workdir(&workdir);
    }
    match run_res {
        Ok(res) => Ok(res),
        Err(err) if preserve_workdir => Err(format!(
            "{err} (WARNING: workdir {} preserved because MOK keypair sync failed; copy mok.key/mok.der manually)",
            workdir.display()
        )),
        Err(err) => Err(err),
    }
}

fn rollback_bootmgfw_on_failure<B: SecureChainExecBackend>(
    backend: &mut B,
    esp_letter: Option<&str>,
    already_mounted: bool,
    step_err: String,
    logs: &mut Vec<String>,
) -> String {
    let (letter, need_mount) = match esp_letter {
        Some(l) => (l.to_string(), !already_mounted),
        None => (backend.pick_unused_esp_letter(), !already_mounted),
    };

    let mounted = if need_mount {
        match backend.mount_esp(&letter) {
            Ok(()) => true,
            Err(m_err) => {
                logs.push(format!(
                    "[rollback] Failed to mount ESP {letter} to restore bootmgfw.efi: {m_err}"
                ));
                return format!(
                    "{step_err} (rollback warning: could not mount ESP {letter} to restore {SECURE_CHAIN_BOOTMGFW_REL_PATH}: {m_err})"
                );
            }
        }
    } else {
        true
    };

    let restore_note = if mounted {
        let mut restored = false;
        let mut order_restore_failed = false;
        let mut notes = Vec::new();

        // 1. Restore genuine bootmgfw.efi from \ib-bootmgfw.efi.
        match backend.restore_bootmgfw_from_backup(&letter) {
            Ok(true) => {
                restored = true;
                logs.push(format!(
                    "[rollback] Restored {letter}{SECURE_CHAIN_BOOTMGFW_REL_PATH} from {letter}{SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH}."
                ));
                notes.push(format!("restored {SECURE_CHAIN_BOOTMGFW_REL_PATH} from backup"));
            }
            Ok(false) => {
                logs.push(format!(
                    "[rollback] Backup {letter}{SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH} not present on ESP; original bootmgfw.efi untouched."
                ));
                notes.push("bootmgfw.efi backup was not present (not overwritten)".to_string());
            }
            Err(r_err) => {
                logs.push(format!(
                    "[rollback] Failed to restore {SECURE_CHAIN_BOOTMGFW_REL_PATH}: {r_err}"
                ));
                notes.push(format!(
                    "FAILED to restore {SECURE_CHAIN_BOOTMGFW_REL_PATH}: {r_err}"
                ));
            }
        }

        // 2. Restore the saved {fwbootmgr} displayorder REGARDLESS of whether the
        //    bootmgfw.efi restore above succeeded: putting the original (e.g.
        //    SAFE-first) order back makes the next boot fall through to a genuine
        //    Windows entry even when bootmgfw.efi is still shim.
        match backend.load_saved_bootorder_from_esp(&letter) {
            Ok(Some(saved_order)) => match backend.set_fwbootmgr_displayorder(&saved_order) {
                Ok(()) => {
                    logs.push(format!(
                        "[rollback] Restored {{fwbootmgr}} displayorder from {letter}{SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}: {}.",
                        saved_order.join(" ")
                    ));
                    notes.push("restored saved {fwbootmgr} displayorder".to_string());
                }
                Err(bo_err) => {
                    order_restore_failed = true;
                    logs.push(format!(
                        "[rollback] Warning: failed to restore saved {{fwbootmgr}} displayorder ({}) from {letter}{SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}: {bo_err}",
                        saved_order.join(" ")
                    ));
                    notes.push(format!("warning: boot order restore failed: {bo_err}"));
                }
            },
            Ok(None) => {}
            Err(bo_err) => {
                order_restore_failed = true;
                logs.push(format!(
                    "[rollback] Warning: failed to read {letter}{SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}: {bo_err}"
                ));
                notes.push(format!("warning: saved boot order read failed: {bo_err}"));
            }
        }

        // 3. Clear pending NVRAM MokNew/MokAuth and {fwbootmgr} bootsequence
        //    REGARDLESS of the bootmgfw.efi restore result, so the one-shot
        //    bootsequence cannot keep pointing the next boot at shim.
        match backend.clear_nvram_values() {
            Ok(cleared) => {
                logs.push(format!(
                    "[rollback] Cleared NVRAM values ({}).",
                    if cleared.is_empty() {
                        "none pending".to_string()
                    } else {
                        cleared.join(", ")
                    }
                ));
                if !cleared.is_empty() {
                    notes.push(format!("cleared {} NVRAM entry(s)", cleared.len()));
                }
            }
            Err(nv_err) => {
                logs.push(format!(
                    "[rollback] Warning: failed to clear NVRAM values: {nv_err}"
                ));
                notes.push(format!("warning: NVRAM clear failed: {nv_err}"));
            }
        }

        // 4. Delete staged ESP files (including \ib-bootmgfw.efi and
        //    \ib-bootorder.sav) ONLY after the bootmgfw.efi restore succeeded AND
        //    the saved boot order was restored (or was absent). If the order
        //    restore failed, PRESERVE \ib-bootorder.sav and the backup so a later
        //    Secure-Chain revert can retry the restore.
        if restored && !order_restore_failed {
            match backend.remove_staged_esp_files(&letter) {
                Ok(removed) => {
                    if !removed.is_empty() {
                        logs.push(format!(
                            "[rollback] Removed {} staged ESP file(s): {}",
                            removed.len(),
                            removed.join(", ")
                        ));
                        notes.push(format!("removed {} staged ESP file(s)", removed.len()));
                    } else {
                        logs.push(
                            "[rollback] No staged Secure-Chain ESP files remained to remove."
                                .to_string(),
                        );
                    }
                }
                Err(del_err) => {
                    logs.push(format!(
                        "[rollback] Warning: failed to remove staged ESP files on {letter}: {del_err}"
                    ));
                    notes.push(format!("warning: staged ESP cleanup failed: {del_err}"));
                }
            }
        } else if restored {
            logs.push(format!(
                "[rollback] Preserved staged ESP files (incl. {SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}) because the saved boot order could not be restored; re-run Secure-Chain revert to retry."
            ));
            notes.push("preserved staged ESP files for revert retry".to_string());
        }

        if let Err(u_err) = backend.unmount_esp(&letter) {
            logs.push(format!(
                "[rollback] Warning: failed to unmount ESP {letter}: {u_err}"
            ));
        }

        notes.join("; ")
    } else {
        "ESP not mounted".to_string()
    };

    format!("{step_err} (rollback: {restore_note})")
}

#[allow(clippy::too_many_arguments)]
fn run_install_steps<B: SecureChainExecBackend>(
    opts: &SecureChainExecuteOptions<'_>,
    setup_offset: u16,
    shim_path: &Path,
    resolved: &ResolvedInstallArtifacts,
    workdir: &Path,
    backend: &mut B,
    commands: &mut Vec<String>,
    logs: &mut Vec<String>,
    preserve_workdir: &mut bool,
) -> Result<SecureChainExecResult, String> {
    // Step 1: Run ib-tcg-dump.exe on THIS machine to produce a fresh tcglog.ib
    // (skipped completely in lite profile).
    if opts.lite {
        logs.push(
            "[step 1/5] Lite profile: skipping ib-tcg-dump.exe (Setup adjustment and measured-boot replay disabled)."
                .to_string(),
        );
    } else {
        let ib_tcg_dump_exe = resolved
            .ib_tcg_dump_exe
            .as_ref()
            .ok_or_else(|| "step 1 (ib-tcg-dump.exe) companion path was not staged".to_string())?;
        let work_tcglog = workdir.join("tcglog.ib");
        let tcg_cmd = format!(
            r#""{}" "{}""#,
            ib_tcg_dump_exe.display(),
            work_tcglog.display()
        );
        logs.push(format!("[step 1/5] Running ib-tcg-dump.exe: {tcg_cmd}"));
        let tcg_out = backend
            .run_tcg_dump(ib_tcg_dump_exe, &work_tcglog)
            .map_err(|e| format!("step 1 (ib-tcg-dump.exe) failed: {e}"))?;
        commands.push(tcg_cmd);
        if !tcg_out.trim().is_empty() {
            logs.push(format!("[step 1/5] {}", first_line_or_summary(&tcg_out)));
        }
        let dist_tcglog = opts.dist_dir.join("tcglog.ib");
        if let Err(sync_err) = backend.sync_file(&work_tcglog, &dist_tcglog) {
            logs.push(format!(
                "[step 1/5] Note: could not refresh {}: {sync_err}",
                dist_tcglog.display()
            ));
        }
    }

    // Step 2: Verify current \EFI\Microsoft\Boot\bootmgfw.efi is a genuine
    // Windows Boot Manager (never overwrite \ib-bootmgfw.efi with shim), then
    // run ib-install.exe with Setup offset (or --lite in lite profile) to sign
    // ib-loader.efi, write MokNew/MokAuth (or \ib-mok.der fallback), back up
    // genuine bootmgfw.efi, and stage shim/mmx64/grubx64/ib-load/ib-config
    // (plus tcglog in normal mode).
    match backend.guard_genuine_bootmgfw_backup(shim_path) {
        Ok(GenuineBackupGuardOutcome::BackedUpGenuine { len }) => {
            logs.push(format!(
                "[step 2/5] Genuine-backup guard: verified {SECURE_CHAIN_BOOTMGFW_REL_PATH} ({len} B, genuine Windows Boot Manager) and backed up to {SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH}."
            ));
        }
        Ok(GenuineBackupGuardOutcome::PreservedExistingGenuineBackup {
            current_reason,
            backup_len,
        }) => {
            logs.push(format!(
                "[step 2/5] Genuine-backup guard: current {SECURE_CHAIN_BOOTMGFW_REL_PATH} is not genuine ({current_reason}); preserved existing genuine {SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH} ({backup_len} B) and restored it before running ib-install.exe."
            ));
        }
        Err(err) => {
            return Err(format!(
                "step 2 (genuine bootmgfw.efi backup guard) failed: {err}"
            ));
        }
    }

    let install_cmd = if opts.lite {
        format!(
            r#"pushd "{}" && "{}" --lite "{}" && popd"#,
            workdir.display(),
            resolved.ib_install_exe.display(),
            resolved.payload_efi.display()
        )
    } else {
        format!(
            r#"pushd "{}" && "{}" "{}" (offset 0x{setup_offset:X}) && popd"#,
            workdir.display(),
            resolved.ib_install_exe.display(),
            resolved.payload_efi.display()
        )
    };
    logs.push(format!("[step 2/5] Running ib-install.exe: {install_cmd}"));
    let ib_out = match backend.run_ib_install(
        &resolved.ib_install_exe,
        &resolved.payload_efi,
        workdir,
        setup_offset,
        opts.lite,
    ) {
        Ok(out) => out,
        Err(fail) => {
            let err_msg = format!("step 2 (ib-install.exe) failed: {}", fail.message);
            if let Some(letter) = fail.mounted_esp_letter.as_deref() {
                return Err(rollback_bootmgfw_on_failure(
                    backend,
                    Some(letter),
                    true,
                    err_msg,
                    logs,
                ));
            }
            return Err(err_msg);
        }
    };
    commands.push(install_cmd);
    let mok_esp_fallback = ib_out.stdout.contains("ib-mok.der")
        || ib_out.stdout.contains("Enroll key from disk");
    if !ib_out.stdout.trim().is_empty() {
        logs.push(format!(
            "[step 2/5] {}",
            first_line_or_summary(&ib_out.stdout)
        ));
    }
    if mok_esp_fallback {
        logs.push(format!(
            "[step 2/5] Note: firmware blocked OS-runtime MOK NVRAM writes; ib-install staged {SECURE_CHAIN_MOK_DER_REL_PATH} on the ESP — in MokManager choose \"Enroll key from disk\" -> {SECURE_CHAIN_MOK_DER_REL_PATH}."
        ));
    }
    if let Err(mok_err) = backend.sync_mok_back(workdir, opts.dist_dir) {
        *preserve_workdir = true;
        logs.push(format!(
            "[step 2/5] WARNING: failed to sync MOK keypair back to {}: {mok_err}. Preserving workdir {} so the enrolled mok.key/mok.der is NOT lost — copy them manually.",
            opts.dist_dir.display(),
            workdir.display()
        ));
    }

    // Step 3: Stage arch-specific HVA DLL onto the ESP at \ib-hva.dll, ensure
    // Hyper-V autostart, and unmount the ESP.
    let (esp_letter, mounted_by_us) = match ib_out.esp_letter {
        Some(letter) => (letter, false),
        None => {
            let letter = backend.pick_unused_esp_letter();
            if let Err(m_err) = backend.mount_esp(&letter) {
                let step_err = format!(
                    "step 3 failed: ib-install.exe did not report mounted ESP letter and mountvol {letter} /S failed ({m_err}); {SECURE_CHAIN_BOOTMGFW_REL_PATH} may remain replaced by shim with no {SECURE_CHAIN_HVA_REL_PATH} staged — run Secure-Chain revert if rollback could not restore it"
                );
                return Err(rollback_bootmgfw_on_failure(
                    backend,
                    Some(&letter),
                    true,
                    step_err,
                    logs,
                ));
            }
            commands.push(format!("mountvol {letter} /S"));
            (letter, true)
        }
    };
    if !mounted_by_us {
        logs.push(format!(
            "[step 3/5] Reusing ESP mounted at {esp_letter} by ib-install.exe."
        ));
    }

    let copy_cmd = format!(
        r#"copy /Y "{}" "{esp_letter}{SECURE_CHAIN_HVA_REL_PATH}""#,
        resolved.hva_label
    );
    logs.push(format!(
        "[step 3/5] Staging HVA DLL to {esp_letter}{SECURE_CHAIN_HVA_REL_PATH}."
    ));
    if let Err(err) = backend.copy_hva_to_esp(&resolved.hva_dll, &esp_letter) {
        return Err(rollback_bootmgfw_on_failure(
            backend,
            Some(&esp_letter),
            true,
            format!("step 3 (copy HVA to {esp_letter}{SECURE_CHAIN_HVA_REL_PATH}) failed: {err}"),
            logs,
        ));
    }
    commands.push(copy_cmd);

    if let Err(err) = backend.set_hypervisor_launch_auto() {
        return Err(rollback_bootmgfw_on_failure(
            backend,
            Some(&esp_letter),
            true,
            format!("step 3 (bcdedit hypervisorlaunchtype auto) failed: {err}"),
            logs,
        ));
    }
    commands.push("bcdedit /set hypervisorlaunchtype auto".to_string());

    // Record the current {fwbootmgr} displayorder onto the ESP (\ib-bootorder.sav)
    // before unmounting ESP and modifying persistent boot order in Step 4.
    // Non-fatal: match Step 4's non-fatal boot-sequencing semantics.
    let saved_displayorder = match backend.query_fwbootmgr_displayorder() {
        Ok(current_order) => match backend.save_bootorder_to_esp(&esp_letter, &current_order) {
            Ok(true) => {
                logs.push(format!(
                    "[step 3/5] Saved current {{fwbootmgr}} displayorder ({}) to {esp_letter}{SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}.",
                    current_order.join(" ")
                ));
                Some(current_order)
            }
            Ok(false) => {
                logs.push(format!(
                    "[step 3/5] Preserved existing saved {{fwbootmgr}} displayorder in {esp_letter}{SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}."
                ));
                Some(current_order)
            }
            Err(err) => {
                logs.push(format!(
                    "[step 3/5] WARNING: failed to persist original {{fwbootmgr}} displayorder to {esp_letter}{SECURE_CHAIN_BOOTORDER_SAV_REL_PATH} ({err}); continuing without changing persistent displayorder."
                ));
                None
            }
        },
        Err(err) => {
            logs.push(format!(
                "[step 3/5] WARNING: failed to query current {{fwbootmgr}} displayorder ({err}); continuing without changing persistent displayorder."
            ));
            None
        }
    };

    if let Err(err) = backend.unmount_esp(&esp_letter) {
        return Err(rollback_bootmgfw_on_failure(
            backend,
            Some(&esp_letter),
            true,
            format!("step 3 (unmount ESP {esp_letter}) failed: {err}"),
            logs,
        ));
    }
    commands.push(format!("mountvol {esp_letter} /D"));
    logs.push(format!("[step 3/5] Unmounted ESP {esp_letter}."));

    // Step 4: Set PERSISTENT {fwbootmgr} displayorder with {bootmgr} first
    // (preserving all existing entries after it as fallbacks) so BOTH Boot 1
    // and Boot 2 launch \EFI\Microsoft\Boot\bootmgfw.efi (= shim), plus a
    // best-effort one-shot {fwbootmgr} bootsequence {bootmgr} for Boot 1.
    // Both operations are NON-FATAL: log a warning on failure and continue
    // without rollback because shim is already staged at bootmgfw.efi.
    if let Some(current_order) = saved_displayorder {
        let desired_order = compute_bootmgr_first_displayorder(&current_order);
        let displayorder_cmd = format_displayorder_set_cmd(&desired_order);
        logs.push(format!(
            "[step 4/5] Setting persistent firmware boot order ({displayorder_cmd})."
        ));
        match backend.set_fwbootmgr_displayorder(&desired_order) {
            Ok(()) => {
                commands.push(displayorder_cmd);
            }
            Err(err) => {
                logs.push(format!(
                    "[step 4/5] WARNING: failed to set persistent {{fwbootmgr}} displayorder ({err}); continuing without rollback because shim is already staged at {SECURE_CHAIN_BOOTMGFW_REL_PATH}."
                ));
            }
        }
    }

    logs.push(
        "[step 4/5] Setting one-shot next-boot entry (bcdedit /set {fwbootmgr} bootsequence {bootmgr})."
            .to_string(),
    );
    match backend.set_one_shot_boot_entry() {
        Ok(()) => {
            commands.push("bcdedit /set {fwbootmgr} bootsequence {bootmgr}".to_string());
        }
        Err(err) => {
            logs.push(format!(
                "[step 4/5] WARNING: failed to set one-shot boot entry ({err}); continuing without rollback because shim is already staged as the default {SECURE_CHAIN_BOOTMGFW_REL_PATH}."
            ));
        }
    }

    // Step 5: Schedule 5-second Windows reboot using the same shutdown /r mechanism
    // as standalone Deploy & Reboot.
    if mok_esp_fallback {
        logs.push(format!(
            "[step 5/5] Scheduling reboot (on next boot in MokManager choose \"Enroll key from disk\" -> {SECURE_CHAIN_MOK_DER_REL_PATH})."
        ));
    } else {
        logs.push(format!(
            "[step 5/5] Scheduling reboot (MOK enrollment password on next boot: {SECURE_CHAIN_MOK_PASSWORD})."
        ));
    }
    if let Err(err) = backend.schedule_reboot() {
        return Err(rollback_bootmgfw_on_failure(
            backend,
            Some(&esp_letter),
            false,
            format!("step 5 (schedule reboot) failed: {err}"),
            logs,
        ));
    }
    commands.push(SECURE_CHAIN_REBOOT_COMMAND_DISPLAY.to_string());

    Ok(SecureChainExecResult {
        commands: std::mem::take(commands),
        logs: std::mem::take(logs),
        esp_letter,
        reboot_scheduled: true,
    })
}

fn execute_secure_chain_revert_core<B: SecureChainExecBackend>(
    opts: &SecureChainRevertOptions<'_>,
    mode: ExecMode,
    backend: &mut B,
) -> Result<SecureChainExecResult, String> {
    if mode != ExecMode::Execute || !opts.confirm {
        return Err(EXECUTE_USER_GATED_ERR.to_string());
    }

    let (is_elevated, integrity_level, integrity_at_least_high) = backend.probe_elevation();
    if !is_elevated || !integrity_at_least_high {
        return Err(format!(
            "secure-chain revert in Execute mode requires elevated High integrity (current: elevated={is_elevated}, integrity={integrity_level})"
        ));
    }

    let mut commands = Vec::new();
    let mut logs = Vec::new();
    logs.push(format!(
        "[revert] Starting Secure-Chain revert (dist={}, integrity={integrity_level}; no reboot).",
        opts.dist_dir.display()
    ));

    let esp_letter = backend.pick_unused_esp_letter();
    backend
        .mount_esp(&esp_letter)
        .map_err(|e| format!("revert failed to mount ESP at {esp_letter}: {e}"))?;
    commands.push(format!("mountvol {esp_letter} /S"));

    // Step 1: Restore original bootmgfw.efi BEFORE removing backup or staged files.
    match backend.restore_bootmgfw_from_backup(&esp_letter) {
        Ok(true) => {
            commands.push(format!(
                r#"copy /Y "{esp_letter}{SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH}" "{esp_letter}{SECURE_CHAIN_BOOTMGFW_REL_PATH}""#
            ));
            logs.push(format!(
                "[revert 1/4] Restored {esp_letter}{SECURE_CHAIN_BOOTMGFW_REL_PATH} from {esp_letter}{SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH}."
            ));
        }
        Ok(false) => {
            logs.push(format!(
                "[revert 1/4] Backup {esp_letter}{SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH} not present (already restored or not staged)."
            ));
        }
        Err(err) => {
            let _ = backend.unmount_esp(&esp_letter);
            return Err(format!(
                "revert aborted before deleting staged files: failed to restore {SECURE_CHAIN_BOOTMGFW_REL_PATH}: {err}"
            ));
        }
    }

    // Step 2: Restore saved {fwbootmgr} displayorder from \ib-bootorder.sav (if present)
    // BEFORE removing staged ESP files. If absent, leave boot order unchanged.
    let mut order_restore_failed = false;
    match backend.load_saved_bootorder_from_esp(&esp_letter) {
        Ok(Some(saved_order)) => {
            let restore_cmd = format_displayorder_set_cmd(&saved_order);
            match backend.set_fwbootmgr_displayorder(&saved_order) {
                Ok(()) => {
                    commands.push(restore_cmd);
                    logs.push(format!(
                        "[revert 2/4] Restored {{fwbootmgr}} displayorder from {esp_letter}{SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}: {}.",
                        saved_order.join(" ")
                    ));
                }
                Err(err) => {
                    order_restore_failed = true;
                    logs.push(format!(
                        "[revert 2/4] WARNING: failed to restore saved {{fwbootmgr}} displayorder ({}) from {esp_letter}{SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}: {err}",
                        saved_order.join(" ")
                    ));
                }
            }
        }
        Ok(None) => {
            logs.push(format!(
                "[revert 2/4] Saved boot order {esp_letter}{SECURE_CHAIN_BOOTORDER_SAV_REL_PATH} not present; leaving {{fwbootmgr}} displayorder unchanged."
            ));
        }
        Err(err) => {
            order_restore_failed = true;
            logs.push(format!(
                "[revert 2/4] WARNING: failed to read {esp_letter}{SECURE_CHAIN_BOOTORDER_SAV_REL_PATH} ({err}); leaving {{fwbootmgr}} displayorder unchanged."
            ));
        }
    }

    // Step 3: Remove staged Secure-Chain files from ESP (including \ib-bootorder.sav).
    // If the saved boot order could not be restored above, PRESERVE the staged
    // files (notably \ib-bootorder.sav) so a re-run of revert can retry the
    // restore instead of permanently losing the original order.
    if order_restore_failed {
        logs.push(format!(
            "[revert 3/4] Preserved staged ESP files (incl. {esp_letter}{SECURE_CHAIN_BOOTORDER_SAV_REL_PATH}) because the saved boot order could not be restored; re-run Secure-Chain revert to retry."
        ));
    } else {
        let removed = match backend.remove_staged_esp_files(&esp_letter) {
            Ok(list) => list,
            Err(err) => {
                let _ = backend.unmount_esp(&esp_letter);
                return Err(format!(
                    "revert failed removing staged Secure-Chain ESP files: {err}"
                ));
            }
        };
        if !removed.is_empty() {
            let quoted = removed
                .iter()
                .map(|rel| format!(r#""{esp_letter}{rel}""#))
                .collect::<Vec<_>>()
                .join(" ");
            commands.push(format!("del /F /Q {quoted}"));
            logs.push(format!(
                "[revert 3/4] Removed {} staged ESP file(s): {}",
                removed.len(),
                removed.join(", ")
            ));
        } else {
            logs.push(
                "[revert 3/4] No staged Secure-Chain ESP files found to remove.".to_string(),
            );
        }
    }

    backend
        .unmount_esp(&esp_letter)
        .map_err(|e| format!("revert failed to unmount ESP {esp_letter}: {e}"))?;
    commands.push(format!("mountvol {esp_letter} /D"));

    // Step 4: Clear pending Secure-Chain UEFI NVRAM values (MokNew, MokAuth, bootsequence).
    let cleared = backend
        .clear_nvram_values()
        .map_err(|e| format!("revert failed clearing Secure-Chain NVRAM values: {e}"))?;
    for entry in &cleared {
        commands.push(entry.clone());
    }
    logs.push(format!(
        "[revert 4/4] Cleared NVRAM values ({}). Revert complete without reboot.",
        if cleared.is_empty() {
            "none pending".to_string()
        } else {
            cleared.join(", ")
        }
    ));

    Ok(SecureChainExecResult {
        commands,
        logs,
        esp_letter,
        reboot_scheduled: false,
    })
}

fn first_line_or_summary(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_string()
}

/// Parses the ESP drive letter printed by `ib-install.exe` on success:
/// `"ib-install: staged; the ESP stays mounted at X:\\"`.
fn parse_ib_install_esp_letter(stdout: &str) -> Option<String> {
    const MARKER: &str = "the ESP stays mounted at ";
    for line in stdout.lines() {
        if let Some(pos) = line.find(MARKER) {
            let rest = &line[pos + MARKER.len()..];
            let mut chars = rest.chars();
            if let (Some(letter), Some(':')) = (chars.next(), chars.next())
                && letter.is_ascii_alphabetic()
            {
                return Some(format!("{}:", letter.to_ascii_uppercase()));
            }
        }
    }
    None
}

fn drive_letter_from_mask_diff(before: u32, after: u32) -> Option<String> {
    let added = after & !before;
    for bit in 0..26u32 {
        if (added & (1u32 << bit)) != 0 {
            let letter = (b'A' + bit as u8) as char;
            return Some(format!("{letter}:"));
        }
    }
    None
}

#[cfg(windows)]
fn sc_logical_drives_mask() -> u32 {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLogicalDrives() -> u32;
    }
    // SAFETY: Read-only Win32 query returning a 26-bit active logical drive mask.
    unsafe { GetLogicalDrives() }
}

#[cfg(not(windows))]
fn sc_logical_drives_mask() -> u32 {
    0
}

fn new_hidden_command<S: AsRef<std::ffi::OsStr>>(program: S) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

fn run_host_cmd(program: &str, args: &[&str]) -> Result<String, String> {
    let out = new_hidden_command(program)
        .args(args)
        .output()
        .map_err(|e| format!("failed to execute '{program} {}': {e}", args.join(" ")))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        return Err(format!(
            "command '{program} {}' failed ({}):\nstdout: {stdout}\nstderr: {stderr}",
            args.join(" "),
            out.status
        ));
    }
    Ok(stdout)
}

fn resolve_companion_file(
    name: &str,
    dist_dir: &Path,
    embedded: Option<&EmbeddedArtifacts>,
) -> Result<(PathBuf, String), String> {
    let on_disk = dist_dir.join(name);
    if on_disk.is_file() {
        let label = on_disk.display().to_string();
        return Ok((on_disk, label));
    }
    if let Some(emb) = embedded
        && let Some(file) = emb.find(name)
    {
        let staged = emb.stage_to_temp(file)?;
        return Ok((staged, format!("embedded:{}", file.name)));
    }
    Err(format!(
        "required Secure-Chain companion '{name}' not found in {} or embedded bundle",
        dist_dir.display()
    ))
}

struct RealSecureChainBackend;

impl SecureChainExecBackend for RealSecureChainBackend {
    fn probe_prereqs(
        &mut self,
        dist_dir: &Path,
        embedded: Option<&EmbeddedArtifacts>,
        feature: &str,
        setup_offset: Option<u16>,
        lite: bool,
    ) -> SecureChainPrereqs {
        evaluate_secure_chain_prereqs_for_profile(dist_dir, embedded, feature, setup_offset, lite)
    }

    fn probe_elevation(&mut self) -> (bool, String, bool) {
        let tok = query_token_privilege_info();
        (
            tok.is_elevated,
            tok.integrity_name(),
            tok.integrity_level.is_at_least_high(),
        )
    }

    fn stage_artifacts(
        &mut self,
        dist_dir: &Path,
        embedded: Option<&EmbeddedArtifacts>,
        feature: &str,
        lite: bool,
    ) -> Result<ResolvedInstallArtifacts, String> {
        let hva_name = match feature {
            "intel" => "hyperv-attachment.dll",
            "amd" => "hyperv-attachment.amd.dll",
            other => {
                return Err(format!(
                    "unsupported arch feature '{other}'; expected 'intel' or 'amd'"
                ));
            }
        };
        let ib_tcg_dump_exe = if lite {
            None
        } else {
            let (path, _) = resolve_companion_file("ib-tcg-dump.exe", dist_dir, embedded)?;
            Some(path)
        };
        let (ib_install_exe, _) = resolve_companion_file("ib-install.exe", dist_dir, embedded)?;
        let (ib_loader_efi, _) = resolve_companion_file("ib-loader.efi", dist_dir, embedded)?;
        let (payload_efi, _) =
            resolve_companion_file("uefi-boot-ib-payload.efi", dist_dir, embedded)?;
        let (hva_dll, hva_label) = resolve_companion_file(hva_name, dist_dir, embedded)?;

        Ok(ResolvedInstallArtifacts {
            ib_tcg_dump_exe,
            ib_install_exe,
            ib_loader_efi,
            payload_efi,
            hva_dll,
            hva_label,
        })
    }

    fn prepare_workdir(
        &mut self,
        dist_dir: &Path,
        shim_path: &Path,
        mokmanager_path: &Path,
        ib_loader_efi: &Path,
        existing_tcglog: Option<&Path>,
    ) -> Result<PathBuf, String> {
        // Mirror ib-install's half-keypair protection: refuse if exactly one of
        // mok.key / mok.der exists in dist_dir so ib-install cannot generate a
        // fresh keypair that orphans the surviving half.
        let mok_key = dist_dir.join("mok.key");
        let mok_der = dist_dir.join("mok.der");
        let has_mok_pair = match (mok_key.exists(), mok_der.exists()) {
            (true, true) => true,
            (true, false) => {
                return Err(format!(
                    "incomplete MOK keypair in {}: mok.key exists without matching mok.der — restore mok.der or remove mok.key before running ib-install",
                    dist_dir.display()
                ));
            }
            (false, true) => {
                return Err(format!(
                    "incomplete MOK keypair in {}: mok.der exists without matching mok.key — restore mok.key or remove mok.der before running ib-install",
                    dist_dir.display()
                ));
            }
            (false, false) => false,
        };

        let seq = SC_WORKDIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let workdir = std::env::temp_dir().join(format!(
            "hyper-v-rs-sc-work-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&workdir);
        fs::create_dir_all(&workdir).map_err(|e| {
            format!(
                "failed to create Secure-Chain staging workdir {}: {e}",
                workdir.display()
            )
        })?;

        let copy_req = |src: &Path, dst_name: &str| -> Result<(), String> {
            let dst = workdir.join(dst_name);
            fs::copy(src, &dst).map_err(|e| {
                format!(
                    "failed to copy {} -> {}: {e}",
                    src.display(),
                    dst.display()
                )
            })?;
            Ok(())
        };

        let populate = || -> Result<(), String> {
            copy_req(shim_path, "shimx64.efi")?;
            copy_req(mokmanager_path, "mmx64.efi")?;
            copy_req(ib_loader_efi, "ib-loader.efi")?;
            if let Some(tcglog) = existing_tcglog {
                copy_req(tcglog, "tcglog.ib")?;
            }

            // Preserve any existing MOK key pair from dist_dir so ib-install reuses
            // an already-enrolled MOK rather than generating a new key.
            if has_mok_pair {
                copy_req(&mok_key, "mok.key")?;
                copy_req(&mok_der, "mok.der")?;
            }
            Ok(())
        };

        if let Err(err) = populate() {
            let _ = fs::remove_dir_all(&workdir);
            return Err(err);
        }

        Ok(workdir)
    }

    fn run_tcg_dump(&mut self, exe: &Path, output_path: &Path) -> Result<String, String> {
        let out = new_hidden_command(exe)
            .arg(output_path)
            .output()
            .map_err(|e| format!("failed to spawn {}: {e}", exe.display()))?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if !out.status.success() {
            return Err(format!(
                "{} exited with {}:\nstdout: {stdout}\nstderr: {stderr}",
                exe.display(),
                out.status
            ));
        }
        let meta = fs::metadata(output_path).map_err(|e| {
            format!(
                "{} succeeded but output {} is missing: {e}",
                exe.display(),
                output_path.display()
            )
        })?;
        if meta.len() == 0 {
            return Err(format!(
                "{} produced an empty measurement log at {}",
                exe.display(),
                output_path.display()
            ));
        }
        Ok(stdout)
    }

    fn sync_file(&mut self, src: &Path, dst: &Path) -> Result<(), String> {
        if let Some(parent) = dst.parent()
            && !parent.exists()
        {
            return Ok(());
        }
        fs::copy(src, dst)
            .map(|_| ())
            .map_err(|e| format!("copy {} -> {} failed: {e}", src.display(), dst.display()))
    }

    fn guard_genuine_bootmgfw_backup(
        &mut self,
        shim_path: &Path,
    ) -> Result<GenuineBackupGuardOutcome, String> {
        let letter = pick_unused_drive_letter();
        run_host_cmd("mountvol", &[&letter, "/S"])
            .map_err(|e| format!("failed to mount ESP {letter} for genuine-backup guard: {e}"))?;
        let esp_root = PathBuf::from(format!("{letter}\\"));
        let guard_res = guard_genuine_bootmgfw_backup_in(&esp_root, shim_path);
        let unmount_res = run_host_cmd("mountvol", &[&letter, "/D"]);
        match (guard_res, unmount_res) {
            (Ok(outcome), Ok(_)) => Ok(outcome),
            (Ok(_), Err(u_err)) => Err(format!(
                "genuine-backup guard succeeded on {letter}, but failed to unmount ESP {letter}: {u_err}"
            )),
            (Err(err), Ok(_)) => Err(err),
            (Err(err), Err(u_err)) => Err(format!(
                "{err}; additionally failed to unmount ESP {letter} (left mounted): {u_err}"
            )),
        }
    }

    fn run_ib_install(
        &mut self,
        exe: &Path,
        payload_efi: &Path,
        workdir: &Path,
        setup_offset: u16,
        lite: bool,
    ) -> Result<IbInstallOutput, IbInstallFailure> {
        let before_mask = sc_logical_drives_mask();
        let mut cmd = new_hidden_command(exe);
        if lite {
            cmd.arg("--lite");
        }
        let mut child = cmd
            .arg(payload_efi)
            .current_dir(workdir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| IbInstallFailure {
                message: format!("failed to spawn {}: {e}", exe.display()),
                mounted_esp_letter: None,
            })?;

        if let Some(mut stdin) = child.stdin.take()
            && !lite
        {
            let offset_line = format!("0x{setup_offset:X}\n");
            let _ = stdin.write_all(offset_line.as_bytes());
            let _ = stdin.flush();
        }

        let out = child.wait_with_output().map_err(|e| IbInstallFailure {
            message: format!("failed waiting for {}: {e}", exe.display()),
            mounted_esp_letter: drive_letter_from_mask_diff(before_mask, sc_logical_drives_mask()),
        })?;
        let after_mask = sc_logical_drives_mask();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let esp_letter = parse_ib_install_esp_letter(&stdout)
            .or_else(|| drive_letter_from_mask_diff(before_mask, after_mask));

        if !out.status.success() {
            return Err(IbInstallFailure {
                message: format!(
                    "{} exited with {}:\nstdout: {stdout}\nstderr: {stderr}",
                    exe.display(),
                    out.status
                ),
                mounted_esp_letter: esp_letter,
            });
        }

        Ok(IbInstallOutput { esp_letter, stdout })
    }

    fn sync_mok_back(&mut self, workdir: &Path, dist_dir: &Path) -> Result<(), String> {
        let mut present = Vec::new();
        for name in ["mok.key", "mok.der"] {
            let src = workdir.join(name);
            if src.is_file() {
                present.push((name, src));
            }
        }
        if present.is_empty() {
            return Ok(());
        }
        if !dist_dir.is_dir() {
            return Err(format!(
                "dist directory {} does not exist or is not a directory",
                dist_dir.display()
            ));
        }
        let mut errors = Vec::new();
        for (name, src) in present {
            let dst = dist_dir.join(name);
            if let Err(e) = fs::copy(&src, &dst) {
                errors.push(format!("{} -> {}: {e}", src.display(), dst.display()));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn pick_unused_esp_letter(&mut self) -> String {
        pick_unused_drive_letter()
    }

    fn mount_esp(&mut self, esp_letter: &str) -> Result<(), String> {
        run_host_cmd("mountvol", &[esp_letter, "/S"]).map(|_| ())
    }

    fn unmount_esp(&mut self, esp_letter: &str) -> Result<(), String> {
        run_host_cmd("mountvol", &[esp_letter, "/D"]).map(|_| ())
    }

    fn copy_hva_to_esp(&mut self, hva_src: &Path, esp_letter: &str) -> Result<(), String> {
        let dst = PathBuf::from(format!("{esp_letter}{SECURE_CHAIN_HVA_REL_PATH}"));
        fs::copy(hva_src, &dst).map_err(|e| {
            format!(
                "failed to copy {} -> {}: {e}",
                hva_src.display(),
                dst.display()
            )
        })?;
        Ok(())
    }

    fn set_hypervisor_launch_auto(&mut self) -> Result<(), String> {
        run_host_cmd("bcdedit", &["/set", "hypervisorlaunchtype", "auto"]).map(|_| ())
    }

    fn query_fwbootmgr_displayorder(&mut self) -> Result<Vec<String>, String> {
        let out = run_host_cmd("bcdedit", &["/enum", "{fwbootmgr}"])?;
        let entries = parse_fwbootmgr_displayorder(&out);
        if entries.is_empty() {
            return Err(
                "bcdedit /enum {fwbootmgr} did not report any displayorder entries".to_string(),
            );
        }
        Ok(entries)
    }

    fn save_bootorder_to_esp(
        &mut self,
        esp_letter: &str,
        order: &[String],
    ) -> Result<bool, String> {
        let esp_root = PathBuf::from(format!("{esp_letter}\\"));
        save_bootorder_file_in(&esp_root, order)
    }

    fn load_saved_bootorder_from_esp(
        &mut self,
        esp_letter: &str,
    ) -> Result<Option<Vec<String>>, String> {
        let esp_root = PathBuf::from(format!("{esp_letter}\\"));
        load_saved_bootorder_file_in(&esp_root)
    }

    fn set_fwbootmgr_displayorder(&mut self, order: &[String]) -> Result<(), String> {
        if order.is_empty()
            || !order
                .iter()
                .all(|entry| is_valid_fwbootmgr_entry_token(entry.trim()))
        {
            return Err("refusing to set empty or invalid {fwbootmgr} displayorder".to_string());
        }
        let mut args: Vec<&str> = Vec::with_capacity(3 + order.len());
        args.extend(["/set", "{fwbootmgr}", "displayorder"]);
        for entry in order {
            args.push(entry.trim());
        }
        run_host_cmd("bcdedit", &args).map(|_| ())
    }

    fn set_one_shot_boot_entry(&mut self) -> Result<(), String> {
        run_host_cmd(
            "bcdedit",
            &["/set", "{fwbootmgr}", "bootsequence", "{bootmgr}"],
        )
        .map(|_| ())
    }

    fn schedule_reboot(&mut self) -> Result<(), String> {
        let status = new_hidden_command("shutdown")
            .args([
                "/r",
                "/t",
                "5",
                "/c",
                "hyper-v-rs secure-chain one-shot boot",
            ])
            .status()
            .map_err(|e| format!("failed to invoke shutdown /r: {e}"))?;
        if !status.success() {
            return Err(format!("shutdown /r returned {status}"));
        }
        Ok(())
    }

    fn restore_bootmgfw_from_backup(&mut self, esp_letter: &str) -> Result<bool, String> {
        let backup = PathBuf::from(format!("{esp_letter}{SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH}"));
        if !backup.is_file() {
            return Ok(false);
        }
        let target = PathBuf::from(format!("{esp_letter}{SECURE_CHAIN_BOOTMGFW_REL_PATH}"));
        fs::copy(&backup, &target).map_err(|e| {
            format!(
                "failed to restore {} -> {}: {e}",
                backup.display(),
                target.display()
            )
        })?;
        Ok(true)
    }

    fn remove_staged_esp_files(&mut self, esp_letter: &str) -> Result<Vec<String>, String> {
        let mut removed = Vec::new();
        for &rel in SECURE_CHAIN_STAGED_ESP_FILES {
            let path = PathBuf::from(format!("{esp_letter}{rel}"));
            if path.is_file() {
                fs::remove_file(&path)
                    .map_err(|e| format!("failed to remove {}: {e}", path.display()))?;
                removed.push(rel.to_string());
            }
        }
        Ok(removed)
    }

    fn clear_nvram_values(&mut self) -> Result<Vec<String>, String> {
        clear_secure_chain_nvram_windows()
    }

    fn cleanup_workdir(&mut self, workdir: &Path) {
        let _ = fs::remove_dir_all(workdir);
    }
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct WinLuid {
    low_part: u32,
    high_part: i32,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct WinLuidAndAttributes {
    luid: WinLuid,
    attributes: u32,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct WinTokenPrivileges {
    privilege_count: u32,
    privileges: [WinLuidAndAttributes; 1],
}

#[cfg(windows)]
const _: () = {
    assert!(core::mem::size_of::<WinLuid>() == 8);
    assert!(core::mem::offset_of!(WinLuid, low_part) == 0);
    assert!(core::mem::offset_of!(WinLuid, high_part) == 4);
    assert!(core::mem::size_of::<WinLuidAndAttributes>() == 12);
    assert!(core::mem::offset_of!(WinLuidAndAttributes, luid) == 0);
    assert!(core::mem::offset_of!(WinLuidAndAttributes, attributes) == 8);
    assert!(core::mem::size_of::<WinTokenPrivileges>() == 16);
    assert!(core::mem::offset_of!(WinTokenPrivileges, privilege_count) == 0);
    assert!(core::mem::offset_of!(WinTokenPrivileges, privileges) == 4);
};

#[cfg(windows)]
fn clear_secure_chain_nvram_windows() -> Result<Vec<String>, String> {
    use core::ffi::c_void;
    use core::ptr;

    type Handle = *mut c_void;
    type Bool = i32;

    const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
    const TOKEN_QUERY: u32 = 0x0008;
    const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_ENVVAR_NOT_FOUND: u32 = 203;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(h_object: Handle) -> Bool;
        fn GetLastError() -> u32;
        fn SetFirmwareEnvironmentVariableW(
            lp_name: *const u16,
            lp_guid: *const u16,
            p_value: *const c_void,
            n_size: u32,
        ) -> Bool;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: Handle,
            desired_access: u32,
            token_handle: *mut Handle,
        ) -> Bool;
        fn LookupPrivilegeValueW(
            lp_system_name: *const u16,
            lp_name: *const u16,
            lp_luid: *mut WinLuid,
        ) -> Bool;
        fn AdjustTokenPrivileges(
            token_handle: Handle,
            disable_all_privileges: Bool,
            new_state: *const WinTokenPrivileges,
            buffer_length: u32,
            previous_state: *mut c_void,
            return_length: *mut u32,
        ) -> Bool;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    struct HandleGuard(Handle);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            // SAFETY: Valid token handle opened by OpenProcessToken.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    let mut token: Handle = ptr::null_mut();
    // SAFETY: Current process pseudo-handle and writable token handle slot.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return Err("failed to open process token for SeSystemEnvironmentPrivilege".to_string());
    }
    let _token_guard = HandleGuard(token);

    let priv_name = to_wide("SeSystemEnvironmentPrivilege");
    let mut luid = WinLuid {
        low_part: 0,
        high_part: 0,
    };
    // SAFETY: Valid NUL-terminated UTF-16 privilege name and writable LUID slot.
    if unsafe { LookupPrivilegeValueW(ptr::null(), priv_name.as_ptr(), &mut luid) } == 0 {
        return Err("failed to look up SeSystemEnvironmentPrivilege".to_string());
    }

    let tp = WinTokenPrivileges {
        privilege_count: 1,
        privileges: [WinLuidAndAttributes {
            luid,
            attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: Valid token handle and properly initialized WinTokenPrivileges.
    let ok = unsafe {
        AdjustTokenPrivileges(token, 0, &tp, 0, ptr::null_mut(), ptr::null_mut())
    };
    // SAFETY: Thread-local Win32 error query.
    let adjust_err = unsafe { GetLastError() };
    if ok == 0 || adjust_err != 0 {
        return Err(format!(
            "failed to enable SeSystemEnvironmentPrivilege (Win32 error {adjust_err})"
        ));
    }

    let guid_w = to_wide(SECURE_CHAIN_SHIM_LOCK_GUID);
    let mut cleared = Vec::new();
    for var_name in ["MokNew", "MokAuth"] {
        let name_w = to_wide(var_name);
        // SAFETY: Deleting a UEFI firmware variable by passing NULL buffer and 0 size.
        let res = unsafe {
            SetFirmwareEnvironmentVariableW(name_w.as_ptr(), guid_w.as_ptr(), ptr::null(), 0)
        };
        if res != 0 {
            cleared.push(format!(
                "delete UEFI NVRAM {var_name} ({SECURE_CHAIN_SHIM_LOCK_GUID})"
            ));
        } else {
            // SAFETY: Thread-local Win32 error query.
            let code = unsafe { GetLastError() };
            if code != ERROR_ENVVAR_NOT_FOUND && code != ERROR_FILE_NOT_FOUND {
                return Err(format!(
                    "failed to clear UEFI NVRAM variable {var_name} ({SECURE_CHAIN_SHIM_LOCK_GUID}): Win32 error {code}"
                ));
            }
        }
    }

    // Best-effort clear of any pending one-shot {fwbootmgr} bootsequence.
    if run_host_cmd("bcdedit", &["/deletevalue", "{fwbootmgr}", "bootsequence"]).is_ok() {
        cleared.push("bcdedit /deletevalue {fwbootmgr} bootsequence".to_string());
    }

    Ok(cleared)
}

#[cfg(not(windows))]
fn clear_secure_chain_nvram_windows() -> Result<Vec<String>, String> {
    Err("clearing UEFI NVRAM variables is only supported on Windows".to_string())
}

/// Read-only dump of the AMI Aptio `Setup` UEFI NVRAM variable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupVariableDump {
    pub variable: String,
    pub guid: String,
    pub length: usize,
    pub bytes: Vec<u8>,
}

/// Formats a slice of `Setup` variable bytes into a diff-friendly 16-byte-per-row
/// hex+offset view starting at `start_offset` and optionally bounded by `max_len`.
pub fn format_setup_hex_dump(
    bytes: &[u8],
    start_offset: usize,
    max_len: Option<usize>,
) -> Result<String, String> {
    if start_offset > bytes.len() {
        return Err(format!(
            "start offset 0x{start_offset:X} exceeds Setup variable length ({} bytes)",
            bytes.len()
        ));
    }
    let end = match max_len {
        Some(limit) => start_offset.saturating_add(limit).min(bytes.len()),
        None => bytes.len(),
    };
    let slice = &bytes[start_offset..end];
    if slice.is_empty() {
        return Ok(String::new());
    }

    let mut out = String::new();
    for (row_idx, chunk) in slice.chunks(16).enumerate() {
        let row_offset = start_offset + row_idx * 16;
        use std::fmt::Write as _;
        let _ = write!(&mut out, "0x{row_offset:04X}:");
        for (i, byte) in chunk.iter().enumerate() {
            if i == 8 {
                out.push(' ');
            }
            let _ = write!(&mut out, " {byte:02x}");
        }
        out.push('\n');
    }
    Ok(out)
}

/// Decoded meaning of the byte at a candidate AMI `Setup` NVRAM offset for
/// "TPM 2.0 UEFI Spec Version" (`0x01` = TCG 1.2, `0x02` = TCG 2.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SetupTcgSpecByte {
    /// `0x01`: TCG 1.2 (valid TCG spec byte).
    Tcg12,
    /// `0x02`: TCG 2.0 (valid TCG spec byte).
    Tcg20,
    /// Any other byte value: not a valid TCG UEFI spec selector.
    Invalid(u8),
}

impl SetupTcgSpecByte {
    /// Decodes a raw byte from the AMI `Setup` NVRAM variable.
    pub const fn from_byte(byte: u8) -> Self {
        match byte {
            0x01 => Self::Tcg12,
            0x02 => Self::Tcg20,
            other => Self::Invalid(other),
        }
    }

    /// Returns the raw byte value.
    pub const fn byte(self) -> u8 {
        match self {
            Self::Tcg12 => 0x01,
            Self::Tcg20 => 0x02,
            Self::Invalid(b) => b,
        }
    }

    /// Returns `true` only for the two valid AMI TCG UEFI Spec Version values
    /// (`0x01` = TCG 1.2, `0x02` = TCG 2.0).
    pub const fn is_valid_tcg_spec(self) -> bool {
        matches!(self, Self::Tcg12 | Self::Tcg20)
    }

    /// Short human-readable description of the decoded byte.
    pub const fn description(self) -> &'static str {
        match self {
            Self::Tcg12 => "TCG 1.2",
            Self::Tcg20 => "TCG 2.0",
            Self::Invalid(_) => "INVALID: not a TCG spec byte",
        }
    }
}

/// Result of a strictly read-only inspection of a candidate offset within the
/// AMI Aptio `Setup` UEFI NVRAM variable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SetupByteProbe {
    /// `Setup` was read (`setup_len` bytes) and `offset` was in range.
    Decoded {
        offset: u16,
        setup_len: usize,
        decoded: SetupTcgSpecByte,
    },
    /// `Setup` was read (`setup_len` bytes) but `offset >= setup_len`.
    OutOfRange { offset: u16, setup_len: usize },
    /// `Setup` could not be read (e.g., unprivileged process, missing
    /// `SeSystemEnvironmentPrivilege`, or `Setup` variable absent on firmware).
    Unreadable { offset: u16, reason: String },
}

impl SetupByteProbe {
    /// Pure read-only decode of `offset` against an already-read `Setup` byte slice.
    pub fn from_setup_bytes(bytes: &[u8], offset: u16) -> Self {
        match read_setup_byte_from_bytes(bytes, usize::from(offset)) {
            Some(byte) => Self::Decoded {
                offset,
                setup_len: bytes.len(),
                decoded: SetupTcgSpecByte::from_byte(byte),
            },
            None => Self::OutOfRange {
                offset,
                setup_len: bytes.len(),
            },
        }
    }

    /// Returns the candidate `Setup` offset that this probe inspected.
    pub const fn offset(&self) -> u16 {
        match self {
            Self::Decoded { offset, .. }
            | Self::OutOfRange { offset, .. }
            | Self::Unreadable { offset, .. } => *offset,
        }
    }

    /// Returns `true` ONLY when `Setup` was read in bounds and the byte at
    /// `offset` is `0x01` (TCG 1.2) or `0x02` (TCG 2.0).
    pub const fn is_valid_tcg_spec(&self) -> bool {
        matches!(self, Self::Decoded { decoded, .. } if decoded.is_valid_tcg_spec())
    }

    /// Formats the probe outcome for the GUI "AMI Setup Offset" prerequisite row.
    pub fn format_display(&self) -> String {
        match self {
            Self::Decoded {
                offset, decoded, ..
            } => format!(
                "0x{offset:X} -> 0x{:02X} ({})",
                decoded.byte(),
                decoded.description()
            ),
            Self::OutOfRange { offset, setup_len } => {
                format!("0x{offset:X} — offset out of range (Setup is {setup_len} bytes)")
            }
            Self::Unreadable { offset, reason } => {
                format!("0x{offset:X} — Setup unreadable ({reason})")
            }
        }
    }

    /// Returns `Some(reason)` blocking Execute when the probed byte is NOT a valid
    /// TCG spec value (`0x01` or `0x02`), or `None` when valid.
    pub fn blocking_reason(&self) -> Option<String> {
        match self {
            Self::Decoded { decoded, .. } if decoded.is_valid_tcg_spec() => None,
            Self::Decoded {
                offset, decoded, ..
            } => Some(format!(
                "AMI Setup offset 0x{offset:X} currently holds 0x{:02X} ({}) — expected 0x02 (TCG 2.0) or 0x01 (TCG 1.2)",
                decoded.byte(),
                decoded.description()
            )),
            Self::OutOfRange { offset, setup_len } => Some(format!(
                "AMI Setup offset 0x{offset:X} is out of range (Setup is {setup_len} bytes)"
            )),
            Self::Unreadable { offset, reason } => Some(format!(
                "AMI Setup offset 0x{offset:X} could not be verified read-only ({reason})"
            )),
        }
    }
}

/// Pure helper returning the byte at `offset` in a `Setup` dump slice, or `None`
/// if `offset` is out of range.
pub fn read_setup_byte_from_bytes(bytes: &[u8], offset: usize) -> Option<u8> {
    bytes.get(offset).copied()
}

/// Strictly READ-ONLY query of a single byte at `offset` within the AMI `Setup`
/// UEFI NVRAM variable (`{EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9}`).
///
/// Returns `Ok(Some(byte))` when in range, `Ok(None)` when `offset >= Setup.len()`,
/// and `Err(reason)` if `Setup` cannot be read (e.g., not elevated). Never writes NVRAM.
pub fn read_setup_byte_at(offset: usize) -> Result<Option<u8>, String> {
    let dump = dump_setup_variable_readonly()?;
    Ok(read_setup_byte_from_bytes(&dump.bytes, offset))
}

/// Strictly READ-ONLY probe and TCG-spec decode of the byte at `offset` inside
/// the AMI `Setup` UEFI NVRAM variable. Never writes NVRAM and never panics when
/// unprivileged or unreadable.
pub fn probe_setup_byte_at_readonly(offset: u16) -> SetupByteProbe {
    match dump_setup_variable_readonly() {
        Ok(dump) => SetupByteProbe::from_setup_bytes(&dump.bytes, offset),
        Err(reason) => SetupByteProbe::Unreadable { offset, reason },
    }
}

/// Performs a strictly READ-ONLY read of the AMI Aptio `Setup` UEFI NVRAM variable
/// (`{EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9}`) via `GetFirmwareEnvironmentVariableW`.
///
/// Never performs any NVRAM write. Requires an elevated Administrator console
/// holding `SeSystemEnvironmentPrivilege`.
pub fn dump_setup_variable_readonly() -> Result<SetupVariableDump, String> {
    read_setup_variable_windows()
}

#[cfg(windows)]
fn read_setup_variable_windows() -> Result<SetupVariableDump, String> {
    use core::ffi::c_void;
    use core::ptr;

    type Handle = *mut c_void;
    type Bool = i32;

    const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
    const TOKEN_QUERY: u32 = 0x0008;
    const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
    const ERROR_PRIVILEGE_NOT_HELD: u32 = 1314;
    const FIRST_CAPACITY: usize = 4 * 1024;
    const LAST_CAPACITY: usize = 1024 * 1024;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(h_object: Handle) -> Bool;
        fn GetLastError() -> u32;
        fn GetFirmwareEnvironmentVariableW(
            lp_name: *const u16,
            lp_guid: *const u16,
            p_buffer: *mut c_void,
            n_size: u32,
        ) -> u32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: Handle,
            desired_access: u32,
            token_handle: *mut Handle,
        ) -> Bool;
        fn LookupPrivilegeValueW(
            lp_system_name: *const u16,
            lp_name: *const u16,
            lp_luid: *mut WinLuid,
        ) -> Bool;
        fn AdjustTokenPrivileges(
            token_handle: Handle,
            disable_all_privileges: Bool,
            new_state: *const WinTokenPrivileges,
            buffer_length: u32,
            previous_state: *mut c_void,
            return_length: *mut u32,
        ) -> Bool;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    struct HandleGuard(Handle);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            // SAFETY: Valid token handle opened by OpenProcessToken.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    let mut token: Handle = ptr::null_mut();
    // SAFETY: Current process pseudo-handle and writable token handle slot.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    } == 0
        || token.is_null()
    {
        return Err(
            "sc-dump-setup requires an elevated Administrator console holding SeSystemEnvironmentPrivilege (OpenProcessToken failed)"
                .to_string(),
        );
    }
    let _token_guard = HandleGuard(token);

    let priv_name = to_wide("SeSystemEnvironmentPrivilege");
    let mut luid = WinLuid {
        low_part: 0,
        high_part: 0,
    };
    // SAFETY: Valid NUL-terminated UTF-16 privilege name and writable LUID slot.
    if unsafe { LookupPrivilegeValueW(ptr::null(), priv_name.as_ptr(), &mut luid) } == 0 {
        return Err(
            "sc-dump-setup requires an elevated Administrator console holding SeSystemEnvironmentPrivilege (LookupPrivilegeValueW failed)"
                .to_string(),
        );
    }

    let tp = WinTokenPrivileges {
        privilege_count: 1,
        privileges: [WinLuidAndAttributes {
            luid,
            attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: Valid token handle and initialized WinTokenPrivileges struct.
    let ok =
        unsafe { AdjustTokenPrivileges(token, 0, &tp, 0, ptr::null_mut(), ptr::null_mut()) };
    // SAFETY: Thread-local Win32 error query.
    let adjust_err = unsafe { GetLastError() };
    if ok == 0 || adjust_err != 0 {
        return Err(format!(
            "sc-dump-setup requires an elevated Administrator console holding SeSystemEnvironmentPrivilege (Win32 error {adjust_err})"
        ));
    }

    let name_w = to_wide("Setup");
    let guid_w = to_wide(AMI_SETUP_GUID);
    let mut capacity = FIRST_CAPACITY;
    loop {
        let mut buffer = vec![0u8; capacity];
        // SAFETY: Read-only UEFI variable query into a writable buffer of `capacity` bytes
        // with NUL-terminated UTF-16 variable name and GUID.
        let read = unsafe {
            GetFirmwareEnvironmentVariableW(
                name_w.as_ptr(),
                guid_w.as_ptr(),
                buffer.as_mut_ptr().cast::<c_void>(),
                u32::try_from(capacity).unwrap_or(u32::MAX),
            )
        };
        if read != 0 {
            buffer.truncate(usize::try_from(read).unwrap_or(0));
            let length = buffer.len();
            return Ok(SetupVariableDump {
                variable: "Setup".to_string(),
                guid: AMI_SETUP_GUID.to_string(),
                length,
                bytes: buffer,
            });
        }

        // SAFETY: Thread-local Win32 error query.
        match unsafe { GetLastError() } {
            ERROR_INSUFFICIENT_BUFFER if capacity < LAST_CAPACITY => capacity *= 2,
            ERROR_FILE_NOT_FOUND | ERROR_ENVVAR_NOT_FOUND => {
                return Err(format!(
                    "UEFI Setup variable ({AMI_SETUP_GUID}) was not found on this firmware"
                ));
            }
            ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD => {
                return Err(
                    "sc-dump-setup requires an elevated Administrator console holding SeSystemEnvironmentPrivilege"
                        .to_string(),
                );
            }
            code => {
                return Err(format!(
                    "reading UEFI Setup variable ({AMI_SETUP_GUID}) failed with Win32 error {code:#010x}"
                ));
            }
        }
    }
}

#[cfg(not(windows))]
fn read_setup_variable_windows() -> Result<SetupVariableDump, String> {
    Err("reading the UEFI Setup variable is only supported on Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("loader_core_sc_{tag}_{pid}_{id}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp fixture dir");
            Self { path }
        }

        fn touch(&self, rel: &str) {
            let full = self.path.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("create parent dir");
            }
            fs::write(&full, b"fixture").expect("write fixture file");
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn empty_fixture_reports_all_missing_prereqs_and_ordered_steps() {
        let dir = TempDir::new("empty");
        let status = detect_secure_chain_with_host(&dir.path, Some(false), false, None);

        assert_eq!(status.secure_boot, Some(false));
        assert!(!status.tpm_present);
        assert_eq!(status.tpm_spec_version, None);
        assert!(!status.shim_present);
        assert!(!status.mokmanager_present);
        assert!(!status.ib_config_present);
        assert!(!status.tcglog_recorded);
        assert_eq!(status.artifacts.len(), BUILD_ARTIFACTS.len());
        assert!(status.artifacts.iter().all(|a| !a.present));

        let plan = plan_install_from_status(&dir.path, &status, "Z:");
        assert_eq!(plan.steps.len(), 6);
        let ordinals: Vec<u32> = plan.steps.iter().map(|s| s.ordinal).collect();
        assert_eq!(ordinals, vec![1, 2, 3, 4, 5, 6]);

        assert!(plan
            .missing_prereqs
            .iter()
            .any(|m| m.contains("secure boot currently OFF")));
        assert!(plan
            .missing_prereqs
            .iter()
            .any(|m| m.contains("TPM not detected")));
        assert!(plan
            .missing_prereqs
            .iter()
            .any(|m| m.contains("shim.efi")));
        assert!(plan
            .missing_prereqs
            .iter()
            .any(|m| m.contains("MokManager")));
        assert!(plan
            .missing_prereqs
            .iter()
            .any(|m| m.contains("tcglog.ib")));
        assert!(plan
            .missing_prereqs
            .iter()
            .any(|m| m.contains("ib-config.bin")));
        for name in BUILD_ARTIFACTS {
            assert!(
                plan.missing_prereqs.iter().any(|m| m.contains(name)),
                "expected missing_prereqs to include {name}"
            );
        }
    }

    #[test]
    fn complete_fixture_clears_missing_prereqs_and_builds_real_commands() {
        let dir = TempDir::new("complete");
        dir.touch("shimx64.efi");
        dir.touch("mmx64.efi");
        dir.touch("ib-config.bin");
        dir.touch("tcglog.ib");
        for name in BUILD_ARTIFACTS {
            dir.touch(name);
        }

        let status = detect_secure_chain_with_host(
            &dir.path,
            Some(true),
            true,
            Some("2.0".to_string()),
        );
        assert!(status.shim_present);
        assert!(status.mokmanager_present);
        assert!(status.ib_config_present);
        assert!(status.tcglog_recorded);
        assert!(status.artifacts.iter().all(|a| a.present));

        let plan = plan_install_from_status(&dir.path, &status, "Y:");
        assert!(
            plan.missing_prereqs.is_empty(),
            "unexpected missing prereqs: {:?}",
            plan.missing_prereqs
        );

        let step1_cmd = plan.steps[0].command.as_deref().unwrap_or("");
        assert!(step1_cmd.contains("ib-tcg-dump.exe"));
        assert!(step1_cmd.contains("tcglog.ib"));

        let step2_cmd = plan.steps[1].command.as_deref().unwrap_or("");
        assert!(step2_cmd.contains("ib-install.exe"));
        assert!(step2_cmd.contains("uefi-boot-ib-payload.efi"));

        // Manual physical-presence and firmware steps have command == None.
        assert!(plan.steps[2].command.is_none());
        assert!(plan.steps[2].description.contains("MokManager"));

        let step4_cmd = plan.steps[3].command.as_deref().unwrap_or("");
        assert!(step4_cmd.contains("mountvol Y: /S"));
        assert!(step4_cmd.contains("hyperv-attachment.dll"));
        assert!(step4_cmd.contains(r"Y:\ib-hva.dll"));
        assert!(step4_cmd.contains("hypervisorlaunchtype auto"));
        assert!(step4_cmd.contains("mountvol Y: /D"));

        assert!(plan.steps[4].command.is_none());
        assert!(plan.steps[4].description.contains("0x1B"));
        assert!(plan.steps[4].description.contains("Setup"));

        assert_eq!(plan.steps[5].command.as_deref(), Some("shutdown /r /t 0"));
    }

    #[test]
    fn detects_alternate_shim_and_mokmanager_locations() {
        let dir1 = TempDir::new("alt_root");
        dir1.touch("shim.efi");
        dir1.touch("MokManager.efi");
        let s1 = detect_secure_chain_with_host(&dir1.path, Some(true), true, Some("2.0".into()));
        assert!(s1.shim_present);
        assert!(s1.mokmanager_present);

        let dir2 = TempDir::new("alt_subdir");
        dir2.touch(r"shim\shimx64.efi");
        dir2.touch(r"shim\mmx64.efi");
        let s2 = detect_secure_chain_with_host(&dir2.path, Some(true), true, Some("2.0".into()));
        assert!(s2.shim_present);
        assert!(s2.mokmanager_present);
    }

    #[test]
    fn revert_plan_is_ordered_and_covers_restore_cleanup_mok_tpm_and_bcd() {
        let dir = TempDir::new("revert");
        let status = detect_secure_chain_with_host(
            &dir.path,
            Some(true),
            true,
            Some("1.2".to_string()),
        );
        let plan = plan_revert_from_status(&dir.path, &status, "X:");

        let ordinals: Vec<u32> = plan.steps.iter().map(|s| s.ordinal).collect();
        assert_eq!(ordinals, vec![1, 2, 3, 4, 5, 6]);

        assert!(plan.steps[0]
            .command
            .as_deref()
            .unwrap_or("")
            .contains("bootmgfw.efi"));
        // Step 2 now restores the saved {fwbootmgr} displayorder (bcdedit) BEFORE
        // Step 3 deletes the saved-order file and unmounts (FIX 6 reorder).
        assert!(plan.steps[1]
            .command
            .as_deref()
            .unwrap_or("")
            .contains("bcdedit"));
        assert!(plan.steps[2]
            .command
            .as_deref()
            .unwrap_or("")
            .contains("mountvol X: /D"));
        assert!(plan.steps[3].command.is_none());
        assert!(plan.steps[3].description.contains("MokManager"));
        assert!(plan.steps[4].command.is_none());
        assert!(plan.steps[4].description.contains("2.0"));
        assert!(plan.missing_prereqs.iter().any(|m| m.contains("1.2")));
    }

    #[test]
    fn execute_mode_is_rejected_for_install_and_revert() {
        let dir = TempDir::new("exec_reject");
        let err_install = plan_secure_chain_install(&dir.path, ExecMode::Execute)
            .expect_err("Execute must be rejected for install");
        assert_eq!(err_install, EXECUTE_USER_GATED_ERR);

        let err_revert = plan_secure_chain_revert(&dir.path, ExecMode::Execute)
            .expect_err("Execute must be rejected for revert");
        assert_eq!(err_revert, EXECUTE_USER_GATED_ERR);
    }

    #[test]
    fn tpm_version_mapping_does_not_guess_unknown_values() {
        assert_eq!(tpm_version_to_str(1).as_deref(), Some("1.2"));
        assert_eq!(tpm_version_to_str(2).as_deref(), Some("2.0"));
        assert_eq!(tpm_version_to_str(0), None);
        assert_eq!(tpm_version_to_str(99), None);
    }

    #[test]
    fn secure_chain_esp_path_constants_match_ib_loader_and_ib_payload_contract() {
        // Pin every Phase H ESP-relative path against `ib-loader`, `ib-install`,
        // `ib-config`, `ib-tcglog`, and `crates/uefi-boot` (`HVA_PATH_IB_PAYLOAD`).
        assert_eq!(SECURE_CHAIN_HVA_REL_PATH, r"\ib-hva.dll");
        assert_eq!(SECURE_CHAIN_PAYLOAD_REL_PATH, r"\ib-load.efi");
        assert_eq!(
            SECURE_CHAIN_BOOTMGFW_REL_PATH,
            r"\EFI\Microsoft\Boot\bootmgfw.efi"
        );
        assert_eq!(SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH, r"\ib-bootmgfw.efi");
        assert_eq!(
            SECURE_CHAIN_MOK_MANAGER_REL_PATH,
            r"\EFI\Microsoft\Boot\mmx64.efi"
        );
        assert_eq!(
            SECURE_CHAIN_LOADER_REL_PATH,
            r"\EFI\Microsoft\Boot\grubx64.efi"
        );
        assert_eq!(SECURE_CHAIN_CONFIG_REL_PATH, r"\ib-config.bin");
        assert_eq!(SECURE_CHAIN_TCGLOG_REL_PATH, r"\tcglog.ib");

        // Standalone-boot Clean-BCD paths remain distinct and unchanged.
        assert_eq!(crate::bcd::HVA_REL_PATH, r"\EFI\hyper-reV\hyperv-attachment.dll");
        assert_eq!(
            crate::bcd::LOADER_REL_PATH,
            r"\EFI\hyper-reV\uefi-boot-standalone.efi"
        );
        assert_ne!(SECURE_CHAIN_HVA_REL_PATH, crate::bcd::HVA_REL_PATH);

        let dir = TempDir::new("contract");
        let status = detect_secure_chain_with_host(
            &dir.path,
            Some(true),
            true,
            Some("2.0".to_string()),
        );

        let install = plan_install_from_status(&dir.path, &status, "W:");
        let step4_desc = &install.steps[3].description;
        let step4_cmd = install.steps[3].command.as_deref().unwrap_or("");
        assert!(step4_cmd.contains(r"W:\ib-hva.dll"));
        assert!(!step4_cmd.contains(r"\efi\microsoft\boot\hyperv-attachment.dll"));
        assert!(!step4_desc.contains(r"\EFI\Boot\bootx64.efi"));
        assert!(step4_desc.contains(SECURE_CHAIN_BOOTMGFW_REL_PATH));
        assert!(step4_desc.contains(SECURE_CHAIN_HVA_REL_PATH));

        let revert = plan_revert_from_status(&dir.path, &status, "W:");
        let rev1_cmd = revert.steps[0].command.as_deref().unwrap_or("");
        // The staged-file deletion is now Step 3 (index 2) after FIX 6 moved the
        // boot-order restore ahead of the delete+unmount step.
        let rev_del_cmd = revert.steps[2].command.as_deref().unwrap_or("");
        assert!(rev1_cmd.contains(r"W:\ib-bootmgfw.efi"));
        assert!(rev1_cmd.contains(r"W:\EFI\Microsoft\Boot\bootmgfw.efi"));
        for rel in [
            SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH,
            SECURE_CHAIN_PAYLOAD_REL_PATH,
            SECURE_CHAIN_HVA_REL_PATH,
            SECURE_CHAIN_CONFIG_REL_PATH,
            SECURE_CHAIN_TCGLOG_REL_PATH,
            SECURE_CHAIN_MOK_MANAGER_REL_PATH,
            SECURE_CHAIN_LOADER_REL_PATH,
        ] {
            let full = format!("W:{rel}");
            assert!(
                rev_del_cmd.contains(&full),
                "revert staged-removal step command missing {full}: {rev_del_cmd}"
            );
        }
    }

    #[test]
    fn embedded_artifacts_satisfy_secure_chain_build_artifact_presence() {
        use crate::embedded::{EmbeddedCategory, EmbeddedFile, sha256};

        let mk = |name: &'static str, category: EmbeddedCategory, bytes: &'static [u8]| {
            EmbeddedFile {
                name,
                category,
                bytes,
                expected_len: bytes.len(),
                expected_sha256: sha256(bytes),
            }
        };
        let embedded = EmbeddedArtifacts {
            uefi_boot_standalone: mk("uefi-boot-standalone.efi", EmbeddedCategory::Standalone, b"efi"),
            hva_intel: mk("hyperv-attachment.dll", EmbeddedCategory::Standalone, b"intel"),
            hva_amd: mk("hyperv-attachment.amd.dll", EmbeddedCategory::Standalone, b"amd"),
            usermode_exe: mk("hyper-v-rs.exe", EmbeddedCategory::Standalone, b"um"),
            load_bcd_ps1: None,
            unload_bcd_ps1: None,
            sc_ib_loader: Some(mk("ib-loader.efi", EmbeddedCategory::SecureChain, b"ibl")),
            sc_uefi_boot_ib_payload: Some(mk(
                "uefi-boot-ib-payload.efi",
                EmbeddedCategory::SecureChain,
                b"ibp",
            )),
            sc_ib_install: Some(mk("ib-install.exe", EmbeddedCategory::SecureChain, b"ibi")),
            sc_ib_tcg_dump: Some(mk("ib-tcg-dump.exe", EmbeddedCategory::SecureChain, b"ibt")),
        };

        let dir = TempDir::new("sc_embedded_only");
        let status = detect_secure_chain_with_host_and_embedded(
            &dir.path,
            Some(&embedded),
            Some(true),
            true,
            Some("2.0".to_string()),
        );
        assert_eq!(status.artifacts.len(), BUILD_ARTIFACTS.len());
        assert!(status.artifacts.iter().all(|a| a.present));
        assert!(status
            .artifacts
            .iter()
            .all(|a| a.path.starts_with("embedded:")));
    }

    struct MockSecureChainBackend {
        prereqs: SecureChainPrereqs,
        events: Vec<String>,
        ib_install_esp_letter: Option<String>,
        fail_tcg_dump: bool,
        fail_backup_guard: bool,
        fail_ib_install: bool,
        fail_sync_mok_back: bool,
        fail_mount_esp: bool,
        fail_copy_hva: bool,
        fail_query_displayorder: bool,
        fail_save_bootorder: bool,
        fail_set_displayorder: bool,
        fail_one_shot: bool,
        fail_schedule_reboot: bool,
        fail_restore: bool,
        fail_clear_nvram: bool,
        backup_present: bool,
        current_displayorder: Vec<String>,
        saved_bootorder_on_esp: Option<Vec<String>>,
        applied_displayorder_calls: Vec<Vec<String>>,
    }

    impl MockSecureChainBackend {
        fn all_ready(dist_dir: &Path, feature: &str, setup_offset: Option<u16>) -> Self {
            Self {
                prereqs: SecureChainPrereqs {
                    is_elevated: true,
                    integrity_level: "High".to_string(),
                    integrity_at_least_high: true,
                    secure_boot: Some(true),
                    tpm_present: true,
                    tpm_spec_version: Some("2.0".to_string()),
                    setup_offset,
                    shim_path: Some(dist_dir.join("shimx64.efi")),
                    mokmanager_path: Some(dist_dir.join("mmx64.efi")),
                    tcglog_path: Some(dist_dir.join("tcglog.ib")),
                    arch_feature: feature.to_string(),
                    missing_artifacts: Vec::new(),
                },
                events: Vec::new(),
                ib_install_esp_letter: Some("S:".to_string()),
                fail_tcg_dump: false,
                fail_backup_guard: false,
                fail_ib_install: false,
                fail_sync_mok_back: false,
                fail_mount_esp: false,
                fail_copy_hva: false,
                fail_query_displayorder: false,
                fail_save_bootorder: false,
                fail_set_displayorder: false,
                fail_one_shot: false,
                fail_schedule_reboot: false,
                fail_restore: false,
                fail_clear_nvram: false,
                backup_present: true,
                current_displayorder: vec![
                    "{11111111-2222-3333-4444-555555555555}".to_string(),
                    "{bootmgr}".to_string(),
                    "{22222222-3333-4444-5555-666666666666}".to_string(),
                ],
                saved_bootorder_on_esp: None,
                applied_displayorder_calls: Vec::new(),
            }
        }
    }

    impl SecureChainExecBackend for MockSecureChainBackend {
        fn probe_prereqs(
            &mut self,
            _dist_dir: &Path,
            _embedded: Option<&EmbeddedArtifacts>,
            _feature: &str,
            setup_offset: Option<u16>,
            _lite: bool,
        ) -> SecureChainPrereqs {
            self.events.push("probe_prereqs".to_string());
            let mut p = self.prereqs.clone();
            p.setup_offset = setup_offset;
            p
        }

        fn probe_elevation(&mut self) -> (bool, String, bool) {
            self.events.push("probe_elevation".to_string());
            (
                self.prereqs.is_elevated,
                self.prereqs.integrity_level.clone(),
                self.prereqs.integrity_at_least_high,
            )
        }

        fn stage_artifacts(
            &mut self,
            dist_dir: &Path,
            _embedded: Option<&EmbeddedArtifacts>,
            feature: &str,
            lite: bool,
        ) -> Result<ResolvedInstallArtifacts, String> {
            self.events.push(format!("stage_artifacts:{feature}"));
            let hva_name = if feature == "amd" {
                "hyperv-attachment.amd.dll"
            } else {
                "hyperv-attachment.dll"
            };
            Ok(ResolvedInstallArtifacts {
                ib_tcg_dump_exe: if lite {
                    None
                } else {
                    Some(dist_dir.join("ib-tcg-dump.exe"))
                },
                ib_install_exe: dist_dir.join("ib-install.exe"),
                ib_loader_efi: dist_dir.join("ib-loader.efi"),
                payload_efi: dist_dir.join("uefi-boot-ib-payload.efi"),
                hva_dll: dist_dir.join(hva_name),
                hva_label: format!("embedded:{hva_name}"),
            })
        }

        fn prepare_workdir(
            &mut self,
            dist_dir: &Path,
            _shim_path: &Path,
            _mokmanager_path: &Path,
            _ib_loader_efi: &Path,
            _existing_tcglog: Option<&Path>,
        ) -> Result<PathBuf, String> {
            self.events.push("prepare_workdir".to_string());
            Ok(dist_dir.join("mock_workdir"))
        }

        fn run_tcg_dump(&mut self, _exe: &Path, _output_path: &Path) -> Result<String, String> {
            self.events.push("run_tcg_dump".to_string());
            if self.fail_tcg_dump {
                return Err("mock tcg dump failure".to_string());
            }
            Ok("ib-tcg-dump: wrote 4096 bytes to tcglog.ib\n".to_string())
        }

        fn sync_file(&mut self, _src: &Path, _dst: &Path) -> Result<(), String> {
            self.events.push("sync_file".to_string());
            Ok(())
        }

        fn guard_genuine_bootmgfw_backup(
            &mut self,
            _shim_path: &Path,
        ) -> Result<GenuineBackupGuardOutcome, String> {
            self.events.push("guard_genuine_bootmgfw_backup".to_string());
            if self.fail_backup_guard {
                return Err("mock bootmgfw is shim with no genuine backup".to_string());
            }
            Ok(GenuineBackupGuardOutcome::BackedUpGenuine { len: 2_800_000 })
        }

        fn run_ib_install(
            &mut self,
            _exe: &Path,
            _payload_efi: &Path,
            _workdir: &Path,
            setup_offset: u16,
            lite: bool,
        ) -> Result<IbInstallOutput, IbInstallFailure> {
            if lite {
                self.events
                    .push(format!("run_ib_install:lite:0x{setup_offset:X}"));
            } else {
                self.events
                    .push(format!("run_ib_install:0x{setup_offset:X}"));
            }
            if self.fail_ib_install {
                return Err(IbInstallFailure {
                    message: "mock ib-install failure".to_string(),
                    mounted_esp_letter: self.ib_install_esp_letter.clone(),
                });
            }
            Ok(IbInstallOutput {
                esp_letter: self.ib_install_esp_letter.clone(),
                stdout: "ib-install: staged; the ESP stays mounted at S:\\\n".to_string(),
            })
        }

        fn sync_mok_back(&mut self, _workdir: &Path, _dist_dir: &Path) -> Result<(), String> {
            self.events.push("sync_mok_back".to_string());
            if self.fail_sync_mok_back {
                return Err("mock read-only dist_dir".to_string());
            }
            Ok(())
        }

        fn pick_unused_esp_letter(&mut self) -> String {
            "Z:".to_string()
        }

        fn mount_esp(&mut self, esp_letter: &str) -> Result<(), String> {
            self.events.push(format!("mount_esp:{esp_letter}"));
            if self.fail_mount_esp {
                return Err("mock mountvol error".to_string());
            }
            Ok(())
        }

        fn unmount_esp(&mut self, esp_letter: &str) -> Result<(), String> {
            self.events.push(format!("unmount_esp:{esp_letter}"));
            Ok(())
        }

        fn copy_hva_to_esp(&mut self, hva_src: &Path, esp_letter: &str) -> Result<(), String> {
            let fname = hva_src
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown");
            self.events
                .push(format!("copy_hva_to_esp:{fname}->{esp_letter}"));
            if self.fail_copy_hva {
                return Err("mock disk full".to_string());
            }
            Ok(())
        }

        fn set_hypervisor_launch_auto(&mut self) -> Result<(), String> {
            self.events.push("set_hypervisor_launch_auto".to_string());
            Ok(())
        }

        fn query_fwbootmgr_displayorder(&mut self) -> Result<Vec<String>, String> {
            self.events.push("query_fwbootmgr_displayorder".to_string());
            if self.fail_query_displayorder {
                return Err("mock bcdedit /enum {fwbootmgr} error".to_string());
            }
            Ok(self.current_displayorder.clone())
        }

        fn save_bootorder_to_esp(
            &mut self,
            esp_letter: &str,
            order: &[String],
        ) -> Result<bool, String> {
            self.events.push(format!("save_bootorder:{esp_letter}"));
            if self.fail_save_bootorder {
                return Err("mock esp write error".to_string());
            }
            self.saved_bootorder_on_esp = Some(order.to_vec());
            Ok(true)
        }

        fn load_saved_bootorder_from_esp(
            &mut self,
            esp_letter: &str,
        ) -> Result<Option<Vec<String>>, String> {
            self.events
                .push(format!("load_saved_bootorder:{esp_letter}"));
            Ok(self.saved_bootorder_on_esp.clone())
        }

        fn set_fwbootmgr_displayorder(&mut self, order: &[String]) -> Result<(), String> {
            self.events
                .push(format!("set_fwbootmgr_displayorder:{}", order.join(",")));
            if self.fail_set_displayorder {
                return Err("mock bcdedit displayorder error".to_string());
            }
            self.applied_displayorder_calls.push(order.to_vec());
            self.current_displayorder = order.to_vec();
            Ok(())
        }

        fn set_one_shot_boot_entry(&mut self) -> Result<(), String> {
            self.events.push("set_one_shot_boot_entry".to_string());
            if self.fail_one_shot {
                return Err("mock bcdedit error".to_string());
            }
            Ok(())
        }

        fn schedule_reboot(&mut self) -> Result<(), String> {
            self.events.push("schedule_reboot".to_string());
            if self.fail_schedule_reboot {
                return Err("mock shutdown error".to_string());
            }
            Ok(())
        }

        fn restore_bootmgfw_from_backup(&mut self, esp_letter: &str) -> Result<bool, String> {
            self.events.push(format!("restore_bootmgfw:{esp_letter}"));
            if self.fail_restore {
                return Err("mock restore failure".to_string());
            }
            Ok(self.backup_present)
        }

        fn remove_staged_esp_files(&mut self, esp_letter: &str) -> Result<Vec<String>, String> {
            self.events.push(format!("remove_staged_esp:{esp_letter}"));
            Ok(SECURE_CHAIN_STAGED_ESP_FILES
                .iter()
                .map(|s| (*s).to_string())
                .collect())
        }

        fn clear_nvram_values(&mut self) -> Result<Vec<String>, String> {
            self.events.push("clear_nvram_values".to_string());
            if self.fail_clear_nvram {
                return Err("mock nvram clear error".to_string());
            }
            Ok(vec![
                format!("delete UEFI NVRAM MokNew ({SECURE_CHAIN_SHIM_LOCK_GUID})"),
                format!("delete UEFI NVRAM MokAuth ({SECURE_CHAIN_SHIM_LOCK_GUID})"),
            ])
        }

        fn cleanup_workdir(&mut self, _workdir: &Path) {
            self.events.push("cleanup_workdir".to_string());
        }
    }

    #[test]
    fn execute_install_refuses_without_confirm_and_in_dry_run_with_zero_side_effects() {
        let dir = TempDir::new("exec_no_confirm");

        let opts_unconfirmed = SecureChainExecuteOptions {
            dist_dir: &dir.path,
            embedded: None,
            feature: "intel",
            setup_offset: Some(DEFAULT_SETUP_OFFSET),
            lite: false,
            confirm: false,
        };
        let mut backend = MockSecureChainBackend::all_ready(&dir.path, "intel", Some(0x1B));
        let err = execute_secure_chain_install_core(&opts_unconfirmed, ExecMode::Execute, &mut backend)
            .expect_err("confirm=false must be rejected");
        assert_eq!(err, EXECUTE_USER_GATED_ERR);
        assert!(
            backend.events.is_empty(),
            "no backend actions may run without confirm: {:?}",
            backend.events
        );

        // Public entry point also refuses without confirm and never touches the host.
        let err_pub = execute_secure_chain_install(&opts_unconfirmed, ExecMode::Execute)
            .expect_err("public execute without confirm must fail");
        assert_eq!(err_pub, EXECUTE_USER_GATED_ERR);

        // DryRun with confirm=true also returns EXECUTE_USER_GATED_ERR with zero side effects.
        let opts_dry = SecureChainExecuteOptions {
            confirm: true,
            ..opts_unconfirmed
        };
        let err_dry = execute_secure_chain_install_core(&opts_dry, ExecMode::DryRun, &mut backend)
            .expect_err("DryRun mode must be rejected by execute");
        assert_eq!(err_dry, EXECUTE_USER_GATED_ERR);
        assert!(backend.events.is_empty());
    }

    #[test]
    fn execute_install_refuses_when_any_mocked_prerequisite_is_false() {
        let dir = TempDir::new("exec_prereq_gates");
        let base_opts = SecureChainExecuteOptions {
            dist_dir: &dir.path,
            embedded: None,
            feature: "intel",
            setup_offset: Some(DEFAULT_SETUP_OFFSET),
            lite: false,
            confirm: true,
        };

        let cases: Vec<(&str, Box<dyn Fn(&mut MockSecureChainBackend)>, Option<u16>, &str)> = vec![
            (
                "not_elevated",
                Box::new(|b| b.prereqs.is_elevated = false),
                Some(0x1B),
                "elevated",
            ),
            (
                "medium_integrity",
                Box::new(|b| {
                    b.prereqs.integrity_level = "Medium".to_string();
                    b.prereqs.integrity_at_least_high = false;
                }),
                Some(0x1B),
                "High integrity",
            ),
            (
                "secure_boot_off",
                Box::new(|b| b.prereqs.secure_boot = Some(false)),
                Some(0x1B),
                "Secure Boot is currently OFF",
            ),
            (
                "secure_boot_unknown",
                Box::new(|b| b.prereqs.secure_boot = None),
                Some(0x1B),
                "Secure Boot state is unavailable",
            ),
            (
                "tpm_absent",
                Box::new(|b| b.prereqs.tpm_present = false),
                Some(0x1B),
                "TPM not detected",
            ),
            (
                "tpm_spec_1_2",
                Box::new(|b| b.prereqs.tpm_spec_version = Some("1.2".to_string())),
                Some(0x1B),
                "reports 1.2",
            ),
            (
                "tpm_spec_unknown",
                Box::new(|b| b.prereqs.tpm_spec_version = None),
                Some(0x1B),
                "could not be determined",
            ),
            (
                "missing_setup_offset",
                Box::new(|_| {}),
                None,
                "Setup offset not provided",
            ),
            (
                "missing_tcglog",
                Box::new(|b| b.prereqs.tcglog_path = None),
                Some(0x1B),
                "tcglog.ib is missing",
            ),
            (
                "missing_shim",
                Box::new(|b| b.prereqs.shim_path = None),
                Some(0x1B),
                "shimx64.efi",
            ),
            (
                "missing_mokmanager",
                Box::new(|b| b.prereqs.mokmanager_path = None),
                Some(0x1B),
                "mmx64.efi",
            ),
            (
                "missing_companion_artifact",
                Box::new(|b| {
                    b.prereqs
                        .missing_artifacts
                        .push("ib-install.exe".to_string())
                }),
                Some(0x1B),
                "ib-install.exe",
            ),
        ];

        for (label, mutate, offset, expected_substr) in cases {
            let mut backend = MockSecureChainBackend::all_ready(&dir.path, "intel", offset);
            mutate(&mut backend);
            let opts = SecureChainExecuteOptions {
                setup_offset: offset,
                ..base_opts.clone()
            };
            let err = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut backend)
                .expect_err(&format!("case {label} must fail"));
            assert!(
                err.contains(expected_substr),
                "case {label} error '{err}' missing expected '{expected_substr}'"
            );
            assert_eq!(
                backend.events,
                vec!["probe_prereqs".to_string()],
                "case {label} must stop before any side effects"
            );
        }
    }

    #[test]
    fn execute_install_armed_and_confirmed_runs_ordered_steps_for_intel_and_amd() {
        let dir = TempDir::new("exec_ok");
        for (feature, expected_hva) in [
            ("intel", "hyperv-attachment.dll"),
            ("amd", "hyperv-attachment.amd.dll"),
        ] {
            let mut backend = MockSecureChainBackend::all_ready(&dir.path, feature, Some(0x1B));
            let opts = SecureChainExecuteOptions {
                dist_dir: &dir.path,
                embedded: None,
                feature,
                setup_offset: Some(0x1B),
                lite: false,
                confirm: true,
            };
            let res = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut backend)
                .expect("confirmed execute with all prereqs must succeed");

            assert!(res.reboot_scheduled);
            assert_eq!(res.esp_letter, "S:");
            assert_eq!(
                backend.events,
                vec![
                    "probe_prereqs",
                    &format!("stage_artifacts:{feature}"),
                    "prepare_workdir",
                    "run_tcg_dump",
                    "sync_file",
                    "guard_genuine_bootmgfw_backup",
                    "run_ib_install:0x1B",
                    "sync_mok_back",
                    &format!("copy_hva_to_esp:{expected_hva}->S:"),
                    "set_hypervisor_launch_auto",
                    "query_fwbootmgr_displayorder",
                    "save_bootorder:S:",
                    "unmount_esp:S:",
                    "set_fwbootmgr_displayorder:{bootmgr},{11111111-2222-3333-4444-555555555555},{22222222-3333-4444-5555-666666666666}",
                    "set_one_shot_boot_entry",
                    "schedule_reboot",
                    "cleanup_workdir",
                ]
            );
            assert!(res.commands.iter().any(|c| c.contains("ib-tcg-dump.exe")));
            assert!(res.commands.iter().any(|c| c.contains("ib-install.exe")));
            assert!(res.commands.iter().any(|c| c.contains(r"S:\ib-hva.dll")));
            assert!(res.commands.iter().any(|c| c.contains(
                "bcdedit /set {fwbootmgr} displayorder {bootmgr} {11111111-2222-3333-4444-555555555555} {22222222-3333-4444-5555-666666666666}"
            )));
            assert!(res.commands.iter().any(|c| c.contains("bootsequence {bootmgr}")));
            assert!(res.commands.iter().any(|c| c.contains("shutdown /r")));
        }
    }

    #[test]
    fn execute_install_restores_bootmgfw_on_post_install_failure() {
        let dir = TempDir::new("exec_rollback");

        // Failure while ESP is still mounted (HVA copy fails)
        let mut backend = MockSecureChainBackend::all_ready(&dir.path, "intel", Some(0x1B));
        backend.fail_copy_hva = true;
        let opts = SecureChainExecuteOptions {
            dist_dir: &dir.path,
            embedded: None,
            feature: "intel",
            setup_offset: Some(0x1B),
            lite: false,
            confirm: true,
        };
        let err = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut backend)
            .expect_err("copy_hva failure must abort");
        assert!(err.contains("restored"));
        assert!(backend.events.contains(&"restore_bootmgfw:S:".to_string()));
        assert!(backend.events.contains(&"unmount_esp:S:".to_string()));
        assert!(backend.events.contains(&"cleanup_workdir".to_string()));
        assert!(!backend.events.contains(&"schedule_reboot".to_string()));
        let r1 = backend
            .events
            .iter()
            .position(|e| e == "restore_bootmgfw:S:")
            .expect("restore bootmgfw");
        let d1 = backend
            .events
            .iter()
            .position(|e| e == "remove_staged_esp:S:")
            .expect("remove staged esp files after restore");
        let u1 = backend
            .events
            .iter()
            .position(|e| e == "unmount_esp:S:")
            .expect("unmount esp");
        let n1 = backend
            .events
            .iter()
            .position(|e| e == "clear_nvram_values")
            .expect("clear nvram values best-effort");
        assert!(r1 < n1, "restore must precede NVRAM clear");
        assert!(n1 < d1, "NVRAM/bootsequence clear now runs before staged-file deletion");
        assert!(d1 < u1, "staged-file deletion must precede unmount");

        // Failure after ESP unmounted (schedule_reboot fails): must remount, restore, delete staged, unmount, clear NVRAM
        let mut backend2 = MockSecureChainBackend::all_ready(&dir.path, "intel", Some(0x1B));
        backend2.fail_schedule_reboot = true;
        let err2 = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut backend2)
            .expect_err("schedule_reboot failure must abort");
        assert!(err2.contains("restored"));
        let mount_idx = backend2
            .events
            .iter()
            .position(|e| e == "mount_esp:S:")
            .expect("remount ESP for rollback");
        let restore_idx = backend2
            .events
            .iter()
            .position(|e| e == "restore_bootmgfw:S:")
            .expect("restore bootmgfw");
        let remove_idx = backend2
            .events
            .iter()
            .position(|e| e == "remove_staged_esp:S:")
            .expect("remove staged esp files after restore");
        let nvram_idx = backend2
            .events
            .iter()
            .position(|e| e == "clear_nvram_values")
            .expect("clear nvram values");
        assert!(mount_idx < restore_idx);
        assert!(restore_idx < nvram_idx);
        assert!(nvram_idx < remove_idx);

        // If restore fails during rollback, staged files (including \ib-bootmgfw.efi) must NOT be deleted.
        let mut backend3 = MockSecureChainBackend::all_ready(&dir.path, "intel", Some(0x1B));
        backend3.fail_copy_hva = true;
        backend3.fail_restore = true;
        let err3 = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut backend3)
            .expect_err("copy_hva + restore failure must abort");
        assert!(err3.contains("FAILED to restore"));
        assert!(
            !backend3
                .events
                .iter()
                .any(|e| e.starts_with("remove_staged_esp")),
            "staged ESP files must not be deleted when restore fails"
        );
        assert!(
            backend3.events.contains(&"clear_nvram_values".to_string()),
            "NVRAM/bootsequence clear now runs regardless of the bootmgfw restore result"
        );
        assert!(backend3.events.contains(&"unmount_esp:S:".to_string()));
        assert!(!backend3.events.contains(&"schedule_reboot".to_string()));

        // Best-effort NVRAM clear failure must not abort rollback.
        let mut backend4 = MockSecureChainBackend::all_ready(&dir.path, "intel", Some(0x1B));
        backend4.fail_copy_hva = true;
        backend4.fail_clear_nvram = true;
        let err4 = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut backend4)
            .expect_err("copy_hva failure must abort");
        assert!(err4.contains("restored"));
        assert!(err4.contains("NVRAM clear failed"));
        assert!(backend4.events.contains(&"remove_staged_esp:S:".to_string()));
        assert!(backend4.events.contains(&"clear_nvram_values".to_string()));
        assert!(backend4.events.contains(&"cleanup_workdir".to_string()));
        assert!(!backend4.events.contains(&"schedule_reboot".to_string()));
    }

    #[test]
    fn execute_install_handles_tcg_dump_and_ib_install_failures_with_ordered_rollback() {
        let dir = TempDir::new("exec_step1_step2_fail");
        let opts = SecureChainExecuteOptions {
            dist_dir: &dir.path,
            embedded: None,
            feature: "intel",
            setup_offset: Some(0x1B),
            lite: false,
            confirm: true,
        };

        // Step 1 (ib-tcg-dump.exe) failure: stops before ib-install, no rollback, cleans workdir, no reboot.
        let mut b_tcg = MockSecureChainBackend::all_ready(&dir.path, "intel", Some(0x1B));
        b_tcg.fail_tcg_dump = true;
        let err_tcg = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut b_tcg)
            .expect_err("tcg dump failure must abort");
        assert!(err_tcg.contains("step 1 (ib-tcg-dump.exe) failed"));
        assert!(!b_tcg.events.iter().any(|e| e.starts_with("run_ib_install")));
        assert!(!b_tcg.events.iter().any(|e| e.starts_with("restore_bootmgfw")));
        assert!(!b_tcg.events.contains(&"schedule_reboot".to_string()));
        assert!(b_tcg.events.contains(&"cleanup_workdir".to_string()));

        // Step 2 (ib-install.exe) failure with mounted ESP: must restore BEFORE deleting staged ESP files,
        // then unmount and clear NVRAM, with no reboot.
        let mut b_ib = MockSecureChainBackend::all_ready(&dir.path, "intel", Some(0x1B));
        b_ib.fail_ib_install = true;
        let err_ib = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut b_ib)
            .expect_err("ib-install failure must abort");
        assert!(err_ib.contains("step 2 (ib-install.exe) failed"));
        assert!(err_ib.contains("restored"));
        let r_idx = b_ib
            .events
            .iter()
            .position(|e| e == "restore_bootmgfw:S:")
            .expect("restore bootmgfw");
        let d_idx = b_ib
            .events
            .iter()
            .position(|e| e == "remove_staged_esp:S:")
            .expect("remove staged esp files");
        let u_idx = b_ib
            .events
            .iter()
            .position(|e| e == "unmount_esp:S:")
            .expect("unmount esp");
        let n_idx = b_ib
            .events
            .iter()
            .position(|e| e == "clear_nvram_values")
            .expect("clear nvram values");
        assert!(r_idx < n_idx, "restore must run before NVRAM clear");
        assert!(n_idx < d_idx, "NVRAM clear now runs before staged-file deletion");
        assert!(d_idx < u_idx, "staged deletes must run before unmount");
        assert!(!b_ib.events.iter().any(|e| e.starts_with("mount_esp")));
        assert!(!b_ib.events.contains(&"schedule_reboot".to_string()));
        assert!(b_ib.events.contains(&"cleanup_workdir".to_string()));

        // Step 2 (ib-install.exe) failure with no mounted ESP: returns step 2 error directly, no rollback, no reboot.
        let mut b_ib_nomount = MockSecureChainBackend::all_ready(&dir.path, "intel", Some(0x1B));
        b_ib_nomount.fail_ib_install = true;
        b_ib_nomount.ib_install_esp_letter = None;
        let err_ib_nm =
            execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut b_ib_nomount)
                .expect_err("ib-install failure without mounted ESP must abort");
        assert!(err_ib_nm.contains("step 2 (ib-install.exe) failed"));
        assert!(!b_ib_nomount
            .events
            .iter()
            .any(|e| e.starts_with("restore_bootmgfw")));
        assert!(!b_ib_nomount.events.contains(&"schedule_reboot".to_string()));
        assert!(b_ib_nomount.events.contains(&"cleanup_workdir".to_string()));
    }

    #[test]
    fn execute_install_step3_none_esp_mount_failure_routes_to_already_mounted_rollback() {
        let dir = TempDir::new("exec_step3_none_mount_fail");
        let opts = SecureChainExecuteOptions {
            dist_dir: &dir.path,
            embedded: None,
            feature: "intel",
            setup_offset: Some(0x1B),
            lite: false,
            confirm: true,
        };

        // ib-install succeeded without reporting an ESP letter, and fallback mount_esp failed.
        // Must route through rollback_bootmgfw_on_failure(already_mounted=true) without a second mount.
        let mut backend = MockSecureChainBackend::all_ready(&dir.path, "intel", Some(0x1B));
        backend.ib_install_esp_letter = None;
        backend.fail_mount_esp = true;
        let err = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut backend)
            .expect_err("step 3 mount failure must abort with rollback");
        assert!(err.contains("bootmgfw.efi"));
        assert!(err.contains(SECURE_CHAIN_HVA_REL_PATH));
        assert!(err.contains("restored"));
        let mount_count = backend
            .events
            .iter()
            .filter(|e| e.starts_with("mount_esp:"))
            .count();
        assert_eq!(
            mount_count, 1,
            "rollback must treat ESP as already mounted and not issue a second mount_esp"
        );
        let r_idx = backend
            .events
            .iter()
            .position(|e| e == "restore_bootmgfw:Z:")
            .expect("restore attempted");
        let d_idx = backend
            .events
            .iter()
            .position(|e| e == "remove_staged_esp:Z:")
            .expect("staged files removed after restore");
        assert!(r_idx < d_idx);
        assert!(backend.events.contains(&"clear_nvram_values".to_string()));
        assert!(!backend.events.contains(&"schedule_reboot".to_string()));

        // When backup is not visible on that letter, do not delete staged files and warn user to run revert.
        let mut backend_nobak = MockSecureChainBackend::all_ready(&dir.path, "intel", Some(0x1B));
        backend_nobak.ib_install_esp_letter = None;
        backend_nobak.fail_mount_esp = true;
        backend_nobak.backup_present = false;
        let err2 = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut backend_nobak)
            .expect_err("step 3 mount failure without backup must abort");
        assert!(err2.contains("may remain replaced by shim"));
        assert!(err2.contains("revert"));
        assert!(!backend_nobak
            .events
            .iter()
            .any(|e| e.starts_with("remove_staged_esp")));
        assert!(!backend_nobak.events.contains(&"schedule_reboot".to_string()));
    }

    #[test]
    fn prepare_workdir_rejects_half_mok_keypair_and_sync_mok_back_preserves_workdir_on_error() {
        let mut real = RealSecureChainBackend;

        // Half keypair: mok.key only -> Err before running ib-install.
        let dir_key_only = TempDir::new("mok_key_only");
        dir_key_only.touch("shimx64.efi");
        dir_key_only.touch("mmx64.efi");
        dir_key_only.touch("ib-loader.efi");
        dir_key_only.touch("tcglog.ib");
        dir_key_only.touch("mok.key");
        let err_key = real
            .prepare_workdir(
                &dir_key_only.path,
                &dir_key_only.path.join("shimx64.efi"),
                &dir_key_only.path.join("mmx64.efi"),
                &dir_key_only.path.join("ib-loader.efi"),
                Some(&dir_key_only.path.join("tcglog.ib")),
            )
            .expect_err("mok.key without mok.der must be rejected");
        assert!(err_key.contains("mok.key"));
        assert!(err_key.contains("mok.der"));

        // Half keypair: mok.der only -> Err before running ib-install.
        let dir_der_only = TempDir::new("mok_der_only");
        dir_der_only.touch("shimx64.efi");
        dir_der_only.touch("mmx64.efi");
        dir_der_only.touch("ib-loader.efi");
        dir_der_only.touch("tcglog.ib");
        dir_der_only.touch("mok.der");
        let err_der = real
            .prepare_workdir(
                &dir_der_only.path,
                &dir_der_only.path.join("shimx64.efi"),
                &dir_der_only.path.join("mmx64.efi"),
                &dir_der_only.path.join("ib-loader.efi"),
                Some(&dir_der_only.path.join("tcglog.ib")),
            )
            .expect_err("mok.der without mok.key must be rejected");
        assert!(err_der.contains("mok.der"));
        assert!(err_der.contains("mok.key"));

        // Complete pair: copies both mok.key and mok.der into workdir.
        let dir_pair = TempDir::new("mok_pair");
        dir_pair.touch("shimx64.efi");
        dir_pair.touch("mmx64.efi");
        dir_pair.touch("ib-loader.efi");
        dir_pair.touch("tcglog.ib");
        dir_pair.touch("mok.key");
        dir_pair.touch("mok.der");
        let workdir = real
            .prepare_workdir(
                &dir_pair.path,
                &dir_pair.path.join("shimx64.efi"),
                &dir_pair.path.join("mmx64.efi"),
                &dir_pair.path.join("ib-loader.efi"),
                Some(&dir_pair.path.join("tcglog.ib")),
            )
            .expect("complete MOK pair must succeed");
        assert!(workdir.join("mok.key").is_file());
        assert!(workdir.join("mok.der").is_file());

        // RealSecureChainBackend::sync_mok_back surfaces errors instead of silently dropping them.
        let missing_dist = dir_pair.path.join("nonexistent_dist");
        let sync_err = real
            .sync_mok_back(&workdir, &missing_dist)
            .expect_err("sync_mok_back to missing dist_dir must fail");
        assert!(sync_err.contains("does not exist"));

        // Target file blocked by directory causes fs::copy failure to surface.
        let blocked_dist = TempDir::new("mok_blocked_dist");
        fs::create_dir_all(blocked_dist.path.join("mok.key")).expect("create blocking dir");
        let copy_err = real
            .sync_mok_back(&workdir, &blocked_dist.path)
            .expect_err("sync_mok_back copy failure must surface");
        assert!(copy_err.contains("mok.key"));

        // Valid dist_dir copies both files cleanly.
        let ok_dist = TempDir::new("mok_ok_dist");
        real.sync_mok_back(&workdir, &ok_dist.path)
            .expect("sync_mok_back to valid dist_dir must succeed");
        assert!(ok_dist.path.join("mok.key").is_file());
        assert!(ok_dist.path.join("mok.der").is_file());
        real.cleanup_workdir(&workdir);

        // Orchestration preserves workdir and logs a loud WARNING when sync_mok_back fails.
        let mut backend = MockSecureChainBackend::all_ready(&dir_pair.path, "intel", Some(0x1B));
        backend.fail_sync_mok_back = true;
        let opts = SecureChainExecuteOptions {
            dist_dir: &dir_pair.path,
            embedded: None,
            feature: "intel",
            setup_offset: Some(0x1B),
            lite: false,
            confirm: true,
        };
        let res = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut backend)
            .expect("install completes while preserving workdir on MOK sync failure");
        assert!(
            !backend.events.contains(&"cleanup_workdir".to_string()),
            "workdir must NOT be deleted when sync_mok_back fails"
        );
        assert!(
            res.logs
                .iter()
                .any(|l| l.contains("WARNING") && l.contains("mok.key/mok.der")),
            "logs must warn loudly about MOK sync failure: {:?}",
            res.logs
        );
    }

    #[test]
    fn tpm_spec_2_0_helper_accepts_2_0_formats_and_rejects_1_2_or_unknown() {
        assert!(is_tpm_2_0_spec(Some("2.0")));
        assert!(is_tpm_2_0_spec(Some("2.0, 0, 1.38")));
        assert!(!is_tpm_2_0_spec(Some("1.2")));
        assert!(!is_tpm_2_0_spec(Some("1.2, 2, 3")));
        assert!(!is_tpm_2_0_spec(Some("2.01")));
        assert!(!is_tpm_2_0_spec(Some("")));
        assert!(!is_tpm_2_0_spec(None));
    }

    #[test]
    fn execute_revert_gates_and_runs_ordered_steps_without_reboot() {
        let dir = TempDir::new("exec_revert");

        // Unconfirmed revert is rejected with zero side effects.
        let unconfirmed = SecureChainRevertOptions {
            dist_dir: &dir.path,
            confirm: false,
        };
        let mut backend = MockSecureChainBackend::all_ready(&dir.path, "intel", None);
        let err = execute_secure_chain_revert_core(&unconfirmed, ExecMode::Execute, &mut backend)
            .expect_err("unconfirmed revert must fail");
        assert_eq!(err, EXECUTE_USER_GATED_ERR);
        assert!(backend.events.is_empty());

        // Public revert without confirm also fails with EXECUTE_USER_GATED_ERR.
        assert_eq!(
            execute_secure_chain_revert(&unconfirmed, ExecMode::Execute).unwrap_err(),
            EXECUTE_USER_GATED_ERR
        );

        // Low/Medium integrity revert is rejected before mounting ESP.
        let confirmed = SecureChainRevertOptions {
            dist_dir: &dir.path,
            confirm: true,
        };
        backend.prereqs.integrity_at_least_high = false;
        let err_il = execute_secure_chain_revert_core(&confirmed, ExecMode::Execute, &mut backend)
            .expect_err("non-High integrity revert must fail");
        assert!(err_il.contains("High integrity"));
        assert_eq!(backend.events, vec!["probe_elevation".to_string()]);

        // Confirmed elevated revert runs restore -> check/restore saved bootorder -> remove staged -> unmount -> clear NVRAM, NO reboot.
        let mut backend_ok = MockSecureChainBackend::all_ready(&dir.path, "intel", None);
        let res = execute_secure_chain_revert_core(&confirmed, ExecMode::Execute, &mut backend_ok)
            .expect("confirmed elevated revert must succeed");
        assert!(!res.reboot_scheduled);
        assert_eq!(
            backend_ok.events,
            vec![
                "probe_elevation",
                "mount_esp:Z:",
                "restore_bootmgfw:Z:",
                "load_saved_bootorder:Z:",
                "remove_staged_esp:Z:",
                "unmount_esp:Z:",
                "clear_nvram_values",
            ]
        );
        assert!(
            backend_ok.applied_displayorder_calls.is_empty(),
            "absent \\ib-bootorder.sav must leave boot order untouched"
        );
        assert!(!backend_ok.events.contains(&"schedule_reboot".to_string()));
        assert!(res.commands.iter().all(|c| !c.contains("shutdown")));

        // If bootmgfw restore fails, revert must NOT delete staged/backup files.
        let mut backend_fail = MockSecureChainBackend::all_ready(&dir.path, "intel", None);
        backend_fail.fail_restore = true;
        let err_restore =
            execute_secure_chain_revert_core(&confirmed, ExecMode::Execute, &mut backend_fail)
                .expect_err("restore failure must abort revert");
        assert!(err_restore.contains("before deleting staged files"));
        assert!(!backend_fail
            .events
            .iter()
            .any(|e| e.starts_with("remove_staged_esp")));
        assert!(backend_fail.events.contains(&"unmount_esp:Z:".to_string()));
    }

    #[test]
    fn parses_ib_install_esp_letter_and_drive_mask_diff() {
        let sample = "ib-install: signed ib-loader.efi, 12345 bytes with its signature\nib-install: staged; the ESP stays mounted at S:\\\n";
        assert_eq!(parse_ib_install_esp_letter(sample).as_deref(), Some("S:"));
        assert_eq!(parse_ib_install_esp_letter("no esp line"), None);
        // Bit 2 = C:, bit 18 = S:
        assert_eq!(
            drive_letter_from_mask_diff(1 << 2, (1 << 2) | (1 << 18)).as_deref(),
            Some("S:")
        );
        assert_eq!(drive_letter_from_mask_diff(1 << 2, 1 << 2), None);
    }

    #[test]
    fn secure_boot_fast_short_circuits_fallback_and_falls_back_only_on_none() {
        let mut fallback_calls = 0usize;
        let res_true = resolve_secure_boot_with_fallback(Some(true), || {
            fallback_calls += 1;
            Some(false)
        });
        assert_eq!(res_true, Some(true));
        assert_eq!(fallback_calls, 0);

        let res_false = resolve_secure_boot_with_fallback(Some(false), || {
            fallback_calls += 1;
            Some(true)
        });
        assert_eq!(res_false, Some(false));
        assert_eq!(fallback_calls, 0);

        let res_fallback_true = resolve_secure_boot_with_fallback(None, || {
            fallback_calls += 1;
            Some(true)
        });
        assert_eq!(res_fallback_true, Some(true));
        assert_eq!(fallback_calls, 1);

        let res_fallback_none = resolve_secure_boot_with_fallback(None, || {
            fallback_calls += 1;
            None
        });
        assert_eq!(res_fallback_none, None);
        assert_eq!(fallback_calls, 2);
    }

    #[test]
    fn staged_esp_files_include_flip_flag_and_mok_der() {
        assert_eq!(SECURE_CHAIN_FLIP_FLAG_REL_PATH, r"\ib-flip.flg");
        assert_eq!(SECURE_CHAIN_MOK_DER_REL_PATH, r"\ib-mok.der");
        assert!(
            SECURE_CHAIN_STAGED_ESP_FILES.contains(&r"\ib-flip.flg"),
            "SECURE_CHAIN_STAGED_ESP_FILES must include \\ib-flip.flg: {SECURE_CHAIN_STAGED_ESP_FILES:?}"
        );
        assert!(
            SECURE_CHAIN_STAGED_ESP_FILES.contains(&r"\ib-mok.der"),
            "SECURE_CHAIN_STAGED_ESP_FILES must include \\ib-mok.der: {SECURE_CHAIN_STAGED_ESP_FILES:?}"
        );
    }

    #[test]
    fn execute_install_treats_one_shot_boot_entry_failure_as_non_fatal_warning() {
        let dir = TempDir::new("exec_one_shot_warn");
        let mut backend = MockSecureChainBackend::all_ready(&dir.path, "intel", Some(0x1B));
        backend.fail_one_shot = true;
        let opts = SecureChainExecuteOptions {
            dist_dir: &dir.path,
            embedded: None,
            feature: "intel",
            setup_offset: Some(0x1B),
            lite: false,
            confirm: true,
        };

        let res = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut backend)
            .expect("set_one_shot_boot_entry failure must be non-fatal");
        assert!(res.reboot_scheduled);
        assert!(
            res.logs
                .iter()
                .any(|l| l.contains("WARNING") && l.contains("one-shot boot entry")),
            "expected non-fatal warning in logs: {:?}",
            res.logs
        );
        assert!(
            !backend
                .events
                .iter()
                .any(|e| e.starts_with("restore_bootmgfw") || e.starts_with("remove_staged_esp")),
            "non-fatal step 4 warning must NOT trigger rollback: {:?}",
            backend.events
        );
        assert!(backend.events.contains(&"set_one_shot_boot_entry".to_string()));
        assert!(backend.events.contains(&"schedule_reboot".to_string()));
        assert!(
            !res.commands.iter().any(|c| c.contains("bootsequence {bootmgr}")),
            "failed bcdedit command must not be reported as succeeded"
        );
        assert!(res.commands.iter().any(|c| c.contains("shutdown /r")));
    }

    #[test]
    fn format_setup_hex_dump_formats_full_and_ranged_views_and_rejects_oob() {
        let sample: Vec<u8> = (0..24u8).collect();
        let full = format_setup_hex_dump(&sample, 0, None).expect("full dump");
        assert_eq!(
            full,
            "0x0000: 00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f\n\
             0x0010: 10 11 12 13 14 15 16 17\n"
        );

        let ranged = format_setup_hex_dump(&sample, 0x10, Some(4)).expect("ranged dump");
        assert_eq!(ranged, "0x0010: 10 11 12 13\n");

        let empty = format_setup_hex_dump(&sample, sample.len(), None).expect("empty tail");
        assert_eq!(empty, "");

        let err = format_setup_hex_dump(&sample, sample.len() + 1, None)
            .expect_err("offset past end must fail");
        assert!(err.contains("exceeds Setup variable length"));
    }

    #[test]
    fn lite_dry_run_plan_skips_tcg_dump_and_relaxes_tpm_tcglog_setup_prereqs() {
        let dir = TempDir::new("lite_dryrun");
        // Reject Execute mode on the lite planner too.
        let exec_err = plan_secure_chain_install_lite_with_embedded(&dir.path, None, ExecMode::Execute)
            .expect_err("lite planner must reject ExecMode::Execute");
        assert_eq!(exec_err, EXECUTE_USER_GATED_ERR);

        // Provide ONLY lite-required artifacts (no TPM, no tcglog.ib, no ib-config.bin, no ib-tcg-dump.exe).
        dir.touch("shimx64.efi");
        dir.touch("mmx64.efi");
        for name in [
            "ib-loader.efi",
            "uefi-boot-ib-payload.efi",
            "hyperv-attachment.dll",
            "hyperv-attachment.amd.dll",
            "ib-install.exe",
        ] {
            dir.touch(name);
        }

        let status = detect_secure_chain_with_host(&dir.path, Some(true), false, None);
        let plan = plan_install_lite_from_status(&dir.path, &status, "Y:");

        assert!(
            plan.missing_prereqs.is_empty(),
            "lite DryRun must not require TPM, tcglog.ib, ib-config.bin, or ib-tcg-dump.exe: {:?}",
            plan.missing_prereqs
        );
        assert_eq!(plan.steps.len(), 4);
        assert_eq!(
            plan.steps.iter().map(|s| s.ordinal).collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
        let step1_cmd = plan.steps[0].command.as_deref().unwrap_or("");
        assert!(step1_cmd.contains("ib-install.exe"));
        assert!(step1_cmd.contains("--lite"));
        assert!(
            plan.steps
                .iter()
                .all(|s| !s.command.as_deref().unwrap_or("").contains("ib-tcg-dump")),
            "lite DryRun commands must not invoke ib-tcg-dump.exe"
        );
        assert!(plan.steps[1].command.is_none());
        assert!(plan.steps[1].description.contains("MokManager"));
        assert!(plan.steps[2].command.as_deref().unwrap_or("").contains(r"Y:\ib-hva.dll"));
        assert_eq!(plan.steps[3].command.as_deref(), Some("shutdown /r /t 0"));

        // Missing Secure Boot or shim still produces gaps in lite DryRun.
        let sb_off = detect_secure_chain_with_host(&dir.path, Some(false), false, None);
        let sb_plan = plan_install_lite_from_status(&dir.path, &sb_off, "Y:");
        assert!(
            sb_plan
                .missing_prereqs
                .iter()
                .any(|m| m.contains("secure boot currently OFF"))
        );
    }

    #[test]
    fn execute_install_lite_skips_tcg_dump_relaxes_prereqs_and_keeps_gates_and_rollback() {
        let dir = TempDir::new("exec_lite");

        // 1. Confirm gate still enforced in lite mode (confirm=false and DryRun rejected with zero side effects).
        let unconfirmed_lite = SecureChainExecuteOptions {
            dist_dir: &dir.path,
            embedded: None,
            feature: "intel",
            setup_offset: None,
            lite: true,
            confirm: false,
        };
        let mut backend_gate = MockSecureChainBackend::all_ready(&dir.path, "intel", None);
        assert_eq!(
            execute_secure_chain_install_core(&unconfirmed_lite, ExecMode::Execute, &mut backend_gate)
                .expect_err("lite confirm=false must be rejected"),
            EXECUTE_USER_GATED_ERR
        );
        assert!(backend_gate.events.is_empty());

        let dry_lite = SecureChainExecuteOptions {
            confirm: true,
            ..unconfirmed_lite
        };
        assert_eq!(
            execute_secure_chain_install_core(&dry_lite, ExecMode::DryRun, &mut backend_gate)
                .expect_err("lite DryRun must be rejected by execute"),
            EXECUTE_USER_GATED_ERR
        );
        assert!(backend_gate.events.is_empty());

        // 2. Lite execute succeeds WITHOUT TPM, Setup offset, tcglog.ib, or ib-tcg-dump.exe,
        //    and skips run_tcg_dump / sync_file completely.
        let mut backend = MockSecureChainBackend::all_ready(&dir.path, "intel", None);
        backend.prereqs.tpm_present = false;
        backend.prereqs.tpm_spec_version = None;
        backend.prereqs.setup_offset = None;
        backend.prereqs.tcglog_path = None;
        backend.prereqs.missing_artifacts = vec!["ib-tcg-dump.exe".to_string()];

        let opts = SecureChainExecuteOptions {
            dist_dir: &dir.path,
            embedded: None,
            feature: "intel",
            setup_offset: None,
            lite: true,
            confirm: true,
        };
        let res = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut backend)
            .expect("lite execute with relaxed TPM/offset/tcglog prereqs must succeed");

        assert!(res.reboot_scheduled);
        assert_eq!(res.esp_letter, "S:");
        assert_eq!(
            backend.events,
            vec![
                "probe_prereqs",
                "stage_artifacts:intel",
                "prepare_workdir",
                "guard_genuine_bootmgfw_backup",
                "run_ib_install:lite:0xFFFF",
                "sync_mok_back",
                "copy_hva_to_esp:hyperv-attachment.dll->S:",
                "set_hypervisor_launch_auto",
                "query_fwbootmgr_displayorder",
                "save_bootorder:S:",
                "unmount_esp:S:",
                "set_fwbootmgr_displayorder:{bootmgr},{11111111-2222-3333-4444-555555555555},{22222222-3333-4444-5555-666666666666}",
                "set_one_shot_boot_entry",
                "schedule_reboot",
                "cleanup_workdir",
            ]
        );
        assert!(!backend.events.contains(&"run_tcg_dump".to_string()));
        assert!(!backend.events.contains(&"sync_file".to_string()));
        assert!(res.commands.iter().all(|c| !c.contains("ib-tcg-dump.exe")));
        assert!(res.commands.iter().any(|c| c.contains("ib-install.exe") && c.contains("--lite")));
        assert!(res.commands.iter().any(|c| c.contains(r"S:\ib-hva.dll")));
        assert!(res.commands.iter().any(|c| c.contains("shutdown /r")));

        // 3. Lite execute STILL blocks when elevation, Secure Boot ON, shim, mmx64, or non-tcg-dump companion is missing.
        type MockMutator = fn(&mut MockSecureChainBackend);
        let required_cases: &[(&str, MockMutator, &str)] = &[
            (
                "lite_not_elevated",
                |b| b.prereqs.is_elevated = false,
                "elevated",
            ),
            (
                "lite_medium_integrity",
                |b| {
                    b.prereqs.integrity_level = "Medium".to_string();
                    b.prereqs.integrity_at_least_high = false;
                },
                "High integrity",
            ),
            (
                "lite_secure_boot_off",
                |b| b.prereqs.secure_boot = Some(false),
                "Secure Boot is currently OFF",
            ),
            (
                "lite_missing_shim",
                |b| b.prereqs.shim_path = None,
                "shimx64.efi",
            ),
            (
                "lite_missing_mokmanager",
                |b| b.prereqs.mokmanager_path = None,
                "mmx64.efi",
            ),
            (
                "lite_missing_ib_install",
                |b| {
                    b.prereqs
                        .missing_artifacts
                        .push("ib-install.exe".to_string());
                },
                "ib-install.exe",
            ),
        ];
        for &(label, mutate, expected_substr) in required_cases {
            let mut b = MockSecureChainBackend::all_ready(&dir.path, "intel", None);
            b.prereqs.tpm_present = false;
            b.prereqs.tpm_spec_version = None;
            b.prereqs.tcglog_path = None;
            mutate(&mut b);
            let err = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut b)
                .expect_err(&format!("{label} must be blocked in lite mode"));
            assert!(
                err.contains(expected_substr),
                "{label}: expected '{expected_substr}' in '{err}'"
            );
            assert_eq!(b.events, vec!["probe_prereqs".to_string()]);
        }

        // 4. Lite execute preserves fail-safe rollback and reboot-only-on-success.
        let mut b_rb = MockSecureChainBackend::all_ready(&dir.path, "intel", None);
        b_rb.prereqs.tpm_present = false;
        b_rb.prereqs.tcglog_path = None;
        b_rb.fail_copy_hva = true;
        let rb_err = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut b_rb)
            .expect_err("copy_hva failure in lite mode must abort and roll back");
        assert!(rb_err.contains("restored"));
        assert!(b_rb.events.contains(&"restore_bootmgfw:S:".to_string()));
        assert!(b_rb.events.contains(&"remove_staged_esp:S:".to_string()));
        assert!(b_rb.events.contains(&"unmount_esp:S:".to_string()));
        assert!(b_rb.events.contains(&"clear_nvram_values".to_string()));
        assert!(!b_rb.events.contains(&"schedule_reboot".to_string()));
    }

    #[test]
    fn setup_tcg_spec_byte_decode_mapping_valid_and_invalid() {
        assert_eq!(SetupTcgSpecByte::from_byte(0x01), SetupTcgSpecByte::Tcg12);
        assert_eq!(SetupTcgSpecByte::Tcg12.byte(), 0x01);
        assert!(SetupTcgSpecByte::Tcg12.is_valid_tcg_spec());
        assert_eq!(SetupTcgSpecByte::Tcg12.description(), "TCG 1.2");

        assert_eq!(SetupTcgSpecByte::from_byte(0x02), SetupTcgSpecByte::Tcg20);
        assert_eq!(SetupTcgSpecByte::Tcg20.byte(), 0x02);
        assert!(SetupTcgSpecByte::Tcg20.is_valid_tcg_spec());
        assert_eq!(SetupTcgSpecByte::Tcg20.description(), "TCG 2.0");

        for invalid in [0x00u8, 0x03, 0x10, 0x7F, 0xFF] {
            let decoded = SetupTcgSpecByte::from_byte(invalid);
            assert_eq!(decoded, SetupTcgSpecByte::Invalid(invalid));
            assert_eq!(decoded.byte(), invalid);
            assert!(!decoded.is_valid_tcg_spec());
            assert!(decoded.description().contains("INVALID"));
        }
    }

    #[test]
    fn read_setup_byte_from_bytes_in_bounds_and_out_of_range() {
        let mut buf = vec![0x00u8; 0x20];
        buf[0x1B] = 0x00;
        buf[0x1E] = 0x01;
        buf[0x1F] = 0x02;

        assert_eq!(read_setup_byte_from_bytes(&buf, 0x1B), Some(0x00));
        assert_eq!(read_setup_byte_from_bytes(&buf, 0x1E), Some(0x01));
        assert_eq!(read_setup_byte_from_bytes(&buf, 0x1F), Some(0x02));
        assert_eq!(read_setup_byte_from_bytes(&buf, 0x20), None);
        assert_eq!(read_setup_byte_from_bytes(&buf, 0xFFFF), None);
        assert_eq!(read_setup_byte_from_bytes(&[], 0), None);
    }

    #[test]
    fn setup_byte_probe_decode_display_and_blocking_reason() {
        let mut setup = vec![0x00u8; 0x20];
        setup[0x1B] = 0x00;
        setup[0x1E] = 0x01;
        setup[0x1F] = 0x02;

        let tcg20 = SetupByteProbe::from_setup_bytes(&setup, 0x1F);
        assert_eq!(
            tcg20,
            SetupByteProbe::Decoded {
                offset: 0x1F,
                setup_len: 32,
                decoded: SetupTcgSpecByte::Tcg20,
            }
        );
        assert!(tcg20.is_valid_tcg_spec());
        assert_eq!(tcg20.format_display(), "0x1F -> 0x02 (TCG 2.0)");
        assert_eq!(tcg20.blocking_reason(), None);

        let tcg12 = SetupByteProbe::from_setup_bytes(&setup, 0x1E);
        assert_eq!(
            tcg12,
            SetupByteProbe::Decoded {
                offset: 0x1E,
                setup_len: 32,
                decoded: SetupTcgSpecByte::Tcg12,
            }
        );
        assert!(tcg12.is_valid_tcg_spec());
        assert_eq!(tcg12.format_display(), "0x1E -> 0x01 (TCG 1.2)");
        assert_eq!(tcg12.blocking_reason(), None);

        let invalid = SetupByteProbe::from_setup_bytes(&setup, 0x1B);
        assert_eq!(
            invalid,
            SetupByteProbe::Decoded {
                offset: 0x1B,
                setup_len: 32,
                decoded: SetupTcgSpecByte::Invalid(0x00),
            }
        );
        assert!(!invalid.is_valid_tcg_spec());
        assert_eq!(
            invalid.format_display(),
            "0x1B -> 0x00 (INVALID: not a TCG spec byte)"
        );
        let invalid_reason = invalid
            .blocking_reason()
            .expect("invalid byte must block execute");
        assert!(invalid_reason.contains("0x1B"));
        assert!(invalid_reason.contains("0x00"));
        assert!(invalid_reason.contains("INVALID"));

        let oor = SetupByteProbe::from_setup_bytes(&setup, 0x20);
        assert_eq!(
            oor,
            SetupByteProbe::OutOfRange {
                offset: 0x20,
                setup_len: 32,
            }
        );
        assert!(!oor.is_valid_tcg_spec());
        assert_eq!(
            oor.format_display(),
            "0x20 — offset out of range (Setup is 32 bytes)"
        );
        let oor_reason = oor
            .blocking_reason()
            .expect("out-of-range offset must block execute");
        assert!(oor_reason.contains("out of range"));
        assert!(oor_reason.contains("32 bytes"));

        let unreadable = SetupByteProbe::Unreadable {
            offset: 0x1F,
            reason: "not elevated".to_string(),
        };
        assert!(!unreadable.is_valid_tcg_spec());
        assert!(unreadable.format_display().contains("Setup unreadable"));
        assert!(unreadable.format_display().contains("not elevated"));
        assert!(unreadable.blocking_reason().is_some());
    }

    #[test]
    fn displayorder_parse_and_bootmgr_first_preserves_existing_fallbacks() {
        let safe_guid = "{11111111-2222-3333-4444-555555555555}";
        let usb_guid = "{22222222-3333-4444-5555-666666666666}";
        let pxe_guid = "{33333333-4444-5555-6666-777777777777}";

        // Multi-line English `bcdedit /enum {fwbootmgr}` where a Safe entry precedes {bootmgr}.
        let sample_en = [
            "",
            "Firmware Boot Manager",
            "---------------------",
            "identifier              {fwbootmgr}",
            &format!("displayorder            {safe_guid}"),
            "                        {bootmgr}",
            &format!("                        {usb_guid}"),
            &format!("                        {pxe_guid}"),
            "timeout                 0",
        ]
        .join("\n");
        let parsed = parse_fwbootmgr_displayorder(&sample_en);
        assert_eq!(
            parsed,
            vec![
                safe_guid.to_string(),
                "{bootmgr}".to_string(),
                usb_guid.to_string(),
                pxe_guid.to_string(),
            ]
        );

        // Moving {bootmgr} first preserves ALL other entries in exact original order.
        let promoted = compute_bootmgr_first_displayorder(&parsed);
        assert_eq!(
            promoted,
            vec![
                "{bootmgr}".to_string(),
                safe_guid.to_string(),
                usb_guid.to_string(),
                pxe_guid.to_string(),
            ]
        );

        // Canonical {bootmgr} GUID is deduplicated instead of appearing twice.
        let canonical_order = vec![
            safe_guid.to_string(),
            BCD_BOOTMGR_CANONICAL_GUID.to_string(),
            usb_guid.to_string(),
        ];
        assert_eq!(
            compute_bootmgr_first_displayorder(&canonical_order),
            vec![
                "{bootmgr}".to_string(),
                safe_guid.to_string(),
                usb_guid.to_string(),
            ]
        );

        // Already {bootmgr}-first stays unchanged without duplicates.
        let already_first = vec!["{bootmgr}".to_string(), safe_guid.to_string()];
        assert_eq!(
            compute_bootmgr_first_displayorder(&already_first),
            already_first
        );

        // {bootmgr} missing from current order gets prepended while preserving all entries.
        let without_bootmgr = vec![safe_guid.to_string(), usb_guid.to_string()];
        assert_eq!(
            compute_bootmgr_first_displayorder(&without_bootmgr),
            vec![
                "{bootmgr}".to_string(),
                safe_guid.to_string(),
                usb_guid.to_string(),
            ]
        );

        // Localized Chinese `bcdedit /enum {fwbootmgr}` output parses identically.
        let sample_zh = [
            "",
            "固件启动管理器",
            "---------------------",
            "标识符                  {fwbootmgr}",
            &format!("displayorder            {safe_guid}"),
            "                        {bootmgr}",
            "bootsequence            {bootmgr}",
            "timeout                 1",
        ]
        .join("\n");
        assert_eq!(
            parse_fwbootmgr_displayorder(&sample_zh),
            vec![safe_guid.to_string(), "{bootmgr}".to_string()]
        );
    }

    #[test]
    fn saved_bootorder_file_round_trip_record_preserve_and_restore() {
        let esp = TempDir::new("bootorder_sav");
        let safe_guid = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}";
        let usb_guid = "{12345678-90ab-cdef-1234-567890abcdef}";

        // Absent \ib-bootorder.sav returns Ok(None) (revert leaves boot order untouched).
        assert_eq!(
            load_saved_bootorder_file_in(&esp.path).expect("absent file must return Ok(None)"),
            None
        );

        // Record original non-{bootmgr}-first order -> load back -> exact round-trip.
        let original = vec![
            safe_guid.to_string(),
            "{bootmgr}".to_string(),
            usb_guid.to_string(),
        ];
        assert!(
            save_bootorder_file_in(&esp.path, &original).expect("save original order"),
            "initial save must write \\ib-bootorder.sav"
        );
        assert!(esp.path.join("ib-bootorder.sav").is_file());
        let restored = load_saved_bootorder_file_in(&esp.path)
            .expect("load saved order")
            .expect("saved order present");
        assert_eq!(restored, original);

        // Retry after {bootmgr} was already promoted first MUST preserve the original saved order.
        let promoted = compute_bootmgr_first_displayorder(&original);
        assert!(
            !save_bootorder_file_in(&esp.path, &promoted)
                .expect("retry save must preserve original order"),
            "must return Ok(false) when preserving existing saved order"
        );
        assert_eq!(
            load_saved_bootorder_file_in(&esp.path).expect("re-read preserved order"),
            Some(original.clone())
        );

        // Corrupted/invalid saved file is rejected rather than passed to bcdedit.
        fs::write(
            esp.path.join("ib-bootorder.sav"),
            b"{bootmgr}\n--evil-flag\n",
        )
        .expect("write corrupt bootorder");
        assert!(load_saved_bootorder_file_in(&esp.path).is_err());

        // End-to-end orchestration: install records & promotes displayorder;
        // rollback on Step 5 failure restores original order before deleting staged files.
        let dist = TempDir::new("bootorder_exec_roundtrip");
        let opts = SecureChainExecuteOptions {
            dist_dir: &dist.path,
            embedded: None,
            feature: "intel",
            setup_offset: Some(0x1B),
            lite: false,
            confirm: true,
        };
        let mut backend_rb = MockSecureChainBackend::all_ready(&dist.path, "intel", Some(0x1B));
        backend_rb.current_displayorder = original.clone();
        backend_rb.fail_schedule_reboot = true;
        let err = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut backend_rb)
            .expect_err("schedule_reboot failure must trigger rollback");
        assert!(err.contains("restored saved {fwbootmgr} displayorder"));
        assert_eq!(
            backend_rb.applied_displayorder_calls,
            vec![promoted.clone(), original.clone()],
            "install must promote {{bootmgr}} first, and rollback must restore exact original order"
        );
        assert_eq!(backend_rb.current_displayorder, original);
        let load_idx = backend_rb
            .events
            .iter()
            .position(|e| e == "load_saved_bootorder:S:")
            .expect("rollback loads saved bootorder");
        let remove_idx = backend_rb
            .events
            .iter()
            .position(|e| e == "remove_staged_esp:S:")
            .expect("rollback removes staged files");
        assert!(
            load_idx < remove_idx,
            "rollback must read \\ib-bootorder.sav before deleting staged ESP files"
        );

        // End-to-end revert: when \ib-bootorder.sav is present, revert restores exact saved order
        // before deleting staged files; non-fatal displayorder error during install logs WARNING.
        let mut backend_rev = MockSecureChainBackend::all_ready(&dist.path, "intel", None);
        backend_rev.current_displayorder = promoted.clone();
        backend_rev.saved_bootorder_on_esp = Some(original.clone());
        let rev_opts = SecureChainRevertOptions {
            dist_dir: &dist.path,
            confirm: true,
        };
        let rev_res = execute_secure_chain_revert_core(&rev_opts, ExecMode::Execute, &mut backend_rev)
            .expect("revert with saved bootorder must succeed");
        assert!(!rev_res.reboot_scheduled);
        assert_eq!(backend_rev.current_displayorder, original);
        assert!(rev_res.commands.iter().any(|c| {
            c == &format!("bcdedit /set {{fwbootmgr}} displayorder {safe_guid} {{bootmgr}} {usb_guid}")
        }));
        let rev_load_idx = backend_rev
            .events
            .iter()
            .position(|e| e == "load_saved_bootorder:Z:")
            .expect("revert reads saved bootorder");
        let rev_set_idx = backend_rev
            .events
            .iter()
            .position(|e| e.starts_with("set_fwbootmgr_displayorder:"))
            .expect("revert restores saved displayorder");
        let rev_del_idx = backend_rev
            .events
            .iter()
            .position(|e| e == "remove_staged_esp:Z:")
            .expect("revert deletes staged files");
        assert!(rev_load_idx < rev_set_idx && rev_set_idx < rev_del_idx);

        // Non-fatal persistent displayorder error during install logs WARNING without rollback.
        let mut backend_warn = MockSecureChainBackend::all_ready(&dist.path, "intel", Some(0x1B));
        backend_warn.fail_set_displayorder = true;
        let warn_res = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut backend_warn)
            .expect("persistent displayorder failure must remain non-fatal");
        assert!(warn_res.reboot_scheduled);
        assert!(
            warn_res
                .logs
                .iter()
                .any(|l| l.contains("WARNING") && l.contains("displayorder")),
            "expected non-fatal displayorder warning in logs: {:?}",
            warn_res.logs
        );
        assert!(
            !backend_warn
                .events
                .iter()
                .any(|e| e.starts_with("restore_bootmgfw") || e.starts_with("remove_staged_esp"))
        );
    }

    #[test]
    fn bootorder_parse_fails_closed_and_rollback_restores_order_regardless() {
        let safe = "{11111111-2222-3333-4444-555555555555}";
        let usb = "{22222222-3333-4444-5555-666666666666}";

        // FIX 1: an unknown brace alias ({legacy}) is PRESERVED, not silently dropped.
        let with_alias = [
            "Firmware Boot Manager",
            "---------------------",
            "identifier              {fwbootmgr}",
            &format!("displayorder            {safe}"),
            "                        {legacy}",
            "                        {bootmgr}",
            "timeout                 0",
        ]
        .join("\n");
        assert_eq!(
            parse_fwbootmgr_displayorder(&with_alias),
            vec![
                safe.to_string(),
                "{legacy}".to_string(),
                "{bootmgr}".to_string()
            ],
            "unknown brace aliases must be preserved verbatim"
        );
        assert_eq!(
            compute_bootmgr_first_displayorder(&parse_fwbootmgr_displayorder(&with_alias)),
            vec!["{bootmgr}".to_string(), safe.to_string(), "{legacy}".to_string()],
            "promotion must preserve the unknown alias as a fallback"
        );

        // FIX 1 FAIL-CLOSED: a non-brace garbage token on a continuation line yields an
        // EMPTY list (callers skip the persistent reorder) rather than a partial list
        // that would DROP entries when fed to `bcdedit /set {fwbootmgr} displayorder`.
        let garbage_continuation = [
            "identifier              {fwbootmgr}",
            &format!("displayorder            {safe}"),
            "                        GARBAGE_NOT_A_BRACE",
            "                        {bootmgr}",
            "timeout                 0",
        ]
        .join("\n");
        assert!(
            parse_fwbootmgr_displayorder(&garbage_continuation).is_empty(),
            "a malformed continuation token must fail closed to an empty list"
        );
        // FIX 1 FAIL-CLOSED: garbage on the displayorder key line value too.
        let garbage_keyline = [
            "identifier              {fwbootmgr}",
            "displayorder            not-a-brace {bootmgr}",
            "timeout                 0",
        ]
        .join("\n");
        assert!(
            parse_fwbootmgr_displayorder(&garbage_keyline).is_empty(),
            "a malformed key-line token must fail closed to an empty list"
        );

        let dist = TempDir::new("lead_findings_exec");
        let original = vec![safe.to_string(), "{bootmgr}".to_string(), usb.to_string()];
        let opts = SecureChainExecuteOptions {
            dist_dir: &dist.path,
            embedded: None,
            feature: "intel",
            setup_offset: Some(0x1F),
            lite: false,
            confirm: true,
        };

        // FIX 4: rollback restores the saved boot order AND clears NVRAM even when the
        // bootmgfw.efi restore itself fails (so the next boot falls back to the genuine
        // SAFE-first order), and does NOT delete staged files (preserving the backup).
        let mut b_fail = MockSecureChainBackend::all_ready(&dist.path, "intel", Some(0x1F));
        b_fail.current_displayorder = original.clone();
        b_fail.fail_schedule_reboot = true; // trigger rollback
        b_fail.fail_restore = true; // bootmgfw.efi restore FAILS
        let err = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut b_fail)
            .expect_err("schedule_reboot failure must trigger rollback");
        assert!(
            err.contains("restored saved {fwbootmgr} displayorder"),
            "order must be restored even though bootmgfw restore failed: {err}"
        );
        assert_eq!(
            b_fail.current_displayorder, original,
            "rollback must restore the original order despite a failed bootmgfw restore"
        );
        assert!(
            b_fail.events.iter().any(|e| e == "clear_nvram_values"),
            "NVRAM/bootsequence clear must run regardless of bootmgfw restore result"
        );
        assert!(
            !b_fail.events.iter().any(|e| e == "remove_staged_esp:S:"),
            "staged files (incl. backup) must be preserved when bootmgfw restore failed"
        );

        // FIX 8: a failed `bcdedit /enum {fwbootmgr}` query makes Step 4 SKIP the persistent
        // displayorder set (falling back to the one-shot) while the deploy still succeeds.
        let mut b_q = MockSecureChainBackend::all_ready(&dist.path, "intel", Some(0x1F));
        b_q.fail_query_displayorder = true;
        let r_q = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut b_q)
            .expect("deploy must still succeed when displayorder query fails");
        assert!(r_q.reboot_scheduled);
        assert!(
            !b_q
                .events
                .iter()
                .any(|e| e.starts_with("set_fwbootmgr_displayorder:")),
            "persistent displayorder must be skipped when the query failed"
        );
        // FIX 8: a failed save to \ib-bootorder.sav likewise skips the persistent set.
        let mut b_s = MockSecureChainBackend::all_ready(&dist.path, "intel", Some(0x1F));
        b_s.fail_save_bootorder = true;
        let r_s = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut b_s)
            .expect("deploy must still succeed when bootorder save fails");
        assert!(r_s.reboot_scheduled);
        assert!(
            !b_s
                .events
                .iter()
                .any(|e| e.starts_with("set_fwbootmgr_displayorder:")),
            "persistent displayorder must be skipped when the save failed"
        );

        // FIX 5: revert preserves staged files (incl. \ib-bootorder.sav) when the saved
        // order cannot be restored, so a re-run can retry instead of losing the order.
        let mut b_rev = MockSecureChainBackend::all_ready(&dist.path, "intel", None);
        b_rev.current_displayorder = compute_bootmgr_first_displayorder(&original);
        b_rev.saved_bootorder_on_esp = Some(original.clone());
        b_rev.fail_set_displayorder = true; // order restore FAILS during revert
        let rev_opts = SecureChainRevertOptions {
            dist_dir: &dist.path,
            confirm: true,
        };
        let rev_res = execute_secure_chain_revert_core(&rev_opts, ExecMode::Execute, &mut b_rev)
            .expect("revert returns Ok even when order restore fails");
        assert!(!rev_res.reboot_scheduled);
        assert!(
            !b_rev
                .events
                .iter()
                .any(|e| e.starts_with("remove_staged_esp:")),
            "revert must preserve staged files (incl. \\ib-bootorder.sav) when order restore fails"
        );
    }

    #[test]
    fn genuine_bootmgfw_backup_guard_backs_up_genuine_and_refuses_shim() {
        let genuine_bytes = vec![0x4Du8; (MIN_GENUINE_BOOTMGFW_BYTES as usize) + 256 * 1024];
        let shim_bytes = vec![0x53u8; 966 * 1024];
        let other_shim_bytes = vec![0x54u8; 960 * 1024];
        let oversized_shim_bytes = vec![0x55u8; (MIN_GENUINE_BOOTMGFW_BYTES as usize) + 64 * 1024];

        // Classification checks: genuine vs exact shim vs < threshold vs oversized exact shim.
        assert!(classify_bootmgfw_bytes(&genuine_bytes, &shim_bytes).is_genuine());
        assert_eq!(
            classify_bootmgfw_bytes(&shim_bytes, &shim_bytes),
            BootmgfwIdentity::MatchesStagedShim {
                len: shim_bytes.len() as u64
            }
        );
        assert_eq!(
            classify_bootmgfw_bytes(&other_shim_bytes, &shim_bytes),
            BootmgfwIdentity::TooSmall {
                len: other_shim_bytes.len() as u64,
                min_bytes: MIN_GENUINE_BOOTMGFW_BYTES,
            }
        );
        assert_eq!(
            classify_bootmgfw_bytes(&oversized_shim_bytes, &oversized_shim_bytes),
            BootmgfwIdentity::MatchesStagedShim {
                len: oversized_shim_bytes.len() as u64
            }
        );

        let work = TempDir::new("backup_guard");
        let shim_path = work.path.join("shimx64.efi");
        fs::write(&shim_path, &shim_bytes).expect("write staged shim");

        // Case 1: Genuine Windows Boot Manager at bootmgfw.efi -> backs up to \ib-bootmgfw.efi.
        let esp_clean = TempDir::new("backup_guard_clean");
        let boot_dir = esp_clean.path.join("EFI").join("Microsoft").join("Boot");
        fs::create_dir_all(&boot_dir).expect("create boot dir");
        let bootmgfw = boot_dir.join("bootmgfw.efi");
        let backup = esp_clean.path.join("ib-bootmgfw.efi");
        fs::write(&bootmgfw, &genuine_bytes).expect("write genuine bootmgfw");

        let ok_clean = guard_genuine_bootmgfw_backup_in(&esp_clean.path, &shim_path)
            .expect("genuine bootmgfw must back up cleanly");
        assert_eq!(
            ok_clean,
            GenuineBackupGuardOutcome::BackedUpGenuine {
                len: genuine_bytes.len() as u64
            }
        );
        assert_eq!(
            fs::read(&backup).expect("read backup"),
            genuine_bytes,
            "\\ib-bootmgfw.efi must contain the exact genuine Windows Boot Manager"
        );

        // Case 2: Prior half-deploy left shim at bootmgfw.efi while \ib-bootmgfw.efi holds genuine.
        // Guard MUST NOT overwrite \ib-bootmgfw.efi with shim and restores genuine to bootmgfw.efi.
        fs::write(&bootmgfw, &shim_bytes).expect("simulate prior half-deploy shim at bootmgfw.efi");
        let ok_preserved = guard_genuine_bootmgfw_backup_in(&esp_clean.path, &shim_path)
            .expect("existing genuine backup must be preserved");
        assert!(matches!(
            ok_preserved,
            GenuineBackupGuardOutcome::PreservedExistingGenuineBackup { backup_len, .. }
                if backup_len == genuine_bytes.len() as u64
        ));
        assert_eq!(
            fs::read(&backup).expect("read preserved backup"),
            genuine_bytes,
            "\\ib-bootmgfw.efi must NEVER be overwritten with shim"
        );
        assert_eq!(
            fs::read(&bootmgfw).expect("read healed bootmgfw"),
            genuine_bytes,
            "bootmgfw.efi must be healed from genuine backup before ib-install.exe runs"
        );

        // Case 3: Prior half-deploy left a DIFFERENT smaller shim at bootmgfw.efi with genuine backup.
        fs::write(&bootmgfw, &other_shim_bytes).expect("write different-hash smaller shim");
        let ok_preserved_small = guard_genuine_bootmgfw_backup_in(&esp_clean.path, &shim_path)
            .expect("different smaller shim must not overwrite genuine backup");
        assert!(matches!(
            ok_preserved_small,
            GenuineBackupGuardOutcome::PreservedExistingGenuineBackup { .. }
        ));
        assert_eq!(fs::read(&backup).expect("backup still genuine"), genuine_bytes);

        // Case 4: bootmgfw.efi is shim and NO genuine backup exists -> MUST refuse and not create backup.
        let esp_no_backup = TempDir::new("backup_guard_shim_only");
        let boot_dir2 = esp_no_backup.path.join("EFI").join("Microsoft").join("Boot");
        fs::create_dir_all(&boot_dir2).expect("create boot dir");
        fs::write(boot_dir2.join("bootmgfw.efi"), &shim_bytes).expect("write shim as bootmgfw");
        let err_no_backup = guard_genuine_bootmgfw_backup_in(&esp_no_backup.path, &shim_path)
            .expect_err("shim with no genuine backup must be refused");
        assert!(err_no_backup.contains("refusing to back up"));
        assert!(
            !esp_no_backup.path.join("ib-bootmgfw.efi").exists(),
            "refused guard must never write shim to \\ib-bootmgfw.efi"
        );

        // Case 5: Both bootmgfw.efi AND \ib-bootmgfw.efi are shim -> MUST refuse.
        fs::write(esp_no_backup.path.join("ib-bootmgfw.efi"), &shim_bytes)
            .expect("write shim as corrupted backup");
        let err_both_shim = guard_genuine_bootmgfw_backup_in(&esp_no_backup.path, &shim_path)
            .expect_err("corrupted shim backup must be refused");
        assert!(err_both_shim.contains("refusing to proceed"));

        // Case 6: In install orchestration, a failed genuine-backup guard aborts BEFORE ib-install runs.
        let mut backend = MockSecureChainBackend::all_ready(&work.path, "intel", Some(0x1B));
        backend.fail_backup_guard = true;
        let opts = SecureChainExecuteOptions {
            dist_dir: &work.path,
            embedded: None,
            feature: "intel",
            setup_offset: Some(0x1B),
            lite: false,
            confirm: true,
        };
        let err_exec = execute_secure_chain_install_core(&opts, ExecMode::Execute, &mut backend)
            .expect_err("failed genuine-backup guard must abort before ib-install");
        assert!(err_exec.contains("genuine bootmgfw.efi backup guard"));
        assert!(
            !backend.events.iter().any(|e| e.starts_with("run_ib_install")),
            "ib-install.exe must never run after genuine-backup guard fails: {:?}",
            backend.events
        );
        assert!(!backend.events.contains(&"schedule_reboot".to_string()));
    }

    #[test]
    fn plan_install_and_revert_reflect_persistent_displayorder_and_backup_guard() {
        assert_eq!(SECURE_CHAIN_BOOTORDER_SAV_REL_PATH, r"\ib-bootorder.sav");
        assert!(
            SECURE_CHAIN_STAGED_ESP_FILES.contains(&SECURE_CHAIN_BOOTORDER_SAV_REL_PATH),
            "SECURE_CHAIN_STAGED_ESP_FILES must include \\ib-bootorder.sav"
        );

        let dir = TempDir::new("plan_bootseq_preview");
        let status = detect_secure_chain_with_host(
            &dir.path,
            Some(true),
            true,
            Some("2.0".to_string()),
        );

        let normal = plan_install_from_status(&dir.path, &status, "W:");
        assert!(normal.steps[1].description.contains("genuine Windows Boot Manager"));
        assert!(normal.steps[1].description.contains("SHA-256"));
        assert!(normal.steps[3].description.contains(SECURE_CHAIN_BOOTORDER_SAV_REL_PATH));
        assert!(normal.steps[3].description.contains("displayorder"));
        assert!(normal.steps[3].description.contains("{bootmgr}"));
        let normal_step4_cmd = normal.steps[3].command.as_deref().unwrap_or("");
        assert!(normal_step4_cmd.contains(r"W:\ib-bootorder.sav"));
        assert!(normal_step4_cmd.contains("bcdedit /set {fwbootmgr} displayorder {bootmgr}"));

        let lite = plan_install_lite_from_status(&dir.path, &status, "W:");
        assert!(lite.steps[0].description.contains("genuine Windows Boot Manager"));
        assert!(lite.steps[2].description.contains(SECURE_CHAIN_BOOTORDER_SAV_REL_PATH));
        assert!(lite.steps[2].description.contains("displayorder"));
        let lite_step3_cmd = lite.steps[2].command.as_deref().unwrap_or("");
        assert!(lite_step3_cmd.contains(r"W:\ib-bootorder.sav"));
        assert!(lite_step3_cmd.contains("bcdedit /set {fwbootmgr} displayorder {bootmgr}"));

        let revert = plan_revert_from_status(&dir.path, &status, "W:");
        // FIX 6 order: Step 1 reads \ib-bootorder.sav; Step 2 restores the displayorder
        // from it (bcdedit); Step 3 deletes the saved-order file and unmounts.
        assert!(revert.steps[0].description.contains(SECURE_CHAIN_BOOTORDER_SAV_REL_PATH));
        let rev_restore_cmd = revert.steps[1].command.as_deref().unwrap_or("");
        assert!(rev_restore_cmd.contains("bcdedit /set {fwbootmgr} displayorder"));
        assert!(rev_restore_cmd.contains("ib-bootorder.sav"));
        assert!(revert.steps[2].description.contains(SECURE_CHAIN_BOOTORDER_SAV_REL_PATH));
        assert!(
            revert.steps[2]
                .command
                .as_deref()
                .unwrap_or("")
                .contains(r"W:\ib-bootorder.sav")
        );
    }
}
