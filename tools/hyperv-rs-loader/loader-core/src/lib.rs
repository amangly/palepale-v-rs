//! Clean-BCD host loader library for the `hyper-v-rs` standalone-boot chain.
//!
//! Public API contract (kept stable for `loader-cli` and `loader-gui`):
//! - [`SystemStatus`], [`detect`]
//! - [`SigResult`], [`verify_signatures`]
//! - [`BuildOutput`], [`build`]
//! - [`ExecMode`], [`ExistingEntry`], [`InstallPlan`], [`detect_existing_entries`], [`install_clean`], [`boot_once`], [`uninstall_clean`]
//! - [`ArtifactPresence`], [`SecureChainStatus`], [`PlanStep`], [`SecureChainPlan`], [`detect_secure_chain`], [`plan_secure_chain_install`], [`plan_secure_chain_revert`]
//!
//! All boot-mutating helpers default to [`ExecMode::DryRun`], which computes
//! and returns the exact clean-BCD command list without touching the ESP or
//! BCD store. Microsoft's `\EFI\Microsoft\Boot\bootmgfw.efi` is never modified
//! in any mode.

pub mod bcd;
pub mod build;
pub mod cli;
pub mod detect;
pub mod elevate;
pub mod embedded;
pub mod secure_chain;
pub mod sig;

pub use bcd::{
    BCD_DESCRIPTION, ExecMode, ExistingEntry, HVA_REL_PATH, InstallPlan, InstallSource,
    LOADER_REL_PATH, boot_once, detect_existing_entries, find_bcd_guids_by_description,
    find_bcd_guids_by_path, install_clean, install_clean_embedded,
    parse_bcd_guid_from_copy_output, pick_unused_drive_letter, plan_boot_once, plan_uninstall,
    uninstall_clean,
};
pub use build::{BuildOutput, build, expected_build_output};
pub use cli::{CliContext, format_usage, run_cli, run_cli_exit_code};
pub use detect::{SystemStatus, detect, secure_boot_fast};
pub use elevate::{
    BootstrapOutcome, CLI_CAPTURE_ARG_PREFIX, CliCaptureGuard, ELEVATED_ARG_SENTINEL,
    ELEVATED_ENV_VAR, ElevationDecision, ElevationStatus, IntegrityLevel, LaunchMode,
    SECURITY_MANDATORY_HIGH_RID, SECURITY_MANDATORY_LOW_RID, SECURITY_MANDATORY_MEDIUM_PLUS_RID,
    SECURITY_MANDATORY_MEDIUM_RID, SECURITY_MANDATORY_PROTECTED_PROCESS_RID,
    SECURITY_MANDATORY_SYSTEM_RID, SECURITY_MANDATORY_UNTRUSTED_RID, STAGING_DIR_NAME,
    STAGING_EXE_NAME, SentinelParseResult, StageError, StagedExe, TokenPrivilegeInfo,
    bootstrap_self_elevation, build_low_il_bootstrap_script, build_relaunch_parameters,
    cli_subcommand_needs_elevation, decide_elevation, default_staging_dir,
    default_staging_exe_path, is_valid_capture_nonce, parse_sentinel_args,
    query_token_privilege_info, quote_win32_arg, stage_verified_copy, u32_to_exit_code,
};
pub use embedded::{
    EmbeddedArtifacts, EmbeddedCategory, EmbeddedFile, EmbeddedFileReport, sha256, sha256_hex,
    stage_embedded_file_in_dir,
};
pub use secure_chain::{
    ArtifactPresence, BootmgfwIdentity, DEFAULT_SECURE_CHAIN_DIST, DEFAULT_SETUP_OFFSET,
    EXECUTE_USER_GATED_ERR, GenuineBackupGuardOutcome, LITE_PROFILE_SENTINEL,
    MIN_GENUINE_BOOTMGFW_BYTES, PlanStep, SECURE_CHAIN_BOOTMGFW_BACKUP_REL_PATH,
    SECURE_CHAIN_BOOTMGFW_REL_PATH, SECURE_CHAIN_BOOTORDER_SAV_REL_PATH,
    SECURE_CHAIN_CONFIG_REL_PATH, SECURE_CHAIN_HVA_REL_PATH, SECURE_CHAIN_LOADER_REL_PATH,
    SECURE_CHAIN_MOK_MANAGER_REL_PATH, SECURE_CHAIN_MOK_PASSWORD, SECURE_CHAIN_PAYLOAD_REL_PATH,
    SECURE_CHAIN_REBOOT_COMMAND_DISPLAY, SECURE_CHAIN_SHIM_LOCK_GUID,
    SECURE_CHAIN_STAGED_ESP_FILES, SECURE_CHAIN_TCGLOG_REL_PATH, SecureChainExecResult,
    SecureChainExecuteOptions, SecureChainPlan, SecureChainPrereqs, SecureChainRevertOptions,
    SecureChainStatus, classify_bootmgfw_bytes, compute_bootmgr_first_displayorder,
    detect_secure_chain, detect_secure_chain_with_embedded, evaluate_secure_chain_prereqs,
    evaluate_secure_chain_prereqs_for_profile, execute_secure_chain_install,
    execute_secure_chain_revert, format_saved_bootorder, guard_genuine_bootmgfw_backup_in,
    is_valid_fwbootmgr_entry_token, load_saved_bootorder_file_in, parse_fwbootmgr_displayorder,
    parse_saved_bootorder, plan_secure_chain_install, plan_secure_chain_install_lite_with_embedded,
    plan_secure_chain_install_with_embedded, plan_secure_chain_revert, save_bootorder_file_in,
};
pub use sig::{
    SigResult, parse_ida_pattern, scan_ida_pattern, verify_signatures, verify_signatures_in_dir,
};
