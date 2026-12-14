//! Clean-BCD host loader library for the `palepale-v` standalone-boot chain.
//!
//! Public API contract (kept stable for `loader-cli` and `loader-gui`):
//! - [`SystemStatus`], [`detect`]
//! - [`SigResult`], [`verify_signatures`]
//! - [`BuildOutput`], [`build`]
//! - [`ExecMode`], [`ExistingEntry`], [`InstallPlan`], [`detect_existing_entries`], [`install_clean`], [`boot_once`], [`uninstall_clean`]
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
pub mod fv;
pub mod process;
pub mod setup_all;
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
    ChildImageMode, EmbeddedArtifacts, EmbeddedCategory, EmbeddedFile, EmbeddedFileReport,
    ExtractedToolDir, extract_tool_bundle_temp, sha256, sha256_hex, stage_embedded_file_in_dir,
};
pub use fv::{
    DepexMode, EFI_FIRMWARE_FILE_SYSTEM2_GUID, EFI_FIRMWARE_FILE_SYSTEM3_GUID,
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID, FfsFileInfo, FvDiffReport, FvHeaderInfo,
    FvInsertAction, FvInsertSummary, FvScanEntry, FvSpliceSummary, FvVerifyReport,
    build_dxe_depex_section, build_ffs_24, build_synthetic_fv, compute_ffs_file_checksum8,
    compute_ffs_header_checksum8, compute_fv_header_checksum16, derive_driver_guid, diff_fvs,
    extract_fv, find_target_dxe_fv, find_target_dxe_fv_for_guid, format_guid, insert_driver_in_fv,
    parse_ffs_24, parse_fv_header_at, parse_guid, parse_standalone_fv_header,
    required_insert_alloc_bytes, scan_image_fvs, splice_fv_into_image, verify_fv,
    verify_fv_header_checksum16, walk_fv_ffs, wrap_driver_as_sections,
};
pub use process::{
    CREATE_NO_WINDOW, CreationFlagsExt, apply_no_window_flags, command_no_window,
};
pub use setup_all::{
    ALL_SETUP_STEPS, BiosRegionRange, ByteCompareMismatch, DEFAULT_FV_OFFSET, IB_HVA_REL_PATH,
    JONAS_ATTEMPT_REL_PATH, JONAS_CHILD_REL_PATH, SETUP_REBOOT_COMMAND_DISPLAY,
    STANDALONE_HVA_REL_PATH, SetupAllConfig, SetupAllOutcome, SetupAllPlan, SetupArtifactDigest,
    SetupEvent, SetupStepFailure, SetupStepId, compare_buffers_exact, detect_child_hva_rel_path,
    detect_child_image_mode, is_jonas_child_rel_path, parse_ifd_bios_region, parse_sha256_sidecar,
    plan_revert_setup_all_esp, plan_setup_all, revert_setup_all_esp, run_setup_all,
    setup_step_labels,
};
pub use sig::{
    SigResult, parse_ida_pattern, scan_ida_pattern, verify_signatures, verify_signatures_in_dir,
};
