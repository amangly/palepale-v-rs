//! Shared CLI frontend logic reused by both `loader-cli` and the merged
//! single-executable `hyper-v-rs-loader.exe` (`loader-gui`).

use crate::bcd::{
    BCD_DESCRIPTION, ExecMode, ExistingEntry, InstallPlan, LOADER_REL_PATH, boot_once,
    detect_existing_entries, install_clean, uninstall_clean,
};
use crate::build::{BuildOutput, build, expected_build_output};
use crate::detect::{SystemStatus, detect};
use crate::embedded::{EmbeddedArtifacts, EmbeddedFileReport};
use crate::secure_chain::{
    DEFAULT_SECURE_CHAIN_DIST, SecureChainPlan, SecureChainStatus, SetupVariableDump,
    detect_secure_chain_with_embedded, dump_setup_variable_readonly, format_setup_hex_dump,
    plan_secure_chain_install_with_embedded, plan_secure_chain_revert,
};
use crate::sig::{SigResult, verify_signatures};
use serde::Serialize;
use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Runtime context passed by the host binary (`loader-cli` or `loader-gui`).
#[derive(Debug, Clone, Copy)]
pub struct CliContext<'a> {
    pub program_name: &'a str,
    pub embedded: Option<&'a EmbeddedArtifacts>,
}

#[derive(Serialize)]
struct StatusReport {
    system: SystemStatus,
    signatures: Vec<SigResult>,
}

#[derive(Serialize)]
struct PlanInstallReport {
    mode: ExecMode,
    source: String,
    feature: String,
    port_root: String,
    efi_path: String,
    hva_path: String,
    efi_exists: bool,
    hva_exists: bool,
    loader_rel_path: String,
    existing_bcd_entries: Vec<ExistingEntry>,
    existing_bcd_error: Option<String>,
    install_plan: InstallPlan,
    boot_once_commands: Vec<String>,
    bootmgfw_untouched: bool,
}

#[derive(Serialize)]
struct PlanUninstallReport {
    mode: ExecMode,
    commands: Vec<String>,
    bootmgfw_untouched: bool,
}

#[derive(Serialize)]
struct SecureChainPlanReport {
    action: String,
    mode: ExecMode,
    dist_dir: String,
    status: SecureChainStatus,
    plan: SecureChainPlan,
}

#[derive(Serialize)]
struct SelfCheckReport {
    all_ok: bool,
    count: usize,
    artifacts: Vec<EmbeddedFileReport>,
}

#[derive(Serialize)]
struct SetupDumpReport {
    variable: String,
    guid: String,
    total_length: usize,
    start_offset: usize,
    slice_length: usize,
    hex_dump: String,
    bytes: Vec<u8>,
}

/// Runs the CLI subcommand dispatcher and converts the outcome to an [`ExitCode`].
pub fn run_cli_exit_code(raw_args: &[String], ctx: &CliContext<'_>) -> ExitCode {
    match run_cli(raw_args, ctx) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

/// Parses `raw_args` (excluding argv[0]) and dispatches the requested subcommand.
pub fn run_cli(raw_args: &[String], ctx: &CliContext<'_>) -> Result<(), String> {
    if raw_args.is_empty()
        || raw_args
            .iter()
            .any(|a| a == "-h" || a == "--help" || a == "help")
    {
        print_usage(ctx);
        return Ok(());
    }

    let mut json = false;
    let mut amd = false;
    let mut force_embedded = false;
    let mut port_root_override: Option<PathBuf> = None;
    let mut dist_override: Option<PathBuf> = None;
    let mut dump_offset_raw: Option<String> = None;
    let mut dump_len_raw: Option<String> = None;
    let mut positional = Vec::new();

    let mut idx = 0;
    while idx < raw_args.len() {
        match raw_args[idx].as_str() {
            "--json" => json = true,
            "--amd" => amd = true,
            "--intel" => amd = false,
            "--embedded" => force_embedded = true,
            "--port-root" => {
                idx += 1;
                let val = raw_args
                    .get(idx)
                    .ok_or_else(|| "--port-root requires a path argument".to_string())?;
                port_root_override = Some(PathBuf::from(val));
            }
            other if other.starts_with("--port-root=") => {
                let val = other.trim_start_matches("--port-root=");
                port_root_override = Some(PathBuf::from(val));
            }
            "--dist" => {
                idx += 1;
                let val = raw_args
                    .get(idx)
                    .ok_or_else(|| "--dist requires a path argument".to_string())?;
                dist_override = Some(PathBuf::from(val));
            }
            other if other.starts_with("--dist=") => {
                let val = other.trim_start_matches("--dist=");
                dist_override = Some(PathBuf::from(val));
            }
            "--offset" => {
                idx += 1;
                let val = raw_args
                    .get(idx)
                    .ok_or_else(|| "--offset requires a hex (0x..) or decimal byte offset".to_string())?;
                dump_offset_raw = Some(val.clone());
            }
            other if other.starts_with("--offset=") => {
                let val = other.trim_start_matches("--offset=");
                dump_offset_raw = Some(val.to_string());
            }
            "--len" => {
                idx += 1;
                let val = raw_args
                    .get(idx)
                    .ok_or_else(|| "--len requires a hex (0x..) or decimal byte length".to_string())?;
                dump_len_raw = Some(val.clone());
            }
            other if other.starts_with("--len=") => {
                let val = other.trim_start_matches("--len=");
                dump_len_raw = Some(val.to_string());
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag '{other}' (run with --help)"));
            }
            other => positional.push(other.to_string()),
        }
        idx += 1;
    }

    let subcmd = positional
        .first()
        .map(String::as_str)
        .ok_or_else(|| "missing subcommand (run with --help)".to_string())?;

    let feature = if amd { "amd" } else { "intel" };

    match subcmd {
        "detect" => {
            let status = detect();
            if json {
                print_json(&status)?;
            } else {
                print_system_status(&status);
            }
            Ok(())
        }
        "verify" => {
            let sigs = verify_signatures();
            if json {
                print_json(&sigs)?;
            } else {
                print_signatures(&sigs);
            }
            Ok(())
        }
        "status" => {
            let system = detect();
            let signatures = verify_signatures();
            if json {
                print_json(&StatusReport { system, signatures })?;
            } else {
                print_system_status(&system);
                println!();
                print_signatures(&signatures);
            }
            Ok(())
        }
        "build" => {
            let root = resolve_port_root(port_root_override)?;
            let out: BuildOutput = build(&root, feature)?;
            if json {
                print_json(&out)?;
            } else {
                println!("Build succeeded ({}):", out.feature);
                println!("  uefi-boot.efi        : {}", out.efi_path.display());
                println!("  hyperv_attachment.dll: {}", out.hva_path.display());
            }
            Ok(())
        }
        "plan-install" => {
            let use_embedded = match (ctx.embedded, port_root_override.as_ref(), force_embedded) {
                (Some(_), None, _) => true,
                (Some(_), Some(_), true) => true,
                (None, _, true) => {
                    return Err(
                        "--embedded was requested, but this binary has no embedded artifacts"
                            .to_string(),
                    );
                }
                _ => false,
            };

            let (source_label, port_root_str, efi_path, hva_path, efi_exists, hva_exists, plan) =
                if use_embedded {
                    let emb = ctx.embedded.expect("checked Some above");
                    let src = emb.install_source(feature)?;
                    let hva = emb.hva_for_feature(feature)?;
                    let plan = install_clean(src, ExecMode::DryRun)?;
                    (
                        "embedded".to_string(),
                        "(self-contained embedded bundle)".to_string(),
                        format!("embedded:{}", emb.uefi_boot_standalone.name),
                        format!("embedded:{}", hva.name),
                        true,
                        true,
                        plan,
                    )
                } else {
                    let root = resolve_port_root(port_root_override)?;
                    let b = expected_build_output(&root, feature);
                    let plan = install_clean(&b, ExecMode::DryRun)?;
                    (
                        "files".to_string(),
                        root.display().to_string(),
                        b.efi_path.display().to_string(),
                        b.hva_path.display().to_string(),
                        b.efi_path.is_file(),
                        b.hva_path.is_file(),
                        plan,
                    )
                };

            let boot_once_cmds = boot_once(&plan, ExecMode::DryRun)?;
            let (existing_bcd_entries, existing_bcd_error) = match detect_existing_entries() {
                Ok(entries) => (entries, None),
                Err(err) => (Vec::new(), Some(err)),
            };
            let report = PlanInstallReport {
                mode: ExecMode::DryRun,
                source: source_label,
                feature: feature.to_string(),
                port_root: port_root_str,
                efi_path,
                hva_path,
                efi_exists,
                hva_exists,
                loader_rel_path: LOADER_REL_PATH.to_string(),
                existing_bcd_entries,
                existing_bcd_error,
                install_plan: plan,
                boot_once_commands: boot_once_cmds,
                bootmgfw_untouched: true,
            };
            if json {
                print_json(&report)?;
            } else {
                print_plan_install(&report);
            }
            Ok(())
        }
        "plan-uninstall" => {
            let cmds = uninstall_clean(ExecMode::DryRun)?;
            let report = PlanUninstallReport {
                mode: ExecMode::DryRun,
                commands: cmds,
                bootmgfw_untouched: true,
            };
            if json {
                print_json(&report)?;
            } else {
                print_plan_uninstall(&report);
            }
            Ok(())
        }
        "sc-detect" => {
            let dist_dir = resolve_dist_dir(dist_override);
            let status = detect_secure_chain_with_embedded(&dist_dir, ctx.embedded);
            if json {
                print_json(&status)?;
            } else {
                print_secure_chain_status(&dist_dir, &status);
            }
            Ok(())
        }
        "sc-plan-install" => {
            let dist_dir = resolve_dist_dir(dist_override);
            let status = detect_secure_chain_with_embedded(&dist_dir, ctx.embedded);
            let plan = plan_secure_chain_install_with_embedded(
                &dist_dir,
                ctx.embedded,
                ExecMode::DryRun,
            )?;
            let report = SecureChainPlanReport {
                action: "install".to_string(),
                mode: ExecMode::DryRun,
                dist_dir: dist_dir.display().to_string(),
                status,
                plan,
            };
            if json {
                print_json(&report)?;
            } else {
                print_secure_chain_plan(&dist_dir, "Install", &report.status, &report.plan);
            }
            Ok(())
        }
        "sc-plan-revert" => {
            let dist_dir = resolve_dist_dir(dist_override);
            let status = detect_secure_chain_with_embedded(&dist_dir, ctx.embedded);
            let plan = plan_secure_chain_revert(&dist_dir, ExecMode::DryRun)?;
            let report = SecureChainPlanReport {
                action: "revert".to_string(),
                mode: ExecMode::DryRun,
                dist_dir: dist_dir.display().to_string(),
                status,
                plan,
            };
            if json {
                print_json(&report)?;
            } else {
                print_secure_chain_plan(&dist_dir, "Revert", &report.status, &report.plan);
            }
            Ok(())
        }
        "sc-dump-setup" => {
            let start_offset = match dump_offset_raw.as_deref() {
                Some(raw) => parse_usize_hex_or_dec(raw)
                    .ok_or_else(|| format!("invalid --offset value '{raw}' (expected hex 0x.. or decimal)"))?,
                None => 0,
            };
            let max_len = match dump_len_raw.as_deref() {
                Some(raw) => Some(
                    parse_usize_hex_or_dec(raw)
                        .ok_or_else(|| format!("invalid --len value '{raw}' (expected hex 0x.. or decimal)"))?,
                ),
                None => None,
            };
            let dump = dump_setup_variable_readonly()?;
            let hex_dump = format_setup_hex_dump(&dump.bytes, start_offset, max_len)?;
            let end = match max_len {
                Some(limit) => start_offset.saturating_add(limit).min(dump.length),
                None => dump.length,
            };
            if json {
                let report = SetupDumpReport {
                    variable: dump.variable,
                    guid: dump.guid,
                    total_length: dump.length,
                    start_offset,
                    slice_length: end.saturating_sub(start_offset),
                    hex_dump,
                    bytes: dump.bytes[start_offset..end].to_vec(),
                };
                print_json(&report)?;
            } else {
                print_setup_dump(&dump, start_offset, end, &hex_dump);
            }
            Ok(())
        }
        "self-check" | "embedded" => {
            let emb = ctx.embedded.ok_or_else(|| {
                "this binary does not contain embedded companion artifacts".to_string()
            })?;
            let artifacts = emb.verify_all()?;
            let report = SelfCheckReport {
                all_ok: artifacts.iter().all(|a| a.ok),
                count: artifacts.len(),
                artifacts,
            };
            if json {
                print_json(&report)?;
            } else {
                print_self_check(&report);
            }
            Ok(())
        }
        "print-script" => {
            let emb = ctx.embedded.ok_or_else(|| {
                "this binary does not contain embedded PowerShell scripts".to_string()
            })?;
            let which = positional
                .get(1)
                .map(String::as_str)
                .ok_or_else(|| "print-script requires 'load' or 'unload'".to_string())?;
            let file = match which {
                "load" => emb.load_bcd_ps1.as_ref(),
                "unload" => emb.unload_bcd_ps1.as_ref(),
                other => {
                    return Err(format!(
                        "unknown script '{other}'; expected 'load' or 'unload'"
                    ));
                }
            }
            .ok_or_else(|| format!("embedded script '{which}' is not present in this build"))?;
            file.verify()?;
            let text = std::str::from_utf8(file.bytes)
                .map_err(|e| format!("embedded script '{}' is not valid UTF-8: {e}", file.name))?;
            print!("{text}");
            Ok(())
        }
        other => Err(format!("unknown subcommand '{other}' (run with --help)")),
    }
}

pub fn format_usage(ctx: &CliContext<'_>) -> String {
    let prog = ctx.program_name;
    let embedded_note = if ctx.embedded.is_some() {
        "\n  self-check       Verify SHA-256 and length of all embedded companion binaries/scripts\n  print-script     Print embedded PowerShell script text ('load' or 'unload')"
    } else {
        ""
    };
    let gui_note = if ctx.embedded.is_some() {
        "\n  (no arguments)   Launch the interactive desktop GUI control panel"
    } else {
        ""
    };
    format!(
        "\
hyper-v-rs clean-BCD loader CLI

USAGE:
  {prog} <SUBCOMMAND> [OPTIONS]{gui_note}

SUBCOMMANDS:
  detect           Read-only host CPU, Hyper-V, Secure Boot, token, and OS build check
  verify           Read-only IDA signature scan of C:\\Windows\\System32 boot/HV binaries
  status           Combined detect + verify report
  build            Build standalone uefi-boot.efi and hyperv_attachment.dll
  plan-install     Dry-run clean-BCD plan (stages uefi-boot-standalone.efi, reuses matching BCD entry)
  plan-uninstall   Dry-run clean-BCD uninstall command plan
  sc-detect        Read-only Phase H Secure-Chain host/TPM/bundle detection
  sc-plan-install  Dry-run Phase H Secure-Chain install checklist & command plan (no mutations)
  sc-plan-revert   Dry-run Phase H Secure-Chain revert checklist & command plan (no mutations)
  sc-dump-setup    Elevated read-only dump of AMI Setup NVRAM variable (hex+offset, no writes; run before/after toggling BIOS TPM/SHA256 setting once and diff to find the real Setup offset between TCG 2.0 and 1.2){embedded_note}

OPTIONS:
  --amd                 Target AMD-V (hvax64 / build-hva-amd); default is Intel VT-x
  --intel               Target Intel VT-x (hvix64 / build-hva-intel)
  --embedded            Use embedded companion binaries for plan-install
  --port-root <PATH>    Explicit path to the hyper-v-rs workspace root
  --dist <PATH>         Secure-Chain dist bundle directory (default: C:\\Users\\Administrator\\hyper-v-rs-securechain-dist)
  --offset <N>          Start byte offset for sc-dump-setup (hex 0x.. or decimal; default: 0)
  --len <N>             Maximum byte count for sc-dump-setup (hex 0x.. or decimal; default: all)
  --json                Emit machine-readable JSON output
  -h, --help            Show this help message"
    )
}

fn print_usage(ctx: &CliContext<'_>) {
    println!("{}", format_usage(ctx));
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let s = serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed to serialize JSON output: {e}"))?;
    println!("{s}");
    Ok(())
}

fn print_self_check(r: &SelfCheckReport) {
    println!("=== Embedded Companion Integrity Self-Check ===");
    println!(
        "{:<28} {:<13} {:>10} {:<6} {}",
        "ARTIFACT", "CATEGORY", "SIZE(B)", "STATUS", "SHA-256"
    );
    for art in &r.artifacts {
        let status = if art.ok { "OK" } else { "FAIL" };
        println!(
            "{:<28} {:<13} {:>10} {:<6} {}",
            art.name, art.category, art.size, status, art.sha256
        );
    }
    println!(
        "Summary: {}/{} embedded artifacts verified",
        r.artifacts.iter().filter(|a| a.ok).count(),
        r.count
    );
}

fn print_system_status(s: &SystemStatus) {
    println!("=== System Status ===");
    println!("CPU Vendor         : {}", s.cpu_vendor);
    println!("Arch Feature       : {}", s.arch_feature);
    println!("Hypervisor Present : {}", s.hypervisor_present);
    println!("Hyper-V Installed  : {}", s.hyper_v_installed);
    println!(
        "Secure Boot        : {}",
        match s.secure_boot {
            Some(true) => "Enabled",
            Some(false) => "Disabled",
            None => "Unknown / Unavailable",
        }
    );
    println!("Elevated (Admin)   : {}", s.is_elevated);
    println!("Integrity Level    : {}", s.integrity_level);
    println!("Windows Build      : {}", s.windows_build);
}

fn print_signatures(sigs: &[SigResult]) {
    println!("=== System32 Signature Verification ===");
    println!(
        "{:<22} {:<14} {:<7} {:<12} {}",
        "SIGNATURE", "BINARY", "MATCHES", "FIRST_OFF", "STATUS"
    );
    for sig in sigs {
        let off = sig
            .first_offset
            .map(|o| format!("0x{o:X}"))
            .unwrap_or_else(|| "-".to_string());
        let status = if sig.ok { "OK" } else { "MISS" };
        println!(
            "{:<22} {:<14} {:<7} {:<12} {}",
            sig.name, sig.binary, sig.matches, off, status
        );
    }
    let ok_count = sigs.iter().filter(|s| s.ok).count();
    println!("Summary: {ok_count}/{} signatures matched", sigs.len());
}

fn print_plan_install(r: &PlanInstallReport) {
    println!("=== Clean-BCD Install Plan (DRY-RUN — NO MUTATIONS PERFORMED) ===");
    println!("Source Mode        : {}", r.source);
    println!("Arch Feature       : {}", r.feature);
    println!("Port Root          : {}", r.port_root);
    println!(
        "UEFI Image         : {} ({})",
        r.efi_path,
        if r.efi_exists { "present" } else { "not built" }
    );
    println!(
        "HVA Attachment     : {} ({})",
        r.hva_path,
        if r.hva_exists { "present" } else { "not built" }
    );
    println!("ESP Mount Letter   : {}", r.install_plan.esp_letter);
    println!("Loader Destination : {}", r.install_plan.loader_dest);
    println!("HVA Destination    : {}", r.install_plan.hva_dest);
    println!(
        "BCD Entry Policy   : Reuse existing entry matching {LOADER_REL_PATH} (fallback: /copy {{bootmgr}} as \"{BCD_DESCRIPTION}\")"
    );
    if let Some(err) = &r.existing_bcd_error {
        println!("Existing BCD Query : unavailable ({err})");
    } else if r.existing_bcd_entries.is_empty() {
        println!(
            "Existing BCD Match : none (Execute will fall back to /copy {{bootmgr}} as \"{BCD_DESCRIPTION}\")"
        );
    } else {
        println!(
            "Existing BCD Match : {} entry(ies) already pointing to {LOADER_REL_PATH} (Execute reuses first GUID without /copy):",
            r.existing_bcd_entries.len()
        );
        for entry in &r.existing_bcd_entries {
            println!("  - {}  \"{}\"  [{}]", entry.guid, entry.description, entry.path);
        }
    }
    println!(r"Microsoft bootmgfw : UNTOUCHED (\EFI\Microsoft\Boot\bootmgfw.efi)");
    println!();
    println!(
        "Install commands (fallback /copy skipped in Execute when an existing entry matches {LOADER_REL_PATH}):"
    );
    for (i, cmd) in r.install_plan.commands.iter().enumerate() {
        println!("  {}. {}", i + 1, cmd);
    }
    println!();
    println!("Optional one-shot next boot (auto-reverts after one boot):");
    for cmd in &r.boot_once_commands {
        println!("  - {cmd}");
    }
}

fn print_plan_uninstall(r: &PlanUninstallReport) {
    println!("=== Clean-BCD Uninstall Plan (DRY-RUN — NO MUTATIONS PERFORMED) ===");
    println!(r"Microsoft bootmgfw : UNTOUCHED (\EFI\Microsoft\Boot\bootmgfw.efi)");
    println!();
    println!("Uninstall commands:");
    for (i, cmd) in r.commands.iter().enumerate() {
        println!("  {}. {}", i + 1, cmd);
    }
}

fn print_setup_dump(dump: &SetupVariableDump, start_offset: usize, end: usize, hex_dump: &str) {
    println!("=== AMI Setup NVRAM Variable (READ-ONLY — NO WRITES) ===");
    println!("Variable : {}", dump.variable);
    println!("GUID     : {}", dump.guid);
    println!("Length   : {} bytes (0x{:X})", dump.length, dump.length);
    println!(
        "Range    : 0x{start_offset:04X}..0x{end:04X} ({} bytes)",
        end.saturating_sub(start_offset)
    );
    println!();
    if hex_dump.is_empty() {
        println!("(empty range)");
    } else {
        print!("{hex_dump}");
    }
    println!();
    println!(
        "Usage tip: save this dump, toggle your BIOS TPM/SHA256 (TPM UEFI Spec Version) setting once, run `sc-dump-setup` again, and diff the two dumps to find the real Setup offset that changed between 0x02 (TCG 2.0) and 0x01 (TCG 1.2)."
    );
}

fn parse_usize_hex_or_dec(raw: &str) -> Option<usize> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        usize::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<usize>().ok()
    }
}

fn resolve_dist_dir(explicit: Option<PathBuf>) -> PathBuf {
    explicit.unwrap_or_else(|| PathBuf::from(DEFAULT_SECURE_CHAIN_DIST))
}

fn print_secure_chain_status(dist_dir: &Path, s: &SecureChainStatus) {
    println!("=== Secure-Chain Status (READ-ONLY) ===");
    println!("Dist Directory     : {}", dist_dir.display());
    println!(
        "Secure Boot        : {}",
        match s.secure_boot {
            Some(true) => "Enabled",
            Some(false) => "Disabled",
            None => "Unknown / Unavailable",
        }
    );
    println!("TPM Present        : {}", s.tpm_present);
    println!(
        "TPM Spec Version   : {}",
        s.tpm_spec_version.as_deref().unwrap_or("Unknown")
    );
    println!(
        "Shim (shimx64/shim): {}",
        if s.shim_present { "Present" } else { "Missing" }
    );
    println!(
        "MokManager (mmx64) : {}",
        if s.mokmanager_present {
            "Present"
        } else {
            "Missing"
        }
    );
    println!(
        "ib-config.bin      : {}",
        if s.ib_config_present {
            "Present"
        } else {
            "Missing"
        }
    );
    println!(
        "TCG Log (tcglog.ib): {}",
        if s.tcglog_recorded {
            "Recorded"
        } else {
            "Missing"
        }
    );
    println!();
    println!("=== Build Artifacts ===");
    println!("{:<28} {:<9} {}", "ARTIFACT", "STATUS", "PATH");
    for art in &s.artifacts {
        let state = if art.present { "PRESENT" } else { "MISSING" };
        println!("{:<28} {:<9} {}", art.name, state, art.path);
    }
}

fn print_secure_chain_plan(
    dist_dir: &Path,
    action: &str,
    status: &SecureChainStatus,
    plan: &SecureChainPlan,
) {
    print_secure_chain_status(dist_dir, status);
    println!();
    println!("=== Secure-Chain {action} Plan (DRY-RUN — NO MUTATIONS PERFORMED) ===");
    for step in &plan.steps {
        println!("  {}. {}", step.ordinal, step.description);
        match &step.command {
            Some(cmd) => println!("     Command: {cmd}"),
            None => println!("     Command: <manual / physical-presence firmware step>"),
        }
    }
    println!();
    println!("=== Missing Prerequisites ===");
    if plan.missing_prereqs.is_empty() {
        println!("  (none)");
    } else {
        for item in &plan.missing_prereqs {
            println!("  - {item}");
        }
    }
}

fn resolve_port_root(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    let cwd = env::current_dir().map_err(|e| format!("failed to read current_dir: {e}"))?;
    if let Some(found) = find_port_root_upwards(&cwd) {
        return Ok(found);
    }
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if let Some(found) = find_port_root_upwards(manifest_dir) {
        return Ok(found);
    }
    Ok(cwd)
}

fn find_port_root_upwards(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if dir.join("Cargo.toml").is_file()
            && dir.join("crates").join("uefi-boot").join("Cargo.toml").is_file()
        {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::embedded::{EmbeddedCategory, EmbeddedFile, sha256};

    fn fixture_embedded() -> EmbeddedArtifacts {
        let mk = |name: &'static str, category: EmbeddedCategory, bytes: &'static [u8]| {
            EmbeddedFile {
                name,
                category,
                bytes,
                expected_len: bytes.len(),
                expected_sha256: sha256(bytes),
            }
        };
        EmbeddedArtifacts {
            uefi_boot_standalone: mk("uefi-boot-standalone.efi", EmbeddedCategory::Standalone, b"efi"),
            hva_intel: mk("hyperv-attachment.dll", EmbeddedCategory::Standalone, b"intel"),
            hva_amd: mk("hyperv-attachment.amd.dll", EmbeddedCategory::Standalone, b"amd"),
            usermode_exe: mk("hyper-v-rs.exe", EmbeddedCategory::Standalone, b"um"),
            load_bcd_ps1: Some(mk("load-hyper-v-rs-bcd.ps1", EmbeddedCategory::Script, b"# load")),
            unload_bcd_ps1: Some(mk(
                "unload-hyper-v-rs-bcd.ps1",
                EmbeddedCategory::Script,
                b"# unload",
            )),
            sc_ib_loader: None,
            sc_uefi_boot_ib_payload: None,
            sc_ib_install: None,
            sc_ib_tcg_dump: None,
        }
    }

    #[test]
    fn usage_includes_embedded_subcommands_when_present() {
        let emb = fixture_embedded();
        let ctx = CliContext {
            program_name: "hyper-v-rs-loader",
            embedded: Some(&emb),
        };
        let usage = format_usage(&ctx);
        assert!(usage.contains("self-check"));
        assert!(usage.contains("print-script"));
        assert!(usage.contains("sc-plan-install"));
        assert!(usage.contains("(no arguments)"));
    }

    #[test]
    fn cli_self_check_and_unknown_flag_behavior() {
        let emb = fixture_embedded();
        let ctx = CliContext {
            program_name: "hyper-v-rs-loader",
            embedded: Some(&emb),
        };
        run_cli(&["self-check".to_string(), "--json".to_string()], &ctx)
            .expect("self-check succeeds");
        run_cli(&["--help".to_string()], &ctx).expect("help succeeds");
        let err = run_cli(&["--bogus-flag".to_string()], &ctx)
            .expect_err("unknown flag must fail");
        assert!(err.contains("unknown flag"));
    }

    #[test]
    fn sc_dump_setup_help_and_arg_validation() {
        let ctx = CliContext {
            program_name: "hyper-v-rs-loader",
            embedded: None,
        };
        let usage = format_usage(&ctx);
        assert!(usage.contains("sc-dump-setup"));
        assert!(usage.contains("read-only"));
        assert!(usage.contains("diff"));
        assert!(usage.contains("--offset"));
        assert!(usage.contains("--len"));

        // Help flag on sc-dump-setup succeeds without touching NVRAM.
        run_cli(&["sc-dump-setup".to_string(), "--help".to_string()], &ctx)
            .expect("sc-dump-setup --help must succeed");

        // Argument validation rejects missing/invalid --offset and --len before NVRAM access.
        let err_missing_off = run_cli(
            &["sc-dump-setup".to_string(), "--offset".to_string()],
            &ctx,
        )
        .expect_err("missing --offset value must fail");
        assert!(err_missing_off.contains("--offset"));

        let err_bad_off = run_cli(
            &["sc-dump-setup".to_string(), "--offset=0xZZ".to_string()],
            &ctx,
        )
        .expect_err("invalid --offset must fail");
        assert!(err_bad_off.contains("invalid --offset"));

        let err_bad_len = run_cli(
            &["sc-dump-setup".to_string(), "--len".to_string(), "abc".to_string()],
            &ctx,
        )
        .expect_err("invalid --len must fail");
        assert!(err_bad_len.contains("invalid --len"));

        assert_eq!(parse_usize_hex_or_dec("0x1B"), Some(0x1B));
        assert_eq!(parse_usize_hex_or_dec("0x0"), Some(0));
        assert_eq!(parse_usize_hex_or_dec("27"), Some(27));
        assert_eq!(parse_usize_hex_or_dec("not_a_num"), None);
    }
}
