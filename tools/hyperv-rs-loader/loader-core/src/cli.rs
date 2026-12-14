//! Shared CLI frontend logic reused by both `loader-cli` and the merged
//! single-executable `palepale-v` (`loader-gui.exe`).

use crate::bcd::{
    BCD_DESCRIPTION, ExecMode, ExistingEntry, InstallPlan, LOADER_REL_PATH, boot_once,
    detect_existing_entries, install_clean, uninstall_clean,
};
use crate::build::{BuildOutput, build, expected_build_output};
use crate::detect::{SystemStatus, detect};
use crate::embedded::{EmbeddedArtifacts, EmbeddedFileReport};
use crate::setup_all::{SetupAllConfig, SetupAllPlan, plan_setup_all};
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
struct SelfCheckReport {
    all_ok: bool,
    count: usize,
    artifacts: Vec<EmbeddedFileReport>,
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
    let mut standalone_child_opt_in = false;
    let mut port_root_override: Option<PathBuf> = None;
    let mut positional = Vec::new();

    let mut idx = 0;
    while idx < raw_args.len() {
        match raw_args[idx].as_str() {
            "--json" => json = true,
            "--amd" => amd = true,
            "--intel" => amd = false,
            "--embedded" => force_embedded = true,
            "--standalone-child-opt-in" => standalone_child_opt_in = true,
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
        "plan-setup-all" => {
            let mut cfg = SetupAllConfig::self_contained(feature);
            if standalone_child_opt_in {
                cfg = cfg.with_standalone_child_opt_in();
            }
            let plan = plan_setup_all(&cfg, ctx.embedded)?;
            if json {
                print_json(&plan)?;
            } else {
                print_plan_setup_all(&plan);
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
palepale-v clean-BCD loader CLI

USAGE:
  {prog} <SUBCOMMAND> [OPTIONS]{gui_note}

SUBCOMMANDS:
  detect           Read-only host CPU, Hyper-V, Secure Boot, token, and OS build check
  verify           Read-only IDA signature scan of C:\\Windows\\System32 boot/HV binaries
  status           Combined detect + verify report
  build            Build standalone uefi-boot.efi and hyperv_attachment.dll
  plan-install     Dry-run clean-BCD plan (stages uefi-boot-standalone.efi, reuses matching BCD entry)
  plan-uninstall   Dry-run clean-BCD uninstall command plan
  plan-setup-all   Dry-run end-to-end Setup All plan (verify, FV insert, FPT flash/readback, ESP stage, reboot){embedded_note}

OPTIONS:
  --amd                       Target AMD-V (hvax64 / build-hva-amd); default is Intel VT-x
  --intel                     Target Intel VT-x (hvix64 / build-hva-intel)
  --embedded                  Use embedded companion binaries for plan-install
  --standalone-child-opt-in   [OPT-IN ONLY] Select standalone child (uefi-boot-standalone.efi)
                              for plan-setup-all (never written to \\EFI\\BOOT\\jonas.efi);
                              default is hook-mode ib-payload (uefi-boot-ib-payload.efi + \\ib-hva.dll)
  --port-root <PATH>          Explicit path to the palepale-v workspace root
  --json                      Emit machine-readable JSON output
  -h, --help                  Show this help message"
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
        "{:<28} {:<13} {:<12} {:>10} {:<6} {}",
        "ARTIFACT", "CATEGORY", "CHILD_MODE", "SIZE(B)", "STATUS", "SHA-256"
    );
    for art in &r.artifacts {
        let status = if art.ok { "OK" } else { "FAIL" };
        let child_mode = art.child_mode.as_deref().unwrap_or("-");
        println!(
            "{:<28} {:<13} {:<12} {:>10} {:<6} {}",
            art.name, art.category, child_mode, art.size, status, art.sha256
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

fn print_plan_setup_all(plan: &SetupAllPlan) {
    println!("=== Setup All Plan (DRY-RUN — NO MUTATIONS PERFORMED) ===");
    println!("Arch Feature       : {}", plan.arch_feature);
    println!("Child Image Mode   : {}", plan.child_mode.as_str());
    println!("Child Source       : {}", plan.child_source);
    println!("ESP Mount Letter   : {}", plan.esp_letter);
    println!("ESP Child Target   : {}", plan.esp_child_rel_path);
    println!("ESP Attachment     : {}", plan.esp_attachment_rel_path);
    println!(r"Microsoft bootmgfw : UNTOUCHED (\EFI\Microsoft\Boot\bootmgfw.efi)");
    println!();
    println!("Steps:");
    for step in &plan.steps {
        println!("  {step}");
    }
    if !plan.notes.is_empty() {
        println!();
        println!("Notes:");
        for note in &plan.notes {
            println!("  - {note}");
        }
    }
    println!();
    println!("Planned commands:");
    for (i, cmd) in plan.commands.iter().enumerate() {
        println!("  {}. {}", i + 1, cmd);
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
    use crate::embedded::{ChildImageMode, EmbeddedCategory, EmbeddedFile, sha256};

    fn fixture_embedded() -> EmbeddedArtifacts {
        let mk = |name: &'static str,
                  category: EmbeddedCategory,
                  child_mode: Option<ChildImageMode>,
                  bytes: &'static [u8]| {
            EmbeddedFile {
                name,
                category,
                child_mode,
                bytes,
                expected_len: bytes.len(),
                expected_sha256: sha256(bytes),
            }
        };
        EmbeddedArtifacts {
            uefi_boot_ib_payload: mk(
                "uefi-boot-ib-payload.efi",
                EmbeddedCategory::ChildImage,
                Some(ChildImageMode::IbPayload),
                b"ib_efi",
            ),
            uefi_boot_standalone: mk(
                "uefi-boot-standalone.efi",
                EmbeddedCategory::ChildImage,
                Some(ChildImageMode::Standalone),
                b"efi",
            ),
            hva_intel: mk("hyperv-attachment.dll", EmbeddedCategory::Standalone, None, b"intel"),
            hva_amd: mk("hyperv-attachment.amd.dll", EmbeddedCategory::Standalone, None, b"amd"),
            usermode_exe: mk("hyper-v-rs.exe", EmbeddedCategory::Standalone, None, b"um"),
            jonas_dxe_efi: mk("jonas_dxe_rust.efi", EmbeddedCategory::Firmware, None, b"dxe"),
            fpt_exe: mk("FPTW64.exe", EmbeddedCategory::VendorTool, None, b"fpt"),
            fpt_support_dlls: &[],
            load_bcd_ps1: Some(mk(
                "load-hyper-v-rs-bcd.ps1",
                EmbeddedCategory::Script,
                None,
                b"# load",
            )),
            unload_bcd_ps1: Some(mk(
                "unload-hyper-v-rs-bcd.ps1",
                EmbeddedCategory::Script,
                None,
                b"# unload",
            )),
        }
    }

    #[test]
    fn usage_includes_embedded_subcommands_when_present() {
        let emb = fixture_embedded();
        let ctx = CliContext {
            program_name: "palepale-v",
            embedded: Some(&emb),
        };
        let usage = format_usage(&ctx);
        assert!(usage.starts_with("palepale-v clean-BCD loader CLI\n"));
        assert!(!usage.contains("hyper-v-rs clean-BCD"));
        assert!(usage.contains("--port-root <PATH>          Explicit path to the palepale-v workspace root"));
        assert!(!usage.contains("hyper-v-rs workspace root"));
        assert!(usage.contains("self-check"));
        assert!(usage.contains("print-script"));
        assert!(usage.contains("(no arguments)"));
        assert!(usage.contains("--standalone-child-opt-in"));
    }

    #[test]
    fn cli_self_check_and_unknown_flag_behavior() {
        let emb = fixture_embedded();
        let ctx = CliContext {
            program_name: "palepale-v",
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
    fn cli_plan_setup_all_dry_run_and_usage() {
        let emb = fixture_embedded();
        let ctx = CliContext {
            program_name: "palepale-v",
            embedded: Some(&emb),
        };
        let usage = format_usage(&ctx);
        assert!(usage.contains("plan-setup-all"));
        run_cli(&["plan-setup-all".to_string(), "--json".to_string()], &ctx)
            .expect("plan-setup-all --json dry-run succeeds");
        run_cli(
            &[
                "plan-setup-all".to_string(),
                "--standalone-child-opt-in".to_string(),
                "--json".to_string(),
            ],
            &ctx,
        )
        .expect("plan-setup-all --standalone-child-opt-in --json succeeds");
    }
}
