use crate::process::command_no_window;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Outputs produced by building the `palepale-v` standalone UEFI loader and HVA attachment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildOutput {
    pub efi_path: PathBuf,
    pub hva_path: PathBuf,
    pub feature: String,
    pub log: String,
}

/// Returns the canonical expected output paths in `port_root` for `feature`
/// (`"intel"` or `"amd"`) without running `cargo`.
pub fn expected_build_output(port_root: &Path, feature: &str) -> BuildOutput {
    let normalized = normalize_feature(feature).unwrap_or("intel");
    BuildOutput {
        efi_path: port_root
            .join("target")
            .join("x86_64-unknown-uefi")
            .join("release")
            .join("uefi-boot.efi"),
        hva_path: port_root
            .join("target")
            .join("hva-release")
            .join("hyperv_attachment.dll"),
        feature: normalized.to_string(),
        log: String::new(),
    }
}

fn normalize_feature(feature: &str) -> Result<&'static str, String> {
    match feature.trim().to_ascii_lowercase().as_str() {
        "intel" => Ok("intel"),
        "amd" => Ok("amd"),
        other => Err(format!(
            "unsupported arch feature '{other}'; expected 'intel' or 'amd'"
        )),
    }
}

/// Builds the standalone UEFI boot loader (`cargo build-uefi --features standalone-boot`)
/// and the `hyperv-attachment` DLL (`cargo build-hva-<feature>`) inside `port_root`.
pub fn build(port_root: &Path, feature: &str) -> Result<BuildOutput, String> {
    let arch = normalize_feature(feature)?;
    if !port_root.join("Cargo.toml").is_file() {
        return Err(format!(
            "port_root '{}' does not contain Cargo.toml",
            port_root.display()
        ));
    }

    let mut log = String::new();

    // 1. Standalone UEFI bootloader
    let uefi_args = ["build-uefi", "--features", "standalone-boot"];
    run_cargo_step(port_root, &uefi_args, &mut log)?;

    // 2. Hyper-V attachment DLL for selected architecture
    let hva_alias = format!("build-hva-{arch}");
    let hva_args = [hva_alias.as_str()];
    run_cargo_step(port_root, &hva_args, &mut log)?;

    let efi_path = port_root
        .join("target")
        .join("x86_64-unknown-uefi")
        .join("release")
        .join("uefi-boot.efi");
    let hva_path = port_root
        .join("target")
        .join("hva-release")
        .join("hyperv_attachment.dll");

    if !efi_path.is_file() {
        return Err(format!(
            "build completed but expected UEFI binary is missing: {}\n{}",
            efi_path.display(),
            log
        ));
    }
    if !hva_path.is_file() {
        return Err(format!(
            "build completed but expected HVA binary is missing: {}\n{}",
            hva_path.display(),
            log
        ));
    }

    Ok(BuildOutput {
        efi_path,
        hva_path,
        feature: arch.to_string(),
        log,
    })
}

fn run_cargo_step(port_root: &Path, args: &[&str], log: &mut String) -> Result<(), String> {
    let cmd_desc = format!("cargo {}", args.join(" "));
    log.push_str(&format!("=== {cmd_desc} ===\n"));

    let out = command_no_window("cargo")
        .args(args)
        .current_dir(port_root)
        .output()
        .map_err(|e| format!("failed to spawn '{cmd_desc}': {e}"))?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stdout.is_empty() {
        log.push_str(&stdout);
        if !stdout.ends_with('\n') {
            log.push('\n');
        }
    }
    if !stderr.is_empty() {
        log.push_str(&stderr);
        if !stderr.ends_with('\n') {
            log.push('\n');
        }
    }

    if !out.status.success() {
        return Err(format!(
            "command '{cmd_desc}' failed with status {}\n{log}",
            out.status
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_paths_match_cargo_aliases() {
        let root = Path::new(r"C:\repo\hyper-v-rs");
        let out = expected_build_output(root, "intel");
        assert_eq!(out.feature, "intel");
        assert!(out
            .efi_path
            .ends_with(Path::new("target/x86_64-unknown-uefi/release/uefi-boot.efi")));
        assert!(out
            .hva_path
            .ends_with(Path::new("target/hva-release/hyperv_attachment.dll")));
    }

    #[test]
    fn rejects_unknown_feature() {
        let err = build(Path::new("."), "arm64").expect_err("must reject unknown feature");
        assert!(err.contains("unsupported arch feature"));
    }
}
