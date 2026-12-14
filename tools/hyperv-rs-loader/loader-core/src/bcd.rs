use crate::build::BuildOutput;
use crate::detect::detect_token_info;
use crate::embedded::{EmbeddedArtifacts, sha256, sha256_hex};
use crate::process::command_no_window;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

/// Artifact source for [`install_clean`]: either on-disk build/sibling files
/// or verified byte slices embedded inside the executable.
#[derive(Debug, Clone, Copy)]
pub enum InstallSource<'a> {
    /// Read `uefi-boot` and `hyperv-attachment` from on-disk paths.
    Files(&'a BuildOutput),
    /// Stage verified embedded bytes directly without external sibling files.
    Embedded {
        feature: &'a str,
        efi_name: &'a str,
        efi_bytes: &'a [u8],
        efi_sha256: [u8; 32],
        hva_name: &'a str,
        hva_bytes: &'a [u8],
        hva_sha256: [u8; 32],
    },
}

impl<'a> From<&'a BuildOutput> for InstallSource<'a> {
    fn from(b: &'a BuildOutput) -> Self {
        Self::Files(b)
    }
}

impl<'a> InstallSource<'a> {
    fn efi_display(&self) -> String {
        match self {
            Self::Files(b) => b.efi_path.display().to_string(),
            Self::Embedded { efi_name, .. } => format!("embedded:{efi_name}"),
        }
    }

    fn hva_display(&self) -> String {
        match self {
            Self::Files(b) => b.hva_path.display().to_string(),
            Self::Embedded { hva_name, .. } => format!("embedded:{hva_name}"),
        }
    }

    fn verify_embedded(&self) -> Result<(), String> {
        if let Self::Embedded {
            efi_name,
            efi_bytes,
            efi_sha256,
            hva_name,
            hva_bytes,
            hva_sha256,
            ..
        } = self
        {
            if efi_bytes.is_empty() {
                return Err(format!("embedded UEFI image '{efi_name}' is empty"));
            }
            let actual_efi = sha256(efi_bytes);
            if actual_efi != *efi_sha256 {
                return Err(format!(
                    "embedded UEFI image '{efi_name}' SHA-256 mismatch: actual {} != expected {}",
                    sha256_hex(&actual_efi),
                    sha256_hex(efi_sha256)
                ));
            }
            if hva_bytes.is_empty() {
                return Err(format!("embedded HVA image '{hva_name}' is empty"));
            }
            let actual_hva = sha256(hva_bytes);
            if actual_hva != *hva_sha256 {
                return Err(format!(
                    "embedded HVA image '{hva_name}' SHA-256 mismatch: actual {} != expected {}",
                    sha256_hex(&actual_hva),
                    sha256_hex(hva_sha256)
                ));
            }
        }
        Ok(())
    }
}

/// Fallback BCD display name used only when no existing entry points to [`LOADER_REL_PATH`].
pub const BCD_DESCRIPTION: &str = "palepale-v (clean)";

/// ESP-relative path for the standalone `uefi-boot` image.
pub const LOADER_REL_PATH: &str = r"\EFI\hyper-reV\uefi-boot-standalone.efi";

/// ESP-relative path read by `uefi-boot` when compiled with `--features standalone-boot`.
pub const HVA_REL_PATH: &str = r"\EFI\hyper-reV\hyperv-attachment.dll";

/// Summary of an existing BCD entry detected via read-only `bcdedit /enum all`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExistingEntry {
    pub guid: String,
    pub description: String,
    pub path: String,
}

/// Execution mode for ESP / BCD operations.
///
/// Defaults to [`ExecMode::DryRun`] so callers never mutate boot state accidentally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ExecMode {
    /// Compute and return the exact commands without executing any ESP/BCD mutation.
    #[default]
    DryRun,
    /// Execute the commands against the live host (requires administrator elevation).
    Execute,
}

/// Clean-BCD installation plan and command sequence.
///
/// Microsoft's `\EFI\Microsoft\Boot\bootmgfw.efi` is NEVER touched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallPlan {
    pub esp_letter: String,
    pub loader_dest: String,
    pub hva_dest: String,
    pub bcd_guid: Option<String>,
    pub commands: Vec<String>,
}

/// Picks an unused Windows drive letter (preferring `Z:` down to `D:`) using a
/// read-only logical-drive query.
pub fn pick_unused_drive_letter() -> String {
    let mask = logical_drives_mask();
    for letter in (b'D'..=b'Z').rev() {
        let bit = 1u32 << (letter - b'A');
        if (mask & bit) == 0 {
            return format!("{}:", letter as char);
        }
    }
    "Z:".to_string()
}

#[cfg(windows)]
fn logical_drives_mask() -> u32 {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLogicalDrives() -> u32;
    }
    // SAFETY: Read-only Win32 query returning a 26-bit mask of active drive letters.
    unsafe { GetLogicalDrives() }
}

#[cfg(not(windows))]
fn logical_drives_mask() -> u32 {
    0
}

fn build_install_commands(
    esp_letter: &str,
    efi_label: &str,
    hva_label: &str,
    loader_dest: &str,
    hva_dest: &str,
    guid_placeholder: &str,
) -> Vec<String> {
    vec![
        format!("mountvol {esp_letter} /S"),
        format!(r"mkdir {esp_letter}\EFI\hyper-reV"),
        format!(r#"copy /Y "{efi_label}" "{loader_dest}""#),
        format!(r#"copy /Y "{hva_label}" "{hva_dest}""#),
        format!(r#"bcdedit /copy {{bootmgr}} /d "{BCD_DESCRIPTION}""#),
        format!(r"bcdedit /set {guid_placeholder} path {LOADER_REL_PATH}"),
        "bcdedit /set hypervisorlaunchtype auto".to_string(),
        format!("mountvol {esp_letter} /D"),
    ]
}

/// Computes (and when `mode == ExecMode::Execute`, performs) the clean-BCD
/// installation for the standalone `palepale-v` chain from either on-disk files
/// (`&BuildOutput`) or verified embedded bytes (`InstallSource::Embedded`).
///
/// In [`ExecMode::DryRun`], no `mountvol`, `bcdedit`, or filesystem writes occur.
/// Microsoft's `\EFI\Microsoft\Boot\bootmgfw.efi` stays untouched in all modes.
pub fn install_clean<'a>(
    source: impl Into<InstallSource<'a>>,
    mode: ExecMode,
) -> Result<InstallPlan, String> {
    let source = source.into();
    source.verify_embedded()?;

    let esp_letter = pick_unused_drive_letter();
    let loader_dest = format!(r"{esp_letter}{LOADER_REL_PATH}");
    let hva_dest = format!(r"{esp_letter}{HVA_REL_PATH}");
    let efi_label = source.efi_display();
    let hva_label = source.hva_display();

    if mode == ExecMode::DryRun {
        let commands = build_install_commands(
            &esp_letter,
            &efi_label,
            &hva_label,
            &loader_dest,
            &hva_dest,
            "{guid}",
        );
        return Ok(InstallPlan {
            esp_letter,
            loader_dest,
            hva_dest,
            bcd_guid: None,
            commands,
        });
    }

    // ExecMode::Execute
    require_elevated("install_clean")?;
    if let InstallSource::Files(b) = source {
        if !b.efi_path.is_file() {
            return Err(format!("missing UEFI image: {}", b.efi_path.display()));
        }
        if !b.hva_path.is_file() {
            return Err(format!("missing HVA image: {}", b.hva_path.display()));
        }
    }

    let mut executed = Vec::new();
    {
        let _esp_guard = EspMountGuard::mount(&esp_letter)?;
        executed.push(format!("mountvol {esp_letter} /S"));

        let dest_dir = PathBuf::from(format!(r"{esp_letter}\EFI\hyper-reV"));
        fs::create_dir_all(&dest_dir)
            .map_err(|e| format!("failed to create {}: {e}", dest_dir.display()))?;
        executed.push(format!(r"mkdir {esp_letter}\EFI\hyper-reV"));

        match source {
            InstallSource::Files(b) => {
                fs::copy(&b.efi_path, &loader_dest).map_err(|e| {
                    format!(
                        "failed to copy {} -> {loader_dest}: {e}",
                        b.efi_path.display()
                    )
                })?;
                executed.push(format!(r#"copy /Y "{efi_label}" "{loader_dest}""#));

                fs::copy(&b.hva_path, &hva_dest).map_err(|e| {
                    format!(
                        "failed to copy {} -> {hva_dest}: {e}",
                        b.hva_path.display()
                    )
                })?;
                executed.push(format!(r#"copy /Y "{hva_label}" "{hva_dest}""#));
            }
            InstallSource::Embedded {
                efi_bytes,
                hva_bytes,
                ..
            } => {
                fs::write(&loader_dest, efi_bytes).map_err(|e| {
                    format!("failed to stage {efi_label} -> {loader_dest}: {e}")
                })?;
                executed.push(format!(r#"copy /Y "{efi_label}" "{loader_dest}""#));

                fs::write(&hva_dest, hva_bytes).map_err(|e| {
                    format!("failed to stage {hva_label} -> {hva_dest}: {e}")
                })?;
                executed.push(format!(r#"copy /Y "{hva_label}" "{hva_dest}""#));
            }
        }
    }
    executed.push(format!("mountvol {esp_letter} /D"));

    // Primary: reuse an existing BCD entry whose `path` already matches LOADER_REL_PATH
    // (no `/copy` needed). Secondary: reuse a fallback BCD_DESCRIPTION entry.
    // Fallback: create a new entry by copying {bootmgr} with BCD_DESCRIPTION.
    let enum_out = run_cmd("bcdedit", &["/enum", "all"])?;
    let by_path = find_bcd_guids_by_path(&enum_out, LOADER_REL_PATH);
    let guid = if let Some(found) = by_path.into_iter().next() {
        found
    } else if let Some(found) = find_bcd_guids_by_description(&enum_out, BCD_DESCRIPTION)
        .into_iter()
        .next()
    {
        found
    } else {
        let copy_out = run_cmd("bcdedit", &["/copy", "{bootmgr}", "/d", BCD_DESCRIPTION])?;
        executed.push(format!(r#"bcdedit /copy {{bootmgr}} /d "{BCD_DESCRIPTION}""#));
        parse_bcd_guid_from_copy_output(&copy_out).ok_or_else(|| {
            format!("failed to parse GUID from bcdedit /copy output: {copy_out}")
        })?
    };

    run_cmd("bcdedit", &["/set", &guid, "path", LOADER_REL_PATH])?;
    executed.push(format!(r"bcdedit /set {guid} path {LOADER_REL_PATH}"));

    run_cmd("bcdedit", &["/set", "hypervisorlaunchtype", "auto"])?;
    executed.push("bcdedit /set hypervisorlaunchtype auto".to_string());

    Ok(InstallPlan {
        esp_letter,
        loader_dest,
        hva_dest,
        bcd_guid: Some(guid),
        commands: executed,
    })
}

/// Convenience wrapper for [`install_clean`] using verified embedded companion
/// artifacts for `feature` (`"intel"` or `"amd"`).
pub fn install_clean_embedded(
    artifacts: &EmbeddedArtifacts,
    feature: &str,
    mode: ExecMode,
) -> Result<InstallPlan, String> {
    let source = artifacts.install_source(feature)?;
    install_clean(source, mode)
}

/// Computes the one-shot firmware bootsequence command for `p`.
pub fn plan_boot_once(p: &InstallPlan) -> Vec<String> {
    let guid = p.bcd_guid.as_deref().unwrap_or("{guid}");
    vec![format!("bcdedit /set {{fwbootmgr}} bootsequence {guid}")]
}

/// Schedules a one-time boot into the clean `palepale-v` firmware entry (auto-reverts
/// to the default Windows Boot Manager on subsequent boots).
///
/// In [`ExecMode::DryRun`], returns the exact command list without running `bcdedit`.
pub fn boot_once(p: &InstallPlan, mode: ExecMode) -> Result<Vec<String>, String> {
    let commands = plan_boot_once(p);
    if mode == ExecMode::DryRun {
        return Ok(commands);
    }

    require_elevated("boot_once")?;
    let guid = p.bcd_guid.as_deref().ok_or_else(|| {
        "InstallPlan.bcd_guid is None; run install_clean(Execute) first to capture the GUID"
            .to_string()
    })?;
    if !is_valid_bcd_guid(guid) {
        return Err(format!("invalid BCD GUID format: '{guid}'"));
    }

    run_cmd("bcdedit", &["/set", "{fwbootmgr}", "bootsequence", guid])?;
    Ok(commands)
}

/// Computes the clean uninstall command list without executing any commands.
pub fn plan_uninstall(esp_letter: Option<&str>, bcd_guid: Option<&str>) -> Vec<String> {
    let esp = esp_letter
        .map(ToOwned::to_owned)
        .unwrap_or_else(pick_unused_drive_letter);
    let guid = bcd_guid.unwrap_or("{guid}");
    vec![
        format!("bcdedit /delete {guid}"),
        format!("mountvol {esp} /S"),
        format!(r"rmdir /S /Q {esp}\EFI\hyper-reV"),
        format!("mountvol {esp} /D"),
    ]
}

/// Removes the `"palepale-v (clean)"` BCD entry and `<ESP>\EFI\hyper-reV` directory,
/// leaving Microsoft's `\EFI\Microsoft\Boot\bootmgfw.efi` untouched.
///
/// In [`ExecMode::DryRun`], returns the exact command list without touching BCD or ESP.
pub fn uninstall_clean(mode: ExecMode) -> Result<Vec<String>, String> {
    let esp_letter = pick_unused_drive_letter();
    if mode == ExecMode::DryRun {
        return Ok(plan_uninstall(Some(&esp_letter), None));
    }

    require_elevated("uninstall_clean")?;
    let mut executed = Vec::new();

    let guids = query_existing_bcd_guids()?;
    for guid in guids {
        run_cmd("bcdedit", &["/delete", &guid])?;
        executed.push(format!("bcdedit /delete {guid}"));
    }

    {
        let _esp_guard = EspMountGuard::mount(&esp_letter)?;
        executed.push(format!("mountvol {esp_letter} /S"));

        let target_dir = PathBuf::from(format!(r"{esp_letter}\EFI\hyper-reV"));
        if target_dir.exists() {
            fs::remove_dir_all(&target_dir)
                .map_err(|e| format!("failed to remove {}: {e}", target_dir.display()))?;
            executed.push(format!(r"rmdir /S /Q {esp_letter}\EFI\hyper-reV"));
        }
    }
    executed.push(format!("mountvol {esp_letter} /D"));

    Ok(executed)
}

/// Parses the `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` GUID emitted by `bcdedit /copy`.
pub fn parse_bcd_guid_from_copy_output(output: &str) -> Option<String> {
    let mut search = output;
    while let Some(start) = search.find('{') {
        let rest = &search[start..];
        if let Some(end) = rest.find('}') {
            let candidate = &rest[..=end];
            if is_valid_bcd_guid(candidate) {
                return Some(candidate.to_string());
            }
            search = &rest[end + 1..];
        } else {
            break;
        }
    }
    None
}

/// Parses `bcdedit /enum all` (or `/enum firmware`) output and returns every
/// GUID identifier whose `description` equals `target_description`.
///
/// Works on both English and localized `bcdedit` output by tracking each entry's
/// `{guid}` and matching the exact trailing description value.
pub fn find_bcd_guids_by_description(enum_output: &str, target_description: &str) -> Vec<String> {
    let mut results = Vec::new();
    let mut current_id: Option<String> = None;
    let mut matched_desc = false;

    let flush = |id: &mut Option<String>, matched: &mut bool, out: &mut Vec<String>| {
        if let Some(g) = id.take()
            && *matched
            && is_valid_bcd_guid(&g)
            && !out.contains(&g)
        {
            out.push(g);
        }
        *matched = false;
    };

    for raw_line in enum_output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.chars().all(|c| c == '-') {
            flush(&mut current_id, &mut matched_desc, &mut results);
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let key = parts.next().unwrap_or("").trim();
        let val = parts.next().unwrap_or("").trim();
        if key.eq_ignore_ascii_case("identifier")
            || (current_id.is_none() && is_valid_bcd_guid(val))
        {
            flush(&mut current_id, &mut matched_desc, &mut results);
            current_id = Some(val.to_string());
        } else if val == target_description {
            matched_desc = true;
        }
    }
    flush(&mut current_id, &mut matched_desc, &mut results);
    results
}

/// Parses `bcdedit /enum all` (or `/enum firmware`) output and returns every
/// GUID identifier whose `path` matches `target_path` (trimmed, case-insensitively).
pub fn find_bcd_guids_by_path(enum_output: &str, target_path: &str) -> Vec<String> {
    parse_existing_entries_by_path(enum_output, target_path)
        .into_iter()
        .map(|entry| entry.guid)
        .collect()
}

/// Parses `bcdedit /enum all` output and returns an [`ExistingEntry`] for every
/// valid-GUID entry whose `path` matches `target_path` (trimmed, case-insensitively).
fn parse_existing_entries_by_path(enum_output: &str, target_path: &str) -> Vec<ExistingEntry> {
    let target_trimmed = target_path.trim();
    if target_trimmed.is_empty() {
        return Vec::new();
    }

    let mut results: Vec<ExistingEntry> = Vec::new();
    let mut current_id: Option<String> = None;
    let mut current_path: Option<String> = None;
    let mut current_desc: Option<String> = None;

    let flush = |id: &mut Option<String>,
                 path: &mut Option<String>,
                 desc: &mut Option<String>,
                 out: &mut Vec<ExistingEntry>| {
        let taken_id = id.take();
        let taken_path = path.take();
        let taken_desc = desc.take().unwrap_or_default();
        if let (Some(g), Some(p)) = (taken_id, taken_path)
            && is_valid_bcd_guid(&g)
            && p.trim().eq_ignore_ascii_case(target_trimmed)
            && !out.iter().any(|e| e.guid.eq_ignore_ascii_case(&g))
        {
            out.push(ExistingEntry {
                guid: g,
                description: taken_desc,
                path: p.trim().to_string(),
            });
        }
    };

    for raw_line in enum_output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.chars().all(|c| c == '-') {
            flush(
                &mut current_id,
                &mut current_path,
                &mut current_desc,
                &mut results,
            );
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let key = parts.next().unwrap_or("").trim();
        let val = parts.next().unwrap_or("").trim();
        if key.eq_ignore_ascii_case("identifier")
            || (current_id.is_none() && is_valid_bcd_guid(val))
        {
            flush(
                &mut current_id,
                &mut current_path,
                &mut current_desc,
                &mut results,
            );
            current_id = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("path")
            || (current_path.is_none() && val.eq_ignore_ascii_case(target_trimmed))
        {
            current_path = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("description") || key == "描述" {
            current_desc = Some(val.to_string());
        }
    }
    flush(
        &mut current_id,
        &mut current_path,
        &mut current_desc,
        &mut results,
    );
    results
}

/// Read-only query that runs `bcdedit /enum all` and returns every BCD entry
/// whose `path` matches [`LOADER_REL_PATH`].
pub fn detect_existing_entries() -> Result<Vec<ExistingEntry>, String> {
    let out = run_cmd("bcdedit", &["/enum", "all"])?;
    Ok(parse_existing_entries_by_path(&out, LOADER_REL_PATH))
}

fn is_valid_bcd_guid(s: &str) -> bool {
    let bytes = s.as_bytes();
    // {8-4-4-4-12} = 38 bytes
    if bytes.len() != 38 || bytes[0] != b'{' || bytes[37] != b'}' {
        return false;
    }
    for (idx, &b) in bytes[1..37].iter().enumerate() {
        match idx {
            8 | 13 | 18 | 23 => {
                if b != b'-' {
                    return false;
                }
            }
            _ => {
                if !b.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

fn require_elevated(op: &str) -> Result<(), String> {
    let (elevated, _) = detect_token_info();
    if !elevated {
        return Err(format!(
            "{op} in Execute mode requires administrator elevation"
        ));
    }
    Ok(())
}

fn query_existing_bcd_guids() -> Result<Vec<String>, String> {
    let out = run_cmd("bcdedit", &["/enum", "all"])?;
    Ok(find_bcd_guids_by_description(&out, BCD_DESCRIPTION))
}

fn run_cmd(program: &str, args: &[&str]) -> Result<String, String> {
    let out = command_no_window(program)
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

struct EspMountGuard {
    letter: String,
}

impl EspMountGuard {
    fn mount(letter: &str) -> Result<Self, String> {
        run_cmd("mountvol", &[letter, "/S"])?;
        Ok(Self {
            letter: letter.to_string(),
        })
    }
}

impl Drop for EspMountGuard {
    fn drop(&mut self) {
        let _ = command_no_window("mountvol")
            .args([self.letter.as_str(), "/D"])
            .output();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::expected_build_output;
    use std::path::Path;

    #[test]
    fn parse_guid_from_bcdedit_copy_output() {
        let en = "The entry was successfully copied to {12345678-9abc-def0-1234-56789abcdef0}.";
        assert_eq!(
            parse_bcd_guid_from_copy_output(en).as_deref(),
            Some("{12345678-9abc-def0-1234-56789abcdef0}")
        );

        let zh = "已将该项成功复制到 {aabbccdd-1122-3344-5566-77889900aabb}。";
        assert_eq!(
            parse_bcd_guid_from_copy_output(zh).as_deref(),
            Some("{aabbccdd-1122-3344-5566-77889900aabb}")
        );

        assert_eq!(parse_bcd_guid_from_copy_output("no guid here {bootmgr}"), None);
    }

    #[test]
    fn find_guid_in_bcdedit_enum_output() {
        let sample = r#"
Firmware Application (101fffff)
-------------------------------
identifier              {bootmgr}
device                  partition=\Device\HarddiskVolume1
path                    \EFI\Microsoft\Boot\bootmgfw.efi
description             Windows Boot Manager

Firmware Application (101fffff)
-------------------------------
identifier              {11111111-2222-3333-4444-555555555555}
device                  partition=\Device\HarddiskVolume1
path                    \EFI\hyper-reV\uefi-boot-standalone.efi
description             palepale-v (clean)
"#;
        assert_eq!(BCD_DESCRIPTION, "palepale-v (clean)");
        let found = find_bcd_guids_by_description(sample, BCD_DESCRIPTION);
        assert_eq!(found, vec!["{11111111-2222-3333-4444-555555555555}"]);
    }

    #[test]
    fn find_guid_by_path_in_bcdedit_enum_output() {
        let sample = r#"
Firmware Application (101fffff)
-------------------------------
identifier              {bootmgr}
device                  partition=\Device\HarddiskVolume1
path                    \EFI\Microsoft\Boot\bootmgfw.efi
description             Windows Boot Manager

Windows Boot Manager
--------------------
identifier              {f2963976-ca6f-11f1-9e95-d4d0ec430e64}
device                  partition=\Device\HarddiskVolume1
path                    \EFI\hyper-reV\loader.efi
description             palepale-v (clean)

Firmware Application (101fffff)
-------------------------------
identifier              {dcb58622-e287-11f1-8ee4-806e6f6e6963}
device                  partition=\Device\HarddiskVolume1
path                    \EFI\hyper-reV\uefi-boot-standalone.efi
description             hyper-reV

Firmware Application (101fffff)
-------------------------------
identifier              {f2963972-ca6f-11f1-9e95-d4d0ec430e64}
device                  partition=\Device\HarddiskVolume1
path                      \efi\hyper-reV\UEFI-BOOT-STANDALONE.EFI
description             hyper-reV standalone EFI (one-time)
"#;
        let guids = find_bcd_guids_by_path(sample, LOADER_REL_PATH);
        assert_eq!(
            guids,
            vec![
                "{dcb58622-e287-11f1-8ee4-806e6f6e6963}",
                "{f2963972-ca6f-11f1-9e95-d4d0ec430e64}",
            ]
        );

        let entries = parse_existing_entries_by_path(sample, LOADER_REL_PATH);
        assert_eq!(
            entries,
            vec![
                ExistingEntry {
                    guid: "{dcb58622-e287-11f1-8ee4-806e6f6e6963}".to_string(),
                    description: "hyper-reV".to_string(),
                    path: r"\EFI\hyper-reV\uefi-boot-standalone.efi".to_string(),
                },
                ExistingEntry {
                    guid: "{f2963972-ca6f-11f1-9e95-d4d0ec430e64}".to_string(),
                    description: "hyper-reV standalone EFI (one-time)".to_string(),
                    path: r"\efi\hyper-reV\UEFI-BOOT-STANDALONE.EFI".to_string(),
                },
            ]
        );
    }

    #[test]
    fn dry_run_install_never_touches_bootmgfw() {
        let b = expected_build_output(Path::new(r"C:\repo\hyper-v-rs"), "intel");
        let plan = install_clean(&b, ExecMode::DryRun).expect("dry-run install");
        assert!(plan.bcd_guid.is_none());
        assert!(plan.loader_dest.ends_with(LOADER_REL_PATH));
        assert!(plan.hva_dest.ends_with(HVA_REL_PATH));
        assert!(plan
            .commands
            .iter()
            .all(|c| !c.to_ascii_lowercase().contains("bootmgfw")));
        assert!(
            plan.commands
                .iter()
                .any(|c| c == r#"bcdedit /copy {bootmgr} /d "palepale-v (clean)""#)
        );
        assert!(plan
            .commands
            .iter()
            .any(|c| c.contains(r"path \EFI\hyper-reV\uefi-boot-standalone.efi")));
        assert!(plan
            .commands
            .iter()
            .any(|c| c.contains("hypervisorlaunchtype auto")));

        let once = boot_once(&plan, ExecMode::DryRun).expect("dry-run boot_once");
        assert_eq!(
            once,
            vec!["bcdedit /set {fwbootmgr} bootsequence {guid}".to_string()]
        );

        let uninst = uninstall_clean(ExecMode::DryRun).expect("dry-run uninstall");
        assert!(uninst.iter().any(|c| c.contains("bcdedit /delete")));
        assert!(uninst.iter().any(|c| c.contains(r"\EFI\hyper-reV")));
        assert!(uninst.iter().any(|c| c.contains("/D")));
    }

    #[test]
    fn dry_run_install_from_embedded_matches_clean_bcd_contract() {
        use crate::embedded::{ChildImageMode, EmbeddedCategory, EmbeddedFile};

        let mk = |name: &'static str,
                  category: EmbeddedCategory,
                  child_mode: Option<ChildImageMode>,
                  bytes: &'static [u8]| EmbeddedFile {
            name,
            category,
            child_mode,
            bytes,
            expected_len: bytes.len(),
            expected_sha256: sha256(bytes),
        };
        let artifacts = EmbeddedArtifacts {
            uefi_boot_ib_payload: mk(
                "uefi-boot-ib-payload.efi",
                EmbeddedCategory::ChildImage,
                Some(ChildImageMode::IbPayload),
                b"MZ_IB_PAYLOAD_BYTES",
            ),
            uefi_boot_standalone: mk(
                "uefi-boot-standalone.efi",
                EmbeddedCategory::ChildImage,
                Some(ChildImageMode::Standalone),
                b"MZ_EFI_BYTES",
            ),
            hva_intel: mk("hyperv-attachment.dll", EmbeddedCategory::Standalone, None, b"MZ_INTEL_BYTES"),
            hva_amd: mk("hyperv-attachment.amd.dll", EmbeddedCategory::Standalone, None, b"MZ_AMD_BYTES"),
            usermode_exe: mk("hyper-v-rs.exe", EmbeddedCategory::Standalone, None, b"MZ_UM_BYTES"),
            jonas_dxe_efi: mk("jonas_dxe_rust.efi", EmbeddedCategory::Firmware, None, b"MZ_DXE_BYTES"),
            fpt_exe: mk("FPTW64.exe", EmbeddedCategory::VendorTool, None, b"MZ_FPT_BYTES"),
            fpt_support_dlls: &[],
            load_bcd_ps1: None,
            unload_bcd_ps1: None,
        };

        let intel_plan =
            install_clean_embedded(&artifacts, "intel", ExecMode::DryRun).expect("intel embedded plan");
        assert!(intel_plan.bcd_guid.is_none());
        assert_eq!(intel_plan.commands.len(), 8);
        assert!(intel_plan.loader_dest.ends_with(LOADER_REL_PATH));
        assert!(intel_plan.hva_dest.ends_with(HVA_REL_PATH));
        assert!(intel_plan
            .commands
            .iter()
            .all(|c| !c.to_ascii_lowercase().contains("bootmgfw")));
        assert!(intel_plan
            .commands
            .iter()
            .any(|c| c.contains("embedded:uefi-boot-standalone.efi")));
        assert!(intel_plan
            .commands
            .iter()
            .any(|c| c.contains("embedded:hyperv-attachment.dll")));
        assert!(intel_plan
            .commands
            .iter()
            .any(|c| c.contains(r"path \EFI\hyper-reV\uefi-boot-standalone.efi")));
        assert!(intel_plan
            .commands
            .iter()
            .any(|c| c.contains("hypervisorlaunchtype auto")));

        let amd_src = artifacts.install_source("amd").expect("amd source");
        let amd_plan = install_clean(amd_src, ExecMode::DryRun).expect("amd embedded plan");
        assert_eq!(amd_plan.commands.len(), 8);
        assert!(amd_plan
            .commands
            .iter()
            .any(|c| c.contains("embedded:hyperv-attachment.amd.dll")));
    }

    #[test]
    fn dry_run_install_from_embedded_rejects_corrupted_hash() {
        let mut bad_hash = sha256(b"MZ_EFI_BYTES");
        bad_hash[31] ^= 0x80;
        let src = InstallSource::Embedded {
            feature: "intel",
            efi_name: "uefi-boot-standalone.efi",
            efi_bytes: b"MZ_EFI_BYTES",
            efi_sha256: bad_hash,
            hva_name: "hyperv-attachment.dll",
            hva_bytes: b"MZ_INTEL_BYTES",
            hva_sha256: sha256(b"MZ_INTEL_BYTES"),
        };
        let err = install_clean(src, ExecMode::DryRun).expect_err("corrupted hash must fail");
        assert!(err.contains("SHA-256 mismatch"));
    }
}
