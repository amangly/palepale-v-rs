//! Build-time embedded companion binaries and runtime SHA-256 self-check.

#![allow(dead_code)]

include!(concat!(env!("OUT_DIR"), "/embedded_artifacts.rs"));

#[cfg(test)]
mod tests {
    use super::*;
    use loader_core::{
        ChildImageMode, ExecMode, HVA_REL_PATH, IB_HVA_REL_PATH, JONAS_CHILD_REL_PATH,
        LOADER_REL_PATH, SetupAllConfig, detect_child_image_mode, install_clean_embedded,
        plan_setup_all, sha256, sha256_hex,
    };
    use std::fs;
    use std::path::Path;

    fn read_pe32plus_subsystem(bytes: &[u8]) -> u16 {
        assert!(bytes.len() >= 0x40 && &bytes[..2] == b"MZ");
        let lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
        assert_eq!(&bytes[lfanew..lfanew + 4], b"PE\0\0");
        let machine = u16::from_le_bytes([bytes[lfanew + 4], bytes[lfanew + 5]]);
        let opt_magic = u16::from_le_bytes([bytes[lfanew + 24], bytes[lfanew + 25]]);
        assert_eq!(machine, 0x8664);
        assert_eq!(opt_magic, 0x020B);
        u16::from_le_bytes([bytes[lfanew + 24 + 68], bytes[lfanew + 24 + 69]])
    }

    #[test]
    fn embedded_artifacts_pass_runtime_length_and_sha256_self_check() {
        let reports = verify_embedded_artifacts().expect("all embedded artifacts must verify");
        assert!(
            reports.len() >= 7,
            "must embed both child variants + HVA DLLs + usermode + DXE driver + FPTW64"
        );
        for r in &reports {
            assert!(r.ok, "embedded artifact {} failed verification", r.name);
            assert_eq!(r.size, r.expected_size);
            assert_eq!(r.sha256, r.expected_sha256);
        }

        // Direct per-const verification for both child image variants and their explicit mode tags.
        assert_eq!(UEFI_BOOT_IB_PAYLOAD.len(), UEFI_BOOT_IB_PAYLOAD_LEN);
        assert_eq!(sha256(UEFI_BOOT_IB_PAYLOAD), UEFI_BOOT_IB_PAYLOAD_SHA256);
        assert_eq!(
            sha256_hex(&UEFI_BOOT_IB_PAYLOAD_SHA256),
            UEFI_BOOT_IB_PAYLOAD_SHA256_HEX
        );
        assert_eq!(&UEFI_BOOT_IB_PAYLOAD[..2], b"MZ");
        assert_eq!(
            EMBEDDED_ARTIFACTS.uefi_boot_ib_payload.child_mode,
            Some(ChildImageMode::IbPayload)
        );
        assert_eq!(
            detect_child_image_mode(UEFI_BOOT_IB_PAYLOAD),
            Some(ChildImageMode::IbPayload)
        );

        assert_eq!(UEFI_BOOT_STANDALONE.len(), UEFI_BOOT_STANDALONE_LEN);
        assert_eq!(sha256(UEFI_BOOT_STANDALONE), UEFI_BOOT_STANDALONE_SHA256);
        assert_eq!(
            sha256_hex(&UEFI_BOOT_STANDALONE_SHA256),
            UEFI_BOOT_STANDALONE_SHA256_HEX
        );
        assert_eq!(&UEFI_BOOT_STANDALONE[..2], b"MZ");
        assert_eq!(
            EMBEDDED_ARTIFACTS.uefi_boot_standalone.child_mode,
            Some(ChildImageMode::Standalone)
        );
        assert_eq!(
            detect_child_image_mode(UEFI_BOOT_STANDALONE),
            Some(ChildImageMode::Standalone)
        );
        assert_ne!(
            UEFI_BOOT_IB_PAYLOAD_SHA256, UEFI_BOOT_STANDALONE_SHA256,
            "ib-payload and standalone child binaries must be distinct"
        );

        assert_eq!(HYPERV_ATTACHMENT_INTEL.len(), HYPERV_ATTACHMENT_INTEL_LEN);
        assert_eq!(
            sha256(HYPERV_ATTACHMENT_INTEL),
            HYPERV_ATTACHMENT_INTEL_SHA256
        );
        assert_eq!(
            sha256_hex(&HYPERV_ATTACHMENT_INTEL_SHA256),
            HYPERV_ATTACHMENT_INTEL_SHA256_HEX
        );
        assert_eq!(&HYPERV_ATTACHMENT_INTEL[..2], b"MZ");

        assert_eq!(HYPERV_ATTACHMENT_AMD.len(), HYPERV_ATTACHMENT_AMD_LEN);
        assert_eq!(sha256(HYPERV_ATTACHMENT_AMD), HYPERV_ATTACHMENT_AMD_SHA256);
        assert_eq!(
            sha256_hex(&HYPERV_ATTACHMENT_AMD_SHA256),
            HYPERV_ATTACHMENT_AMD_SHA256_HEX
        );
        assert_eq!(&HYPERV_ATTACHMENT_AMD[..2], b"MZ");

        assert_eq!(PALEPALE_V_RS_EXE.len(), PALEPALE_V_RS_EXE_LEN);
        assert_eq!(EMBEDDED_ARTIFACTS.usermode_exe.name, "palepale-v-rs.exe");
        assert_eq!(
            EMBEDDED_ARTIFACTS.usermode_exe.expected_len,
            PALEPALE_V_RS_EXE_LEN
        );
        assert_eq!(
            EMBEDDED_ARTIFACTS.usermode_exe.expected_sha256,
            PALEPALE_V_RS_EXE_SHA256
        );
        assert_eq!(sha256(PALEPALE_V_RS_EXE), PALEPALE_V_RS_EXE_SHA256);
        assert_eq!(
            sha256_hex(&PALEPALE_V_RS_EXE_SHA256),
            PALEPALE_V_RS_EXE_SHA256_HEX
        );
        assert_eq!(&PALEPALE_V_RS_EXE[..2], b"MZ");
    }

    #[test]
    fn embedded_jonas_dxe_driver_passes_length_sha256_and_pe_self_check() {
        assert_eq!(JONAS_DXE_EFI.len(), JONAS_DXE_EFI_LEN);
        assert_eq!(EMBEDDED_ARTIFACTS.jonas_dxe_efi.name, "jonas_dxe_rust.efi");
        assert_eq!(EMBEDDED_ARTIFACTS.jonas_dxe_efi.expected_len, JONAS_DXE_EFI_LEN);
        assert_eq!(
            EMBEDDED_ARTIFACTS.jonas_dxe_efi.expected_sha256,
            JONAS_DXE_EFI_SHA256
        );
        assert_eq!(sha256(JONAS_DXE_EFI), JONAS_DXE_EFI_SHA256);
        assert_eq!(
            sha256_hex(&JONAS_DXE_EFI_SHA256),
            JONAS_DXE_EFI_SHA256_HEX
        );
        EMBEDDED_ARTIFACTS
            .jonas_dxe_efi
            .verify()
            .expect("embedded jonas_dxe_rust.efi must verify");
        assert_eq!(
            read_pe32plus_subsystem(JONAS_DXE_EFI),
            11,
            "jonas_dxe_rust.efi must be EFI_BOOT_SERVICE_DRIVER (subsystem 11)"
        );
    }

    #[test]
    fn embedded_fpt_tool_and_dlls_pass_self_check_and_temp_extraction() {
        assert_eq!(FPTW64_EXE.len(), FPTW64_EXE_LEN);
        assert_eq!(EMBEDDED_ARTIFACTS.fpt_exe.name, "FPTW64.exe");
        assert_eq!(EMBEDDED_ARTIFACTS.fpt_exe.expected_len, FPTW64_EXE_LEN);
        assert_eq!(EMBEDDED_ARTIFACTS.fpt_exe.expected_sha256, FPTW64_EXE_SHA256);
        assert_eq!(sha256(FPTW64_EXE), FPTW64_EXE_SHA256);
        assert_eq!(sha256_hex(&FPTW64_EXE_SHA256), FPTW64_EXE_SHA256_HEX);
        EMBEDDED_ARTIFACTS
            .fpt_exe
            .verify()
            .expect("embedded FPTW64.exe must verify");
        let subsys = read_pe32plus_subsystem(FPTW64_EXE);
        assert_eq!(subsys, 3, "FPTW64.exe must be Windows CUI PE32+");

        for dll in EMBEDDED_ARTIFACTS.fpt_support_dlls {
            dll.verify().expect("embedded FPT support DLL must verify");
            assert_eq!(&dll.bytes[..2], b"MZ");
        }

        // Verify runtime extraction to a temporary directory and cleanup on Drop.
        let extracted_dir;
        {
            let guard = EMBEDDED_ARTIFACTS
                .extract_fpt_tool_temp(None)
                .expect("extract embedded FPTW64.exe to temp dir");
            extracted_dir = guard.dir().to_path_buf();
            assert!(guard.exe_path().is_file());
            let disk_bytes = fs::read(guard.exe_path()).expect("read extracted FPTW64.exe");
            assert_eq!(disk_bytes.len(), FPTW64_EXE_LEN);
            assert_eq!(sha256(&disk_bytes), FPTW64_EXE_SHA256);
            assert_eq!(
                guard.companion_paths().len(),
                EMBEDDED_ARTIFACTS.fpt_support_dlls.len()
            );
        }
        assert!(
            !extracted_dir.exists(),
            "temporary vendor tool directory must be removed on Drop"
        );
    }

    #[test]
    fn embedded_directory_contents_match_embedded_table_exactly() {
        let embedded_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("embedded");
        let mut disk_files: Vec<String> = fs::read_dir(&embedded_dir)
            .expect("read embedded dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_file())
            .map(|e| e.file_name().to_string_lossy().to_ascii_lowercase())
            .collect();
        disk_files.sort();

        let mut table_files: Vec<String> = EMBEDDED_ARTIFACTS
            .all_files()
            .into_iter()
            .map(|f| f.name.to_ascii_lowercase())
            .collect();
        table_files.sort();

        assert_eq!(
            disk_files, table_files,
            "loader-gui/embedded/ must match EMBEDDED_ARTIFACTS 1-to-1 with zero stray files"
        );
        assert!(
            disk_files.iter().any(|f| f == "uefi-boot-ib-payload.efi"),
            "ib-payload child artifact must be present in loader-gui/embedded/"
        );
        assert!(
            disk_files.iter().any(|f| f == "uefi-boot-standalone.efi"),
            "opt-in standalone child artifact must be present in loader-gui/embedded/"
        );
        assert!(
            disk_files.iter().any(|f| f == "palepale-v-rs.exe"),
            "renamed usermode helper must be present in loader-gui/embedded/"
        );
        for legacy in [
            "hyper-v-rs.exe",
            "ib-install.exe",
            "ib-loader.efi",
            "ib-tcg-dump.exe",
        ] {
            assert!(
                !disk_files.iter().any(|f| f == legacy),
                "legacy binary '{legacy}' must not exist in loader-gui/embedded/"
            );
        }
    }

    #[test]
    fn embedded_setup_all_pipeline_defaults_to_ib_payload_and_ib_hva_dll() {
        for feature in ["intel", "amd"] {
            let cfg = SetupAllConfig::self_contained(feature);
            let chosen = cfg.selected_embedded_child(&EMBEDDED_ARTIFACTS);
            assert_eq!(chosen.name, "uefi-boot-ib-payload.efi");
            assert_eq!(chosen.child_mode, Some(ChildImageMode::IbPayload));

            let plan = plan_setup_all(&cfg, Some(&EMBEDDED_ARTIFACTS))
                .expect("Setup All dry-run plan must succeed with real embedded artifacts");
            assert_eq!(plan.child_mode, ChildImageMode::IbPayload);
            assert_eq!(plan.child_source, "embedded:uefi-boot-ib-payload.efi");
            assert_eq!(plan.esp_child_rel_path, JONAS_CHILD_REL_PATH);
            assert_eq!(plan.esp_attachment_rel_path, IB_HVA_REL_PATH);
            assert_eq!(
                Path::new(&plan.esp_attachment_rel_path)
                    .file_name()
                    .and_then(|s| s.to_str()),
                Some("ib-hva.dll")
            );
            assert!(
                plan.commands
                    .iter()
                    .any(|c| c.contains("embedded:uefi-boot-ib-payload.efi") && c.contains(r"\EFI\BOOT\jonas.efi"))
            );
            assert!(
                plan.commands.iter().any(|c| c.contains(r"\ib-hva.dll"))
            );
            assert!(
                plan.commands
                    .iter()
                    .all(|c| !c.contains("uefi-boot-standalone.efi")),
                "default Setup All must never stage standalone child image: {:?}",
                plan.commands
            );
        }
    }

    #[test]
    fn embedded_dry_run_install_plan_is_valid_for_intel_and_amd() {
        for (feature, expected_hva) in [
            ("intel", "embedded:hyperv-attachment.dll"),
            ("amd", "embedded:hyperv-attachment.amd.dll"),
        ] {
            let plan = install_clean_embedded(&EMBEDDED_ARTIFACTS, feature, ExecMode::DryRun)
                .expect("dry-run install from embedded artifacts");
            assert!(plan.bcd_guid.is_none());
            assert_eq!(plan.commands.len(), 8);
            assert!(plan.loader_dest.ends_with(LOADER_REL_PATH));
            assert!(plan.hva_dest.ends_with(HVA_REL_PATH));
            assert!(plan
                .commands
                .iter()
                .all(|c| !c.to_ascii_lowercase().contains("bootmgfw")));
            assert!(plan
                .commands
                .iter()
                .any(|c| c.contains("embedded:uefi-boot-standalone.efi")));
            assert!(plan.commands.iter().any(|c| c.contains(expected_hva)));
        }
    }

    #[test]
    fn embedded_bcd_scripts_use_palepale_v_boot_description() {
        let load = EMBEDDED_ARTIFACTS
            .load_bcd_ps1
            .as_ref()
            .expect("embedded load-hyper-v-rs-bcd.ps1 must be present");
        let unload = EMBEDDED_ARTIFACTS
            .unload_bcd_ps1
            .as_ref()
            .expect("embedded unload-hyper-v-rs-bcd.ps1 must be present");

        assert_eq!(load.name, "load-hyper-v-rs-bcd.ps1");
        assert_eq!(unload.name, "unload-hyper-v-rs-bcd.ps1");
        load.verify().expect("embedded load BCD script must verify");
        unload
            .verify()
            .expect("embedded unload BCD script must verify");

        let load_text = std::str::from_utf8(load.bytes).expect("load script UTF-8");
        let unload_text = std::str::from_utf8(unload.bytes).expect("unload script UTF-8");

        for (label, text) in [
            ("load-hyper-v-rs-bcd.ps1", load_text),
            ("unload-hyper-v-rs-bcd.ps1", unload_text),
        ] {
            assert!(
                text.contains(r#"$BcdDescription = "palepale-v (clean)""#),
                "{label} must set $BcdDescription to palepale-v (clean)"
            );
            assert!(
                !text.contains("hyper-v-rs (clean)"),
                "{label} must not retain old boot description 'hyper-v-rs (clean)'"
            );
            assert!(
                text.contains(r"\EFI\hyper-reV\uefi-boot-standalone.efi"),
                "{label} must keep the existing EFI loader path unchanged"
            );
            assert!(
                text.contains(r"\EFI\hyper-reV"),
                "{label} must keep the existing EFI directory path unchanged"
            );
            assert!(
                !text.contains("for the hyper-v-rs standalone UEFI boot chain"),
                "{label} .SYNOPSIS must not retain old product name"
            );
        }
        assert!(
            load_text.contains("Clean-BCD installer for the palepale-v standalone UEFI boot chain."),
            "load-hyper-v-rs-bcd.ps1 .SYNOPSIS must use palepale-v"
        );
        assert!(
            load_text.contains("Also set `{fwbootmgr} bootsequence {guid}` so the next boot uses palepale-v"),
            "load-hyper-v-rs-bcd.ps1 .PARAMETER BootOnce must use palepale-v"
        );
        assert!(
            !load_text.contains("uses hyper-v-rs"),
            "load-hyper-v-rs-bcd.ps1 .PARAMETER BootOnce must not retain old product name"
        );
        assert!(
            unload_text.contains("Clean-BCD uninstaller for the palepale-v standalone UEFI boot chain."),
            "unload-hyper-v-rs-bcd.ps1 .SYNOPSIS must use palepale-v"
        );
        assert!(
            !unload_text.to_ascii_lowercase().contains("hyper-v-rs"),
            "unload-hyper-v-rs-bcd.ps1 must not retain old product name"
        );
    }

    fn extract_ps_bcd_description<'a>(script_name: &str, text: &'a str) -> &'a str {
        let line = text
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with("$BcdDescription"))
            .unwrap_or_else(|| panic!("{script_name} missing $BcdDescription assignment"));
        let rhs = line
            .split_once('=')
            .map(|(_, v)| v.trim())
            .unwrap_or_else(|| panic!("{script_name} malformed $BcdDescription line: {line}"));
        rhs.strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or_else(|| {
                panic!("{script_name} $BcdDescription value not double-quoted: {rhs}")
            })
    }

    #[test]
    fn clean_bcd_description_matches_rust_const_and_embedded_scripts() {
        let load = EMBEDDED_ARTIFACTS
            .load_bcd_ps1
            .as_ref()
            .expect("embedded load-hyper-v-rs-bcd.ps1 must be present");
        let unload = EMBEDDED_ARTIFACTS
            .unload_bcd_ps1
            .as_ref()
            .expect("embedded unload-hyper-v-rs-bcd.ps1 must be present");

        let load_text = std::str::from_utf8(load.bytes).expect("load script UTF-8");
        let unload_text = std::str::from_utf8(unload.bytes).expect("unload script UTF-8");

        let load_desc = extract_ps_bcd_description(load.name, load_text);
        let unload_desc = extract_ps_bcd_description(unload.name, unload_text);

        assert_eq!(loader_core::BCD_DESCRIPTION, "palepale-v (clean)");
        assert_eq!(
            loader_core::BCD_DESCRIPTION, load_desc,
            "loader_core::BCD_DESCRIPTION must match $BcdDescription in {}",
            load.name
        );
        assert_eq!(
            loader_core::BCD_DESCRIPTION, unload_desc,
            "loader_core::BCD_DESCRIPTION must match $BcdDescription in {}",
            unload.name
        );
    }
}
