//! Build-time embedded companion binaries and runtime SHA-256 self-check.

#![allow(dead_code)]

include!(concat!(env!("OUT_DIR"), "/embedded_artifacts.rs"));

#[cfg(test)]
mod tests {
    use super::*;
    use loader_core::{ExecMode, HVA_REL_PATH, LOADER_REL_PATH, install_clean_embedded, sha256, sha256_hex};

    #[test]
    fn embedded_artifacts_pass_runtime_length_and_sha256_self_check() {
        let reports = verify_embedded_artifacts().expect("all embedded artifacts must verify");
        assert!(
            reports.len() >= 4,
            "must embed at least the 4 standalone companion binaries"
        );
        for r in &reports {
            assert!(r.ok, "embedded artifact {} failed verification", r.name);
            assert_eq!(r.size, r.expected_size);
            assert_eq!(r.sha256, r.expected_sha256);
        }

        // Direct per-const verification for the four standalone companions.
        assert_eq!(UEFI_BOOT_STANDALONE.len(), UEFI_BOOT_STANDALONE_LEN);
        assert_eq!(sha256(UEFI_BOOT_STANDALONE), UEFI_BOOT_STANDALONE_SHA256);
        assert_eq!(sha256_hex(&UEFI_BOOT_STANDALONE_SHA256), UEFI_BOOT_STANDALONE_SHA256_HEX);
        assert_eq!(&UEFI_BOOT_STANDALONE[..2], b"MZ");

        assert_eq!(HYPERV_ATTACHMENT_INTEL.len(), HYPERV_ATTACHMENT_INTEL_LEN);
        assert_eq!(sha256(HYPERV_ATTACHMENT_INTEL), HYPERV_ATTACHMENT_INTEL_SHA256);
        assert_eq!(&HYPERV_ATTACHMENT_INTEL[..2], b"MZ");

        assert_eq!(HYPERV_ATTACHMENT_AMD.len(), HYPERV_ATTACHMENT_AMD_LEN);
        assert_eq!(sha256(HYPERV_ATTACHMENT_AMD), HYPERV_ATTACHMENT_AMD_SHA256);
        assert_eq!(&HYPERV_ATTACHMENT_AMD[..2], b"MZ");

        assert_eq!(HYPER_V_RS_EXE.len(), HYPER_V_RS_EXE_LEN);
        assert_eq!(sha256(HYPER_V_RS_EXE), HYPER_V_RS_EXE_SHA256);
        assert_eq!(&HYPER_V_RS_EXE[..2], b"MZ");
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
}
