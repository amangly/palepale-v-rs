use crate::process::command_no_window;
use serde::{Deserialize, Serialize};

/// Snapshot of host CPU, virtualization, Secure Boot, privilege, and OS build state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemStatus {
    pub cpu_vendor: String,
    /// `"intel"` or `"amd"`
    pub arch_feature: String,
    pub hypervisor_present: bool,
    pub hyper_v_installed: bool,
    pub secure_boot: Option<bool>,
    pub is_elevated: bool,
    pub integrity_level: String,
    pub windows_build: String,
}

/// Gathers read-only system status using CPUID, Windows token APIs, and
/// read-only CIM/registry queries.
pub fn detect() -> SystemStatus {
    let (cpuid_vendor, cpuid_hv) = detect_cpuid();
    let (is_elevated, integrity_level) = detect_token_info();
    let ps = query_windows_ps();

    let cpu_vendor = if !cpuid_vendor.is_empty() {
        cpuid_vendor
    } else if !ps.cpu_vendor.is_empty() {
        ps.cpu_vendor
    } else {
        "Unknown".to_string()
    };

    let arch_feature = if cpu_vendor.to_ascii_lowercase().contains("amd") {
        "amd".to_string()
    } else {
        "intel".to_string()
    };

    let hypervisor_present = cpuid_hv || ps.hypervisor_present;

    SystemStatus {
        cpu_vendor,
        arch_feature,
        hypervisor_present,
        hyper_v_installed: ps.hyper_v_installed,
        secure_boot: ps.secure_boot,
        is_elevated,
        integrity_level,
        windows_build: if ps.windows_build.is_empty() {
            "unknown".to_string()
        } else {
            ps.windows_build
        },
    }
}

#[cfg(target_arch = "x86_64")]
fn detect_cpuid() -> (String, bool) {
    use core::arch::x86_64::__cpuid;
    let leaf0 = __cpuid(0);
    let mut vendor_bytes = [0u8; 12];
    vendor_bytes[0..4].copy_from_slice(&leaf0.ebx.to_le_bytes());
    vendor_bytes[4..8].copy_from_slice(&leaf0.edx.to_le_bytes());
    vendor_bytes[8..12].copy_from_slice(&leaf0.ecx.to_le_bytes());
    let vendor = String::from_utf8_lossy(&vendor_bytes)
        .trim_end_matches('\0')
        .trim()
        .to_string();

    let hv_present = if leaf0.eax >= 1 {
        let leaf1 = __cpuid(1);
        ((leaf1.ecx >> 31) & 1) != 0
    } else {
        false
    };

    (vendor, hv_present)
}

#[cfg(not(target_arch = "x86_64"))]
fn detect_cpuid() -> (String, bool) {
    (String::new(), false)
}

#[cfg(windows)]
pub(crate) fn detect_token_info() -> (bool, String) {
    let info = crate::elevate::query_token_privilege_info();
    (info.is_elevated, info.integrity_name())
}

#[cfg(not(windows))]
pub(crate) fn detect_token_info() -> (bool, String) {
    (false, "Unknown".to_string())
}

#[cfg(any(windows, test))]
const REG_ERROR_SUCCESS: i32 = 0;
#[cfg(any(windows, test))]
const REG_DWORD_TYPE: u32 = 4;

#[cfg(any(windows, test))]
fn parse_secure_boot_dword(value: u32) -> Option<bool> {
    match value {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

#[cfg(any(windows, test))]
fn parse_secure_boot_reg_value(
    status: i32,
    reg_type: u32,
    data_len: u32,
    value: u32,
) -> Option<bool> {
    if status != REG_ERROR_SUCCESS
        || reg_type != REG_DWORD_TYPE
        || data_len != core::mem::size_of::<u32>() as u32
    {
        return None;
    }
    parse_secure_boot_dword(value)
}

/// Fast, process-free Secure Boot reader.
///
/// On Windows, queries `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State`
/// value `UEFISecureBootEnabled` (`REG_DWORD`: `1` => `Some(true)`,
/// `0` => `Some(false)`) via `RegGetValueW` without spawning PowerShell or
/// requiring elevation. Returns `None` if the key/value is absent, unreadable,
/// or holds an unexpected type/value.
#[cfg(windows)]
pub fn secure_boot_fast() -> Option<bool> {
    use core::ffi::c_void;
    use core::mem::size_of;

    type Hkey = *mut c_void;
    const HKEY_LOCAL_MACHINE: Hkey = 0x8000_0002usize as Hkey;
    const RRF_RT_REG_DWORD: u32 = 0x0000_0010;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegGetValueW(
            hkey: Hkey,
            lp_sub_key: *const u16,
            lp_value: *const u16,
            dw_flags: u32,
            pdw_type: *mut u32,
            pv_data: *mut c_void,
            pcb_data: *mut u32,
        ) -> i32;
    }

    let subkey: Vec<u16> = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State"
        .encode_utf16()
        .chain([0])
        .collect();
    let value_name: Vec<u16> = "UEFISecureBootEnabled"
        .encode_utf16()
        .chain([0])
        .collect();

    let mut reg_type: u32 = 0;
    let mut value: u32 = 0;
    let mut data_len: u32 = size_of::<u32>() as u32;

    // SAFETY: Read-only registry DWORD query with NUL-terminated UTF-16 subkey
    // and value names and a properly sized writable stack `u32` buffer.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value_name.as_ptr(),
            RRF_RT_REG_DWORD,
            &mut reg_type,
            (&mut value as *mut u32).cast::<c_void>(),
            &mut data_len,
        )
    };

    parse_secure_boot_reg_value(status, reg_type, data_len, value)
}

#[cfg(not(windows))]
pub fn secure_boot_fast() -> Option<bool> {
    None
}

#[cfg(test)]
fn integrity_rid_to_name(rid: u32) -> String {
    crate::elevate::IntegrityLevel::from_rid(rid).as_name()
}

#[derive(Default)]
struct PsDetectInfo {
    cpu_vendor: String,
    hypervisor_present: bool,
    hyper_v_installed: bool,
    secure_boot: Option<bool>,
    windows_build: String,
}

fn query_windows_ps() -> PsDetectInfo {
    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Manufacturer
$hvPresent = (Get-CimInstance Win32_ComputerSystem).HypervisorPresent
$hvFeat = Get-CimInstance Win32_OptionalFeature -Filter "Name='Microsoft-Hyper-V-Hypervisor'"
if ($null -ne $hvFeat) {
    $hvInstalled = ($hvFeat.InstallState -eq 1)
} else {
    $hvSvc = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\hvservice'
    $vmms  = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\vmms'
    $hvInstalled = (($null -ne $hvSvc -and $hvSvc.Start -ne 4) -or ($null -ne $vmms -and $vmms.Start -ne 4))
}
$sb = 'none'
try {
    $sbVal = Confirm-SecureBootUEFI
    if ($sbVal -eq $true) { $sb = 'true' } elseif ($sbVal -eq $false) { $sb = 'false' }
} catch {
    $regSb = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State').UEFISecureBootEnabled
    if ($regSb -eq 1) { $sb = 'true' } elseif ($regSb -eq 0) { $sb = 'false' }
}
$os = Get-CimInstance Win32_OperatingSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$ver = if ($os.Version) { $os.Version } else { "10.0.$($cv.CurrentBuildNumber)" }
$ubr = $cv.UBR
$build = if ($null -ne $ubr) { "$ver.$ubr" } else { "$ver" }
Write-Output "CPU=$cpu"
Write-Output "HV_PRESENT=$hvPresent"
Write-Output "HV_INSTALLED=$hvInstalled"
Write-Output "SECURE_BOOT=$sb"
Write-Output "WIN_BUILD=$build"
"#;

    let encoded = encode_utf16le_base64(script);
    let output = command_no_window("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ])
        .output();

    let Ok(out) = output else {
        return PsDetectInfo::default();
    };

    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_ps_detect_output(&stdout)
}

fn encode_utf16le_base64(input: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::with_capacity(input.len() * 2);
    for unit in input.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn parse_ps_detect_output(stdout: &str) -> PsDetectInfo {
    let mut info = PsDetectInfo::default();
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("CPU=") {
            info.cpu_vendor = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("HV_PRESENT=") {
            info.hypervisor_present = v.trim().eq_ignore_ascii_case("true");
        } else if let Some(v) = line.strip_prefix("HV_INSTALLED=") {
            info.hyper_v_installed = v.trim().eq_ignore_ascii_case("true");
        } else if let Some(v) = line.strip_prefix("SECURE_BOOT=") {
            let v = v.trim();
            info.secure_boot = if v.eq_ignore_ascii_case("true") {
                Some(true)
            } else if v.eq_ignore_ascii_case("false") {
                Some(false)
            } else {
                None
            };
        } else if let Some(v) = line.strip_prefix("WIN_BUILD=") {
            info.windows_build = v.trim().to_string();
        }
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ps_output_fields() {
        let sample = "\
CPU=GenuineIntel
HV_PRESENT=True
HV_INSTALLED=True
SECURE_BOOT=true
WIN_BUILD=10.0.26200.9168
";
        let info = parse_ps_detect_output(sample);
        assert_eq!(info.cpu_vendor, "GenuineIntel");
        assert!(info.hypervisor_present);
        assert!(info.hyper_v_installed);
        assert_eq!(info.secure_boot, Some(true));
        assert_eq!(info.windows_build, "10.0.26200.9168");
    }

    #[test]
    fn integrity_rid_mapping() {
        assert_eq!(integrity_rid_to_name(0x1000), "Low");
        assert_eq!(integrity_rid_to_name(0x2000), "Medium");
        assert_eq!(integrity_rid_to_name(0x3000), "High");
        assert_eq!(integrity_rid_to_name(0x4000), "System");
    }

    #[test]
    fn utf16le_base64_matches_powershell_encoding() {
        // "hi" -> [0x68, 0x00, 0x69, 0x00] -> "aABpAA=="
        assert_eq!(encode_utf16le_base64("hi"), "aABpAA==");
    }

    #[test]
    fn secure_boot_fast_dword_and_registry_value_mapping() {
        assert_eq!(parse_secure_boot_dword(1), Some(true));
        assert_eq!(parse_secure_boot_dword(0), Some(false));
        assert_eq!(parse_secure_boot_dword(2), None);
        assert_eq!(parse_secure_boot_dword(u32::MAX), None);

        // Positive controls for full registry query result validation.
        assert_eq!(
            parse_secure_boot_reg_value(REG_ERROR_SUCCESS, REG_DWORD_TYPE, 4, 1),
            Some(true)
        );
        assert_eq!(
            parse_secure_boot_reg_value(REG_ERROR_SUCCESS, REG_DWORD_TYPE, 4, 0),
            Some(false)
        );

        // Non-zero Win32 error status, unexpected type, wrong byte length, or
        // out-of-domain DWORD value must all return None.
        assert_eq!(parse_secure_boot_reg_value(2, REG_DWORD_TYPE, 4, 1), None);
        assert_eq!(parse_secure_boot_reg_value(5, REG_DWORD_TYPE, 4, 0), None);
        assert_eq!(parse_secure_boot_reg_value(REG_ERROR_SUCCESS, 1, 4, 1), None);
        assert_eq!(
            parse_secure_boot_reg_value(REG_ERROR_SUCCESS, REG_DWORD_TYPE, 0, 1),
            None
        );
        assert_eq!(
            parse_secure_boot_reg_value(REG_ERROR_SUCCESS, REG_DWORD_TYPE, 2, 1),
            None
        );
        assert_eq!(
            parse_secure_boot_reg_value(REG_ERROR_SUCCESS, REG_DWORD_TYPE, 4, 2),
            None
        );
    }
}
