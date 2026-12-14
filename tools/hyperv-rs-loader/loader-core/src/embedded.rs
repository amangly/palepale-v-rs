//! Embedded companion artifact descriptors, pure-Rust FIPS 180-4 SHA-256
//! verification, and verified temp-file staging for self-contained packaging.

use crate::bcd::InstallSource;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Explicit boot-chain mode tag for embedded UEFI child (`uefi-boot`) variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ChildImageMode {
    /// Hook-mode `ib-payload` (`uefi-boot-ib-payload.efi`) — default for `Setup All`:
    /// staged to `\EFI\BOOT\jonas.efi`, loads `\ib-hva.dll`, and hooks
    /// `BootServices->StartImage` so the firmware boot manager loads Windows Boot
    /// Manager at application TPL.
    #[default]
    IbPayload,
    /// Standalone-boot mode (`uefi-boot-standalone.efi`) — deliberate opt-in only
    /// (for clean-BCD `\EFI\hyper-reV\uefi-boot-standalone.efi` +
    /// `\EFI\hyper-reV\hyperv-attachment.dll`; must never be written to
    /// `\EFI\BOOT\jonas.efi`).
    Standalone,
}

impl ChildImageMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IbPayload => "ib-payload",
            Self::Standalone => "standalone",
        }
    }

    /// Expected ESP-relative HVA attachment path paired with this child mode.
    pub const fn expected_hva_rel_path(self) -> &'static str {
        match self {
            Self::IbPayload => crate::setup_all::IB_HVA_REL_PATH,
            Self::Standalone => crate::setup_all::STANDALONE_HVA_REL_PATH,
        }
    }
}

/// Logical grouping of an embedded companion file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EmbeddedCategory {
    ChildImage,
    Standalone,
    Firmware,
    VendorTool,
    Script,
}

impl EmbeddedCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChildImage => "child-image",
            Self::Standalone => "standalone",
            Self::Firmware => "firmware",
            Self::VendorTool => "vendor-tool",
            Self::Script => "script",
        }
    }
}

/// A single companion file embedded in the executable with its expected size
/// and SHA-256 digest captured at build time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedFile {
    pub name: &'static str,
    pub category: EmbeddedCategory,
    /// Explicit boot-chain mode tag for UEFI child images (`Some(IbPayload)` or
    /// `Some(Standalone)`), or `None` for non-child companion artifacts.
    pub child_mode: Option<ChildImageMode>,
    pub bytes: &'static [u8],
    pub expected_len: usize,
    pub expected_sha256: [u8; 32],
}

impl EmbeddedFile {
    /// Computes the live SHA-256 digest of `self.bytes`.
    pub fn actual_sha256(&self) -> [u8; 32] {
        sha256(self.bytes)
    }

    /// Formats `self.expected_sha256` as lowercase 64-character hex.
    pub fn expected_sha256_hex(&self) -> String {
        sha256_hex(&self.expected_sha256)
    }

    /// Verifies that `self.bytes` is non-empty, matches `expected_len`, and
    /// hashes to `expected_sha256`.
    pub fn verify(&self) -> Result<(), String> {
        if self.bytes.is_empty() {
            return Err(format!("embedded artifact '{}' is empty", self.name));
        }
        if self.bytes.len() != self.expected_len {
            return Err(format!(
                "embedded artifact '{}' length mismatch: actual {} B != expected {} B",
                self.name,
                self.bytes.len(),
                self.expected_len
            ));
        }
        let actual = sha256(self.bytes);
        if actual != self.expected_sha256 {
            return Err(format!(
                "embedded artifact '{}' SHA-256 mismatch: actual {} != expected {}",
                self.name,
                sha256_hex(&actual),
                sha256_hex(&self.expected_sha256)
            ));
        }
        Ok(())
    }

    /// Produces a structured integrity report for this embedded file.
    pub fn report(&self) -> EmbeddedFileReport {
        let actual = sha256(self.bytes);
        let ok = !self.bytes.is_empty()
            && self.bytes.len() == self.expected_len
            && actual == self.expected_sha256;
        EmbeddedFileReport {
            name: self.name.to_string(),
            category: self.category.as_str().to_string(),
            child_mode: self.child_mode.map(|m| m.as_str().to_string()),
            size: self.bytes.len(),
            expected_size: self.expected_len,
            sha256: sha256_hex(&actual),
            expected_sha256: sha256_hex(&self.expected_sha256),
            ok,
        }
    }
}

/// Serializable runtime verification result for one embedded companion file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedFileReport {
    pub name: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_mode: Option<String>,
    pub size: usize,
    pub expected_size: usize,
    pub sha256: String,
    pub expected_sha256: String,
    pub ok: bool,
}

/// Collection of companion binaries and scripts embedded into the self-contained
/// `palepale-v` (`loader-gui.exe`) executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedArtifacts {
    /// Default DXE-chain hook-mode child image (`uefi-boot-ib-payload.efi`,
    /// tagged [`ChildImageMode::IbPayload`]).
    pub uefi_boot_ib_payload: EmbeddedFile,
    /// Opt-in standalone-boot child image (`uefi-boot-standalone.efi`,
    /// tagged [`ChildImageMode::Standalone`]).
    pub uefi_boot_standalone: EmbeddedFile,
    pub hva_intel: EmbeddedFile,
    pub hva_amd: EmbeddedFile,
    pub usermode_exe: EmbeddedFile,
    pub jonas_dxe_efi: EmbeddedFile,
    pub fpt_exe: EmbeddedFile,
    pub fpt_support_dlls: &'static [EmbeddedFile],
    pub load_bcd_ps1: Option<EmbeddedFile>,
    pub unload_bcd_ps1: Option<EmbeddedFile>,
}

impl EmbeddedArtifacts {
    /// Returns both embedded UEFI child variants in deterministic order
    /// (default `ib-payload` first, deliberate opt-in `standalone` second).
    pub const fn child_files(&self) -> [&EmbeddedFile; 2] {
        [&self.uefi_boot_ib_payload, &self.uefi_boot_standalone]
    }

    /// Selects the embedded UEFI child variant matching `mode`.
    pub const fn child_for_mode(&self, mode: ChildImageMode) -> &EmbeddedFile {
        match mode {
            ChildImageMode::IbPayload => &self.uefi_boot_ib_payload,
            ChildImageMode::Standalone => &self.uefi_boot_standalone,
        }
    }

    /// Returns the default UEFI child image for `Setup All` (`ChildImageMode::IbPayload`).
    pub const fn default_setup_child(&self) -> &EmbeddedFile {
        self.child_for_mode(ChildImageMode::IbPayload)
    }

    /// Returns the four clean-BCD standalone companion binaries.
    pub const fn standalone_files(&self) -> [&EmbeddedFile; 4] {
        [
            &self.uefi_boot_standalone,
            &self.hva_intel,
            &self.hva_amd,
            &self.usermode_exe,
        ]
    }

    /// Returns the embedded DXE firmware driver image (`jonas_dxe_rust.efi`).
    pub const fn firmware_files(&self) -> [&EmbeddedFile; 1] {
        [&self.jonas_dxe_efi]
    }

    /// Returns the embedded vendor region-write tool (`FPTW64.exe`) and any
    /// companion DLLs required beside it.
    pub fn vendor_tool_files(&self) -> Vec<&EmbeddedFile> {
        let mut out = Vec::with_capacity(1 + self.fpt_support_dlls.len());
        out.push(&self.fpt_exe);
        out.extend(self.fpt_support_dlls.iter());
        out
    }

    /// Returns any embedded PowerShell helper scripts.
    pub fn script_files(&self) -> Vec<&EmbeddedFile> {
        let mut out = Vec::new();
        if let Some(f) = &self.load_bcd_ps1 {
            out.push(f);
        }
        if let Some(f) = &self.unload_bcd_ps1 {
            out.push(f);
        }
        out
    }

    /// Returns every embedded companion file in deterministic order (1-to-1 with `embedded/`).
    pub fn all_files(&self) -> Vec<&EmbeddedFile> {
        let mut out = Vec::with_capacity(9 + self.fpt_support_dlls.len());
        out.extend(self.child_files());
        out.push(&self.hva_intel);
        out.push(&self.hva_amd);
        out.push(&self.usermode_exe);
        out.extend(self.firmware_files());
        out.extend(self.vendor_tool_files());
        out.extend(self.script_files());
        out
    }

    /// Looks up an embedded file by exact filename (case-insensitive on ASCII).
    pub fn find(&self, name: &str) -> Option<&EmbeddedFile> {
        self.all_files()
            .into_iter()
            .find(|f| f.name.eq_ignore_ascii_case(name))
    }

    /// Selects the architecture-matching embedded HVA DLL (`"intel"` or `"amd"`).
    pub fn hva_for_feature(&self, feature: &str) -> Result<&EmbeddedFile, String> {
        match feature.trim().to_ascii_lowercase().as_str() {
            "intel" => Ok(&self.hva_intel),
            "amd" => Ok(&self.hva_amd),
            other => Err(format!(
                "unsupported arch feature '{other}'; expected 'intel' or 'amd'"
            )),
        }
    }

    /// Builds an [`InstallSource::Embedded`] targeting `feature` (`"intel"` or `"amd"`).
    pub fn install_source<'a>(&'a self, feature: &'a str) -> Result<InstallSource<'a>, String> {
        let norm = match feature.trim().to_ascii_lowercase().as_str() {
            "intel" => "intel",
            "amd" => "amd",
            other => {
                return Err(format!(
                    "unsupported arch feature '{other}'; expected 'intel' or 'amd'"
                ));
            }
        };
        let hva = self.hva_for_feature(norm)?;
        Ok(InstallSource::Embedded {
            feature: norm,
            efi_name: self.uefi_boot_standalone.name,
            efi_bytes: self.uefi_boot_standalone.bytes,
            efi_sha256: self.uefi_boot_standalone.expected_sha256,
            hva_name: hva.name,
            hva_bytes: hva.bytes,
            hva_sha256: hva.expected_sha256,
        })
    }

    /// Runs a full runtime length, SHA-256, and child-mode-tag self-check over
    /// every embedded file.
    pub fn verify_all(&self) -> Result<Vec<EmbeddedFileReport>, String> {
        let mut reports = Vec::new();
        let mut failures = Vec::new();
        if self.uefi_boot_ib_payload.child_mode != Some(ChildImageMode::IbPayload) {
            failures.push(format!(
                "{}: expected child_mode=ib-payload, got {:?}",
                self.uefi_boot_ib_payload.name,
                self.uefi_boot_ib_payload.child_mode.map(ChildImageMode::as_str)
            ));
        }
        if self.uefi_boot_standalone.child_mode != Some(ChildImageMode::Standalone) {
            failures.push(format!(
                "{}: expected child_mode=standalone, got {:?}",
                self.uefi_boot_standalone.name,
                self.uefi_boot_standalone.child_mode.map(ChildImageMode::as_str)
            ));
        }
        for file in self.all_files() {
            let report = file.report();
            if !report.ok {
                failures.push(format!(
                    "{}: len {}/{} sha256 {}/{}",
                    report.name,
                    report.size,
                    report.expected_size,
                    report.sha256,
                    report.expected_sha256
                ));
            }
            reports.push(report);
        }
        if !failures.is_empty() {
            return Err(format!(
                "embedded artifact integrity check failed: {}",
                failures.join("; ")
            ));
        }
        Ok(reports)
    }

    /// Verifies `file` and materializes it into a content-addressed directory
    /// under `std::env::temp_dir()`. Reuses an existing file only if its on-disk
    /// length and SHA-256 match `file.expected_sha256`.
    pub fn stage_to_temp(&self, file: &EmbeddedFile) -> Result<PathBuf, String> {
        stage_embedded_file_in_dir(
            file,
            &std::env::temp_dir().join("hyper-v-rs-embedded"),
        )
    }

    /// Materializes the embedded `hyper-v-rs.exe` to a verified temp path so
    /// `--check` and interactive REPL sessions work without a sibling binary.
    pub fn stage_usermode_exe(&self) -> Result<PathBuf, String> {
        self.stage_to_temp(&self.usermode_exe)
    }

    /// Extracts the embedded vendor region-write tool (`FPTW64.exe`) and all
    /// companion DLLs in `self.fpt_support_dlls` into a fresh temporary
    /// directory, verifying every file's length and SHA-256 both in memory and
    /// after writing to disk. The returned [`ExtractedToolDir`] removes the
    /// temporary directory automatically when dropped.
    pub fn extract_fpt_tool_temp(
        &self,
        parent_dir: Option<&std::path::Path>,
    ) -> Result<ExtractedToolDir, String> {
        extract_tool_bundle_temp(&self.fpt_exe, self.fpt_support_dlls, parent_dir)
    }
}

/// RAII temporary directory holding a runtime-extracted embedded executable
/// together with any companion DLLs required in the same directory.
#[derive(Debug)]
pub struct ExtractedToolDir {
    dir: PathBuf,
    exe_path: PathBuf,
    companion_paths: Vec<PathBuf>,
}

impl ExtractedToolDir {
    /// Directory containing the extracted executable and any companion DLLs.
    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    /// Full path to the extracted executable (`FPTW64.exe`).
    pub fn exe_path(&self) -> &std::path::Path {
        &self.exe_path
    }

    /// Full paths to any extracted companion DLLs placed beside the executable.
    pub fn companion_paths(&self) -> &[PathBuf] {
        &self.companion_paths
    }
}

impl Drop for ExtractedToolDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Verifies `exe` and every file in `companions`, writes them into a fresh
/// per-invocation temporary directory, verifies the on-disk readback SHA-256
/// of every file, and returns an [`ExtractedToolDir`] RAII guard.
pub fn extract_tool_bundle_temp(
    exe: &EmbeddedFile,
    companions: &[EmbeddedFile],
    parent_dir: Option<&std::path::Path>,
) -> Result<ExtractedToolDir, String> {
    exe.verify()?;
    for dll in companions {
        dll.verify()?;
    }

    let root = parent_dir
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(std::env::temp_dir);
    let seq = TEMP_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let hex = exe.expected_sha256_hex();
    let dir = root.join(format!(
        "hvrs_vendor_tool_{}_{}_{seq}",
        &hex[..12],
        std::process::id()
    ));
    fs::create_dir_all(&dir)
        .map_err(|e| format!("failed to create vendor tool temp dir {}: {e}", dir.display()))?;

    let write_verified = |file: &EmbeddedFile| -> Result<PathBuf, String> {
        let dest = dir.join(file.name);
        fs::write(&dest, file.bytes)
            .map_err(|e| format!("failed to extract {} -> {}: {e}", file.name, dest.display()))?;
        let readback = fs::read(&dest)
            .map_err(|e| format!("failed to verify extracted {}: {e}", dest.display()))?;
        if readback.len() != file.expected_len || sha256(&readback) != file.expected_sha256 {
            return Err(format!(
                "extracted file '{}' failed on-disk SHA-256 verification at {}",
                file.name,
                dest.display()
            ));
        }
        Ok(dest)
    };

    let exe_path = match write_verified(exe) {
        Ok(p) => p,
        Err(err) => {
            let _ = fs::remove_dir_all(&dir);
            return Err(err);
        }
    };

    let mut companion_paths = Vec::with_capacity(companions.len());
    for dll in companions {
        match write_verified(dll) {
            Ok(p) => companion_paths.push(p),
            Err(err) => {
                let _ = fs::remove_dir_all(&dir);
                return Err(err);
            }
        }
    }

    Ok(ExtractedToolDir {
        dir,
        exe_path,
        companion_paths,
    })
}

/// Materializes `file` inside `base_dir/<sha256_prefix_16>/<file.name>` after
/// verifying its embedded digest, reusing any existing copy whose on-disk
/// bytes verify identically.
pub fn stage_embedded_file_in_dir(
    file: &EmbeddedFile,
    base_dir: &std::path::Path,
) -> Result<PathBuf, String> {
    file.verify()?;

    let hex = file.expected_sha256_hex();
    let dir = base_dir.join(&hex[..16]);
    fs::create_dir_all(&dir)
        .map_err(|e| format!("failed to create temp staging dir {}: {e}", dir.display()))?;

    let dest = dir.join(file.name);
    if let Ok(existing) = fs::read(&dest)
        && existing.len() == file.expected_len
        && sha256(&existing) == file.expected_sha256
    {
        return Ok(dest);
    }

    let seq = TEMP_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!("{}.tmp.{}.{seq}", file.name, std::process::id()));
    fs::write(&tmp, file.bytes)
        .map_err(|e| format!("failed to write staged file {}: {e}", tmp.display()))?;

    match fs::rename(&tmp, &dest) {
        Ok(()) => Ok(dest),
        Err(rename_err) => {
            // Another process/thread may have raced and placed the identical
            // content-addressed binary at `dest`, or `dest` already exists on Windows.
            let _ = fs::remove_file(&tmp);
            if let Ok(existing) = fs::read(&dest)
                && existing.len() == file.expected_len
                && sha256(&existing) == file.expected_sha256
            {
                return Ok(dest);
            }
            // Overwrite fallback when `dest` had stale bytes.
            fs::write(&dest, file.bytes).map_err(|write_err| {
                format!(
                    "failed to place staged file {} (rename: {rename_err}; write: {write_err})",
                    dest.display()
                )
            })?;
            Ok(dest)
        }
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress = |st: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *st;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        st[0] = st[0].wrapping_add(a);
        st[1] = st[1].wrapping_add(b);
        st[2] = st[2].wrapping_add(c);
        st[3] = st[3].wrapping_add(d);
        st[4] = st[4].wrapping_add(e);
        st[5] = st[5].wrapping_add(f);
        st[6] = st[6].wrapping_add(g);
        st[7] = st[7].wrapping_add(h);
    };

    let mut chunks = data.chunks_exact(64);
    for chunk in chunks.by_ref() {
        let block: &[u8; 64] = chunk.try_into().expect("64-byte chunk");
        compress(&mut state, block);
    }

    let rem = chunks.remainder();
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let total_pad_len = if rem.len() < 56 { 64 } else { 128 };
    pad[total_pad_len - 8..total_pad_len].copy_from_slice(&bit_len.to_be_bytes());

    let first: &[u8; 64] = pad[..64].try_into().expect("first padded block");
    compress(&mut state, first);
    if total_pad_len == 128 {
        let second: &[u8; 64] = pad[64..128].try_into().expect("second padded block");
        compress(&mut state, second);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Formats a 32-byte SHA-256 digest as lowercase 64-character hexadecimal.
pub fn sha256_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in digest {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256_hex(&sha256(&million_a)),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    fn make_file(
        name: &'static str,
        category: EmbeddedCategory,
        child_mode: Option<ChildImageMode>,
        bytes: &'static [u8],
    ) -> EmbeddedFile {
        EmbeddedFile {
            name,
            category,
            child_mode,
            bytes,
            expected_len: bytes.len(),
            expected_sha256: sha256(bytes),
        }
    }

    fn sample_artifacts() -> EmbeddedArtifacts {
        EmbeddedArtifacts {
            uefi_boot_ib_payload: make_file(
                "uefi-boot-ib-payload.efi",
                EmbeddedCategory::ChildImage,
                Some(ChildImageMode::IbPayload),
                b"MZ_UEFI_IB_PAYLOAD_TEST",
            ),
            uefi_boot_standalone: make_file(
                "uefi-boot-standalone.efi",
                EmbeddedCategory::ChildImage,
                Some(ChildImageMode::Standalone),
                b"MZ_UEFI_STANDALONE_TEST",
            ),
            hva_intel: make_file(
                "hyperv-attachment.dll",
                EmbeddedCategory::Standalone,
                None,
                b"MZ_HVA_INTEL_TEST",
            ),
            hva_amd: make_file(
                "hyperv-attachment.amd.dll",
                EmbeddedCategory::Standalone,
                None,
                b"MZ_HVA_AMD_TEST",
            ),
            usermode_exe: make_file(
                "hyper-v-rs.exe",
                EmbeddedCategory::Standalone,
                None,
                b"MZ_USERMODE_TEST",
            ),
            jonas_dxe_efi: make_file(
                "jonas_dxe_rust.efi",
                EmbeddedCategory::Firmware,
                None,
                b"MZ_JONAS_DXE_TEST",
            ),
            fpt_exe: make_file(
                "FPTW64.exe",
                EmbeddedCategory::VendorTool,
                None,
                b"MZ_FPTW64_TEST",
            ),
            fpt_support_dlls: &[],
            load_bcd_ps1: Some(make_file(
                "load-hyper-v-rs-bcd.ps1",
                EmbeddedCategory::Script,
                None,
                b"# load script\n",
            )),
            unload_bcd_ps1: Some(make_file(
                "unload-hyper-v-rs-bcd.ps1",
                EmbeddedCategory::Script,
                None,
                b"# unload script\n",
            )),
        }
    }

    #[test]
    fn embedded_verify_accepts_valid_and_rejects_tampered() {
        let artifacts = sample_artifacts();
        let reports = artifacts.verify_all().expect("valid artifacts verify");
        assert_eq!(reports.len(), 9);
        assert!(reports.iter().all(|r| r.ok));
        assert!(reports.iter().any(|r| {
            r.name == "uefi-boot-ib-payload.efi"
                && r.category == "child-image"
                && r.child_mode.as_deref() == Some("ib-payload")
        }));
        assert!(reports.iter().any(|r| {
            r.name == "uefi-boot-standalone.efi"
                && r.category == "child-image"
                && r.child_mode.as_deref() == Some("standalone")
        }));
        assert!(reports.iter().any(|r| r.name == "jonas_dxe_rust.efi" && r.category == "firmware"));
        assert!(reports.iter().any(|r| r.name == "FPTW64.exe" && r.category == "vendor-tool"));

        // Default setup child is ib-payload; standalone is explicit opt-in via ChildImageMode.
        assert_eq!(
            artifacts.default_setup_child().name,
            "uefi-boot-ib-payload.efi"
        );
        assert_eq!(
            artifacts.default_setup_child().child_mode,
            Some(ChildImageMode::IbPayload)
        );
        assert_eq!(
            artifacts.child_for_mode(ChildImageMode::Standalone).name,
            "uefi-boot-standalone.efi"
        );
        assert_eq!(
            artifacts.child_for_mode(ChildImageMode::Standalone).child_mode,
            Some(ChildImageMode::Standalone)
        );

        // Swapped child_mode tag must fail verify_all().
        let mut swapped_mode = artifacts;
        swapped_mode.uefi_boot_ib_payload.child_mode = Some(ChildImageMode::Standalone);
        let err = swapped_mode
            .verify_all()
            .expect_err("mis-tagged child_mode must fail verify_all");
        assert!(err.contains("child_mode=ib-payload"));

        // Corrupt expected_len
        let mut bad_len = artifacts.uefi_boot_standalone;
        bad_len.expected_len += 1;
        let err = bad_len.verify().expect_err("length mismatch must fail");
        assert!(err.contains("length mismatch"));

        // Corrupt expected_sha256 by flipping one bit
        let mut bad_hash = artifacts.hva_intel;
        bad_hash.expected_sha256[0] ^= 0x01;
        let err = bad_hash.verify().expect_err("sha256 mismatch must fail");
        assert!(err.contains("SHA-256 mismatch"));

        // Corrupt DXE driver and vendor tool digests
        let mut bad_dxe = artifacts.jonas_dxe_efi;
        bad_dxe.expected_sha256[31] ^= 0x80;
        assert!(bad_dxe.verify().is_err());

        let mut bad_fpt = artifacts.fpt_exe;
        bad_fpt.expected_len += 4;
        assert!(bad_fpt.verify().is_err());
    }

    #[test]
    fn extract_tool_bundle_temp_stages_exe_and_dlls_and_cleans_up_on_drop() {
        let exe = make_file("FPTW64.exe", EmbeddedCategory::VendorTool, None, b"MZ_FPT_BIN");
        let dll = make_file("helper.dll", EmbeddedCategory::VendorTool, None, b"MZ_DLL_BIN");
        let base = std::env::temp_dir().join(format!(
            "loader_core_tool_bundle_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let dir_path;
        {
            let extracted = extract_tool_bundle_temp(&exe, &[dll], Some(&base))
                .expect("extract vendor tool bundle");
            dir_path = extracted.dir().to_path_buf();
            assert!(dir_path.is_dir());
            assert_eq!(fs::read(extracted.exe_path()).unwrap(), exe.bytes);
            assert_eq!(extracted.companion_paths().len(), 1);
            assert_eq!(extracted.companion_paths()[0].parent(), Some(dir_path.as_path()));
            assert_eq!(fs::read(&extracted.companion_paths()[0]).unwrap(), dll.bytes);
        }
        assert!(
            !dir_path.exists(),
            "ExtractedToolDir must remove temp dir on Drop"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn embedded_hva_feature_selection_and_temp_staging() {
        let artifacts = sample_artifacts();
        assert_eq!(
            artifacts.hva_for_feature("intel").expect("intel").name,
            "hyperv-attachment.dll"
        );
        assert_eq!(
            artifacts.hva_for_feature("AMD").expect("amd").name,
            "hyperv-attachment.amd.dll"
        );
        assert!(artifacts.hva_for_feature("arm64").is_err());

        let base = std::env::temp_dir().join(format!(
            "loader_core_embedded_stage_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let staged1 = stage_embedded_file_in_dir(&artifacts.usermode_exe, &base)
            .expect("first temp stage");
        assert_eq!(
            fs::read(&staged1).expect("read staged"),
            artifacts.usermode_exe.bytes
        );

        // Second call reuses the verified file
        let staged2 = stage_embedded_file_in_dir(&artifacts.usermode_exe, &base)
            .expect("second temp stage");
        assert_eq!(staged1, staged2);

        // Tamper on-disk file and verify re-stage restores exact verified bytes
        fs::write(&staged1, b"corrupted").expect("overwrite with stale bytes");
        let staged3 = stage_embedded_file_in_dir(&artifacts.usermode_exe, &base)
            .expect("re-stage after tamper");
        assert_eq!(
            fs::read(&staged3).expect("read restored"),
            artifacts.usermode_exe.bytes
        );

        let _ = fs::remove_dir_all(&base);
    }
}
