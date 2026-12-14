//! Pure-Rust UEFI Firmware Volume (FV) & Firmware File System (FFS) engine.
//!
//! Zero external dependencies — reuses [`crate::embedded::sha256`] and
//! [`crate::setup_all::compare_buffers_exact`] for checksums and byte-exact
//! comparisons.
//!
//! Implements the complete offline FV pipeline in-process (replacing external
//! `fv_scan.py`, `fv_patch.py`, `ffs_pack.py`, and `apply.ps1` invocations):
//! - Scan a full SPI ROM or BIOS region image for valid `_FVH` headers
//! - Locate the target uncompressed DXE Firmware Volume
//! - Extract an exact-length FV slice without modifying the source image
//! - Insert a PE32+ DXE driver FFS file (with `EFI_SECTION_DXE_DEPEX`
//!   `PUSH gEfiSimpleFileSystemProtocolGuid; END` + `EFI_SECTION_PE32`) into
//!   trailing erased free space on an 8-byte boundary
//! - Recompute 8-bit FFS checksums and 16-bit FV header checksum
//! - Validate every FV header, FFS entry checksum, and trailing erased byte
//! - Diff/compare original vs patched FV (enforcing length stability,
//!   pre-existing file offset stability, and changed-byte containment)
//! - Splice back into a copy of the outer image, compare every byte outside
//!   the target FV, and verify both the re-extracted FV and any enclosing FV

use crate::embedded::{sha256, sha256_hex};
use crate::setup_all::compare_buffers_exact;
use serde::{Deserialize, Serialize};

/// ASCII `"_FVH"` signature at offset `+0x28` of `EFI_FIRMWARE_VOLUME_HEADER`.
pub const FV_SIGNATURE: [u8; 4] = *b"_FVH";
pub const FV_SIG_OFFSET: usize = 0x28;
pub const FV_REVISION: u8 = 0x02;
pub const FV_FIXED_HEADER_SIZE: usize = 56;
pub const FV_EXT_HEADER_MIN_SIZE: usize = 20;
pub const EFI_FVB2_ERASE_POLARITY: u32 = 0x0000_0800;

pub const FFS_HEADER_SIZE: usize = 24;
pub const FFS_HEADER2_SIZE: usize = 32;
pub const FFS_MAX_SIZE: usize = 0x00FF_FFFF;
pub const FFS_ATTRIB_LARGE_FILE: u8 = 0x01;
pub const FFS_ATTRIB_CHECKSUM: u8 = 0x40;
pub const FFS_FIXED_FILE_CHECKSUM: u8 = 0xAA;
pub const FFS_DEFAULT_ATTRIBUTES: u8 = 0x00;
/// `HEADER_CONSTRUCTION (0x01) | HEADER_VALID (0x02) | DATA_VALID (0x04)`.
pub const FFS_DEFAULT_STATE: u8 = 0x07;

pub const EFI_FV_FILETYPE_RAW: u8 = 0x01;
pub const EFI_FV_FILETYPE_FREEFORM: u8 = 0x02;
pub const EFI_FV_FILETYPE_SECURITY_CORE: u8 = 0x03;
pub const EFI_FV_FILETYPE_PEI_CORE: u8 = 0x04;
pub const EFI_FV_FILETYPE_DXE_CORE: u8 = 0x05;
pub const EFI_FV_FILETYPE_PEIM: u8 = 0x06;
pub const EFI_FV_FILETYPE_DRIVER: u8 = 0x07;
pub const EFI_FV_FILETYPE_COMBINED_PEIM_DRIVER: u8 = 0x08;
pub const EFI_FV_FILETYPE_APPLICATION: u8 = 0x09;
pub const EFI_FV_FILETYPE_MM: u8 = 0x0A;
pub const EFI_FV_FILETYPE_FIRMWARE_VOLUME_IMAGE: u8 = 0x0B;
pub const EFI_FV_FILETYPE_FFS_PAD: u8 = 0xF0;

pub const EFI_SECTION_PE32: u8 = 0x10;
pub const EFI_SECTION_DXE_DEPEX: u8 = 0x13;
pub const EFI_SECTION_HEADER_SIZE: usize = 4;
pub const EFI_SECTION_MAX_SIZE: usize = 0x00FF_FFFF;
pub const EFI_DEP_PUSH: u8 = 0x02;
pub const EFI_DEP_END: u8 = 0x08;

/// 22 bytes: `Size(3)=22 + Type(1)=0x13 + PUSH(1)=0x02 + GUID(16) + END(1)=0x08`.
pub const SFS_DEPEX_SECTION_SIZE: usize = 22;
/// 4-byte aligned size of [`SFS_DEPEX_SECTION_SIZE`] (`24` bytes).
pub const SFS_DEPEX_ALIGNED_SIZE: usize = 24;

/// `EFI_FIRMWARE_FILE_SYSTEM2_GUID` (`8c8ce578-8a3d-4f1c-9935-896185c32dd3`) in UEFI LE wire order.
pub const EFI_FIRMWARE_FILE_SYSTEM2_GUID: [u8; 16] = [
    0x78, 0xe5, 0x8c, 0x8c, 0x3d, 0x8a, 0x1c, 0x4f, 0x99, 0x35, 0x89, 0x61, 0x85, 0xc3, 0x2d, 0xd3,
];

/// `EFI_FIRMWARE_FILE_SYSTEM3_GUID` (`5473c07a-3dcb-4dca-bd6f-1e9689e7349a`) in UEFI LE wire order.
pub const EFI_FIRMWARE_FILE_SYSTEM3_GUID: [u8; 16] = [
    0x7a, 0xc0, 0x73, 0x54, 0xcb, 0x3d, 0xca, 0x4d, 0xbd, 0x6f, 0x1e, 0x96, 0x89, 0xe7, 0x34, 0x9a,
];

/// `EFI_SYSTEM_NV_DATA_FV_GUID` (`fff12b8d-7696-4c8b-a985-2747075b4f50`) in UEFI LE wire order.
pub const EFI_SYSTEM_NV_DATA_FV_GUID: [u8; 16] = [
    0x8d, 0x2b, 0xf1, 0xff, 0x96, 0x76, 0x8b, 0x4c, 0xa9, 0x85, 0x27, 0x47, 0x07, 0x5b, 0x4f, 0x50,
];

/// `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID` (`964e5b22-6459-11d2-8e39-00a0c969723b`) in UEFI LE wire order.
pub const EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID: [u8; 16] = [
    0x22, 0x5b, 0x4e, 0x96, 0x59, 0x64, 0xd2, 0x11, 0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b,
];

/// Dependency expression mode prepended ahead of `EFI_SECTION_PE32` when
/// inserting a DXE driver into an FV.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DepexMode {
    /// Prepend `EFI_SECTION_DXE_DEPEX` (`PUSH gEfiSimpleFileSystemProtocolGuid; END`)
    /// so DXE Core dispatches after BDS mounts the first SimpleFileSystem volume.
    #[default]
    Sfs,
    /// Omit `EFI_SECTION_DXE_DEPEX` (PE32-only FFS file; diagnostic/control mode).
    None,
}

impl DepexMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sfs => "sfs",
            Self::None => "none",
        }
    }

    pub const fn raw_bytes(self) -> usize {
        match self {
            Self::Sfs => SFS_DEPEX_SECTION_SIZE,
            Self::None => 0,
        }
    }

    pub const fn aligned_bytes(self) -> usize {
        match self {
            Self::Sfs => SFS_DEPEX_ALIGNED_SIZE,
            Self::None => 0,
        }
    }
}

/// Overflow-checked 4-byte upward alignment.
pub const fn align4(value: usize) -> Option<usize> {
    match value.checked_add(3) {
        Some(v) => Some(v & !3),
        None => None,
    }
}

/// Overflow-checked 8-byte upward alignment.
pub const fn align8(value: usize) -> Option<usize> {
    match value.checked_add(7) {
        Some(v) => Some(v & !7),
        None => None,
    }
}

/// Formats a 16-byte UEFI little-endian GUID as canonical lowercase dashed string.
pub fn format_guid(bytes: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Parses a dashed, braced, or 32-hex-digit GUID string into 16-byte UEFI LE wire order.
pub fn parse_guid(text: &str) -> Result<[u8; 16], String> {
    let mut s = text.trim();
    if let Some(inner) = s.strip_prefix('{').and_then(|v| v.strip_suffix('}')) {
        s = inner.trim();
    }
    if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        s = rest;
    }
    let hex_only: String = s.chars().filter(|&c| c != '-').collect();
    if hex_only.len() != 32 || !hex_only.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid GUID syntax '{text}'"));
    }
    let mut raw = [0u8; 16];
    for (i, pair) in hex_only.as_bytes().chunks_exact(2).enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        raw[i] = (hi << 4) | lo;
    }
    // Convert big-endian Data1/Data2/Data3 fields into UEFI mixed-LE layout.
    let d1 = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]).to_le_bytes();
    let d2 = u16::from_be_bytes([raw[4], raw[5]]).to_le_bytes();
    let d3 = u16::from_be_bytes([raw[6], raw[7]]).to_le_bytes();
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1);
    out[4..6].copy_from_slice(&d2);
    out[6..8].copy_from_slice(&d3);
    out[8..16].copy_from_slice(&raw[8..16]);
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex digit 0x{b:02x}")),
    }
}

/// Derives a deterministic RFC 4122 version-5-formatted UEFI GUID from
/// `driver_bytes` via domain-separated SHA-256 so repeated runs on the exact
/// same driver produce reproducible GUIDs and detect duplicate insertion.
pub fn derive_driver_guid(driver_bytes: &[u8]) -> [u8; 16] {
    const DOMAIN: &[u8] = b"hyper-v-rs:jonas-dxe:ffs-guid:v1\0";
    let mut preimage = Vec::with_capacity(DOMAIN.len() + driver_bytes.len());
    preimage.extend_from_slice(DOMAIN);
    preimage.extend_from_slice(driver_bytes);
    let digest = sha256(&preimage);
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version 5 in Data3 high nibble (byte 7 in LE) and variant 10xx in byte 8.
    guid[7] = (guid[7] & 0x0F) | 0x50;
    guid[8] = (guid[8] & 0x3F) | 0x80;
    guid
}

/// Computes the 16-bit two's-complement checksum over `FvHeader[0..HeaderLength]`
/// with `Checksum` (`0x32..0x34`) zeroed.
pub fn compute_fv_header_checksum16(header_bytes: &[u8]) -> Result<u16, String> {
    if header_bytes.len() < FV_FIXED_HEADER_SIZE || !header_bytes.len().is_multiple_of(2) {
        return Err(format!(
            "invalid FV HeaderLength: {} bytes",
            header_bytes.len()
        ));
    }
    let mut sum = 0u16;
    for (idx, chunk) in header_bytes.chunks_exact(2).enumerate() {
        let byte_off = idx * 2;
        if byte_off == 0x32 {
            continue;
        }
        sum = sum.wrapping_add(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    Ok(0u16.wrapping_sub(sum))
}

/// Verifies the 16-bit sum over `FvHeader[0..HeaderLength]`. Returns `(sum16, sum16 == 0)`.
pub fn verify_fv_header_checksum16(header_bytes: &[u8]) -> Result<(u16, bool), String> {
    if header_bytes.len() < FV_FIXED_HEADER_SIZE || !header_bytes.len().is_multiple_of(2) {
        return Err(format!(
            "invalid FV HeaderLength: {} bytes",
            header_bytes.len()
        ));
    }
    let mut sum = 0u16;
    for chunk in header_bytes.chunks_exact(2) {
        sum = sum.wrapping_add(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    Ok((sum, sum == 0))
}

/// Computes the 8-bit two's-complement `IntegrityCheck.Checksum.Header` over a
/// 24-byte `EFI_FFS_FILE_HEADER` (excluding `Header` at `0x10`, `File` at `0x11`,
/// and `State` at `0x17`).
pub fn compute_ffs_header_checksum8(header_24: &[u8; FFS_HEADER_SIZE]) -> u8 {
    let mut sum = 0u8;
    for &b in &header_24[0..16] {
        sum = sum.wrapping_add(b);
    }
    for &b in &header_24[18..23] {
        sum = sum.wrapping_add(b);
    }
    0u8.wrapping_sub(sum)
}

/// Computes the 8-bit two's-complement `IntegrityCheck.Checksum.File` over a
/// 24-byte FFS header + payload (excluding `File` at `0x11` and `State` at `0x17`).
pub fn compute_ffs_file_checksum8(header_24: &[u8; FFS_HEADER_SIZE], payload: &[u8]) -> u8 {
    let mut sum = 0u8;
    for &b in &header_24[0..17] {
        sum = sum.wrapping_add(b);
    }
    for &b in &header_24[18..23] {
        sum = sum.wrapping_add(b);
    }
    for &b in payload {
        sum = sum.wrapping_add(b);
    }
    0u8.wrapping_sub(sum)
}

/// Builds the 22-byte `EFI_SECTION_DXE_DEPEX` (`PUSH <proto_guid>; END`).
pub fn build_dxe_depex_section(proto_guid: &[u8; 16]) -> [u8; SFS_DEPEX_SECTION_SIZE] {
    let mut sec = [0u8; SFS_DEPEX_SECTION_SIZE];
    let size_bytes = (SFS_DEPEX_SECTION_SIZE as u32).to_le_bytes();
    sec[0..3].copy_from_slice(&size_bytes[0..3]);
    sec[3] = EFI_SECTION_DXE_DEPEX;
    sec[4] = EFI_DEP_PUSH;
    sec[5..21].copy_from_slice(proto_guid);
    sec[21] = EFI_DEP_END;
    sec
}

/// Wraps a PE32+ `.efi` driver in `EFI_SECTION_PE32`, optionally preceded by
/// 4-byte-aligned `EFI_SECTION_DXE_DEPEX`.
pub fn wrap_driver_as_sections(
    driver_bytes: &[u8],
    depex_mode: DepexMode,
) -> Result<Vec<u8>, String> {
    if driver_bytes.is_empty() {
        return Err("driver image is empty".to_string());
    }
    let pe32_sec_size = EFI_SECTION_HEADER_SIZE
        .checked_add(driver_bytes.len())
        .ok_or_else(|| "PE32 section size overflow".to_string())?;
    if pe32_sec_size > EFI_SECTION_MAX_SIZE {
        return Err(format!(
            "PE32 section size ({pe32_sec_size} bytes) exceeds 24-bit EFI_COMMON_SECTION_HEADER limit"
        ));
    }

    let mut out = Vec::with_capacity(depex_mode.aligned_bytes() + pe32_sec_size);
    if depex_mode == DepexMode::Sfs {
        let depex = build_dxe_depex_section(&EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID);
        out.extend_from_slice(&depex);
        let pad = SFS_DEPEX_ALIGNED_SIZE - depex.len();
        out.resize(out.len() + pad, 0u8);
    }
    let sz_le = (pe32_sec_size as u32).to_le_bytes();
    out.extend_from_slice(&sz_le[0..3]);
    out.push(EFI_SECTION_PE32);
    out.extend_from_slice(driver_bytes);
    Ok(out)
}

/// Builds a standard 24-byte `EFI_FFS_FILE_HEADER` + payload (zero-padded to
/// `target_size`) with valid 8-bit header and file checksums.
pub fn build_ffs_24(
    payload: &[u8],
    target_size: usize,
    name_guid: &[u8; 16],
    file_type: u8,
    attributes: u8,
    raw_state: u8,
) -> Result<(Vec<u8>, usize), String> {
    if target_size < FFS_HEADER_SIZE {
        let deficit = FFS_HEADER_SIZE
            .saturating_add(payload.len())
            .saturating_sub(target_size);
        return Err(format!(
            "target FFS size ({target_size} B) smaller than {FFS_HEADER_SIZE}-byte header (deficit={deficit} B)"
        ));
    }
    if target_size > FFS_MAX_SIZE {
        return Err(format!(
            "target FFS size ({target_size} B) exceeds 24-bit EFI_FFS_FILE_HEADER.Size limit ({FFS_MAX_SIZE} B)"
        ));
    }
    let required = FFS_HEADER_SIZE
        .checked_add(payload.len())
        .ok_or_else(|| "FFS size overflow".to_string())?;
    if required > target_size {
        let deficit = required - target_size;
        return Err(format!(
            "payload does not fit in {target_size}-byte FFS budget: required={required} B (deficit={deficit} B)"
        ));
    }
    let pad_len = target_size - required;

    let mut hdr = [0u8; FFS_HEADER_SIZE];
    hdr[0..16].copy_from_slice(name_guid);
    hdr[16] = 0x00;
    hdr[17] = 0x00;
    hdr[18] = file_type;
    hdr[19] = attributes;
    let size_le = (target_size as u32).to_le_bytes();
    hdr[20..23].copy_from_slice(&size_le[0..3]);
    hdr[23] = raw_state;

    hdr[16] = compute_ffs_header_checksum8(&hdr);

    let mut out = Vec::with_capacity(target_size);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    out.resize(target_size, 0u8);

    let file_chk = if (attributes & FFS_ATTRIB_CHECKSUM) != 0 {
        compute_ffs_file_checksum8(&hdr, &out[FFS_HEADER_SIZE..])
    } else {
        FFS_FIXED_FILE_CHECKSUM
    };
    out[17] = file_chk;

    Ok((out, pad_len))
}

/// Parsed `EFI_FIRMWARE_VOLUME_HEADER` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FvHeaderInfo {
    pub offset: usize,
    pub fv_length: usize,
    pub header_length: usize,
    pub ext_header_offset: usize,
    pub ext_header_size: usize,
    pub ext_fv_name: Option<[u8; 16]>,
    pub ffs_start: usize,
    pub fs_guid: [u8; 16],
    pub attributes: u32,
    pub erase_polarity: u8,
    pub erase_byte: u8,
    pub stored_checksum: u16,
    pub recomputed_checksum: u16,
    pub checksum_sum16: u16,
    pub checksum_valid: bool,
    pub reserved: u8,
    pub revision: u8,
    pub block_map: Vec<(u32, u32)>,
}

impl FvHeaderInfo {
    pub fn is_ffs(&self) -> bool {
        self.fs_guid == EFI_FIRMWARE_FILE_SYSTEM2_GUID
            || self.fs_guid == EFI_FIRMWARE_FILE_SYSTEM3_GUID
    }

    pub fn fs_label(&self) -> &'static str {
        if self.fs_guid == EFI_FIRMWARE_FILE_SYSTEM2_GUID {
            "FFS2"
        } else if self.fs_guid == EFI_FIRMWARE_FILE_SYSTEM3_GUID {
            "FFS3"
        } else if self.fs_guid == EFI_SYSTEM_NV_DATA_FV_GUID {
            "NVDATA"
        } else {
            "OTHER"
        }
    }
}

/// Parsed FFS file record inside a Firmware Volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfsFileInfo {
    pub offset: usize,
    pub size: usize,
    pub hdr_len: usize,
    pub aligned_end: usize,
    pub name_guid: [u8; 16],
    pub file_type: u8,
    pub attributes: u8,
    pub raw_state: u8,
    pub logical_state: u8,
    pub is_pad: bool,
    pub stored_header_checksum: u8,
    pub recomputed_header_checksum: u8,
    pub header_sum8: u8,
    pub header_valid: bool,
    pub uses_file_checksum: bool,
    pub stored_file_checksum: u8,
    pub recomputed_file_checksum: u8,
    pub file_valid: bool,
    pub overall_valid: bool,
}

/// Summary of one valid Firmware Volume found while scanning an image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FvScanEntry {
    pub header: FvHeaderInfo,
    pub walked: bool,
    pub walk_error: Option<String>,
    pub file_count: usize,
    pub pad_count: usize,
    pub dxe_file_count: usize,
    pub free_offset: usize,
    pub free_bytes: usize,
    pub trailing_erased: bool,
    pub non_erased_trailing: usize,
}

/// Result of [`verify_fv`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FvVerifyReport {
    pub header: FvHeaderInfo,
    pub entries: Vec<FfsFileInfo>,
    pub free_offset: usize,
    pub free_bytes: usize,
    pub non_erased_trailing: usize,
    pub errors: Vec<String>,
    pub overall_valid: bool,
}

/// Result of [`diff_fvs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FvDiffReport {
    pub len_a: usize,
    pub len_b: usize,
    pub fv_len_equal: bool,
    pub count_a: usize,
    pub count_b: usize,
    pub file_count_equal: bool,
    pub pre_existing_equal: bool,
    pub pre_existing_mismatches: Vec<String>,
    pub offsets_equal: bool,
    pub offset_mismatches: Vec<String>,
    pub changed_bytes: usize,
    pub runs: Vec<(usize, usize)>,
    pub fv_hdr_chk_changed: bool,
    pub non_chk_span: Option<(usize, usize)>,
    pub allow_append: bool,
    pub append_intact: bool,
    pub layout_intact: bool,
}

/// Action performed by [`insert_driver_in_fv`] on the target Firmware Volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FvInsertAction {
    /// Driver GUID was not present; appended a new FFS record into trailing free space.
    Inserted,
    /// Driver GUID already existed with identical size, PE payload bytes, and DEPEX section.
    AlreadyUpToDate,
    /// Driver GUID already existed with differing content; replaced the old FFS record.
    Replaced,
}

impl FvInsertAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inserted => "inserted",
            Self::AlreadyUpToDate => "already-up-to-date",
            Self::Replaced => "replaced",
        }
    }
}

/// Summary of an in-process driver FFS insertion/update via [`insert_driver_in_fv`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FvInsertSummary {
    pub action: FvInsertAction,
    pub replaced_offset: Option<usize>,
    pub replaced_size: Option<usize>,
    pub replacement_reason: Option<String>,
    pub guid: [u8; 16],
    pub guid_string: String,
    pub guid_source: &'static str,
    pub depex_mode: DepexMode,
    pub depex_raw_bytes: usize,
    pub depex_aligned_bytes: usize,
    pub append_offset: usize,
    pub pre_align_gap: usize,
    pub ffs_size: usize,
    pub body_size: usize,
    pub driver_size: usize,
    pub alloc_size: usize,
    pub alloc_pad: usize,
    pub free_before: usize,
    pub free_after: usize,
    pub ffs_header_checksum: u8,
    pub ffs_file_checksum: u8,
    pub fv_header_checksum: u16,
    pub fv_header_sum16: u16,
    pub changed_bytes: usize,
    pub changed_runs: usize,
    pub patched_sha256: String,
}

/// Summary of splicing a patched FV back into an outer image via [`splice_fv_into_image`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FvSpliceSummary {
    pub fv_offset: usize,
    pub fv_length: usize,
    pub image_length: usize,
    pub inside_changed_bytes: usize,
    pub enclosing_fvs_verified: usize,
    pub orig_sha256: String,
    pub spliced_sha256: String,
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, String> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| format!("offset overflow reading u16 at 0x{off:x}"))?;
    let s = buf
        .get(off..end)
        .ok_or_else(|| format!("truncated buffer reading u16 at 0x{off:x}"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| format!("offset overflow reading u32 at 0x{off:x}"))?;
    let s = buf
        .get(off..end)
        .ok_or_else(|| format!("truncated buffer reading u32 at 0x{off:x}"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, String> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| format!("offset overflow reading u64 at 0x{off:x}"))?;
    let s = buf
        .get(off..end)
        .ok_or_else(|| format!("truncated buffer reading u64 at 0x{off:x}"))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Parses and validates an `EFI_FIRMWARE_VOLUME_HEADER` located at `image[offset..]`.
pub fn parse_fv_header_at(image: &[u8], offset: usize) -> Result<FvHeaderInfo, String> {
    let min_end = offset
        .checked_add(FV_FIXED_HEADER_SIZE + 8)
        .ok_or_else(|| "FV offset overflow".to_string())?;
    if min_end > image.len() {
        return Err(format!(
            "buffer too small at 0x{offset:x} for EFI_FIRMWARE_VOLUME_HEADER (len={})",
            image.len()
        ));
    }

    let sig = &image[offset + FV_SIG_OFFSET..offset + FV_SIG_OFFSET + 4];
    if sig != FV_SIGNATURE {
        return Err(format!(
            "invalid FV signature at 0x{offset:x}: expected '_FVH', got {:02x?}",
            sig
        ));
    }

    let revision = image[offset + 0x37];
    if revision != FV_REVISION {
        return Err(format!(
            "unsupported FV revision at 0x{offset:x}: expected 0x{FV_REVISION:02x}, got 0x{revision:02x}"
        ));
    }

    let fv_length_u64 = read_u64_le(image, offset + 0x20)?;
    let fv_length = usize::try_from(fv_length_u64)
        .map_err(|_| format!("FV length 0x{fv_length_u64:x} exceeds usize"))?;
    let fv_end = offset
        .checked_add(fv_length)
        .ok_or_else(|| "FV end offset overflow".to_string())?;
    if fv_length < FV_FIXED_HEADER_SIZE + 8 || fv_end > image.len() {
        return Err(format!(
            "invalid FvLength 0x{fv_length:x} at 0x{offset:x} (image len 0x{:x})",
            image.len()
        ));
    }

    let attributes = read_u32_le(image, offset + 0x2C)?;
    let header_length = read_u16_le(image, offset + 0x30)? as usize;
    let stored_checksum = read_u16_le(image, offset + 0x32)?;
    let ext_header_offset = read_u16_le(image, offset + 0x34)? as usize;
    let reserved = image[offset + 0x36];

    if header_length < FV_FIXED_HEADER_SIZE + 8
        || header_length > fv_length
        || !header_length.is_multiple_of(2)
    {
        return Err(format!(
            "invalid FV HeaderLength {header_length} at 0x{offset:x} (FvLength={fv_length})"
        ));
    }

    let mut block_map = Vec::new();
    let mut pos = offset + FV_FIXED_HEADER_SIZE;
    let hdr_end = offset + header_length;
    let mut terminated = false;
    while pos + 8 <= hdr_end {
        let num_blocks = read_u32_le(image, pos)?;
        let block_len = read_u32_le(image, pos + 4)?;
        pos += 8;
        if num_blocks == 0 && block_len == 0 {
            terminated = true;
            break;
        }
        block_map.push((num_blocks, block_len));
    }
    if !terminated {
        return Err(format!(
            "FV BlockMap missing {{0, 0}} terminator within HeaderLength at 0x{offset:x}"
        ));
    }

    let mut block_map_total: u64 = 0;
    for &(n, len) in &block_map {
        let prod = u64::from(n)
            .checked_mul(u64::from(len))
            .ok_or_else(|| "FV BlockMap multiplication overflow".to_string())?;
        block_map_total = block_map_total
            .checked_add(prod)
            .ok_or_else(|| "FV BlockMap total overflow".to_string())?;
    }
    if block_map_total != fv_length_u64 {
        return Err(format!(
            "FV BlockMap total ({block_map_total} B) != FvLength ({fv_length_u64} B) at 0x{offset:x}"
        ));
    }

    let mut ext_fv_name = None;
    let mut ext_header_size = 0usize;
    let ffs_start = if ext_header_offset != 0 {
        let ext_min_end = ext_header_offset
            .checked_add(FV_EXT_HEADER_MIN_SIZE)
            .ok_or_else(|| "ExtHeaderOffset overflow".to_string())?;
        if ext_header_offset < header_length || ext_min_end > fv_length {
            return Err(format!(
                "invalid ExtHeaderOffset 0x{ext_header_offset:x} (HeaderLength=0x{header_length:x}, FvLength=0x{fv_length:x})"
            ));
        }
        let ext_abs = offset + ext_header_offset;
        let mut ext_guid = [0u8; 16];
        ext_guid.copy_from_slice(&image[ext_abs..ext_abs + 16]);
        let ext_sz = read_u32_le(image, ext_abs + 16)? as usize;
        let ext_end = ext_header_offset
            .checked_add(ext_sz)
            .ok_or_else(|| "ExtHeaderSize overflow".to_string())?;
        if ext_sz < FV_EXT_HEADER_MIN_SIZE || ext_end > fv_length {
            return Err(format!(
                "invalid ExtHeaderSize {ext_sz} at ExtHeaderOffset 0x{ext_header_offset:x}"
            ));
        }
        ext_fv_name = Some(ext_guid);
        ext_header_size = ext_sz;
        align8(ext_end).ok_or_else(|| "ffs_start alignment overflow".to_string())?
    } else {
        align8(header_length).ok_or_else(|| "ffs_start alignment overflow".to_string())?
    };

    let hdr_slice = &image[offset..hdr_end];
    let (checksum_sum16, checksum_valid) = verify_fv_header_checksum16(hdr_slice)?;
    let recomputed_checksum = compute_fv_header_checksum16(hdr_slice)?;

    let erase_polarity = u8::from((attributes & EFI_FVB2_ERASE_POLARITY) != 0);
    let erase_byte = if erase_polarity != 0 { 0xFF } else { 0x00 };
    let mut fs_guid = [0u8; 16];
    fs_guid.copy_from_slice(&image[offset + 0x10..offset + 0x20]);

    Ok(FvHeaderInfo {
        offset,
        fv_length,
        header_length,
        ext_header_offset,
        ext_header_size,
        ext_fv_name,
        ffs_start,
        fs_guid,
        attributes,
        erase_polarity,
        erase_byte,
        stored_checksum,
        recomputed_checksum,
        checksum_sum16,
        checksum_valid,
        reserved,
        revision,
        block_map,
    })
}

/// Parses a standalone FV buffer whose exact byte length must match `FvLength`.
pub fn parse_standalone_fv_header(fv_bytes: &[u8]) -> Result<FvHeaderInfo, String> {
    let hdr = parse_fv_header_at(fv_bytes, 0)?;
    if hdr.fv_length != fv_bytes.len() {
        return Err(format!(
            "FvLength ({} B) does not match FV buffer length ({} B)",
            hdr.fv_length,
            fv_bytes.len()
        ));
    }
    Ok(hdr)
}

/// Parses and validates a single 24-byte `EFI_FFS_FILE_HEADER` + payload slice.
pub fn parse_ffs_24(
    raw_ffs: &[u8],
    offset: usize,
    erase_polarity: u8,
) -> Result<FfsFileInfo, String> {
    if raw_ffs.len() < FFS_HEADER_SIZE {
        return Err(format!(
            "FFS slice at 0x{offset:x} too small ({} < {FFS_HEADER_SIZE} B)",
            raw_ffs.len()
        ));
    }
    let hdr: &[u8; FFS_HEADER_SIZE] = raw_ffs[..FFS_HEADER_SIZE]
        .try_into()
        .expect("24-byte header slice");
    let mut name_guid = [0u8; 16];
    name_guid.copy_from_slice(&hdr[0..16]);
    let stored_header_checksum = hdr[16];
    let stored_file_checksum = hdr[17];
    let file_type = hdr[18];
    let attributes = hdr[19];
    let declared_size =
        u32::from_le_bytes([hdr[20], hdr[21], hdr[22], 0]) as usize;
    let raw_state = hdr[23];
    let logical_state = if erase_polarity != 0 {
        !raw_state
    } else {
        raw_state
    };

    let size_match = declared_size == raw_ffs.len() && declared_size >= FFS_HEADER_SIZE;
    let payload = if declared_size >= FFS_HEADER_SIZE && declared_size <= raw_ffs.len() {
        &raw_ffs[FFS_HEADER_SIZE..declared_size]
    } else {
        &raw_ffs[FFS_HEADER_SIZE..]
    };

    let recomputed_header_checksum = compute_ffs_header_checksum8(hdr);
    let mut header_sum8 = 0u8;
    for &b in &hdr[0..17] {
        header_sum8 = header_sum8.wrapping_add(b);
    }
    for &b in &hdr[18..23] {
        header_sum8 = header_sum8.wrapping_add(b);
    }
    let header_valid = header_sum8 == 0;

    let uses_file_checksum = (attributes & FFS_ATTRIB_CHECKSUM) != 0;
    let (recomputed_file_checksum, file_valid) = if uses_file_checksum {
        let rec = compute_ffs_file_checksum8(hdr, payload);
        let mut fsum = 0u8;
        for &b in &hdr[0..23] {
            fsum = fsum.wrapping_add(b);
        }
        for &b in payload {
            fsum = fsum.wrapping_add(b);
        }
        (rec, fsum == 0)
    } else {
        (
            FFS_FIXED_FILE_CHECKSUM,
            stored_file_checksum == FFS_FIXED_FILE_CHECKSUM,
        )
    };

    let aligned_end = align8(
        offset
            .checked_add(declared_size)
            .ok_or_else(|| format!("FFS aligned_end overflow at 0x{offset:x}"))?,
    )
    .ok_or_else(|| format!("FFS aligned_end align overflow at 0x{offset:x}"))?;

    Ok(FfsFileInfo {
        offset,
        size: declared_size,
        hdr_len: FFS_HEADER_SIZE,
        aligned_end,
        name_guid,
        file_type,
        attributes,
        raw_state,
        logical_state,
        is_pad: file_type == EFI_FV_FILETYPE_FFS_PAD,
        stored_header_checksum,
        recomputed_header_checksum,
        header_sum8,
        header_valid,
        uses_file_checksum,
        stored_file_checksum,
        recomputed_file_checksum,
        file_valid,
        overall_valid: size_match && header_valid && file_valid,
    })
}

/// Walks all FFS entries inside a standalone FV buffer.
///
/// Returns `(entries, free_offset, free_bytes)`. Matches `fv_patch.py::walk_fv_ffs`.
pub fn walk_fv_ffs(
    fv_bytes: &[u8],
    fv: &FvHeaderInfo,
) -> Result<(Vec<FfsFileInfo>, usize, usize), String> {
    if fv_bytes.len() != fv.fv_length {
        return Err(format!(
            "FV slice length ({}) != FvLength ({})",
            fv_bytes.len(),
            fv.fv_length
        ));
    }
    let erased_hdr = [fv.erase_byte; FFS_HEADER_SIZE];
    let mut entries = Vec::new();
    let mut offset = fv.ffs_start;

    while offset
        .checked_add(FFS_HEADER_SIZE)
        .is_some_and(|end| end <= fv.fv_length)
    {
        let hdr = &fv_bytes[offset..offset + FFS_HEADER_SIZE];
        if hdr == erased_hdr {
            break;
        }
        let attrs = hdr[19];
        let size_24 = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], 0]) as usize;
        if (attrs & FFS_ATTRIB_LARGE_FILE) != 0 && size_24 == 0 {
            return Err(format!(
                "FFS file at offset 0x{offset:x} uses FFS_ATTRIB_LARGE_FILE (EFI_FFS_FILE_HEADER2), which is not supported for 24-byte FFS patching"
            ));
        }
        let end = offset
            .checked_add(size_24)
            .ok_or_else(|| format!("FFS end overflow at 0x{offset:x}"))?;
        if size_24 < FFS_HEADER_SIZE || end > fv.fv_length {
            return Err(format!(
                "invalid FFS file size {size_24} at offset 0x{offset:x} (FvLength=0x{:x})",
                fv.fv_length
            ));
        }
        let info = parse_ffs_24(&fv_bytes[offset..end], offset, fv.erase_polarity)?;
        offset = info.aligned_end;
        entries.push(info);
    }

    let free_offset = offset.min(fv.fv_length);
    let free_bytes = fv.fv_length.saturating_sub(free_offset);
    Ok((entries, free_offset, free_bytes))
}

/// Walks an FV in scan-only mode (tolerates `FFS_ATTRIB_LARGE_FILE` headers so
/// outer FFS3/nested volumes are scanned cleanly without error).
fn scan_fv_summary(fv_bytes: &[u8], fv: FvHeaderInfo) -> FvScanEntry {
    if !fv.is_ffs() {
        return FvScanEntry {
            header: fv,
            walked: false,
            walk_error: None,
            file_count: 0,
            pad_count: 0,
            dxe_file_count: 0,
            free_offset: 0,
            free_bytes: 0,
            trailing_erased: false,
            non_erased_trailing: 0,
        };
    }

    let erased_hdr = [fv.erase_byte; FFS_HEADER_SIZE];
    let mut offset = fv.ffs_start;
    let mut file_count = 0usize;
    let mut pad_count = 0usize;
    let mut dxe_file_count = 0usize;
    let mut walk_error = None;

    while offset
        .checked_add(FFS_HEADER_SIZE)
        .is_some_and(|end| end <= fv.fv_length)
    {
        let hdr = &fv_bytes[offset..offset + FFS_HEADER_SIZE];
        if hdr == erased_hdr {
            break;
        }
        let file_type = hdr[18];
        let attrs = hdr[19];
        let size_24 = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], 0]) as usize;
        let (file_size, hdr_len) = if (attrs & FFS_ATTRIB_LARGE_FILE) != 0 && size_24 == 0 {
            if offset + FFS_HEADER2_SIZE > fv.fv_length {
                walk_error = Some(format!("truncated FFS2 header at 0x{offset:x}"));
                break;
            }
            let sz64 = match read_u64_le(fv_bytes, offset + 24) {
                Ok(v) => v,
                Err(e) => {
                    walk_error = Some(e);
                    break;
                }
            };
            match usize::try_from(sz64) {
                Ok(sz) => (sz, FFS_HEADER2_SIZE),
                Err(_) => {
                    walk_error = Some(format!("FFS2 size overflow at 0x{offset:x}"));
                    break;
                }
            }
        } else {
            (size_24, FFS_HEADER_SIZE)
        };

        let Some(end) = offset.checked_add(file_size) else {
            walk_error = Some(format!("FFS size overflow at 0x{offset:x}"));
            break;
        };
        if file_size < hdr_len || end > fv.fv_length {
            walk_error = Some(format!("invalid FFS size {file_size} at 0x{offset:x}"));
            break;
        }
        if file_type == EFI_FV_FILETYPE_FFS_PAD {
            pad_count += 1;
        } else {
            file_count += 1;
            if file_type == EFI_FV_FILETYPE_DRIVER || file_type == EFI_FV_FILETYPE_DXE_CORE {
                dxe_file_count += 1;
            }
        }
        match align8(end) {
            Some(next) => offset = next,
            None => {
                walk_error = Some(format!("FFS alignment overflow at 0x{offset:x}"));
                break;
            }
        }
    }

    let free_offset = offset.min(fv.fv_length);
    let free_bytes = fv.fv_length.saturating_sub(free_offset);
    let non_erased_trailing = fv_bytes[free_offset..]
        .iter()
        .filter(|&&b| b != fv.erase_byte)
        .count();

    FvScanEntry {
        header: fv,
        walked: true,
        walk_error,
        file_count,
        pad_count,
        dxe_file_count,
        free_offset,
        free_bytes,
        trailing_erased: non_erased_trailing == 0,
        non_erased_trailing,
    }
}

/// Scans `image` for every valid `EFI_FIRMWARE_VOLUME_HEADER` (`_FVH`).
pub fn scan_image_fvs(image: &[u8]) -> Vec<FvScanEntry> {
    let mut results = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= image.len() {
        let Some(rel) = image[pos..].windows(4).position(|w| w == FV_SIGNATURE) else {
            break;
        };
        let sig_pos = pos + rel;
        pos = sig_pos + 1;
        if sig_pos < FV_SIG_OFFSET {
            continue;
        }
        let fv_offset = sig_pos - FV_SIG_OFFSET;
        let Ok(hdr) = parse_fv_header_at(image, fv_offset) else {
            continue;
        };
        let fv_slice = &image[fv_offset..fv_offset + hdr.fv_length];
        results.push(scan_fv_summary(fv_slice, hdr));
    }
    results
}

/// Locates the unique uncompressed DXE Firmware Volume inside `image` (optionally
/// restricted to `region_bounds = Some((start, end))`) suitable for inserting a
/// driver requiring `required_alloc_bytes` of trailing erased free space.
pub fn find_target_dxe_fv(
    image: &[u8],
    required_alloc_bytes: usize,
    region_bounds: Option<(usize, usize)>,
) -> Result<FvScanEntry, String> {
    find_target_dxe_fv_for_guid(image, required_alloc_bytes, region_bounds, None)
}

/// Locates the target uncompressed DXE Firmware Volume inside `image`.
///
/// When multiple uncompressed DXE FVs exist and `target_guid` is supplied,
/// prefers the unique DXE FV that already contains `target_guid` (so an
/// already-installed driver is found for idempotent up-to-date/replace
/// handling even if remaining free space is now below `required_alloc_bytes`).
pub fn find_target_dxe_fv_for_guid(
    image: &[u8],
    required_alloc_bytes: usize,
    region_bounds: Option<(usize, usize)>,
    target_guid: Option<[u8; 16]>,
) -> Result<FvScanEntry, String> {
    let all = scan_image_fvs(image);
    let in_bounds = |entry: &FvScanEntry| -> bool {
        let start = entry.header.offset;
        let end = start.saturating_add(entry.header.fv_length);
        match region_bounds {
            Some((r_start, r_end)) => start >= r_start && end <= r_end,
            None => true,
        }
    };

    let dxe_candidates: Vec<FvScanEntry> = all
        .into_iter()
        .filter(|e| {
            in_bounds(e)
                && e.header.checksum_valid
                && e.walked
                && e.walk_error.is_none()
                && e.trailing_erased
                && e.dxe_file_count > 0
        })
        .collect();

    if dxe_candidates.is_empty() {
        return Err(
            "no valid uncompressed DXE Firmware Volume (with EFI_FV_FILETYPE_DRIVER / DXE_CORE and erased trailing space) found in image"
                .to_string(),
        );
    }
    if dxe_candidates.len() == 1 {
        return Ok(dxe_candidates.into_iter().next().expect("single candidate"));
    }

    if let Some(guid) = target_guid {
        let with_guid: Vec<FvScanEntry> = dxe_candidates
            .iter()
            .filter(|e| {
                let start = e.header.offset;
                let end = start.saturating_add(e.header.fv_length);
                image
                    .get(start..end)
                    .and_then(|slice| walk_fv_ffs(slice, &e.header).ok())
                    .is_some_and(|(entries, _, _)| entries.iter().any(|f| f.name_guid == guid))
            })
            .cloned()
            .collect();
        if with_guid.len() == 1 {
            return Ok(with_guid.into_iter().next().expect("single guid candidate"));
        }
    }

    let fitting: Vec<FvScanEntry> = dxe_candidates
        .iter()
        .filter(|e| e.free_bytes >= required_alloc_bytes)
        .cloned()
        .collect();
    if fitting.len() == 1 {
        return Ok(fitting.into_iter().next().expect("single fitting candidate"));
    }

    let summary: Vec<String> = dxe_candidates
        .iter()
        .map(|e| {
            format!(
                "0x{:08x} (len=0x{:x}, dxe_files={}, free={} B)",
                e.header.offset, e.header.fv_length, e.dxe_file_count, e.free_bytes
            )
        })
        .collect();
    Err(format!(
        "ambiguous DXE Firmware Volume selection ({} candidates found; specify fv_offset explicitly): {}",
        dxe_candidates.len(),
        summary.join(", ")
    ))
}

/// Extracts the exact-length Firmware Volume at `fv_offset` from `image`.
pub fn extract_fv(image: &[u8], fv_offset: usize) -> Result<(Vec<u8>, FvHeaderInfo), String> {
    let hdr = parse_fv_header_at(image, fv_offset)?;
    let fv_end = fv_offset
        .checked_add(hdr.fv_length)
        .ok_or_else(|| "FV extraction end overflow".to_string())?;
    let fv_bytes = image[fv_offset..fv_end].to_vec();
    Ok((fv_bytes, hdr))
}

/// Validates a standalone Firmware Volume: header checksum, every FFS entry's
/// header & file checksums, and every trailing free byte equal to `erase_byte`.
pub fn verify_fv(fv_bytes: &[u8]) -> Result<FvVerifyReport, String> {
    let header = parse_standalone_fv_header(fv_bytes)?;
    let (entries, free_offset, free_bytes) = walk_fv_ffs(fv_bytes, &header)?;
    let mut errors = Vec::new();

    if !header.checksum_valid {
        errors.push(format!(
            "FV header checksum INVALID: stored=0x{:04x} recomputed=0x{:04x} sum16=0x{:04x}",
            header.stored_checksum, header.recomputed_checksum, header.checksum_sum16
        ));
    }

    for entry in &entries {
        if !entry.header_valid {
            errors.push(format!(
                "FFS at 0x{:x} ({}) header checksum INVALID: stored=0x{:02x} recomputed=0x{:02x} sum8=0x{:02x}",
                entry.offset,
                format_guid(&entry.name_guid),
                entry.stored_header_checksum,
                entry.recomputed_header_checksum,
                entry.header_sum8
            ));
        }
        if !entry.file_valid {
            let mode = if entry.uses_file_checksum {
                "checksum"
            } else {
                "fixed"
            };
            errors.push(format!(
                "FFS at 0x{:x} ({}) file checksum INVALID ({mode}): stored=0x{:02x} expected=0x{:02x}",
                entry.offset,
                format_guid(&entry.name_guid),
                entry.stored_file_checksum,
                entry.recomputed_file_checksum
            ));
        }
    }

    let non_erased_trailing = fv_bytes[free_offset..]
        .iter()
        .filter(|&&b| b != header.erase_byte)
        .count();
    if non_erased_trailing > 0 {
        errors.push(format!(
            "trailing free space at 0x{free_offset:x} contains {non_erased_trailing} non-erased byte(s) (expected 0x{:02x})",
            header.erase_byte
        ));
    }

    let overall_valid = errors.is_empty();
    Ok(FvVerifyReport {
        header,
        entries,
        free_offset,
        free_bytes,
        non_erased_trailing,
        errors,
        overall_valid,
    })
}

/// Compares two standalone FVs for length equality, pre-existing file offset/size/GUID
/// stability, and contiguous changed byte runs. Matches `fv_patch.py::diff_fvs`.
pub fn diff_fvs(
    orig_bytes: &[u8],
    patched_bytes: &[u8],
    allow_append: bool,
) -> Result<FvDiffReport, String> {
    let len_a = orig_bytes.len();
    let len_b = patched_bytes.len();
    let fv_len_equal = len_a == len_b;

    let fv_a = parse_standalone_fv_header(orig_bytes)?;
    let fv_b = parse_standalone_fv_header(patched_bytes)?;
    let (entries_a, free_a, _) = walk_fv_ffs(orig_bytes, &fv_a)?;
    let (entries_b, free_b, _) = walk_fv_ffs(patched_bytes, &fv_b)?;

    let file_count_equal = entries_a.len() == entries_b.len();
    let mut pre_existing_mismatches = Vec::new();
    for idx in 0..entries_a.len().min(entries_b.len()) {
        let ea = &entries_a[idx];
        let eb = &entries_b[idx];
        if ea.offset != eb.offset || ea.size != eb.size || ea.name_guid != eb.name_guid {
            pre_existing_mismatches.push(format!(
                "entry[{idx}]: orig=(0x{:x}, size={}, guid={}) vs patched=(0x{:x}, size={}, guid={})",
                ea.offset,
                ea.size,
                format_guid(&ea.name_guid),
                eb.offset,
                eb.size,
                format_guid(&eb.name_guid)
            ));
        }
    }
    if entries_b.len() < entries_a.len() {
        pre_existing_mismatches.push(format!(
            "entry count shrank: orig={} vs patched={}",
            entries_a.len(),
            entries_b.len()
        ));
    }
    let pre_existing_equal = pre_existing_mismatches.is_empty();

    let mut offset_mismatches = pre_existing_mismatches.clone();
    if !file_count_equal {
        offset_mismatches.push(format!(
            "entry count changed: orig={} vs patched={}",
            entries_a.len(),
            entries_b.len()
        ));
    }
    if free_a != free_b {
        offset_mismatches.push(format!(
            "free space start moved: orig=0x{free_a:x} vs patched=0x{free_b:x}"
        ));
    }
    let offsets_equal = file_count_equal && offset_mismatches.is_empty();

    let mut runs = Vec::new();
    let common_len = len_a.min(len_b);
    let mut run_start: Option<usize> = None;
    let mut changed_bytes = 0usize;
    let mut fv_hdr_chk_changed = false;
    let mut non_chk_min: Option<usize> = None;
    let mut non_chk_max: Option<usize> = None;

    let mut record = |idx: usize| {
        if (0x32..0x34).contains(&idx) {
            fv_hdr_chk_changed = true;
        } else {
            non_chk_min = Some(non_chk_min.map_or(idx, |m| m.min(idx)));
            non_chk_max = Some(non_chk_max.map_or(idx + 1, |m| m.max(idx + 1)));
        }
    };

    for i in 0..common_len {
        if orig_bytes[i] != patched_bytes[i] {
            changed_bytes += 1;
            record(i);
            if run_start.is_none() {
                run_start = Some(i);
            }
        } else if let Some(st) = run_start.take() {
            runs.push((st, i - st));
        }
    }
    if let Some(st) = run_start {
        runs.push((st, common_len - st));
    }
    if len_a != len_b {
        let tail_len = len_a.abs_diff(len_b);
        changed_bytes += tail_len;
        runs.push((common_len, tail_len));
        record(common_len);
        record(common_len + tail_len - 1);
    }

    let append_intact =
        fv_len_equal && pre_existing_equal && entries_b.len() == entries_a.len() + 1;
    let layout_intact = if allow_append {
        append_intact
    } else {
        fv_len_equal && offsets_equal
    };

    Ok(FvDiffReport {
        len_a,
        len_b,
        fv_len_equal,
        count_a: entries_a.len(),
        count_b: entries_b.len(),
        file_count_equal,
        pre_existing_equal,
        pre_existing_mismatches,
        offsets_equal,
        offset_mismatches,
        changed_bytes,
        runs,
        fv_hdr_chk_changed,
        non_chk_span: non_chk_min.zip(non_chk_max),
        allow_append,
        append_intact,
        layout_intact,
    })
}

/// Computes the exact 8-byte aligned trailing-free-space allocation needed to
/// insert a driver of `driver_len` bytes with `depex_mode`.
pub fn required_insert_alloc_bytes(driver_len: usize, depex_mode: DepexMode) -> Result<usize, String> {
    let body = depex_mode
        .aligned_bytes()
        .checked_add(EFI_SECTION_HEADER_SIZE)
        .and_then(|v| v.checked_add(driver_len))
        .ok_or_else(|| "insert section size overflow".to_string())?;
    let ffs_size = FFS_HEADER_SIZE
        .checked_add(body)
        .ok_or_else(|| "insert FFS size overflow".to_string())?;
    align8(ffs_size).ok_or_else(|| "insert aligned alloc overflow".to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedDriverSections<'a> {
    depex_section: Option<&'a [u8]>,
    pe32_payload: Option<&'a [u8]>,
    extra_sections: usize,
    malformed: bool,
}

fn parse_driver_ffs_sections(body: &[u8]) -> ParsedDriverSections<'_> {
    let mut depex_section: Option<&[u8]> = None;
    let mut pe32_payload: Option<&[u8]> = None;
    let mut extra_sections = 0usize;
    let mut pos = 0usize;

    while pos < body.len() {
        if pos + EFI_SECTION_HEADER_SIZE > body.len() {
            return ParsedDriverSections {
                depex_section,
                pe32_payload,
                extra_sections,
                malformed: true,
            };
        }
        let sec_size = u32::from_le_bytes([body[pos], body[pos + 1], body[pos + 2], 0]) as usize;
        let sec_type = body[pos + 3];
        if sec_size < EFI_SECTION_HEADER_SIZE {
            return ParsedDriverSections {
                depex_section,
                pe32_payload,
                extra_sections,
                malformed: true,
            };
        }
        let Some(sec_end) = pos.checked_add(sec_size) else {
            return ParsedDriverSections {
                depex_section,
                pe32_payload,
                extra_sections,
                malformed: true,
            };
        };
        if sec_end > body.len() {
            return ParsedDriverSections {
                depex_section,
                pe32_payload,
                extra_sections,
                malformed: true,
            };
        }
        let raw_sec = &body[pos..sec_end];
        match sec_type {
            EFI_SECTION_DXE_DEPEX => {
                if depex_section.is_some() {
                    extra_sections += 1;
                } else {
                    depex_section = Some(raw_sec);
                }
            }
            EFI_SECTION_PE32 => {
                if pe32_payload.is_some() {
                    extra_sections += 1;
                } else {
                    pe32_payload = Some(&raw_sec[EFI_SECTION_HEADER_SIZE..]);
                }
            }
            _ => {
                extra_sections += 1;
            }
        }
        if sec_end == body.len() {
            break;
        }
        let Some(next) = align4(sec_end) else {
            return ParsedDriverSections {
                depex_section,
                pe32_payload,
                extra_sections,
                malformed: true,
            };
        };
        if next > body.len() {
            return ParsedDriverSections {
                depex_section,
                pe32_payload,
                extra_sections,
                malformed: true,
            };
        }
        pos = next;
    }

    ParsedDriverSections {
        depex_section,
        pe32_payload,
        extra_sections,
        malformed: false,
    }
}

/// Compares an existing FFS file record against the driver being installed:
/// record size, PE32 payload bytes, dependency section, and FFS validity.
///
/// Returns `None` when identical and `Some(reason)` describing every difference.
fn compare_existing_driver_record(
    fv_bytes: &[u8],
    existing: &FfsFileInfo,
    expected_ffs_size: usize,
    expected_section_payload: &[u8],
    driver_bytes: &[u8],
    depex_mode: DepexMode,
) -> Option<String> {
    let mut diffs = Vec::new();

    if !existing.overall_valid {
        diffs.push("existing FFS checksum/header invalid".to_string());
    }
    if existing.size != expected_ffs_size {
        diffs.push(format!(
            "FFS size differs (existing={} B, new={} B)",
            existing.size, expected_ffs_size
        ));
    }

    let existing_body =
        &fv_bytes[existing.offset + existing.hdr_len..existing.offset + existing.size];
    let parsed = parse_driver_ffs_sections(existing_body);

    let expected_depex = match depex_mode {
        DepexMode::Sfs => Some(build_dxe_depex_section(&EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID)),
        DepexMode::None => None,
    };
    let depex_matches = match (parsed.depex_section, expected_depex.as_ref()) {
        (Some(actual), Some(exp)) => actual == exp.as_slice(),
        (None, None) => true,
        _ => false,
    };
    if !depex_matches {
        diffs.push(format!(
            "DEPEX section differs (existing={} B, expected={} B [mode={}])",
            parsed.depex_section.map_or(0, |s| s.len()),
            depex_mode.raw_bytes(),
            depex_mode.as_str()
        ));
    }

    match parsed.pe32_payload {
        Some(actual_pe) if actual_pe == driver_bytes => {}
        Some(actual_pe) => {
            if actual_pe.len() != driver_bytes.len() {
                diffs.push(format!(
                    "PE32 payload size differs (existing={} B, new={} B)",
                    actual_pe.len(),
                    driver_bytes.len()
                ));
            } else {
                diffs.push(format!(
                    "PE32 payload bytes differ (existing sha256={}, new sha256={})",
                    sha256_hex(&sha256(actual_pe)),
                    sha256_hex(&sha256(driver_bytes))
                ));
            }
        }
        None => {
            diffs.push("existing FFS record has no valid EFI_SECTION_PE32 section".to_string());
        }
    }

    if parsed.malformed {
        diffs.push("existing FFS section framing is malformed".to_string());
    }
    if parsed.extra_sections > 0 {
        diffs.push(format!(
            "existing FFS record has {} unexpected extra section(s)",
            parsed.extra_sections
        ));
    }
    if diffs.is_empty() && existing_body != expected_section_payload {
        diffs.push("existing FFS section layout/padding differs".to_string());
    }

    if diffs.is_empty() {
        None
    } else {
        Some(diffs.join("; "))
    }
}

/// Inserts or updates an `EFI_FV_FILETYPE_DRIVER` FFS record in `fv_bytes`
/// without resizing the FV or shifting any unrelated pre-existing file,
/// recomputes FFS and FV header checksums, and enforces full post-write
/// verification and diff-containment gates.
///
/// Idempotent handling when `new_guid` already exists in `fv_bytes`:
/// - Compares the existing FFS record against the driver being installed
///   (record size, PE32 payload bytes, and `EFI_SECTION_DXE_DEPEX` section).
/// - If identical (and the FV verifies valid), returns the unchanged FV with
///   [`FvInsertAction::AlreadyUpToDate`].
/// - If different, removes the old file record and inserts the new one in place
///   (preserving every other file's offset and bytes), recomputes checksums,
///   verifies the full FV and diff-containment gates, and returns
///   [`FvInsertAction::Replaced`].
pub fn insert_driver_in_fv(
    fv_bytes: &[u8],
    driver_bytes: &[u8],
    explicit_guid: Option<[u8; 16]>,
    depex_mode: DepexMode,
) -> Result<(Vec<u8>, FvInsertSummary), String> {
    let fv = parse_standalone_fv_header(fv_bytes)?;
    if !fv.checksum_valid {
        return Err(format!(
            "input FV header checksum is INVALID (stored=0x{:04x}, sum16=0x{:04x})",
            fv.stored_checksum, fv.checksum_sum16
        ));
    }
    let (entries, free_offset, _) = walk_fv_ffs(fv_bytes, &fv)?;

    let (new_guid, guid_source) = match explicit_guid {
        Some(g) => (g, "explicit"),
        None => (derive_driver_guid(driver_bytes), "sha256-derived"),
    };

    let section_payload = wrap_driver_as_sections(driver_bytes, depex_mode)?;
    let ffs_size = FFS_HEADER_SIZE
        .checked_add(section_payload.len())
        .ok_or_else(|| "FFS size overflow".to_string())?;
    if ffs_size > FFS_MAX_SIZE {
        return Err(format!(
            "target FFS size ({ffs_size} B) exceeds 24-bit EFI_FFS_FILE_HEADER.Size limit ({FFS_MAX_SIZE} B)"
        ));
    }
    let alloc_size = align8(ffs_size).ok_or_else(|| "FFS aligned size overflow".to_string())?;
    let alloc_pad = alloc_size - ffs_size;

    let matching_indices: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter_map(|(idx, e)| (e.name_guid == new_guid).then_some(idx))
        .collect();
    if matching_indices.len() > 1 {
        return Err(format!(
            "driver GUID {} appears {} times in FV; refusing ambiguous replacement",
            format_guid(&new_guid),
            matching_indices.len()
        ));
    }

    if let Some(&existing_idx) = matching_indices.first() {
        let existing = &entries[existing_idx];
        if existing.file_type != EFI_FV_FILETYPE_DRIVER {
            return Err(format!(
                "existing FFS entry for GUID {} at 0x{:x} has file_type=0x{:02x}, expected 0x{:02x} (EFI_FV_FILETYPE_DRIVER)",
                format_guid(&new_guid),
                existing.offset,
                existing.file_type,
                EFI_FV_FILETYPE_DRIVER
            ));
        }

        let diff_reason = compare_existing_driver_record(
            fv_bytes,
            existing,
            ffs_size,
            &section_payload,
            driver_bytes,
            depex_mode,
        );

        let Some(reason) = diff_reason else {
            // Identical record already present: enforce full FV verification gate unchanged.
            let ver = verify_fv(fv_bytes)?;
            if !ver.overall_valid {
                return Err(format!(
                    "existing FV verification failed while checking up-to-date driver: {}",
                    ver.errors.join("; ")
                ));
            }
            let out = fv_bytes.to_vec();
            let diff = diff_fvs(fv_bytes, &out, false)?;
            if !(diff.fv_len_equal && diff.offsets_equal && diff.changed_bytes == 0) {
                return Err(
                    "internal error: already-up-to-date FV diff check reported unexpected changes"
                        .to_string(),
                );
            }
            let remaining_free = fv.fv_length.saturating_sub(free_offset);
            let summary = FvInsertSummary {
                action: FvInsertAction::AlreadyUpToDate,
                replaced_offset: None,
                replaced_size: None,
                replacement_reason: None,
                guid: new_guid,
                guid_string: format_guid(&new_guid),
                guid_source,
                depex_mode,
                depex_raw_bytes: depex_mode.raw_bytes(),
                depex_aligned_bytes: depex_mode.aligned_bytes(),
                append_offset: existing.offset,
                pre_align_gap: 0,
                ffs_size: existing.size,
                body_size: section_payload.len(),
                driver_size: driver_bytes.len(),
                alloc_size,
                alloc_pad,
                free_before: remaining_free,
                free_after: remaining_free,
                ffs_header_checksum: existing.stored_header_checksum,
                ffs_file_checksum: existing.stored_file_checksum,
                fv_header_checksum: fv.stored_checksum,
                fv_header_sum16: fv.checksum_sum16,
                changed_bytes: 0,
                changed_runs: 0,
                patched_sha256: sha256_hex(&sha256(&out)),
            };
            return Ok((out, summary));
        };

        // Differing record with same GUID: remove old file record and insert new one.
        let old_offset = existing.offset;
        let old_size = existing.size;
        let old_aligned_end = existing.aligned_end;
        let old_slot_len = old_aligned_end
            .checked_sub(old_offset)
            .ok_or_else(|| format!("invalid existing FFS slot bounds at 0x{old_offset:x}"))?;
        if old_aligned_end > fv.fv_length {
            return Err(format!(
                "existing FFS aligned_end 0x{old_aligned_end:x} exceeds FvLength 0x{:x}",
                fv.fv_length
            ));
        }

        let raw_state = if fv.erase_polarity != 0 {
            !FFS_DEFAULT_STATE
        } else {
            FFS_DEFAULT_STATE
        };
        let (new_ffs, inner_pad) = build_ffs_24(
            &section_payload,
            ffs_size,
            &new_guid,
            EFI_FV_FILETYPE_DRIVER,
            FFS_DEFAULT_ATTRIBUTES,
            raw_state,
        )?;
        if inner_pad != 0 || new_ffs.len() != ffs_size {
            return Err("internal FFS builder length mismatch".to_string());
        }

        let mut out = fv_bytes.to_vec();
        let is_last_entry = existing_idx + 1 == entries.len();
        let (new_offset, pre_align_gap, free_before, free_after, allowed_ranges) = if is_last_entry
        {
            let free_before = fv.fv_length.saturating_sub(free_offset);
            let available_free = fv.fv_length.saturating_sub(old_offset);
            if alloc_size > available_free {
                let deficit = alloc_size - available_free;
                return Err(format!(
                    "ABORT [size-gate]: insufficient free space in FV to replace driver at 0x{old_offset:x} (depex={}): \
                     ffs_size={ffs_size} B (header={FFS_HEADER_SIZE} + depex_aligned={} + pe32_sec={}), \
                     aligned_alloc={alloc_size} B > available_free={available_free} B (deficit={deficit} bytes)",
                    depex_mode.as_str(),
                    depex_mode.aligned_bytes(),
                    EFI_SECTION_HEADER_SIZE + driver_bytes.len()
                ));
            }
            let write_end = old_offset
                .checked_add(alloc_size)
                .ok_or_else(|| "FV replace write end overflow".to_string())?;
            if write_end > old_aligned_end {
                let non_erased = fv_bytes[old_aligned_end..write_end]
                    .iter()
                    .filter(|&&b| b != fv.erase_byte)
                    .count();
                if non_erased > 0 {
                    return Err(format!(
                        "trailing free space [0x{old_aligned_end:x}, 0x{write_end:x}) contains {non_erased} non-erased byte(s) (expected 0x{:02x})",
                        fv.erase_byte
                    ));
                }
            }
            out[old_offset..old_aligned_end].fill(fv.erase_byte);
            out[old_offset..old_offset + ffs_size].copy_from_slice(&new_ffs);
            if alloc_pad > 0 {
                out[old_offset + ffs_size..write_end].fill(0u8);
            }
            let free_after = fv.fv_length.saturating_sub(write_end);
            (
                old_offset,
                0usize,
                free_before,
                free_after,
                vec![(old_offset, old_aligned_end.max(write_end))],
            )
        } else if alloc_size == old_slot_len {
            let free_before = fv.fv_length.saturating_sub(free_offset);
            out[old_offset..old_aligned_end].fill(fv.erase_byte);
            out[old_offset..old_offset + ffs_size].copy_from_slice(&new_ffs);
            if alloc_pad > 0 {
                out[old_offset + ffs_size..old_aligned_end].fill(0u8);
            }
            (
                old_offset,
                0usize,
                free_before,
                free_before,
                vec![(old_offset, old_aligned_end)],
            )
        } else if alloc_size < old_slot_len && old_slot_len - alloc_size >= FFS_HEADER_SIZE {
            let free_before = fv.fv_length.saturating_sub(free_offset);
            let rem_pad_len = old_slot_len - alloc_size;
            let pad_payload = vec![fv.erase_byte; rem_pad_len - FFS_HEADER_SIZE];
            let (pad_ffs, pad_inner) = build_ffs_24(
                &pad_payload,
                rem_pad_len,
                &[0u8; 16],
                EFI_FV_FILETYPE_FFS_PAD,
                FFS_DEFAULT_ATTRIBUTES,
                raw_state,
            )?;
            if pad_inner != 0 || pad_ffs.len() != rem_pad_len {
                return Err("internal FFS PAD builder length mismatch".to_string());
            }
            out[old_offset..old_aligned_end].fill(fv.erase_byte);
            out[old_offset..old_offset + ffs_size].copy_from_slice(&new_ffs);
            if alloc_pad > 0 {
                out[old_offset + ffs_size..old_offset + alloc_size].fill(0u8);
            }
            out[old_offset + alloc_size..old_aligned_end].copy_from_slice(&pad_ffs);
            (
                old_offset,
                0usize,
                free_before,
                free_before,
                vec![(old_offset, old_aligned_end)],
            )
        } else {
            // Non-last entry does not fit cleanly into its old slot without shifting
            // subsequent files: convert the old record into a valid FFS_PAD file so
            // all subsequent file offsets/alignments stay intact, and append the new
            // driver into trailing erased free space.
            let pad_payload = vec![fv.erase_byte; old_slot_len - FFS_HEADER_SIZE];
            let (pad_ffs, pad_inner) = build_ffs_24(
                &pad_payload,
                old_slot_len,
                &[0u8; 16],
                EFI_FV_FILETYPE_FFS_PAD,
                FFS_DEFAULT_ATTRIBUTES,
                raw_state,
            )?;
            if pad_inner != 0 || pad_ffs.len() != old_slot_len {
                return Err("internal FFS PAD builder length mismatch".to_string());
            }

            let raw_free_start = free_offset;
            let append_offset =
                align8(raw_free_start).ok_or_else(|| "append offset overflow".to_string())?;
            let pre_gap = append_offset - raw_free_start;
            let remaining_free = fv.fv_length.saturating_sub(append_offset);
            if alloc_size > remaining_free {
                let deficit = alloc_size - remaining_free;
                return Err(format!(
                    "ABORT [size-gate]: insufficient trailing free space in FV at 0x{append_offset:x} to replace non-last driver (depex={}): \
                     ffs_size={ffs_size} B (header={FFS_HEADER_SIZE} + depex_aligned={} + pe32_sec={}), \
                     aligned_alloc={alloc_size} B > remaining_free={remaining_free} B (deficit={deficit} bytes)",
                    depex_mode.as_str(),
                    depex_mode.aligned_bytes(),
                    EFI_SECTION_HEADER_SIZE + driver_bytes.len()
                ));
            }
            let write_end = append_offset
                .checked_add(alloc_size)
                .ok_or_else(|| "FV write end overflow".to_string())?;
            let non_erased = fv_bytes[raw_free_start..write_end]
                .iter()
                .filter(|&&b| b != fv.erase_byte)
                .count();
            if non_erased > 0 {
                return Err(format!(
                    "trailing free space [0x{raw_free_start:x}, 0x{write_end:x}) contains {non_erased} non-erased byte(s) (expected 0x{:02x})",
                    fv.erase_byte
                ));
            }

            out[old_offset..old_aligned_end].copy_from_slice(&pad_ffs);
            if pre_gap > 0 {
                out[raw_free_start..append_offset].fill(0u8);
            }
            out[append_offset..append_offset + ffs_size].copy_from_slice(&new_ffs);
            if alloc_pad > 0 {
                out[append_offset + ffs_size..write_end].fill(0u8);
            }
            (
                append_offset,
                pre_gap,
                remaining_free,
                remaining_free - alloc_size,
                vec![(old_offset, old_aligned_end), (raw_free_start, write_end)],
            )
        };

        // Recompute 16-bit FV header checksum and verify sum16 == 0.
        let new_fv_chk = compute_fv_header_checksum16(&out[..fv.header_length])?;
        out[0x32..0x34].copy_from_slice(&new_fv_chk.to_le_bytes());
        let (sum16, ok16) = verify_fv_header_checksum16(&out[..fv.header_length])?;
        if !ok16 {
            return Err(format!(
                "post-replace FV header checksum verification failed (sum16=0x{sum16:04x})"
            ));
        }

        // Verify the newly written FFS record itself.
        let parsed_new = parse_ffs_24(&new_ffs, new_offset, fv.erase_polarity)?;
        if !parsed_new.overall_valid {
            return Err("post-replace FFS file checksum verification failed".to_string());
        }

        // Full FV verification (header checksum, every FFS entry checksum, trailing erased bytes).
        let ver = verify_fv(&out)?;
        if !ver.overall_valid {
            return Err(format!(
                "post-replace FV verification failed: {}",
                ver.errors.join("; ")
            ));
        }

        // Verify the replaced driver record is unique, placed at `new_offset`, and matches exactly.
        let replaced_matches: Vec<&FfsFileInfo> = ver
            .entries
            .iter()
            .filter(|e| e.name_guid == new_guid)
            .collect();
        if replaced_matches.len() != 1 || replaced_matches[0].offset != new_offset {
            return Err(format!(
                "post-replace verification failed: expected 1 driver record for {} at 0x{new_offset:x}, found {}",
                format_guid(&new_guid),
                replaced_matches.len()
            ));
        }
        if let Some(post_diff) = compare_existing_driver_record(
            &out,
            replaced_matches[0],
            ffs_size,
            &section_payload,
            driver_bytes,
            depex_mode,
        ) {
            return Err(format!(
                "post-replace driver record verification failed: {post_diff}"
            ));
        }

        // Verify every unrelated pre-existing file kept its exact offset, size, GUID, and bytes.
        for (idx, orig_entry) in entries.iter().enumerate() {
            if idx == existing_idx {
                continue;
            }
            let preserved = ver.entries.iter().any(|e| {
                e.offset == orig_entry.offset
                    && e.size == orig_entry.size
                    && e.name_guid == orig_entry.name_guid
                    && e.file_type == orig_entry.file_type
            });
            if !preserved {
                return Err(format!(
                    "post-replace FV gate failed: unrelated pre-existing entry[{idx}] ({} @ 0x{:x}) was shifted or altered",
                    format_guid(&orig_entry.name_guid),
                    orig_entry.offset
                ));
            }
            let end = orig_entry.offset + orig_entry.size;
            if out[orig_entry.offset..end] != fv_bytes[orig_entry.offset..end] {
                return Err(format!(
                    "post-replace FV gate failed: unrelated pre-existing entry[{idx}] ({} @ 0x{:x}) bytes changed",
                    format_guid(&orig_entry.name_guid),
                    orig_entry.offset
                ));
            }
        }

        // Diff containment gate: length equal, >0 bytes changed, all changes inside allowed spans.
        let diff = diff_fvs(fv_bytes, &out, false)?;
        if !diff.fv_len_equal {
            return Err(format!(
                "post-replace FV diff gate failed: FV length changed ({} -> {})",
                diff.len_a, diff.len_b
            ));
        }
        if diff.changed_bytes == 0 {
            return Err("post-replace FV diff gate failed: zero bytes changed".to_string());
        }
        for &(run_start, run_len) in &diff.runs {
            let run_end = run_start + run_len;
            let in_hdr_chk = run_start >= 0x32 && run_end <= 0x34;
            let in_allowed = allowed_ranges
                .iter()
                .any(|&(a_start, a_end)| run_start >= a_start && run_end <= a_end);
            if !(in_hdr_chk || in_allowed) {
                return Err(format!(
                    "post-replace FV diff gate failed: changed run [0x{run_start:08x}, 0x{run_end:08x}) outside allowed replacement ranges {allowed_ranges:x?} and FV header checksum [0x32, 0x34)"
                ));
            }
        }

        let patched_sha256 = sha256_hex(&sha256(&out));
        let summary = FvInsertSummary {
            action: FvInsertAction::Replaced,
            replaced_offset: Some(old_offset),
            replaced_size: Some(old_size),
            replacement_reason: Some(reason),
            guid: new_guid,
            guid_string: format_guid(&new_guid),
            guid_source,
            depex_mode,
            depex_raw_bytes: depex_mode.raw_bytes(),
            depex_aligned_bytes: depex_mode.aligned_bytes(),
            append_offset: new_offset,
            pre_align_gap,
            ffs_size,
            body_size: section_payload.len(),
            driver_size: driver_bytes.len(),
            alloc_size,
            alloc_pad,
            free_before,
            free_after,
            ffs_header_checksum: parsed_new.stored_header_checksum,
            ffs_file_checksum: parsed_new.stored_file_checksum,
            fv_header_checksum: new_fv_chk,
            fv_header_sum16: sum16,
            changed_bytes: diff.changed_bytes,
            changed_runs: diff.runs.len(),
            patched_sha256,
        };
        return Ok((out, summary));
    }

    let raw_free_start = free_offset;
    let append_offset = align8(raw_free_start).ok_or_else(|| "append offset overflow".to_string())?;
    let pre_align_gap = append_offset - raw_free_start;
    let remaining_free = fv.fv_length.saturating_sub(append_offset);

    if alloc_size > remaining_free {
        let deficit = alloc_size - remaining_free;
        return Err(format!(
            "ABORT [size-gate]: insufficient trailing free space in FV at 0x{append_offset:x} (depex={}): \
             ffs_size={ffs_size} B (header={FFS_HEADER_SIZE} + depex_aligned={} + pe32_sec={}), \
             aligned_alloc={alloc_size} B > remaining_free={remaining_free} B (deficit={deficit} bytes)",
            depex_mode.as_str(),
            depex_mode.aligned_bytes(),
            EFI_SECTION_HEADER_SIZE + driver_bytes.len()
        ));
    }

    let write_end = append_offset
        .checked_add(alloc_size)
        .ok_or_else(|| "FV write end overflow".to_string())?;
    let non_erased = fv_bytes[raw_free_start..write_end]
        .iter()
        .filter(|&&b| b != fv.erase_byte)
        .count();
    if non_erased > 0 {
        return Err(format!(
            "trailing free space [0x{raw_free_start:x}, 0x{write_end:x}) contains {non_erased} non-erased byte(s) (expected 0x{:02x})",
            fv.erase_byte
        ));
    }

    let raw_state = if fv.erase_polarity != 0 {
        !FFS_DEFAULT_STATE
    } else {
        FFS_DEFAULT_STATE
    };

    let (new_ffs, inner_pad) = build_ffs_24(
        &section_payload,
        ffs_size,
        &new_guid,
        EFI_FV_FILETYPE_DRIVER,
        FFS_DEFAULT_ATTRIBUTES,
        raw_state,
    )?;
    if inner_pad != 0 || new_ffs.len() != ffs_size {
        return Err("internal FFS builder length mismatch".to_string());
    }

    let mut out = fv_bytes.to_vec();
    if pre_align_gap > 0 {
        out[raw_free_start..append_offset].fill(0u8);
    }
    out[append_offset..append_offset + ffs_size].copy_from_slice(&new_ffs);
    if alloc_pad > 0 {
        out[append_offset + ffs_size..write_end].fill(0u8);
    }

    // Recompute 16-bit FV header checksum and verify sum16 == 0.
    let new_fv_chk = compute_fv_header_checksum16(&out[..fv.header_length])?;
    out[0x32..0x34].copy_from_slice(&new_fv_chk.to_le_bytes());
    let (sum16, ok16) = verify_fv_header_checksum16(&out[..fv.header_length])?;
    if !ok16 {
        return Err(format!(
            "post-write FV header checksum verification failed (sum16=0x{sum16:04x})"
        ));
    }

    // Verify the inserted FFS record itself.
    let parsed_new = parse_ffs_24(&new_ffs, append_offset, fv.erase_polarity)?;
    if !parsed_new.overall_valid {
        return Err("post-write inserted FFS file checksum verification failed".to_string());
    }

    // Full FV verification (header checksum, every FFS entry checksum, trailing erased bytes).
    let ver = verify_fv(&out)?;
    if !ver.overall_valid {
        return Err(format!(
            "post-write FV verification failed: {}",
            ver.errors.join("; ")
        ));
    }

    // Diff containment gate (exact equivalent of apply.ps1 Step 5).
    let diff = diff_fvs(fv_bytes, &out, true)?;
    if !(diff.fv_len_equal && diff.pre_existing_equal && diff.append_intact) {
        return Err(format!(
            "post-write FV diff gate failed: fv_len_equal={}, pre_existing_equal={}, append_intact={}",
            diff.fv_len_equal, diff.pre_existing_equal, diff.append_intact
        ));
    }
    if diff.changed_bytes == 0 {
        return Err("post-write FV diff gate failed: zero bytes changed".to_string());
    }
    for &(run_start, run_len) in &diff.runs {
        let run_end = run_start + run_len;
        let in_hdr_chk = run_start >= 0x32 && run_end <= 0x34;
        let in_append = run_start >= raw_free_start && run_end <= fv.fv_length;
        if !(in_hdr_chk || in_append) {
            return Err(format!(
                "post-write FV diff gate failed: changed run [0x{run_start:08x}, 0x{run_end:08x}) outside allowed append range [0x{raw_free_start:08x}, 0x{:08x}) and FV header checksum [0x32, 0x34)",
                fv.fv_length
            ));
        }
    }

    let patched_sha256 = sha256_hex(&sha256(&out));
    let summary = FvInsertSummary {
        action: FvInsertAction::Inserted,
        replaced_offset: None,
        replaced_size: None,
        replacement_reason: None,
        guid: new_guid,
        guid_string: format_guid(&new_guid),
        guid_source,
        depex_mode,
        depex_raw_bytes: depex_mode.raw_bytes(),
        depex_aligned_bytes: depex_mode.aligned_bytes(),
        append_offset,
        pre_align_gap,
        ffs_size,
        body_size: section_payload.len(),
        driver_size: driver_bytes.len(),
        alloc_size,
        alloc_pad,
        free_before: remaining_free,
        free_after: remaining_free - alloc_size,
        ffs_header_checksum: parsed_new.stored_header_checksum,
        ffs_file_checksum: parsed_new.stored_file_checksum,
        fv_header_checksum: new_fv_chk,
        fv_header_sum16: sum16,
        changed_bytes: diff.changed_bytes,
        changed_runs: diff.runs.len(),
        patched_sha256,
    };

    Ok((out, summary))
}

/// Splices `patched_fv` back into a copy of `orig_image` at `fv_offset`,
/// validates byte-exact equality everywhere outside `[fv_offset, fv_offset + fv_length)`,
/// verifies the re-extracted spliced FV, and validates every enclosing outer FV.
pub fn splice_fv_into_image(
    orig_image: &[u8],
    fv_offset: usize,
    patched_fv: &[u8],
) -> Result<(Vec<u8>, FvSpliceSummary), String> {
    let orig_fv = parse_fv_header_at(orig_image, fv_offset)?;
    if patched_fv.len() != orig_fv.fv_length {
        return Err(format!(
            "patched FV length ({} B) does not match original FV length at 0x{fv_offset:x} ({} B)",
            patched_fv.len(),
            orig_fv.fv_length
        ));
    }
    let new_fv = parse_standalone_fv_header(patched_fv)?;
    if new_fv.fv_length != orig_fv.fv_length {
        return Err(format!(
            "patched FV header FvLength ({}) != original FvLength ({})",
            new_fv.fv_length, orig_fv.fv_length
        ));
    }
    if !new_fv.checksum_valid {
        return Err(format!(
            "patched FV header checksum is INVALID (stored=0x{:04x}, sum16=0x{:04x})",
            new_fv.stored_checksum, new_fv.checksum_sum16
        ));
    }

    let fv_end = fv_offset
        .checked_add(orig_fv.fv_length)
        .ok_or_else(|| "splice end overflow".to_string())?;
    let mut spliced = orig_image.to_vec();
    spliced[fv_offset..fv_end].copy_from_slice(patched_fv);

    if spliced.len() != orig_image.len() {
        return Err(format!(
            "spliced image length mismatch: {} != {}",
            spliced.len(),
            orig_image.len()
        ));
    }
    compare_buffers_exact(&orig_image[..fv_offset], &spliced[..fv_offset])
        .map_err(|mm| format!("byte mismatch before spliced FV region: {mm}"))?;
    compare_buffers_exact(&orig_image[fv_end..], &spliced[fv_end..])
        .map_err(|mm| format!("byte mismatch after spliced FV region: {mm}"))?;
    compare_buffers_exact(patched_fv, &spliced[fv_offset..fv_end])
        .map_err(|mm| format!("spliced FV slice does not match patched FV: {mm}"))?;

    // Re-verify the FV directly from the spliced image.
    let reverify = verify_fv(&spliced[fv_offset..fv_end])?;
    if !reverify.overall_valid {
        return Err(format!(
            "re-extracted spliced FV failed verification: {}",
            reverify.errors.join("; ")
        ));
    }

    // Verify any enclosing outer FFS2/FFS3 FV (e.g., B660 F35 FV #7 enclosing FV #8).
    let mut enclosing_fvs_verified = 0usize;
    for candidate in scan_image_fvs(&spliced) {
        let c_start = candidate.header.offset;
        let c_end = c_start.saturating_add(candidate.header.fv_length);
        if c_start < fv_offset && fv_end <= c_end && candidate.header.is_ffs() {
            let outer_ver = verify_fv(&spliced[c_start..c_end])?;
            if !outer_ver.overall_valid {
                return Err(format!(
                    "enclosing outer FV at 0x{c_start:08x}..0x{c_end:08x} became INVALID after splice: {}",
                    outer_ver.errors.join("; ")
                ));
            }
            enclosing_fvs_verified += 1;
        }
    }

    let inside_changed_bytes = orig_image[fv_offset..fv_end]
        .iter()
        .zip(patched_fv.iter())
        .filter(|(a, b)| a != b)
        .count();

    let summary = FvSpliceSummary {
        fv_offset,
        fv_length: orig_fv.fv_length,
        image_length: spliced.len(),
        inside_changed_bytes,
        enclosing_fvs_verified,
        orig_sha256: sha256_hex(&sha256(orig_image)),
        spliced_sha256: sha256_hex(&sha256(&spliced)),
    };
    Ok((spliced, summary))
}

/// Builds a spec-compliant synthetic UEFI Firmware Volume (used in unit tests).
pub fn build_synthetic_fv(
    fv_size: usize,
    block_size: usize,
    ffs_files: &[Vec<u8>],
    erase_polarity: u8,
    ext_header_guid: Option<[u8; 16]>,
) -> Result<Vec<u8>, String> {
    if block_size == 0 || !fv_size.is_multiple_of(block_size) {
        return Err("fv_size must be a positive multiple of block_size".to_string());
    }
    let num_blocks = u32::try_from(fv_size / block_size)
        .map_err(|_| "num_blocks overflow".to_string())?;
    let block_size_u32 =
        u32::try_from(block_size).map_err(|_| "block_size overflow".to_string())?;
    let erase_byte = if erase_polarity != 0 { 0xFF } else { 0x00 };
    let mut fv = vec![erase_byte; fv_size];

    let header_length = FV_FIXED_HEADER_SIZE + 16; // 2 BlockMap entries: (num_blocks, block_size), (0, 0)
    let attributes: u32 = if erase_polarity != 0 {
        0x0004_FEFF
    } else {
        0x0004_FEFF & !EFI_FVB2_ERASE_POLARITY
    };

    let mut ext_offset = 0u16;
    let mut cursor = align8(header_length).ok_or_else(|| "cursor overflow".to_string())?;
    if let Some(ext_guid) = ext_header_guid {
        ext_offset = (header_length + FFS_HEADER_SIZE) as u16;
        let mut ext_bytes = Vec::with_capacity(FV_EXT_HEADER_MIN_SIZE);
        ext_bytes.extend_from_slice(&ext_guid);
        ext_bytes.extend_from_slice(&(FV_EXT_HEADER_MIN_SIZE as u32).to_le_bytes());
        let pad_state = if erase_polarity != 0 {
            !FFS_DEFAULT_STATE
        } else {
            FFS_DEFAULT_STATE
        };
        let ext_pad_size = FFS_HEADER_SIZE + ext_bytes.len();
        let (ext_pad_ffs, _) = build_ffs_24(
            &ext_bytes,
            ext_pad_size,
            &[0u8; 16],
            EFI_FV_FILETYPE_FFS_PAD,
            0x00,
            pad_state,
        )?;
        fv[header_length..header_length + ext_pad_size].copy_from_slice(&ext_pad_ffs);
        cursor = align8(ext_offset as usize + FV_EXT_HEADER_MIN_SIZE)
            .ok_or_else(|| "ext cursor overflow".to_string())?;
    }

    // Assemble fixed 56-byte header + 16-byte BlockMap
    let mut hdr = vec![0u8; header_length];
    hdr[0x10..0x20].copy_from_slice(&EFI_FIRMWARE_FILE_SYSTEM2_GUID);
    hdr[0x20..0x28].copy_from_slice(&(fv_size as u64).to_le_bytes());
    hdr[0x28..0x2C].copy_from_slice(&FV_SIGNATURE);
    hdr[0x2C..0x30].copy_from_slice(&attributes.to_le_bytes());
    hdr[0x30..0x32].copy_from_slice(&(header_length as u16).to_le_bytes());
    hdr[0x32..0x34].copy_from_slice(&0u16.to_le_bytes());
    hdr[0x34..0x36].copy_from_slice(&ext_offset.to_le_bytes());
    hdr[0x36] = 0x00;
    hdr[0x37] = FV_REVISION;
    hdr[0x38..0x3C].copy_from_slice(&num_blocks.to_le_bytes());
    hdr[0x3C..0x40].copy_from_slice(&block_size_u32.to_le_bytes());
    hdr[0x40..0x48].fill(0u8); // {0, 0} terminator

    let chk = compute_fv_header_checksum16(&hdr)?;
    hdr[0x32..0x34].copy_from_slice(&chk.to_le_bytes());
    fv[..header_length].copy_from_slice(&hdr);

    for blob in ffs_files {
        cursor = align8(cursor).ok_or_else(|| "cursor align overflow".to_string())?;
        let end = cursor
            .checked_add(blob.len())
            .ok_or_else(|| "synthetic FV overflow".to_string())?;
        if end > fv_size {
            return Err("synthetic FFS files exceed synthetic FV capacity".to_string());
        }
        fv[cursor..end].copy_from_slice(blob);
        cursor = align8(end).ok_or_else(|| "cursor align overflow".to_string())?;
    }

    Ok(fv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn sample_driver_bytes(len: usize, seed: u8) -> Vec<u8> {
        let mut out = vec![0u8; len];
        out[0] = b'M';
        out[1] = b'Z';
        for (i, b) in out.iter_mut().enumerate().skip(2) {
            *b = ((i.wrapping_mul(23)).wrapping_add(seed as usize) & 0xFF) as u8;
        }
        out
    }

    fn make_test_fv(fv_size: usize, erase_polarity: u8, ext_guid: Option<[u8; 16]>) -> Vec<u8> {
        let g1 = parse_guid("11111111-2222-3333-4444-555555555551").unwrap();
        let g2 = parse_guid("11111111-2222-3333-4444-555555555552").unwrap();
        let g3 = parse_guid("11111111-2222-3333-4444-555555555553").unwrap();
        let state = if erase_polarity != 0 {
            !FFS_DEFAULT_STATE
        } else {
            FFS_DEFAULT_STATE
        };
        let p1 = build_ffs_24(&[0u8; 16], 40, &[0u8; 16], EFI_FV_FILETYPE_FFS_PAD, 0x00, state)
            .unwrap()
            .0;
        let d1_sec = wrap_driver_as_sections(&sample_driver_bytes(400, 1), DepexMode::None).unwrap();
        let d1 = build_ffs_24(&d1_sec, 517, &g1, EFI_FV_FILETYPE_DRIVER, 0x00, state)
            .unwrap()
            .0;
        let d2_sec = wrap_driver_as_sections(&sample_driver_bytes(600, 2), DepexMode::Sfs).unwrap();
        let d2 = build_ffs_24(&d2_sec, 768, &g2, EFI_FV_FILETYPE_DRIVER, 0x00, state)
            .unwrap()
            .0;
        let d3_sec = wrap_driver_as_sections(&sample_driver_bytes(500, 3), DepexMode::None).unwrap();
        let d3 = build_ffs_24(
            &d3_sec,
            640,
            &g3,
            EFI_FV_FILETYPE_DRIVER,
            FFS_ATTRIB_CHECKSUM,
            state,
        )
        .unwrap()
        .0;
        build_synthetic_fv(fv_size, 4096, &[p1, d1, d2, d3], erase_polarity, ext_guid).unwrap()
    }

    #[test]
    fn guid_parse_and_format_round_trip_matches_uefi_constants() {
        assert_eq!(
            format_guid(&EFI_FIRMWARE_FILE_SYSTEM2_GUID),
            "8c8ce578-8a3d-4f1c-9935-896185c32dd3"
        );
        assert_eq!(
            parse_guid("8c8ce578-8a3d-4f1c-9935-896185c32dd3").unwrap(),
            EFI_FIRMWARE_FILE_SYSTEM2_GUID
        );
        assert_eq!(
            format_guid(&EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID),
            "964e5b22-6459-11d2-8e39-00a0c969723b"
        );
        assert_eq!(
            parse_guid("{964E5B22-6459-11D2-8E39-00A0C969723B}").unwrap(),
            EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID
        );
        assert!(parse_guid("not-a-guid").is_err());
    }

    #[test]
    fn extract_insert_verify_diff_and_splice_round_trip_sfs_and_none() {
        for (polarity, ext_guid, depex_mode) in [
            (1u8, None, DepexMode::Sfs),
            (
                1u8,
                Some(parse_guid("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap()),
                DepexMode::Sfs,
            ),
            (0u8, None, DepexMode::None),
        ] {
            let fv = make_test_fv(16384, polarity, ext_guid);
            let mut rom = vec![0xFFu8; 0x10000];
            let fv_off = 0x6000usize;
            rom[fv_off..fv_off + fv.len()].copy_from_slice(&fv);

            // Scan & auto-locate
            let found = find_target_dxe_fv(&rom, 1024, None).expect("find DXE FV");
            assert_eq!(found.header.offset, fv_off);
            assert_eq!(found.header.fv_length, 16384);

            // Extract
            let (extracted, hdr) = extract_fv(&rom, fv_off).expect("extract FV");
            assert_eq!(extracted, fv);
            assert!(hdr.checksum_valid);

            // Insert driver
            let drv = sample_driver_bytes(600, 99);
            let explicit = parse_guid("11111111-2222-3333-4444-555555555559").unwrap();
            let (patched_fv, summary) =
                insert_driver_in_fv(&extracted, &drv, Some(explicit), depex_mode)
                    .expect("insert driver in FV");
            assert_eq!(patched_fv.len(), extracted.len());
            assert_eq!(summary.guid, explicit);
            assert_eq!(summary.fv_header_sum16, 0);
            assert_eq!(summary.depex_aligned_bytes, depex_mode.aligned_bytes());

            // Verify sections of inserted FFS entry
            let inserted_body = &patched_fv
                [summary.append_offset + FFS_HEADER_SIZE..summary.append_offset + summary.ffs_size];
            if depex_mode == DepexMode::Sfs {
                assert_eq!(&inserted_body[..22], &build_dxe_depex_section(&EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID));
                assert_eq!(&inserted_body[22..24], &[0u8, 0u8]);
                assert_eq!(inserted_body[24 + 3], EFI_SECTION_PE32);
                assert_eq!(&inserted_body[24 + 4..], drv.as_slice());
            } else {
                assert_eq!(inserted_body[3], EFI_SECTION_PE32);
                assert_eq!(&inserted_body[4..], drv.as_slice());
            }

            // Diff
            let diff = diff_fvs(&extracted, &patched_fv, true).expect("diff FVs");
            assert!(diff.fv_len_equal);
            assert!(diff.pre_existing_equal);
            assert!(diff.append_intact);
            assert!(diff.layout_intact);
            assert_eq!(diff.count_b, diff.count_a + 1);

            // Splice back & validate
            let (spliced, splice_sum) =
                splice_fv_into_image(&rom, fv_off, &patched_fv).expect("splice FV");
            assert_eq!(spliced.len(), rom.len());
            assert_eq!(&spliced[..fv_off], &rom[..fv_off]);
            assert_eq!(&spliced[fv_off + fv.len()..], &rom[fv_off + fv.len()..]);
            assert_eq!(&spliced[fv_off..fv_off + fv.len()], patched_fv.as_slice());
            assert!(splice_sum.inside_changed_bytes > 0);
        }
    }

    #[test]
    fn insert_enforces_size_gate_duplicate_guid_and_erased_space() {
        // Tiny 4096 B FV -> small free space; oversized driver must fail with exact deficit
        let tight_fv = make_test_fv(4096, 1, None);
        let huge_drv = sample_driver_bytes(3500, 7);
        let err = insert_driver_in_fv(&tight_fv, &huge_drv, None, DepexMode::Sfs)
            .expect_err("oversized driver must fail size gate");
        assert!(err.contains("ABORT [size-gate]"), "err: {err}");
        assert!(err.contains("deficit="), "err: {err}");

        // Duplicate GUID matching an existing non-last driver with differing content is replaced cleanly
        let fv = make_test_fv(16384, 1, None);
        let drv = sample_driver_bytes(512, 5);
        let dup_guid = parse_guid("11111111-2222-3333-4444-555555555551").unwrap();
        let (replaced, rep_sum) = insert_driver_in_fv(&fv, &drv, Some(dup_guid), DepexMode::Sfs)
            .expect("differing driver with existing GUID must be replaced cleanly");
        assert_eq!(rep_sum.action, FvInsertAction::Replaced);
        assert!(rep_sum.changed_bytes > 0);
        assert!(verify_fv(&replaced).unwrap().overall_valid);

        // Re-inserting the exact same driver after replacement reports AlreadyUpToDate with 0 changed bytes
        let (recheck, recheck_sum) =
            insert_driver_in_fv(&replaced, &drv, Some(dup_guid), DepexMode::Sfs)
                .expect("identical driver must be treated as already up to date");
        assert_eq!(recheck_sum.action, FvInsertAction::AlreadyUpToDate);
        assert_eq!(recheck_sum.changed_bytes, 0);
        assert_eq!(recheck, replaced);

        // Second insert of the exact same driver without explicit GUID is idempotent (AlreadyUpToDate)
        let (patched1, sum1) = insert_driver_in_fv(&fv, &drv, None, DepexMode::Sfs).unwrap();
        assert_eq!(sum1.action, FvInsertAction::Inserted);
        let (patched2, sum2) = insert_driver_in_fv(&patched1, &drv, None, DepexMode::Sfs)
            .expect("identical sha256-derived GUID must succeed as already up to date");
        assert_eq!(sum2.action, FvInsertAction::AlreadyUpToDate);
        assert_eq!(sum2.changed_bytes, 0);
        assert_eq!(patched2, patched1);

        // Same driver bytes with a different DEPEX mode replaces the existing record in place
        let (patched_none, sum_none) = insert_driver_in_fv(&patched1, &drv, None, DepexMode::None)
            .expect("differing DEPEX section must replace existing record");
        assert_eq!(sum_none.action, FvInsertAction::Replaced);
        assert!(sum_none.changed_bytes > 0);
        assert!(
            sum_none
                .replacement_reason
                .as_deref()
                .is_some_and(|r| r.contains("DEPEX"))
        );
        assert!(verify_fv(&patched_none).unwrap().overall_valid);

        // Colliding with a non-driver entry (FFS_PAD with all-zero GUID) is still refused
        let pad_err = insert_driver_in_fv(&fv, &drv, Some([0u8; 16]), DepexMode::Sfs)
            .expect_err("non-driver FFS entry must never be overwritten");
        assert!(pad_err.contains("file_type="), "err: {pad_err}");

        // Non-erased byte in trailing space must be refused
        let mut dirty = fv.clone();
        let last = dirty.len() - 1;
        dirty[last] = 0x00;
        let ver = verify_fv(&dirty).unwrap();
        assert!(!ver.overall_valid);
        assert!(ver.errors.iter().any(|e| e.contains("non-erased")));
        // Even an otherwise-identical driver must fail verification if trailing space is dirty
        let mut dirty_patched = patched1.clone();
        let last_p = dirty_patched.len() - 1;
        dirty_patched[last_p] = 0x00;
        let dirty_err = insert_driver_in_fv(&dirty_patched, &drv, None, DepexMode::Sfs)
            .expect_err("dirty trailing space must still fail verification gate");
        assert!(dirty_err.contains("non-erased"), "err: {dirty_err}");
    }

    #[test]
    fn verify_detects_corrupted_fv_header_and_ffs_checksums() {
        let fv = make_test_fv(16384, 1, None);
        assert!(verify_fv(&fv).unwrap().overall_valid);

        let mut bad_fv_chk = fv.clone();
        bad_fv_chk[0x32] ^= 0x01;
        let rep = verify_fv(&bad_fv_chk).unwrap();
        assert!(!rep.overall_valid);
        assert!(rep.errors.iter().any(|e| e.contains("FV header checksum INVALID")));

        let hdr = parse_standalone_fv_header(&fv).unwrap();
        let mut bad_ffs_chk = fv.clone();
        bad_ffs_chk[hdr.ffs_start + 16] ^= 0xFF;
        let rep = verify_fv(&bad_ffs_chk).unwrap();
        assert!(!rep.overall_valid);
        assert!(rep.errors.iter().any(|e| e.contains("header checksum INVALID")));
    }

    #[test]
    fn real_dump1_rom_in_process_extract_insert_verify_and_splice() {
        let rom_path = Path::new(r"C:\Users\Administrator\Documents\jonas-hv\test-artifacts\spi\dump1.rom");
        let drv_path = Path::new(r"C:\Users\Administrator\hvrs-name\x86_64-unknown-uefi\release\jonas_dxe_rust.efi");
        if !rom_path.is_file() || !drv_path.is_file() {
            return;
        }
        let rom = std::fs::read(rom_path).expect("read dump1.rom");
        let drv = std::fs::read(drv_path).expect("read jonas_dxe_rust.efi");
        let bios = crate::setup_all::parse_ifd_bios_region(&rom).expect("parse IFD");
        let req = required_insert_alloc_bytes(drv.len(), DepexMode::Sfs).unwrap();

        // Auto-discovery inside full SPI ROM must find FV #8 at 0x01d80070
        let found_full = find_target_dxe_fv(
            &rom,
            req,
            Some((bios.base as usize, (bios.base + bios.length) as usize)),
        )
        .expect("locate FV #8 in full ROM");
        assert_eq!(found_full.header.offset, 0x01d8_0070);
        assert_eq!(found_full.header.fv_length, 0x0005_a000);

        // Auto-discovery inside 16 MiB BIOS-region slice must find FV #8 at 0x00d80070
        let bios_slice = &rom[bios.base as usize..(bios.base + bios.length) as usize];
        let found_bios = find_target_dxe_fv(bios_slice, req, None).expect("locate FV #8 in BIOS slice");
        assert_eq!(found_bios.header.offset, 0x00d8_0070);
        assert_eq!(found_bios.header.fv_length, 0x0005_a000);

        // Full in-process pipeline on BIOS region slice (matches live FPT -D -BIOS flow)
        let (orig_fv, _) = extract_fv(bios_slice, found_bios.header.offset).expect("extract FV #8");
        let (patched_fv, ins) =
            insert_driver_in_fv(&orig_fv, &drv, None, DepexMode::Sfs).expect("insert jonas_dxe_rust");
        assert_eq!(ins.driver_size, 37376);
        assert_eq!(ins.depex_aligned_bytes, 24);
        assert_eq!(ins.ffs_size, 24 + 24 + 4 + 37376);
        assert_eq!(ins.alloc_size, 37432);
        assert_eq!(ins.fv_header_sum16, 0);

        let (spliced_bios, splice_sum) =
            splice_fv_into_image(bios_slice, found_bios.header.offset, &patched_fv)
                .expect("splice FV #8 into BIOS slice");
        assert_eq!(spliced_bios.len(), bios_slice.len());
        assert_eq!(
            splice_sum.enclosing_fvs_verified, 1,
            "outer enclosing FV #7 must be re-verified VALID after splicing FV #8"
        );

        // Idempotent re-run on already-patched FV #8: identical driver -> AlreadyUpToDate
        let (recheck_fv, recheck_ins) = insert_driver_in_fv(&patched_fv, &drv, None, DepexMode::Sfs)
            .expect("re-running identical driver on patched FV #8 must succeed");
        assert_eq!(recheck_ins.action, FvInsertAction::AlreadyUpToDate);
        assert_eq!(recheck_ins.changed_bytes, 0);
        assert_eq!(recheck_fv, patched_fv);

        // Replacing in-place on already-patched FV #8 with differing DEPEX -> Replaced + outer FV #7 VALID
        let (replaced_fv, rep_ins) = insert_driver_in_fv(&patched_fv, &drv, None, DepexMode::None)
            .expect("replacing differing DEPEX on patched FV #8 must succeed");
        assert_eq!(rep_ins.action, FvInsertAction::Replaced);
        assert!(rep_ins.changed_bytes > 0);
        let (_, rep_splice) = splice_fv_into_image(&spliced_bios, found_bios.header.offset, &replaced_fv)
            .expect("splice replaced FV #8 back into BIOS slice");
        assert_eq!(rep_splice.enclosing_fvs_verified, 1);
    }
}
