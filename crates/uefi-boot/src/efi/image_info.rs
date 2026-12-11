//! Offline x64 `EFI_LOADED_IMAGE_PROTOCOL` (`efi::image::info`) numeric snapshot.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/efi/image.hpp` lines 26-41 (`efi::image::info`)
//! - EDK2 `vendor/visual-uefi/edk2/MdePkg/Include/Protocol/LoadedImage.h`
//!   (`EFI_LOADED_IMAGE_PROTOCOL`)
//! - EDK2 `vendor/visual-uefi/edk2/MdePkg/Include/Uefi/UefiBaseType.h` (`EFI_HANDLE`)
//! - EDK2 `vendor/visual-uefi/edk2/MdePkg/Include/Uefi/UefiMultiPhase.h`
//!   (`EFI_MEMORY_TYPE`)
//! - `docs/PORTING.md` §5 #57
//!
//! This module decodes caller-supplied initialized byte slices into a copied,
//! plain-data numeric snapshot of the 96-byte x64 little-endian record. It is
//! **not** an FFI binding, a native `EFI_LOADED_IMAGE_PROTOCOL` ABI object, or
//! a serialization-by-cast API: pointer, handle, and unload fields remain
//! opaque `u64` numbers and are never converted into raw pointers or function
//! pointers. No allocations, callbacks, firmware/OS calls, image load/start
//! operations, hooks, or raw-memory accesses occur here.

use core::mem::{align_of, needs_drop, offset_of, size_of};

/// Exact byte length of the x64 `EFI_LOADED_IMAGE_PROTOCOL` (`efi::image::info`) record.
const RECORD_SIZE: usize = 96;

/// Copied numeric snapshot of the 96-byte x64 little-endian
/// `EFI_LOADED_IMAGE_PROTOCOL` (`efi::image::info`) record.
///
/// The `#[repr(C)]` layout matches the x64 field offsets (`0, 8, 16, 24, 32,
/// 40, 48, 56, 64, 72, 80, 84, 88`, size `96`, alignment `8`) as a numeric
/// projection only. It is **not** an FFI or native protocol ABI binding and
/// must not be used for direct cast-based overlay or serialization.
///
/// All pointer, handle, and callback fields (`parent_handle`, `system_table`,
/// `device_handle`, `file_path`, `reserved`, `load_options`, `image_base`, and
/// `unload`) are stored as opaque `u64` values with no pointer validity,
/// provenance, or load-option extent checks.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedImageInfo {
    /// Protocol revision (`Revision`, x64 wire offset `0`, 4 bytes;
    /// followed by 4 ignored alignment padding bytes at `4..8`).
    pub revision: u32,
    /// Opaque numeric value of `ParentHandle` (`EFI_HANDLE`, x64 wire offset `8`).
    pub parent_handle: u64,
    /// Opaque numeric value of `SystemTable` (`EFI_SYSTEM_TABLE *`, x64 wire offset `16`).
    pub system_table: u64,
    /// Opaque numeric value of `DeviceHandle` (`EFI_HANDLE`, x64 wire offset `24`).
    pub device_handle: u64,
    /// Opaque numeric value of `FilePath` (`EFI_DEVICE_PATH_PROTOCOL *`, x64 wire offset `32`).
    pub file_path: u64,
    /// Opaque numeric value of `Reserved` (`VOID *`, x64 wire offset `40`).
    pub reserved: u64,
    /// Size in bytes of `LoadOptions` (`LoadOptionsSize`, x64 wire offset `48`, 4 bytes;
    /// followed by 4 ignored alignment padding bytes at `52..56`).
    pub load_options_size: u32,
    /// Opaque numeric value of `LoadOptions` (`VOID *`, x64 wire offset `56`).
    pub load_options: u64,
    /// Opaque numeric value of `ImageBase` (`VOID *`, x64 wire offset `64`).
    pub image_base: u64,
    /// Size in bytes of the loaded image (`ImageSize`, x64 wire offset `72`).
    pub image_size: u64,
    /// Raw numeric value of `ImageCodeType` (`EFI_MEMORY_TYPE`, x64 wire offset `80`).
    pub image_code_type: u32,
    /// Raw numeric value of `ImageDataType` (`EFI_MEMORY_TYPE`, x64 wire offset `84`).
    pub image_data_type: u32,
    /// Opaque numeric value of `Unload` (`EFI_IMAGE_UNLOAD`, x64 wire offset `88`).
    pub unload: u64,
}

impl LoadedImageInfo {
    /// Decodes a 96-byte x64 little-endian `EFI_LOADED_IMAGE_PROTOCOL` record
    /// from the leading bytes of `bytes` into an owned numeric snapshot.
    ///
    /// - Returns `None` when `bytes.len() < 96`.
    /// - Ignores alignment padding bytes at `4..8` and `52..56`, as well as any
    ///   trailing bytes at `96..`.
    /// - Preserves all numeric values verbatim, including zero, `MAX`, unknown
    ///   revisions, unknown `EFI_MEMORY_TYPE` values, and arbitrary opaque
    ///   handle/pointer/unload numbers.
    #[must_use]
    #[inline]
    pub const fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < RECORD_SIZE {
            return None;
        }

        Some(Self {
            revision: read_u32_le(bytes, 0),
            parent_handle: read_u64_le(bytes, 8),
            system_table: read_u64_le(bytes, 16),
            device_handle: read_u64_le(bytes, 24),
            file_path: read_u64_le(bytes, 32),
            reserved: read_u64_le(bytes, 40),
            load_options_size: read_u32_le(bytes, 48),
            load_options: read_u64_le(bytes, 56),
            image_base: read_u64_le(bytes, 64),
            image_size: read_u64_le(bytes, 72),
            image_code_type: read_u32_le(bytes, 80),
            image_data_type: read_u32_le(bytes, 84),
            unload: read_u64_le(bytes, 88),
        })
    }
}

#[inline]
const fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

#[inline]
const fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

// Compile-time x64 numeric-projection layout witnesses (not an FFI ABI binding).
const _: () = {
    assert!(size_of::<LoadedImageInfo>() == 96);
    assert!(align_of::<LoadedImageInfo>() == 8);
    assert!(!needs_drop::<LoadedImageInfo>());
    assert!(offset_of!(LoadedImageInfo, revision) == 0);
    assert!(offset_of!(LoadedImageInfo, parent_handle) == 8);
    assert!(offset_of!(LoadedImageInfo, system_table) == 16);
    assert!(offset_of!(LoadedImageInfo, device_handle) == 24);
    assert!(offset_of!(LoadedImageInfo, file_path) == 32);
    assert!(offset_of!(LoadedImageInfo, reserved) == 40);
    assert!(offset_of!(LoadedImageInfo, load_options_size) == 48);
    assert!(offset_of!(LoadedImageInfo, load_options) == 56);
    assert!(offset_of!(LoadedImageInfo, image_base) == 64);
    assert!(offset_of!(LoadedImageInfo, image_size) == 72);
    assert!(offset_of!(LoadedImageInfo, image_code_type) == 80);
    assert!(offset_of!(LoadedImageInfo, image_data_type) == 84);
    assert!(offset_of!(LoadedImageInfo, unload) == 88);
};

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Debug;

    fn assert_value_traits<T: Copy + Clone + PartialEq + Eq + Debug + 'static>() {}

    #[test]
    fn x64_layout_and_offsets() {
        assert_value_traits::<LoadedImageInfo>();

        assert_eq!(size_of::<LoadedImageInfo>(), 96);
        assert_eq!(align_of::<LoadedImageInfo>(), 8);
        assert!(!needs_drop::<LoadedImageInfo>());

        assert_eq!(offset_of!(LoadedImageInfo, revision), 0);
        assert_eq!(offset_of!(LoadedImageInfo, parent_handle), 8);
        assert_eq!(offset_of!(LoadedImageInfo, system_table), 16);
        assert_eq!(offset_of!(LoadedImageInfo, device_handle), 24);
        assert_eq!(offset_of!(LoadedImageInfo, file_path), 32);
        assert_eq!(offset_of!(LoadedImageInfo, reserved), 40);
        assert_eq!(offset_of!(LoadedImageInfo, load_options_size), 48);
        assert_eq!(offset_of!(LoadedImageInfo, load_options), 56);
        assert_eq!(offset_of!(LoadedImageInfo, image_base), 64);
        assert_eq!(offset_of!(LoadedImageInfo, image_size), 72);
        assert_eq!(offset_of!(LoadedImageInfo, image_code_type), 80);
        assert_eq!(offset_of!(LoadedImageInfo, image_data_type), 84);
        assert_eq!(offset_of!(LoadedImageInfo, unload), 88);

        // Verify natural x64 alignment gaps (4..8 and 52..56) and final extent.
        assert_eq!(
            offset_of!(LoadedImageInfo, parent_handle)
                - (offset_of!(LoadedImageInfo, revision) + size_of::<u32>()),
            4
        );
        assert_eq!(
            offset_of!(LoadedImageInfo, load_options)
                - (offset_of!(LoadedImageInfo, load_options_size) + size_of::<u32>()),
            4
        );
        assert_eq!(
            offset_of!(LoadedImageInfo, image_data_type)
                - offset_of!(LoadedImageInfo, image_code_type),
            4
        );
        assert_eq!(
            offset_of!(LoadedImageInfo, unload) + size_of::<u64>(),
            size_of::<LoadedImageInfo>()
        );
    }

    #[test]
    fn decodes_distinct_fields() {
        let raw: [u8; 96] = [
            // 0..4: revision = 0x1302_1011
            0x11, 0x10, 0x02, 0x13,
            // 4..8: alignment padding (nonzero, must be ignored)
            0xFA, 0xFB, 0xFC, 0xFD,
            // 8..16: parent_handle = 0x2827_2625_2423_2221
            0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
            // 16..24: system_table = 0x3837_3635_3433_3231
            0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
            // 24..32: device_handle = 0x4847_4645_4443_4241
            0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
            // 32..40: file_path = 0x5857_5655_5453_5251
            0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
            // 40..48: reserved = 0x6867_6665_6463_6261
            0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
            // 48..52: load_options_size = 0x7473_7271
            0x71, 0x72, 0x73, 0x74,
            // 52..56: alignment padding (nonzero, must be ignored)
            0xEA, 0xEB, 0xEC, 0xED,
            // 56..64: load_options = 0x8887_8685_8483_8281
            0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88,
            // 64..72: image_base = 0x9897_9695_9493_9291
            0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
            // 72..80: image_size = 0xA8A7_A6A5_A4A3_A2A1
            0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
            // 80..84: image_code_type = 0xB4B3_B2B1
            0xB1, 0xB2, 0xB3, 0xB4,
            // 84..88: image_data_type = 0xC4C3_C2C1
            0xC1, 0xC2, 0xC3, 0xC4,
            // 88..96: unload = 0xD8D7_D6D5_D4D3_D2D1
            0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8,
        ];

        let expected = LoadedImageInfo {
            revision: 0x1302_1011,
            parent_handle: 0x2827_2625_2423_2221,
            system_table: 0x3837_3635_3433_3231,
            device_handle: 0x4847_4645_4443_4241,
            file_path: 0x5857_5655_5453_5251,
            reserved: 0x6867_6665_6463_6261,
            load_options_size: 0x7473_7271,
            load_options: 0x8887_8685_8483_8281,
            image_base: 0x9897_9695_9493_9291,
            image_size: 0xA8A7_A6A5_A4A3_A2A1,
            image_code_type: 0xB4B3_B2B1,
            image_data_type: 0xC4C3_C2C1,
            unload: 0xD8D7_D6D5_D4D3_D2D1,
        };

        let decoded = LoadedImageInfo::from_bytes(&raw).expect("exact 96B record must decode");
        assert_eq!(decoded, expected);
        assert_eq!(decoded.revision, 0x1302_1011);
        assert_eq!(decoded.parent_handle, 0x2827_2625_2423_2221);
        assert_eq!(decoded.system_table, 0x3837_3635_3433_3231);
        assert_eq!(decoded.device_handle, 0x4847_4645_4443_4241);
        assert_eq!(decoded.file_path, 0x5857_5655_5453_5251);
        assert_eq!(decoded.reserved, 0x6867_6665_6463_6261);
        assert_eq!(decoded.load_options_size, 0x7473_7271);
        assert_eq!(decoded.load_options, 0x8887_8685_8483_8281);
        assert_eq!(decoded.image_base, 0x9897_9695_9493_9291);
        assert_eq!(decoded.image_size, 0xA8A7_A6A5_A4A3_A2A1);
        assert_eq!(decoded.image_code_type, 0xB4B3_B2B1);
        assert_eq!(decoded.image_data_type, 0xC4C3_C2C1);
        assert_eq!(decoded.unload, 0xD8D7_D6D5_D4D3_D2D1);

        // Confirm all 13 decoded fields are pairwise distinct.
        let values: [u64; 13] = [
            u64::from(decoded.revision),
            decoded.parent_handle,
            decoded.system_table,
            decoded.device_handle,
            decoded.file_path,
            decoded.reserved,
            u64::from(decoded.load_options_size),
            decoded.load_options,
            decoded.image_base,
            decoded.image_size,
            u64::from(decoded.image_code_type),
            u64::from(decoded.image_data_type),
            decoded.unload,
        ];
        for i in 0..values.len() {
            for j in (i + 1)..values.len() {
                assert_ne!(values[i], values[j]);
            }
        }

        // Changing alignment padding bytes at 4..8 and 52..56 must not change decoding.
        let mut zero_pad = raw;
        zero_pad[4..8].fill(0x00);
        zero_pad[52..56].fill(0x00);
        assert_eq!(LoadedImageInfo::from_bytes(&zero_pad), Some(expected));

        let mut alt_pad = raw;
        alt_pad[4..8].fill(0xFF);
        alt_pad[52..56].fill(0x55);
        assert_eq!(LoadedImageInfo::from_bytes(&alt_pad), Some(expected));
    }

    #[test]
    fn preserves_zero_max_and_unknown_values() {
        let all_zero = [0u8; 96];
        let expected_zero = LoadedImageInfo {
            revision: 0,
            parent_handle: 0,
            system_table: 0,
            device_handle: 0,
            file_path: 0,
            reserved: 0,
            load_options_size: 0,
            load_options: 0,
            image_base: 0,
            image_size: 0,
            image_code_type: 0,
            image_data_type: 0,
            unload: 0,
        };
        assert_eq!(LoadedImageInfo::from_bytes(&all_zero), Some(expected_zero));

        let all_max = [0xFFu8; 96];
        let expected_max = LoadedImageInfo {
            revision: u32::MAX,
            parent_handle: u64::MAX,
            system_table: u64::MAX,
            device_handle: u64::MAX,
            file_path: u64::MAX,
            reserved: u64::MAX,
            load_options_size: u32::MAX,
            load_options: u64::MAX,
            image_base: u64::MAX,
            image_size: u64::MAX,
            image_code_type: u32::MAX,
            image_data_type: u32::MAX,
            unload: u64::MAX,
        };
        assert_eq!(LoadedImageInfo::from_bytes(&all_max), Some(expected_max));

        // Unknown revision (!= 0x1000), unknown/OEM EFI_MEMORY_TYPE values
        // (EfiMaxMemoryType = 15 and high-bit 0x8000_0001), non-canonical/odd
        // pointer numbers, nonzero load_options_size with null load_options,
        // zero image_base with MAX image_size, and nonzero padding bytes.
        let mixed: [u8; 96] = [
            // 0..4: revision = 0x0000_2001 (unknown revision)
            0x01, 0x20, 0x00, 0x00,
            // 4..8: nonzero padding
            0x5A, 0x5B, 0x5C, 0x5D,
            // 8..16: parent_handle = 0x0000_8000_0000_0001 (non-canonical odd)
            0x01, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00,
            // 16..24: system_table = 0
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            // 24..32: device_handle = u64::MAX
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            // 32..40: file_path = 0x8000_0000_0000_0003
            0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
            // 40..48: reserved = 0xFEED_CAFE_DEAD_BEEF
            0xEF, 0xBE, 0xAD, 0xDE, 0xFE, 0xCA, 0xED, 0xFE,
            // 48..52: load_options_size = u32::MAX (paired with null load_options)
            0xFF, 0xFF, 0xFF, 0xFF,
            // 52..56: nonzero padding
            0xA5, 0xA6, 0xA7, 0xA8,
            // 56..64: load_options = 0
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            // 64..72: image_base = 0
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            // 72..80: image_size = u64::MAX
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            // 80..84: image_code_type = 15 (EfiMaxMemoryType, out-of-range)
            0x0F, 0x00, 0x00, 0x00,
            // 84..88: image_data_type = 0x8000_0001 (OEM/unknown high-bit value)
            0x01, 0x00, 0x00, 0x80,
            // 88..96: unload = 0x0000_0000_0000_00FF
            0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];

        let expected_mixed = LoadedImageInfo {
            revision: 0x0000_2001,
            parent_handle: 0x0000_8000_0000_0001,
            system_table: 0,
            device_handle: u64::MAX,
            file_path: 0x8000_0000_0000_0003,
            reserved: 0xFEED_CAFE_DEAD_BEEF,
            load_options_size: u32::MAX,
            load_options: 0,
            image_base: 0,
            image_size: u64::MAX,
            image_code_type: 15,
            image_data_type: 0x8000_0001,
            unload: 0x0000_0000_0000_00FF,
        };

        let decoded = LoadedImageInfo::from_bytes(&mixed).expect("unknown values must decode");
        assert_eq!(decoded, expected_mixed);
        assert_eq!(decoded.revision, 0x0000_2001);
        assert_eq!(decoded.parent_handle, 0x0000_8000_0000_0001);
        assert_eq!(decoded.system_table, 0);
        assert_eq!(decoded.device_handle, u64::MAX);
        assert_eq!(decoded.file_path, 0x8000_0000_0000_0003);
        assert_eq!(decoded.reserved, 0xFEED_CAFE_DEAD_BEEF);
        assert_eq!(decoded.load_options_size, u32::MAX);
        assert_eq!(decoded.load_options, 0);
        assert_eq!(decoded.image_base, 0);
        assert_eq!(decoded.image_size, u64::MAX);
        assert_eq!(decoded.image_code_type, 15);
        assert_eq!(decoded.image_data_type, 0x8000_0001);
        assert_eq!(decoded.unload, 0x0000_0000_0000_00FF);
    }

    #[test]
    fn short_inputs_and_extra_tail() {
        let mut buf: [u8; 112] = [
            // 0..4: revision = 0x0000_1000 (EFI_LOADED_IMAGE_PROTOCOL_REVISION)
            0x00, 0x10, 0x00, 0x00,
            // 4..8: nonzero padding
            0x9A, 0x9B, 0x9C, 0x9D,
            // 8..16: parent_handle = 0xFEDC_BA98_7654_3210
            0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE,
            // 16..24: system_table = 0xEFCD_AB89_6745_2301
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
            // 24..32: device_handle = 0x706E_5C4A_3826_1402
            0x02, 0x14, 0x26, 0x38, 0x4A, 0x5C, 0x6E, 0x70,
            // 32..40: file_path = 0x716F_5D4B_3927_1503
            0x03, 0x15, 0x27, 0x39, 0x4B, 0x5D, 0x6F, 0x71,
            // 40..48: reserved = 0x8270_5E4C_3A28_1604
            0x04, 0x16, 0x28, 0x3A, 0x4C, 0x5E, 0x70, 0x82,
            // 48..52: load_options_size = 0x0000_0140
            0x40, 0x01, 0x00, 0x00,
            // 52..56: nonzero padding
            0xAA, 0xAB, 0xAC, 0xAD,
            // 56..64: load_options = 0x8371_5F4D_3B29_1705
            0x05, 0x17, 0x29, 0x3B, 0x4D, 0x5F, 0x71, 0x83,
            // 64..72: image_base = 0x0000_0001_4000_1000
            0x00, 0x10, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00,
            // 72..80: image_size = 0x0000_0000_0004_8000
            0x00, 0x80, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
            // 80..84: image_code_type = 1 (EfiLoaderCode)
            0x01, 0x00, 0x00, 0x00,
            // 84..88: image_data_type = 2 (EfiLoaderData)
            0x02, 0x00, 0x00, 0x00,
            // 88..96: unload = 0x9ABC_DEF0_1234_5678
            0x78, 0x56, 0x34, 0x12, 0xF0, 0xDE, 0xBC, 0x9A,
            // 96..112: ignored trailing bytes
            0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7,
            0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED, 0xEE, 0xEF,
        ];

        let expected = LoadedImageInfo {
            revision: 0x0000_1000,
            parent_handle: 0xFEDC_BA98_7654_3210,
            system_table: 0xEFCD_AB89_6745_2301,
            device_handle: 0x706E_5C4A_3826_1402,
            file_path: 0x716F_5D4B_3927_1503,
            reserved: 0x8270_5E4C_3A28_1604,
            load_options_size: 0x0000_0140,
            load_options: 0x8371_5F4D_3B29_1705,
            image_base: 0x0000_0001_4000_1000,
            image_size: 0x0000_0000_0004_8000,
            image_code_type: 1,
            image_data_type: 2,
            unload: 0x9ABC_DEF0_1234_5678,
        };

        // Explicit negative boundaries (empty, partial, and exact 95B negative).
        assert_eq!(LoadedImageInfo::from_bytes(&[]), None);
        assert_eq!(LoadedImageInfo::from_bytes(&buf[..88]), None);
        assert_eq!(LoadedImageInfo::from_bytes(&buf[..95]), None);
        for len in 0..96 {
            assert_eq!(LoadedImageInfo::from_bytes(&buf[..len]), None);
        }

        // Exact 96B positive control and ignored extra tails (97B, 104B, 112B).
        assert_eq!(LoadedImageInfo::from_bytes(&buf[..96]), Some(expected));
        assert_eq!(LoadedImageInfo::from_bytes(&buf[..97]), Some(expected));
        assert_eq!(LoadedImageInfo::from_bytes(&buf[..104]), Some(expected));
        assert_eq!(LoadedImageInfo::from_bytes(&buf), Some(expected));

        // Tail content must never affect the decoded record.
        buf[96..].fill(0x00);
        assert_eq!(LoadedImageInfo::from_bytes(&buf), Some(expected));
        buf[96..].fill(0xFF);
        assert_eq!(LoadedImageInfo::from_bytes(&buf), Some(expected));
    }

    #[test]
    fn unaligned_input_decodes_by_value() {
        #[repr(C, align(16))]
        struct AlignedBacking([u8; 112]);

        let record: [u8; 96] = [
            // 0..4: revision = 0x0403_0201
            0x01, 0x02, 0x03, 0x04,
            // 4..8: nonzero padding
            0xDF, 0xDE, 0xDD, 0xDC,
            // 8..16: parent_handle = 0x1817_1615_1413_1211
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
            // 16..24: system_table = 0x2827_2625_2423_2221
            0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
            // 24..32: device_handle = 0x3837_3635_3433_3231
            0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
            // 32..40: file_path = 0x4847_4645_4443_4241
            0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
            // 40..48: reserved = 0x5857_5655_5453_5251
            0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
            // 48..52: load_options_size = 0x6463_6261
            0x61, 0x62, 0x63, 0x64,
            // 52..56: nonzero padding
            0xCF, 0xCE, 0xCD, 0xCC,
            // 56..64: load_options = 0x7877_7675_7473_7271
            0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
            // 64..72: image_base = 0x8887_8685_8483_8281
            0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88,
            // 72..80: image_size = 0x9897_9695_9493_9291
            0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
            // 80..84: image_code_type = 0xA4A3_A2A1
            0xA1, 0xA2, 0xA3, 0xA4,
            // 84..88: image_data_type = 0xB4B3_B2B1
            0xB1, 0xB2, 0xB3, 0xB4,
            // 88..96: unload = 0xC8C7_C6C5_C4C3_C2C1
            0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8,
        ];

        let expected = LoadedImageInfo {
            revision: 0x0403_0201,
            parent_handle: 0x1817_1615_1413_1211,
            system_table: 0x2827_2625_2423_2221,
            device_handle: 0x3837_3635_3433_3231,
            file_path: 0x4847_4645_4443_4241,
            reserved: 0x5857_5655_5453_5251,
            load_options_size: 0x6463_6261,
            load_options: 0x7877_7675_7473_7271,
            image_base: 0x8887_8685_8483_8281,
            image_size: 0x9897_9695_9493_9291,
            image_code_type: 0xA4A3_A2A1,
            image_data_type: 0xB4B3_B2B1,
            unload: 0xC8C7_C6C5_C4C3_C2C1,
        };

        let mut backing = AlignedBacking([0xEEu8; 112]);
        assert_eq!(backing.0.as_ptr().addr() % 16, 0);

        // Exercise every non-8-byte-aligned offset 1..=7 inside aligned storage.
        for offset in 1..8usize {
            backing.0.fill(0xEE);
            backing.0[offset..offset + 96].copy_from_slice(&record);

            let exact = &backing.0[offset..offset + 96];
            let with_tail = &backing.0[offset..];
            let short = &backing.0[offset..offset + 95];

            assert_eq!(exact.as_ptr().addr() % 8, offset);
            assert_eq!(LoadedImageInfo::from_bytes(short), None);

            let decoded = LoadedImageInfo::from_bytes(exact)
                .expect("unaligned 96B record must decode by value");
            assert_eq!(decoded, expected);
            assert_eq!(decoded.revision, 0x0403_0201);
            assert_eq!(decoded.parent_handle, 0x1817_1615_1413_1211);
            assert_eq!(decoded.system_table, 0x2827_2625_2423_2221);
            assert_eq!(decoded.device_handle, 0x3837_3635_3433_3231);
            assert_eq!(decoded.file_path, 0x4847_4645_4443_4241);
            assert_eq!(decoded.reserved, 0x5857_5655_5453_5251);
            assert_eq!(decoded.load_options_size, 0x6463_6261);
            assert_eq!(decoded.load_options, 0x7877_7675_7473_7271);
            assert_eq!(decoded.image_base, 0x8887_8685_8483_8281);
            assert_eq!(decoded.image_size, 0x9897_9695_9493_9291);
            assert_eq!(decoded.image_code_type, 0xA4A3_A2A1);
            assert_eq!(decoded.image_data_type, 0xB4B3_B2B1);
            assert_eq!(decoded.unload, 0xC8C7_C6C5_C4C3_C2C1);

            assert_eq!(LoadedImageInfo::from_bytes(with_tail), Some(expected));
        }
    }

    #[test]
    fn snapshot_owns_values_without_mutating_input() {
        let original: [u8; 96] = [
            // 0..4: revision = 0x1020_3040
            0x40, 0x30, 0x20, 0x10,
            // 4..8: nonzero padding
            0x7A, 0x7B, 0x7C, 0x7D,
            // 8..16: parent_handle = 0x0807_0605_0403_0201
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            // 16..24: system_table = 0x1817_1615_1413_1211
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
            // 24..32: device_handle = 0x2827_2625_2423_2221
            0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
            // 32..40: file_path = 0x3837_3635_3433_3231
            0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
            // 40..48: reserved = 0x4847_4645_4443_4241
            0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
            // 48..52: load_options_size = 0x5453_5251
            0x51, 0x52, 0x53, 0x54,
            // 52..56: nonzero padding
            0x8A, 0x8B, 0x8C, 0x8D,
            // 56..64: load_options = 0x6867_6665_6463_6261
            0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
            // 64..72: image_base = 0x7877_7675_7473_7271
            0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
            // 72..80: image_size = 0x8887_8685_8483_8281
            0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88,
            // 80..84: image_code_type = 0x9493_9291
            0x91, 0x92, 0x93, 0x94,
            // 84..88: image_data_type = 0xA4A3_A2A1
            0xA1, 0xA2, 0xA3, 0xA4,
            // 88..96: unload = 0xB8B7_B6B5_B4B3_B2B1
            0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8,
        ];

        let expected = LoadedImageInfo {
            revision: 0x1020_3040,
            parent_handle: 0x0807_0605_0403_0201,
            system_table: 0x1817_1615_1413_1211,
            device_handle: 0x2827_2625_2423_2221,
            file_path: 0x3837_3635_3433_3231,
            reserved: 0x4847_4645_4443_4241,
            load_options_size: 0x5453_5251,
            load_options: 0x6867_6665_6463_6261,
            image_base: 0x7877_7675_7473_7271,
            image_size: 0x8887_8685_8483_8281,
            image_code_type: 0x9493_9291,
            image_data_type: 0xA4A3_A2A1,
            unload: 0xB8B7_B6B5_B4B3_B2B1,
        };

        // Parse from a mutable buffer, verify the input is untouched, then
        // mutate the buffer in place and verify the snapshot retains its values.
        let mut working = original;
        let snapshot = LoadedImageInfo::from_bytes(&working).expect("valid 96B record");
        assert_eq!(working, original);
        assert_eq!(snapshot, expected);

        working.fill(0x55);
        assert_ne!(working, original);
        assert_eq!(snapshot, expected);

        let overwritten = LoadedImageInfo::from_bytes(&working).expect("overwritten 96B record");
        assert_eq!(overwritten.revision, 0x5555_5555);
        assert_eq!(overwritten.unload, 0x5555_5555_5555_5555);
        assert_ne!(snapshot, overwritten);
        assert_eq!(snapshot, expected);

        // Parse inside a helper whose local source buffer is scrubbed and
        // destroyed before returning the owned snapshot.
        fn parse_from_destroyed_source(src: [u8; 96]) -> LoadedImageInfo {
            let mut local = src;
            let parsed = LoadedImageInfo::from_bytes(&local).expect("local 96B record");
            local.fill(0x00);
            assert_eq!(local, [0u8; 96]);
            parsed
        }

        let after_destroy = parse_from_destroyed_source(original);
        assert_eq!(after_destroy, expected);
        assert_eq!(after_destroy.revision, 0x1020_3040);
        assert_eq!(after_destroy.parent_handle, 0x0807_0605_0403_0201);
        assert_eq!(after_destroy.system_table, 0x1817_1615_1413_1211);
        assert_eq!(after_destroy.device_handle, 0x2827_2625_2423_2221);
        assert_eq!(after_destroy.file_path, 0x3837_3635_3433_3231);
        assert_eq!(after_destroy.reserved, 0x4847_4645_4443_4241);
        assert_eq!(after_destroy.load_options_size, 0x5453_5251);
        assert_eq!(after_destroy.load_options, 0x6867_6665_6463_6261);
        assert_eq!(after_destroy.image_base, 0x7877_7675_7473_7271);
        assert_eq!(after_destroy.image_size, 0x8887_8685_8483_8281);
        assert_eq!(after_destroy.image_code_type, 0x9493_9291);
        assert_eq!(after_destroy.image_data_type, 0xA4A3_A2A1);
        assert_eq!(after_destroy.unload, 0xB8B7_B6B5_B4B3_B2B1);

        // Copies are independent values.
        let mut copied = after_destroy;
        copied.revision = 0;
        copied.image_base = 0;
        copied.unload = 0;
        assert_eq!(after_destroy, expected);
        assert_ne!(copied, after_destroy);
    }
}
