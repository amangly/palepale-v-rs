//! Offline parser for serialized UEFI `EFI_FILE_INFO` metadata records.
//!
//! Reference sources (read-only):
//! - `reference-hyper-reV/uefi-boot/src/efi/file.hpp` (`efi::file::info` fields only)
//! - EDK2 `vendor/visual-uefi/edk2/MdePkg/Include/Guid/FileInfo.h` (`EFI_FILE_INFO`)
//! - EDK2 `vendor/visual-uefi/edk2/MdePkg/Include/Uefi/UefiBaseType.h` (`EFI_TIME`)
//!
//! Scope (`PORTING.md` §5 #57):
//! - Decodes caller-supplied initialized byte slices via explicit little-endian
//!   scalar reads, with zero `unsafe` overlays, heap allocation, or firmware/OS calls.
//! - Replaces the reference's unchecked pointer overlay only for offline metadata
//!   snapshots; native `EFI_FILE_PROTOCOL` handle ownership, `GetInfo`/`SetInfo`,
//!   and volume iteration remain pending.

use core::iter::FusedIterator;
use core::mem::{align_of, offset_of, size_of};

/// Serialized byte size of [`EfiTime`] (`EFI_TIME`).
pub const EFI_TIME_SIZE: usize = 16;

/// Serialized byte size of [`FileInfoHeader`] (`SIZE_OF_EFI_FILE_INFO` /
/// `OFFSET_OF(EFI_FILE_INFO, FileName)`).
pub const HEADER_SIZE: usize = 80;

/// Minimum valid serialized `EFI_FILE_INFO` record size: the 80-byte fixed
/// prefix plus a single 2-byte UTF-16LE NUL terminator (`82` bytes).
///
/// This is intentionally smaller than C `sizeof(EFI_FILE_INFO)` (`88` bytes),
/// which includes 6 bytes of trailing struct-alignment padding after `CHAR16 FileName[1]`.
pub const MIN_RECORD_SIZE: usize = 82;

/// Native UEFI timestamp layout (`EFI_TIME`).
///
/// Primary ABI definition: EDK2 `MdePkg/Include/Uefi/UefiBaseType.h:72-84`.
/// All calendar, timezone, daylight, and padding fields are preserved verbatim
/// without semantic range validation.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EfiTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub pad1: u8,
    pub nanosecond: u32,
    pub time_zone: i16,
    pub daylight: u8,
    pub pad2: u8,
}

/// Fixed 80-byte prefix of a UEFI `EFI_FILE_INFO` record preceding `FileName`.
///
/// Primary ABI definition: EDK2 `MdePkg/Include/Guid/FileInfo.h:25-58` and
/// `reference-hyper-reV/uefi-boot/src/efi/file.hpp:39-48`.
/// Unknown attribute bits and unvalidated timestamp values are preserved verbatim.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileInfoHeader {
    pub size_of_info: u64,
    pub file_size: u64,
    pub physical_size: u64,
    pub create_time: EfiTime,
    pub last_access_time: EfiTime,
    pub modification_time: EfiTime,
    pub attribute: u64,
}

/// Checked offline snapshot of a serialized UEFI `EFI_FILE_INFO` record.
///
/// `header` is a public by-value copy decoded from the input prefix. The
/// validated record and file-name slices are private borrows of the caller's
/// input buffer, so mutating `header` after parsing does not affect
/// [`FileInfo::bytes`], [`FileInfo::file_name_bytes`], or
/// [`FileInfo::file_name_units`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileInfo<'a> {
    pub header: FileInfoHeader,
    record: &'a [u8],
    file_name: &'a [u8],
}

/// Iterator yielding raw UTF-16LE `u16` code units from a parsed [`FileInfo`]
/// file name in wire order, excluding the terminating NUL unit.
///
/// Preserves arbitrary code units including lone or unpaired surrogates.
#[derive(Debug, Clone)]
pub struct FileNameUnits<'a> {
    bytes: &'a [u8],
}

impl<'a> FileInfo<'a> {
    /// Parses a serialized `EFI_FILE_INFO` record from an initialized byte slice.
    ///
    /// Returns `None` if:
    /// - `input.len() < 82` (`MIN_RECORD_SIZE`);
    /// - the little-endian `Size` field is not representable as `usize`, is less
    ///   than `82`, or exceeds `input.len()`; or
    /// - no complete 2-byte aligned UTF-16LE NUL (`[0x00, 0x00]`) occurs at an
    ///   even relative offset from byte `80` within the declared `Size` bytes.
    ///
    /// Bytes after the first aligned NUL terminator within the declared record
    /// (including odd trailing padding) are ignored for the file name while
    /// remaining part of [`Self::bytes`]. Bytes beyond declared `Size` are
    /// never scanned and are excluded from [`Self::bytes`].
    #[must_use]
    pub fn from_bytes(input: &'a [u8]) -> Option<Self> {
        if input.len() < MIN_RECORD_SIZE {
            return None;
        }

        let size_of_info = read_u64_le(input, 0);
        let declared_size = usize::try_from(size_of_info).ok()?;
        if declared_size < MIN_RECORD_SIZE || declared_size > input.len() {
            return None;
        }

        let record = &input[..declared_size];
        let name_region = &record[HEADER_SIZE..];

        let mut nul_rel_offset = None;
        for (unit_idx, pair) in name_region.chunks_exact(2).enumerate() {
            if pair[0] == 0 && pair[1] == 0 {
                nul_rel_offset = Some(unit_idx * 2);
                break;
            }
        }
        let nul_rel_offset = nul_rel_offset?;

        let header = decode_header(record);
        let file_name = &name_region[..nul_rel_offset];

        Some(Self {
            header,
            record,
            file_name,
        })
    }

    /// Returns the borrowed slice covering the validated declared record
    /// (`&input[..declared_size]`), excluding any trailing input bytes beyond
    /// the declared `Size`.
    #[must_use]
    #[inline]
    pub const fn bytes(&self) -> &'a [u8] {
        self.record
    }

    /// Returns the raw little-endian UTF-16 file-name bytes strictly before the
    /// first aligned NUL terminator.
    #[must_use]
    #[inline]
    pub const fn file_name_bytes(&self) -> &'a [u8] {
        self.file_name
    }

    /// Returns an iterator over the raw UTF-16LE `u16` code units of the file
    /// name in wire order, excluding the terminating NUL unit and preserving
    /// surrogates verbatim.
    #[must_use]
    #[inline]
    pub const fn file_name_units(&self) -> FileNameUnits<'a> {
        FileNameUnits {
            bytes: self.file_name,
        }
    }
}

impl Iterator for FileNameUnits<'_> {
    type Item = u16;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.len() < 2 {
            return None;
        }
        let (head, rest) = self.bytes.split_at(2);
        let unit = u16::from_le_bytes([head[0], head[1]]);
        self.bytes = rest;
        Some(unit)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.bytes.len() / 2;
        (remaining, Some(remaining))
    }
}

impl DoubleEndedIterator for FileNameUnits<'_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        let len = self.bytes.len();
        if len < 2 {
            return None;
        }
        let (rest, tail) = self.bytes.split_at(len - 2);
        let unit = u16::from_le_bytes([tail[0], tail[1]]);
        self.bytes = rest;
        Some(unit)
    }
}

impl ExactSizeIterator for FileNameUnits<'_> {}

impl FusedIterator for FileNameUnits<'_> {}

#[inline]
fn read_u16_le(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

#[inline]
fn read_i16_le(bytes: &[u8], offset: usize) -> i16 {
    i16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

#[inline]
fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

#[inline]
fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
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

#[inline]
fn decode_efi_time(bytes: &[u8], offset: usize) -> EfiTime {
    EfiTime {
        year: read_u16_le(bytes, offset),
        month: bytes[offset + 2],
        day: bytes[offset + 3],
        hour: bytes[offset + 4],
        minute: bytes[offset + 5],
        second: bytes[offset + 6],
        pad1: bytes[offset + 7],
        nanosecond: read_u32_le(bytes, offset + 8),
        time_zone: read_i16_le(bytes, offset + 12),
        daylight: bytes[offset + 14],
        pad2: bytes[offset + 15],
    }
}

#[inline]
fn decode_header(bytes: &[u8]) -> FileInfoHeader {
    FileInfoHeader {
        size_of_info: read_u64_le(bytes, 0),
        file_size: read_u64_le(bytes, 8),
        physical_size: read_u64_le(bytes, 16),
        create_time: decode_efi_time(bytes, 24),
        last_access_time: decode_efi_time(bytes, 40),
        modification_time: decode_efi_time(bytes, 56),
        attribute: read_u64_le(bytes, 72),
    }
}

const _: () = {
    assert!(size_of::<EfiTime>() == 16);
    assert!(align_of::<EfiTime>() == 4);
    assert!(EFI_TIME_SIZE == size_of::<EfiTime>());
    assert!(offset_of!(EfiTime, year) == 0);
    assert!(offset_of!(EfiTime, month) == 2);
    assert!(offset_of!(EfiTime, day) == 3);
    assert!(offset_of!(EfiTime, hour) == 4);
    assert!(offset_of!(EfiTime, minute) == 5);
    assert!(offset_of!(EfiTime, second) == 6);
    assert!(offset_of!(EfiTime, pad1) == 7);
    assert!(offset_of!(EfiTime, nanosecond) == 8);
    assert!(offset_of!(EfiTime, time_zone) == 12);
    assert!(offset_of!(EfiTime, daylight) == 14);
    assert!(offset_of!(EfiTime, pad2) == 15);

    assert!(size_of::<FileInfoHeader>() == 80);
    assert!(align_of::<FileInfoHeader>() == 8);
    assert!(HEADER_SIZE == size_of::<FileInfoHeader>());
    assert!(MIN_RECORD_SIZE == HEADER_SIZE + size_of::<u16>());
    assert!(offset_of!(FileInfoHeader, size_of_info) == 0);
    assert!(offset_of!(FileInfoHeader, file_size) == 8);
    assert!(offset_of!(FileInfoHeader, physical_size) == 16);
    assert!(offset_of!(FileInfoHeader, create_time) == 24);
    assert!(offset_of!(FileInfoHeader, last_access_time) == 40);
    assert!(offset_of!(FileInfoHeader, modification_time) == 56);
    assert!(offset_of!(FileInfoHeader, attribute) == 72);
};

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY_BYTES: &[u8] = &[];

    #[repr(align(16))]
    struct AlignedBacking<const N: usize>([u8; N]);

    fn write_u64_le(buf: &mut [u8], offset: usize, value: u64) {
        buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn prefix_and_time_layout() {
        assert_eq!(size_of::<EfiTime>(), 16);
        assert_eq!(align_of::<EfiTime>(), 4);
        assert_eq!(EFI_TIME_SIZE, 16);
        assert_eq!(offset_of!(EfiTime, year), 0);
        assert_eq!(offset_of!(EfiTime, month), 2);
        assert_eq!(offset_of!(EfiTime, day), 3);
        assert_eq!(offset_of!(EfiTime, hour), 4);
        assert_eq!(offset_of!(EfiTime, minute), 5);
        assert_eq!(offset_of!(EfiTime, second), 6);
        assert_eq!(offset_of!(EfiTime, pad1), 7);
        assert_eq!(offset_of!(EfiTime, nanosecond), 8);
        assert_eq!(offset_of!(EfiTime, time_zone), 12);
        assert_eq!(offset_of!(EfiTime, daylight), 14);
        assert_eq!(offset_of!(EfiTime, pad2), 15);

        assert_eq!(size_of::<FileInfoHeader>(), 80);
        assert_eq!(align_of::<FileInfoHeader>(), 8);
        assert_eq!(HEADER_SIZE, 80);
        assert_eq!(MIN_RECORD_SIZE, 82);
        assert_eq!(offset_of!(FileInfoHeader, size_of_info), 0);
        assert_eq!(offset_of!(FileInfoHeader, file_size), 8);
        assert_eq!(offset_of!(FileInfoHeader, physical_size), 16);
        assert_eq!(offset_of!(FileInfoHeader, create_time), 24);
        assert_eq!(offset_of!(FileInfoHeader, last_access_time), 40);
        assert_eq!(offset_of!(FileInfoHeader, modification_time), 56);
        assert_eq!(offset_of!(FileInfoHeader, attribute), 72);
    }

    #[test]
    fn decodes_all_little_endian_fields() {
        let raw_primary: [u8; 90] = [
            // +0x00 size_of_info = 90
            0x5A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            // +0x08 file_size = 0x0123_4567_89AB_CDEF
            0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01,
            // +0x10 physical_size = 0xFEDC_BA98_7654_3210
            0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE,
            // +0x18 create_time: 2026-12-09 18:57:45, pad1=0xA1, ns=0x12345678, tz=-480 (0xFE20), dl=0x03, pad2=0xB2
            0xEA, 0x07, 0x0C, 0x09, 0x12, 0x39, 0x2D, 0xA1,
            0x78, 0x56, 0x34, 0x12, 0x20, 0xFE, 0x03, 0xB2,
            // +0x28 last_access_time: unvalidated calendar + i16::MIN (-32768 = 0x8000) + nonzero pads
            0xFF, 0xFF, 0x00, 0xFF, 0xFE, 0xFD, 0xFC, 0xC3,
            0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x80, 0x80, 0xD4,
            // +0x38 modification_time: unvalidated calendar + i16::MAX (32767 = 0x7FFF) + nonzero pads
            0x00, 0x00, 0x63, 0x2A, 0x19, 0x3D, 0x3E, 0xE5,
            0x01, 0x00, 0x00, 0x80, 0xFF, 0x7F, 0xFF, 0xF6,
            // +0x48 attribute = 0xA500_0000_0000_0037 (standard + unknown high bits)
            0x37, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xA5,
            // +0x50 file_name = "boot\0" in UTF-16LE
            0x62, 0x00, 0x6F, 0x00, 0x6F, 0x00, 0x74, 0x00, 0x00, 0x00,
        ];

        let parsed = FileInfo::from_bytes(&raw_primary).expect("valid 90-byte record must parse");
        assert_eq!(parsed.header.size_of_info, 90);
        assert_eq!(parsed.header.file_size, 0x0123_4567_89AB_CDEF);
        assert_eq!(parsed.header.physical_size, 0xFEDC_BA98_7654_3210);
        assert_eq!(
            parsed.header.create_time,
            EfiTime {
                year: 2026,
                month: 12,
                day: 9,
                hour: 18,
                minute: 57,
                second: 45,
                pad1: 0xA1,
                nanosecond: 0x1234_5678,
                time_zone: -480,
                daylight: 0x03,
                pad2: 0xB2,
            }
        );
        assert_eq!(
            parsed.header.last_access_time,
            EfiTime {
                year: 0xFFFF,
                month: 0x00,
                day: 0xFF,
                hour: 0xFE,
                minute: 0xFD,
                second: 0xFC,
                pad1: 0xC3,
                nanosecond: 0xFFFF_FFFF,
                time_zone: -32768,
                daylight: 0x80,
                pad2: 0xD4,
            }
        );
        assert_eq!(
            parsed.header.modification_time,
            EfiTime {
                year: 0x0000,
                month: 99,
                day: 42,
                hour: 25,
                minute: 61,
                second: 62,
                pad1: 0xE5,
                nanosecond: 0x8000_0001,
                time_zone: 32767,
                daylight: 0xFF,
                pad2: 0xF6,
            }
        );
        assert_eq!(parsed.header.attribute, 0xA500_0000_0000_0037);
        assert_eq!(parsed.bytes(), &raw_primary[..]);
        assert_eq!(
            parsed.file_name_bytes(),
            &[0x62u8, 0x00, 0x6F, 0x00, 0x6F, 0x00, 0x74, 0x00][..]
        );
        let mut units = parsed.file_name_units();
        assert_eq!(units.next(), Some(0x0062));
        assert_eq!(units.next(), Some(0x006F));
        assert_eq!(units.next(), Some(0x006F));
        assert_eq!(units.next(), Some(0x0074));
        assert_eq!(units.next(), None);

        // Second independent fixture: exact 82-byte record exercising UEFI
        // timezone boundaries (-1440, +1440, 2047 unspecified) and 0/MAX scalars.
        let raw_boundaries: [u8; 82] = [
            // +0x00 size_of_info = 82
            0x52, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            // +0x08 file_size = 0
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            // +0x10 physical_size = u64::MAX
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            // +0x18 create_time: tz = -1440 (0xFA60)
            0x6C, 0x07, 0x01, 0x01, 0x00, 0x00, 0x00, 0x11,
            0x00, 0x00, 0x00, 0x00, 0x60, 0xFA, 0x01, 0x22,
            // +0x28 last_access_time: tz = +1440 (0x05A0)
            0x0F, 0x27, 0x0C, 0x1F, 0x17, 0x3B, 0x3B, 0x33,
            0xFF, 0xC9, 0x9A, 0x3B, 0xA0, 0x05, 0x02, 0x44,
            // +0x38 modification_time: tz = 2047 (0x07FF, EFI_UNSPECIFIED_TIMEZONE)
            0xB2, 0x07, 0x06, 0x0F, 0x0C, 0x1E, 0x1F, 0x55,
            0x01, 0x02, 0x03, 0x04, 0xFF, 0x07, 0x00, 0x66,
            // +0x48 attribute = u64::MAX
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            // +0x50 empty NUL-terminated UTF-16LE name
            0x00, 0x00,
        ];

        let boundary = FileInfo::from_bytes(&raw_boundaries).expect("exact 82-byte record must parse");
        assert_eq!(boundary.header.size_of_info, 82);
        assert_eq!(boundary.header.file_size, 0);
        assert_eq!(boundary.header.physical_size, u64::MAX);
        assert_eq!(boundary.header.create_time.year, 1900);
        assert_eq!(boundary.header.create_time.time_zone, -1440);
        assert_eq!(boundary.header.create_time.pad1, 0x11);
        assert_eq!(boundary.header.create_time.pad2, 0x22);
        assert_eq!(boundary.header.last_access_time.year, 9999);
        assert_eq!(boundary.header.last_access_time.nanosecond, 999_999_999);
        assert_eq!(boundary.header.last_access_time.time_zone, 1440);
        assert_eq!(boundary.header.last_access_time.pad1, 0x33);
        assert_eq!(boundary.header.last_access_time.pad2, 0x44);
        assert_eq!(boundary.header.modification_time.year, 1970);
        assert_eq!(boundary.header.modification_time.nanosecond, 0x0403_0201);
        assert_eq!(boundary.header.modification_time.time_zone, 2047);
        assert_eq!(boundary.header.modification_time.pad1, 0x55);
        assert_eq!(boundary.header.modification_time.pad2, 0x66);
        assert_eq!(boundary.header.attribute, u64::MAX);
        assert_eq!(boundary.bytes(), &raw_boundaries[..]);
        assert_eq!(boundary.file_name_bytes(), EMPTY_BYTES);
        assert_eq!(boundary.file_name_units().next(), None);
    }

    #[test]
    fn short_and_declared_size_bounds() {
        let mut exact_min = [0u8; 82];
        write_u64_le(&mut exact_min, 0, 82);
        write_u64_le(&mut exact_min, 8, 0x1122_3344_5566_7788);

        // Short inputs (below 82 bytes) must be rejected even when prefix bytes
        // are otherwise valid.
        assert_eq!(FileInfo::from_bytes(&[]), None);
        assert_eq!(FileInfo::from_bytes(&exact_min[..1]), None);
        assert_eq!(FileInfo::from_bytes(&exact_min[..79]), None);
        assert_eq!(FileInfo::from_bytes(&exact_min[..80]), None);
        assert_eq!(FileInfo::from_bytes(&exact_min[..81]), None);

        // Positive repair: full 82-byte serialized record succeeds without
        // requiring the 88-byte C `sizeof(EFI_FILE_INFO)`.
        let min_parsed = FileInfo::from_bytes(&exact_min).expect("exact 82-byte record must parse");
        assert_eq!(min_parsed.header.size_of_info, 82);
        assert_eq!(min_parsed.header.file_size, 0x1122_3344_5566_7788);
        assert_eq!(min_parsed.bytes().len(), 82);
        assert_eq!(min_parsed.file_name_bytes(), EMPTY_BYTES);
        assert_eq!(min_parsed.file_name_units().len(), 0);

        // Declared size < 82 must be rejected even inside a larger buffer with a
        // valid NUL terminator at offset 80.
        let mut oversized_backing = [0xAAu8; 104];
        oversized_backing[80] = 0x61; // 'a'
        oversized_backing[81] = 0x00;
        oversized_backing[82] = 0x00;
        oversized_backing[83] = 0x00;
        for bad_small in [0u64, 1, 79, 80, 81] {
            write_u64_le(&mut oversized_backing, 0, bad_small);
            assert_eq!(FileInfo::from_bytes(&oversized_backing), None);
        }

        // Positive repair: setting declared size to 84 accepts the exact record
        // and limits `bytes()` to the declared 84-byte prefix.
        write_u64_le(&mut oversized_backing, 0, 84);
        let repaired_small =
            FileInfo::from_bytes(&oversized_backing).expect("repaired size 84 must parse");
        assert_eq!(repaired_small.bytes().len(), 84);
        assert_eq!(repaired_small.bytes(), &oversized_backing[..84]);
        assert_eq!(repaired_small.file_name_bytes(), &[0x61u8, 0x00][..]);

        // Declared size > input.len() (including huge/unrepresentable u64 values)
        // must be rejected even though a valid NUL already exists inside input.
        let mut bounded_backing = [0u8; 86];
        bounded_backing[80] = 0x7A; // 'z'
        bounded_backing[81] = 0x00;
        bounded_backing[82] = 0x00;
        bounded_backing[83] = 0x00;
        bounded_backing[84] = 0xDE;
        bounded_backing[85] = 0xAD;
        for bad_large in [87u64, 88, 0x0000_0001_0000_0056, u64::MAX] {
            write_u64_le(&mut bounded_backing, 0, bad_large);
            assert_eq!(FileInfo::from_bytes(&bounded_backing), None);
        }

        // Positive repair on the same buffer: declared size == input.len() (86).
        write_u64_le(&mut bounded_backing, 0, 86);
        let repaired_large =
            FileInfo::from_bytes(&bounded_backing).expect("repaired size 86 must parse");
        assert_eq!(repaired_large.bytes(), &bounded_backing[..]);
        assert_eq!(repaired_large.file_name_bytes(), &[0x7Au8, 0x00][..]);
    }

    #[test]
    fn terminator_must_fit_declared_record() {
        // Larger backing contains `"ab\0"` at offsets 80..86 plus trailing zeros
        // in 86..96. A truncated declared Size must never scan beyond Size.
        let mut buf = [0u8; 96];
        buf[80] = 0x61; // 'a'
        buf[81] = 0x00;
        buf[82] = 0x62; // 'b'
        buf[83] = 0x00;
        buf[84] = 0x00; // NUL low byte
        buf[85] = 0x00; // NUL high byte

        // Declared size 82 covers only "a" (no NUL inside declared record).
        write_u64_le(&mut buf, 0, 82);
        assert_eq!(FileInfo::from_bytes(&buf), None);

        // Declared size 84 covers "ab" right before the NUL at 84..86.
        write_u64_le(&mut buf, 0, 84);
        assert_eq!(FileInfo::from_bytes(&buf), None);

        // Declared size 85 covers "ab" plus only the first byte of the NUL unit;
        // the second NUL byte at offset 85 lies outside declared Size.
        write_u64_le(&mut buf, 0, 85);
        assert_eq!(FileInfo::from_bytes(&buf), None);

        // Positive repair: declared size 86 ends at the exact terminator byte.
        write_u64_le(&mut buf, 0, 86);
        let exact_end = FileInfo::from_bytes(&buf).expect("terminator ending at Size must parse");
        assert_eq!(exact_end.bytes(), &buf[..86]);
        assert_eq!(exact_end.file_name_bytes(), &[0x61u8, 0x00, 0x62, 0x00][..]);
        let mut exact_units = exact_end.file_name_units();
        assert_eq!(exact_units.next(), Some(0x0061));
        assert_eq!(exact_units.next(), Some(0x0062));
        assert_eq!(exact_units.next(), None);

        // Unterminated buffer with no NUL anywhere inside input.
        let mut unterminated = [0u8; 86];
        write_u64_le(&mut unterminated, 0, 86);
        unterminated[80..86].copy_from_slice(&[0x61, 0x00, 0x62, 0x00, 0x63, 0x00]);
        assert_eq!(FileInfo::from_bytes(&unterminated), None);

        // Positive repair: writing a complete NUL at 84..86 fixes parsing.
        unterminated[84] = 0x00;
        unterminated[85] = 0x00;
        let repaired = FileInfo::from_bytes(&unterminated).expect("repaired NUL must parse");
        assert_eq!(repaired.file_name_bytes(), &[0x61u8, 0x00, 0x62, 0x00][..]);
    }

    #[test]
    fn name_units_preserve_surrogates_and_bytes() {
        let mut buf = [0u8; 106];
        write_u64_le(&mut buf, 0, 106);
        let expected_name_bytes: [u8; 24] = [
            0x68, 0x00, // 0x0068 'h'
            0x76, 0x00, // 0x0076 'v'
            0x00, 0xD8, // 0xD800 lone high surrogate
            0x00, 0xDC, // 0xDC00 lone low surrogate
            0xFF, 0xDF, // 0xDFFF reversed low surrogate
            0x01, 0xD8, // 0xD801 reversed high surrogate
            0x3D, 0xD8, // 0xD83D valid pair high
            0x80, 0xDE, // 0xDE80 valid pair low
            0xFF, 0x00, // 0x00FF
            0x00, 0xFF, // 0xFF00
            0xFF, 0xFE, // 0xFEFF
            0xFF, 0xFF, // 0xFFFF
        ];
        buf[80..104].copy_from_slice(&expected_name_bytes);
        buf[104] = 0x00;
        buf[105] = 0x00;

        let parsed = FileInfo::from_bytes(&buf).expect("surrogate name must parse");
        assert_eq!(parsed.bytes(), &buf[..]);
        assert_eq!(parsed.file_name_bytes(), &expected_name_bytes[..]);

        let expected_units: [u16; 12] = [
            0x0068, 0x0076, 0xD800, 0xDC00, 0xDFFF, 0xD801, 0xD83D, 0xDE80, 0x00FF, 0xFF00,
            0xFEFF, 0xFFFF,
        ];

        let mut iter = parsed.file_name_units();
        assert_eq!(iter.len(), 12);
        assert_eq!(iter.size_hint(), (12, Some(12)));

        let cloned = iter.clone();
        let mut collected = [0u16; 12];
        for (idx, slot) in collected.iter_mut().enumerate() {
            assert_eq!(iter.len(), 12 - idx);
            *slot = iter.next().expect("expected raw UTF-16 code unit");
        }
        assert_eq!(collected, expected_units);
        assert_eq!(iter.len(), 0);
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next(), None);

        // Verify double-ended iteration on the cloned iterator without affecting
        // the original exhausted iterator.
        let mut rev_iter = cloned;
        assert_eq!(rev_iter.next_back(), Some(0xFFFF));
        assert_eq!(rev_iter.next_back(), Some(0xFEFF));
        assert_eq!(rev_iter.next(), Some(0x0068));
        assert_eq!(rev_iter.len(), 9);
    }

    #[test]
    fn aligned_nul_and_trailing_padding() {
        // Two nonzero UTF-16LE units whose adjacent bytes form [0x00, 0x00] at
        // odd relative offset 1 (absolute offsets 81..83):
        //   unit 0 @ 80..82 = [0x41, 0x00] = 0x0041
        //   unit 1 @ 82..84 = [0x00, 0x42] = 0x4200
        let mut straddle = [0u8; 86];
        straddle[80] = 0x41;
        straddle[81] = 0x00;
        straddle[82] = 0x00;
        straddle[83] = 0x42;
        straddle[84] = 0x00;
        straddle[85] = 0x00;

        // With declared size 84, only the unaligned [0x00, 0x00] at 81..83 lies
        // inside the record — must be rejected.
        write_u64_le(&mut straddle, 0, 84);
        assert_eq!(FileInfo::from_bytes(&straddle), None);

        // With declared size 85, byte 84 is a lone trailing zero byte after the
        // straddling zeros — still no complete aligned NUL, must be rejected.
        write_u64_le(&mut straddle, 0, 85);
        assert_eq!(FileInfo::from_bytes(&straddle), None);

        // Positive repair: declared size 86 includes the aligned NUL at 84..86
        // and preserves both nonzero units before it.
        write_u64_le(&mut straddle, 0, 86);
        let parsed_straddle =
            FileInfo::from_bytes(&straddle).expect("aligned NUL after straddling zero must parse");
        assert_eq!(
            parsed_straddle.file_name_bytes(),
            &[0x41u8, 0x00, 0x00, 0x42][..]
        );
        let mut straddle_units = parsed_straddle.file_name_units();
        assert_eq!(straddle_units.next(), Some(0x0041));
        assert_eq!(straddle_units.next(), Some(0x4200));
        assert_eq!(straddle_units.next(), None);

        // Exact minimum NUL plus 1 byte of odd trailing padding (declared size 83).
        let mut odd_min = [0u8; 83];
        write_u64_le(&mut odd_min, 0, 83);
        odd_min[80] = 0x00;
        odd_min[81] = 0x00;
        odd_min[82] = 0xEE;
        let parsed_odd_min =
            FileInfo::from_bytes(&odd_min).expect("82-byte NUL plus odd pad must parse");
        assert_eq!(parsed_odd_min.bytes(), &odd_min[..]);
        assert_eq!(parsed_odd_min.file_name_bytes(), EMPTY_BYTES);
        assert_eq!(parsed_odd_min.file_name_units().next(), None);

        // First terminator followed by arbitrary bytes and odd trailing padding
        // inside declared Size, plus extra backing bytes beyond declared Size.
        let mut trailing = [0xCCu8; 104];
        write_u64_le(&mut trailing, 0, 93);
        trailing[80..93].copy_from_slice(&[
            0x78, 0x00, // 'x'
            0x00, 0x00, // first aligned NUL (ends at offset 84)
            0x79, 0x00, // ignored post-terminator data
            0x00, 0x00, // ignored second NUL
            0xFF, 0xD8, 0x00, 0xAA, 0x55, // ignored odd-length trailing padding
        ]);
        let parsed_trailing =
            FileInfo::from_bytes(&trailing).expect("trailing post-NUL odd padding must parse");
        assert_eq!(parsed_trailing.bytes(), &trailing[..93]);
        assert_eq!(parsed_trailing.file_name_bytes(), &[0x78u8, 0x00][..]);
        let mut trailing_units = parsed_trailing.file_name_units();
        assert_eq!(trailing_units.next(), Some(0x0078));
        assert_eq!(trailing_units.next(), None);
    }

    #[test]
    fn unaligned_input_decodes_by_value() {
        let mut record = [0u8; 93];
        // +0x00 size_of_info = 93 (includes 5-byte odd trailing padding after NUL)
        record[0..8].copy_from_slice(&[0x5D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        // +0x08 file_size = 0x1122_3344_5566_7788
        record[8..16].copy_from_slice(&[0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
        // +0x10 physical_size = 0x99AA_BBCC_DDEE_FF00
        record[16..24].copy_from_slice(&[0x00, 0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99]);
        // +0x18 create_time (tz = -1 = 0xFFFF)
        record[24..40].copy_from_slice(&[
            0xE8, 0x07, 0x03, 0x0E, 0x09, 0x1A, 0x2B, 0x5A,
            0x44, 0x33, 0x22, 0x11, 0xFF, 0xFF, 0x01, 0xA5,
        ]);
        // +0x28 last_access_time (tz = 0)
        record[40..56].copy_from_slice(&[
            0xE9, 0x07, 0x04, 0x0F, 0x0A, 0x1B, 0x2C, 0x6B,
            0x88, 0x77, 0x66, 0x55, 0x00, 0x00, 0x02, 0xB6,
        ]);
        // +0x38 modification_time (tz = +330 = 0x014A)
        record[56..72].copy_from_slice(&[
            0xEA, 0x07, 0x05, 0x10, 0x0B, 0x1C, 0x2D, 0x7C,
            0xCC, 0xBB, 0xAA, 0x99, 0x4A, 0x01, 0x03, 0xC7,
        ]);
        // +0x48 attribute = 0x8000_0000_0000_0010
        record[72..80].copy_from_slice(&[0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80]);
        // +0x50 name = [0x0065, 0xD800, 0x0066, 0x0000] + 5 bytes odd trailing pad
        record[80..93].copy_from_slice(&[
            0x65, 0x00, 0x00, 0xD8, 0x66, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0x00, 0x7F,
        ]);

        let mut backing = AlignedBacking([0x55u8; 128]);
        assert_eq!(backing.0.as_ptr().addr() % 16, 0);

        for offset in [1usize, 2, 3, 4, 5, 6, 7] {
            backing.0.fill(0x55);
            backing.0[offset..offset + record.len()].copy_from_slice(&record);
            let slice = &backing.0[offset..offset + record.len() + 5];
            assert_eq!(slice.as_ptr().addr() % 8, offset);

            let parsed = FileInfo::from_bytes(slice).expect("unaligned slice must decode by value");
            assert_eq!(parsed.header.size_of_info, 93);
            assert_eq!(parsed.header.file_size, 0x1122_3344_5566_7788);
            assert_eq!(parsed.header.physical_size, 0x99AA_BBCC_DDEE_FF00);
            assert_eq!(parsed.header.create_time.year, 2024);
            assert_eq!(parsed.header.create_time.time_zone, -1);
            assert_eq!(parsed.header.create_time.nanosecond, 0x1122_3344);
            assert_eq!(parsed.header.create_time.pad1, 0x5A);
            assert_eq!(parsed.header.create_time.pad2, 0xA5);
            assert_eq!(parsed.header.last_access_time.year, 2025);
            assert_eq!(parsed.header.last_access_time.time_zone, 0);
            assert_eq!(parsed.header.modification_time.year, 2026);
            assert_eq!(parsed.header.modification_time.time_zone, 330);
            assert_eq!(parsed.header.modification_time.nanosecond, 0x99AA_BBCC);
            assert_eq!(parsed.header.attribute, 0x8000_0000_0000_0010);
            assert_eq!(parsed.bytes(), &record[..]);
            assert_eq!(
                parsed.file_name_bytes(),
                &[0x65u8, 0x00, 0x00, 0xD8, 0x66, 0x00][..]
            );
            let mut units = parsed.file_name_units();
            assert_eq!(units.next(), Some(0x0065));
            assert_eq!(units.next(), Some(0xD800));
            assert_eq!(units.next(), Some(0x0066));
            assert_eq!(units.next(), None);
        }

        // Rejection + positive repair at a genuinely 1-byte-misaligned offset.
        backing.0.fill(0x00);
        backing.0[1..1 + record.len()].copy_from_slice(&record);
        write_u64_le(&mut backing.0, 1, 81);
        assert_eq!(backing.0[1..].as_ptr().addr() % 8, 1);
        assert_eq!(FileInfo::from_bytes(&backing.0[1..1 + record.len()]), None);

        write_u64_le(&mut backing.0, 1, 93);
        let repaired = FileInfo::from_bytes(&backing.0[1..1 + record.len()])
            .expect("repaired unaligned record must parse");
        assert_eq!(repaired.bytes(), &record[..]);
    }

    #[test]
    fn borrowed_views_and_input_stability() {
        let mut buf = [0u8; 96];
        write_u64_le(&mut buf, 0, 88);
        write_u64_le(&mut buf, 8, 0x0000_0000_0000_1234);
        write_u64_le(&mut buf, 16, 0x0000_0000_0000_2000);
        write_u64_le(&mut buf, 72, 0x0000_0000_0000_0020);
        buf[24..40].copy_from_slice(&[
            0xEA, 0x07, 0x0C, 0x09, 0x01, 0x02, 0x03, 0x04,
            0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
        ]);
        buf[80..88].copy_from_slice(&[
            0x68, 0x00, // 'h'
            0x76, 0x00, // 'v'
            0x00, 0x00, // NUL
            0xAB, 0xCD, // trailing bytes inside declared 88-byte record
        ]);
        buf[88..96].copy_from_slice(&[0xEE; 8]);
        let snapshot_before = buf;

        let copied_header = {
            let mut info = FileInfo::from_bytes(&buf).expect("valid record must parse");
            assert_eq!(info.bytes().as_ptr(), buf.as_ptr());
            assert_eq!(info.file_name_bytes().as_ptr(), buf[80..].as_ptr());
            assert_eq!(info.bytes(), &snapshot_before[..88]);
            assert_eq!(info.file_name_bytes(), &[0x68u8, 0x00, 0x76, 0x00][..]);

            let original_header = info.header;

            // Mutating the public copied header must not alter the private
            // validated record or file-name slices.
            info.header.size_of_info = 0;
            info.header.file_size = u64::MAX;
            info.header.physical_size = 0;
            info.header.create_time = EfiTime::default();
            info.header.last_access_time = EfiTime::default();
            info.header.modification_time = EfiTime::default();
            info.header.attribute = 0;

            assert_eq!(info.header.size_of_info, 0);
            assert_eq!(info.header.file_size, u64::MAX);
            assert_eq!(info.bytes(), &snapshot_before[..88]);
            assert_eq!(info.bytes().as_ptr(), buf.as_ptr());
            assert_eq!(info.file_name_bytes(), &[0x68u8, 0x00, 0x76, 0x00][..]);
            let mut units = info.file_name_units();
            assert_eq!(units.next(), Some(0x0068));
            assert_eq!(units.next(), Some(0x0076));
            assert_eq!(units.next(), None);

            original_header
        };

        // Returned slices borrow the input buffer lifetime rather than `&self`.
        let (borrowed_record, borrowed_name) = {
            let tmp = FileInfo::from_bytes(&buf).expect("valid record must parse");
            (tmp.bytes(), tmp.file_name_bytes())
        };
        assert_eq!(borrowed_record, &snapshot_before[..88]);
        assert_eq!(borrowed_name, &[0x68u8, 0x00, 0x76, 0x00][..]);

        // Parsing left the input buffer untouched; mutating the buffer afterward
        // does not alter the previously copied header snapshot.
        assert_eq!(buf, snapshot_before);
        buf.fill(0xFF);
        assert_eq!(copied_header.size_of_info, 88);
        assert_eq!(copied_header.file_size, 0x1234);
        assert_eq!(copied_header.physical_size, 0x2000);
        assert_eq!(copied_header.attribute, 0x20);
        assert_eq!(copied_header.create_time.year, 2026);
        assert_eq!(copied_header.create_time.nanosecond, 0x0807_0605);
        assert_eq!(copied_header.create_time.time_zone, 0x0A09);
    }
}
