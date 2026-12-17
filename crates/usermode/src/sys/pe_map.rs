//! Pure offline PE32+ x64 DLL validation, section staging, base relocation,
//! import patching, TLS callback extraction, and Win32 page-protection planning.
//!
//! This module performs zero OS calls and touches zero target process memory;
//! all operations work purely on in-memory byte slices and buffers using the
//! workspace `pe` crate (`pe::ImageRef`, `pe::RelocStrictIter`,
//! `pe::ImportDescriptorIter`, `pe::ImportThunkIter`, `pe::TlsDirectory64`).

use core::fmt;
use core::mem::{offset_of, size_of};

use pe::{
    DataDirectory, DosHeader, FileHeader, ImageRef, ImportError, ImportLookup, NtHeaders,
    OptionalHeader64, RelocError, RelocStrictIter, RelocType, SectionCharacteristics,
    SectionHeader, TlsDirectory64,
};
use windows_sys::Win32::System::Memory::{
    PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, PAGE_NOCACHE,
    PAGE_READONLY, PAGE_READWRITE,
};

use crate::arch::PAGE_SIZE;

/// Minimum supported PE `SectionAlignment` (4 KiB, required for page-level W^X separation).
pub const MIN_SECTION_ALIGNMENT: u32 = PAGE_SIZE as u32;

/// Maximum supported PE `SectionAlignment` (64 KiB, matching Windows allocation granularity).
pub const MAX_SECTION_ALIGNMENT: u32 = 0x1_0000;

/// Minimum supported PE `FileAlignment` (512 bytes per PE/COFF specification).
pub const MIN_FILE_ALIGNMENT: u32 = 0x200;

/// Maximum supported PE `FileAlignment` (64 KiB per PE/COFF specification).
pub const MAX_FILE_ALIGNMENT: u32 = 0x1_0000;

/// Default maximum permitted virtual allocation size (`alloc_size`): 256 MiB.
pub const DEFAULT_MAX_IMAGE_SIZE: u32 = 256 * 1024 * 1024;

/// Default maximum permitted section count (96, matching the Windows PE loader limit).
pub const DEFAULT_MAX_SECTIONS: u16 = 96;

/// Upper bound on TLS callbacks collected from a single image to prevent runaway scans.
pub const MAX_TLS_CALLBACKS: usize = 1024;

const PAGE_SIZE_USIZE: usize = PAGE_SIZE as usize;
const IMAGE_BASE_OFFSET_IN_NT: usize =
    NtHeaders::OPTIONAL_HEADER_OFFSET + offset_of!(OptionalHeader64, image_base);

// Compile-time x64 ABI and PE32+ layout assertions.
const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(cfg!(target_endian = "little"));
    assert!(PAGE_SIZE == 0x1000);
    assert!(MIN_SECTION_ALIGNMENT == 0x1000);
    assert!(MAX_SECTION_ALIGNMENT == 0x1_0000);
    assert!(MIN_FILE_ALIGNMENT == 0x200);
    assert!(MAX_FILE_ALIGNMENT == 0x1_0000);
    assert!(size_of::<DosHeader>() == 0x40);
    assert!(NtHeaders::OPTIONAL_HEADER_OFFSET == 0x18);
    assert!(offset_of!(OptionalHeader64, image_base) == 0x18);
    assert!(IMAGE_BASE_OFFSET_IN_NT == 0x30);
    assert!(TlsDirectory64::SIZE == 0x28);
};

// ============================================================================
// Pure checked-arithmetic helpers
// ============================================================================

#[inline]
const fn is_aligned_u64(val: u64, align: u64) -> bool {
    align != 0 && align.is_power_of_two() && (val & (align - 1)) == 0
}

#[inline]
const fn align_up_u64(val: u64, align: u64) -> Option<u64> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    let mask = align - 1;
    match val.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

#[inline]
const fn align_up_usize(val: usize, align: usize) -> Option<usize> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    let mask = align - 1;
    match val.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

// ============================================================================
// Options, errors, and structured outputs
// ============================================================================

/// Policy options controlling [`validate_dll_pe64_with`] and [`validate_and_map_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidationOptions {
    /// Reject any section that has both `IMAGE_SCN_MEM_WRITE` and `IMAGE_SCN_MEM_EXECUTE` set.
    /// Defaults to `true`.
    pub reject_wx_sections: bool,
    /// Maximum allowed virtual allocation size (`alloc_size`) in bytes. Defaults to 256 MiB.
    pub max_image_size: u32,
    /// Maximum allowed number of sections. Defaults to 96.
    pub max_sections: u16,
}

impl Default for ValidationOptions {
    #[inline]
    fn default() -> Self {
        Self {
            reject_wx_sections: true,
            max_image_size: DEFAULT_MAX_IMAGE_SIZE,
            max_sections: DEFAULT_MAX_SECTIONS,
        }
    }
}

/// Owned representation of an unresolved PE import symbol for error diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnresolvedSymbol {
    /// Import by 16-bit ordinal.
    Ordinal(u16),
    /// Import by hint and ASCII symbol name.
    Name { hint: u16, name: String },
}

impl fmt::Display for UnresolvedSymbol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ordinal(ord) => write!(f, "#{ord}"),
            Self::Name { hint, name } => write!(f, "{name} (hint={hint})"),
        }
    }
}

/// Errors returned by offline PE32+ x64 DLL validation and mapping stages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeMapError {
    /// Caller supplied invalid [`ValidationOptions`] (e.g., zero limits).
    InvalidValidationOptions,
    /// Input buffer does not contain valid DOS + PE32+ NT headers.
    InvalidHeaders,
    /// COFF `Machine` is not AMD64 (`0x8664`).
    UnsupportedMachine(u16),
    /// COFF `Characteristics` does not include `IMAGE_FILE_DLL` (`0x2000`).
    NotADll,
    /// Section count is zero or exceeds the configured maximum.
    InvalidSectionCount { count: u16, max: u16 },
    /// Declared section header table extends past the end of the raw file.
    TruncatedSectionTable,
    /// `OptionalHeader64::number_of_rva_and_sizes` exceeds 16.
    InvalidDataDirectoryCount(u32),
    /// `SectionAlignment` is not a power of two within `[0x1000, 0x10000]`.
    InvalidSectionAlignment(u32),
    /// `FileAlignment` is not a power of two within `[0x200, SectionAlignment]`.
    InvalidFileAlignment(u32),
    /// `SizeOfHeaders` is zero, smaller than the header/section tables, or exceeds file/image bounds.
    InvalidSizeOfHeaders { size_of_headers: u32 },
    /// `SizeOfImage` is zero, `<= SizeOfHeaders`, overflows alignment, or exceeds configured cap.
    InvalidSizeOfImage { size_of_image: u32 },
    /// Image contains a non-zero CLR / COM descriptor directory (`IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`).
    UnsupportedClrImage,
    /// Image contains a non-zero delay-load import directory (`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`).
    UnsupportedDelayImport,
    /// Section has both `VirtualSize == 0` and `SizeOfRawData == 0`.
    EmptySection { index: usize },
    /// Section `VirtualAddress` is misaligned or overlaps PE headers.
    InvalidSectionVirtualAddress { index: usize, rva: u32 },
    /// Section virtual span overflows or exceeds `SizeOfImage`.
    SectionVirtualOutOfBounds { index: usize, rva: u32, size: u32 },
    /// Section raw data overlaps headers, overflows, or extends past the raw file buffer.
    SectionRawOutOfBounds {
        index: usize,
        raw_ptr: u32,
        raw_size: u32,
    },
    /// Section has both `MEM_WRITE` and `MEM_EXECUTE` set while W+X rejection is enabled.
    WritableExecutableSection { index: usize, rva: u32 },
    /// Two sections overlap in virtual address or 4-KiB page space.
    OverlappingSections {
        first_index: usize,
        second_index: usize,
    },
    /// Non-zero `AddressOfEntryPoint` does not lie inside any mapped section.
    EntryPointOutOfBounds(u32),
    /// Non-zero `AddressOfEntryPoint` lies inside a non-executable section.
    EntryPointNotExecutable { rva: u32, section_index: usize },
    /// Target `actual_base` is zero, misaligned to `SectionAlignment`, or overflows `u64`.
    InvalidBaseAddress(u64),
    /// Raw input slice is too short for `validated` during staging.
    RawBufferTooSmall { expected: usize, actual: usize },
    /// Staged image buffer is smaller than `validated.alloc_size`.
    ImageBufferTooSmall { expected: usize, actual: usize },
    /// Fallible staging buffer allocation failed.
    AllocationFailed(usize),
    /// Image must be relocated (`actual_base != preferred_image_base`) but `IMAGE_FILE_RELOCS_STRIPPED` is set.
    RelocsStripped {
        preferred_base: u64,
        actual_base: u64,
    },
    /// Malformed base relocation directory, block, or entry reported by [`RelocStrictIter`].
    InvalidRelocation(RelocError),
    /// Base relocation entry uses a type other than `Absolute` or `Dir64`.
    UnsupportedRelocType { reloc_type: RelocType, rva: u32 },
    /// Base relocation target `[rva, rva + 8)` falls in headers, an unmapped gap, or past image end.
    RelocTargetOutOfBounds { rva: u32 },
    /// Malformed import directory, descriptor, or thunk reported by `pe` import iterators.
    InvalidImport(ImportError),
    /// Import IAT slot `[rva, rva + 8)` falls in headers, an unmapped gap, or past image end.
    ImportIatOutOfBounds { rva: u32 },
    /// Caller-supplied import resolver returned `None` for a required symbol.
    UnresolvedImport {
        module: String,
        symbol: UnresolvedSymbol,
        iat_rva: u32,
    },
    /// TLS data directory is half-populated, smaller than `TlsDirectory64::SIZE`, or out of bounds.
    InvalidTlsDirectory { rva: u32, size: u32 },
    /// TLS raw template pointers are malformed (`end < start`).
    InvalidTlsTemplate {
        start: u64,
        end: u64,
        zero_fill: u32,
    },
    /// Image declares a non-empty static TLS data template (raw data or zero fill), which is unsupported.
    UnsupportedStaticTls {
        raw_data_size: u64,
        zero_fill_size: u32,
    },
    /// `TlsDirectory64::address_of_index` is non-zero and does not point inside a mapped section.
    InvalidTlsIndexAddress { va: u64 },
    /// `TlsDirectory64::address_of_callbacks` is non-zero and does not point inside a mapped section.
    InvalidTlsCallbacksTable { va: u64 },
    /// TLS callback pointer array reaches section/image end without a terminating `0u64` entry.
    TruncatedTlsCallbacks { rva: u32 },
    /// TLS callback count exceeded [`MAX_TLS_CALLBACKS`].
    TlsCallbackLimitExceeded { limit: usize },
    /// TLS callback VA does not resolve inside an executable mapped section span.
    TlsCallbackNotExecutable { va: u64, rva: Option<u32> },
}

impl fmt::Display for PeMapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidValidationOptions => write!(f, "invalid PE validation options"),
            Self::InvalidHeaders => write!(f, "invalid DOS or PE32+ NT headers"),
            Self::UnsupportedMachine(m) => {
                write!(f, "unsupported PE machine 0x{m:04X}, expected AMD64 (0x8664)")
            }
            Self::NotADll => write!(f, "PE image does not have IMAGE_FILE_DLL set"),
            Self::InvalidSectionCount { count, max } => {
                write!(f, "invalid PE section count {count} (allowed 1..={max})")
            }
            Self::TruncatedSectionTable => write!(f, "PE section header table is truncated"),
            Self::InvalidDataDirectoryCount(n) => {
                write!(f, "invalid PE NumberOfRvaAndSizes {n} (max 16)")
            }
            Self::InvalidSectionAlignment(a) => write!(
                f,
                "invalid PE SectionAlignment 0x{a:X} (must be power of two in 0x1000..=0x10000)"
            ),
            Self::InvalidFileAlignment(a) => write!(
                f,
                "invalid PE FileAlignment 0x{a:X} (must be power of two in 0x200..=SectionAlignment)"
            ),
            Self::InvalidSizeOfHeaders { size_of_headers } => {
                write!(f, "invalid PE SizeOfHeaders 0x{size_of_headers:X}")
            }
            Self::InvalidSizeOfImage { size_of_image } => {
                write!(f, "invalid PE SizeOfImage 0x{size_of_image:X}")
            }
            Self::UnsupportedClrImage => {
                write!(f, "CLR/.NET images (COM descriptor directory) are not supported")
            }
            Self::UnsupportedDelayImport => {
                write!(f, "delay-load import directory is not supported")
            }
            Self::EmptySection { index } => {
                write!(f, "PE section {index} has zero virtual and raw size")
            }
            Self::InvalidSectionVirtualAddress { index, rva } => {
                write!(f, "PE section {index} has invalid VirtualAddress 0x{rva:08X}")
            }
            Self::SectionVirtualOutOfBounds { index, rva, size } => write!(
                f,
                "PE section {index} virtual range [0x{rva:08X}..+0x{size:X}) exceeds SizeOfImage"
            ),
            Self::SectionRawOutOfBounds {
                index,
                raw_ptr,
                raw_size,
            } => write!(
                f,
                "PE section {index} raw range [0x{raw_ptr:08X}..+0x{raw_size:X}) is out of file bounds or overlaps headers"
            ),
            Self::WritableExecutableSection { index, rva } => write!(
                f,
                "PE section {index} at RVA 0x{rva:08X} is both writable and executable (W+X rejected)"
            ),
            Self::OverlappingSections {
                first_index,
                second_index,
            } => write!(
                f,
                "PE sections {first_index} and {second_index} overlap in virtual/page space"
            ),
            Self::EntryPointOutOfBounds(rva) => {
                write!(f, "PE entry point RVA 0x{rva:08X} is not inside any section")
            }
            Self::EntryPointNotExecutable { rva, section_index } => write!(
                f,
                "PE entry point RVA 0x{rva:08X} lies in non-executable section {section_index}"
            ),
            Self::InvalidBaseAddress(base) => {
                write!(f, "invalid target mapping base address 0x{base:016X}")
            }
            Self::RawBufferTooSmall { expected, actual } => write!(
                f,
                "raw PE buffer too small: need at least 0x{expected:X} bytes, got 0x{actual:X}"
            ),
            Self::ImageBufferTooSmall { expected, actual } => write!(
                f,
                "staged PE buffer too small: need at least 0x{expected:X} bytes, got 0x{actual:X}"
            ),
            Self::AllocationFailed(size) => {
                write!(f, "failed to allocate 0x{size:X}-byte staging image buffer")
            }
            Self::RelocsStripped {
                preferred_base,
                actual_base,
            } => write!(
                f,
                "cannot relocate PE from 0x{preferred_base:016X} to 0x{actual_base:016X}: IMAGE_FILE_RELOCS_STRIPPED is set"
            ),
            Self::InvalidRelocation(err) => write!(f, "invalid PE base relocation: {err}"),
            Self::UnsupportedRelocType { reloc_type, rva } => write!(
                f,
                "unsupported PE base relocation type {reloc_type:?} at RVA 0x{rva:08X}"
            ),
            Self::RelocTargetOutOfBounds { rva } => {
                write!(f, "PE base relocation target RVA 0x{rva:08X} is out of mapped section bounds")
            }
            Self::InvalidImport(err) => write!(f, "invalid PE import table: {err}"),
            Self::ImportIatOutOfBounds { rva } => {
                write!(f, "PE import IAT slot RVA 0x{rva:08X} is out of mapped section bounds")
            }
            Self::UnresolvedImport {
                module,
                symbol,
                iat_rva,
            } => write!(
                f,
                "unresolved PE import {module}!{symbol} (iat_rva=0x{iat_rva:08X})"
            ),
            Self::InvalidTlsDirectory { rva, size } => write!(
                f,
                "invalid PE TLS directory at RVA 0x{rva:08X} (size=0x{size:X})"
            ),
            Self::InvalidTlsTemplate {
                start,
                end,
                zero_fill,
            } => write!(
                f,
                "invalid PE TLS template range [0x{start:016X}..0x{end:016X}) (zero_fill=0x{zero_fill:X})"
            ),
            Self::UnsupportedStaticTls {
                raw_data_size,
                zero_fill_size,
            } => write!(
                f,
                "non-empty static TLS template is not supported (raw_data=0x{raw_data_size:X}, zero_fill=0x{zero_fill_size:X})"
            ),
            Self::InvalidTlsIndexAddress { va } => {
                write!(f, "PE TLS AddressOfIndex 0x{va:016X} is outside mapped sections")
            }
            Self::InvalidTlsCallbacksTable { va } => write!(
                f,
                "PE TLS AddressOfCallBacks 0x{va:016X} is outside mapped sections"
            ),
            Self::TruncatedTlsCallbacks { rva } => {
                write!(f, "unterminated PE TLS callback table at RVA 0x{rva:08X}")
            }
            Self::TlsCallbackLimitExceeded { limit } => {
                write!(f, "PE TLS callback count exceeded cap ({limit})")
            }
            Self::TlsCallbackNotExecutable { va, rva } => match rva {
                Some(r) => write!(
                    f,
                    "PE TLS callback 0x{va:016X} (RVA 0x{r:08X}) is not inside an executable section"
                ),
                None => write!(
                    f,
                    "PE TLS callback 0x{va:016X} is outside mapped image bounds"
                ),
            },
        }
    }
}

impl std::error::Error for PeMapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidRelocation(err) => Some(err),
            Self::InvalidImport(err) => Some(err),
            _ => None,
        }
    }
}

/// Validated metadata for a single PE section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedSection {
    /// Raw 8-byte COFF section short name.
    pub name: [u8; SectionHeader::SHORT_NAME_LENGTH],
    /// Section RVA (`IMAGE_SECTION_HEADER::VirtualAddress`), aligned to `SectionAlignment`.
    pub virtual_address: u32,
    /// Declared `VirtualSize` from the section header.
    pub virtual_size: u32,
    /// Effective virtual span in memory (`virtual_size` if non-zero, otherwise `size_of_raw_data`).
    pub mapped_size: u32,
    /// Raw file offset (`PointerToRawData`).
    pub pointer_to_raw_data: u32,
    /// Declared raw file size (`SizeOfRawData`).
    pub size_of_raw_data: u32,
    /// Number of bytes copied from the raw file (`size_of_raw_data.min(mapped_size)`).
    pub copy_size: u32,
    /// 4-KiB page-aligned start RVA (equal to `virtual_address`).
    pub page_start: u32,
    /// 4-KiB page-aligned span covering `mapped_size`.
    pub page_size: u32,
    /// Section characteristics flags (`IMAGE_SCN_*`).
    pub characteristics: SectionCharacteristics,
}

impl ValidatedSection {
    /// Returns the section name trimmed at the first embedded NUL byte, if valid UTF-8.
    #[inline]
    pub fn name_str(&self) -> Option<&str> {
        let len = self
            .name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.name.len());
        core::str::from_utf8(&self.name[..len]).ok()
    }

    /// Returns `true` if the half-open byte range `[rva, rva + len)` lies completely inside
    /// `[virtual_address, virtual_address + mapped_size)`.
    #[inline]
    pub const fn contains_range(&self, rva: u32, len: u32) -> bool {
        let start = rva as u64;
        let Some(end) = start.checked_add(len as u64) else {
            return false;
        };
        let sec_start = self.virtual_address as u64;
        let Some(sec_end) = sec_start.checked_add(self.mapped_size as u64) else {
            return false;
        };
        start >= sec_start && end <= sec_end
    }

    /// Returns `true` if `rva` lies inside `[virtual_address, virtual_address + mapped_size)`.
    #[inline]
    pub const fn contains_rva(&self, rva: u32) -> bool {
        self.contains_range(rva, 1)
    }

    /// Returns `true` if `IMAGE_SCN_MEM_EXECUTE` is set.
    #[inline]
    pub const fn is_executable(&self) -> bool {
        self.characteristics.mem_execute()
    }

    /// Returns `true` if `IMAGE_SCN_MEM_WRITE` is set.
    #[inline]
    pub const fn is_writable(&self) -> bool {
        self.characteristics.mem_write()
    }

    /// Returns `true` if `IMAGE_SCN_MEM_READ` is set.
    #[inline]
    pub const fn is_readable(&self) -> bool {
        self.characteristics.mem_read()
    }
}

/// Validated metadata for an x64 PE32+ DLL produced by [`validate_dll_pe64`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedDll {
    /// Validated `DosHeader::lfanew` byte offset of `NtHeaders`.
    pub lfanew: usize,
    /// COFF machine (`FileHeader::MACHINE_X64`).
    pub machine: u16,
    /// COFF `FileHeader::characteristics`.
    pub characteristics: u16,
    /// `OptionalHeader64::dll_characteristics`.
    pub dll_characteristics: u16,
    /// `OptionalHeader64::subsystem`.
    pub subsystem: u16,
    /// Preferred `OptionalHeader64::image_base`.
    pub preferred_image_base: u64,
    /// `OptionalHeader64::address_of_entry_point` (`0` for `/NOENTRY` DLLs).
    pub entry_point_rva: u32,
    /// `OptionalHeader64::section_alignment` (power of two in `[0x1000, 0x10000]`).
    pub section_alignment: u32,
    /// `OptionalHeader64::file_alignment` (power of two in `[0x200, section_alignment]`).
    pub file_alignment: u32,
    /// `OptionalHeader64::size_of_headers`.
    pub size_of_headers: u32,
    /// Declared `OptionalHeader64::size_of_image`.
    pub size_of_image: u32,
    /// Allocation size rounded up to `section_alignment` (guaranteed multiple of `PAGE_SIZE`).
    pub alloc_size: usize,
    /// `true` if `IMAGE_FILE_RELOCS_STRIPPED` is set in COFF characteristics.
    pub relocs_stripped: bool,
    /// Declared export data directory (zeroed if absent).
    pub export_dir: DataDirectory,
    /// Declared import data directory (zeroed if absent).
    pub import_dir: DataDirectory,
    /// Declared exception (`.pdata`) data directory (zeroed if absent).
    pub exception_dir: DataDirectory,
    /// Declared base relocation data directory (zeroed if absent).
    pub basereloc_dir: DataDirectory,
    /// Declared TLS data directory (zeroed if absent).
    pub tls_dir: DataDirectory,
    /// Declared IAT data directory (zeroed if absent).
    pub iat_dir: DataDirectory,
    /// Validated sections in original PE section-table order.
    pub sections: Vec<ValidatedSection>,
}

impl ValidatedDll {
    /// Returns the section whose mapped virtual span contains `rva`, if any.
    #[inline]
    pub fn section_containing_rva(&self, rva: u32) -> Option<&ValidatedSection> {
        self.sections.iter().find(|sec| sec.contains_rva(rva))
    }

    /// Returns the section whose mapped virtual span completely contains `[rva, rva + len)`.
    #[inline]
    pub fn section_containing_range(&self, rva: u32, len: u32) -> Option<&ValidatedSection> {
        self.sections
            .iter()
            .find(|sec| sec.contains_range(rva, len))
    }

    /// Returns `true` if `rva` lies inside an executable mapped section span.
    #[inline]
    pub fn is_rva_executable(&self, rva: u32) -> bool {
        self.section_containing_rva(rva)
            .is_some_and(ValidatedSection::is_executable)
    }

    /// Computes the relocated entry point VA for `actual_base`, or `None` if `entry_point_rva == 0`
    /// or addition overflows.
    #[inline]
    pub const fn entry_point_va(&self, actual_base: u64) -> Option<u64> {
        if self.entry_point_rva == 0 {
            return None;
        }
        actual_base.checked_add(self.entry_point_rva as u64)
    }
}

/// Summary of base relocation processing returned by [`apply_base_relocations`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelocStats {
    /// Wrapping relocation delta (`actual_base.wrapping_sub(preferred_image_base)`).
    pub delta: u64,
    /// Number of `IMAGE_REL_BASED_DIR64` fixups applied.
    pub applied: usize,
    /// `true` when `delta == 0` and relocation walking was skipped.
    pub skipped: bool,
}

/// Summary of import patching returned by [`resolve_imports_with`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportStats {
    /// Number of imported DLL descriptors processed.
    pub modules: usize,
    /// Total number of 64-bit IAT slots patched across all modules.
    pub thunks_resolved: usize,
    /// Number of imports resolved by symbol name.
    pub by_name: usize,
    /// Number of imports resolved by 16-bit ordinal.
    pub by_ordinal: usize,
}

/// Extracted TLS invocation plan from a staged and relocated PE32+ image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsPlan {
    /// `true` if the image declared a non-zero TLS data directory.
    pub present: bool,
    /// Relocated VA of the 32-bit TLS index variable (`AddressOfIndex`), if non-zero.
    pub address_of_index: Option<u64>,
    /// Relocated VAs of validated TLS callbacks in declared execution order.
    pub callbacks: Vec<u64>,
}

impl TlsPlan {
    /// Returns `true` if at least one TLS callback needs invocation.
    #[inline]
    pub fn has_callbacks(&self) -> bool {
        !self.callbacks.is_empty()
    }
}

/// Semantic region kind covered by a [`ProtectSpan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectSpanKind {
    /// PE headers (`[0, align_up(size_of_headers, PAGE_SIZE))`), mapped `PAGE_READONLY`.
    Headers,
    /// Mapped PE section identified by its index in [`ValidatedDll::sections`].
    Section { index: usize },
    /// Unmapped inter-section or trailing page gap, mapped `PAGE_NOACCESS`.
    Gap,
}

/// Page-aligned Win32 memory protection directive for a contiguous subrange of a mapped image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectSpan {
    /// Target virtual address (`actual_base + rva`).
    pub address: u64,
    /// Page-aligned RVA relative to `actual_base`.
    pub rva: u32,
    /// Page-aligned byte length (non-zero multiple of `PAGE_SIZE`).
    pub size: usize,
    /// Win32 `PAGE_*` memory protection constant.
    pub protect: u32,
    /// Region classification.
    pub kind: ProtectSpanKind,
}

/// Complete offline prepared image artifact returned by [`validate_and_map`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedDll {
    pub validated: ValidatedDll,
    pub actual_base: u64,
    pub image: Vec<u8>,
    pub reloc_stats: RelocStats,
    pub import_stats: ImportStats,
    pub tls: TlsPlan,
    pub protections: Vec<ProtectSpan>,
}

// ============================================================================
// Internal validation helpers
// ============================================================================

fn validate_actual_base(validated: &ValidatedDll, actual_base: u64) -> Result<(), PeMapError> {
    if actual_base == 0 {
        return Err(PeMapError::InvalidBaseAddress(actual_base));
    }
    let align = u64::from(validated.section_alignment);
    if !is_aligned_u64(actual_base, align) {
        return Err(PeMapError::InvalidBaseAddress(actual_base));
    }
    let alloc_u64 =
        u64::try_from(validated.alloc_size).map_err(|_| PeMapError::InvalidBaseAddress(actual_base))?;
    if actual_base.checked_add(alloc_u64).is_none() {
        return Err(PeMapError::InvalidBaseAddress(actual_base));
    }
    Ok(())
}

// ============================================================================
// Stage 1: PE32+ x64 DLL validation
// ============================================================================

/// Validates raw PE32+ x64 DLL bytes with default strict policy (W+X sections rejected).
///
/// Parses headers via [`pe::ImageRef`], requires `IMAGE_FILE_MACHINE_AMD64` (`0x8664`),
/// PE32+ optional header (`0x020B`), and `IMAGE_FILE_DLL` (`0x2000`), validates alignment,
/// headers, section raw/virtual bounds and non-overlap, validates that a non-zero entry point
/// falls inside an executable section, rejects CLR and delay-import directories, rejects W+X
/// sections, and computes `size_of_image` and `alloc_size`.
pub fn validate_dll_pe64(bytes: &[u8]) -> Result<ValidatedDll, PeMapError> {
    validate_dll_pe64_with(bytes, &ValidationOptions::default())
}

/// Validates raw PE32+ x64 DLL bytes using caller-supplied [`ValidationOptions`].
pub fn validate_dll_pe64_with(
    bytes: &[u8],
    opts: &ValidationOptions,
) -> Result<ValidatedDll, PeMapError> {
    if opts.max_sections == 0 || opts.max_image_size < MIN_SECTION_ALIGNMENT {
        return Err(PeMapError::InvalidValidationOptions);
    }

    let img = ImageRef::from_bytes(bytes).ok_or(PeMapError::InvalidHeaders)?;
    let lfanew = img.lfanew();
    let nt = img.nt_headers();

    if !img.is_x64() {
        return Err(PeMapError::UnsupportedMachine(nt.file_hdr.machine));
    }
    if (nt.file_hdr.characteristics & FileHeader::CHAR_DLL) == 0 {
        return Err(PeMapError::NotADll);
    }

    let num_sections = nt.file_hdr.number_of_sections;
    if num_sections == 0 || num_sections > opts.max_sections {
        return Err(PeMapError::InvalidSectionCount {
            count: num_sections,
            max: opts.max_sections,
        });
    }

    let opt = &nt.optional_hdr;
    if opt.number_of_rva_and_sizes as usize > DataDirectory::COUNT {
        return Err(PeMapError::InvalidDataDirectoryCount(
            opt.number_of_rva_and_sizes,
        ));
    }

    let opt_size = usize::from(nt.file_hdr.size_of_optional_header);
    let sec_table_start = lfanew
        .checked_add(NtHeaders::OPTIONAL_HEADER_OFFSET)
        .and_then(|off| off.checked_add(opt_size))
        .ok_or(PeMapError::TruncatedSectionTable)?;
    let sec_table_bytes = usize::from(num_sections)
        .checked_mul(SectionHeader::SIZE)
        .ok_or(PeMapError::TruncatedSectionTable)?;
    let sec_table_end = sec_table_start
        .checked_add(sec_table_bytes)
        .ok_or(PeMapError::TruncatedSectionTable)?;
    if sec_table_end > bytes.len() {
        return Err(PeMapError::TruncatedSectionTable);
    }

    let section_alignment = opt.section_alignment;
    if !section_alignment.is_power_of_two()
        || !(MIN_SECTION_ALIGNMENT..=MAX_SECTION_ALIGNMENT).contains(&section_alignment)
    {
        return Err(PeMapError::InvalidSectionAlignment(section_alignment));
    }

    let file_alignment = opt.file_alignment;
    if !file_alignment.is_power_of_two()
        || file_alignment < MIN_FILE_ALIGNMENT
        || file_alignment > section_alignment.min(MAX_FILE_ALIGNMENT)
    {
        return Err(PeMapError::InvalidFileAlignment(file_alignment));
    }

    let size_of_headers = opt.size_of_headers;
    let size_of_headers_usize =
        usize::try_from(size_of_headers).map_err(|_| PeMapError::InvalidSizeOfHeaders {
            size_of_headers,
        })?;
    if size_of_headers == 0
        || size_of_headers_usize < sec_table_end
        || size_of_headers_usize > bytes.len()
    {
        return Err(PeMapError::InvalidSizeOfHeaders { size_of_headers });
    }

    let size_of_image = opt.size_of_image;
    if size_of_image == 0
        || size_of_image <= size_of_headers
        || size_of_image > opts.max_image_size
    {
        return Err(PeMapError::InvalidSizeOfImage { size_of_image });
    }

    let alloc_size_u64 = align_up_u64(u64::from(size_of_image), u64::from(section_alignment))
        .ok_or(PeMapError::InvalidSizeOfImage { size_of_image })?;
    if alloc_size_u64 > u64::from(opts.max_image_size) {
        return Err(PeMapError::InvalidSizeOfImage { size_of_image });
    }
    let alloc_size = usize::try_from(alloc_size_u64)
        .map_err(|_| PeMapError::InvalidSizeOfImage { size_of_image })?;

    // Reject CLR (.NET) and delay-load import directories (including half-populated entries).
    if let Some(clr_dir) = img.data_directory(DataDirectory::COM_DESCRIPTOR_INDEX)
        && (clr_dir.virtual_address != 0 || clr_dir.size != 0)
    {
        return Err(PeMapError::UnsupportedClrImage);
    }
    if let Some(delay_dir) = img.data_directory(DataDirectory::DELAY_IMPORT_INDEX)
        && (delay_dir.virtual_address != 0 || delay_dir.size != 0)
    {
        return Err(PeMapError::UnsupportedDelayImport);
    }

    let headers_page_end = align_up_u64(u64::from(size_of_headers), PAGE_SIZE)
        .ok_or(PeMapError::InvalidSizeOfHeaders { size_of_headers })?;

    let mut sections = Vec::with_capacity(usize::from(num_sections));
    let entry_rva = opt.address_of_entry_point;

    for (index, sec) in img.sections().enumerate() {
        let va = sec.virtual_address;
        let virt_size = sec.virtual_size;
        let raw_size = sec.size_of_raw_data;
        let raw_ptr = sec.pointer_to_raw_data;
        let chars = sec.characteristics;

        let mapped_size = if virt_size != 0 { virt_size } else { raw_size };
        if mapped_size == 0 {
            return Err(PeMapError::EmptySection { index });
        }

        if u64::from(va) < headers_page_end
            || !is_aligned_u64(u64::from(va), u64::from(section_alignment))
        {
            return Err(PeMapError::InvalidSectionVirtualAddress { index, rva: va });
        }

        let va_end = u64::from(va)
            .checked_add(u64::from(mapped_size))
            .ok_or(PeMapError::SectionVirtualOutOfBounds {
                index,
                rva: va,
                size: mapped_size,
            })?;
        if va_end > u64::from(size_of_image) {
            return Err(PeMapError::SectionVirtualOutOfBounds {
                index,
                rva: va,
                size: mapped_size,
            });
        }

        let page_end = align_up_u64(va_end, PAGE_SIZE).ok_or(
            PeMapError::SectionVirtualOutOfBounds {
                index,
                rva: va,
                size: mapped_size,
            },
        )?;
        if page_end > alloc_size_u64 {
            return Err(PeMapError::SectionVirtualOutOfBounds {
                index,
                rva: va,
                size: mapped_size,
            });
        }
        let page_size = u32::try_from(page_end - u64::from(va)).map_err(|_| {
            PeMapError::SectionVirtualOutOfBounds {
                index,
                rva: va,
                size: mapped_size,
            }
        })?;

        if raw_size > 0 {
            if raw_ptr < size_of_headers {
                return Err(PeMapError::SectionRawOutOfBounds {
                    index,
                    raw_ptr,
                    raw_size,
                });
            }
            let raw_end = u64::from(raw_ptr)
                .checked_add(u64::from(raw_size))
                .ok_or(PeMapError::SectionRawOutOfBounds {
                    index,
                    raw_ptr,
                    raw_size,
                })?;
            if raw_end > bytes.len() as u64 {
                return Err(PeMapError::SectionRawOutOfBounds {
                    index,
                    raw_ptr,
                    raw_size,
                });
            }
        }

        if opts.reject_wx_sections && chars.mem_write() && chars.mem_execute() {
            return Err(PeMapError::WritableExecutableSection { index, rva: va });
        }

        let copy_size = raw_size.min(mapped_size);
        sections.push(ValidatedSection {
            name: sec.short_name,
            virtual_address: va,
            virtual_size: virt_size,
            mapped_size,
            pointer_to_raw_data: raw_ptr,
            size_of_raw_data: raw_size,
            copy_size,
            page_start: va,
            page_size,
            characteristics: chars,
        });
    }

    if sections.len() != usize::from(num_sections) {
        return Err(PeMapError::TruncatedSectionTable);
    }

    // Verify pairwise non-overlap across virtual and 4-KiB page spans by sorting a lightweight
    // index view on ascending `page_start`.
    let mut order: Vec<(u64, u64, usize)> = sections
        .iter()
        .enumerate()
        .map(|(idx, s)| {
            let start = u64::from(s.page_start);
            let end = start + u64::from(s.page_size);
            (start, end, idx)
        })
        .collect();
    order.sort_unstable_by_key(|&(start, _, idx)| (start, idx));

    for pair in order.windows(2) {
        let (_, prev_end, prev_idx) = pair[0];
        let (curr_start, _, curr_idx) = pair[1];
        if prev_end > curr_start {
            return Err(PeMapError::OverlappingSections {
                first_index: prev_idx,
                second_index: curr_idx,
            });
        }
    }

    if entry_rva != 0 {
        let Some((section_index, sec)) = sections
            .iter()
            .enumerate()
            .find(|(_, s)| s.contains_rva(entry_rva))
        else {
            return Err(PeMapError::EntryPointOutOfBounds(entry_rva));
        };
        if !sec.is_executable() {
            return Err(PeMapError::EntryPointNotExecutable {
                rva: entry_rva,
                section_index,
            });
        }
    }

    let dir = |idx: usize| img.data_directory(idx).unwrap_or_default();

    Ok(ValidatedDll {
        lfanew,
        machine: nt.file_hdr.machine,
        characteristics: nt.file_hdr.characteristics,
        dll_characteristics: opt.dll_characteristics,
        subsystem: opt.subsystem,
        preferred_image_base: opt.image_base,
        entry_point_rva: entry_rva,
        section_alignment,
        file_alignment,
        size_of_headers,
        size_of_image,
        alloc_size,
        relocs_stripped: (nt.file_hdr.characteristics & FileHeader::CHAR_RELOCS_STRIPPED) != 0,
        export_dir: dir(DataDirectory::EXPORT_INDEX),
        import_dir: dir(DataDirectory::IMPORT_INDEX),
        exception_dir: dir(DataDirectory::EXCEPTION_INDEX),
        basereloc_dir: dir(DataDirectory::BASERELOC_INDEX),
        tls_dir: dir(DataDirectory::TLS_INDEX),
        iat_dir: dir(DataDirectory::IAT_INDEX),
        sections,
    })
}

// ============================================================================
// Stage 2: Offline section staging
// ============================================================================

/// Stages a validated PE32+ DLL from disk layout (`raw`) into mapped virtual layout (`alloc_size`
/// bytes) for target base `actual_base`.
///
/// Allocates a zero-initialized buffer of `validated.alloc_size` bytes, copies PE headers
/// (`0..size_of_headers`), copies each section's initialized raw payload (`copy_size` bytes) to
/// its `virtual_address` while leaving BSS tails, page padding, and inter-section gaps zeroed,
/// and writes `actual_base` into `OptionalHeader64::image_base`.
pub fn stage_image_sections(
    raw: &[u8],
    validated: &ValidatedDll,
    actual_base: u64,
) -> Result<Vec<u8>, PeMapError> {
    validate_actual_base(validated, actual_base)?;

    let hdr_len = usize::try_from(validated.size_of_headers).map_err(|_| {
        PeMapError::InvalidSizeOfHeaders {
            size_of_headers: validated.size_of_headers,
        }
    })?;
    if raw.len() < hdr_len {
        return Err(PeMapError::RawBufferTooSmall {
            expected: hdr_len,
            actual: raw.len(),
        });
    }
    if validated.alloc_size < hdr_len {
        return Err(PeMapError::ImageBufferTooSmall {
            expected: hdr_len,
            actual: validated.alloc_size,
        });
    }

    let ib_off = validated
        .lfanew
        .checked_add(IMAGE_BASE_OFFSET_IN_NT)
        .ok_or(PeMapError::InvalidHeaders)?;
    let ib_end = ib_off.checked_add(8).ok_or(PeMapError::InvalidHeaders)?;
    if ib_end > hdr_len {
        return Err(PeMapError::InvalidHeaders);
    }

    // Pre-validate every section copy span against `raw` and `alloc_size` before allocating.
    for (index, sec) in validated.sections.iter().enumerate() {
        let copy_len = usize::try_from(sec.copy_size).map_err(|_| {
            PeMapError::SectionRawOutOfBounds {
                index,
                raw_ptr: sec.pointer_to_raw_data,
                raw_size: sec.size_of_raw_data,
            }
        })?;
        if copy_len == 0 {
            continue;
        }
        let src_start = usize::try_from(sec.pointer_to_raw_data).map_err(|_| {
            PeMapError::SectionRawOutOfBounds {
                index,
                raw_ptr: sec.pointer_to_raw_data,
                raw_size: sec.size_of_raw_data,
            }
        })?;
        let src_end = src_start.checked_add(copy_len).ok_or(
            PeMapError::SectionRawOutOfBounds {
                index,
                raw_ptr: sec.pointer_to_raw_data,
                raw_size: sec.size_of_raw_data,
            },
        )?;
        if src_end > raw.len() {
            return Err(PeMapError::RawBufferTooSmall {
                expected: src_end,
                actual: raw.len(),
            });
        }
        let dst_start = usize::try_from(sec.virtual_address).map_err(|_| {
            PeMapError::SectionVirtualOutOfBounds {
                index,
                rva: sec.virtual_address,
                size: sec.mapped_size,
            }
        })?;
        let dst_end = dst_start.checked_add(copy_len).ok_or(
            PeMapError::SectionVirtualOutOfBounds {
                index,
                rva: sec.virtual_address,
                size: sec.mapped_size,
            },
        )?;
        if dst_end > validated.alloc_size {
            return Err(PeMapError::ImageBufferTooSmall {
                expected: dst_end,
                actual: validated.alloc_size,
            });
        }
    }

    let mut image = Vec::new();
    image
        .try_reserve_exact(validated.alloc_size)
        .map_err(|_| PeMapError::AllocationFailed(validated.alloc_size))?;
    image.resize(validated.alloc_size, 0);

    image[..hdr_len].copy_from_slice(&raw[..hdr_len]);

    for sec in &validated.sections {
        let copy_len = sec.copy_size as usize;
        if copy_len == 0 {
            continue;
        }
        let src_start = sec.pointer_to_raw_data as usize;
        let dst_start = sec.virtual_address as usize;
        image[dst_start..dst_start + copy_len]
            .copy_from_slice(&raw[src_start..src_start + copy_len]);
    }

    image[ib_off..ib_end].copy_from_slice(&actual_base.to_le_bytes());

    Ok(image)
}

// ============================================================================
// Stage 3: Base relocations (DIR64)
// ============================================================================

/// Applies PE32+ base relocations in-place to a staged `image` mapped at `actual_base`.
///
/// - When `actual_base == validated.preferred_image_base` (`delta == 0`), skips relocation
///   processing (even if `IMAGE_FILE_RELOCS_STRIPPED` is set) and returns `RelocStats { skipped: true, .. }`.
/// - When `delta != 0` and `IMAGE_FILE_RELOCS_STRIPPED` is set, returns [`PeMapError::RelocsStripped`].
/// - Otherwise walks the base relocation directory with [`pe::RelocStrictIter`], skipping
///   `Absolute` padding entries, validating all `Dir64` target spans inside mapped sections,
///   rejecting any other relocation type or malformed block, and transactionally applying
///   unaligned-safe wrapping 64-bit additions (`old.wrapping_add(delta)`).
pub fn apply_base_relocations(
    image: &mut [u8],
    validated: &ValidatedDll,
    actual_base: u64,
) -> Result<RelocStats, PeMapError> {
    validate_actual_base(validated, actual_base)?;

    if image.len() < validated.alloc_size {
        return Err(PeMapError::ImageBufferTooSmall {
            expected: validated.alloc_size,
            actual: image.len(),
        });
    }

    let delta = actual_base.wrapping_sub(validated.preferred_image_base);
    if delta == 0 {
        return Ok(RelocStats {
            delta: 0,
            applied: 0,
            skipped: true,
        });
    }

    if validated.relocs_stripped {
        return Err(PeMapError::RelocsStripped {
            preferred_base: validated.preferred_image_base,
            actual_base,
        });
    }

    // Pass 1: strictly parse and validate all relocation entries before mutating `image`.
    let mut targets: Vec<usize> = Vec::new();
    for entry in RelocStrictIter::new(image, validated.basereloc_dir) {
        let info = entry.map_err(PeMapError::InvalidRelocation)?;
        match info.reloc_type {
            RelocType::Absolute => continue,
            RelocType::Dir64 => {
                if info.rva < validated.size_of_headers
                    || validated.section_containing_range(info.rva, 8).is_none()
                {
                    return Err(PeMapError::RelocTargetOutOfBounds { rva: info.rva });
                }
                let off = usize::try_from(info.rva)
                    .map_err(|_| PeMapError::RelocTargetOutOfBounds { rva: info.rva })?;
                let end = off
                    .checked_add(8)
                    .ok_or(PeMapError::RelocTargetOutOfBounds { rva: info.rva })?;
                if end > image.len() {
                    return Err(PeMapError::RelocTargetOutOfBounds { rva: info.rva });
                }
                targets.push(off);
            }
            other => {
                return Err(PeMapError::UnsupportedRelocType {
                    reloc_type: other,
                    rva: info.rva,
                });
            }
        }
    }

    // Pass 2: apply validated DIR64 patches (unaligned-safe, wrapping u64 addition).
    for &off in &targets {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&image[off..off + 8]);
        let patched = u64::from_le_bytes(raw).wrapping_add(delta);
        image[off..off + 8].copy_from_slice(&patched.to_le_bytes());
    }

    Ok(RelocStats {
        delta,
        applied: targets.len(),
        skipped: false,
    })
}

// ============================================================================
// Stage 4: Import table resolution & IAT patching
// ============================================================================

/// Walks PE32+ import descriptors and thunks via [`pe::ImageRef::imports`] and
/// [`pe::ImageRef::import_thunks`], resolves each symbol via `resolver`, and patches the
/// corresponding 64-bit IAT slots in `image`.
///
/// Resolution is transactional: if any descriptor, thunk, IAT slot, or symbol lookup fails,
/// no IAT bytes in `image` are modified.
pub fn resolve_imports_with<F>(
    image: &mut [u8],
    validated: &ValidatedDll,
    actual_base: u64,
    mut resolver: F,
) -> Result<ImportStats, PeMapError>
where
    F: FnMut(&str, ImportLookup<'_>) -> Option<u64>,
{
    validate_actual_base(validated, actual_base)?;

    if image.len() < validated.alloc_size {
        return Err(PeMapError::ImageBufferTooSmall {
            expected: validated.alloc_size,
            actual: image.len(),
        });
    }

    let mut stats = ImportStats::default();
    let mut patches: Vec<(usize, u64)> = Vec::new();

    {
        let img = ImageRef::from_bytes(image).ok_or(PeMapError::InvalidHeaders)?;

        for desc_res in img.imports() {
            let desc_info = desc_res.map_err(PeMapError::InvalidImport)?;
            stats.modules += 1;

            for thunk_res in img.import_thunks(&desc_info.descriptor) {
                let thunk = thunk_res.map_err(PeMapError::InvalidImport)?;

                if thunk.iat_rva < validated.size_of_headers
                    || validated
                        .section_containing_range(thunk.iat_rva, 8)
                        .is_none()
                {
                    return Err(PeMapError::ImportIatOutOfBounds { rva: thunk.iat_rva });
                }
                let iat_off = usize::try_from(thunk.iat_rva)
                    .map_err(|_| PeMapError::ImportIatOutOfBounds { rva: thunk.iat_rva })?;
                let iat_end = iat_off
                    .checked_add(8)
                    .ok_or(PeMapError::ImportIatOutOfBounds { rva: thunk.iat_rva })?;
                if iat_end > image.len() {
                    return Err(PeMapError::ImportIatOutOfBounds { rva: thunk.iat_rva });
                }

                let Some(resolved_va) = resolver(desc_info.name, thunk.lookup) else {
                    let symbol = match thunk.lookup {
                        ImportLookup::Ordinal(ord) => UnresolvedSymbol::Ordinal(ord),
                        ImportLookup::Name { hint, name } => UnresolvedSymbol::Name {
                            hint,
                            name: name.to_owned(),
                        },
                    };
                    return Err(PeMapError::UnresolvedImport {
                        module: desc_info.name.to_owned(),
                        symbol,
                        iat_rva: thunk.iat_rva,
                    });
                };

                match thunk.lookup {
                    ImportLookup::Ordinal(_) => stats.by_ordinal += 1,
                    ImportLookup::Name { .. } => stats.by_name += 1,
                }
                stats.thunks_resolved += 1;
                patches.push((iat_off, resolved_va));
            }
        }
    }

    for (iat_off, resolved_va) in patches {
        image[iat_off..iat_off + 8].copy_from_slice(&resolved_va.to_le_bytes());
    }

    Ok(stats)
}

// ============================================================================
// Stage 5: TLS directory inspection & callback extraction
// ============================================================================

/// Extracts a [`TlsPlan`] from a staged and relocated PE32+ image at `actual_base`.
///
/// - If no TLS directory is present (`virtual_address == 0 && size == 0`), returns an empty
///   [`TlsPlan`] with `present == false`.
/// - Rejects half-populated, truncated, or out-of-bounds TLS directories.
/// - Rejects any non-empty static TLS data template (`end > start` or `size_of_zero_fill > 0`)
///   or inverted template pointers (`end < start`).
/// - Collects the null-terminated callback VA list from `AddressOfCallBacks` and validates that
///   every callback VA lies inside an executable mapped section span.
pub fn extract_tls_plan(
    image: &[u8],
    validated: &ValidatedDll,
    actual_base: u64,
) -> Result<TlsPlan, PeMapError> {
    validate_actual_base(validated, actual_base)?;

    if image.len() < validated.alloc_size {
        return Err(PeMapError::ImageBufferTooSmall {
            expected: validated.alloc_size,
            actual: image.len(),
        });
    }

    let img = ImageRef::from_bytes(image).ok_or(PeMapError::InvalidHeaders)?;
    let dir = img
        .data_directory(DataDirectory::TLS_INDEX)
        .unwrap_or_default();

    if dir.virtual_address == 0 && dir.size == 0 {
        return Ok(TlsPlan::default());
    }

    if dir.virtual_address == 0
        || dir.size < TlsDirectory64::SIZE as u32
        || dir.virtual_address < validated.size_of_headers
        || validated
            .section_containing_range(dir.virtual_address, TlsDirectory64::SIZE as u32)
            .is_none()
    {
        return Err(PeMapError::InvalidTlsDirectory {
            rva: dir.virtual_address,
            size: dir.size,
        });
    }

    let tls = img.tls_directory().ok_or(PeMapError::InvalidTlsDirectory {
        rva: dir.virtual_address,
        size: dir.size,
    })?;

    let raw_data_len = tls.raw_data_len().ok_or(PeMapError::InvalidTlsTemplate {
        start: tls.start_address_of_raw_data,
        end: tls.end_address_of_raw_data,
        zero_fill: tls.size_of_zero_fill,
    })?;
    if raw_data_len > 0 || tls.size_of_zero_fill > 0 {
        return Err(PeMapError::UnsupportedStaticTls {
            raw_data_size: raw_data_len,
            zero_fill_size: tls.size_of_zero_fill,
        });
    }

    let address_of_index = if tls.address_of_index == 0 {
        None
    } else {
        let Some(idx_rva_u64) = tls.address_of_index.checked_sub(actual_base) else {
            return Err(PeMapError::InvalidTlsIndexAddress {
                va: tls.address_of_index,
            });
        };
        let Ok(idx_rva) = u32::try_from(idx_rva_u64) else {
            return Err(PeMapError::InvalidTlsIndexAddress {
                va: tls.address_of_index,
            });
        };
        if idx_rva < validated.size_of_headers
            || validated.section_containing_range(idx_rva, 4).is_none()
        {
            return Err(PeMapError::InvalidTlsIndexAddress {
                va: tls.address_of_index,
            });
        }
        Some(tls.address_of_index)
    };

    let mut callbacks = Vec::new();
    if tls.address_of_callbacks != 0 {
        let Some(cb_table_rva_u64) = tls.address_of_callbacks.checked_sub(actual_base) else {
            return Err(PeMapError::InvalidTlsCallbacksTable {
                va: tls.address_of_callbacks,
            });
        };
        let Ok(cb_table_rva) = u32::try_from(cb_table_rva_u64) else {
            return Err(PeMapError::InvalidTlsCallbacksTable {
                va: tls.address_of_callbacks,
            });
        };
        if cb_table_rva < validated.size_of_headers {
            return Err(PeMapError::InvalidTlsCallbacksTable {
                va: tls.address_of_callbacks,
            });
        }
        let Some(cb_sec) = validated.section_containing_range(cb_table_rva, 8) else {
            return Err(PeMapError::InvalidTlsCallbacksTable {
                va: tls.address_of_callbacks,
            });
        };
        let sec_end_rva = u64::from(cb_sec.virtual_address) + u64::from(cb_sec.mapped_size);

        let mut cur_rva = cb_table_rva;
        loop {
            let Some(next_rva_u64) = u64::from(cur_rva).checked_add(8) else {
                return Err(PeMapError::TruncatedTlsCallbacks { rva: cur_rva });
            };
            if next_rva_u64 > sec_end_rva || next_rva_u64 > image.len() as u64 {
                return Err(PeMapError::TruncatedTlsCallbacks { rva: cur_rva });
            }

            let off = cur_rva as usize;
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&image[off..off + 8]);
            let cb_va = u64::from_le_bytes(raw);
            if cb_va == 0 {
                break;
            }

            if callbacks.len() >= MAX_TLS_CALLBACKS {
                return Err(PeMapError::TlsCallbackLimitExceeded {
                    limit: MAX_TLS_CALLBACKS,
                });
            }

            let Some(cb_rva_u64) = cb_va.checked_sub(actual_base) else {
                return Err(PeMapError::TlsCallbackNotExecutable {
                    va: cb_va,
                    rva: None,
                });
            };
            let Ok(cb_rva) = u32::try_from(cb_rva_u64) else {
                return Err(PeMapError::TlsCallbackNotExecutable {
                    va: cb_va,
                    rva: None,
                });
            };
            if !validated.is_rva_executable(cb_rva) {
                return Err(PeMapError::TlsCallbackNotExecutable {
                    va: cb_va,
                    rva: Some(cb_rva),
                });
            }

            callbacks.push(cb_va);

            let Ok(next_rva) = u32::try_from(next_rva_u64) else {
                return Err(PeMapError::TruncatedTlsCallbacks { rva: cur_rva });
            };
            cur_rva = next_rva;
        }
    }

    Ok(TlsPlan {
        present: true,
        address_of_index,
        callbacks,
    })
}

// ============================================================================
// Stage 6: Win32 page protection mapping & protection plan
// ============================================================================

/// Maps PE section characteristics (`IMAGE_SCN_MEM_*`) to a Win32 `PAGE_*` protection constant
/// suitable for private virtual memory (`VirtualAllocEx` / `VirtualProtectEx`).
///
/// - `(X=0, R=0, W=0)` -> `PAGE_NOACCESS`
/// - `(X=0, R=1, W=0)` -> `PAGE_READONLY`
/// - `(X=0, R=*, W=1)` -> `PAGE_READWRITE`
/// - `(X=1, R=0, W=0)` -> `PAGE_EXECUTE`
/// - `(X=1, R=1, W=0)` -> `PAGE_EXECUTE_READ`
/// - `(X=1, R=*, W=1)` -> `PAGE_EXECUTE_READWRITE`
///
/// When `IMAGE_SCN_MEM_NOT_CACHED` is set and the base protection is not `PAGE_NOACCESS`,
/// bitwise-ORs `PAGE_NOCACHE` (Win32 rejects `PAGE_NOACCESS | PAGE_NOCACHE`).
#[inline]
pub const fn section_characteristics_to_win32_protect(chars: SectionCharacteristics) -> u32 {
    let base = match (chars.mem_execute(), chars.mem_read(), chars.mem_write()) {
        (false, false, false) => PAGE_NOACCESS,
        (false, true, false) => PAGE_READONLY,
        (false, _, true) => PAGE_READWRITE,
        (true, false, false) => PAGE_EXECUTE,
        (true, true, false) => PAGE_EXECUTE_READ,
        (true, _, true) => PAGE_EXECUTE_READWRITE,
    };

    if chars.mem_not_cached() && base != PAGE_NOACCESS {
        base | PAGE_NOCACHE
    } else {
        base
    }
}

/// Computes a contiguous, non-overlapping, page-aligned Win32 protection plan covering
/// `[actual_base, actual_base + align_up(alloc_size, PAGE_SIZE))`.
///
/// - PE headers `[0, align_up(size_of_headers, PAGE_SIZE))` are assigned `PAGE_READONLY`.
/// - Each validated section is assigned [`section_characteristics_to_win32_protect`] over its
///   4-KiB page span.
/// - Any unmapped inter-section or trailing page gaps are assigned `PAGE_NOACCESS`.
pub fn compute_protection_plan(
    validated: &ValidatedDll,
    actual_base: u64,
    size_of_headers: u32,
    alloc_size: usize,
) -> Vec<ProtectSpan> {
    let Some(total_size) = align_up_usize(alloc_size, PAGE_SIZE_USIZE) else {
        return Vec::new();
    };
    if total_size == 0 {
        return Vec::new();
    }

    let mut spans = Vec::with_capacity(validated.sections.len().saturating_mul(2).saturating_add(2));
    let mut cursor: usize = 0;

    let push_span =
        |spans: &mut Vec<ProtectSpan>, rva: usize, size: usize, protect: u32, kind: ProtectSpanKind| {
            if size == 0 {
                return;
            }
            let Ok(rva_u32) = u32::try_from(rva) else {
                return;
            };
            let Some(address) = actual_base.checked_add(u64::from(rva_u32)) else {
                return;
            };
            spans.push(ProtectSpan {
                address,
                rva: rva_u32,
                size,
                protect,
                kind,
            });
        };

    if size_of_headers > 0 {
        let headers_end = align_up_usize(size_of_headers as usize, PAGE_SIZE_USIZE)
            .unwrap_or(total_size)
            .min(total_size);
        push_span(&mut spans, 0, headers_end, PAGE_READONLY, ProtectSpanKind::Headers);
        cursor = headers_end;
    }

    let mut ordered: Vec<(usize, usize, usize, SectionCharacteristics)> = validated
        .sections
        .iter()
        .enumerate()
        .filter_map(|(index, sec)| {
            let start = usize::try_from(sec.page_start).ok()?;
            let size = usize::try_from(sec.page_size).ok()?;
            if size == 0 || start >= total_size {
                return None;
            }
            let clamped_size = size.min(total_size - start);
            Some((start, clamped_size, index, sec.characteristics))
        })
        .collect();
    ordered.sort_unstable_by_key(|&(start, _, index, _)| (start, index));

    for (sec_start, sec_size, index, chars) in ordered {
        if sec_start > cursor {
            push_span(
                &mut spans,
                cursor,
                sec_start - cursor,
                PAGE_NOACCESS,
                ProtectSpanKind::Gap,
            );
            cursor = sec_start;
        }
        if sec_start < cursor {
            // Guard against manually constructed overlapping `ValidatedDll` inputs.
            let Some(sec_end) = sec_start.checked_add(sec_size) else {
                continue;
            };
            if sec_end <= cursor {
                continue;
            }
            let trimmed = sec_end - cursor;
            let protect = section_characteristics_to_win32_protect(chars);
            push_span(
                &mut spans,
                cursor,
                trimmed,
                protect,
                ProtectSpanKind::Section { index },
            );
            cursor = sec_end;
            continue;
        }

        let protect = section_characteristics_to_win32_protect(chars);
        push_span(
            &mut spans,
            sec_start,
            sec_size,
            protect,
            ProtectSpanKind::Section { index },
        );
        cursor = sec_start.saturating_add(sec_size);
    }

    if cursor < total_size {
        push_span(
            &mut spans,
            cursor,
            total_size - cursor,
            PAGE_NOACCESS,
            ProtectSpanKind::Gap,
        );
    }

    spans
}

// ============================================================================
// Top-level offline orchestrator
// ============================================================================

/// Runs the complete offline PE32+ x64 DLL preparation pipeline with default validation options:
///
/// 1. [`validate_dll_pe64`]
/// 2. [`stage_image_sections`]
/// 3. [`apply_base_relocations`]
/// 4. [`resolve_imports_with`]
/// 5. [`extract_tls_plan`]
/// 6. [`compute_protection_plan`]
pub fn validate_and_map<F>(
    raw: &[u8],
    actual_base: u64,
    resolver: F,
) -> Result<MappedDll, PeMapError>
where
    F: FnMut(&str, ImportLookup<'_>) -> Option<u64>,
{
    validate_and_map_with(raw, actual_base, &ValidationOptions::default(), resolver)
}

/// Runs the complete offline PE32+ x64 DLL preparation pipeline with custom [`ValidationOptions`].
pub fn validate_and_map_with<F>(
    raw: &[u8],
    actual_base: u64,
    opts: &ValidationOptions,
    resolver: F,
) -> Result<MappedDll, PeMapError>
where
    F: FnMut(&str, ImportLookup<'_>) -> Option<u64>,
{
    let validated = validate_dll_pe64_with(raw, opts)?;
    let mut image = stage_image_sections(raw, &validated, actual_base)?;
    let reloc_stats = apply_base_relocations(&mut image, &validated, actual_base)?;
    let import_stats = resolve_imports_with(&mut image, &validated, actual_base, resolver)?;
    let tls = extract_tls_plan(&image, &validated, actual_base)?;
    let protections = compute_protection_plan(
        &validated,
        actual_base,
        validated.size_of_headers,
        validated.alloc_size,
    );

    Ok(MappedDll {
        validated,
        actual_base,
        image,
        reloc_stats,
        import_stats,
        tls,
        protections,
    })
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use core::mem::size_of;

    use pe::{
        DataDirectory, DosHeader, FileHeader, ImageRef, ImportDescriptor, ImportError,
        ImportLookup, NtHeaders, ORDINAL_FLAG64, OptionalHeader64, RelocBlock, RelocEntry,
        RelocError, RelocType, SectionCharacteristics, SectionHeader, TlsDirectory64,
    };
    use windows_sys::Win32::System::Memory::{
        PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, PAGE_NOCACHE,
        PAGE_READONLY, PAGE_READWRITE,
    };

    use super::{
        DEFAULT_MAX_SECTIONS, IMAGE_BASE_OFFSET_IN_NT, ImportStats, MAX_SECTION_ALIGNMENT,
        MAX_TLS_CALLBACKS, MIN_SECTION_ALIGNMENT, PAGE_SIZE_USIZE, PeMapError, ProtectSpan,
        ProtectSpanKind, RelocStats, TlsPlan, UnresolvedSymbol, ValidationOptions,
        apply_base_relocations, compute_protection_plan, extract_tls_plan, resolve_imports_with,
        section_characteristics_to_win32_protect, stage_image_sections, validate_and_map,
        validate_and_map_with, validate_dll_pe64, validate_dll_pe64_with,
    };

    const PAGE_SIZE_U32: u32 = MIN_SECTION_ALIGNMENT;

    const PREFERRED_BASE: u64 = 0x0000_0001_8000_0000;
    const RX_CODE: u32 = SectionCharacteristics::CNT_CODE
        | SectionCharacteristics::MEM_EXECUTE
        | SectionCharacteristics::MEM_READ;
    const RO_DATA: u32 =
        SectionCharacteristics::CNT_INIT_DATA | SectionCharacteristics::MEM_READ;
    const RW_DATA: u32 = SectionCharacteristics::CNT_INIT_DATA
        | SectionCharacteristics::MEM_READ
        | SectionCharacteristics::MEM_WRITE;
    const RW_BSS: u32 = SectionCharacteristics::CNT_UNINIT_DATA
        | SectionCharacteristics::MEM_READ
        | SectionCharacteristics::MEM_WRITE;
    const RELOC_SCN: u32 = SectionCharacteristics::CNT_INIT_DATA
        | SectionCharacteristics::MEM_READ
        | SectionCharacteristics::MEM_DISCARDABLE;

    fn write_u16_le(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn write_u32_le(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn write_i32_le(buf: &mut [u8], off: usize, v: i32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn write_u64_le(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn read_u64_le(buf: &[u8], off: usize) -> u64 {
        u64::from_le_bytes(buf[off..off + 8].try_into().expect("8 bytes"))
    }

    fn short_name(name: &[u8]) -> [u8; 8] {
        let mut out = [0u8; 8];
        let n = name.len().min(8);
        out[..n].copy_from_slice(&name[..n]);
        out
    }

    fn align_up(v: u32, align: u32) -> u32 {
        let mask = align - 1;
        (v + mask) & !mask
    }

    #[derive(Clone)]
    struct SyntheticSection {
        name: [u8; 8],
        virtual_address: u32,
        virtual_size: u32,
        pointer_to_raw_data: Option<u32>,
        size_of_raw_data: Option<u32>,
        characteristics: u32,
        data: Vec<u8>,
    }

    /// Disk-layout PE32+ x64 DLL builder for offline mapping unit tests.
    ///
    /// Keeps file offsets (`PointerToRawData`) distinct from virtual addresses (`VirtualAddress`)
    /// so staging, BSS zero-fill, padding, relocations, imports, and TLS are exercised realistically.
    struct SyntheticDllBuilder {
        lfanew: usize,
        machine: u16,
        characteristics: u16,
        opt_magic: u16,
        opt_size: u16,
        num_dirs: u32,
        section_alignment: u32,
        file_alignment: u32,
        size_of_headers: u32,
        size_of_image_override: Option<u32>,
        preferred_base: u64,
        entry_point_rva: u32,
        subsystem: u16,
        dll_characteristics: u16,
        data_dirs: [DataDirectory; DataDirectory::COUNT],
        sections: Vec<SyntheticSection>,
    }

    impl SyntheticDllBuilder {
        fn new() -> Self {
            Self {
                lfanew: 0x80,
                machine: FileHeader::MACHINE_X64,
                characteristics: FileHeader::CHAR_DLL | FileHeader::CHAR_EXECUTABLE_IMAGE,
                opt_magic: OptionalHeader64::HDR64_MAGIC,
                opt_size: size_of::<OptionalHeader64>() as u16,
                num_dirs: DataDirectory::COUNT as u32,
                section_alignment: 0x1000,
                file_alignment: 0x200,
                size_of_headers: 0x400,
                size_of_image_override: None,
                preferred_base: PREFERRED_BASE,
                entry_point_rva: 0x1000,
                subsystem: 3,
                dll_characteristics: 0x0160,
                data_dirs: [DataDirectory::default(); DataDirectory::COUNT],
                sections: Vec::new(),
            }
        }

        fn add_section(
            &mut self,
            name: &[u8],
            va: u32,
            virtual_size: u32,
            characteristics: u32,
            data: Vec<u8>,
        ) -> &mut Self {
            self.sections.push(SyntheticSection {
                name: short_name(name),
                virtual_address: va,
                virtual_size,
                pointer_to_raw_data: None,
                size_of_raw_data: None,
                characteristics,
                data,
            });
            self
        }

        #[allow(clippy::too_many_arguments)]
        fn add_section_raw(
            &mut self,
            name: &[u8],
            va: u32,
            virtual_size: u32,
            raw_ptr: u32,
            raw_size: u32,
            characteristics: u32,
            data: Vec<u8>,
        ) -> &mut Self {
            self.sections.push(SyntheticSection {
                name: short_name(name),
                virtual_address: va,
                virtual_size,
                pointer_to_raw_data: Some(raw_ptr),
                size_of_raw_data: Some(raw_size),
                characteristics,
                data,
            });
            self
        }

        fn set_dir(&mut self, index: usize, rva: u32, size: u32) -> &mut Self {
            self.data_dirs[index] = DataDirectory {
                virtual_address: rva,
                size,
            };
            self
        }

        fn build(&self) -> Vec<u8> {
            let file_align = self.file_alignment.max(1);
            let sec_align = self.section_alignment.max(1);

            let mut file_cursor = self.size_of_headers;
            let mut computed_sec_headers = Vec::with_capacity(self.sections.len());
            let mut placements: Vec<(usize, &[u8])> = Vec::new();
            let mut max_va_end = self.size_of_headers;
            let mut max_file_end = self.size_of_headers as usize;

            for sec in &self.sections {
                let raw_size = match sec.size_of_raw_data {
                    Some(sz) => sz,
                    None if sec.data.is_empty() => 0,
                    None => {
                        let len = u32::try_from(sec.data.len()).expect("test section fits u32");
                        if file_align.is_power_of_two() {
                            align_up(len, file_align)
                        } else {
                            len
                        }
                    }
                };
                let raw_ptr = match sec.pointer_to_raw_data {
                    Some(ptr) => ptr,
                    None if raw_size == 0 => 0,
                    None => {
                        let ptr = file_cursor;
                        file_cursor = file_cursor.saturating_add(raw_size);
                        ptr
                    }
                };

                if raw_size > 0 {
                    let end = (raw_ptr as usize).saturating_add(raw_size as usize);
                    max_file_end = max_file_end.max(end);
                    if !sec.data.is_empty() {
                        placements.push((raw_ptr as usize, &sec.data));
                        max_file_end =
                            max_file_end.max((raw_ptr as usize).saturating_add(sec.data.len()));
                    }
                }

                let span = if sec.virtual_size != 0 {
                    sec.virtual_size
                } else {
                    raw_size
                };
                max_va_end = max_va_end.max(sec.virtual_address.saturating_add(span));

                computed_sec_headers.push(SectionHeader {
                    short_name: sec.name,
                    virtual_size: sec.virtual_size,
                    virtual_address: sec.virtual_address,
                    size_of_raw_data: raw_size,
                    pointer_to_raw_data: raw_ptr,
                    pointer_to_relocations: 0,
                    pointer_to_linenumbers: 0,
                    number_of_relocations: 0,
                    number_of_linenumbers: 0,
                    characteristics: SectionCharacteristics(sec.characteristics),
                });
            }

            let min_hdr_end = self.lfanew
                + NtHeaders::OPTIONAL_HEADER_OFFSET
                + usize::from(self.opt_size)
                + computed_sec_headers.len() * SectionHeader::SIZE;
            let file_len = max_file_end.max(min_hdr_end);
            let mut buf = vec![0u8; file_len];

            let size_of_image = self.size_of_image_override.unwrap_or_else(|| {
                if sec_align.is_power_of_two() {
                    align_up(max_va_end, sec_align)
                } else {
                    max_va_end
                }
            });

            // DOS header
            write_u16_le(&mut buf, 0x00, DosHeader::DOS_MAGIC);
            write_i32_le(
                &mut buf,
                0x3C,
                i32::try_from(self.lfanew).expect("lfanew fits i32"),
            );

            // NT signature + COFF FileHeader
            let nt = self.lfanew;
            write_u32_le(&mut buf, nt, NtHeaders::NT_SIGNATURE);
            write_u16_le(&mut buf, nt + 0x04, self.machine);
            write_u16_le(
                &mut buf,
                nt + 0x06,
                u16::try_from(computed_sec_headers.len()).expect("section count fits u16"),
            );
            write_u16_le(&mut buf, nt + 0x14, self.opt_size);
            write_u16_le(&mut buf, nt + 0x16, self.characteristics);

            // OptionalHeader64
            let opt = nt + NtHeaders::OPTIONAL_HEADER_OFFSET;
            write_u16_le(&mut buf, opt, self.opt_magic);
            write_u32_le(&mut buf, opt + 0x10, self.entry_point_rva);
            write_u32_le(&mut buf, opt + 0x14, 0x1000);
            write_u64_le(&mut buf, opt + 0x18, self.preferred_base);
            write_u32_le(&mut buf, opt + 0x20, self.section_alignment);
            write_u32_le(&mut buf, opt + 0x24, self.file_alignment);
            write_u32_le(&mut buf, opt + 0x38, size_of_image);
            write_u32_le(&mut buf, opt + 0x3C, self.size_of_headers);
            write_u16_le(&mut buf, opt + 0x44, self.subsystem);
            write_u16_le(&mut buf, opt + 0x46, self.dll_characteristics);
            write_u32_le(&mut buf, opt + 0x6C, self.num_dirs);

            let writable_dirs = ((usize::from(self.opt_size))
                .saturating_sub(OptionalHeader64::FIXED_SIZE)
                / size_of::<DataDirectory>())
            .min(DataDirectory::COUNT);
            for (i, dir) in self.data_dirs.iter().take(writable_dirs).enumerate() {
                let off = opt + OptionalHeader64::FIXED_SIZE + i * 8;
                write_u32_le(&mut buf, off, dir.virtual_address);
                write_u32_le(&mut buf, off + 4, dir.size);
            }

            // Section table
            let sec_table = opt + usize::from(self.opt_size);
            for (i, sh) in computed_sec_headers.iter().enumerate() {
                let off = sec_table + i * SectionHeader::SIZE;
                buf[off..off + 8].copy_from_slice(&sh.short_name);
                write_u32_le(&mut buf, off + 0x08, sh.virtual_size);
                write_u32_le(&mut buf, off + 0x0C, sh.virtual_address);
                write_u32_le(&mut buf, off + 0x10, sh.size_of_raw_data);
                write_u32_le(&mut buf, off + 0x14, sh.pointer_to_raw_data);
                write_u32_le(&mut buf, off + 0x24, sh.characteristics.0);
            }

            // Section payloads
            for (off, data) in placements {
                buf[off..off + data.len()].copy_from_slice(data);
            }

            buf
        }
    }

    fn build_minimal_valid_dll() -> Vec<u8> {
        let mut b = SyntheticDllBuilder::new();
        b.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
        b.build()
    }

    fn encode_reloc_block(page_rva: u32, entries: &[RelocEntry]) -> Vec<u8> {
        let block_size = (RelocBlock::SIZE + entries.len() * 2) as u32;
        let mut out = Vec::with_capacity(block_size as usize);
        out.extend_from_slice(&page_rva.to_le_bytes());
        out.extend_from_slice(&block_size.to_le_bytes());
        for e in entries {
            out.extend_from_slice(&e.raw().to_le_bytes());
        }
        out
    }

    fn write_import_descriptor(buf: &mut [u8], off: usize, desc: ImportDescriptor) {
        write_u32_le(buf, off, desc.original_first_thunk);
        write_u32_le(buf, off + 0x04, desc.time_date_stamp);
        write_u32_le(buf, off + 0x08, desc.forwarder_chain);
        write_u32_le(buf, off + 0x0C, desc.name);
        write_u32_le(buf, off + 0x10, desc.first_thunk);
    }

    fn encode_tls_dir(tls: TlsDirectory64) -> [u8; TlsDirectory64::SIZE] {
        let mut out = [0u8; TlsDirectory64::SIZE];
        write_u64_le(&mut out, 0x00, tls.start_address_of_raw_data);
        write_u64_le(&mut out, 0x08, tls.end_address_of_raw_data);
        write_u64_le(&mut out, 0x10, tls.address_of_index);
        write_u64_le(&mut out, 0x18, tls.address_of_callbacks);
        write_u32_le(&mut out, 0x20, tls.size_of_zero_fill);
        write_u32_le(&mut out, 0x24, tls.characteristics);
        out
    }

    // ------------------------------------------------------------------------
    // Stage 1: validate_dll_pe64 tests
    // ------------------------------------------------------------------------

    #[test]
    fn validate_accepts_minimal_and_noentry_dlls() {
        let raw = build_minimal_valid_dll();
        let v = validate_dll_pe64(&raw).expect("valid x64 DLL must pass");
        assert_eq!(v.lfanew, 0x80);
        assert_eq!(v.machine, FileHeader::MACHINE_X64);
        assert_eq!(v.preferred_image_base, PREFERRED_BASE);
        assert_eq!(v.entry_point_rva, 0x1000);
        assert_eq!(v.section_alignment, 0x1000);
        assert_eq!(v.file_alignment, 0x200);
        assert_eq!(v.size_of_headers, 0x400);
        assert_eq!(v.size_of_image, 0x2000);
        assert_eq!(v.alloc_size, 0x2000);
        assert!(!v.relocs_stripped);
        assert_eq!(v.sections.len(), 1);
        assert_eq!(v.sections[0].name_str(), Some(".text"));
        assert_eq!(v.sections[0].mapped_size, 0x40);
        assert_eq!(v.sections[0].copy_size, 0x40);
        assert_eq!(v.sections[0].page_start, 0x1000);
        assert_eq!(v.sections[0].page_size, 0x1000);
        assert!(v.is_rva_executable(0x1000));
        assert!(v.is_rva_executable(0x103F));
        assert!(!v.is_rva_executable(0x1040));
        assert_eq!(
            v.entry_point_va(0x0000_7FF7_0000_0000),
            Some(0x0000_7FF7_0000_1000)
        );

        // /NOENTRY DLL (entry_point_rva == 0) with only a read-only data section.
        let mut noentry = SyntheticDllBuilder::new();
        noentry.entry_point_rva = 0;
        noentry.add_section(b".rdata", 0x1000, 0x20, RO_DATA, vec![0xAA; 0x20]);
        let v0 = validate_dll_pe64(&noentry.build()).expect("/NOENTRY DLL must pass");
        assert_eq!(v0.entry_point_rva, 0);
        assert_eq!(v0.entry_point_va(0x0000_7FF7_0000_0000), None);
    }

    #[test]
    fn validate_computes_alloc_size_for_unaligned_size_of_image_and_64k_section_align() {
        // Non-aligned SizeOfImage rounded up to SectionAlignment (0x1000).
        let mut b = SyntheticDllBuilder::new();
        b.add_section(b".text", 0x1000, 0x200, RX_CODE, vec![0x90; 0x200]);
        b.size_of_image_override = Some(0x1200);
        let v = validate_dll_pe64(&b.build()).expect("unaligned SizeOfImage rounds up alloc_size");
        assert_eq!(v.size_of_image, 0x1200);
        assert_eq!(v.alloc_size, 0x2000);

        // 64-KiB SectionAlignment (upper boundary).
        let mut b64 = SyntheticDllBuilder::new();
        b64.section_alignment = MAX_SECTION_ALIGNMENT;
        b64.entry_point_rva = 0x1_0000;
        b64.add_section(b".text", 0x1_0000, 0x80, RX_CODE, vec![0xC3; 0x80]);
        let v64 = validate_dll_pe64(&b64.build()).expect("64-KiB section alignment must pass");
        assert_eq!(v64.section_alignment, 0x1_0000);
        assert_eq!(v64.size_of_image, 0x2_0000);
        assert_eq!(v64.alloc_size, 0x2_0000);
    }

    #[test]
    fn validate_rejects_bad_headers_arch_and_non_dll() {
        assert_eq!(validate_dll_pe64(&[]), Err(PeMapError::InvalidHeaders));
        assert_eq!(validate_dll_pe64(&[0u8; 32]), Err(PeMapError::InvalidHeaders));

        // Corrupt DOS magic
        let mut bad_dos = build_minimal_valid_dll();
        bad_dos[0] = b'X';
        assert_eq!(validate_dll_pe64(&bad_dos), Err(PeMapError::InvalidHeaders));

        // Corrupt PE32 magic (0x010B instead of PE32+ 0x020B)
        let mut pe32 = SyntheticDllBuilder::new();
        pe32.opt_magic = 0x010B;
        pe32.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
        assert_eq!(
            validate_dll_pe64(&pe32.build()),
            Err(PeMapError::InvalidHeaders)
        );

        // ARM64 PE32+ rejected
        let mut arm64 = SyntheticDllBuilder::new();
        arm64.machine = FileHeader::MACHINE_ARM64;
        arm64.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
        assert_eq!(
            validate_dll_pe64(&arm64.build()),
            Err(PeMapError::UnsupportedMachine(FileHeader::MACHINE_ARM64))
        );

        // EXE without IMAGE_FILE_DLL rejected
        let mut exe = SyntheticDllBuilder::new();
        exe.characteristics = FileHeader::CHAR_EXECUTABLE_IMAGE;
        exe.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
        assert_eq!(validate_dll_pe64(&exe.build()), Err(PeMapError::NotADll));
    }

    #[test]
    fn validate_rejects_alignment_header_and_section_count_errors() {
        // Section alignment below 0x1000, non-power-of-two, and above 0x10000
        for bad_align in [0u32, 0x200, 0x800, 0x1800, 0x3000, 0x2_0000] {
            let mut b = SyntheticDllBuilder::new();
            b.section_alignment = bad_align;
            b.size_of_image_override = Some(0x4000);
            b.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
            assert_eq!(
                validate_dll_pe64(&b.build()),
                Err(PeMapError::InvalidSectionAlignment(bad_align)),
                "bad_align={bad_align:#x}"
            );
        }

        // File alignment below 0x200, non-power-of-two, or > SectionAlignment
        for bad_fa in [0u32, 0x100, 0x300, 0x2000] {
            let mut b = SyntheticDllBuilder::new();
            b.section_alignment = 0x1000;
            b.file_alignment = bad_fa;
            b.add_section_raw(b".text", 0x1000, 0x40, 0x400, 0x200, RX_CODE, vec![0xC3; 0x40]);
            assert_eq!(
                validate_dll_pe64(&b.build()),
                Err(PeMapError::InvalidFileAlignment(bad_fa)),
                "bad_fa={bad_fa:#x}"
            );
        }

        // Zero sections
        let zero_sec = SyntheticDllBuilder::new();
        assert_eq!(
            validate_dll_pe64(&zero_sec.build()),
            Err(PeMapError::InvalidSectionCount {
                count: 0,
                max: DEFAULT_MAX_SECTIONS,
            })
        );

        // Exceeds max_sections
        let mut two_sec = SyntheticDllBuilder::new();
        two_sec.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
        two_sec.add_section(b".rdata", 0x2000, 0x40, RO_DATA, vec![1; 0x40]);
        let opts = ValidationOptions {
            max_sections: 1,
            ..ValidationOptions::default()
        };
        assert_eq!(
            validate_dll_pe64_with(&two_sec.build(), &opts),
            Err(PeMapError::InvalidSectionCount { count: 2, max: 1 })
        );

        // Invalid ValidationOptions
        assert_eq!(
            validate_dll_pe64_with(
                &build_minimal_valid_dll(),
                &ValidationOptions {
                    max_sections: 0,
                    ..ValidationOptions::default()
                }
            ),
            Err(PeMapError::InvalidValidationOptions)
        );
        assert_eq!(
            validate_dll_pe64_with(
                &build_minimal_valid_dll(),
                &ValidationOptions {
                    max_image_size: MIN_SECTION_ALIGNMENT - 1,
                    ..ValidationOptions::default()
                }
            ),
            Err(PeMapError::InvalidValidationOptions)
        );

        // SizeOfHeaders smaller than section table end
        let mut tiny_hdr = SyntheticDllBuilder::new();
        tiny_hdr.size_of_headers = 0x100;
        tiny_hdr.add_section_raw(b".text", 0x1000, 0x40, 0x400, 0x200, RX_CODE, vec![0xC3; 0x40]);
        assert_eq!(
            validate_dll_pe64(&tiny_hdr.build()),
            Err(PeMapError::InvalidSizeOfHeaders {
                size_of_headers: 0x100
            })
        );

        // SizeOfHeaders > raw buffer
        let mut oob_hdr = build_minimal_valid_dll();
        let opt_off = 0x80 + NtHeaders::OPTIONAL_HEADER_OFFSET;
        let oob_hdr_len = (oob_hdr.len() as u32) + 0x200;
        write_u32_le(&mut oob_hdr, opt_off + 0x3C, oob_hdr_len);
        assert_eq!(
            validate_dll_pe64(&oob_hdr),
            Err(PeMapError::InvalidSizeOfHeaders {
                size_of_headers: oob_hdr_len
            })
        );

        // NumberOfRvaAndSizes > 16 (with large enough opt_size so ImageRef accepts it)
        let mut bad_dirs = SyntheticDllBuilder::new();
        bad_dirs.opt_size = (OptionalHeader64::FIXED_SIZE + 17 * 8) as u16;
        bad_dirs.num_dirs = 17;
        bad_dirs.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
        assert_eq!(
            validate_dll_pe64(&bad_dirs.build()),
            Err(PeMapError::InvalidDataDirectoryCount(17))
        );

        // Truncated section table
        let mut trunc_sec = build_minimal_valid_dll();
        let sec_table_end = 0x80 + NtHeaders::OPTIONAL_HEADER_OFFSET + 0xF0 + SectionHeader::SIZE;
        trunc_sec.truncate(sec_table_end - 4);
        assert_eq!(
            validate_dll_pe64(&trunc_sec),
            Err(PeMapError::TruncatedSectionTable)
        );

        // SizeOfImage <= SizeOfHeaders or > max_image_size
        let mut small_img = SyntheticDllBuilder::new();
        small_img.size_of_image_override = Some(0x400);
        small_img.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
        assert_eq!(
            validate_dll_pe64(&small_img.build()),
            Err(PeMapError::InvalidSizeOfImage {
                size_of_image: 0x400
            })
        );

        let opts_small = ValidationOptions {
            max_image_size: 0x1000,
            ..ValidationOptions::default()
        };
        assert_eq!(
            validate_dll_pe64_with(&build_minimal_valid_dll(), &opts_small),
            Err(PeMapError::InvalidSizeOfImage {
                size_of_image: 0x2000
            })
        );
    }

    #[test]
    fn validate_rejects_clr_delay_import_wx_overlaps_bounds_and_bad_entry() {
        // CLR / COM descriptor rejected (even if only virtual_address or only size is set)
        for (va, sz) in [(0x1000, 0x48), (0x1000, 0), (0, 0x48)] {
            let mut b = SyntheticDllBuilder::new();
            b.add_section(b".text", 0x1000, 0x100, RX_CODE, vec![0xC3; 0x100]);
            b.set_dir(DataDirectory::COM_DESCRIPTOR_INDEX, va, sz);
            assert_eq!(
                validate_dll_pe64(&b.build()),
                Err(PeMapError::UnsupportedClrImage)
            );
        }

        // Delay-import rejected (even if half-populated)
        for (va, sz) in [(0x1000, 0x20), (0x1000, 0), (0, 0x20)] {
            let mut b = SyntheticDllBuilder::new();
            b.add_section(b".text", 0x1000, 0x100, RX_CODE, vec![0xC3; 0x100]);
            b.set_dir(DataDirectory::DELAY_IMPORT_INDEX, va, sz);
            assert_eq!(
                validate_dll_pe64(&b.build()),
                Err(PeMapError::UnsupportedDelayImport)
            );
        }

        // W+X section rejected by default, allowed when opted out
        let mut wx = SyntheticDllBuilder::new();
        wx.add_section(
            b".rwx",
            0x1000,
            0x40,
            RX_CODE | SectionCharacteristics::MEM_WRITE,
            vec![0xC3; 0x40],
        );
        let wx_raw = wx.build();
        assert_eq!(
            validate_dll_pe64(&wx_raw),
            Err(PeMapError::WritableExecutableSection {
                index: 0,
                rva: 0x1000
            })
        );
        let allow_wx = ValidationOptions {
            reject_wx_sections: false,
            ..ValidationOptions::default()
        };
        assert!(validate_dll_pe64_with(&wx_raw, &allow_wx).is_ok());

        // Empty section (virtual_size == 0 && raw_size == 0)
        let mut empty_sec = SyntheticDllBuilder::new();
        empty_sec.entry_point_rva = 0;
        empty_sec.add_section_raw(b".empty", 0x1000, 0, 0, 0, RO_DATA, Vec::new());
        empty_sec.size_of_image_override = Some(0x2000);
        assert_eq!(
            validate_dll_pe64(&empty_sec.build()),
            Err(PeMapError::EmptySection { index: 0 })
        );

        // Misaligned section VA
        let mut bad_va = SyntheticDllBuilder::new();
        bad_va.entry_point_rva = 0x1200;
        bad_va.add_section(b".text", 0x1200, 0x40, RX_CODE, vec![0xC3; 0x40]);
        bad_va.size_of_image_override = Some(0x2000);
        assert_eq!(
            validate_dll_pe64(&bad_va.build()),
            Err(PeMapError::InvalidSectionVirtualAddress {
                index: 0,
                rva: 0x1200
            })
        );

        // Section VA overlapping headers page
        let mut hdr_overlap = SyntheticDllBuilder::new();
        hdr_overlap.size_of_headers = 0x1200;
        hdr_overlap.entry_point_rva = 0x1000;
        hdr_overlap.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
        hdr_overlap.size_of_image_override = Some(0x3000);
        assert_eq!(
            validate_dll_pe64(&hdr_overlap.build()),
            Err(PeMapError::InvalidSectionVirtualAddress {
                index: 0,
                rva: 0x1000
            })
        );

        // Section virtual span past SizeOfImage
        let mut virt_oob = SyntheticDllBuilder::new();
        virt_oob.add_section(b".text", 0x1000, 0x1500, RX_CODE, vec![0xC3; 0x40]);
        virt_oob.size_of_image_override = Some(0x2000);
        assert_eq!(
            validate_dll_pe64(&virt_oob.build()),
            Err(PeMapError::SectionVirtualOutOfBounds {
                index: 0,
                rva: 0x1000,
                size: 0x1500
            })
        );

        // Section raw data overlapping headers
        let mut raw_hdr = SyntheticDllBuilder::new();
        raw_hdr.add_section_raw(b".text", 0x1000, 0x40, 0x200, 0x200, RX_CODE, vec![0xC3; 0x40]);
        assert_eq!(
            validate_dll_pe64(&raw_hdr.build()),
            Err(PeMapError::SectionRawOutOfBounds {
                index: 0,
                raw_ptr: 0x200,
                raw_size: 0x200
            })
        );

        // Section raw data extending past EOF
        let mut raw_eof = build_minimal_valid_dll();
        raw_eof.truncate(raw_eof.len() - 1);
        assert_eq!(
            validate_dll_pe64(&raw_eof),
            Err(PeMapError::SectionRawOutOfBounds {
                index: 0,
                raw_ptr: 0x400,
                raw_size: 0x200
            })
        );

        // Overlapping sections (multi-page first section colliding with second)
        let mut overlap = SyntheticDllBuilder::new();
        overlap.add_section(b".text", 0x1000, 0x1500, RX_CODE, vec![0xC3; 0x40]);
        overlap.add_section(b".data", 0x2000, 0x100, RW_DATA, vec![0x55; 0x100]);
        overlap.size_of_image_override = Some(0x4000);
        assert_eq!(
            validate_dll_pe64(&overlap.build()),
            Err(PeMapError::OverlappingSections {
                first_index: 0,
                second_index: 1
            })
        );

        // Duplicate section VA overlap
        let mut dup_va = SyntheticDllBuilder::new();
        dup_va.add_section(b".text", 0x1000, 0x100, RX_CODE, vec![0xC3; 0x100]);
        dup_va.add_section(b".dup", 0x1000, 0x100, RO_DATA, vec![0x11; 0x100]);
        assert_eq!(
            validate_dll_pe64(&dup_va.build()),
            Err(PeMapError::OverlappingSections {
                first_index: 0,
                second_index: 1
            })
        );

        // Entry point in non-executable section
        let mut ep_nonexec = SyntheticDllBuilder::new();
        ep_nonexec.entry_point_rva = 0x2000;
        ep_nonexec.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
        ep_nonexec.add_section(b".data", 0x2000, 0x40, RW_DATA, vec![0x00; 0x40]);
        assert_eq!(
            validate_dll_pe64(&ep_nonexec.build()),
            Err(PeMapError::EntryPointNotExecutable {
                rva: 0x2000,
                section_index: 1
            })
        );

        // Entry point in headers / unmapped gap / past image end
        for bad_ep in [0x0100u32, 0x1040, 0x2000, 0x9000] {
            let mut b = SyntheticDllBuilder::new();
            b.entry_point_rva = bad_ep;
            b.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
            b.size_of_image_override = Some(0x3000);
            assert_eq!(
                validate_dll_pe64(&b.build()),
                Err(PeMapError::EntryPointOutOfBounds(bad_ep)),
                "bad_ep={bad_ep:#x}"
            );
        }
    }

    // ------------------------------------------------------------------------
    // Stage 2: stage_image_sections tests (copy, BSS, raw > virt clamping, image_base)
    // ------------------------------------------------------------------------

    #[test]
    fn stage_copies_headers_and_sections_zeroes_bss_and_padding_and_updates_image_base() {
        let mut b = SyntheticDllBuilder::new();
        b.lfanew = 0x44; // unaligned mod-8 == 4 like real MSVC PE32+ images
        b.entry_point_rva = 0x1000;

        // .text: VirtualSize < SizeOfRawData (0x123 vs 0x200); fill disk padding past 0x123 with
        // 0xEE sentinel to verify staging clamps copy to VirtualSize and leaves padding zero.
        let mut text_disk = vec![0x90u8; 0x200];
        text_disk[0..4].copy_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
        text_disk[0x123..0x200].fill(0xEE);
        b.add_section_raw(b".text", 0x1000, 0x123, 0x400, 0x200, RX_CODE, text_disk);

        // .data: initialized prefix (0x200) + BSS zero-filled tail (VirtualSize = 0x1500).
        let data_init = vec![0x5Au8; 0x200];
        b.add_section_raw(b".data", 0x2000, 0x1500, 0x600, 0x200, RW_DATA, data_init);

        // .bss: pure uninitialized section (SizeOfRawData = 0, PointerToRawData = 0) after a gap.
        b.add_section_raw(b".bss", 0x5000, 0x800, 0, 0, RW_BSS, Vec::new());

        let raw = b.build();
        let validated = validate_dll_pe64(&raw).expect("valid DLL");
        assert_eq!(validated.size_of_image, 0x6000);
        assert_eq!(validated.alloc_size, 0x6000);

        let actual_base = 0x0000_7FF7_1234_0000u64;
        let staged = stage_image_sections(&raw, &validated, actual_base).expect("staging succeeds");
        assert_eq!(staged.len(), 0x6000);

        // Headers copied, image_base updated to actual_base, header trailing page zeroed.
        let img = ImageRef::from_bytes(&staged).expect("staged image has valid headers");
        assert_eq!(img.lfanew(), 0x44);
        assert_eq!(img.image_base(), actual_base);
        assert_eq!(
            read_u64_le(&staged, 0x44 + IMAGE_BASE_OFFSET_IN_NT),
            actual_base
        );
        assert!(staged[0x400..0x1000].iter().all(|&x| x == 0));

        // .text copied only up to VirtualSize (0x123); sentinel 0xEE bytes NOT copied.
        assert_eq!(&staged[0x1000..0x1004], &[0x48, 0x83, 0xEC, 0x28]);
        assert!(staged[0x1004..0x1123].iter().all(|&x| x == 0x90));
        assert!(staged[0x1123..0x2000].iter().all(|&x| x == 0));

        // .data initialized bytes copied, BSS tail [0x2200..0x3500) & padding [0x3500..0x4000) zeroed.
        assert!(staged[0x2000..0x2200].iter().all(|&x| x == 0x5A));
        assert!(staged[0x2200..0x4000].iter().all(|&x| x == 0));

        // Inter-section gap [0x4000..0x5000) and pure .bss [0x5000..0x6000) zeroed.
        assert!(staged[0x4000..0x6000].iter().all(|&x| x == 0));
    }

    #[test]
    fn stage_rejects_invalid_base_and_short_raw_buffer() {
        let raw = build_minimal_valid_dll();
        let v = validate_dll_pe64(&raw).unwrap();

        assert_eq!(
            stage_image_sections(&raw, &v, 0),
            Err(PeMapError::InvalidBaseAddress(0))
        );
        assert_eq!(
            stage_image_sections(&raw, &v, 0x0000_7FF7_0000_0100),
            Err(PeMapError::InvalidBaseAddress(0x0000_7FF7_0000_0100))
        );
        assert_eq!(
            stage_image_sections(&raw, &v, u64::MAX - 0xFFF),
            Err(PeMapError::InvalidBaseAddress(u64::MAX - 0xFFF))
        );

        let truncated = &raw[..0x420];
        assert!(matches!(
            stage_image_sections(truncated, &v, 0x0000_7FF7_0000_0000),
            Err(PeMapError::RawBufferTooSmall { .. })
        ));
    }

    // ------------------------------------------------------------------------
    // Stage 3: apply_base_relocations tests
    // ------------------------------------------------------------------------

    fn build_reloc_dll(
        reloc_bytes: Vec<u8>,
        relocs_stripped: bool,
        unaligned_ptr_val: u64,
        aligned_ptr_val: u64,
        straddle_ptr_val: u64,
    ) -> Vec<u8> {
        let mut b = SyntheticDllBuilder::new();
        if relocs_stripped {
            b.characteristics |= FileHeader::CHAR_RELOCS_STRIPPED;
        }
        // 2-page executable section so we can test a page-straddling unaligned DIR64 at 0x1FFC!
        let mut text = vec![0x90u8; 0x1100];
        write_u64_le(&mut text, 0x0002, unaligned_ptr_val); // RVA 0x1002 (unaligned!)
        write_u64_le(&mut text, 0x0FFC, straddle_ptr_val); // RVA 0x1FFC (crosses page 0x2000!)
        b.add_section(b".text", 0x1000, 0x1100, RX_CODE, text);

        // .data at RVA 0x3000 with aligned pointer at 0x3010
        let mut data = vec![0u8; 0x100];
        write_u64_le(&mut data, 0x0010, aligned_ptr_val);
        b.add_section(b".data", 0x3000, 0x100, RW_DATA, data);

        // .reloc at RVA 0x4000
        if !reloc_bytes.is_empty() {
            let reloc_len = reloc_bytes.len() as u32;
            b.add_section(b".reloc", 0x4000, reloc_len, RELOC_SCN, reloc_bytes);
            b.set_dir(DataDirectory::BASERELOC_INDEX, 0x4000, reloc_len);
        }

        b.build()
    }

    #[test]
    fn relocs_apply_positive_negative_wrapping_unaligned_and_skip_absolute() {
        let mut reloc_data = Vec::new();
        // Block 1: page 0x1000 -> Absolute pad + unaligned Dir64 (0x1002) + page-straddling Dir64 (0x1FFC)
        reloc_data.extend(encode_reloc_block(
            0x1000,
            &[
                RelocEntry::new(RelocType::Absolute, 0),
                RelocEntry::new(RelocType::Dir64, 0x002),
                RelocEntry::new(RelocType::Dir64, 0xFFC),
                RelocEntry::new(RelocType::Absolute, 0x123),
            ],
        ));
        // Block 2: page 0x3000 -> aligned Dir64 (0x3010)
        reloc_data.extend(encode_reloc_block(
            0x3000,
            &[RelocEntry::new(RelocType::Dir64, 0x010)],
        ));

        let orig_unaligned = PREFERRED_BASE + 0x3010;
        let orig_aligned = PREFERRED_BASE + 0x1000;
        let orig_straddle = u64::MAX - 0x10; // forces u64 wrap on positive delta!
        let raw = build_reloc_dll(
            reloc_data,
            false,
            orig_unaligned,
            orig_aligned,
            orig_straddle,
        );
        let v = validate_dll_pe64(&raw).unwrap();

        // Case A: positive delta (+0x7FF5_8000_0000) including wrapping u64 addition
        let high_base = 0x0000_7FF7_0000_0000u64;
        let pos_delta = high_base.wrapping_sub(PREFERRED_BASE);
        let mut img_hi = stage_image_sections(&raw, &v, high_base).unwrap();
        let stats_hi = apply_base_relocations(&mut img_hi, &v, high_base).unwrap();
        assert_eq!(
            stats_hi,
            RelocStats {
                delta: pos_delta,
                applied: 3,
                skipped: false,
            }
        );
        assert_eq!(
            read_u64_le(&img_hi, 0x1002),
            orig_unaligned.wrapping_add(pos_delta)
        );
        assert_eq!(
            read_u64_le(&img_hi, 0x1FFC),
            orig_straddle.wrapping_add(pos_delta)
        );
        assert_eq!(
            read_u64_le(&img_hi, 0x3010),
            orig_aligned.wrapping_add(pos_delta)
        );

        // Case B: negative delta (actual_base < preferred_base)
        let low_base = 0x0000_0001_0000_0000u64;
        let neg_delta = low_base.wrapping_sub(PREFERRED_BASE);
        let mut img_lo = stage_image_sections(&raw, &v, low_base).unwrap();
        let stats_lo = apply_base_relocations(&mut img_lo, &v, low_base).unwrap();
        assert_eq!(
            stats_lo,
            RelocStats {
                delta: neg_delta,
                applied: 3,
                skipped: false,
            }
        );
        assert_eq!(read_u64_le(&img_lo, 0x1002), low_base + 0x3010);
        assert_eq!(read_u64_le(&img_lo, 0x3010), low_base + 0x1000);
        assert_eq!(
            read_u64_le(&img_lo, 0x1FFC),
            orig_straddle.wrapping_add(neg_delta)
        );

        // Case C: delta == 0 skips without modifying targets
        let mut img_zero = stage_image_sections(&raw, &v, PREFERRED_BASE).unwrap();
        let stats_zero = apply_base_relocations(&mut img_zero, &v, PREFERRED_BASE).unwrap();
        assert_eq!(
            stats_zero,
            RelocStats {
                delta: 0,
                applied: 0,
                skipped: true,
            }
        );
        assert_eq!(read_u64_le(&img_zero, 0x1002), orig_unaligned);
        assert_eq!(read_u64_le(&img_zero, 0x1FFC), orig_straddle);
        assert_eq!(read_u64_le(&img_zero, 0x3010), orig_aligned);
    }

    #[test]
    fn relocs_handle_relocs_stripped_and_absent_reloc_dir() {
        // RELOCS_STRIPPED set: delta == 0 succeeds, delta != 0 fails
        let raw_stripped = build_reloc_dll(Vec::new(), true, 0, 0, 0);
        let v_stripped = validate_dll_pe64(&raw_stripped).unwrap();
        assert!(v_stripped.relocs_stripped);

        let mut img_same = stage_image_sections(&raw_stripped, &v_stripped, PREFERRED_BASE).unwrap();
        assert_eq!(
            apply_base_relocations(&mut img_same, &v_stripped, PREFERRED_BASE),
            Ok(RelocStats {
                delta: 0,
                applied: 0,
                skipped: true,
            })
        );

        let moved_base = 0x0000_7FF7_1000_0000u64;
        let mut img_moved = stage_image_sections(&raw_stripped, &v_stripped, moved_base).unwrap();
        assert_eq!(
            apply_base_relocations(&mut img_moved, &v_stripped, moved_base),
            Err(PeMapError::RelocsStripped {
                preferred_base: PREFERRED_BASE,
                actual_base: moved_base,
            })
        );

        // RELOCS_STRIPPED clear & absent .reloc dir: delta != 0 succeeds with 0 applied
        let raw_no_reloc = build_reloc_dll(Vec::new(), false, 0, 0, 0);
        let v_no_reloc = validate_dll_pe64(&raw_no_reloc).unwrap();
        assert!(!v_no_reloc.relocs_stripped);
        let mut img_noreloc =
            stage_image_sections(&raw_no_reloc, &v_no_reloc, moved_base).unwrap();
        assert_eq!(
            apply_base_relocations(&mut img_noreloc, &v_no_reloc, moved_base),
            Ok(RelocStats {
                delta: moved_base.wrapping_sub(PREFERRED_BASE),
                applied: 0,
                skipped: false,
            })
        );
    }

    #[test]
    fn relocs_reject_unsupported_types_malformed_blocks_and_oob_targets_transactionally() {
        let moved_base = 0x0000_7FF7_2000_0000u64;

        // 1. Valid Dir64 followed by unsupported HighLow -> fails without mutating first target!
        let bad_type_block = encode_reloc_block(
            0x3000,
            &[
                RelocEntry::new(RelocType::Dir64, 0x010),
                RelocEntry::new(RelocType::HighLow, 0x020),
            ],
        );
        let raw_bad_type = build_reloc_dll(bad_type_block, false, 0, PREFERRED_BASE + 0x1000, 0);
        let v_bt = validate_dll_pe64(&raw_bad_type).unwrap();
        let mut img_bt = stage_image_sections(&raw_bad_type, &v_bt, moved_base).unwrap();
        assert_eq!(
            apply_base_relocations(&mut img_bt, &v_bt, moved_base),
            Err(PeMapError::UnsupportedRelocType {
                reloc_type: RelocType::HighLow,
                rva: 0x3020,
            })
        );
        assert_eq!(
            read_u64_le(&img_bt, 0x3010),
            PREFERRED_BASE + 0x1000,
            "transactional rollback must leave first target unmodified"
        );

        // 2. Unknown 4-bit nibble (15) -> RelocError::UnknownType
        let unknown_nibble_block =
            encode_reloc_block(0x3000, &[RelocEntry((15u16 << 12) | 0x010)]);
        let raw_unk = build_reloc_dll(unknown_nibble_block, false, 0, 0, 0);
        let v_unk = validate_dll_pe64(&raw_unk).unwrap();
        let mut img_unk = stage_image_sections(&raw_unk, &v_unk, moved_base).unwrap();
        assert_eq!(
            apply_base_relocations(&mut img_unk, &v_unk, moved_base),
            Err(PeMapError::InvalidRelocation(RelocError::UnknownType {
                raw_type: 15,
                page_rva: 0x3000,
                offset: 0x010,
            }))
        );

        // 3. Malformed block (odd block size = 9) -> RelocError::MalformedBlock
        let mut bad_block = vec![0u8; 10];
        write_u32_le(&mut bad_block, 0, 0x3000);
        write_u32_le(&mut bad_block, 4, 9);
        let raw_mb = build_reloc_dll(bad_block, false, 0, 0, 0);
        let v_mb = validate_dll_pe64(&raw_mb).unwrap();
        let mut img_mb = stage_image_sections(&raw_mb, &v_mb, moved_base).unwrap();
        assert!(matches!(
            apply_base_relocations(&mut img_mb, &v_mb, moved_base),
            Err(PeMapError::InvalidRelocation(
                RelocError::MalformedBlock { .. }
            ))
        ));

        // 4. Target RVA inside PE headers or in unmapped gap (0x2500) -> RelocTargetOutOfBounds
        for bad_rva in [0x0100u32, 0x2500, 0x30FC] {
            let page = bad_rva & !0xFFF;
            let off = (bad_rva & 0xFFF) as u16;
            let oob_block = encode_reloc_block(page, &[RelocEntry::new(RelocType::Dir64, off)]);
            let raw_oob = build_reloc_dll(oob_block, false, 0, 0, 0);
            let v_oob = validate_dll_pe64(&raw_oob).unwrap();
            let mut img_oob = stage_image_sections(&raw_oob, &v_oob, moved_base).unwrap();
            assert_eq!(
                apply_base_relocations(&mut img_oob, &v_oob, moved_base),
                Err(PeMapError::RelocTargetOutOfBounds { rva: bad_rva }),
                "bad_rva={bad_rva:#x}"
            );
        }
    }

    // ------------------------------------------------------------------------
    // Stage 4: resolve_imports_with tests
    // ------------------------------------------------------------------------

    fn build_imports_dll(use_ilt: bool) -> Vec<u8> {
        // Layout in .rdata (RVA 0x2000, size 0x400):
        // +0x000: ImportDescriptor[0] ("kernel32.dll": name "VirtualAlloc", ordinal 42)
        // +0x014: ImportDescriptor[1] ("ntdll.dll": name "NtClose")
        // +0x028: Null ImportDescriptor terminator
        // +0x080: ILT[0] (3 x u64: name1, ord42, 0)
        // +0x0A0: IAT[0] (3 x u64: initially same as ILT[0])
        // +0x0C0: ILT[1] (2 x u64: name2, 0)
        // +0x0D0: IAT[1] (2 x u64: initially same as ILT[1])
        // +0x100: "kernel32.dll\0"
        // +0x120: "ntdll.dll\0"
        // +0x140: IMAGE_IMPORT_BY_NAME { hint=7, name="VirtualAlloc\0" }
        // +0x160: IMAGE_IMPORT_BY_NAME { hint=19, name="NtClose\0" }
        let base_rva = 0x2000u32;
        let mut rdata = vec![0u8; 0x400];

        rdata[0x100..0x10D].copy_from_slice(b"kernel32.dll\0");
        rdata[0x120..0x12A].copy_from_slice(b"ntdll.dll\0");

        write_u16_le(&mut rdata, 0x140, 7);
        rdata[0x142..0x14F].copy_from_slice(b"VirtualAlloc\0");

        write_u16_le(&mut rdata, 0x160, 19);
        rdata[0x162..0x16A].copy_from_slice(b"NtClose\0");

        let thunk_va_alloc = u64::from(base_rva + 0x140);
        let thunk_ord_42 = ORDINAL_FLAG64 | 42;
        let thunk_nt_close = u64::from(base_rva + 0x160);

        for table_off in [0x080usize, 0x0A0] {
            write_u64_le(&mut rdata, table_off, thunk_va_alloc);
            write_u64_le(&mut rdata, table_off + 8, thunk_ord_42);
            write_u64_le(&mut rdata, table_off + 16, 0);
        }
        for table_off in [0x0C0usize, 0x0D0] {
            write_u64_le(&mut rdata, table_off, thunk_nt_close);
            write_u64_le(&mut rdata, table_off + 8, 0);
        }

        write_import_descriptor(
            &mut rdata,
            0x000,
            ImportDescriptor {
                original_first_thunk: if use_ilt { base_rva + 0x080 } else { 0 },
                time_date_stamp: 0,
                forwarder_chain: 0,
                name: base_rva + 0x100,
                first_thunk: base_rva + 0x0A0,
            },
        );
        write_import_descriptor(
            &mut rdata,
            0x014,
            ImportDescriptor {
                original_first_thunk: if use_ilt { base_rva + 0x0C0 } else { 0 },
                time_date_stamp: 0,
                forwarder_chain: 0,
                name: base_rva + 0x120,
                first_thunk: base_rva + 0x0D0,
            },
        );

        let mut b = SyntheticDllBuilder::new();
        b.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
        b.add_section(b".rdata", base_rva, 0x400, RO_DATA, rdata);
        b.set_dir(DataDirectory::IMPORT_INDEX, base_rva, 3 * ImportDescriptor::SIZE as u32);
        b.build()
    }

    #[test]
    fn imports_resolve_by_name_and_ordinal_for_both_ilt_and_iat_fallback() {
        let actual_base = 0x0000_7FF7_3000_0000u64;

        for use_ilt in [true, false] {
            let raw = build_imports_dll(use_ilt);
            let v = validate_dll_pe64(&raw).unwrap();
            let mut img = stage_image_sections(&raw, &v, actual_base).unwrap();

            let ilt0_before = [read_u64_le(&img, 0x2080), read_u64_le(&img, 0x2088)];
            let stats = resolve_imports_with(&mut img, &v, actual_base, |dll, lookup| {
                match (dll, lookup) {
                    ("kernel32.dll", ImportLookup::Name { hint: 7, name: "VirtualAlloc" }) => {
                        Some(0x0000_7FF8_0001_0000)
                    }
                    ("kernel32.dll", ImportLookup::Ordinal(42)) => Some(0x0000_7FF8_0002_0000),
                    ("ntdll.dll", ImportLookup::Name { hint: 19, name: "NtClose" }) => {
                        Some(0x0000_7FF8_0003_0000)
                    }
                    _ => None,
                }
            })
            .expect("all imports should resolve");

            assert_eq!(
                stats,
                ImportStats {
                    modules: 2,
                    thunks_resolved: 3,
                    by_name: 2,
                    by_ordinal: 1,
                }
            );
            // IAT entries patched
            assert_eq!(read_u64_le(&img, 0x20A0), 0x0000_7FF8_0001_0000);
            assert_eq!(read_u64_le(&img, 0x20A8), 0x0000_7FF8_0002_0000);
            assert_eq!(read_u64_le(&img, 0x20B0), 0); // terminator preserved
            assert_eq!(read_u64_le(&img, 0x20D0), 0x0000_7FF8_0003_0000);
            assert_eq!(read_u64_le(&img, 0x20D8), 0);
            // Separate ILT preserved untouched
            assert_eq!(read_u64_le(&img, 0x2080), ilt0_before[0]);
            assert_eq!(read_u64_le(&img, 0x2088), ilt0_before[1]);
        }

        // Image with no import table returns zero counts without calling resolver
        let minimal = build_minimal_valid_dll();
        let v_min = validate_dll_pe64(&minimal).unwrap();
        let mut img_min = stage_image_sections(&minimal, &v_min, actual_base).unwrap();
        let stats_min = resolve_imports_with(&mut img_min, &v_min, actual_base, |_, _| {
            panic!("resolver must not be called when no imports exist")
        })
        .unwrap();
        assert_eq!(stats_min, ImportStats::default());
    }

    #[test]
    fn imports_reject_unresolved_and_malformed_transactionally() {
        let actual_base = 0x0000_7FF7_3000_0000u64;
        let raw = build_imports_dll(true);
        let v = validate_dll_pe64(&raw).unwrap();

        // Unresolved second symbol (ordinal 42) leaves first IAT slot untouched!
        let mut img = stage_image_sections(&raw, &v, actual_base).unwrap();
        let orig_slot0 = read_u64_le(&img, 0x20A0);
        let err = resolve_imports_with(&mut img, &v, actual_base, |dll, lookup| match (dll, lookup)
        {
            ("kernel32.dll", ImportLookup::Name { name: "VirtualAlloc", .. }) => {
                Some(0x0000_7FF8_0001_0000)
            }
            _ => None,
        })
        .expect_err("missing ordinal 42 must fail");
        assert_eq!(
            err,
            PeMapError::UnresolvedImport {
                module: "kernel32.dll".to_owned(),
                symbol: UnresolvedSymbol::Ordinal(42),
                iat_rva: 0x20A8,
            }
        );
        assert_eq!(
            read_u64_le(&img, 0x20A0),
            orig_slot0,
            "failed resolution must not partially mutate IAT"
        );

        // Unresolved named import in second module
        let mut img2 = stage_image_sections(&raw, &v, actual_base).unwrap();
        let err2 = resolve_imports_with(&mut img2, &v, actual_base, |dll, _| {
            if dll == "kernel32.dll" {
                Some(0x0000_7FF8_0001_0000)
            } else {
                None
            }
        })
        .expect_err("missing NtClose must fail");
        assert_eq!(
            err2,
            PeMapError::UnresolvedImport {
                module: "ntdll.dll".to_owned(),
                symbol: UnresolvedSymbol::Name {
                    hint: 19,
                    name: "NtClose".to_owned(),
                },
                iat_rva: 0x20D0,
            }
        );

        // Malformed import directory (missing null descriptor terminator)
        let mut b = SyntheticDllBuilder::new();
        b.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
        let mut bad_rdata = vec![0u8; 0x100];
        bad_rdata[0x40..0x4A].copy_from_slice(b"ntdll.dll\0");
        write_import_descriptor(
            &mut bad_rdata,
            0x00,
            ImportDescriptor {
                original_first_thunk: 0x2060,
                time_date_stamp: 0,
                forwarder_chain: 0,
                name: 0x2040,
                first_thunk: 0x2060,
            },
        );
        b.add_section(b".rdata", 0x2000, 0x100, RO_DATA, bad_rdata);
        // Only 20 bytes -> no room for null terminator descriptor!
        b.set_dir(DataDirectory::IMPORT_INDEX, 0x2000, ImportDescriptor::SIZE as u32);
        let bad_raw = b.build();
        let v_bad = validate_dll_pe64(&bad_raw).unwrap();
        let mut img_bad = stage_image_sections(&bad_raw, &v_bad, actual_base).unwrap();
        assert!(matches!(
            resolve_imports_with(&mut img_bad, &v_bad, actual_base, |_, _| Some(0x1111)),
            Err(PeMapError::InvalidImport(ImportError::TruncatedDescriptor { .. }))
        ));
    }

    // ------------------------------------------------------------------------
    // Stage 5: extract_tls_plan tests
    // ------------------------------------------------------------------------

    #[test]
    fn tls_extracts_absent_empty_and_relocated_callbacks() {
        let actual_base = 0x0000_7FF7_4000_0000u64;

        // 1. No TLS directory -> present: false, empty callbacks
        let min_raw = build_minimal_valid_dll();
        let min_v = validate_dll_pe64(&min_raw).unwrap();
        let min_img = stage_image_sections(&min_raw, &min_v, actual_base).unwrap();
        let plan_none = extract_tls_plan(&min_img, &min_v, actual_base).unwrap();
        assert_eq!(plan_none, TlsPlan::default());
        assert!(!plan_none.present);
        assert!(!plan_none.has_callbacks());

        // 2. Callback-only TLS with DIR64 relocations on TLS dir + callback array
        // .text at 0x1000 (cb1 = +0x10, cb2 = +0x20)
        // .rdata at 0x2000:
        //   +0x00: TlsDirectory64 (40 bytes)
        //   +0x40: callbacks array [PREFERRED+0x1010, PREFERRED+0x1020, 0]
        // .data at 0x3000:
        //   +0x00: _tls_index (u32)
        // .reloc at 0x4000: DIR64 entries for start/end/index/callbacks + cb[0] + cb[1]
        let mut rdata = vec![0u8; 0x100];
        let tls_struct = TlsDirectory64 {
            start_address_of_raw_data: PREFERRED_BASE + 0x3020,
            end_address_of_raw_data: PREFERRED_BASE + 0x3020, // empty raw template (start == end)
            address_of_index: PREFERRED_BASE + 0x3000,
            address_of_callbacks: PREFERRED_BASE + 0x2040,
            size_of_zero_fill: 0,
            characteristics: 0,
        };
        rdata[0x00..TlsDirectory64::SIZE].copy_from_slice(&encode_tls_dir(tls_struct));
        write_u64_le(&mut rdata, 0x40, PREFERRED_BASE + 0x1010);
        write_u64_le(&mut rdata, 0x48, PREFERRED_BASE + 0x1020);
        write_u64_le(&mut rdata, 0x50, 0);

        let reloc_block = encode_reloc_block(
            0x2000,
            &[
                RelocEntry::new(RelocType::Dir64, 0x00),
                RelocEntry::new(RelocType::Dir64, 0x08),
                RelocEntry::new(RelocType::Dir64, 0x10),
                RelocEntry::new(RelocType::Dir64, 0x18),
                RelocEntry::new(RelocType::Dir64, 0x40),
                RelocEntry::new(RelocType::Dir64, 0x48),
            ],
        );

        let mut b = SyntheticDllBuilder::new();
        b.add_section(b".text", 0x1000, 0x100, RX_CODE, vec![0xC3; 0x100]);
        b.add_section(b".rdata", 0x2000, 0x100, RO_DATA, rdata);
        b.add_section(b".data", 0x3000, 0x100, RW_DATA, vec![0u8; 0x100]);
        let rlen = reloc_block.len() as u32;
        b.add_section(b".reloc", 0x4000, rlen, RELOC_SCN, reloc_block);
        b.set_dir(DataDirectory::TLS_INDEX, 0x2000, TlsDirectory64::SIZE as u32);
        b.set_dir(DataDirectory::BASERELOC_INDEX, 0x4000, rlen);

        let raw = b.build();
        let v = validate_dll_pe64(&raw).unwrap();
        let mut img = stage_image_sections(&raw, &v, actual_base).unwrap();
        apply_base_relocations(&mut img, &v, actual_base).unwrap();

        let plan = extract_tls_plan(&img, &v, actual_base).unwrap();
        assert_eq!(
            plan,
            TlsPlan {
                present: true,
                address_of_index: Some(actual_base + 0x3000),
                callbacks: vec![actual_base + 0x1010, actual_base + 0x1020],
            }
        );
        assert!(plan.has_callbacks());
    }

    #[test]
    fn tls_rejects_static_template_bad_dir_non_exec_callback_and_unterminated_table() {
        let actual_base = PREFERRED_BASE;

        let build_with_tls = |tls_dir_meta: DataDirectory, tls: TlsDirectory64, cbs: &[u64]| {
            let mut rdata = vec![0u8; 0x80];
            rdata[0x00..TlsDirectory64::SIZE].copy_from_slice(&encode_tls_dir(tls));
            for (i, &cb) in cbs.iter().enumerate() {
                write_u64_le(&mut rdata, 0x40 + i * 8, cb);
            }
            let mut b = SyntheticDllBuilder::new();
            b.add_section(b".text", 0x1000, 0x100, RX_CODE, vec![0xC3; 0x100]);
            b.add_section(b".rdata", 0x2000, 0x80, RO_DATA, rdata);
            b.add_section(b".data", 0x3000, 0x100, RW_DATA, vec![0u8; 0x100]);
            b.set_dir(
                DataDirectory::TLS_INDEX,
                tls_dir_meta.virtual_address,
                tls_dir_meta.size,
            );
            b.build()
        };

        let valid_dir = DataDirectory {
            virtual_address: 0x2000,
            size: TlsDirectory64::SIZE as u32,
        };

        // 1. Non-empty raw template (end > start)
        let raw_static = build_with_tls(
            valid_dir,
            TlsDirectory64 {
                start_address_of_raw_data: actual_base + 0x3000,
                end_address_of_raw_data: actual_base + 0x3010,
                address_of_index: 0,
                address_of_callbacks: 0,
                size_of_zero_fill: 0,
                characteristics: 0,
            },
            &[],
        );
        let v = validate_dll_pe64(&raw_static).unwrap();
        let img = stage_image_sections(&raw_static, &v, actual_base).unwrap();
        assert_eq!(
            extract_tls_plan(&img, &v, actual_base),
            Err(PeMapError::UnsupportedStaticTls {
                raw_data_size: 0x10,
                zero_fill_size: 0,
            })
        );

        // 2. Non-zero size_of_zero_fill (even when start == end == 0)
        let raw_zfill = build_with_tls(
            valid_dir,
            TlsDirectory64 {
                start_address_of_raw_data: 0,
                end_address_of_raw_data: 0,
                address_of_index: 0,
                address_of_callbacks: 0,
                size_of_zero_fill: 0x20,
                characteristics: 0,
            },
            &[],
        );
        let v = validate_dll_pe64(&raw_zfill).unwrap();
        let img = stage_image_sections(&raw_zfill, &v, actual_base).unwrap();
        assert_eq!(
            extract_tls_plan(&img, &v, actual_base),
            Err(PeMapError::UnsupportedStaticTls {
                raw_data_size: 0,
                zero_fill_size: 0x20,
            })
        );

        // 3. Inverted raw template (end < start)
        let raw_inv = build_with_tls(
            valid_dir,
            TlsDirectory64 {
                start_address_of_raw_data: actual_base + 0x3020,
                end_address_of_raw_data: actual_base + 0x3010,
                address_of_index: 0,
                address_of_callbacks: 0,
                size_of_zero_fill: 0,
                characteristics: 0,
            },
            &[],
        );
        let v = validate_dll_pe64(&raw_inv).unwrap();
        let img = stage_image_sections(&raw_inv, &v, actual_base).unwrap();
        assert_eq!(
            extract_tls_plan(&img, &v, actual_base),
            Err(PeMapError::InvalidTlsTemplate {
                start: actual_base + 0x3020,
                end: actual_base + 0x3010,
                zero_fill: 0,
            })
        );

        // 4. Truncated TLS directory (size < 40)
        let raw_trunc_dir = build_with_tls(
            DataDirectory {
                virtual_address: 0x2000,
                size: 0x20,
            },
            TlsDirectory64::default(),
            &[],
        );
        let v = validate_dll_pe64(&raw_trunc_dir).unwrap();
        let img = stage_image_sections(&raw_trunc_dir, &v, actual_base).unwrap();
        assert_eq!(
            extract_tls_plan(&img, &v, actual_base),
            Err(PeMapError::InvalidTlsDirectory {
                rva: 0x2000,
                size: 0x20,
            })
        );

        // 5. Callback pointing into non-executable .data section
        let raw_nonexec_cb = build_with_tls(
            valid_dir,
            TlsDirectory64 {
                address_of_callbacks: actual_base + 0x2040,
                ..TlsDirectory64::default()
            },
            &[actual_base + 0x3000, 0],
        );
        let v = validate_dll_pe64(&raw_nonexec_cb).unwrap();
        let img = stage_image_sections(&raw_nonexec_cb, &v, actual_base).unwrap();
        assert_eq!(
            extract_tls_plan(&img, &v, actual_base),
            Err(PeMapError::TlsCallbackNotExecutable {
                va: actual_base + 0x3000,
                rva: Some(0x3000),
            })
        );

        // 6. Callback pointing outside image (e.g. unrelocated address)
        let raw_oob_cb = build_with_tls(
            valid_dir,
            TlsDirectory64 {
                address_of_callbacks: actual_base + 0x2040,
                ..TlsDirectory64::default()
            },
            &[actual_base - 0x1000, 0],
        );
        let v = validate_dll_pe64(&raw_oob_cb).unwrap();
        let img = stage_image_sections(&raw_oob_cb, &v, actual_base).unwrap();
        assert_eq!(
            extract_tls_plan(&img, &v, actual_base),
            Err(PeMapError::TlsCallbackNotExecutable {
                va: actual_base - 0x1000,
                rva: None,
            })
        );

        // 7. Unterminated callback table reaching end of .rdata (0x80 bytes -> 8 slots from +0x40)
        let raw_unterm = build_with_tls(
            valid_dir,
            TlsDirectory64 {
                address_of_callbacks: actual_base + 0x2040,
                ..TlsDirectory64::default()
            },
            &[actual_base + 0x1000; 8],
        );
        let v = validate_dll_pe64(&raw_unterm).unwrap();
        let img = stage_image_sections(&raw_unterm, &v, actual_base).unwrap();
        assert_eq!(
            extract_tls_plan(&img, &v, actual_base),
            Err(PeMapError::TruncatedTlsCallbacks { rva: 0x2080 })
        );
    }

    // ------------------------------------------------------------------------
    // Stage 6: section_characteristics_to_win32_protect & compute_protection_plan
    // ------------------------------------------------------------------------

    #[test]
    fn characteristics_to_win32_protect_covers_all_rwx_and_nocache_combinations() {
        let r = SectionCharacteristics::MEM_READ;
        let w = SectionCharacteristics::MEM_WRITE;
        let x = SectionCharacteristics::MEM_EXECUTE;
        let nc = SectionCharacteristics::MEM_NOT_CACHED;

        let cases: [(u32, u32); 16] = [
            (0, PAGE_NOACCESS),
            (nc, PAGE_NOACCESS), // PAGE_NOACCESS | PAGE_NOCACHE is invalid in Win32
            (r, PAGE_READONLY),
            (r | nc, PAGE_READONLY | PAGE_NOCACHE),
            (w, PAGE_READWRITE),
            (w | nc, PAGE_READWRITE | PAGE_NOCACHE),
            (r | w, PAGE_READWRITE),
            (r | w | nc, PAGE_READWRITE | PAGE_NOCACHE),
            (x, PAGE_EXECUTE),
            (x | nc, PAGE_EXECUTE | PAGE_NOCACHE),
            (x | r, PAGE_EXECUTE_READ),
            (x | r | nc, PAGE_EXECUTE_READ | PAGE_NOCACHE),
            (x | w, PAGE_EXECUTE_READWRITE),
            (x | w | nc, PAGE_EXECUTE_READWRITE | PAGE_NOCACHE),
            (x | r | w, PAGE_EXECUTE_READWRITE),
            (x | r | w | nc, PAGE_EXECUTE_READWRITE | PAGE_NOCACHE),
        ];

        for (flags, expected) in cases {
            let got = section_characteristics_to_win32_protect(SectionCharacteristics(flags));
            assert_eq!(got, expected, "flags={flags:#010x}");
        }
    }

    #[test]
    fn protection_plan_partitions_headers_sections_gaps_nocache_and_unsorted_order() {
        let actual_base = 0x0000_7FF7_5000_0000u64;

        let mut b = SyntheticDllBuilder::new();
        b.section_alignment = 0x1000;
        b.size_of_headers = 0x400;
        // Intentionally declare sections out of RVA order to verify plan sorts them while
        // keeping original section indices, with gaps after headers, between sections, and at tail.
        b.add_section(
            b".data",
            0x5000,
            0x1200, // spans 2 pages: [0x5000, 0x7000)
            RW_DATA | SectionCharacteristics::MEM_NOT_CACHED,
            vec![0x11; 0x200],
        );
        b.add_section(b".text", 0x2000, 0x300, RX_CODE, vec![0xC3; 0x300]);
        b.entry_point_rva = 0x2000;
        b.size_of_image_override = Some(0x8000); // trailing gap [0x7000, 0x8000)

        let raw = b.build();
        let v = validate_dll_pe64(&raw).unwrap();
        let plan = compute_protection_plan(&v, actual_base, v.size_of_headers, v.alloc_size);

        let expected = vec![
            ProtectSpan {
                address: actual_base,
                rva: 0x0000,
                size: 0x1000,
                protect: PAGE_READONLY,
                kind: ProtectSpanKind::Headers,
            },
            ProtectSpan {
                address: actual_base + 0x1000,
                rva: 0x1000,
                size: 0x1000,
                protect: PAGE_NOACCESS,
                kind: ProtectSpanKind::Gap,
            },
            ProtectSpan {
                address: actual_base + 0x2000,
                rva: 0x2000,
                size: 0x1000,
                protect: PAGE_EXECUTE_READ,
                kind: ProtectSpanKind::Section { index: 1 },
            },
            ProtectSpan {
                address: actual_base + 0x3000,
                rva: 0x3000,
                size: 0x2000,
                protect: PAGE_NOACCESS,
                kind: ProtectSpanKind::Gap,
            },
            ProtectSpan {
                address: actual_base + 0x5000,
                rva: 0x5000,
                size: 0x2000,
                protect: PAGE_READWRITE | PAGE_NOCACHE,
                kind: ProtectSpanKind::Section { index: 0 },
            },
            ProtectSpan {
                address: actual_base + 0x7000,
                rva: 0x7000,
                size: 0x1000,
                protect: PAGE_NOACCESS,
                kind: ProtectSpanKind::Gap,
            },
        ];

        assert_eq!(plan, expected);

        // Verify exact contiguous page-aligned partition invariant.
        let mut cursor = 0usize;
        for span in &plan {
            assert_eq!(span.rva % PAGE_SIZE_U32, 0);
            assert_eq!(span.size % PAGE_SIZE_USIZE, 0);
            assert!(span.size > 0);
            assert_eq!(span.rva as usize, cursor);
            assert_eq!(span.address, actual_base + u64::from(span.rva));
            cursor += span.size;
        }
        assert_eq!(cursor, v.alloc_size);
    }

    // ------------------------------------------------------------------------
    // Top-level orchestrator: validate_and_map end-to-end test
    // ------------------------------------------------------------------------

    #[test]
    fn validate_and_map_runs_full_offline_pipeline_end_to_end() {
        let actual_base = 0x0000_7FF7_9000_0000u64;
        let delta = actual_base.wrapping_sub(PREFERRED_BASE);

        // Build a complete DLL with .text (entry + TLS callback + unaligned DIR64 imm64),
        // .rdata (imports + TLS dir + callbacks), .data (initialized + BSS + _tls_index),
        // and .reloc (DIR64 entries).
        let mut text = vec![0x90u8; 0x80];
        // Unaligned DIR64 at RVA 0x1002 pointing to .data + 0x10
        write_u64_le(&mut text, 0x02, PREFERRED_BASE + 0x3010);
        text[0x20] = 0xC3; // TLS callback at RVA 0x1020

        let mut rdata = vec![0u8; 0x200];
        // Imports at 0x2000..0x2028
        rdata[0x100..0x10D].copy_from_slice(b"kernel32.dll\0");
        write_u16_le(&mut rdata, 0x120, 3);
        rdata[0x122..0x12E].copy_from_slice(b"OutputDebug\0");
        write_u64_le(&mut rdata, 0x060, 0x2120); // ILT[0]
        write_u64_le(&mut rdata, 0x070, 0x2120); // IAT[0]
        write_import_descriptor(
            &mut rdata,
            0x00,
            ImportDescriptor {
                original_first_thunk: 0x2060,
                time_date_stamp: 0,
                forwarder_chain: 0,
                name: 0x2100,
                first_thunk: 0x2070,
            },
        );

        // TLS directory at 0x2080..0x20A8, callbacks array at 0x20C0
        let tls_dir = TlsDirectory64 {
            start_address_of_raw_data: 0,
            end_address_of_raw_data: 0,
            address_of_index: PREFERRED_BASE + 0x3000,
            address_of_callbacks: PREFERRED_BASE + 0x20C0,
            size_of_zero_fill: 0,
            characteristics: 0,
        };
        rdata[0x80..0x80 + TlsDirectory64::SIZE].copy_from_slice(&encode_tls_dir(tls_dir));
        write_u64_le(&mut rdata, 0xC0, PREFERRED_BASE + 0x1020);
        write_u64_le(&mut rdata, 0xC8, 0);

        let mut reloc_data = Vec::new();
        reloc_data.extend(encode_reloc_block(
            0x1000,
            &[RelocEntry::new(RelocType::Dir64, 0x002)],
        ));
        reloc_data.extend(encode_reloc_block(
            0x2000,
            &[
                RelocEntry::new(RelocType::Dir64, 0x090), // address_of_index
                RelocEntry::new(RelocType::Dir64, 0x098), // address_of_callbacks
                RelocEntry::new(RelocType::Dir64, 0x0C0), // callbacks[0]
            ],
        ));

        let mut b = SyntheticDllBuilder::new();
        b.add_section(b".text", 0x1000, 0x80, RX_CODE, text);
        b.add_section(b".rdata", 0x2000, 0x200, RO_DATA, rdata);
        b.add_section_raw(b".data", 0x3000, 0x600, 0x800, 0x200, RW_DATA, vec![0x77; 0x200]);
        let rlen = reloc_data.len() as u32;
        b.add_section_raw(b".reloc", 0x4000, rlen, 0xA00, 0x200, RELOC_SCN, reloc_data);
        b.set_dir(
            DataDirectory::IMPORT_INDEX,
            0x2000,
            2 * ImportDescriptor::SIZE as u32,
        );
        b.set_dir(DataDirectory::TLS_INDEX, 0x2080, TlsDirectory64::SIZE as u32);
        b.set_dir(DataDirectory::BASERELOC_INDEX, 0x4000, rlen);

        let raw = b.build();
        let mapped = validate_and_map(&raw, actual_base, |dll, lookup| match (dll, lookup) {
            ("kernel32.dll", ImportLookup::Name { name: "OutputDebug", .. }) => {
                Some(0x0000_7FF8_AABB_CCDD)
            }
            _ => None,
        })
        .expect("end-to-end validate_and_map must succeed");

        assert_eq!(mapped.actual_base, actual_base);
        assert_eq!(mapped.image.len(), 0x5000);
        assert_eq!(
            ImageRef::from_bytes(&mapped.image).unwrap().image_base(),
            actual_base
        );
        assert_eq!(
            mapped.reloc_stats,
            RelocStats {
                delta,
                applied: 4,
                skipped: false,
            }
        );
        assert_eq!(read_u64_le(&mapped.image, 0x1002), actual_base + 0x3010);
        assert_eq!(
            mapped.import_stats,
            ImportStats {
                modules: 1,
                thunks_resolved: 1,
                by_name: 1,
                by_ordinal: 0,
            }
        );
        assert_eq!(read_u64_le(&mapped.image, 0x2070), 0x0000_7FF8_AABB_CCDD);
        assert_eq!(
            mapped.tls,
            TlsPlan {
                present: true,
                address_of_index: Some(actual_base + 0x3000),
                callbacks: vec![actual_base + 0x1020],
            }
        );
        // BSS tail of .data zeroed
        assert!(mapped.image[0x3000..0x3200].iter().all(|&x| x == 0x77));
        assert!(mapped.image[0x3200..0x4000].iter().all(|&x| x == 0));

        // 5 contiguous spans: Headers(RO), .text(RX), .rdata(RO), .data(RW), .reloc(RO)
        assert_eq!(mapped.protections.len(), 5);
        assert_eq!(mapped.protections[0].protect, PAGE_READONLY);
        assert_eq!(mapped.protections[1].protect, PAGE_EXECUTE_READ);
        assert_eq!(mapped.protections[2].protect, PAGE_READONLY);
        assert_eq!(mapped.protections[3].protect, PAGE_READWRITE);
        assert_eq!(mapped.protections[4].protect, PAGE_READONLY);

        // validate_and_map_with allows W+X when explicitly enabled
        let mut wx = SyntheticDllBuilder::new();
        wx.add_section(
            b".rwx",
            0x1000,
            0x40,
            RX_CODE | SectionCharacteristics::MEM_WRITE,
            vec![0xC3; 0x40],
        );
        let wx_raw = wx.build();
        assert!(matches!(
            validate_and_map(&wx_raw, actual_base, |_, _| None),
            Err(PeMapError::WritableExecutableSection { .. })
        ));
        let wx_mapped = validate_and_map_with(
            &wx_raw,
            actual_base,
            &ValidationOptions {
                reject_wx_sections: false,
                ..ValidationOptions::default()
            },
            |_, _| None,
        )
        .expect("W+X allowed via options");
        assert_eq!(wx_mapped.protections[1].protect, PAGE_EXECUTE_READWRITE);
    }

    #[test]
    fn validate_and_stage_support_compact_optional_header_and_zero_virtual_size_section() {
        let mut b = SyntheticDllBuilder::new();
        b.opt_size = OptionalHeader64::FIXED_SIZE as u16;
        b.num_dirs = 0;
        b.size_of_headers = 0x200;
        // virtual_size == 0 falls back to size_of_raw_data (0x200).
        b.add_section_raw(
            b".text",
            0x1000,
            0,
            0x200,
            0x200,
            RX_CODE,
            vec![0xC3; 0x200],
        );
        let raw = b.build();

        let v = validate_dll_pe64(&raw).expect("compact optional header must validate");
        assert_eq!(v.sections[0].virtual_size, 0);
        assert_eq!(v.sections[0].mapped_size, 0x200);
        assert_eq!(v.sections[0].copy_size, 0x200);

        let actual_base = 0x0000_7FF7_6000_0000u64;
        let staged = stage_image_sections(&raw, &v, actual_base).expect("staging must succeed");
        assert_eq!(ImageRef::from_bytes(&staged).unwrap().image_base(), actual_base);
        assert!(staged[0x1000..0x1200].iter().all(|&x| x == 0xC3));
        assert!(staged[0x1200..0x2000].iter().all(|&x| x == 0));
    }

    #[test]
    fn relocs_reject_all_unsupported_types_rva_overflow_half_dir_and_small_image() {
        let moved_base = 0x0000_7FF7_2000_0000u64;

        // Every defined non-Absolute / non-Dir64 RelocType must be rejected.
        let unsupported = [
            RelocType::High,
            RelocType::Low,
            RelocType::HighLow,
            RelocType::HighAdj,
            RelocType::MachineSpecific5,
            RelocType::Reserved,
            RelocType::MachineSpecific7,
            RelocType::MachineSpecific8,
            RelocType::MachineSpecific9,
        ];
        for rtype in unsupported {
            let block = encode_reloc_block(0x3000, &[RelocEntry::new(rtype, 0x010)]);
            let raw = build_reloc_dll(block, false, 0, 0, 0);
            let v = validate_dll_pe64(&raw).unwrap();
            let mut img = stage_image_sections(&raw, &v, moved_base).unwrap();
            assert_eq!(
                apply_base_relocations(&mut img, &v, moved_base),
                Err(PeMapError::UnsupportedRelocType {
                    reloc_type: rtype,
                    rva: 0x3010,
                }),
                "rtype={rtype:?}"
            );
        }

        // RVA overflow in block (page_rva + offset > u32::MAX)
        let ovf_block = encode_reloc_block(0xFFFF_F800, &[RelocEntry::new(RelocType::Dir64, 0x900)]);
        let raw_ovf = build_reloc_dll(ovf_block, false, 0, 0, 0);
        let v_ovf = validate_dll_pe64(&raw_ovf).unwrap();
        let mut img_ovf = stage_image_sections(&raw_ovf, &v_ovf, moved_base).unwrap();
        assert_eq!(
            apply_base_relocations(&mut img_ovf, &v_ovf, moved_base),
            Err(PeMapError::InvalidRelocation(RelocError::RvaOverflow {
                page_rva: 0xFFFF_F800,
                offset: 0x900,
            }))
        );

        // Half-populated basereloc directory (va != 0, size == 0)
        let mut half = SyntheticDllBuilder::new();
        half.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
        half.set_dir(DataDirectory::BASERELOC_INDEX, 0x1000, 0);
        let raw_half = half.build();
        let v_half = validate_dll_pe64(&raw_half).unwrap();
        let mut img_half = stage_image_sections(&raw_half, &v_half, moved_base).unwrap();
        assert!(matches!(
            apply_base_relocations(&mut img_half, &v_half, moved_base),
            Err(PeMapError::InvalidRelocation(RelocError::MalformedBlock { .. }))
        ));

        // Short image buffer rejected
        let mut short_buf = vec![0u8; v_half.alloc_size - 1];
        assert_eq!(
            apply_base_relocations(&mut short_buf, &v_half, moved_base),
            Err(PeMapError::ImageBufferTooSmall {
                expected: v_half.alloc_size,
                actual: v_half.alloc_size - 1,
            })
        );
    }

    #[test]
    fn imports_reject_iat_in_headers_or_gap_and_handle_empty_thunk_table() {
        let actual_base = 0x0000_7FF7_3000_0000u64;

        // 1. IAT targeting PE headers (first_thunk = 0x0080) or unmapped gap (0x3000)
        for bad_iat in [0x0080u32, 0x3000] {
            let mut rdata = vec![0u8; 0x100];
            rdata[0x80..0x8A].copy_from_slice(b"ntdll.dll\0");
            write_u64_le(&mut rdata, 0x60, ORDINAL_FLAG64 | 1);
            write_u64_le(&mut rdata, 0x68, 0);
            write_import_descriptor(
                &mut rdata,
                0x00,
                ImportDescriptor {
                    original_first_thunk: 0x2060,
                    time_date_stamp: 0,
                    forwarder_chain: 0,
                    name: 0x2080,
                    first_thunk: bad_iat,
                },
            );
            let mut b = SyntheticDllBuilder::new();
            b.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
            b.add_section(b".rdata", 0x2000, 0x100, RO_DATA, rdata);
            b.size_of_image_override = Some(0x4000); // gap at [0x3000..0x4000)
            b.set_dir(
                DataDirectory::IMPORT_INDEX,
                0x2000,
                2 * ImportDescriptor::SIZE as u32,
            );
            let raw = b.build();
            let v = validate_dll_pe64(&raw).unwrap();
            let mut img = stage_image_sections(&raw, &v, actual_base).unwrap();
            assert_eq!(
                resolve_imports_with(&mut img, &v, actual_base, |_, _| Some(0x1234)),
                Err(PeMapError::ImportIatOutOfBounds { rva: bad_iat }),
                "bad_iat={bad_iat:#x}"
            );
        }

        // 2. Module descriptor with immediate zero thunk terminator
        let mut rdata_empty = vec![0u8; 0x100];
        rdata_empty[0x80..0x8A].copy_from_slice(b"ntdll.dll\0");
        write_import_descriptor(
            &mut rdata_empty,
            0x00,
            ImportDescriptor {
                original_first_thunk: 0x2060,
                time_date_stamp: 0,
                forwarder_chain: 0,
                name: 0x2080,
                first_thunk: 0x2070,
            },
        );
        let mut b2 = SyntheticDllBuilder::new();
        b2.add_section(b".text", 0x1000, 0x40, RX_CODE, vec![0xC3; 0x40]);
        b2.add_section(b".rdata", 0x2000, 0x100, RO_DATA, rdata_empty);
        b2.set_dir(
            DataDirectory::IMPORT_INDEX,
            0x2000,
            2 * ImportDescriptor::SIZE as u32,
        );
        let raw2 = b2.build();
        let v2 = validate_dll_pe64(&raw2).unwrap();
        let mut img2 = stage_image_sections(&raw2, &v2, actual_base).unwrap();
        assert_eq!(
            resolve_imports_with(&mut img2, &v2, actual_base, |_, _| {
                panic!("empty thunk table must not invoke resolver")
            }),
            Ok(ImportStats {
                modules: 1,
                thunks_resolved: 0,
                by_name: 0,
                by_ordinal: 0,
            })
        );
    }

    #[test]
    fn tls_handles_null_callbacks_bad_pointers_and_callback_limit() {
        let actual_base = PREFERRED_BASE;

        // 1. Present TLS dir with address_of_callbacks == 0 and address_of_index == 0
        let mut rdata = vec![0u8; 0x80];
        rdata[0x00..TlsDirectory64::SIZE].copy_from_slice(&encode_tls_dir(TlsDirectory64::default()));
        let mut b = SyntheticDllBuilder::new();
        b.add_section(b".text", 0x1000, 0x100, RX_CODE, vec![0xC3; 0x100]);
        b.add_section(b".rdata", 0x2000, 0x80, RO_DATA, rdata);
        b.set_dir(DataDirectory::TLS_INDEX, 0x2000, TlsDirectory64::SIZE as u32);
        let raw = b.build();
        let v = validate_dll_pe64(&raw).unwrap();
        let img = stage_image_sections(&raw, &v, actual_base).unwrap();
        assert_eq!(
            extract_tls_plan(&img, &v, actual_base),
            Ok(TlsPlan {
                present: true,
                address_of_index: None,
                callbacks: Vec::new(),
            })
        );

        // 2. Bad address_of_index (in headers) and bad address_of_callbacks (in headers)
        for (bad_idx, bad_cbs, expect_idx_err) in [
            (actual_base + 0x40, 0u64, true),
            (0u64, actual_base + 0x40, false),
        ] {
            let mut rdata2 = vec![0u8; 0x80];
            rdata2[0x00..TlsDirectory64::SIZE].copy_from_slice(&encode_tls_dir(TlsDirectory64 {
                address_of_index: bad_idx,
                address_of_callbacks: bad_cbs,
                ..TlsDirectory64::default()
            }));
            let mut b2 = SyntheticDllBuilder::new();
            b2.add_section(b".text", 0x1000, 0x100, RX_CODE, vec![0xC3; 0x100]);
            b2.add_section(b".rdata", 0x2000, 0x80, RO_DATA, rdata2);
            b2.set_dir(DataDirectory::TLS_INDEX, 0x2000, TlsDirectory64::SIZE as u32);
            let raw2 = b2.build();
            let v2 = validate_dll_pe64(&raw2).unwrap();
            let img2 = stage_image_sections(&raw2, &v2, actual_base).unwrap();
            if expect_idx_err {
                assert_eq!(
                    extract_tls_plan(&img2, &v2, actual_base),
                    Err(PeMapError::InvalidTlsIndexAddress { va: bad_idx })
                );
            } else {
                assert_eq!(
                    extract_tls_plan(&img2, &v2, actual_base),
                    Err(PeMapError::InvalidTlsCallbacksTable { va: bad_cbs })
                );
            }
        }

        // 3. Callback count exceeding MAX_TLS_CALLBACKS
        let cb_slots = MAX_TLS_CALLBACKS + 2;
        let rdata_len = 0x40 + cb_slots * 8;
        let mut rdata_many = vec![0u8; rdata_len];
        rdata_many[0x00..TlsDirectory64::SIZE].copy_from_slice(&encode_tls_dir(TlsDirectory64 {
            address_of_callbacks: actual_base + 0x2040,
            ..TlsDirectory64::default()
        }));
        for i in 0..=MAX_TLS_CALLBACKS {
            write_u64_le(&mut rdata_many, 0x40 + i * 8, actual_base + 0x1000);
        }
        let mut b3 = SyntheticDllBuilder::new();
        b3.add_section(b".text", 0x1000, 0x100, RX_CODE, vec![0xC3; 0x100]);
        b3.add_section(b".rdata", 0x2000, rdata_len as u32, RO_DATA, rdata_many);
        b3.set_dir(DataDirectory::TLS_INDEX, 0x2000, TlsDirectory64::SIZE as u32);
        let raw3 = b3.build();
        let v3 = validate_dll_pe64(&raw3).unwrap();
        let img3 = stage_image_sections(&raw3, &v3, actual_base).unwrap();
        assert_eq!(
            extract_tls_plan(&img3, &v3, actual_base),
            Err(PeMapError::TlsCallbackLimitExceeded {
                limit: MAX_TLS_CALLBACKS
            })
        );
    }

    #[test]
    fn protection_plan_handles_64k_section_alignment_zero_headers_and_zero_alloc() {
        let actual_base = 0x0000_7FF7_8000_0000u64;
        let mut b = SyntheticDllBuilder::new();
        b.section_alignment = MAX_SECTION_ALIGNMENT;
        b.entry_point_rva = 0x1_0000;
        b.add_section(b".text", 0x1_0000, 0x80, RX_CODE, vec![0xC3; 0x80]);
        let raw = b.build();
        let v = validate_dll_pe64(&raw).unwrap();

        // Standard 64-KiB aligned image: Headers (4K) + Gap (60K) + .text (4K) + Gap (60K)
        let plan = compute_protection_plan(&v, actual_base, v.size_of_headers, v.alloc_size);
        assert_eq!(
            plan,
            vec![
                ProtectSpan {
                    address: actual_base,
                    rva: 0x0000,
                    size: 0x1000,
                    protect: PAGE_READONLY,
                    kind: ProtectSpanKind::Headers,
                },
                ProtectSpan {
                    address: actual_base + 0x1000,
                    rva: 0x1000,
                    size: 0xF000,
                    protect: PAGE_NOACCESS,
                    kind: ProtectSpanKind::Gap,
                },
                ProtectSpan {
                    address: actual_base + 0x1_0000,
                    rva: 0x1_0000,
                    size: 0x1000,
                    protect: PAGE_EXECUTE_READ,
                    kind: ProtectSpanKind::Section { index: 0 },
                },
                ProtectSpan {
                    address: actual_base + 0x1_1000,
                    rva: 0x1_1000,
                    size: 0xF000,
                    protect: PAGE_NOACCESS,
                    kind: ProtectSpanKind::Gap,
                },
            ]
        );

        // Zero size_of_headers converts leading range into a NOACCESS gap
        let plan_nohdr = compute_protection_plan(&v, actual_base, 0, v.alloc_size);
        assert_eq!(plan_nohdr[0].kind, ProtectSpanKind::Gap);
        assert_eq!(plan_nohdr[0].size, 0x1_0000);
        assert_eq!(plan_nohdr[0].protect, PAGE_NOACCESS);

        // Zero alloc_size returns empty plan
        assert!(compute_protection_plan(&v, actual_base, v.size_of_headers, 0).is_empty());
    }

    #[test]
    fn error_display_and_source_are_well_formed() {
        let err_reloc = PeMapError::InvalidRelocation(RelocError::UnknownType {
            raw_type: 14,
            page_rva: 0x1000,
            offset: 0x10,
        });
        assert!(std::error::Error::source(&err_reloc).is_some());
        assert!(err_reloc.to_string().contains("base relocation"));

        let err_imp = PeMapError::InvalidImport(ImportError::DescriptorLimitExceeded);
        assert!(std::error::Error::source(&err_imp).is_some());
        assert!(err_imp.to_string().contains("import table"));

        let err_unres = PeMapError::UnresolvedImport {
            module: "foo.dll".to_owned(),
            symbol: UnresolvedSymbol::Name {
                hint: 1,
                name: "Bar".to_owned(),
            },
            iat_rva: 0x2000,
        };
        assert!(std::error::Error::source(&err_unres).is_none());
        assert!(err_unres.to_string().contains("foo.dll!Bar"));
    }
}
