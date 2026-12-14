//! Custom PE32+ validator, page mapper (`EfiBootServicesCode`), `DIR64` base
//! relocator, and `EFI_MEMORY_ATTRIBUTE_PROTOCOL` W^X enforcer.
//!
//! Reuses the workspace `pe` crate (`pe::ImageRef`, `pe::DataDirectory`,
//! `pe::SectionHeader`, `pe::RelocBlock`, `pe::RelocEntry`, `pe::RelocType`)
//! instead of duplicating PE header structures. Never invokes firmware
//! `LoadImage` or `StartImage`.

use alloc::vec::Vec;
use core::mem::size_of;
use core::ptr;
use core::slice;

use pe::{
    DataDirectory, DosHeader, FileHeader, ImageRef, NtHeaders, OptionalHeader64, RelocBlock,
    RelocEntry, RelocType, SectionCharacteristics, SectionHeader,
};
use uefi_boot::efi::raw::{
    ALLOCATE_ANY_PAGES, BootServices, EFI_INVALID_PARAMETER, EFI_UNSUPPORTED,
    MEMORY_TYPE_BOOT_SERVICES_CODE, PhysicalAddress,
};
use uefi_boot::efi::status::EfiStatus;

use crate::efi_ext::{
    EFI_LOAD_ERROR, EFI_MEMORY_RO, EFI_MEMORY_XP, EFI_SECURITY_VIOLATION, MemoryAttributeProtocol,
    UEFI_PAGE_SIZE,
};

/// `IMAGE_SUBSYSTEM_EFI_APPLICATION` (`10`).
pub const SUBSYSTEM_EFI_APPLICATION: u16 = 10;
/// `IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER` (`11`).
pub const SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER: u16 = 11;

/// `IMAGE_FILE_RELOCS_STRIPPED` (`0x0001`).
pub const FILE_RELOCS_STRIPPED: u16 = 0x0001;

/// Security (Authenticode) directory index (file-offset based).
const DIR_SECURITY_INDEX: usize = 4;
/// Delay-import directory index (rejected).
const DIR_DELAY_IMPORT_INDEX: usize = 13;
/// COM/.NET CLR descriptor directory index (rejected).
const DIR_COM_DESCRIPTOR_INDEX: usize = 14;

/// Required preferred `ImageBase` granularity (64 KiB per PE/COFF spec).
const IMAGE_BASE_ALIGN: u64 = 0x1_0000;

/// Hard maximum section count permitted by the validator.
pub const HARD_MAX_SECTIONS: u16 = 96;
/// Default maximum raw PE file size (64 MiB).
pub const DEFAULT_MAX_FILE_SIZE: u64 = 64 * 1024 * 1024;
/// Default maximum virtual `SizeOfImage` (128 MiB).
pub const DEFAULT_MAX_VIRTUAL_SIZE: u64 = 128 * 1024 * 1024;
/// Default minimum `SectionAlignment` (4 KiB, required for W^X page separation).
pub const DEFAULT_MIN_SECTION_ALIGN: u32 = 4096;
/// Default maximum `SectionAlignment` (64 KiB).
pub const DEFAULT_MAX_SECTION_ALIGN: u32 = 65536;
/// Minimum `FileAlignment` (32 bytes, supports compact UEFI drivers).
pub const MIN_FILE_ALIGN: u32 = 32;
/// Maximum `FileAlignment` (64 KiB).
pub const MAX_FILE_ALIGN: u32 = 65536;

/// Policy bounds enforced during PE32+ validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PePolicy {
    pub max_file_size: u64,
    pub max_virtual_size: u64,
    pub max_sections: u16,
    pub min_section_alignment: u32,
    pub max_section_alignment: u32,
    pub allow_efi_application: bool,
    pub allow_efi_boot_service_driver: bool,
    pub reject_wx_sections: bool,
    pub reject_page_perm_overlap: bool,
}

impl Default for PePolicy {
    fn default() -> Self {
        Self {
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            max_virtual_size: DEFAULT_MAX_VIRTUAL_SIZE,
            max_sections: HARD_MAX_SECTIONS,
            min_section_alignment: DEFAULT_MIN_SECTION_ALIGN,
            max_section_alignment: DEFAULT_MAX_SECTION_ALIGN,
            allow_efi_application: true,
            allow_efi_boot_service_driver: true,
            reject_wx_sections: true,
            reject_page_perm_overlap: true,
        }
    }
}

/// Validation failure reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeError {
    InvalidArg,
    Truncated,
    Capacity,
    BadMagic,
    BadAlignment,
    OutOfBounds,
    Overflow,
    Conflict,
    Unsupported,
}

impl PeError {
    /// Maps a PE validation error to an `EfiStatus`.
    #[must_use]
    pub const fn to_efi_status(self) -> EfiStatus {
        match self {
            Self::InvalidArg => EFI_INVALID_PARAMETER,
            Self::Capacity => EfiStatus::OUT_OF_RESOURCES,
            Self::Unsupported => EFI_UNSUPPORTED,
            _ => EFI_LOAD_ERROR,
        }
    }
}

/// Validated section descriptor with precomputed bounded virtual span and 4-KiB
/// page-protection range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedSection {
    pub va: u32,
    pub span: u32,
    pub raw_off: u32,
    pub raw_size: u32,
    pub page_start: u32,
    pub page_len: u32,
    pub characteristics: SectionCharacteristics,
}

/// Validated PE32+ image metadata produced by [`validate_pe32plus`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPe {
    pub machine: u16,
    pub subsystem: u16,
    pub characteristics: u16,
    pub entry_section_index: u16,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_headers: u32,
    pub size_of_image: u32,
    pub address_of_entry_point: u32,
    pub preferred_image_base: u64,
    pub image_pages: usize,
    pub has_basereloc: bool,
    pub basereloc_rva: u32,
    pub basereloc_size: u32,
    pub relocs_stripped: bool,
    pub sections: Vec<ValidatedSection>,
}

/// Owned physical pages of a mapped PE32+ image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedImage {
    pub base: PhysicalAddress,
    pub pages: usize,
    pub size_of_image: u64,
    pub entry_rva: u32,
    pub is_driver: bool,
    pub reloc_applied: bool,
    pub attrs_locked: bool,
}

#[inline]
const fn is_aligned_u64(val: u64, align: u64) -> bool {
    align != 0 && align.is_power_of_two() && (val & (align - 1)) == 0
}

#[inline]
const fn align_down_u64(val: u64, align: u64) -> Option<u64> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    Some(val & !(align - 1))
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
const fn range_in_bounds_u64(start: u64, len: u64, limit: u64) -> bool {
    match start.checked_add(len) {
        Some(end) => end <= limit,
        None => false,
    }
}

#[inline]
const fn ranges_overlap_u64(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> Option<bool> {
    let Some(a_end) = a_start.checked_add(a_len) else {
        return None;
    };
    let Some(b_end) = b_start.checked_add(b_len) else {
        return None;
    };
    Some(a_start < b_end && b_start < a_end)
}

/// Computes `(pages, overalloc_pages)` needed to allocate an image of
/// `size_of_image` aligned to `section_alignment`.
#[must_use]
pub fn calc_alloc_pages(size_of_image: u64, section_alignment: u32) -> Option<(usize, usize)> {
    let align_u64 = u64::from(section_alignment);
    if size_of_image == 0
        || align_u64 < UEFI_PAGE_SIZE
        || !align_u64.is_power_of_two()
        || !is_aligned_u64(size_of_image, align_u64)
    {
        return None;
    }

    let pages_u64 = size_of_image / UEFI_PAGE_SIZE;
    if pages_u64 == 0 {
        return None;
    }

    let overalloc_u64 = if align_u64 <= UEFI_PAGE_SIZE {
        pages_u64
    } else {
        let extra = (align_u64 / UEFI_PAGE_SIZE) - 1;
        pages_u64.checked_add(extra)?
    };

    let pages = usize::try_from(pages_u64).ok()?;
    let overalloc = usize::try_from(overalloc_u64).ok()?;
    Some((pages, overalloc))
}

/// Validates an X64 PE32+ EFI image from raw bytes using `pe::ImageRef` plus
/// strict section, alignment, data-directory, and W^X invariants.
pub fn validate_pe32plus(raw: &[u8], policy: &PePolicy) -> Result<ValidatedPe, PeError> {
    if policy.max_sections == 0
        || policy.max_sections > HARD_MAX_SECTIONS
        || policy.max_file_size == 0
        || policy.max_virtual_size == 0
        || !policy.min_section_alignment.is_power_of_two()
        || !policy.max_section_alignment.is_power_of_two()
        || policy.min_section_alignment < MIN_FILE_ALIGN
        || policy.min_section_alignment > policy.max_section_alignment
    {
        return Err(PeError::InvalidArg);
    }

    if raw.is_empty() {
        return Err(PeError::Truncated);
    }
    if (raw.len() as u64) > policy.max_file_size {
        return Err(PeError::Capacity);
    }
    if raw.len() < size_of::<DosHeader>() {
        return Err(PeError::Truncated);
    }

    let img = ImageRef::from_bytes(raw).ok_or(PeError::BadMagic)?;
    let lfanew = img.lfanew();
    if lfanew < size_of::<DosHeader>() || (lfanew & 3) != 0 {
        return Err(PeError::BadAlignment);
    }

    let nt = img.nt_headers();
    if nt.file_hdr.machine != FileHeader::MACHINE_X64 {
        return Err(PeError::Unsupported);
    }

    let num_sections = nt.file_hdr.number_of_sections;
    if num_sections == 0 || num_sections > policy.max_sections {
        return Err(PeError::OutOfBounds);
    }

    let opt_size = usize::from(nt.file_hdr.size_of_optional_header);
    if opt_size < OptionalHeader64::FIXED_SIZE {
        return Err(PeError::Truncated);
    }

    let sec_table_start = lfanew
        .checked_add(NtHeaders::OPTIONAL_HEADER_OFFSET)
        .and_then(|off| off.checked_add(opt_size))
        .ok_or(PeError::Overflow)?;
    let sec_table_bytes = usize::from(num_sections)
        .checked_mul(SectionHeader::SIZE)
        .ok_or(PeError::Overflow)?;
    let sec_table_end = sec_table_start
        .checked_add(sec_table_bytes)
        .ok_or(PeError::Overflow)?;
    if sec_table_end > raw.len() {
        return Err(PeError::Truncated);
    }

    let opt = &nt.optional_hdr;
    if opt.number_of_rva_and_sizes as usize > DataDirectory::COUNT {
        return Err(PeError::OutOfBounds);
    }

    match opt.subsystem {
        SUBSYSTEM_EFI_APPLICATION if policy.allow_efi_application => {}
        SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER if policy.allow_efi_boot_service_driver => {}
        _ => return Err(PeError::Unsupported),
    }

    let sec_align = opt.section_alignment;
    let file_align = opt.file_alignment;
    if !sec_align.is_power_of_two()
        || sec_align < policy.min_section_alignment
        || sec_align > policy.max_section_alignment
    {
        return Err(PeError::BadAlignment);
    }
    let max_file_align = sec_align.min(MAX_FILE_ALIGN);
    if !file_align.is_power_of_two()
        || file_align < MIN_FILE_ALIGN
        || file_align > max_file_align
    {
        return Err(PeError::BadAlignment);
    }
    if (sec_align as u64) < UEFI_PAGE_SIZE && file_align != sec_align {
        return Err(PeError::BadAlignment);
    }

    let size_of_headers = opt.size_of_headers;
    let size_of_image = opt.size_of_image;
    let preferred_base = opt.image_base;
    let entry_rva = opt.address_of_entry_point;

    if size_of_headers == 0
        || !is_aligned_u64(u64::from(size_of_headers), u64::from(file_align))
        || (size_of_headers as usize) < sec_table_end
        || (size_of_headers as usize) > raw.len()
    {
        return Err(PeError::BadAlignment);
    }

    if size_of_image == 0
        || u64::from(size_of_image) > policy.max_virtual_size
        || size_of_image <= size_of_headers
        || !is_aligned_u64(u64::from(size_of_image), u64::from(sec_align))
    {
        return Err(PeError::BadAlignment);
    }

    let (image_pages, _) =
        calc_alloc_pages(u64::from(size_of_image), sec_align).ok_or(PeError::BadAlignment)?;
    let headers_page_end =
        align_up_u64(u64::from(size_of_headers), UEFI_PAGE_SIZE).ok_or(PeError::Overflow)?;

    if !is_aligned_u64(preferred_base, IMAGE_BASE_ALIGN)
        || !is_aligned_u64(preferred_base, u64::from(sec_align))
    {
        return Err(PeError::BadAlignment);
    }
    if preferred_base.checked_add(u64::from(size_of_image)).is_none() {
        return Err(PeError::Overflow);
    }

    if entry_rva < size_of_headers || entry_rva >= size_of_image {
        return Err(PeError::OutOfBounds);
    }

    // Security directory (file-offset based).
    if let Some(sec_dir) = img.data_directory(DIR_SECURITY_INDEX) {
        if sec_dir.virtual_address != 0 || sec_dir.size != 0 {
            if sec_dir.virtual_address == 0 || sec_dir.size == 0 {
                return Err(PeError::OutOfBounds);
            }
            if !is_aligned_u64(u64::from(sec_dir.virtual_address), 8)
                || !is_aligned_u64(u64::from(sec_dir.size), 8)
            {
                return Err(PeError::BadAlignment);
            }
            if sec_dir.virtual_address < size_of_headers
                || !range_in_bounds_u64(
                    u64::from(sec_dir.virtual_address),
                    u64::from(sec_dir.size),
                    raw.len() as u64,
                )
            {
                return Err(PeError::OutOfBounds);
            }
        }
    }

    // Reject unsupported Windows PE directories (imports, TLS, delay-import, CLR).
    for dir_idx in [
        DataDirectory::IMPORT_INDEX,
        DataDirectory::TLS_INDEX,
        DIR_DELAY_IMPORT_INDEX,
        DIR_COM_DESCRIPTOR_INDEX,
    ] {
        if let Some(dir) = img.data_directory(dir_idx) {
            if dir.virtual_address != 0 || dir.size != 0 {
                return Err(PeError::Unsupported);
            }
        }
    }

    let mut sections = Vec::new();
    sections
        .try_reserve_exact(usize::from(num_sections))
        .map_err(|_| PeError::Capacity)?;

    let mut entry_section_index: Option<u16> = None;

    for (idx, sec) in img.sections().enumerate() {
        let va = sec.virtual_address;
        let raw_size = sec.size_of_raw_data;
        let raw_ptr = sec.pointer_to_raw_data;
        let virt_size = sec.virtual_size;
        let chars = sec.characteristics;

        if va < size_of_headers || !is_aligned_u64(u64::from(va), u64::from(sec_align)) {
            return Err(PeError::BadAlignment);
        }

        if raw_size > 0 {
            if !is_aligned_u64(u64::from(raw_ptr), u64::from(file_align)) {
                return Err(PeError::BadAlignment);
            }
            if raw_ptr < size_of_headers {
                return Err(PeError::Conflict);
            }
            if !range_in_bounds_u64(u64::from(raw_ptr), u64::from(raw_size), raw.len() as u64) {
                return Err(PeError::OutOfBounds);
            }
        }

        let span = virt_size.max(raw_size);
        if span == 0 {
            return Err(PeError::OutOfBounds);
        }
        let va_end = u64::from(va)
            .checked_add(u64::from(span))
            .ok_or(PeError::Overflow)?;
        if va_end > u64::from(size_of_image) {
            return Err(PeError::OutOfBounds);
        }

        if policy.reject_wx_sections && chars.mem_write() && chars.mem_execute() {
            return Err(PeError::Conflict);
        }

        let page_start =
            align_down_u64(u64::from(va), UEFI_PAGE_SIZE).ok_or(PeError::Overflow)?;
        let page_end = align_up_u64(va_end, UEFI_PAGE_SIZE).ok_or(PeError::Overflow)?;
        if page_end < page_start || page_start < headers_page_end {
            return Err(PeError::Conflict);
        }
        let page_start_u32 = u32::try_from(page_start).map_err(|_| PeError::Overflow)?;
        let page_len_u32 = u32::try_from(page_end - page_start).map_err(|_| PeError::Overflow)?;

        if u64::from(entry_rva) >= u64::from(va) && u64::from(entry_rva) < va_end {
            if !chars.mem_execute() {
                return Err(PeError::Conflict);
            }
            entry_section_index = Some(idx as u16);
        }

        sections.push(ValidatedSection {
            va,
            span,
            raw_off: raw_ptr,
            raw_size,
            page_start: page_start_u32,
            page_len: page_len_u32,
            characteristics: chars,
        });
    }

    if sections.len() != usize::from(num_sections) {
        return Err(PeError::Truncated);
    }

    let Some(entry_sec_idx) = entry_section_index else {
        return Err(PeError::OutOfBounds);
    };

    // Pairwise virtual overlap and 4-KiB W^X page-permission overlap checks.
    let perm_mask = SectionCharacteristics::MEM_EXECUTE | SectionCharacteristics::MEM_WRITE;
    for i in 0..sections.len() {
        for j in (i + 1)..sections.len() {
            let a = &sections[i];
            let b = &sections[j];
            if ranges_overlap_u64(
                u64::from(a.va),
                u64::from(a.span),
                u64::from(b.va),
                u64::from(b.span),
            )
            .ok_or(PeError::Overflow)?
            {
                return Err(PeError::Conflict);
            }

            if policy.reject_page_perm_overlap {
                let page_overlap = ranges_overlap_u64(
                    u64::from(a.page_start),
                    u64::from(a.page_len),
                    u64::from(b.page_start),
                    u64::from(b.page_len),
                )
                .ok_or(PeError::Overflow)?;
                if page_overlap
                    && (a.characteristics.flags() & perm_mask)
                        != (b.characteristics.flags() & perm_mask)
                {
                    return Err(PeError::Conflict);
                }
            }
        }
    }

    // Base relocation directory presence check.
    let (has_basereloc, basereloc_rva, basereloc_size) =
        match img.data_directory(DataDirectory::BASERELOC_INDEX) {
            Some(dir) if dir.virtual_address != 0 || dir.size != 0 => {
                if dir.virtual_address == 0 || dir.size == 0 {
                    return Err(PeError::OutOfBounds);
                }
                if dir.virtual_address < size_of_headers
                    || !range_in_bounds_u64(
                        u64::from(dir.virtual_address),
                        u64::from(dir.size),
                        u64::from(size_of_image),
                    )
                {
                    return Err(PeError::OutOfBounds);
                }
                (true, dir.virtual_address, dir.size)
            }
            _ => (false, 0, 0),
        };

    Ok(ValidatedPe {
        machine: nt.file_hdr.machine,
        subsystem: opt.subsystem,
        characteristics: nt.file_hdr.characteristics,
        entry_section_index: entry_sec_idx,
        section_alignment: sec_align,
        file_alignment: file_align,
        size_of_headers,
        size_of_image,
        address_of_entry_point: entry_rva,
        preferred_image_base: preferred_base,
        image_pages,
        has_basereloc,
        basereloc_rva,
        basereloc_size,
        relocs_stripped: (nt.file_hdr.characteristics & FILE_RELOCS_STRIPPED) != 0,
        sections,
    })
}

/// Strictly validates and applies `IMAGE_REL_BASED_DIR64` base relocations in
/// place over a mapped image byte slice.
///
/// Rejects truncated/misaligned relocation blocks, out-of-bounds or unaligned
/// relocation targets, and any relocation type other than `Absolute` / `Dir64`.
pub fn apply_relocs_in_place(
    mapped: &mut [u8],
    size_of_headers: u32,
    reloc_rva: u32,
    reloc_size: u32,
    delta: u64,
) -> Result<u32, EfiStatus> {
    let img_len = mapped.len() as u64;
    if mapped.is_empty() {
        return Err(EFI_INVALID_PARAMETER);
    }
    if reloc_rva == 0 || reloc_size == 0 {
        return Err(EFI_LOAD_ERROR);
    }
    if reloc_rva < size_of_headers
        || !range_in_bounds_u64(u64::from(reloc_rva), u64::from(reloc_size), img_len)
    {
        return Err(EFI_LOAD_ERROR);
    }

    let mut pos: u64 = 0;
    let reloc_size_u64 = u64::from(reloc_size);
    let mut applied: u32 = 0;

    while pos < reloc_size_u64 {
        if reloc_size_u64 - pos < RelocBlock::SIZE as u64 {
            return Err(EFI_LOAD_ERROR);
        }
        let block_off = u64::from(reloc_rva)
            .checked_add(pos)
            .ok_or(EFI_LOAD_ERROR)? as usize;

        let page_rva = u32::from_le_bytes(
            mapped[block_off..block_off + 4]
                .try_into()
                .map_err(|_| EFI_LOAD_ERROR)?,
        );
        let block_size = u32::from_le_bytes(
            mapped[block_off + 4..block_off + 8]
                .try_into()
                .map_err(|_| EFI_LOAD_ERROR)?,
        );

        if (block_size as usize) < RelocBlock::SIZE || (block_size & 1) != 0 {
            return Err(EFI_LOAD_ERROR);
        }
        let next_pos = pos
            .checked_add(u64::from(block_size))
            .ok_or(EFI_LOAD_ERROR)?;
        if next_pos > reloc_size_u64 {
            return Err(EFI_LOAD_ERROR);
        }

        let num_entries = (block_size as usize - RelocBlock::SIZE) / size_of::<RelocEntry>();
        for e in 0..num_entries {
            let item_off = block_off + RelocBlock::SIZE + e * 2;
            let raw_entry = u16::from_le_bytes([mapped[item_off], mapped[item_off + 1]]);
            let entry = RelocEntry(raw_entry);

            match entry.reloc_type() {
                Some(RelocType::Absolute) => {}
                Some(RelocType::Dir64) => {
                    let target_rva = u64::from(page_rva)
                        .checked_add(u64::from(entry.offset()))
                        .ok_or(EFI_LOAD_ERROR)?;
                    let target_end = target_rva.checked_add(8).ok_or(EFI_LOAD_ERROR)?;
                    if target_rva < u64::from(size_of_headers)
                        || target_end > img_len
                        || !is_aligned_u64(target_rva, 8)
                    {
                        return Err(EFI_LOAD_ERROR);
                    }

                    if delta != 0 {
                        let t = target_rva as usize;
                        let old_val = u64::from_le_bytes(
                            mapped[t..t + 8].try_into().map_err(|_| EFI_LOAD_ERROR)?,
                        );
                        let new_val = if (delta & (1u64 << 63)) != 0 {
                            old_val
                                .checked_sub(0u64.wrapping_sub(delta))
                                .ok_or(EFI_LOAD_ERROR)?
                        } else {
                            old_val.checked_add(delta).ok_or(EFI_LOAD_ERROR)?
                        };
                        mapped[t..t + 8].copy_from_slice(&new_val.to_le_bytes());
                    }

                    applied = applied.checked_add(1).ok_or(EFI_LOAD_ERROR)?;
                }
                _ => return Err(EFI_UNSUPPORTED),
            }
        }

        pos = next_pos;
    }

    Ok(applied)
}

/// Injectable W^X page-attribute transition core shared by live UEFI mapping
/// and host unit tests.
///
/// - Headers `[base, base + align_up(size_of_headers, 4096))`: `RO | XP`
/// - Execute-only sections: clear `XP`, then set `RO`
/// - Writable data sections: clear `RO`, then set `XP`
/// - Read-only data sections: set `RO | XP`
/// - Any W+X section is rejected with `EFI_SECURITY_VIOLATION`.
pub fn apply_wx_with<FSet, FClear>(
    base: PhysicalAddress,
    size_of_headers: u32,
    sections: &[ValidatedSection],
    mut set_attr: FSet,
    mut clear_attr: FClear,
) -> EfiStatus
where
    FSet: FnMut(PhysicalAddress, u64, u64) -> EfiStatus,
    FClear: FnMut(PhysicalAddress, u64, u64) -> EfiStatus,
{
    let Some(headers_page_len) = align_up_u64(u64::from(size_of_headers), UEFI_PAGE_SIZE) else {
        return EFI_INVALID_PARAMETER;
    };
    if headers_page_len == 0 {
        return EFI_INVALID_PARAMETER;
    }

    let st = set_attr(base, headers_page_len, EFI_MEMORY_RO | EFI_MEMORY_XP);
    if !st.is_ok() {
        return st;
    }

    for sec in sections {
        let is_exec = sec.characteristics.mem_execute();
        let is_write = sec.characteristics.mem_write();
        if is_exec && is_write {
            return EFI_SECURITY_VIOLATION;
        }
        if sec.page_len == 0 {
            continue;
        }
        let Some(sec_addr) = base.checked_add(u64::from(sec.page_start)) else {
            return EFI_INVALID_PARAMETER;
        };
        let len = u64::from(sec.page_len);

        if is_exec {
            let st = clear_attr(sec_addr, len, EFI_MEMORY_XP);
            if !st.is_ok() {
                return st;
            }
            let st = set_attr(sec_addr, len, EFI_MEMORY_RO);
            if !st.is_ok() {
                return st;
            }
        } else if is_write {
            let st = clear_attr(sec_addr, len, EFI_MEMORY_RO);
            if !st.is_ok() {
                return st;
            }
            let st = set_attr(sec_addr, len, EFI_MEMORY_XP);
            if !st.is_ok() {
                return st;
            }
        } else {
            let st = set_attr(sec_addr, len, EFI_MEMORY_RO | EFI_MEMORY_XP);
            if !st.is_ok() {
                return st;
            }
        }
    }

    EfiStatus::SUCCESS
}

/// Serializes the instruction pipeline after code writes / relocations.
#[inline]
fn serialize_instruction_stream() {
    #[cfg(target_arch = "x86_64")]
    {
        let _ = core::arch::x86_64::__cpuid(0);
    }
}

/// Clears any `RO | XP` attributes on a mapped image and releases its pages
/// back to UEFI Boot Services.
///
/// # Safety
/// - `bs` (if non-null) and `mem_attr` (if non-null) must point to live UEFI
///   tables during Boot Services.
/// - `mapped` must not be executed or referenced after release.
pub unsafe fn release_mapped_image(
    bs: *mut BootServices,
    mem_attr: *mut MemoryAttributeProtocol,
    mapped: &mut MappedImage,
) {
    if mapped.base != 0 && mapped.pages != 0 {
        if !mem_attr.is_null() {
            if let Some(span_bytes) = (mapped.pages as u64).checked_mul(UEFI_PAGE_SIZE) {
                // SAFETY: Caller guarantees `mem_attr` is live.
                if let Some(clear_fn) =
                    unsafe { ptr::addr_of!((*mem_attr).clear_memory_attributes).read() }
                {
                    // SAFETY: Clearing RO|XP across the image's own page span before FreePages.
                    let _ = unsafe {
                        clear_fn(mem_attr, mapped.base, span_bytes, EFI_MEMORY_RO | EFI_MEMORY_XP)
                    };
                }
            }
        }
        if !bs.is_null() {
            // SAFETY: Caller guarantees `bs` is live and `mapped.base` was allocated
            // with `mapped.pages` pages via `AllocatePages`.
            unsafe {
                let free_pages = ptr::addr_of!((*bs).free_pages).read();
                let _ = free_pages(mapped.base, mapped.pages);
            }
        }
    }
    *mapped = MappedImage {
        base: 0,
        pages: 0,
        size_of_image: 0,
        entry_rva: 0,
        is_driver: false,
        reloc_applied: false,
        attrs_locked: false,
    };
}

/// Allocates `EfiBootServicesCode` pages aligned to `section_alignment`
/// (over-allocating and trimming lead/tail pages when `section_alignment > 4096`).
unsafe fn allocate_aligned_code_pages(
    bs: *mut BootServices,
    pages: usize,
    overalloc_pages: usize,
    section_alignment: u32,
    preferred_base: u64,
) -> Result<PhysicalAddress, EfiStatus> {
    // SAFETY: Caller guarantees `bs` is a live `BootServices` table.
    let (allocate_pages, free_pages) = unsafe {
        (
            ptr::addr_of!((*bs).allocate_pages).read(),
            ptr::addr_of!((*bs).free_pages).read(),
        )
    };

    let mut phys: PhysicalAddress = 0;
    // SAFETY: Valid out-pointer and `AllocateAnyPages` / `EfiBootServicesCode`.
    let st = unsafe {
        allocate_pages(
            ALLOCATE_ANY_PAGES,
            MEMORY_TYPE_BOOT_SERVICES_CODE,
            pages,
            &raw mut phys,
        )
    };
    if !st.is_ok() {
        return Err(st);
    }

    let align_u64 = u64::from(section_alignment);
    if align_u64 > UEFI_PAGE_SIZE && !is_aligned_u64(phys, align_u64) && phys != preferred_base {
        // SAFETY: Freeing initial unaligned allocation before over-allocating.
        let _ = unsafe { free_pages(phys, pages) };

        let mut over_phys: PhysicalAddress = 0;
        // SAFETY: Valid out-pointer for over-allocation.
        let st = unsafe {
            allocate_pages(
                ALLOCATE_ANY_PAGES,
                MEMORY_TYPE_BOOT_SERVICES_CODE,
                overalloc_pages,
                &raw mut over_phys,
            )
        };
        if !st.is_ok() {
            return Err(st);
        }

        let Some(aligned_addr) = align_up_u64(over_phys, align_u64) else {
            // SAFETY: Rolling back over-allocation on arithmetic failure.
            let _ = unsafe { free_pages(over_phys, overalloc_pages) };
            return Err(EfiStatus::OUT_OF_RESOURCES);
        };
        let lead_bytes = aligned_addr - over_phys;
        if !is_aligned_u64(lead_bytes, UEFI_PAGE_SIZE) {
            // SAFETY: Rolling back over-allocation on alignment invariant failure.
            let _ = unsafe { free_pages(over_phys, overalloc_pages) };
            return Err(EfiStatus::OUT_OF_RESOURCES);
        }
        let lead_pages = (lead_bytes / UEFI_PAGE_SIZE) as usize;
        let Some(used_and_lead) = lead_pages.checked_add(pages) else {
            // SAFETY: Rolling back over-allocation.
            let _ = unsafe { free_pages(over_phys, overalloc_pages) };
            return Err(EfiStatus::OUT_OF_RESOURCES);
        };
        if used_and_lead > overalloc_pages {
            // SAFETY: Rolling back over-allocation.
            let _ = unsafe { free_pages(over_phys, overalloc_pages) };
            return Err(EfiStatus::OUT_OF_RESOURCES);
        }
        let tail_pages = overalloc_pages - used_and_lead;
        let Some(span_bytes) = (pages as u64).checked_mul(UEFI_PAGE_SIZE) else {
            // SAFETY: Rolling back over-allocation.
            let _ = unsafe { free_pages(over_phys, overalloc_pages) };
            return Err(EfiStatus::OUT_OF_RESOURCES);
        };
        let Some(tail_addr) = aligned_addr.checked_add(span_bytes) else {
            // SAFETY: Rolling back over-allocation.
            let _ = unsafe { free_pages(over_phys, overalloc_pages) };
            return Err(EfiStatus::OUT_OF_RESOURCES);
        };

        if lead_pages > 0 {
            // SAFETY: Trimming unused lead pages of the over-allocation.
            let _ = unsafe { free_pages(over_phys, lead_pages) };
        }
        if tail_pages > 0 {
            // SAFETY: Trimming unused tail pages of the over-allocation.
            let _ = unsafe { free_pages(tail_addr, tail_pages) };
        }
        phys = aligned_addr;
    }

    Ok(phys)
}

/// Maps a validated PE32+ image into `EfiBootServicesCode` pages, applies
/// `DIR64` relocations, serializes instruction fetch, and enforces W^X page
/// attributes via `EFI_MEMORY_ATTRIBUTE_PROTOCOL` (when available).
///
/// # Safety
/// - `bs` must point to a valid, live UEFI `BootServices` table during Boot
///   Services on the single-core BSP.
/// - `mem_attr` must be null or point to a valid, live
///   `EFI_MEMORY_ATTRIBUTE_PROTOCOL` instance.
/// - Physical pages returned by `AllocatePages` must be identity-mapped writable
///   RAM in the active Boot Services address space.
pub unsafe fn map_pe32plus(
    bs: *mut BootServices,
    mem_attr: *mut MemoryAttributeProtocol,
    raw: &[u8],
    info: &ValidatedPe,
) -> Result<MappedImage, EfiStatus> {
    if bs.is_null()
        || info.sections.is_empty()
        || info.size_of_headers == 0
        || info.size_of_headers >= info.size_of_image
        || (info.size_of_headers as usize) > raw.len()
    {
        return Err(EFI_INVALID_PARAMETER);
    }

    let (pages, overalloc_pages) =
        calc_alloc_pages(u64::from(info.size_of_image), info.section_alignment)
            .ok_or(EFI_INVALID_PARAMETER)?;
    if pages != info.image_pages {
        return Err(EFI_INVALID_PARAMETER);
    }
    let alloc_bytes = pages
        .checked_mul(UEFI_PAGE_SIZE as usize)
        .ok_or(EFI_INVALID_PARAMETER)?;

    // SAFETY: Caller guarantees `bs` is a live Boot Services table.
    let phys = unsafe {
        allocate_aligned_code_pages(
            bs,
            pages,
            overalloc_pages,
            info.section_alignment,
            info.preferred_image_base,
        )?
    };

    let mut mapped = MappedImage {
        base: phys,
        pages,
        size_of_image: u64::from(info.size_of_image),
        entry_rva: info.address_of_entry_point,
        is_driver: info.subsystem == SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER,
        reloc_applied: false,
        attrs_locked: false,
    };

    let base_ptr = phys as usize as *mut u8;
    // SAFETY: `AllocatePages` returned `alloc_bytes` contiguous identity-mapped
    // bytes exclusively owned by this mapper.
    unsafe {
        ptr::write_bytes(base_ptr, 0u8, alloc_bytes);
        ptr::copy_nonoverlapping(raw.as_ptr(), base_ptr, info.size_of_headers as usize);
    }

    for sec in &info.sections {
        if sec.raw_size > 0 {
            let copy_len = sec.raw_size.min(sec.span) as usize;
            let raw_off = sec.raw_off as usize;
            let va = sec.va as usize;
            if raw_off.checked_add(copy_len).is_none_or(|e| e > raw.len())
                || va
                    .checked_add(copy_len)
                    .is_none_or(|e| e > info.size_of_image as usize)
            {
                // SAFETY: Releasing owned allocation on error.
                unsafe { release_mapped_image(bs, ptr::null_mut(), &mut mapped) };
                return Err(EFI_LOAD_ERROR);
            }
            // SAFETY: Disjoint validated source/destination ranges inside `raw`
            // and the newly allocated image buffer.
            unsafe {
                ptr::copy_nonoverlapping(raw.as_ptr().add(raw_off), base_ptr.add(va), copy_len);
            }
        }
    }

    let delta = phys.wrapping_sub(info.preferred_image_base);
    if delta != 0 && (info.relocs_stripped || !info.has_basereloc) {
        // SAFETY: Releasing owned allocation on missing relocation info.
        unsafe { release_mapped_image(bs, ptr::null_mut(), &mut mapped) };
        return Err(EFI_LOAD_ERROR);
    }

    if info.has_basereloc {
        // SAFETY: `[base_ptr, base_ptr + size_of_image)` is exclusively owned
        // and fully initialized; borrow ends before W^X protection or execution.
        let img_slice = unsafe { slice::from_raw_parts_mut(base_ptr, info.size_of_image as usize) };
        if let Err(st) = apply_relocs_in_place(
            img_slice,
            info.size_of_headers,
            info.basereloc_rva,
            info.basereloc_size,
            delta,
        ) {
            // SAFETY: Releasing owned allocation on relocation error.
            unsafe { release_mapped_image(bs, ptr::null_mut(), &mut mapped) };
            return Err(st);
        }
        mapped.reloc_applied = delta != 0;
    }

    serialize_instruction_stream();

    if !mem_attr.is_null() {
        // SAFETY: Caller guarantees non-null `mem_attr` points to a live
        // `EFI_MEMORY_ATTRIBUTE_PROTOCOL`.
        let (set_fn, clear_fn) = unsafe {
            (
                ptr::addr_of!((*mem_attr).set_memory_attributes).read(),
                ptr::addr_of!((*mem_attr).clear_memory_attributes).read(),
            )
        };
        let (Some(set_fn), Some(clear_fn)) = (set_fn, clear_fn) else {
            // SAFETY: Releasing owned allocation on incomplete protocol vtable.
            unsafe { release_mapped_image(bs, ptr::null_mut(), &mut mapped) };
            return Err(EFI_UNSUPPORTED);
        };

        let wx_st = apply_wx_with(
            phys,
            info.size_of_headers,
            &info.sections,
            |addr, len, attr| {
                // SAFETY: Setting page attributes on our own mapped image span.
                unsafe { set_fn(mem_attr, addr, len, attr) }
            },
            |addr, len, attr| {
                // SAFETY: Clearing page attributes on our own mapped image span.
                unsafe { clear_fn(mem_attr, addr, len, attr) }
            },
        );
        if !wx_st.is_ok() {
            // SAFETY: Clearing partial W^X attributes and freeing pages.
            unsafe { release_mapped_image(bs, mem_attr, &mut mapped) };
            return Err(wx_st);
        }
        mapped.attrs_locked = true;
    }

    Ok(mapped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Builds a minimal valid PE32+ EFI boot-service driver with `.text` (RX),
    /// `.data` (RW), `.rdata` (RO), and `.reloc` (DIR64 entry at `.data+0x00`).
    fn build_minimal_efi_pe(subsystem: u16, preferred_base: u64) -> Vec<u8> {
        let mut buf = vec![0u8; 0x2400];
        // DOS header
        buf[0..2].copy_from_slice(&0x5A4Du16.to_le_bytes());
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

        // NT signature + COFF header at 0x80
        let nt = 0x80usize;
        buf[nt..nt + 4].copy_from_slice(&NtHeaders::NT_SIGNATURE.to_le_bytes());
        buf[nt + 4..nt + 6].copy_from_slice(&FileHeader::MACHINE_X64.to_le_bytes());
        buf[nt + 6..nt + 8].copy_from_slice(&4u16.to_le_bytes()); // 4 sections
        buf[nt + 20..nt + 22].copy_from_slice(&(size_of::<OptionalHeader64>() as u16).to_le_bytes());
        buf[nt + 22..nt + 24].copy_from_slice(&0x0022u16.to_le_bytes());

        // OptionalHeader64 at 0x98
        let opt = nt + 24;
        buf[opt..opt + 2].copy_from_slice(&OptionalHeader64::HDR64_MAGIC.to_le_bytes());
        buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // EntryPoint
        buf[opt + 24..opt + 32].copy_from_slice(&preferred_base.to_le_bytes());
        buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        buf[opt + 36..opt + 40].copy_from_slice(&0x0200u32.to_le_bytes()); // FileAlignment
        buf[opt + 56..opt + 60].copy_from_slice(&0x5000u32.to_le_bytes()); // SizeOfImage
        buf[opt + 60..opt + 64].copy_from_slice(&0x0400u32.to_le_bytes()); // SizeOfHeaders
        buf[opt + 68..opt + 70].copy_from_slice(&subsystem.to_le_bytes());
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

        // DataDirectory[5] = BaseReloc at RVA 0x4000, size 12
        let reloc_dir = opt + 112 + 5 * 8;
        buf[reloc_dir..reloc_dir + 4].copy_from_slice(&0x4000u32.to_le_bytes());
        buf[reloc_dir + 4..reloc_dir + 8].copy_from_slice(&12u32.to_le_bytes());

        // Section headers at opt + 0xF0 = 0x188
        let sh = opt + size_of::<OptionalHeader64>();
        let write_sh = |b: &mut [u8], idx: usize, name: &[u8; 8], vsize: u32, va: u32, rsize: u32, rptr: u32, chars: u32| {
            let o = sh + idx * 40;
            b[o..o + 8].copy_from_slice(name);
            b[o + 8..o + 12].copy_from_slice(&vsize.to_le_bytes());
            b[o + 12..o + 16].copy_from_slice(&va.to_le_bytes());
            b[o + 16..o + 20].copy_from_slice(&rsize.to_le_bytes());
            b[o + 20..o + 24].copy_from_slice(&rptr.to_le_bytes());
            b[o + 36..o + 40].copy_from_slice(&chars.to_le_bytes());
        };
        write_sh(
            &mut buf,
            0,
            b".text\0\0\0",
            0x200,
            0x1000,
            0x200,
            0x0400,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ,
        );
        write_sh(
            &mut buf,
            1,
            b".rdata\0\0",
            0x200,
            0x2000,
            0x200,
            0x0600,
            SectionCharacteristics::CNT_INIT_DATA | SectionCharacteristics::MEM_READ,
        );
        write_sh(
            &mut buf,
            2,
            b".data\0\0\0",
            0x200,
            0x3000,
            0x200,
            0x0800,
            SectionCharacteristics::CNT_INIT_DATA
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_WRITE,
        );
        write_sh(
            &mut buf,
            3,
            b".reloc\0\0",
            12,
            0x4000,
            0x200,
            0x0A00,
            SectionCharacteristics::CNT_INIT_DATA
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_DISCARDABLE,
        );

        // .data+0 holds pointer to preferred_base + 0x1000
        let ptr_val = preferred_base + 0x1000;
        buf[0x0800..0x0808].copy_from_slice(&ptr_val.to_le_bytes());

        // .reloc block: page RVA 0x3000, block size 12, entries [DIR64@0x000, ABS@0x000]
        buf[0x0A00..0x0A04].copy_from_slice(&0x3000u32.to_le_bytes());
        buf[0x0A04..0x0A08].copy_from_slice(&12u32.to_le_bytes());
        buf[0x0A08..0x0A0A]
            .copy_from_slice(&RelocEntry::new(RelocType::Dir64, 0).raw().to_le_bytes());
        buf[0x0A0A..0x0A0C]
            .copy_from_slice(&RelocEntry::new(RelocType::Absolute, 0).raw().to_le_bytes());

        buf
    }

    #[test]
    fn validates_minimal_efi_driver_and_rejects_imports_wx_and_bad_subsystems() {
        let pe = build_minimal_efi_pe(SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER, 0x0000_0001_4000_0000);
        let info = validate_pe32plus(&pe, &PePolicy::default()).expect("valid PE32+ must pass");
        assert_eq!(info.subsystem, SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER);
        assert_eq!(info.image_pages, 5);
        assert!(info.has_basereloc);
        assert_eq!(info.basereloc_rva, 0x4000);
        assert_eq!(info.basereloc_size, 12);
        assert_eq!(info.sections.len(), 4);

        // EFI Application (10) also allowed by default.
        let app = build_minimal_efi_pe(SUBSYSTEM_EFI_APPLICATION, 0x0000_0001_4000_0000);
        assert!(validate_pe32plus(&app, &PePolicy::default()).is_ok());

        // Windows CUI (3) rejected.
        let cui = build_minimal_efi_pe(3, 0x0000_0001_4000_0000);
        assert_eq!(
            validate_pe32plus(&cui, &PePolicy::default()),
            Err(PeError::Unsupported)
        );

        // Non-zero import directory rejected.
        let mut with_imp = pe.clone();
        let imp_dir = 0x80 + 24 + 112 + 1 * 8;
        with_imp[imp_dir..imp_dir + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        with_imp[imp_dir + 4..imp_dir + 8].copy_from_slice(&0x28u32.to_le_bytes());
        assert_eq!(
            validate_pe32plus(&with_imp, &PePolicy::default()),
            Err(PeError::Unsupported)
        );

        // W+X `.text` section rejected.
        let mut wx = pe.clone();
        let sh0_chars = 0x80 + 24 + size_of::<OptionalHeader64>() + 36;
        let wx_flags = SectionCharacteristics::CNT_CODE
            | SectionCharacteristics::MEM_EXECUTE
            | SectionCharacteristics::MEM_WRITE
            | SectionCharacteristics::MEM_READ;
        wx[sh0_chars..sh0_chars + 4].copy_from_slice(&wx_flags.to_le_bytes());
        assert_eq!(
            validate_pe32plus(&wx, &PePolicy::default()),
            Err(PeError::Conflict)
        );
    }

    #[test]
    fn dir64_relocations_apply_positive_and_negative_deltas_and_reject_bad_entries() {
        let preferred: u64 = 0x0000_0001_4000_0000;
        let raw = build_minimal_efi_pe(SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER, preferred);
        let info = validate_pe32plus(&raw, &PePolicy::default()).unwrap();

        let mut mapped = vec![0u8; info.size_of_image as usize];
        mapped[..info.size_of_headers as usize]
            .copy_from_slice(&raw[..info.size_of_headers as usize]);
        for s in &info.sections {
            let n = s.raw_size.min(s.span) as usize;
            mapped[s.va as usize..s.va as usize + n]
                .copy_from_slice(&raw[s.raw_off as usize..s.raw_off as usize + n]);
        }

        // Negative delta (loading below 0x1_4000_0000, as OVMF does around 0x7E00_0000).
        let load_addr: u64 = 0x0000_0000_7E05_0000;
        let delta = load_addr.wrapping_sub(preferred);
        let applied = apply_relocs_in_place(
            &mut mapped,
            info.size_of_headers,
            info.basereloc_rva,
            info.basereloc_size,
            delta,
        )
        .expect("negative-delta DIR64 reloc must succeed");
        assert_eq!(applied, 1);
        let patched = u64::from_le_bytes(mapped[0x3000..0x3008].try_into().unwrap());
        assert_eq!(patched, load_addr + 0x1000);

        // Positive delta back up to 0x2_0000_0000.
        let high_addr: u64 = 0x0000_0002_0000_0000;
        let delta_up = high_addr.wrapping_sub(load_addr);
        let applied2 = apply_relocs_in_place(
            &mut mapped,
            info.size_of_headers,
            info.basereloc_rva,
            info.basereloc_size,
            delta_up,
        )
        .expect("positive-delta DIR64 reloc must succeed");
        assert_eq!(applied2, 1);
        let patched2 = u64::from_le_bytes(mapped[0x3000..0x3008].try_into().unwrap());
        assert_eq!(patched2, high_addr + 0x1000);

        // Unsupported HIGHLOW relocation type rejected.
        mapped[0x4008..0x400A]
            .copy_from_slice(&RelocEntry::new(RelocType::HighLow, 0).raw().to_le_bytes());
        assert_eq!(
            apply_relocs_in_place(
                &mut mapped,
                info.size_of_headers,
                info.basereloc_rva,
                info.basereloc_size,
                0,
            ),
            Err(EFI_UNSUPPORTED)
        );
    }

    #[test]
    fn wx_attributes_emit_exact_set_and_clear_sequence() {
        let pe = build_minimal_efi_pe(SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER, 0x0000_0001_4000_0000);
        let info = validate_pe32plus(&pe, &PePolicy::default()).unwrap();
        let base: PhysicalAddress = 0x7E00_0000;

        #[derive(Debug, PartialEq, Eq)]
        enum Op {
            Set(u64, u64, u64),
            Clear(u64, u64, u64),
        }
        let ops = core::cell::RefCell::new(Vec::new());
        let st = apply_wx_with(
            base,
            info.size_of_headers,
            &info.sections,
            |addr, len, attr| {
                ops.borrow_mut().push(Op::Set(addr, len, attr));
                EfiStatus::SUCCESS
            },
            |addr, len, attr| {
                ops.borrow_mut().push(Op::Clear(addr, len, attr));
                EfiStatus::SUCCESS
            },
        );
        assert_eq!(st, EfiStatus::SUCCESS);
        assert_eq!(
            *ops.borrow(),
            vec![
                // Headers: RO | XP
                Op::Set(base, 0x1000, EFI_MEMORY_RO | EFI_MEMORY_XP),
                // .text (RX): clear XP, set RO
                Op::Clear(base + 0x1000, 0x1000, EFI_MEMORY_XP),
                Op::Set(base + 0x1000, 0x1000, EFI_MEMORY_RO),
                // .rdata (RO): set RO | XP
                Op::Set(base + 0x2000, 0x1000, EFI_MEMORY_RO | EFI_MEMORY_XP),
                // .data (RW): clear RO, set XP
                Op::Clear(base + 0x3000, 0x1000, EFI_MEMORY_RO),
                Op::Set(base + 0x3000, 0x1000, EFI_MEMORY_XP),
                // .reloc (RO): set RO | XP
                Op::Set(base + 0x4000, 0x1000, EFI_MEMORY_RO | EFI_MEMORY_XP),
            ]
        );
    }

    #[test]
    fn calc_alloc_pages_handles_4k_and_64k_section_alignment() {
        assert_eq!(calc_alloc_pages(0x5000, 0x1000), Some((5, 5)));
        assert_eq!(calc_alloc_pages(0x20000, 0x10000), Some((32, 47)));
        assert_eq!(calc_alloc_pages(0, 0x1000), None);
        assert_eq!(calc_alloc_pages(0x1500, 0x1000), None);
        assert_eq!(calc_alloc_pages(0x2000, 0x800), None);
    }
}
