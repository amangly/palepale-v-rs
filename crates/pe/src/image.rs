use core::mem::size_of;

use crate::export::{
    ExportBytesInfo, ExportBytesIter, ExportInfo, ExportIter, ExportOrdinalInfo,
    find_export_by_ordinal,
};
use crate::headers::{
    DataDirectory, DosHeader, FileHeader, NtHeaders, OptionalHeader64, read_pod, read_u32_le,
    write_pod,
};
use crate::import::{ImportDescriptor, ImportDescriptorIter, ImportThunkIter};
use crate::reloc::{RelocIter, RelocStrictIter};
use crate::section::{SectionHeader, SectionIter, SectionMutIter};
use crate::sig::scan_range;
use crate::tls::{TlsDirectory64, read_tls_directory64};

/// Section-filtering options for PE image signature scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOptions {
    /// When `true`, skip sections that do not have `MEM_NOT_PAGED` set.
    pub skip_pageable: bool,
    /// When `true`, skip sections that do not have `CNT_CODE` set.
    pub skip_data: bool,
}

impl Default for ScanOptions {
    #[inline]
    fn default() -> Self {
        Self {
            skip_pageable: false,
            skip_data: true,
        }
    }
}

/// Reads and validates a PE32+ [`NtHeaders`] at `lfanew` using bounded reads.
///
/// Supports compact PE32+ optional headers (`size_of_optional_header >= 0x70`): reads only the fixed
/// `0x70`-byte optional-header prefix plus the declared data directory slots (`number_of_rva_and_sizes`),
/// zero-filling any absent or undeclared directory slots instead of reading past the optional header.
fn read_nt_headers(bytes: &[u8], lfanew: usize) -> Option<NtHeaders> {
    let prefix_end = lfanew.checked_add(NtHeaders::FIXED_SIZE)?;
    let prefix = bytes.get(lfanew..prefix_end)?;

    let mut raw = [0u8; size_of::<NtHeaders>()];
    raw[..NtHeaders::FIXED_SIZE].copy_from_slice(prefix);

    let file_hdr = read_pod::<FileHeader>(&raw, NtHeaders::FILE_HEADER_OFFSET)?;
    let opt_size = usize::from(file_hdr.size_of_optional_header);
    if opt_size < OptionalHeader64::FIXED_SIZE {
        return None;
    }

    let opt_end = lfanew
        .checked_add(NtHeaders::OPTIONAL_HEADER_OFFSET)?
        .checked_add(opt_size)?;
    if opt_end > bytes.len() {
        return None;
    }

    let num_dirs = read_u32_le(
        &raw,
        NtHeaders::OPTIONAL_HEADER_OFFSET + OptionalHeader64::NUMBER_OF_RVA_AND_SIZES_OFFSET,
    )?;
    let num_dirs_usize = usize::try_from(num_dirs).ok()?;
    let advertised_dir_bytes = num_dirs_usize.checked_mul(size_of::<DataDirectory>())?;
    if advertised_dir_bytes > opt_size - OptionalHeader64::FIXED_SIZE {
        return None;
    }

    let copy_dir_bytes = num_dirs_usize
        .min(DataDirectory::COUNT)
        .checked_mul(size_of::<DataDirectory>())?;
    if copy_dir_bytes > 0 {
        let dirs_src_end = prefix_end.checked_add(copy_dir_bytes)?;
        let dirs_src = bytes.get(prefix_end..dirs_src_end)?;
        raw[NtHeaders::FIXED_SIZE..NtHeaders::FIXED_SIZE + copy_dir_bytes]
            .copy_from_slice(dirs_src);
    }

    read_pod::<NtHeaders>(&raw, 0)
}

/// Validates DOS and NT headers inside `bytes`, returning the validated `lfanew` offset.
fn validate_headers(bytes: &[u8]) -> Option<usize> {
    let dos = read_pod::<DosHeader>(bytes, 0)?;
    if !dos.ok() || dos.lfanew < 0 {
        return None;
    }

    let lfanew = usize::try_from(dos.lfanew).ok()?;
    if lfanew < size_of::<DosHeader>() {
        return None;
    }

    let nt = read_nt_headers(bytes, lfanew)?;
    if !nt.ok() {
        return None;
    }

    Some(lfanew)
}

/// Computes the bounds-checked byte range `(start, end)` of the section header table.
fn section_table_range(bytes: &[u8], lfanew: usize, nt: &NtHeaders) -> (usize, usize) {
    let opt_size = usize::from(nt.file_hdr.size_of_optional_header);
    if opt_size < OptionalHeader64::FIXED_SIZE {
        return (0, 0);
    }

    let Some(start) = lfanew
        .checked_add(NtHeaders::OPTIONAL_HEADER_OFFSET)
        .and_then(|off| off.checked_add(opt_size))
    else {
        return (0, 0);
    };

    if start >= bytes.len() {
        return (0, 0);
    }

    let available = (bytes.len() - start) / SectionHeader::SIZE;
    let count = usize::from(nt.file_hdr.number_of_sections).min(available);
    let end = start + count * SectionHeader::SIZE;
    (start, end)
}

/// Unaligned-safe, bounds-checked read-only view of a mapped PE32+ image.
#[derive(Debug, Clone, Copy)]
pub struct ImageRef<'a> {
    bytes: &'a [u8],
    lfanew: usize,
}

impl<'a> ImageRef<'a> {
    /// Validates the DOS and PE32+ NT headers in `bytes` and returns a read-only image view.
    ///
    /// Safe on arbitrary 1-byte-aligned slices and arbitrary `lfanew` alignments.
    pub fn from_bytes(bytes: &'a [u8]) -> Option<Self> {
        let lfanew = validate_headers(bytes)?;
        Some(Self { bytes, lfanew })
    }

    /// Returns the underlying image byte slice.
    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Returns the validated `lfanew` byte offset of the NT headers.
    #[inline]
    pub const fn lfanew(&self) -> usize {
        self.lfanew
    }

    /// Reads the [`DosHeader`] by value using an unaligned read.
    #[inline]
    pub fn dos_header(&self) -> DosHeader {
        read_pod::<DosHeader>(self.bytes, 0)
            .expect("ImageRef validated DosHeader bounds at construction")
    }

    /// Reads the [`NtHeaders`] by value using bounded unaligned reads.
    ///
    /// For compact optional headers (`size_of_optional_header < 0xF0`) or fewer than 16 declared
    /// data directories, absent directory slots are returned zero-filled.
    #[inline]
    pub fn nt_headers(&self) -> NtHeaders {
        read_nt_headers(self.bytes, self.lfanew)
            .expect("ImageRef validated NtHeaders bounds at construction")
    }

    /// Returns the declared [`DataDirectory`] at `index`, enforcing both
    /// `index < number_of_rva_and_sizes` and the declared `size_of_optional_header` span.
    pub fn data_directory(&self, index: usize) -> Option<DataDirectory> {
        let nt = self.nt_headers();
        let num_dirs = usize::try_from(nt.optional_hdr.number_of_rva_and_sizes).ok()?;
        if index >= num_dirs {
            return None;
        }

        let opt_size = usize::from(nt.file_hdr.size_of_optional_header);
        let dir_rel = OptionalHeader64::FIXED_SIZE
            .checked_add(index.checked_mul(size_of::<DataDirectory>())?)?;
        let dir_rel_end = dir_rel.checked_add(size_of::<DataDirectory>())?;
        if dir_rel_end > opt_size {
            return None;
        }

        let dir_off = self
            .lfanew
            .checked_add(NtHeaders::OPTIONAL_HEADER_OFFSET)?
            .checked_add(dir_rel)?;
        read_pod::<DataDirectory>(self.bytes, dir_off)
    }

    /// Returns `OptionalHeader64::size_of_image`.
    #[inline]
    pub fn size_of_image(&self) -> u32 {
        self.nt_headers().optional_hdr.size_of_image
    }

    /// Returns `OptionalHeader64::image_base`.
    #[inline]
    pub fn image_base(&self) -> u64 {
        self.nt_headers().optional_hdr.image_base
    }

    /// Returns `OptionalHeader64::address_of_entry_point`.
    #[inline]
    pub fn entry_point_rva(&self) -> u32 {
        self.nt_headers().optional_hdr.address_of_entry_point
    }

    /// Returns `true` if `FileHeader::machine == FileHeader::MACHINE_X64`.
    #[inline]
    pub fn is_x64(&self) -> bool {
        self.nt_headers().file_hdr.machine == FileHeader::MACHINE_X64
    }

    /// Returns `true` if `FileHeader::machine == FileHeader::MACHINE_ARM64`.
    #[inline]
    pub fn is_arm64(&self) -> bool {
        self.nt_headers().file_hdr.machine == FileHeader::MACHINE_ARM64
    }

    /// Returns an iterator yielding [`SectionHeader`] values by copy.
    pub fn sections(&self) -> SectionIter<'a> {
        let nt = self.nt_headers();
        let (start, end) = section_table_range(self.bytes, self.lfanew, &nt);
        SectionIter::new(&self.bytes[start..end])
    }

    /// Returns an iterator yielding named [`ExportInfo`] entries.
    pub fn exports(&self) -> ExportIter<'a> {
        let Some(dir) = self.data_directory(DataDirectory::EXPORT_INDEX) else {
            return ExportIter::empty(self.bytes);
        };
        ExportIter::new(self.bytes, dir)
    }

    /// Searches named exports for an exact match on `name`.
    pub fn find_export(&self, name: &str) -> Option<ExportInfo<'a>> {
        self.exports().find(|exp| exp.name == name)
    }

    /// Searches named exports for an exact match on `name` and returns its RVA.
    #[inline]
    pub fn find_export_rva(&self, name: &str) -> Option<u32> {
        self.find_export(name).map(|exp| exp.rva)
    }

    /// Returns an iterator yielding named [`ExportBytesInfo`] entries with exact raw name bytes.
    pub fn exports_bytes(&self) -> ExportBytesIter<'a> {
        let Some(dir) = self.data_directory(DataDirectory::EXPORT_INDEX) else {
            return ExportBytesIter::empty(self.bytes);
        };
        ExportBytesIter::new(self.bytes, dir)
    }

    /// Searches named exports for an exact byte match on `name`.
    pub fn find_export_bytes(&self, name: &[u8]) -> Option<ExportBytesInfo<'a>> {
        self.exports_bytes().find(|exp| exp.name == name)
    }

    /// Searches named exports for an exact byte match on `name` and returns its RVA.
    #[inline]
    pub fn find_export_bytes_rva(&self, name: &[u8]) -> Option<u32> {
        self.find_export_bytes(name).map(|exp| exp.rva)
    }

    /// Looks up an export directly by 16-bit `ordinal` in `AddressOfFunctions[ordinal - base]`.
    ///
    /// Supports ordinal-only export tables and reports whether the target RVA falls inside the
    /// export directory (forwarded export).
    pub fn find_export_by_ordinal(&self, ordinal: u16) -> Option<ExportOrdinalInfo> {
        let dir = self.data_directory(DataDirectory::EXPORT_INDEX)?;
        find_export_by_ordinal(self.bytes, dir, ordinal)
    }

    /// Returns a bounds-checked iterator over PE import descriptors and their ASCII DLL names.
    pub fn imports(&self) -> ImportDescriptorIter<'a> {
        let Some(dir) = self.data_directory(DataDirectory::IMPORT_INDEX) else {
            return ImportDescriptorIter::empty();
        };
        ImportDescriptorIter::new(self.bytes, dir)
    }

    /// Returns a bounds-checked iterator over the PE32+ import thunks for `descriptor`.
    ///
    /// Uses `descriptor.original_first_thunk` when non-zero, falling back to
    /// `descriptor.first_thunk` when `original_first_thunk == 0`.
    pub fn import_thunks(&self, descriptor: &ImportDescriptor) -> ImportThunkIter<'a> {
        ImportThunkIter::new(self.bytes, *descriptor)
    }

    /// Reads the PE32+ [`TlsDirectory64`] if the TLS data directory is present and in bounds.
    pub fn tls_directory(&self) -> Option<TlsDirectory64> {
        let dir = self.data_directory(DataDirectory::TLS_INDEX)?;
        read_tls_directory64(self.bytes, dir)
    }

    /// Returns an iterator yielding non-`Absolute` base relocations (or entry errors).
    pub fn relocs(&self) -> RelocIter<'a> {
        let Some(dir) = self.data_directory(DataDirectory::BASERELOC_INDEX) else {
            return RelocIter::empty();
        };
        RelocIter::new(self.bytes, dir)
    }

    /// Returns a strict iterator yielding non-`Absolute` base relocations that rejects malformed
    /// directory/block headers (`block_size < 8`, odd `block_size`, block overrun, or trailing
    /// truncated bytes), unknown relocation types, and RVA overflows explicitly.
    pub fn relocs_strict(&self) -> RelocStrictIter<'a> {
        let Some(dir) = self.data_directory(DataDirectory::BASERELOC_INDEX) else {
            return RelocStrictIter::empty();
        };
        RelocStrictIter::new(self.bytes, dir)
    }

    /// Scans image sections for `pattern` using default options (`skip_data = true`,
    /// `skip_pageable = false`), returning the matched image-relative offset (RVA).
    #[inline]
    pub fn sig_scan(&self, pattern: &[Option<u8>]) -> Option<usize> {
        self.sig_scan_with(pattern, ScanOptions::default())
    }

    /// Scans image sections for `pattern` with custom [`ScanOptions`], returning the matched
    /// image-relative offset (RVA).
    pub fn sig_scan_with(&self, pattern: &[Option<u8>], opts: ScanOptions) -> Option<usize> {
        if pattern.is_empty() {
            return None;
        }

        for sec in self.sections() {
            if opts.skip_data && !sec.characteristics.cnt_code() {
                continue;
            }
            if opts.skip_pageable && !sec.characteristics.mem_not_paged() {
                continue;
            }

            let start = sec.virtual_address as usize;
            if start >= self.bytes.len() {
                continue;
            }
            let end = start
                .saturating_add(sec.virtual_size as usize)
                .min(self.bytes.len());

            if let Some(rel) = scan_range(&self.bytes[start..end], pattern) {
                return Some(start + rel);
            }
        }

        None
    }
}

/// Unaligned-safe, bounds-checked mutable view of a mapped PE32+ image.
#[derive(Debug)]
pub struct ImageMut<'a> {
    bytes: &'a mut [u8],
    lfanew: usize,
}

impl<'a> ImageMut<'a> {
    /// Validates the DOS and PE32+ NT headers in `bytes` and returns a mutable image view.
    ///
    /// Safe on arbitrary 1-byte-aligned slices and arbitrary `lfanew` alignments.
    pub fn from_bytes(bytes: &'a mut [u8]) -> Option<Self> {
        let lfanew = validate_headers(bytes)?;
        Some(Self { bytes, lfanew })
    }

    /// Borrows this mutable view as an immutable [`ImageRef`].
    #[inline]
    pub fn as_ref(&self) -> ImageRef<'_> {
        ImageRef {
            bytes: self.bytes,
            lfanew: self.lfanew,
        }
    }

    /// Returns the underlying image bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes
    }

    /// Consumes `self` and returns the underlying mutable byte slice.
    #[inline]
    pub fn into_bytes_mut(self) -> &'a mut [u8] {
        self.bytes
    }

    /// Returns the validated `lfanew` byte offset of the NT headers.
    #[inline]
    pub const fn lfanew(&self) -> usize {
        self.lfanew
    }

    #[inline]
    pub fn dos_header(&self) -> DosHeader {
        self.as_ref().dos_header()
    }

    #[inline]
    pub fn nt_headers(&self) -> NtHeaders {
        self.as_ref().nt_headers()
    }

    #[inline]
    pub fn data_directory(&self, index: usize) -> Option<DataDirectory> {
        self.as_ref().data_directory(index)
    }

    /// Validates and overwrites the `NtHeaders` at `lfanew` using a bounded unaligned write.
    ///
    /// Validation is transactional: if `nt` is invalid (bad signature or PE32+ magic,
    /// `size_of_optional_header < 0x70`, `size_of_optional_header` exceeding the image's current
    /// declared optional-header size or buffer bounds, or `number_of_rva_and_sizes` exceeding the
    /// declared optional-header span), no bytes are modified and `false` is returned.
    ///
    /// Never modifies `DosHeader` or the cached `lfanew`, and never writes past the declared
    /// optional header over adjacent compact-header sections.
    #[must_use]
    pub fn write_nt_headers(&mut self, nt: NtHeaders) -> bool {
        if !nt.ok() {
            return false;
        }

        let current_nt = self.nt_headers();
        let current_opt_size = usize::from(current_nt.file_hdr.size_of_optional_header);
        let new_opt_size = usize::from(nt.file_hdr.size_of_optional_header);

        if new_opt_size < OptionalHeader64::FIXED_SIZE || new_opt_size > current_opt_size {
            return false;
        }

        let Ok(num_dirs) = usize::try_from(nt.optional_hdr.number_of_rva_and_sizes) else {
            return false;
        };
        let Some(advertised_dir_bytes) = num_dirs.checked_mul(size_of::<DataDirectory>()) else {
            return false;
        };
        if advertised_dir_bytes > new_opt_size - OptionalHeader64::FIXED_SIZE {
            return false;
        }

        let Some(opt_off) = self.lfanew.checked_add(NtHeaders::OPTIONAL_HEADER_OFFSET) else {
            return false;
        };
        let Some(new_opt_end) = opt_off.checked_add(new_opt_size) else {
            return false;
        };
        if new_opt_end > self.bytes.len() {
            return false;
        }

        let write_len =
            (NtHeaders::OPTIONAL_HEADER_OFFSET + new_opt_size).min(size_of::<NtHeaders>());
        let Some(write_end) = self.lfanew.checked_add(write_len) else {
            return false;
        };
        let Some(dst) = self.bytes.get_mut(self.lfanew..write_end) else {
            return false;
        };

        let mut raw = [0u8; size_of::<NtHeaders>()];
        let ok = write_pod(&mut raw, 0, nt);
        debug_assert!(ok);

        let declared_dir_end =
            NtHeaders::FIXED_SIZE + num_dirs.min(DataDirectory::COUNT) * size_of::<DataDirectory>();
        if declared_dir_end < write_len {
            raw[declared_dir_end..write_len].fill(0);
        }

        dst.copy_from_slice(&raw[..write_len]);
        true
    }

    #[inline]
    pub fn size_of_image(&self) -> u32 {
        self.as_ref().size_of_image()
    }

    #[inline]
    pub fn image_base(&self) -> u64 {
        self.as_ref().image_base()
    }

    #[inline]
    pub fn entry_point_rva(&self) -> u32 {
        self.as_ref().entry_point_rva()
    }

    #[inline]
    pub fn is_x64(&self) -> bool {
        self.as_ref().is_x64()
    }

    #[inline]
    pub fn is_arm64(&self) -> bool {
        self.as_ref().is_arm64()
    }

    #[inline]
    pub fn sections(&self) -> SectionIter<'_> {
        self.as_ref().sections()
    }

    /// Returns a mutable iterator yielding unaligned-safe [`crate::section::SectionMut`] views.
    pub fn sections_mut(&mut self) -> SectionMutIter<'_> {
        let nt = self.nt_headers();
        let (start, end) = section_table_range(self.bytes, self.lfanew, &nt);
        SectionMutIter::new(&mut self.bytes[start..end])
    }

    #[inline]
    pub fn exports(&self) -> ExportIter<'_> {
        self.as_ref().exports()
    }

    #[inline]
    pub fn find_export(&self, name: &str) -> Option<ExportInfo<'_>> {
        self.as_ref().find_export(name)
    }

    #[inline]
    pub fn find_export_rva(&self, name: &str) -> Option<u32> {
        self.as_ref().find_export_rva(name)
    }

    #[inline]
    pub fn exports_bytes(&self) -> ExportBytesIter<'_> {
        self.as_ref().exports_bytes()
    }

    #[inline]
    pub fn find_export_bytes(&self, name: &[u8]) -> Option<ExportBytesInfo<'_>> {
        self.as_ref().find_export_bytes(name)
    }

    #[inline]
    pub fn find_export_bytes_rva(&self, name: &[u8]) -> Option<u32> {
        self.as_ref().find_export_bytes_rva(name)
    }

    #[inline]
    pub fn find_export_by_ordinal(&self, ordinal: u16) -> Option<ExportOrdinalInfo> {
        self.as_ref().find_export_by_ordinal(ordinal)
    }

    #[inline]
    pub fn imports(&self) -> ImportDescriptorIter<'_> {
        self.as_ref().imports()
    }

    #[inline]
    pub fn import_thunks(&self, descriptor: &ImportDescriptor) -> ImportThunkIter<'_> {
        self.as_ref().import_thunks(descriptor)
    }

    #[inline]
    pub fn tls_directory(&self) -> Option<TlsDirectory64> {
        self.as_ref().tls_directory()
    }

    #[inline]
    pub fn relocs(&self) -> RelocIter<'_> {
        self.as_ref().relocs()
    }

    #[inline]
    pub fn relocs_strict(&self) -> RelocStrictIter<'_> {
        self.as_ref().relocs_strict()
    }

    #[inline]
    pub fn sig_scan(&self, pattern: &[Option<u8>]) -> Option<usize> {
        self.as_ref().sig_scan(pattern)
    }

    #[inline]
    pub fn sig_scan_with(&self, pattern: &[Option<u8>], opts: ScanOptions) -> Option<usize> {
        self.as_ref().sig_scan_with(pattern, opts)
    }
}
