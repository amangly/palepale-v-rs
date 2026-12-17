#[cfg(not(target_endian = "little"))]
compile_error!("pe crate requires a little-endian target for native POD header reading");

use core::mem::{offset_of, size_of};

/// Sealed marker trait for `#[repr(C)]` plain-old-data PE structures where every bit pattern is
/// valid and there is no uninitialized padding.
///
/// # Safety
/// Implementors must be `#[repr(C)]` or `#[repr(transparent)]`, have no padding bytes, and allow
/// every possible byte pattern as a valid value.
pub(crate) unsafe trait Pod: Copy {}

/// Reads a `Pod` value from `bytes` at `offset` using an unaligned read after bounds checking.
#[inline]
pub(crate) fn read_pod<T: Pod>(bytes: &[u8], offset: usize) -> Option<T> {
    let end = offset.checked_add(size_of::<T>())?;
    let slice = bytes.get(offset..end)?;
    // SAFETY: `slice` has exact length `size_of::<T>()`, `read_unaligned` only requires alignment
    // 1, and `T: Pod` guarantees every byte pattern is valid with no padding invariants.
    Some(unsafe { core::ptr::read_unaligned(slice.as_ptr().cast::<T>()) })
}

/// Writes a `Pod` value to `bytes` at `offset` using an unaligned write after bounds checking.
#[inline]
pub(crate) fn write_pod<T: Pod>(bytes: &mut [u8], offset: usize, value: T) -> bool {
    let Some(end) = offset.checked_add(size_of::<T>()) else {
        return false;
    };
    let Some(slice) = bytes.get_mut(offset..end) else {
        return false;
    };
    // SAFETY: `slice` has exact length `size_of::<T>()`, is uniquely borrowed, `write_unaligned`
    // only requires alignment 1, and `T: Pod` has no padding bytes.
    unsafe {
        core::ptr::write_unaligned(slice.as_mut_ptr().cast::<T>(), value);
    }
    true
}

/// Reads a little-endian `u16` from `bytes` at `offset`.
#[inline]
pub(crate) fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

/// Reads a little-endian `u32` from `bytes` at `offset`.
#[inline]
pub(crate) fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Reads a little-endian `u64` from `bytes` at `offset`.
#[inline]
pub(crate) fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// MS-DOS MZ header (`IMAGE_DOS_HEADER`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DosHeader {
    pub magic: u16,
    pub cblp: u16,
    pub cp: u16,
    pub crlc: u16,
    pub cparhdr: u16,
    pub minalloc: u16,
    pub maxalloc: u16,
    pub ss: u16,
    pub sp: u16,
    pub csum: u16,
    pub ip: u16,
    pub cs: u16,
    pub lfarlc: u16,
    pub ovno: u16,
    pub res: [u16; 4],
    pub oemid: u16,
    pub oeminfo: u16,
    pub res2: [u16; 10],
    pub lfanew: i32,
}

impl DosHeader {
    /// Expected DOS magic (`"MZ"`, `0x5A4D`).
    pub const DOS_MAGIC: u16 = 0x5A4D;

    /// Returns `true` if `magic == DOS_MAGIC`.
    #[inline]
    pub const fn ok(&self) -> bool {
        self.magic == Self::DOS_MAGIC
    }
}

// SAFETY: `DosHeader` is `#[repr(C)]`, consists exclusively of primitive integer fields and arrays
// with zero implicit padding (`0x40` bytes), and every byte pattern is valid.
unsafe impl Pod for DosHeader {}

/// COFF file header (`IMAGE_FILE_HEADER`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileHeader {
    pub machine: u16,
    pub number_of_sections: u16,
    pub time_date_stamp: u32,
    pub pointer_to_symbol_table: u32,
    pub number_of_symbols: u32,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
}

impl FileHeader {
    /// AMD64 / x86-64 machine type (`IMAGE_FILE_MACHINE_AMD64`).
    pub const MACHINE_X64: u16 = 0x8664;
    /// ARM64 machine type (`IMAGE_FILE_MACHINE_ARM64`).
    pub const MACHINE_ARM64: u16 = 0xAA64;

    /// Relocation information was stripped from the file (`IMAGE_FILE_RELOCS_STRIPPED`).
    pub const CHAR_RELOCS_STRIPPED: u16 = 0x0001;
    /// Image file is valid and can be run (`IMAGE_FILE_EXECUTABLE_IMAGE`).
    pub const CHAR_EXECUTABLE_IMAGE: u16 = 0x0002;
    /// Image file is a dynamic-link library (`IMAGE_FILE_DLL`).
    pub const CHAR_DLL: u16 = 0x2000;
}

// SAFETY: `FileHeader` is `#[repr(C)]`, has zero implicit padding (`0x14` bytes), and every byte
// pattern is valid.
unsafe impl Pod for FileHeader {}

/// PE data directory entry (`IMAGE_DATA_DIRECTORY`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

impl DataDirectory {
    /// Total number of standard PE data directory slots.
    pub const COUNT: usize = 16;
    /// Data directory slot index for the export table.
    pub const EXPORT_INDEX: usize = 0;
    /// Data directory slot index for the import table.
    pub const IMPORT_INDEX: usize = 1;
    /// Data directory slot index for the resource table.
    pub const RESOURCE_INDEX: usize = 2;
    /// Data directory slot index for the exception table (`.pdata`).
    pub const EXCEPTION_INDEX: usize = 3;
    /// Data directory slot index for the attribute certificate (security) table.
    pub const SECURITY_INDEX: usize = 4;
    /// Data directory slot index for the base relocation table.
    pub const BASERELOC_INDEX: usize = 5;
    /// Data directory slot index for the debug directory.
    pub const DEBUG_INDEX: usize = 6;
    /// Data directory slot index for architecture-specific data.
    pub const ARCHITECTURE_INDEX: usize = 7;
    /// Data directory slot index for the global pointer register RVA.
    pub const GLOBALPTR_INDEX: usize = 8;
    /// Data directory slot index for the TLS table.
    pub const TLS_INDEX: usize = 9;
    /// Data directory slot index for the load configuration table.
    pub const LOAD_CONFIG_INDEX: usize = 10;
    /// Data directory slot index for the bound import table.
    pub const BOUND_IMPORT_INDEX: usize = 11;
    /// Data directory slot index for the Import Address Table (IAT).
    pub const IAT_INDEX: usize = 12;
    /// Data directory slot index for the delay-load import descriptors.
    pub const DELAY_IMPORT_INDEX: usize = 13;
    /// Data directory slot index for the CLR / COM runtime header.
    pub const COM_DESCRIPTOR_INDEX: usize = 14;

    /// Returns `true` if both `virtual_address` and `size` are non-zero.
    #[inline]
    pub const fn used(&self) -> bool {
        self.virtual_address != 0 && self.size != 0
    }
}

// SAFETY: `DataDirectory` is `#[repr(C)]`, has zero implicit padding (`0x08` bytes), and every
// byte pattern is valid.
unsafe impl Pod for DataDirectory {}

/// The 16 PE optional header data directories.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DataDirectories {
    pub exports: DataDirectory,
    pub imports: DataDirectory,
    pub resource: DataDirectory,
    pub exception: DataDirectory,
    pub security: DataDirectory,
    pub basereloc: DataDirectory,
    pub debug: DataDirectory,
    pub architecture: DataDirectory,
    pub globalptr: DataDirectory,
    pub tls: DataDirectory,
    pub load_config: DataDirectory,
    pub bound_import: DataDirectory,
    pub iat: DataDirectory,
    pub delay_import: DataDirectory,
    pub com_descriptor: DataDirectory,
    pub reserved: DataDirectory,
}

impl DataDirectories {
    /// Returns all 16 data directories in standard PE index order.
    #[inline]
    pub const fn entries(&self) -> [DataDirectory; DataDirectory::COUNT] {
        [
            self.exports,
            self.imports,
            self.resource,
            self.exception,
            self.security,
            self.basereloc,
            self.debug,
            self.architecture,
            self.globalptr,
            self.tls,
            self.load_config,
            self.bound_import,
            self.iat,
            self.delay_import,
            self.com_descriptor,
            self.reserved,
        ]
    }

    /// Returns the data directory at `index`, or `None` if `index >= 16`.
    #[inline]
    pub const fn get(&self, index: usize) -> Option<DataDirectory> {
        match index {
            0 => Some(self.exports),
            1 => Some(self.imports),
            2 => Some(self.resource),
            3 => Some(self.exception),
            4 => Some(self.security),
            5 => Some(self.basereloc),
            6 => Some(self.debug),
            7 => Some(self.architecture),
            8 => Some(self.globalptr),
            9 => Some(self.tls),
            10 => Some(self.load_config),
            11 => Some(self.bound_import),
            12 => Some(self.iat),
            13 => Some(self.delay_import),
            14 => Some(self.com_descriptor),
            15 => Some(self.reserved),
            _ => None,
        }
    }
}

// SAFETY: `DataDirectories` is `#[repr(C)]`, contains 16 `DataDirectory` fields with zero padding
// (`0x80` bytes), and every byte pattern is valid.
unsafe impl Pod for DataDirectories {}

/// PE32+ optional header (`IMAGE_OPTIONAL_HEADER64`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OptionalHeader64 {
    pub magic: u16,
    pub major_linker_version: u8,
    pub minor_linker_version: u8,
    pub size_of_code: u32,
    pub size_of_initialized_data: u32,
    pub size_of_uninitialized_data: u32,
    pub address_of_entry_point: u32,
    pub base_of_code: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub major_operating_system_version: u16,
    pub minor_operating_system_version: u16,
    pub major_image_version: u16,
    pub minor_image_version: u16,
    pub major_subsystem_version: u16,
    pub minor_subsystem_version: u16,
    pub win32_version_value: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub check_sum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub size_of_stack_reserve: u64,
    pub size_of_stack_commit: u64,
    pub size_of_heap_reserve: u64,
    pub size_of_heap_commit: u64,
    pub loader_flags: u32,
    pub number_of_rva_and_sizes: u32,
    pub data_dirs: DataDirectories,
}

impl OptionalHeader64 {
    /// Expected PE32+ optional header magic (`0x020B`).
    pub const HDR64_MAGIC: u16 = 0x020B;
    /// Byte size of the fixed PE32+ optional header prefix preceding `data_dirs` (`0x70`).
    pub const FIXED_SIZE: usize = offset_of!(Self, data_dirs);
    /// Byte offset of `number_of_rva_and_sizes` within `OptionalHeader64` (`0x6C`).
    pub const NUMBER_OF_RVA_AND_SIZES_OFFSET: usize = offset_of!(Self, number_of_rva_and_sizes);

    /// Returns `true` if `magic == HDR64_MAGIC`.
    #[inline]
    pub const fn ok(&self) -> bool {
        self.magic == Self::HDR64_MAGIC
    }
}

// SAFETY: `OptionalHeader64` is `#[repr(C)]`, has zero implicit padding (`0xF0` bytes), and every
// byte pattern is valid.
unsafe impl Pod for OptionalHeader64 {}

/// PE32+ NT headers (`IMAGE_NT_HEADERS64`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtHeaders {
    pub signature: u32,
    pub file_hdr: FileHeader,
    pub optional_hdr: OptionalHeader64,
}

impl NtHeaders {
    /// Expected NT signature (`"PE\0\0"`, `0x0000_4550`).
    pub const NT_SIGNATURE: u32 = 0x0000_4550;
    /// Byte offset of `file_hdr` within `NtHeaders` (`0x04`).
    pub const FILE_HEADER_OFFSET: usize = offset_of!(Self, file_hdr);
    /// Byte offset of `optional_hdr` within `NtHeaders` (`0x18`).
    pub const OPTIONAL_HEADER_OFFSET: usize = offset_of!(Self, optional_hdr);
    /// Byte size of `NtHeaders` up to the end of the fixed PE32+ optional header prefix (`0x88`).
    pub const FIXED_SIZE: usize = Self::OPTIONAL_HEADER_OFFSET + OptionalHeader64::FIXED_SIZE;

    /// Returns the section count from the COFF file header.
    #[inline]
    pub const fn num_sections(&self) -> u16 {
        self.file_hdr.number_of_sections
    }

    /// Returns `true` if both `signature == NT_SIGNATURE` and `optional_hdr.ok()`.
    #[inline]
    pub const fn ok(&self) -> bool {
        self.signature == Self::NT_SIGNATURE && self.optional_hdr.ok()
    }
}

// SAFETY: `NtHeaders` is `#[repr(C)]`, has zero implicit padding (`0x108` bytes), and every byte
// pattern is valid.
unsafe impl Pod for NtHeaders {}

const _: () = {
    assert!(size_of::<DosHeader>() == 0x40);
    assert!(offset_of!(DosHeader, magic) == 0x00);
    assert!(offset_of!(DosHeader, res) == 0x1C);
    assert!(offset_of!(DosHeader, oemid) == 0x24);
    assert!(offset_of!(DosHeader, res2) == 0x28);
    assert!(offset_of!(DosHeader, lfanew) == 0x3C);

    assert!(size_of::<FileHeader>() == 0x14);
    assert!(offset_of!(FileHeader, machine) == 0x00);
    assert!(offset_of!(FileHeader, number_of_sections) == 0x02);
    assert!(offset_of!(FileHeader, time_date_stamp) == 0x04);
    assert!(offset_of!(FileHeader, pointer_to_symbol_table) == 0x08);
    assert!(offset_of!(FileHeader, number_of_symbols) == 0x0C);
    assert!(offset_of!(FileHeader, size_of_optional_header) == 0x10);
    assert!(offset_of!(FileHeader, characteristics) == 0x12);

    assert!(size_of::<DataDirectory>() == 0x08);
    assert!(offset_of!(DataDirectory, virtual_address) == 0x00);
    assert!(offset_of!(DataDirectory, size) == 0x04);

    assert!(size_of::<DataDirectories>() == 0x80);
    assert!(offset_of!(DataDirectories, exports) == 0x00);
    assert!(offset_of!(DataDirectories, imports) == 0x08);
    assert!(offset_of!(DataDirectories, resource) == 0x10);
    assert!(offset_of!(DataDirectories, exception) == 0x18);
    assert!(offset_of!(DataDirectories, security) == 0x20);
    assert!(offset_of!(DataDirectories, basereloc) == 0x28);
    assert!(offset_of!(DataDirectories, debug) == 0x30);
    assert!(offset_of!(DataDirectories, architecture) == 0x38);
    assert!(offset_of!(DataDirectories, globalptr) == 0x40);
    assert!(offset_of!(DataDirectories, tls) == 0x48);
    assert!(offset_of!(DataDirectories, load_config) == 0x50);
    assert!(offset_of!(DataDirectories, bound_import) == 0x58);
    assert!(offset_of!(DataDirectories, iat) == 0x60);
    assert!(offset_of!(DataDirectories, delay_import) == 0x68);
    assert!(offset_of!(DataDirectories, com_descriptor) == 0x70);
    assert!(offset_of!(DataDirectories, reserved) == 0x78);

    assert!(DataDirectory::EXPORT_INDEX * size_of::<DataDirectory>() == offset_of!(DataDirectories, exports));
    assert!(DataDirectory::IMPORT_INDEX * size_of::<DataDirectory>() == offset_of!(DataDirectories, imports));
    assert!(DataDirectory::RESOURCE_INDEX * size_of::<DataDirectory>() == offset_of!(DataDirectories, resource));
    assert!(DataDirectory::EXCEPTION_INDEX * size_of::<DataDirectory>() == offset_of!(DataDirectories, exception));
    assert!(DataDirectory::SECURITY_INDEX * size_of::<DataDirectory>() == offset_of!(DataDirectories, security));
    assert!(DataDirectory::BASERELOC_INDEX * size_of::<DataDirectory>() == offset_of!(DataDirectories, basereloc));
    assert!(DataDirectory::DEBUG_INDEX * size_of::<DataDirectory>() == offset_of!(DataDirectories, debug));
    assert!(DataDirectory::ARCHITECTURE_INDEX * size_of::<DataDirectory>() == offset_of!(DataDirectories, architecture));
    assert!(DataDirectory::GLOBALPTR_INDEX * size_of::<DataDirectory>() == offset_of!(DataDirectories, globalptr));
    assert!(DataDirectory::TLS_INDEX * size_of::<DataDirectory>() == offset_of!(DataDirectories, tls));
    assert!(DataDirectory::LOAD_CONFIG_INDEX * size_of::<DataDirectory>() == offset_of!(DataDirectories, load_config));
    assert!(DataDirectory::BOUND_IMPORT_INDEX * size_of::<DataDirectory>() == offset_of!(DataDirectories, bound_import));
    assert!(DataDirectory::IAT_INDEX * size_of::<DataDirectory>() == offset_of!(DataDirectories, iat));
    assert!(DataDirectory::DELAY_IMPORT_INDEX * size_of::<DataDirectory>() == offset_of!(DataDirectories, delay_import));
    assert!(DataDirectory::COM_DESCRIPTOR_INDEX * size_of::<DataDirectory>() == offset_of!(DataDirectories, com_descriptor));

    assert!(size_of::<OptionalHeader64>() == 0xF0);
    assert!(OptionalHeader64::FIXED_SIZE == 0x70);
    assert!(offset_of!(OptionalHeader64, magic) == 0x00);
    assert!(offset_of!(OptionalHeader64, address_of_entry_point) == 0x10);
    assert!(offset_of!(OptionalHeader64, image_base) == 0x18);
    assert!(offset_of!(OptionalHeader64, section_alignment) == 0x20);
    assert!(offset_of!(OptionalHeader64, size_of_image) == 0x38);
    assert!(offset_of!(OptionalHeader64, subsystem) == 0x44);
    assert!(offset_of!(OptionalHeader64, size_of_stack_reserve) == 0x48);
    assert!(offset_of!(OptionalHeader64, number_of_rva_and_sizes) == 0x6C);
    assert!(offset_of!(OptionalHeader64, data_dirs) == 0x70);

    assert!(size_of::<NtHeaders>() == 0x108);
    assert!(NtHeaders::FIXED_SIZE == 0x88);
    assert!(offset_of!(NtHeaders, signature) == 0x00);
    assert!(offset_of!(NtHeaders, file_hdr) == 0x04);
    assert!(offset_of!(NtHeaders, optional_hdr) == 0x18);
};
