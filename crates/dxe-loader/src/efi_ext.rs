//! Supplemental UEFI 2.10 protocol definitions, GUIDs, and status codes not
//! already exposed by `uefi_boot::efi::raw`.
//!
//! All core UEFI types (`SystemTable`, `BootServices`, `SimpleFileSystemProtocol`,
//! `FileProtocol`, `LoadedImageProtocol`, `DevicePathProtocol`, `Guid`,
//! `EfiStatus`) are reused directly from `uefi_boot::efi`.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::{align_of, offset_of, size_of};
use core::ptr;

use uefi_boot::efi::raw::{Boolean, Guid, PhysicalAddress, Tpl};
use uefi_boot::efi::status::EfiStatus;

/// High error bit (`MAX_BIT`) separating UEFI error codes from warnings/success.
const ERROR_BIT: usize = 1usize << (usize::BITS - 1);

/// `EFI_LOAD_ERROR` (`ENCODE_ERROR(1)`).
pub const EFI_LOAD_ERROR: EfiStatus = EfiStatus::from_raw(ERROR_BIT | 1);
/// `EFI_BAD_BUFFER_SIZE` (`ENCODE_ERROR(4)`).
pub const EFI_BAD_BUFFER_SIZE: EfiStatus = EfiStatus::from_raw(ERROR_BIT | 4);
/// `EFI_NOT_READY` (`ENCODE_ERROR(6)`).
pub const EFI_NOT_READY: EfiStatus = EfiStatus::from_raw(ERROR_BIT | 6);
/// `EFI_WRITE_PROTECTED` (`ENCODE_ERROR(8)`).
pub const EFI_WRITE_PROTECTED: EfiStatus = EfiStatus::from_raw(ERROR_BIT | 8);
/// `EFI_MEDIA_CHANGED` (`ENCODE_ERROR(13)`).
pub const EFI_MEDIA_CHANGED: EfiStatus = EfiStatus::from_raw(ERROR_BIT | 13);
/// `EFI_ACCESS_DENIED` (`ENCODE_ERROR(15)`).
pub const EFI_ACCESS_DENIED: EfiStatus = EfiStatus::from_raw(ERROR_BIT | 15);
/// `EFI_SECURITY_VIOLATION` (`ENCODE_ERROR(26)`).
pub const EFI_SECURITY_VIOLATION: EfiStatus = EfiStatus::from_raw(ERROR_BIT | 26);

/// `EFI_SYSTEM_TABLE_SIGNATURE` (`"IBI SYST"`, UEFI 2.10 Section 4.3).
pub const EFI_SYSTEM_TABLE_SIGNATURE: u64 = 0x5453_5953_2049_4249;

/// `EFI_BOOT_SERVICES_SIGNATURE` (`"BOOTSERV"`, UEFI 2.10 Section 4.4).
pub const EFI_BOOT_SERVICES_SIGNATURE: u64 = 0x5652_4553_544F_4F42;

/// `EVT_NOTIFY_SIGNAL` (UEFI 2.10 Section 7.1).
pub const EVT_NOTIFY_SIGNAL: u32 = 0x0000_0200;

/// `TPL_CALLBACK` (UEFI 2.10 Section 7.1).
pub const TPL_CALLBACK: Tpl = 8;

/// `EFI_OPEN_PROTOCOL_GET_PROTOCOL` (UEFI 2.10 Section 7.3).
pub const EFI_OPEN_PROTOCOL_GET_PROTOCOL: u32 = 0x0000_0002;

/// `EFI_INTERFACE_TYPE::EFI_NATIVE_INTERFACE` (UEFI 2.10 Section 7.3).
pub const EFI_NATIVE_INTERFACE: u32 = 0;

/// `EFI_MEMORY_XP` (UEFI 2.10 Section 7.2 / 12.11).
pub const EFI_MEMORY_XP: u64 = 0x0000_0000_0000_4000;

/// `EFI_MEMORY_RO` (UEFI 2.10 Section 7.2 / 12.11).
pub const EFI_MEMORY_RO: u64 = 0x0000_0000_0002_0000;

/// Architectural UEFI 4-KiB page size in bytes.
pub const UEFI_PAGE_SIZE: u64 = 4096;

/// `EFI_BLOCK_IO_PROTOCOL_GUID` (`964e5b21-6459-11d2-8e39-00a0c969723b`).
pub const BLOCK_IO_PROTOCOL_GUID: Guid = Guid::new(
    0x964e_5b21,
    0x6459,
    0x11d2,
    [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);

/// `EFI_DISK_IO_PROTOCOL_GUID` (`ce345171-ba0b-11d2-8e4f-00a0c969723b`).
pub const DISK_IO_PROTOCOL_GUID: Guid = Guid::new(
    0xce34_5171,
    0xba0b,
    0x11d2,
    [0x8e, 0x4f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);

/// `EFI_MEMORY_ATTRIBUTE_PROTOCOL_GUID` (`f4560cf6-40ec-4b4a-a192-bf1d57d0b189`).
pub const MEMORY_ATTRIBUTE_PROTOCOL_GUID: Guid = Guid::new(
    0xf456_0cf6,
    0x40ec,
    0x4b4a,
    [0xa1, 0x92, 0xbf, 0x1d, 0x57, 0xd0, 0xb1, 0x89],
);

/// `EFI_EVENT_GROUP_READY_TO_BOOT` (`7ce88fb3-4bd7-4679-87a8-a8d8dee50d2b`,
/// UEFI 2.10 Section 7.1.2).
pub const EFI_EVENT_GROUP_READY_TO_BOOT_GUID: Guid = Guid::new(
    0x7ce8_8fb3,
    0x4bd7,
    0x4679,
    [0x87, 0xa8, 0xa8, 0xd8, 0xde, 0xe5, 0x0d, 0x2b],
);

/// `EFI_BLOCK_IO_MEDIA` (UEFI 2.10 Section 13.9).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct BlockIoMedia {
    pub media_id: u32,
    pub removable_media: Boolean,
    pub media_present: Boolean,
    pub logical_partition: Boolean,
    pub read_only: Boolean,
    pub write_caching: Boolean,
    pub block_size: u32,
    pub io_align: u32,
    pub last_block: u64,
    pub lowest_aligned_lba: u64,
    pub logical_blocks_per_physical_block: u32,
    pub optimal_transfer_length_granularity: u32,
}

/// `EFI_BLOCK_IO_PROTOCOL` (UEFI 2.10 Section 13.9).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BlockIoProtocol {
    pub revision: u64,
    pub media: *mut BlockIoMedia,
    pub reset: Option<
        unsafe extern "efiapi" fn(
            this: *mut BlockIoProtocol,
            extended_verification: Boolean,
        ) -> EfiStatus,
    >,
    pub read_blocks: Option<
        unsafe extern "efiapi" fn(
            this: *mut BlockIoProtocol,
            media_id: u32,
            lba: u64,
            buffer_size: usize,
            buffer: *mut c_void,
        ) -> EfiStatus,
    >,
    pub write_blocks: Option<
        unsafe extern "efiapi" fn(
            this: *mut BlockIoProtocol,
            media_id: u32,
            lba: u64,
            buffer_size: usize,
            buffer: *const c_void,
        ) -> EfiStatus,
    >,
    pub flush_blocks: Option<unsafe extern "efiapi" fn(this: *mut BlockIoProtocol) -> EfiStatus>,
}

/// `EFI_DISK_IO_PROTOCOL` (UEFI 2.10 Section 13.7).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DiskIoProtocol {
    pub revision: u64,
    pub read_disk: Option<
        unsafe extern "efiapi" fn(
            this: *mut DiskIoProtocol,
            media_id: u32,
            offset: u64,
            buffer_size: usize,
            buffer: *mut c_void,
        ) -> EfiStatus,
    >,
    pub write_disk: Option<
        unsafe extern "efiapi" fn(
            this: *mut DiskIoProtocol,
            media_id: u32,
            offset: u64,
            buffer_size: usize,
            buffer: *const c_void,
        ) -> EfiStatus,
    >,
}

/// `EFI_MEMORY_ATTRIBUTE_PROTOCOL` (UEFI 2.10 Section 12.11).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MemoryAttributeProtocol {
    pub get_memory_attributes: Option<
        unsafe extern "efiapi" fn(
            this: *mut MemoryAttributeProtocol,
            base_address: PhysicalAddress,
            length: u64,
            attributes: *mut u64,
        ) -> EfiStatus,
    >,
    pub set_memory_attributes: Option<
        unsafe extern "efiapi" fn(
            this: *mut MemoryAttributeProtocol,
            base_address: PhysicalAddress,
            length: u64,
            attributes: u64,
        ) -> EfiStatus,
    >,
    pub clear_memory_attributes: Option<
        unsafe extern "efiapi" fn(
            this: *mut MemoryAttributeProtocol,
            base_address: PhysicalAddress,
            length: u64,
            attributes: u64,
        ) -> EfiStatus,
    >,
}

impl MemoryAttributeProtocol {
    /// Returns a zeroed protocol table (all callbacks `None`).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            get_memory_attributes: None,
            set_memory_attributes: None,
            clear_memory_attributes: None,
        }
    }
}

/// Single-core BSP / externally synchronized interior-mutable static cell
/// (replaces forbidden Rust 2024 `&mut static mut` references without unstable
/// `core::cell::SyncUnsafeCell`).
#[repr(transparent)]
pub struct SyncCell<T>(UnsafeCell<T>);

// SAFETY: UEFI DXE Boot Services execution is single-core BSP; host tests
// synchronize access to global state.
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    #[must_use]
    #[inline]
    pub const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }

    #[must_use]
    #[inline]
    pub const fn get(&self) -> *mut T {
        self.0.get()
    }
}

/// Returns `true` when `ptr` is non-null and reads a valid `EFI_SYSTEM_TABLE`
/// and `EFI_BOOT_SERVICES` signature pair.
///
/// # Safety
/// - If `system_table` is non-null, it must point to a readable UEFI
///   `SystemTable`, and if its `boot_services` field is non-null it must point
///   to a readable UEFI `BootServices` table.
pub unsafe fn validate_system_table(system_table: *mut uefi_boot::efi::raw::SystemTable) -> bool {
    if system_table.is_null() {
        return false;
    }
    // SAFETY: Caller guarantees non-null `system_table` is readable.
    let (st_sig, bs) = unsafe {
        (
            ptr::addr_of!((*system_table).hdr.signature).read(),
            ptr::addr_of!((*system_table).boot_services).read(),
        )
    };
    if st_sig != EFI_SYSTEM_TABLE_SIGNATURE || bs.is_null() {
        return false;
    }
    // SAFETY: Caller guarantees non-null `bs` is readable.
    let bs_sig = unsafe { ptr::addr_of!((*bs).hdr.signature).read() };
    bs_sig == EFI_BOOT_SERVICES_SIGNATURE
}

// Compile-time x64 UEFI 2.10 ABI size and offset witnesses.
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<BlockIoMedia>() == 0x30);
    assert!(align_of::<BlockIoMedia>() == 8);
    assert!(offset_of!(BlockIoMedia, media_id) == 0x00);
    assert!(offset_of!(BlockIoMedia, removable_media) == 0x04);
    assert!(offset_of!(BlockIoMedia, media_present) == 0x05);
    assert!(offset_of!(BlockIoMedia, logical_partition) == 0x06);
    assert!(offset_of!(BlockIoMedia, read_only) == 0x07);
    assert!(offset_of!(BlockIoMedia, write_caching) == 0x08);
    assert!(offset_of!(BlockIoMedia, block_size) == 0x0C);
    assert!(offset_of!(BlockIoMedia, io_align) == 0x10);
    assert!(offset_of!(BlockIoMedia, last_block) == 0x18);
    assert!(offset_of!(BlockIoMedia, lowest_aligned_lba) == 0x20);
    assert!(offset_of!(BlockIoMedia, logical_blocks_per_physical_block) == 0x28);
    assert!(offset_of!(BlockIoMedia, optimal_transfer_length_granularity) == 0x2C);

    assert!(size_of::<BlockIoProtocol>() == 0x30);
    assert!(align_of::<BlockIoProtocol>() == 8);
    assert!(offset_of!(BlockIoProtocol, revision) == 0x00);
    assert!(offset_of!(BlockIoProtocol, media) == 0x08);
    assert!(offset_of!(BlockIoProtocol, reset) == 0x10);
    assert!(offset_of!(BlockIoProtocol, read_blocks) == 0x18);
    assert!(offset_of!(BlockIoProtocol, write_blocks) == 0x20);
    assert!(offset_of!(BlockIoProtocol, flush_blocks) == 0x28);

    assert!(size_of::<DiskIoProtocol>() == 0x18);
    assert!(align_of::<DiskIoProtocol>() == 8);
    assert!(offset_of!(DiskIoProtocol, revision) == 0x00);
    assert!(offset_of!(DiskIoProtocol, read_disk) == 0x08);
    assert!(offset_of!(DiskIoProtocol, write_disk) == 0x10);

    assert!(size_of::<MemoryAttributeProtocol>() == 0x18);
    assert!(align_of::<MemoryAttributeProtocol>() == 8);
    assert!(offset_of!(MemoryAttributeProtocol, get_memory_attributes) == 0x00);
    assert!(offset_of!(MemoryAttributeProtocol, set_memory_attributes) == 0x08);
    assert!(offset_of!(MemoryAttributeProtocol, clear_memory_attributes) == 0x10);
};
