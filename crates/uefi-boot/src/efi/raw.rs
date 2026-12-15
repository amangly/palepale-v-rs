//! Native x64 UEFI ABI structures, GUIDs, protocol vtables, and device-path
//! builders for `uefi-boot`.
//!
//! Primary ABI definitions (read-only reference):
//! - EDK2 `MdePkg/Include/Base.h` (`GUID`, `RETURN_*`, `BOOLEAN`)
//! - EDK2 `MdePkg/Include/Uefi/UefiBaseType.h` (`EFI_HANDLE`, `EFI_PHYSICAL_ADDRESS`)
//! - EDK2 `MdePkg/Include/Uefi/UefiMultiPhase.h` (`EFI_MEMORY_TYPE`, `EFI_TABLE_HEADER`)
//! - EDK2 `MdePkg/Include/Uefi/UefiSpec.h` (`EFI_SYSTEM_TABLE`, `EFI_BOOT_SERVICES`,
//!   `EFI_ALLOCATE_TYPE`, `EFI_LOCATE_SEARCH_TYPE`)
//! - EDK2 `MdePkg/Include/Protocol/SimpleTextOut.h` (`EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL`)
//! - EDK2 `MdePkg/Include/Protocol/SimpleFileSystem.h` (`EFI_SIMPLE_FILE_SYSTEM_PROTOCOL`,
//!   `EFI_FILE_PROTOCOL`, open modes, file attributes)
//! - EDK2 `MdePkg/Include/Guid/FileInfo.h` (`EFI_FILE_INFO_ID`)
//! - EDK2 `MdePkg/Include/Protocol/LoadedImage.h` (`EFI_LOADED_IMAGE_PROTOCOL`)
//! - EDK2 `MdePkg/Include/Protocol/MpService.h` (`EFI_MP_SERVICES_PROTOCOL`)
//! - EDK2 `MdePkg/Include/Protocol/DevicePath.h` (`EFI_DEVICE_PATH_PROTOCOL`,
//!   `FILEPATH_DEVICE_PATH`, `END_DEVICE_PATH_TYPE`)
//! - EDK2 `MdePkg/Library/UefiDevicePathLib/DevicePathUtilities.c` (`FileDevicePath`,
//!   `IsDevicePathValid`, `AppendDevicePath`)
//! - `docs/PORTING.md` §5 #69

use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::{align_of, offset_of, size_of};
use core::ptr;
use core::slice;

use crate::efi::Handle;
use crate::efi::status::EfiStatus;

/// Native UEFI `BOOLEAN` (`UINT8` in EDK2 `Base.h:54`).
pub type Boolean = u8;

/// UEFI `FALSE` (`(BOOLEAN)0`).
pub const FALSE: Boolean = 0;

/// UEFI `TRUE` (`(BOOLEAN)1`).
pub const TRUE: Boolean = 1;

/// Native UEFI `EFI_PHYSICAL_ADDRESS` (`UINT64` in `UefiBaseType.h:54`).
pub type PhysicalAddress = u64;

/// Native UEFI `EFI_VIRTUAL_ADDRESS` (`UINT64` in `UefiBaseType.h:59`).
pub type VirtualAddress = u64;

/// Native UEFI `EFI_EVENT` (`VOID *` in `UefiBaseType.h:41`).
pub type Event = *mut c_void;

/// Native UEFI `EFI_TPL` (`UINTN` in `UefiBaseType.h:45`).
pub type Tpl = usize;

/// High error bit (`MAX_BIT`) for encoding UEFI error statuses not exposed as
/// named constants in `crate::efi::status`.
const ERROR_BIT: usize = 1usize << (usize::BITS - 1);

/// `EFI_INVALID_PARAMETER` (`ENCODE_ERROR(2)`, `Base.h:1014`).
pub const EFI_INVALID_PARAMETER: EfiStatus = EfiStatus::from_raw(ERROR_BIT | 2);

/// `EFI_UNSUPPORTED` (`ENCODE_ERROR(3)`, `Base.h:1019`).
pub const EFI_UNSUPPORTED: EfiStatus = EfiStatus::from_raw(ERROR_BIT | 3);

/// `EFI_DEVICE_ERROR` (`ENCODE_ERROR(7)`, `Base.h:1042`).
pub const EFI_DEVICE_ERROR: EfiStatus = EfiStatus::from_raw(ERROR_BIT | 7);

// --- EFI_MEMORY_TYPE (`UefiMultiPhase.h:44-113`) ---

/// `EfiReservedMemoryType` (`0`).
pub const MEMORY_TYPE_RESERVED: u32 = 0;

/// `EfiLoaderCode` (`1`).
pub const MEMORY_TYPE_LOADER_CODE: u32 = 1;

/// `EfiLoaderData` (`2`).
pub const MEMORY_TYPE_LOADER_DATA: u32 = 2;

/// `EfiBootServicesCode` (`3`).
pub const MEMORY_TYPE_BOOT_SERVICES_CODE: u32 = 3;

/// `EfiBootServicesData` (`4`).
pub const MEMORY_TYPE_BOOT_SERVICES_DATA: u32 = 4;

/// `EfiRuntimeServicesCode` (`5`).
pub const MEMORY_TYPE_RUNTIME_SERVICES_CODE: u32 = 5;

/// `EfiRuntimeServicesData` (`6`).
pub const MEMORY_TYPE_RUNTIME_SERVICES_DATA: u32 = 6;

/// `EfiConventionalMemory` (`7`).
pub const MEMORY_TYPE_CONVENTIONAL: u32 = 7;

/// `EfiUnusableMemory` (`8`).
pub const MEMORY_TYPE_UNUSABLE: u32 = 8;

/// `EfiACPIReclaimMemory` (`9`).
pub const MEMORY_TYPE_ACPI_RECLAIM: u32 = 9;

/// `EfiACPIMemoryNVS` (`10`).
pub const MEMORY_TYPE_ACPI_NVS: u32 = 10;

/// `EfiMemoryMappedIO` (`11`).
pub const MEMORY_TYPE_MMIO: u32 = 11;

/// `EfiMemoryMappedIOPortSpace` (`12`).
pub const MEMORY_TYPE_MMIO_PORT_SPACE: u32 = 12;

/// `EfiPalCode` (`13`).
pub const MEMORY_TYPE_PAL_CODE: u32 = 13;

/// `EfiPersistentMemory` (`14`).
pub const MEMORY_TYPE_PERSISTENT_MEMORY: u32 = 14;

/// `EfiUnacceptedMemoryType` (`15`).
pub const MEMORY_TYPE_UNACCEPTED: u32 = 15;

/// `EFI_MEMORY_DESCRIPTOR_VERSION` (`1`, `UefiSpec.h`).
pub const EFI_MEMORY_DESCRIPTOR_VERSION: u32 = 1;

// --- EFI_ALLOCATE_TYPE (`UefiSpec.h:32-50`) ---

/// `AllocateAnyPages` (`0`).
pub const ALLOCATE_ANY_PAGES: u32 = 0;

/// `AllocateMaxAddress` (`1`).
pub const ALLOCATE_MAX_ADDRESS: u32 = 1;

/// `AllocateAddress` (`2`).
pub const ALLOCATE_ADDRESS: u32 = 2;

// --- EFI_LOCATE_SEARCH_TYPE (`UefiSpec.h:1447-1461`) ---

/// `AllHandles` (`0`).
pub const LOCATE_ALL_HANDLES: u32 = 0;

/// `ByRegisterNotify` (`1`).
pub const LOCATE_BY_REGISTER_NOTIFY: u32 = 1;

/// `ByProtocol` (`2`).
pub const LOCATE_BY_PROTOCOL: u32 = 2;

// --- EFI_FILE_PROTOCOL open modes & attributes (`SimpleFileSystem.h:132-145`) ---

/// `EFI_FILE_MODE_READ`.
pub const EFI_FILE_MODE_READ: u64 = 0x0000_0000_0000_0001;

/// `EFI_FILE_MODE_WRITE`.
pub const EFI_FILE_MODE_WRITE: u64 = 0x0000_0000_0000_0002;

/// `EFI_FILE_MODE_CREATE`.
pub const EFI_FILE_MODE_CREATE: u64 = 0x8000_0000_0000_0000;

/// `EFI_FILE_READ_ONLY`.
pub const EFI_FILE_READ_ONLY: u64 = 0x0000_0000_0000_0001;

/// `EFI_FILE_HIDDEN`.
pub const EFI_FILE_HIDDEN: u64 = 0x0000_0000_0000_0002;

/// `EFI_FILE_SYSTEM`.
pub const EFI_FILE_SYSTEM: u64 = 0x0000_0000_0000_0004;

/// `EFI_FILE_RESERVED`.
pub const EFI_FILE_RESERVED: u64 = 0x0000_0000_0000_0008;

/// `EFI_FILE_DIRECTORY`.
pub const EFI_FILE_DIRECTORY: u64 = 0x0000_0000_0000_0010;

/// `EFI_FILE_ARCHIVE`.
pub const EFI_FILE_ARCHIVE: u64 = 0x0000_0000_0000_0020;

/// `EFI_FILE_VALID_ATTR`.
pub const EFI_FILE_VALID_ATTR: u64 = 0x0000_0000_0000_0037;

// --- UEFI Variable Attributes (`UefiMultiPhase.h`, UEFI 2.10 Section 8.2) ---

/// `EFI_VARIABLE_NON_VOLATILE` (`0x00000001`).
pub const EFI_VARIABLE_NON_VOLATILE: u32 = 0x0000_0001;

/// `EFI_VARIABLE_BOOTSERVICE_ACCESS` (`0x00000002`).
pub const EFI_VARIABLE_BOOTSERVICE_ACCESS: u32 = 0x0000_0002;

/// `EFI_VARIABLE_RUNTIME_ACCESS` (`0x00000004`).
pub const EFI_VARIABLE_RUNTIME_ACCESS: u32 = 0x0000_0004;

/// `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_REVISION` (`SimpleFileSystem.h:72`).
pub const EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_REVISION: u64 = 0x0001_0000;

/// `EFI_FILE_PROTOCOL_REVISION` (`SimpleFileSystem.h:520`).
pub const EFI_FILE_PROTOCOL_REVISION: u64 = 0x0001_0000;

/// `EFI_LOADED_IMAGE_PROTOCOL_REVISION` (`LoadedImage.h:39`).
pub const EFI_LOADED_IMAGE_PROTOCOL_REVISION: u32 = 0x1000;

// --- EFI_DEVICE_PATH_PROTOCOL node constants (`DevicePath.h:969, 1058, 1352-1354`) ---

/// `MEDIA_DEVICE_PATH` (`0x04`).
pub const MEDIA_DEVICE_PATH: u8 = 0x04;

/// `MEDIA_FILEPATH_DP` (`0x04`).
pub const MEDIA_FILEPATH_DP: u8 = 0x04;

/// `END_DEVICE_PATH_TYPE` (`0x7F`).
pub const END_DEVICE_PATH_TYPE: u8 = 0x7F;

/// `END_ENTIRE_DEVICE_PATH_SUBTYPE` (`0xFF`).
pub const END_ENTIRE_DEVICE_PATH_SUBTYPE: u8 = 0xFF;

/// `END_INSTANCE_DEVICE_PATH_SUBTYPE` (`0x01`).
pub const END_INSTANCE_DEVICE_PATH_SUBTYPE: u8 = 0x01;

/// Exact byte size of `EFI_DEVICE_PATH_PROTOCOL` / End-of-Hardware-Device-Path node (`4`).
pub const END_DEVICE_PATH_LENGTH: usize = 4;

/// Upper bound on traversed nodes when scanning an unmeasured raw
/// `*const DevicePathProtocol` pointer, matching EDK2 `PcdMaximumDevicePathNodeCount`
/// safety intent against malformed firmware pointers.
const MAX_DEVICE_PATH_NODES: usize = 4096;

/// 128-bit UEFI GUID (`EFI_GUID` / `GUID` in `Base.h:280-285`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    /// Constructs a [`Guid`] from its wire components.
    #[must_use]
    #[inline]
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self {
            data1,
            data2,
            data3,
            data4,
        }
    }
}

/// `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID` (`Protocol/SimpleFileSystem.h:24-27`).
pub const SIMPLE_FILE_SYSTEM_PROTOCOL_GUID: Guid = Guid::new(
    0x964e_5b22,
    0x6459,
    0x11d2,
    [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);

/// `EFI_FILE_INFO_ID` / `gEfiFileInfoGuid` (`Guid/FileInfo.h:20-23`).
pub const FILE_INFO_GUID: Guid = Guid::new(
    0x0957_6e92,
    0x6d3f,
    0x11d2,
    [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);

/// `EFI_LOADED_IMAGE_PROTOCOL_GUID` (`Protocol/LoadedImage.h:21-24`).
pub const LOADED_IMAGE_PROTOCOL_GUID: Guid = Guid::new(
    0x5b1b_31a1,
    0x9562,
    0x11d2,
    [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);

/// `EFI_MP_SERVICES_PROTOCOL_GUID` (`Protocol/MpService.h:51-54`).
pub const MP_SERVICES_PROTOCOL_GUID: Guid = Guid::new(
    0x3fdd_a605,
    0xa76e,
    0x4f46,
    [0xad, 0x29, 0x12, 0xf4, 0x53, 0x1b, 0x3d, 0x08],
);

/// `EFI_DEVICE_PATH_PROTOCOL_GUID` (`Protocol/DevicePath.h:29-32`).
pub const DEVICE_PATH_PROTOCOL_GUID: Guid = Guid::new(
    0x0957_6e91,
    0x6d3f,
    0x11d2,
    [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);

/// Standard UEFI table header (`EFI_TABLE_HEADER`, `UefiMultiPhase.h:151-178`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

/// UEFI Memory Descriptor (`EFI_MEMORY_DESCRIPTOR`, UEFI 2.10 Section 7.2,
/// `UefiSpec.h`).
///
/// Firmware may return a `DescriptorSize` larger than `size_of::<Self>()` (for
/// example 48 bytes on EDK2/OVMF x64); callers must always stride by the
/// returned `DescriptorSize`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemoryDescriptor {
    pub r#type: u32,
    pub physical_start: PhysicalAddress,
    pub virtual_start: VirtualAddress,
    pub number_of_pages: u64,
    pub attribute: u64,
}

/// UEFI Simple Text Output Protocol (`EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL`,
/// `Protocol/SimpleTextOut.h:393-411`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SimpleTextOutputProtocol {
    pub reset: unsafe extern "efiapi" fn(
        this: *mut SimpleTextOutputProtocol,
        extended_verification: Boolean,
    ) -> EfiStatus,
    pub output_string: unsafe extern "efiapi" fn(
        this: *mut SimpleTextOutputProtocol,
        string: *const u16,
    ) -> EfiStatus,
    pub test_string: unsafe extern "efiapi" fn(
        this: *mut SimpleTextOutputProtocol,
        string: *const u16,
    ) -> EfiStatus,
    pub query_mode: unsafe extern "efiapi" fn(
        this: *mut SimpleTextOutputProtocol,
        mode_number: usize,
        columns: *mut usize,
        rows: *mut usize,
    ) -> EfiStatus,
    pub set_mode: unsafe extern "efiapi" fn(
        this: *mut SimpleTextOutputProtocol,
        mode_number: usize,
    ) -> EfiStatus,
    pub set_attribute: unsafe extern "efiapi" fn(
        this: *mut SimpleTextOutputProtocol,
        attribute: usize,
    ) -> EfiStatus,
    pub clear_screen: unsafe extern "efiapi" fn(
        this: *mut SimpleTextOutputProtocol,
    ) -> EfiStatus,
    pub set_cursor_position: unsafe extern "efiapi" fn(
        this: *mut SimpleTextOutputProtocol,
        column: usize,
        row: usize,
    ) -> EfiStatus,
    pub enable_cursor: unsafe extern "efiapi" fn(
        this: *mut SimpleTextOutputProtocol,
        visible: Boolean,
    ) -> EfiStatus,
    pub mode: *mut c_void,
}

impl SimpleTextOutputProtocol {
    /// Returns a protocol table populated with non-null `EFI_UNSUPPORTED` stub
    /// callbacks and a null `mode` pointer (useful as a baseline for unit tests).
    #[must_use]
    pub const fn stub() -> Self {
        unsafe extern "efiapi" fn stub_reset(
            _this: *mut SimpleTextOutputProtocol,
            _ext: Boolean,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_str(
            _this: *mut SimpleTextOutputProtocol,
            _s: *const u16,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_query_mode(
            _this: *mut SimpleTextOutputProtocol,
            _mode: usize,
            _cols: *mut usize,
            _rows: *mut usize,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_usize(
            _this: *mut SimpleTextOutputProtocol,
            _arg: usize,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_clear(_this: *mut SimpleTextOutputProtocol) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_cursor_pos(
            _this: *mut SimpleTextOutputProtocol,
            _col: usize,
            _row: usize,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }

        Self {
            reset: stub_reset,
            output_string: stub_str,
            test_string: stub_str,
            query_mode: stub_query_mode,
            set_mode: stub_usize,
            set_attribute: stub_usize,
            clear_screen: stub_clear,
            set_cursor_position: stub_cursor_pos,
            enable_cursor: stub_reset,
            mode: ptr::null_mut(),
        }
    }
}

/// Function pointer signature for `EFI_RUNTIME_SERVICES::SetVariable`
/// (UEFI 2.10 Section 8.2, `UefiSpec.h`).
pub type SetVariableFn = unsafe extern "efiapi" fn(
    variable_name: *mut u16,
    vendor_guid: *mut Guid,
    attributes: u32,
    data_size: usize,
    data: *mut c_void,
) -> EfiStatus;

/// UEFI Runtime Services Table prefix through `SetVariable`
/// (`EFI_RUNTIME_SERVICES`, UEFI 2.10 Section 4.5, `UefiSpec.h`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RuntimeServices {
    pub hdr: TableHeader,
    pub get_time: *const c_void,
    pub set_time: *const c_void,
    pub get_wakeup_time: *const c_void,
    pub set_wakeup_time: *const c_void,
    pub set_virtual_address_map: *const c_void,
    pub convert_pointer: *const c_void,
    pub get_variable: *const c_void,
    pub get_next_variable_name: *const c_void,
    pub set_variable: Option<SetVariableFn>,
}

/// UEFI System Table (`EFI_SYSTEM_TABLE`, `UefiSpec.h:1963-2024`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SystemTable {
    pub hdr: TableHeader,
    pub firmware_vendor: *const u16,
    pub firmware_revision: u32,
    pub console_in_handle: Handle,
    pub con_in: *mut c_void,
    pub console_out_handle: Handle,
    pub con_out: *mut SimpleTextOutputProtocol,
    pub standard_error_handle: Handle,
    pub std_err: *mut SimpleTextOutputProtocol,
    pub runtime_services: *mut RuntimeServices,
    pub boot_services: *mut BootServices,
    pub number_of_table_entries: usize,
    pub configuration_table: *mut c_void,
}

impl SystemTable {
    /// Returns a zeroed [`SystemTable`] with all pointers null.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            hdr: TableHeader {
                signature: 0,
                revision: 0,
                header_size: 0,
                crc32: 0,
                reserved: 0,
            },
            firmware_vendor: ptr::null(),
            firmware_revision: 0,
            console_in_handle: ptr::null_mut(),
            con_in: ptr::null_mut(),
            console_out_handle: ptr::null_mut(),
            con_out: ptr::null_mut(),
            standard_error_handle: ptr::null_mut(),
            std_err: ptr::null_mut(),
            runtime_services: ptr::null_mut(),
            boot_services: ptr::null_mut(),
            number_of_table_entries: 0,
            configuration_table: ptr::null_mut(),
        }
    }
}

/// UEFI Boot Services Table (`EFI_BOOT_SERVICES`, `UefiSpec.h:1850-1943`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BootServices {
    pub hdr: TableHeader,

    // Task Priority Services
    pub raise_tpl: unsafe extern "efiapi" fn(new_tpl: Tpl) -> Tpl,
    pub restore_tpl: unsafe extern "efiapi" fn(old_tpl: Tpl),

    // Memory Services
    pub allocate_pages: unsafe extern "efiapi" fn(
        alloc_type: u32,
        memory_type: u32,
        pages: usize,
        memory: *mut PhysicalAddress,
    ) -> EfiStatus,
    pub free_pages:
        unsafe extern "efiapi" fn(memory: PhysicalAddress, pages: usize) -> EfiStatus,
    pub get_memory_map: unsafe extern "efiapi" fn(
        memory_map_size: *mut usize,
        memory_map: *mut c_void,
        map_key: *mut usize,
        descriptor_size: *mut usize,
        descriptor_version: *mut u32,
    ) -> EfiStatus,
    pub allocate_pool: unsafe extern "efiapi" fn(
        pool_type: u32,
        size: usize,
        buffer: *mut *mut c_void,
    ) -> EfiStatus,
    pub free_pool: unsafe extern "efiapi" fn(buffer: *mut c_void) -> EfiStatus,

    // Event & Timer Services
    pub create_event: unsafe extern "efiapi" fn(
        event_type: u32,
        notify_tpl: Tpl,
        notify_function: *mut c_void,
        notify_context: *mut c_void,
        event: *mut Event,
    ) -> EfiStatus,
    pub set_timer:
        unsafe extern "efiapi" fn(event: Event, timer_type: u32, trigger_time: u64) -> EfiStatus,
    pub wait_for_event: unsafe extern "efiapi" fn(
        number_of_events: usize,
        event: *mut Event,
        index: *mut usize,
    ) -> EfiStatus,
    pub signal_event: unsafe extern "efiapi" fn(event: Event) -> EfiStatus,
    pub close_event: unsafe extern "efiapi" fn(event: Event) -> EfiStatus,
    pub check_event: unsafe extern "efiapi" fn(event: Event) -> EfiStatus,

    // Protocol Handler Services
    pub install_protocol_interface: unsafe extern "efiapi" fn(
        handle: *mut Handle,
        protocol: *const Guid,
        interface_type: u32,
        interface: *mut c_void,
    ) -> EfiStatus,
    pub reinstall_protocol_interface: unsafe extern "efiapi" fn(
        handle: Handle,
        protocol: *const Guid,
        old_interface: *mut c_void,
        new_interface: *mut c_void,
    ) -> EfiStatus,
    pub uninstall_protocol_interface: unsafe extern "efiapi" fn(
        handle: Handle,
        protocol: *const Guid,
        interface: *mut c_void,
    ) -> EfiStatus,
    pub handle_protocol: unsafe extern "efiapi" fn(
        handle: Handle,
        protocol: *const Guid,
        interface: *mut *mut c_void,
    ) -> EfiStatus,
    pub reserved: *mut c_void,
    pub register_protocol_notify: unsafe extern "efiapi" fn(
        protocol: *const Guid,
        event: Event,
        registration: *mut *mut c_void,
    ) -> EfiStatus,
    pub locate_handle: unsafe extern "efiapi" fn(
        search_type: u32,
        protocol: *const Guid,
        search_key: *mut c_void,
        buffer_size: *mut usize,
        buffer: *mut Handle,
    ) -> EfiStatus,
    pub locate_device_path: unsafe extern "efiapi" fn(
        protocol: *const Guid,
        device_path: *mut *const DevicePathProtocol,
        device: *mut Handle,
    ) -> EfiStatus,
    pub install_configuration_table:
        unsafe extern "efiapi" fn(guid: *const Guid, table: *mut c_void) -> EfiStatus,

    // Image Services
    pub load_image: unsafe extern "efiapi" fn(
        boot_policy: Boolean,
        parent_image_handle: Handle,
        device_path: *const DevicePathProtocol,
        source_buffer: *const c_void,
        source_size: usize,
        image_handle: *mut Handle,
    ) -> EfiStatus,
    pub start_image: unsafe extern "efiapi" fn(
        image_handle: Handle,
        exit_data_size: *mut usize,
        exit_data: *mut *mut u16,
    ) -> EfiStatus,
    pub exit: unsafe extern "efiapi" fn(
        image_handle: Handle,
        exit_status: EfiStatus,
        exit_data_size: usize,
        exit_data: *mut u16,
    ) -> EfiStatus,
    pub unload_image: unsafe extern "efiapi" fn(image_handle: Handle) -> EfiStatus,
    pub exit_boot_services:
        unsafe extern "efiapi" fn(image_handle: Handle, map_key: usize) -> EfiStatus,

    // Miscellaneous Services
    pub get_next_monotonic_count: unsafe extern "efiapi" fn(count: *mut u64) -> EfiStatus,
    pub stall: unsafe extern "efiapi" fn(microseconds: usize) -> EfiStatus,
    pub set_watchdog_timer: unsafe extern "efiapi" fn(
        timeout: usize,
        watchdog_code: u64,
        data_size: usize,
        watchdog_data: *const u16,
    ) -> EfiStatus,

    // DriverSupport Services
    pub connect_controller: unsafe extern "efiapi" fn(
        controller_handle: Handle,
        driver_image_handle: *mut Handle,
        remaining_device_path: *const DevicePathProtocol,
        recursive: Boolean,
    ) -> EfiStatus,
    pub disconnect_controller: unsafe extern "efiapi" fn(
        controller_handle: Handle,
        driver_image_handle: Handle,
        child_handle: Handle,
    ) -> EfiStatus,

    // Open and Close Protocol Services
    pub open_protocol: unsafe extern "efiapi" fn(
        handle: Handle,
        protocol: *const Guid,
        interface: *mut *mut c_void,
        agent_handle: Handle,
        controller_handle: Handle,
        attributes: u32,
    ) -> EfiStatus,
    pub close_protocol: unsafe extern "efiapi" fn(
        handle: Handle,
        protocol: *const Guid,
        agent_handle: Handle,
        controller_handle: Handle,
    ) -> EfiStatus,
    pub open_protocol_information: unsafe extern "efiapi" fn(
        handle: Handle,
        protocol: *const Guid,
        entry_buffer: *mut *mut c_void,
        entry_count: *mut usize,
    ) -> EfiStatus,

    // Library Services
    pub protocols_per_handle: unsafe extern "efiapi" fn(
        handle: Handle,
        protocol_buffer: *mut *mut *mut Guid,
        protocol_buffer_count: *mut usize,
    ) -> EfiStatus,
    pub locate_handle_buffer: unsafe extern "efiapi" fn(
        search_type: u32,
        protocol: *const Guid,
        search_key: *mut c_void,
        no_handles: *mut usize,
        buffer: *mut *mut Handle,
    ) -> EfiStatus,
    pub locate_protocol: unsafe extern "efiapi" fn(
        protocol: *const Guid,
        registration: *mut c_void,
        interface: *mut *mut c_void,
    ) -> EfiStatus,
    /// Variadic C function pointer (`EFI_INSTALL_MULTIPLE_PROTOCOL_INTERFACES`).
    pub install_multiple_protocol_interfaces: *const c_void,
    /// Variadic C function pointer (`EFI_UNINSTALL_MULTIPLE_PROTOCOL_INTERFACES`).
    pub uninstall_multiple_protocol_interfaces: *const c_void,

    // 32-bit CRC Services
    pub calculate_crc32: unsafe extern "efiapi" fn(
        data: *const c_void,
        data_size: usize,
        crc32: *mut u32,
    ) -> EfiStatus,

    // Miscellaneous Services
    pub copy_mem:
        unsafe extern "efiapi" fn(destination: *mut c_void, source: *const c_void, length: usize),
    pub set_mem: unsafe extern "efiapi" fn(buffer: *mut c_void, size: usize, value: u8),
    pub create_event_ex: unsafe extern "efiapi" fn(
        event_type: u32,
        notify_tpl: Tpl,
        notify_function: *mut c_void,
        notify_context: *const c_void,
        event_group: *const Guid,
        event: *mut Event,
    ) -> EfiStatus,
}

impl BootServices {
    /// Returns a [`BootServices`] table populated with non-null `EFI_UNSUPPORTED`
    /// stub callbacks (useful as a baseline for host/Miri unit-test mock tables).
    #[must_use]
    pub const fn stub() -> Self {
        unsafe extern "efiapi" fn stub_raise_tpl(tpl: Tpl) -> Tpl {
            tpl
        }
        unsafe extern "efiapi" fn stub_restore_tpl(_tpl: Tpl) {}
        unsafe extern "efiapi" fn stub_alloc_pages(
            _alloc_type: u32,
            _mem_type: u32,
            _pages: usize,
            _memory: *mut PhysicalAddress,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_free_pages(_memory: PhysicalAddress, _pages: usize) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_get_mmap(
            _sz: *mut usize,
            _map: *mut c_void,
            _key: *mut usize,
            _dsz: *mut usize,
            _dver: *mut u32,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_alloc_pool(
            _pool_type: u32,
            _size: usize,
            _buf: *mut *mut c_void,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_free_pool(_buf: *mut c_void) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_create_event(
            _ty: u32,
            _tpl: Tpl,
            _func: *mut c_void,
            _ctx: *mut c_void,
            _ev: *mut Event,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_set_timer(_ev: Event, _ty: u32, _time: u64) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_wait_event(
            _n: usize,
            _ev: *mut Event,
            _idx: *mut usize,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_event_op(_ev: Event) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_install_proto(
            _h: *mut Handle,
            _g: *const Guid,
            _it: u32,
            _i: *mut c_void,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_reinstall_proto(
            _h: Handle,
            _g: *const Guid,
            _o: *mut c_void,
            _n: *mut c_void,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_uninstall_proto(
            _h: Handle,
            _g: *const Guid,
            _i: *mut c_void,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_handle_proto(
            _h: Handle,
            _g: *const Guid,
            _i: *mut *mut c_void,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_reg_notify(
            _g: *const Guid,
            _ev: Event,
            _reg: *mut *mut c_void,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_locate_handle(
            _st: u32,
            _g: *const Guid,
            _k: *mut c_void,
            _bs: *mut usize,
            _b: *mut Handle,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_locate_dp(
            _g: *const Guid,
            _dp: *mut *const DevicePathProtocol,
            _dev: *mut Handle,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_install_cfg(_g: *const Guid, _t: *mut c_void) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_load_image(
            _bp: Boolean,
            _parent: Handle,
            _dp: *const DevicePathProtocol,
            _src: *const c_void,
            _sz: usize,
            _out: *mut Handle,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_start_image(
            _h: Handle,
            _eds: *mut usize,
            _ed: *mut *mut u16,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_exit(
            _h: Handle,
            _st: EfiStatus,
            _eds: usize,
            _ed: *mut u16,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_unload_image(_h: Handle) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_exit_bs(_h: Handle, _key: usize) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_mono(_cnt: *mut u64) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_stall(_us: usize) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_watchdog(
            _to: usize,
            _code: u64,
            _sz: usize,
            _data: *const u16,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_connect(
            _c: Handle,
            _d: *mut Handle,
            _r: *const DevicePathProtocol,
            _rec: Boolean,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_disconnect(
            _c: Handle,
            _d: Handle,
            _ch: Handle,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_open_proto(
            _h: Handle,
            _g: *const Guid,
            _i: *mut *mut c_void,
            _a: Handle,
            _c: Handle,
            _attr: u32,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_close_proto(
            _h: Handle,
            _g: *const Guid,
            _a: Handle,
            _c: Handle,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_open_proto_info(
            _h: Handle,
            _g: *const Guid,
            _eb: *mut *mut c_void,
            _ec: *mut usize,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_protos_per_handle(
            _h: Handle,
            _pb: *mut *mut *mut Guid,
            _cnt: *mut usize,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_locate_handle_buf(
            _st: u32,
            _g: *const Guid,
            _k: *mut c_void,
            _n: *mut usize,
            _b: *mut *mut Handle,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_locate_proto(
            _g: *const Guid,
            _reg: *mut c_void,
            _iface: *mut *mut c_void,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_crc32(
            _data: *const c_void,
            _sz: usize,
            _out: *mut u32,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_copy_mem(_dst: *mut c_void, _src: *const c_void, _len: usize) {}
        unsafe extern "efiapi" fn stub_set_mem(_buf: *mut c_void, _sz: usize, _val: u8) {}
        unsafe extern "efiapi" fn stub_create_event_ex(
            _ty: u32,
            _tpl: Tpl,
            _func: *mut c_void,
            _ctx: *const c_void,
            _grp: *const Guid,
            _ev: *mut Event,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }

        Self {
            hdr: TableHeader {
                signature: 0,
                revision: 0,
                header_size: size_of::<Self>() as u32,
                crc32: 0,
                reserved: 0,
            },
            raise_tpl: stub_raise_tpl,
            restore_tpl: stub_restore_tpl,
            allocate_pages: stub_alloc_pages,
            free_pages: stub_free_pages,
            get_memory_map: stub_get_mmap,
            allocate_pool: stub_alloc_pool,
            free_pool: stub_free_pool,
            create_event: stub_create_event,
            set_timer: stub_set_timer,
            wait_for_event: stub_wait_event,
            signal_event: stub_event_op,
            close_event: stub_event_op,
            check_event: stub_event_op,
            install_protocol_interface: stub_install_proto,
            reinstall_protocol_interface: stub_reinstall_proto,
            uninstall_protocol_interface: stub_uninstall_proto,
            handle_protocol: stub_handle_proto,
            reserved: ptr::null_mut(),
            register_protocol_notify: stub_reg_notify,
            locate_handle: stub_locate_handle,
            locate_device_path: stub_locate_dp,
            install_configuration_table: stub_install_cfg,
            load_image: stub_load_image,
            start_image: stub_start_image,
            exit: stub_exit,
            unload_image: stub_unload_image,
            exit_boot_services: stub_exit_bs,
            get_next_monotonic_count: stub_mono,
            stall: stub_stall,
            set_watchdog_timer: stub_watchdog,
            connect_controller: stub_connect,
            disconnect_controller: stub_disconnect,
            open_protocol: stub_open_proto,
            close_protocol: stub_close_proto,
            open_protocol_information: stub_open_proto_info,
            protocols_per_handle: stub_protos_per_handle,
            locate_handle_buffer: stub_locate_handle_buf,
            locate_protocol: stub_locate_proto,
            install_multiple_protocol_interfaces: ptr::null(),
            uninstall_multiple_protocol_interfaces: ptr::null(),
            calculate_crc32: stub_crc32,
            copy_mem: stub_copy_mem,
            set_mem: stub_set_mem,
            create_event_ex: stub_create_event_ex,
        }
    }
}

/// UEFI Simple File System Protocol (`EFI_SIMPLE_FILE_SYSTEM_PROTOCOL`,
/// `Protocol/SimpleFileSystem.h:79-87`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SimpleFileSystemProtocol {
    pub revision: u64,
    pub open_volume: unsafe extern "efiapi" fn(
        this: *mut SimpleFileSystemProtocol,
        root: *mut *mut FileProtocol,
    ) -> EfiStatus,
}

impl SimpleFileSystemProtocol {
    /// Returns a protocol table populated with a stub `open_volume` callback.
    #[must_use]
    pub const fn stub() -> Self {
        unsafe extern "efiapi" fn stub_open_volume(
            _this: *mut SimpleFileSystemProtocol,
            _root: *mut *mut FileProtocol,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }

        Self {
            revision: EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_REVISION,
            open_volume: stub_open_volume,
        }
    }
}

/// UEFI File Protocol revision 1 layout (`EFI_FILE_PROTOCOL`,
/// `Protocol/SimpleFileSystem.h:536-552`).
///
/// Keeping the 11-field revision 1 prefix (`88` bytes) avoids ever reading
/// past the end of revision 1 firmware instances that omit the revision 2
/// `*Ex` async fields while remaining ABI-compatible with revision 2 instances.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileProtocol {
    pub revision: u64,
    pub open: unsafe extern "efiapi" fn(
        this: *mut FileProtocol,
        new_handle: *mut *mut FileProtocol,
        file_name: *const u16,
        open_mode: u64,
        attributes: u64,
    ) -> EfiStatus,
    pub close: unsafe extern "efiapi" fn(this: *mut FileProtocol) -> EfiStatus,
    pub delete: unsafe extern "efiapi" fn(this: *mut FileProtocol) -> EfiStatus,
    pub read: unsafe extern "efiapi" fn(
        this: *mut FileProtocol,
        buffer_size: *mut usize,
        buffer: *mut c_void,
    ) -> EfiStatus,
    pub write: unsafe extern "efiapi" fn(
        this: *mut FileProtocol,
        buffer_size: *mut usize,
        buffer: *const c_void,
    ) -> EfiStatus,
    pub get_position:
        unsafe extern "efiapi" fn(this: *mut FileProtocol, position: *mut u64) -> EfiStatus,
    pub set_position:
        unsafe extern "efiapi" fn(this: *mut FileProtocol, position: u64) -> EfiStatus,
    pub get_info: unsafe extern "efiapi" fn(
        this: *mut FileProtocol,
        information_type: *const Guid,
        buffer_size: *mut usize,
        buffer: *mut c_void,
    ) -> EfiStatus,
    pub set_info: unsafe extern "efiapi" fn(
        this: *mut FileProtocol,
        information_type: *const Guid,
        buffer_size: usize,
        buffer: *const c_void,
    ) -> EfiStatus,
    pub flush: unsafe extern "efiapi" fn(this: *mut FileProtocol) -> EfiStatus,
}

impl FileProtocol {
    /// Returns a [`FileProtocol`] table populated with non-null `EFI_UNSUPPORTED`
    /// stub callbacks.
    #[must_use]
    pub const fn stub() -> Self {
        unsafe extern "efiapi" fn stub_open(
            _this: *mut FileProtocol,
            _new_handle: *mut *mut FileProtocol,
            _file_name: *const u16,
            _open_mode: u64,
            _attributes: u64,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_unary(_this: *mut FileProtocol) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_read(
            _this: *mut FileProtocol,
            _size: *mut usize,
            _buf: *mut c_void,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_write(
            _this: *mut FileProtocol,
            _size: *mut usize,
            _buf: *const c_void,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_get_pos(
            _this: *mut FileProtocol,
            _pos: *mut u64,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_set_pos(_this: *mut FileProtocol, _pos: u64) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_get_info(
            _this: *mut FileProtocol,
            _ty: *const Guid,
            _sz: *mut usize,
            _buf: *mut c_void,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_set_info(
            _this: *mut FileProtocol,
            _ty: *const Guid,
            _sz: usize,
            _buf: *const c_void,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }

        Self {
            revision: EFI_FILE_PROTOCOL_REVISION,
            open: stub_open,
            close: stub_unary,
            delete: stub_unary,
            read: stub_read,
            write: stub_write,
            get_position: stub_get_pos,
            set_position: stub_set_pos,
            get_info: stub_get_info,
            set_info: stub_set_info,
            flush: stub_unary,
        }
    }
}

/// UEFI Loaded Image Protocol (`EFI_LOADED_IMAGE_PROTOCOL`,
/// `Protocol/LoadedImage.h:49-78`).
///
/// Exact 96-byte x64 ABI layout matching `crate::efi::image_info::LoadedImageInfo`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LoadedImageProtocol {
    pub revision: u32,
    pub parent_handle: Handle,
    pub system_table: *mut SystemTable,
    pub device_handle: Handle,
    pub file_path: *mut DevicePathProtocol,
    pub reserved: *mut c_void,
    pub load_options_size: u32,
    pub load_options: *mut c_void,
    pub image_base: *mut c_void,
    pub image_size: u64,
    pub image_code_type: u32,
    pub image_data_type: u32,
    pub unload: Option<unsafe extern "efiapi" fn(image_handle: Handle) -> EfiStatus>,
}

impl LoadedImageProtocol {
    /// Returns a zeroed [`LoadedImageProtocol`] with all pointers null and `unload = None`.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            revision: 0,
            parent_handle: ptr::null_mut(),
            system_table: ptr::null_mut(),
            device_handle: ptr::null_mut(),
            file_path: ptr::null_mut(),
            reserved: ptr::null_mut(),
            load_options_size: 0,
            load_options: ptr::null_mut(),
            image_base: ptr::null_mut(),
            image_size: 0,
            image_code_type: 0,
            image_data_type: 0,
            unload: None,
        }
    }
}

/// UEFI PI Multiprocessor Services Protocol (`EFI_MP_SERVICES_PROTOCOL`,
/// `Protocol/MpService.h:620-628`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MpServicesProtocol {
    pub get_number_of_processors: unsafe extern "efiapi" fn(
        this: *mut MpServicesProtocol,
        number_of_processors: *mut usize,
        number_of_enabled_processors: *mut usize,
    ) -> EfiStatus,
    pub get_processor_info: unsafe extern "efiapi" fn(
        this: *mut MpServicesProtocol,
        processor_number: usize,
        processor_info_buffer: *mut c_void,
    ) -> EfiStatus,
    pub startup_all_aps: unsafe extern "efiapi" fn(
        this: *mut MpServicesProtocol,
        procedure: *mut c_void,
        single_thread: Boolean,
        wait_event: Event,
        timeout_in_microseconds: usize,
        procedure_argument: *mut c_void,
        failed_cpu_list: *mut *mut usize,
    ) -> EfiStatus,
    pub startup_this_ap: unsafe extern "efiapi" fn(
        this: *mut MpServicesProtocol,
        procedure: *mut c_void,
        processor_number: usize,
        wait_event: Event,
        timeout_in_microseconds: usize,
        procedure_argument: *mut c_void,
        finished: *mut Boolean,
    ) -> EfiStatus,
    pub switch_bsp: unsafe extern "efiapi" fn(
        this: *mut MpServicesProtocol,
        processor_number: usize,
        enable_old_bsp: Boolean,
    ) -> EfiStatus,
    pub enable_disable_ap: unsafe extern "efiapi" fn(
        this: *mut MpServicesProtocol,
        processor_number: usize,
        enable_ap: Boolean,
        health_flag: *const u32,
    ) -> EfiStatus,
    pub who_am_i: unsafe extern "efiapi" fn(
        this: *mut MpServicesProtocol,
        processor_number: *mut usize,
    ) -> EfiStatus,
}

impl MpServicesProtocol {
    /// Returns an [`MpServicesProtocol`] table populated with non-null
    /// `EFI_UNSUPPORTED` stub callbacks.
    #[must_use]
    pub const fn stub() -> Self {
        unsafe extern "efiapi" fn stub_get_num(
            _this: *mut MpServicesProtocol,
            _total: *mut usize,
            _enabled: *mut usize,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_get_info(
            _this: *mut MpServicesProtocol,
            _num: usize,
            _buf: *mut c_void,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_all_aps(
            _this: *mut MpServicesProtocol,
            _proc: *mut c_void,
            _single: Boolean,
            _ev: Event,
            _to: usize,
            _arg: *mut c_void,
            _failed: *mut *mut usize,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_this_ap(
            _this: *mut MpServicesProtocol,
            _proc: *mut c_void,
            _num: usize,
            _ev: Event,
            _to: usize,
            _arg: *mut c_void,
            _fin: *mut Boolean,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_switch(
            _this: *mut MpServicesProtocol,
            _num: usize,
            _enable_old: Boolean,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_enable_disable(
            _this: *mut MpServicesProtocol,
            _num: usize,
            _enable: Boolean,
            _health: *const u32,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }
        unsafe extern "efiapi" fn stub_who_am_i(
            _this: *mut MpServicesProtocol,
            _num: *mut usize,
        ) -> EfiStatus {
            EFI_UNSUPPORTED
        }

        Self {
            get_number_of_processors: stub_get_num,
            get_processor_info: stub_get_info,
            startup_all_aps: stub_all_aps,
            startup_this_ap: stub_this_ap,
            switch_bsp: stub_switch,
            enable_disable_ap: stub_enable_disable,
            who_am_i: stub_who_am_i,
        }
    }
}

/// Generic UEFI Device Path node header (`EFI_DEVICE_PATH_PROTOCOL`,
/// `Protocol/DevicePath.h:49-65`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevicePathProtocol {
    pub r#type: u8,
    pub sub_type: u8,
    pub length: [u8; 2],
}

impl DevicePathProtocol {
    /// Decodes the 16-bit little-endian total byte length of this node.
    #[must_use]
    #[inline]
    pub const fn node_length(self) -> usize {
        u16::from_le_bytes(self.length) as usize
    }

    /// Returns `true` when this node is an End-of-Hardware-Device-Path node
    /// terminating the entire device path (`Type == 0x7F`, `SubType == 0xFF`).
    #[must_use]
    #[inline]
    pub const fn is_end_entire(self) -> bool {
        self.r#type == END_DEVICE_PATH_TYPE && self.sub_type == END_ENTIRE_DEVICE_PATH_SUBTYPE
    }

    /// Returns a canonical 4-byte End-of-Hardware-Device-Path node
    /// (`[0x7F, 0xFF, 0x04, 0x00]`).
    #[must_use]
    #[inline]
    pub const fn end_entire() -> Self {
        Self {
            r#type: END_DEVICE_PATH_TYPE,
            sub_type: END_ENTIRE_DEVICE_PATH_SUBTYPE,
            length: [END_DEVICE_PATH_LENGTH as u8, 0],
        }
    }
}

/// Validates a serialized UEFI device path byte slice and returns the byte
/// offset of the End-of-Hardware-Device-Path node (`0x7F/0xFF`, length `4`),
/// i.e. the exact byte length of all preceding nodes.
///
/// Returns `None` if any node is truncated, has length `< 4`, extends beyond
/// `bytes`, has an End-Entire node whose length is not `4`, or lacks a
/// terminating End-Entire node within `bytes`.
#[must_use]
pub fn validated_device_path_prefix_len(bytes: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    loop {
        let header_end = offset.checked_add(END_DEVICE_PATH_LENGTH)?;
        if header_end > bytes.len() {
            return None;
        }

        let ty = bytes[offset];
        let sub_ty = bytes[offset + 1];
        let node_len = u16::from_le_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;

        if ty == END_DEVICE_PATH_TYPE && sub_ty == END_ENTIRE_DEVICE_PATH_SUBTYPE {
            if node_len != END_DEVICE_PATH_LENGTH {
                return None;
            }
            return Some(offset);
        }

        if node_len < END_DEVICE_PATH_LENGTH {
            return None;
        }
        let next = offset.checked_add(node_len)?;
        if next > bytes.len() {
            return None;
        }
        offset = next;
    }
}

/// Pure-Rust builder matching EDK2 `FileDevicePath` over a safe byte slice.
///
/// Copies all device path nodes from `device_path` up to (and excluding) the
/// End-of-Hardware-Device-Path node (`0x7F/0xFF`), appends a
/// `MEDIA_DEVICE_PATH (0x04) / MEDIA_FILEPATH_DP (0x04)` node carrying the
/// UTF-16LE `file_path_utf16_nul` string up to its first NUL plus a single
/// UTF-16LE NUL terminator (`[0x00, 0x00]`), and terminates the path with the
/// 4-byte End-of-Hardware-Device-Path node `[0x7F, 0xFF, 0x04, 0x00]`.
///
/// When `device_path` is `None`, constructs a standalone FilePath + End device
/// path (matching EDK2 `FileDevicePath(NULL, FileName)`).
///
/// Returns `None` if `device_path` is malformed, if the FilePath node length
/// exceeds `u16::MAX`, or if allocation fails.
#[must_use]
pub fn build_file_device_path_from_slice(
    device_path: Option<&[u8]>,
    file_path_utf16_nul: &[u16],
) -> Option<Vec<u8>> {
    let prefix = match device_path {
        Some(bytes) => {
            let prefix_len = validated_device_path_prefix_len(bytes)?;
            &bytes[..prefix_len]
        }
        None => &[],
    };

    let path_units = match file_path_utf16_nul.iter().position(|&unit| unit == 0) {
        Some(nul_idx) => &file_path_utf16_nul[..nul_idx],
        None => file_path_utf16_nul,
    };

    let path_bytes_with_nul = path_units.len().checked_add(1)?.checked_mul(2)?;
    let file_node_len = END_DEVICE_PATH_LENGTH.checked_add(path_bytes_with_nul)?;
    let file_node_len_u16 = u16::try_from(file_node_len).ok()?;

    let total_len = prefix
        .len()
        .checked_add(file_node_len)?
        .checked_add(END_DEVICE_PATH_LENGTH)?;

    let mut out = Vec::new();
    out.try_reserve_exact(total_len).ok()?;

    out.extend_from_slice(prefix);

    let len_le = file_node_len_u16.to_le_bytes();
    out.push(MEDIA_DEVICE_PATH);
    out.push(MEDIA_FILEPATH_DP);
    out.push(len_le[0]);
    out.push(len_le[1]);

    for &unit in path_units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&[0u8, 0u8]);

    out.extend_from_slice(&[
        END_DEVICE_PATH_TYPE,
        END_ENTIRE_DEVICE_PATH_SUBTYPE,
        END_DEVICE_PATH_LENGTH as u8,
        0u8,
    ]);

    debug_assert_eq!(out.len(), total_len);
    Some(out)
}

/// Builds a serialized UEFI File Device Path by copying prefix nodes from a
/// raw `EFI_DEVICE_PATH_PROTOCOL` pointer and appending a `FILEPATH_DEVICE_PATH`
/// node and End-of-Hardware-Device-Path terminator (matching EDK2 `FileDevicePath`).
///
/// If `device_path` is null, builds a standalone FilePath + End device path.
///
/// # Safety
/// - If `device_path` is null, this call is sound and performs no raw reads.
/// - If `device_path` is non-null, it must point into a single live, readable,
///   initialized allocation containing a valid sequence of UEFI device path
///   nodes terminated by an End-of-Hardware-Device-Path node (`0x7F/0xFF`,
///   length `4`), with no concurrent mutations during this call.
#[must_use]
pub unsafe fn build_file_device_path_bytes(
    device_path: *const DevicePathProtocol,
    file_path_utf16_nul: &[u16],
) -> Option<Vec<u8>> {
    if device_path.is_null() {
        return build_file_device_path_from_slice(None, file_path_utf16_nul);
    }

    let base = device_path.cast::<u8>();
    let mut offset = 0usize;
    let mut nodes = 0usize;

    loop {
        if nodes >= MAX_DEVICE_PATH_NODES {
            return None;
        }
        let header_end = offset.checked_add(END_DEVICE_PATH_LENGTH)?;
        if header_end > isize::MAX as usize {
            return None;
        }

        // SAFETY: Caller guarantees `base` points to a valid readable UEFI
        // device path sequence terminated by an End-Entire node within a
        // single live object; `u8` has alignment 1.
        let (ty, sub_ty, len_lo, len_hi) = unsafe {
            (
                ptr::read(base.add(offset)),
                ptr::read(base.add(offset + 1)),
                ptr::read(base.add(offset + 2)),
                ptr::read(base.add(offset + 3)),
            )
        };
        let node_len = u16::from_le_bytes([len_lo, len_hi]) as usize;

        if ty == END_DEVICE_PATH_TYPE && sub_ty == END_ENTIRE_DEVICE_PATH_SUBTYPE {
            if node_len != END_DEVICE_PATH_LENGTH {
                return None;
            }
            // SAFETY: `[base, base + header_end)` covers every visited node
            // through the validated End-Entire node inside the caller's live
            // allocation, and `header_end <= isize::MAX as usize`.
            let raw_slice = unsafe { slice::from_raw_parts(base, header_end) };
            return build_file_device_path_from_slice(Some(raw_slice), file_path_utf16_nul);
        }

        if node_len < END_DEVICE_PATH_LENGTH {
            return None;
        }
        let next = offset.checked_add(node_len)?;
        if next > isize::MAX as usize {
            return None;
        }
        offset = next;
        nodes += 1;
    }
}

// --- Compile-time ABI size and field-offset witnesses ---

const _: () = {
    assert!(size_of::<Guid>() == 16);
    assert!(align_of::<Guid>() == 4);
    assert!(offset_of!(Guid, data1) == 0);
    assert!(offset_of!(Guid, data2) == 4);
    assert!(offset_of!(Guid, data3) == 6);
    assert!(offset_of!(Guid, data4) == 8);

    assert!(size_of::<TableHeader>() == 24);
    assert!(align_of::<TableHeader>() == 8);
    assert!(offset_of!(TableHeader, signature) == 0);
    assert!(offset_of!(TableHeader, revision) == 8);
    assert!(offset_of!(TableHeader, header_size) == 12);
    assert!(offset_of!(TableHeader, crc32) == 16);
    assert!(offset_of!(TableHeader, reserved) == 20);

    assert!(size_of::<MemoryDescriptor>() == 40);
    assert!(align_of::<MemoryDescriptor>() == 8);
    assert!(offset_of!(MemoryDescriptor, r#type) == 0);
    assert!(offset_of!(MemoryDescriptor, physical_start) == 8);
    assert!(offset_of!(MemoryDescriptor, virtual_start) == 16);
    assert!(offset_of!(MemoryDescriptor, number_of_pages) == 24);
    assert!(offset_of!(MemoryDescriptor, attribute) == 32);
    assert!(EFI_MEMORY_DESCRIPTOR_VERSION == 1);

    assert!(size_of::<DevicePathProtocol>() == 4);
    assert!(align_of::<DevicePathProtocol>() == 1);
    assert!(offset_of!(DevicePathProtocol, r#type) == 0);
    assert!(offset_of!(DevicePathProtocol, sub_type) == 1);
    assert!(offset_of!(DevicePathProtocol, length) == 2);
};

#[cfg(target_pointer_width = "64")]
const _: () = {
    // SimpleTextOutputProtocol (`Protocol/SimpleTextOut.h:393-411`)
    assert!(size_of::<SimpleTextOutputProtocol>() == 80);
    assert!(align_of::<SimpleTextOutputProtocol>() == 8);
    assert!(offset_of!(SimpleTextOutputProtocol, reset) == 0);
    assert!(offset_of!(SimpleTextOutputProtocol, output_string) == 8);
    assert!(offset_of!(SimpleTextOutputProtocol, test_string) == 16);
    assert!(offset_of!(SimpleTextOutputProtocol, query_mode) == 24);
    assert!(offset_of!(SimpleTextOutputProtocol, set_mode) == 32);
    assert!(offset_of!(SimpleTextOutputProtocol, set_attribute) == 40);
    assert!(offset_of!(SimpleTextOutputProtocol, clear_screen) == 48);
    assert!(offset_of!(SimpleTextOutputProtocol, set_cursor_position) == 56);
    assert!(offset_of!(SimpleTextOutputProtocol, enable_cursor) == 64);
    assert!(offset_of!(SimpleTextOutputProtocol, mode) == 72);

    // SystemTable (`UefiSpec.h:1963-2024`)
    assert!(size_of::<SystemTable>() == 120);
    assert!(align_of::<SystemTable>() == 8);
    assert!(offset_of!(SystemTable, hdr) == 0);
    assert!(offset_of!(SystemTable, firmware_vendor) == 24);
    assert!(offset_of!(SystemTable, firmware_revision) == 32);
    assert!(offset_of!(SystemTable, console_in_handle) == 40);
    assert!(offset_of!(SystemTable, con_in) == 48);
    assert!(offset_of!(SystemTable, console_out_handle) == 56);
    assert!(offset_of!(SystemTable, con_out) == 64);
    assert!(offset_of!(SystemTable, standard_error_handle) == 72);
    assert!(offset_of!(SystemTable, std_err) == 80);
    assert!(offset_of!(SystemTable, runtime_services) == 88);
    assert!(offset_of!(SystemTable, boot_services) == 96);
    assert!(offset_of!(SystemTable, number_of_table_entries) == 104);
    assert!(offset_of!(SystemTable, configuration_table) == 112);

    // RuntimeServices prefix through SetVariable (UEFI 2.10 Section 4.5)
    assert!(size_of::<Option<SetVariableFn>>() == 8);
    assert!(align_of::<RuntimeServices>() == 8);
    assert!(offset_of!(RuntimeServices, hdr) == 0x00);
    assert!(offset_of!(RuntimeServices, get_time) == 0x18);
    assert!(offset_of!(RuntimeServices, get_variable) == 0x48);
    assert!(offset_of!(RuntimeServices, get_next_variable_name) == 0x50);
    assert!(offset_of!(RuntimeServices, set_variable) == 0x58);

    // BootServices (`UefiSpec.h:1850-1943`)
    assert!(size_of::<BootServices>() == 376);
    assert!(align_of::<BootServices>() == 8);
    assert!(offset_of!(BootServices, hdr) == 0);
    assert!(offset_of!(BootServices, raise_tpl) == 24);
    assert!(offset_of!(BootServices, restore_tpl) == 32);
    assert!(offset_of!(BootServices, allocate_pages) == 40);
    assert!(offset_of!(BootServices, free_pages) == 48);
    assert!(offset_of!(BootServices, get_memory_map) == 56);
    assert!(offset_of!(BootServices, allocate_pool) == 64);
    assert!(offset_of!(BootServices, free_pool) == 72);
    assert!(offset_of!(BootServices, create_event) == 80);
    assert!(offset_of!(BootServices, set_timer) == 88);
    assert!(offset_of!(BootServices, wait_for_event) == 96);
    assert!(offset_of!(BootServices, signal_event) == 104);
    assert!(offset_of!(BootServices, close_event) == 112);
    assert!(offset_of!(BootServices, check_event) == 120);
    assert!(offset_of!(BootServices, install_protocol_interface) == 128);
    assert!(offset_of!(BootServices, reinstall_protocol_interface) == 136);
    assert!(offset_of!(BootServices, uninstall_protocol_interface) == 144);
    assert!(offset_of!(BootServices, handle_protocol) == 152);
    assert!(offset_of!(BootServices, reserved) == 160);
    assert!(offset_of!(BootServices, register_protocol_notify) == 168);
    assert!(offset_of!(BootServices, locate_handle) == 176);
    assert!(offset_of!(BootServices, locate_device_path) == 184);
    assert!(offset_of!(BootServices, install_configuration_table) == 192);
    assert!(offset_of!(BootServices, load_image) == 200);
    assert!(offset_of!(BootServices, start_image) == 208);
    assert!(offset_of!(BootServices, exit) == 216);
    assert!(offset_of!(BootServices, unload_image) == 224);
    assert!(offset_of!(BootServices, exit_boot_services) == 232);
    assert!(offset_of!(BootServices, get_next_monotonic_count) == 240);
    assert!(offset_of!(BootServices, stall) == 248);
    assert!(offset_of!(BootServices, set_watchdog_timer) == 256);
    assert!(offset_of!(BootServices, connect_controller) == 264);
    assert!(offset_of!(BootServices, disconnect_controller) == 272);
    assert!(offset_of!(BootServices, open_protocol) == 280);
    assert!(offset_of!(BootServices, close_protocol) == 288);
    assert!(offset_of!(BootServices, open_protocol_information) == 296);
    assert!(offset_of!(BootServices, protocols_per_handle) == 304);
    assert!(offset_of!(BootServices, locate_handle_buffer) == 312);
    assert!(offset_of!(BootServices, locate_protocol) == 320);
    assert!(offset_of!(BootServices, install_multiple_protocol_interfaces) == 328);
    assert!(offset_of!(BootServices, uninstall_multiple_protocol_interfaces) == 336);
    assert!(offset_of!(BootServices, calculate_crc32) == 344);
    assert!(offset_of!(BootServices, copy_mem) == 352);
    assert!(offset_of!(BootServices, set_mem) == 360);
    assert!(offset_of!(BootServices, create_event_ex) == 368);

    // SimpleFileSystemProtocol (`Protocol/SimpleFileSystem.h:79-87`)
    assert!(size_of::<SimpleFileSystemProtocol>() == 16);
    assert!(align_of::<SimpleFileSystemProtocol>() == 8);
    assert!(offset_of!(SimpleFileSystemProtocol, revision) == 0);
    assert!(offset_of!(SimpleFileSystemProtocol, open_volume) == 8);

    // FileProtocol rev 1 (`Protocol/SimpleFileSystem.h:536-552`)
    assert!(size_of::<FileProtocol>() == 88);
    assert!(align_of::<FileProtocol>() == 8);
    assert!(offset_of!(FileProtocol, revision) == 0);
    assert!(offset_of!(FileProtocol, open) == 8);
    assert!(offset_of!(FileProtocol, close) == 16);
    assert!(offset_of!(FileProtocol, delete) == 24);
    assert!(offset_of!(FileProtocol, read) == 32);
    assert!(offset_of!(FileProtocol, write) == 40);
    assert!(offset_of!(FileProtocol, get_position) == 48);
    assert!(offset_of!(FileProtocol, set_position) == 56);
    assert!(offset_of!(FileProtocol, get_info) == 64);
    assert!(offset_of!(FileProtocol, set_info) == 72);
    assert!(offset_of!(FileProtocol, flush) == 80);

    // LoadedImageProtocol (`Protocol/LoadedImage.h:49-78`)
    assert!(size_of::<LoadedImageProtocol>() == 96);
    assert!(align_of::<LoadedImageProtocol>() == 8);
    assert!(offset_of!(LoadedImageProtocol, revision) == 0);
    assert!(offset_of!(LoadedImageProtocol, parent_handle) == 8);
    assert!(offset_of!(LoadedImageProtocol, system_table) == 16);
    assert!(offset_of!(LoadedImageProtocol, device_handle) == 24);
    assert!(offset_of!(LoadedImageProtocol, file_path) == 32);
    assert!(offset_of!(LoadedImageProtocol, reserved) == 40);
    assert!(offset_of!(LoadedImageProtocol, load_options_size) == 48);
    assert!(offset_of!(LoadedImageProtocol, load_options) == 56);
    assert!(offset_of!(LoadedImageProtocol, image_base) == 64);
    assert!(offset_of!(LoadedImageProtocol, image_size) == 72);
    assert!(offset_of!(LoadedImageProtocol, image_code_type) == 80);
    assert!(offset_of!(LoadedImageProtocol, image_data_type) == 84);
    assert!(offset_of!(LoadedImageProtocol, unload) == 88);

    // MpServicesProtocol (`Protocol/MpService.h:620-628`)
    assert!(size_of::<MpServicesProtocol>() == 56);
    assert!(align_of::<MpServicesProtocol>() == 8);
    assert!(offset_of!(MpServicesProtocol, get_number_of_processors) == 0);
    assert!(offset_of!(MpServicesProtocol, get_processor_info) == 8);
    assert!(offset_of!(MpServicesProtocol, startup_all_aps) == 16);
    assert!(offset_of!(MpServicesProtocol, startup_this_ap) == 24);
    assert!(offset_of!(MpServicesProtocol, switch_bsp) == 32);
    assert!(offset_of!(MpServicesProtocol, enable_disable_ap) == 40);
    assert!(offset_of!(MpServicesProtocol, who_am_i) == 48);
};

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn abi_layouts_and_guids_match_edk2_headers() {
        assert_eq!(MEMORY_TYPE_RESERVED, 0);
        assert_eq!(MEMORY_TYPE_LOADER_DATA, 2);
        assert_eq!(MEMORY_TYPE_RUNTIME_SERVICES_DATA, 6);
        assert_eq!(MEMORY_TYPE_CONVENTIONAL, 7);
        assert_eq!(MEMORY_TYPE_ACPI_RECLAIM, 9);
        assert_eq!(MEMORY_TYPE_MMIO, 11);
        assert_eq!(MEMORY_TYPE_MMIO_PORT_SPACE, 12);
        assert_eq!(EFI_MEMORY_DESCRIPTOR_VERSION, 1);
        assert_eq!(ALLOCATE_ANY_PAGES, 0);
        assert_eq!(LOCATE_BY_PROTOCOL, 2);

        assert_eq!(size_of::<Guid>(), 16);
        assert_eq!(size_of::<TableHeader>(), 24);
        assert_eq!(size_of::<MemoryDescriptor>(), 40);
        assert_eq!(align_of::<MemoryDescriptor>(), 8);
        assert_eq!(offset_of!(MemoryDescriptor, r#type), 0);
        assert_eq!(offset_of!(MemoryDescriptor, physical_start), 8);
        assert_eq!(offset_of!(MemoryDescriptor, virtual_start), 16);
        assert_eq!(offset_of!(MemoryDescriptor, number_of_pages), 24);
        assert_eq!(offset_of!(MemoryDescriptor, attribute), 32);
        assert_eq!(size_of::<DevicePathProtocol>(), 4);
        assert_eq!(align_of::<DevicePathProtocol>(), 1);

        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<SystemTable>(), 120);
            assert_eq!(offset_of!(SystemTable, con_out), 0x40);
            assert_eq!(offset_of!(SystemTable, boot_services), 0x60);

            assert_eq!(size_of::<BootServices>(), 376);
            assert_eq!(offset_of!(BootServices, allocate_pages), 0x28);
            assert_eq!(offset_of!(BootServices, free_pages), 0x30);
            assert_eq!(offset_of!(BootServices, allocate_pool), 0x40);
            assert_eq!(offset_of!(BootServices, free_pool), 0x48);
            assert_eq!(offset_of!(BootServices, handle_protocol), 0x98);
            assert_eq!(offset_of!(BootServices, load_image), 0xC8);
            assert_eq!(offset_of!(BootServices, start_image), 0xD0);
            assert_eq!(offset_of!(BootServices, exit_boot_services), 0xE8);
            assert_eq!(offset_of!(BootServices, locate_handle_buffer), 0x138);
            assert_eq!(offset_of!(BootServices, locate_protocol), 0x140);

            assert_eq!(size_of::<SimpleTextOutputProtocol>(), 80);
            assert_eq!(offset_of!(SimpleTextOutputProtocol, output_string), 8);

            assert_eq!(size_of::<SimpleFileSystemProtocol>(), 16);
            assert_eq!(offset_of!(SimpleFileSystemProtocol, open_volume), 8);

            assert_eq!(size_of::<FileProtocol>(), 88);
            assert_eq!(offset_of!(FileProtocol, open), 8);
            assert_eq!(offset_of!(FileProtocol, get_info), 64);
            assert_eq!(offset_of!(FileProtocol, flush), 80);

            assert_eq!(size_of::<LoadedImageProtocol>(), 96);
            assert_eq!(offset_of!(LoadedImageProtocol, device_handle), 24);
            assert_eq!(offset_of!(LoadedImageProtocol, image_base), 64);
            assert_eq!(offset_of!(LoadedImageProtocol, image_size), 72);
            assert_eq!(offset_of!(LoadedImageProtocol, unload), 88);

            assert_eq!(size_of::<MpServicesProtocol>(), 56);
            assert_eq!(offset_of!(MpServicesProtocol, get_number_of_processors), 0);
        }

        // Verify all five EDK2 GUIDs are pairwise distinct and match header goldens.
        assert_eq!(
            SIMPLE_FILE_SYSTEM_PROTOCOL_GUID,
            Guid::new(
                0x964e_5b22,
                0x6459,
                0x11d2,
                [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]
            )
        );
        assert_eq!(
            FILE_INFO_GUID,
            Guid::new(
                0x0957_6e92,
                0x6d3f,
                0x11d2,
                [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]
            )
        );
        assert_eq!(
            LOADED_IMAGE_PROTOCOL_GUID,
            Guid::new(
                0x5b1b_31a1,
                0x9562,
                0x11d2,
                [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]
            )
        );
        assert_eq!(
            MP_SERVICES_PROTOCOL_GUID,
            Guid::new(
                0x3fdd_a605,
                0xa76e,
                0x4f46,
                [0xad, 0x29, 0x12, 0xf4, 0x53, 0x1b, 0x3d, 0x08]
            )
        );
        assert_eq!(
            DEVICE_PATH_PROTOCOL_GUID,
            Guid::new(
                0x0957_6e91,
                0x6d3f,
                0x11d2,
                [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]
            )
        );
        assert_ne!(FILE_INFO_GUID, DEVICE_PATH_PROTOCOL_GUID);
    }

    #[test]
    fn build_file_device_path_appends_media_node_and_end_node() {
        // Two-node device prefix (ACPI 12B + PCI 6B) followed by End-Entire (4B) + ignored tail.
        let prefix_with_end: [u8; 25] = [
            // Node 0: ACPI (type=0x02, sub=0x01, len=12)
            0x02, 0x01, 0x0C, 0x00, 0xD0, 0x41, 0x03, 0x0A, 0x00, 0x00, 0x00, 0x00,
            // Node 1: PCI (type=0x01, sub=0x01, len=6)
            0x01, 0x01, 0x06, 0x00, 0x00, 0x1F,
            // End-of-Hardware-Device-Path (0x7F, 0xFF, len=4)
            0x7F, 0xFF, 0x04, 0x00,
            // Trailing bytes past End node (must not be copied)
            0xDE, 0xAD, 0xBE,
        ];

        // Path: "\a\0" (NUL-terminated)
        let path_nul: [u16; 3] = [b'\\' as u16, b'a' as u16, 0];
        let built = build_file_device_path_from_slice(Some(&prefix_with_end), &path_nul)
            .expect("valid prefix and path must build");

        // Expected: 18B prefix + 10B FilePath node (4B hdr + 3*2B UTF-16LE incl NUL) + 4B End = 32B
        let expected: [u8; 32] = [
            0x02, 0x01, 0x0C, 0x00, 0xD0, 0x41, 0x03, 0x0A, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x01, 0x06, 0x00, 0x00, 0x1F,
            // MEDIA_DEVICE_PATH (0x04) / MEDIA_FILEPATH_DP (0x04) / len = 10 (0x000A)
            0x04, 0x04, 0x0A, 0x00,
            // L"\\a\0" in UTF-16LE
            b'\\', 0x00, b'a', 0x00, 0x00, 0x00,
            // End-Entire node
            0x7F, 0xFF, 0x04, 0x00,
        ];
        assert_eq!(built.as_slice(), &expected[..]);
        assert_eq!(validated_device_path_prefix_len(&built), Some(28));

        // Raw pointer entry point produces identical bytes (including at odd unaligned offset).
        #[repr(align(16))]
        struct Aligned([u8; 32]);
        let mut backing = Aligned([0xEEu8; 32]);
        backing.0[1..1 + prefix_with_end.len()].copy_from_slice(&prefix_with_end);
        let raw_dp = backing.0[1..].as_ptr().cast::<DevicePathProtocol>();
        // SAFETY: `raw_dp` points to a valid End-terminated device path inside `backing`.
        let built_raw = unsafe { build_file_device_path_bytes(raw_dp, &path_nul) }
            .expect("raw pointer builder must succeed");
        assert_eq!(built_raw, built);

        // Null pointer / None prefix produces standalone FilePath + End node.
        // SAFETY: Null `device_path` is explicitly permitted.
        let standalone = unsafe { build_file_device_path_bytes(ptr::null(), &[b'x' as u16]) }
            .expect("standalone path without trailing NUL must append single NUL");
        assert_eq!(
            standalone.as_slice(),
            &[
                0x04, 0x04, 0x08, 0x00, b'x', 0x00, 0x00, 0x00, 0x7F, 0xFF, 0x04, 0x00
            ]
        );

        // Embedded NUL stops at the first NUL (EDK2 StrSize parity).
        let embedded = build_file_device_path_from_slice(
            Some(&[0x7F, 0xFF, 0x04, 0x00]),
            &[b'b' as u16, 0, b'c' as u16, 0],
        )
        .expect("bare end node + embedded NUL must build");
        assert_eq!(
            embedded.as_slice(),
            &[
                0x04, 0x04, 0x08, 0x00, b'b', 0x00, 0x00, 0x00, 0x7F, 0xFF, 0x04, 0x00
            ]
        );
    }

    #[test]
    fn build_file_device_path_rejects_malformed_prefix_and_overflow() {
        let valid_path: [u16; 2] = [b'a' as u16, 0];

        // Empty / truncated / unterminated / zero-length / bad-end-length prefixes must fail.
        assert_eq!(build_file_device_path_from_slice(Some(&[]), &valid_path), None);
        assert_eq!(
            build_file_device_path_from_slice(Some(&[0x7F, 0xFF, 0x04]), &valid_path),
            None
        );
        // Zero-length node must be rejected (no infinite loop).
        assert_eq!(
            build_file_device_path_from_slice(
                Some(&[0x01, 0x01, 0x00, 0x00, 0x7F, 0xFF, 0x04, 0x00]),
                &valid_path,
            ),
            None
        );
        // Node length < 4 must be rejected.
        assert_eq!(
            build_file_device_path_from_slice(
                Some(&[0x01, 0x01, 0x03, 0x00, 0x7F, 0xFF, 0x04, 0x00]),
                &valid_path,
            ),
            None
        );
        // Node length exceeding slice bounds must be rejected.
        assert_eq!(
            build_file_device_path_from_slice(
                Some(&[0x01, 0x01, 0x20, 0x00, 0x7F, 0xFF, 0x04, 0x00]),
                &valid_path,
            ),
            None
        );
        // End-Entire node with invalid length (!= 4) must be rejected.
        assert_eq!(
            build_file_device_path_from_slice(Some(&[0x7F, 0xFF, 0x06, 0x00, 0, 0]), &valid_path),
            None
        );
        // End-Instance node without End-Entire terminator must be rejected.
        assert_eq!(
            build_file_device_path_from_slice(Some(&[0x7F, 0x01, 0x04, 0x00]), &valid_path),
            None
        );

        // Positive control: valid node followed by End-Entire succeeds.
        assert!(
            build_file_device_path_from_slice(
                Some(&[0x01, 0x01, 0x06, 0x00, 0x00, 0x01, 0x7F, 0xFF, 0x04, 0x00]),
                &valid_path,
            )
            .is_some()
        );

        // Overlong path (> (u16::MAX - 4) / 2 - 1 = 32764 code units) must fail cleanly
        // rather than silently truncating the 16-bit node length.
        let mut too_long = vec![b'a' as u16; 32766];
        too_long[32765] = 0;
        assert_eq!(build_file_device_path_from_slice(None, &too_long), None);

        // Exact maximum path (32764 units + NUL = 32765 units = 65530 bytes; +4 hdr = 65534 <= 65535).
        let mut max_valid = vec![b'a' as u16; 32765];
        max_valid[32764] = 0;
        let max_built = build_file_device_path_from_slice(None, &max_valid)
            .expect("maximum 65534-byte FilePath node must succeed");
        assert_eq!(max_built.len(), 65534 + 4);
        assert_eq!(u16::from_le_bytes([max_built[2], max_built[3]]), 65534);
    }
}
