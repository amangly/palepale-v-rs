//! Pure-Rust UEFI DXE loader orchestration replacing the C `JonasDxe` driver.
//!
//! Reuses `uefi_boot::efi::{init_tables, boot_services, system_table, image_handle,
//! file::{File, FileAttr, FileMode, FileSystem}, image::Image, raw, status::EfiStatus}`
//! and `uefi_boot::uefi_log!`, paired with [`crate::fat32`] and
//! [`crate::pe32plus_map`].
//!
//! Flow:
//! 1. Register a one-shot `EFI_EVENT_GROUP_READY_TO_BOOT` callback (falling back
//!    to immediate synchronous execution if `CreateEventEx` fails) and return
//!    `EFI_SUCCESS` so DXE Core keeps this driver resident.
//! 2. Enumerate `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` handles and validate each
//!    volume's FAT32 BPB (`CountofClusters >= 65525`).
//! 3. Open `\EFI\BOOT\jonas.efi` read-only first as an existence check, close
//!    that handle, reopen read+write+create (`FileMode::ALL`) so an optional
//!    delete-after-read step works, and read all bytes via `File::read_all()`
//!    (chunked 64 KiB loop until EOF).
//! 4. Validate and map the PE32+ image with [`crate::pe32plus_map`] into
//!    `EfiBootServicesCode` pages with `DIR64` relocations and W^X attributes
//!    via `EFI_MEMORY_ATTRIBUTE_PROTOCOL` (never firmware `LoadImage`/`StartImage`).
//! 5. Close all file handles and free the raw file buffer strictly before
//!    installing a fresh `EFI_LOADED_IMAGE_PROTOCOL` on a new child handle and
//!    invoking the mapped entry point directly.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::{size_of, transmute};
use core::ptr;
#[cfg(not(feature = "simple"))]
use core::slice;

#[cfg(not(feature = "simple"))]
use uefi_boot::efi::file::File;
use uefi_boot::efi::file::{FileAttr, FileMode, FileSystem};
#[cfg(not(feature = "simple"))]
use uefi_boot::efi::image::Image;
#[cfg(not(feature = "simple"))]
use uefi_boot::efi::raw::DEVICE_PATH_PROTOCOL_GUID;
use uefi_boot::efi::raw::{
    BootServices, DevicePathProtocol, EFI_INVALID_PARAMETER, EFI_LOADED_IMAGE_PROTOCOL_REVISION,
    EFI_UNSUPPORTED, END_DEVICE_PATH_LENGTH, END_DEVICE_PATH_TYPE, END_ENTIRE_DEVICE_PATH_SUBTYPE,
    Event, LOADED_IMAGE_PROTOCOL_GUID, LOCATE_BY_PROTOCOL, LoadedImageProtocol, MEDIA_DEVICE_PATH,
    MEDIA_FILEPATH_DP, MEMORY_TYPE_BOOT_SERVICES_CODE, MEMORY_TYPE_BOOT_SERVICES_DATA,
    SIMPLE_FILE_SYSTEM_PROTOCOL_GUID, SimpleFileSystemProtocol, SystemTable,
    build_file_device_path_from_slice,
};
use uefi_boot::efi::status::EfiStatus;
use uefi_boot::efi::{Handle, boot_services, image_handle, init_tables, system_table};
#[cfg(not(feature = "simple"))]
use uefi_boot::uefi_log;

#[cfg(not(feature = "simple"))]
use crate::efi_ext::EFI_MEDIA_CHANGED;
use crate::efi_ext::{
    EFI_ACCESS_DENIED, EFI_EVENT_GROUP_READY_TO_BOOT_GUID, EFI_LOAD_ERROR, EFI_NATIVE_INTERFACE,
    EFI_NOT_READY, EFI_OPEN_PROTOCOL_GET_PROTOCOL, EFI_WRITE_PROTECTED, EVT_NOTIFY_SIGNAL,
    MEMORY_ATTRIBUTE_PROTOCOL_GUID, MemoryAttributeProtocol, SyncCell, TPL_CALLBACK,
    validate_system_table,
};
#[cfg(not(feature = "simple"))]
use crate::fat32;
use crate::pe32plus_map::{
    DEFAULT_MAX_FILE_SIZE, MappedImage, PePolicy, map_pe32plus, release_mapped_image,
    validate_pe32plus,
};

/// NUL-terminated UTF-16LE payload path: `\EFI\BOOT\jonas.efi\0`.
pub const TARGET_PATH_UTF16: &[u16] = &[
    b'\\' as u16,
    b'E' as u16,
    b'F' as u16,
    b'I' as u16,
    b'\\' as u16,
    b'B' as u16,
    b'O' as u16,
    b'O' as u16,
    b'T' as u16,
    b'\\' as u16,
    b'j' as u16,
    b'o' as u16,
    b'n' as u16,
    b'a' as u16,
    b's' as u16,
    b'.' as u16,
    b'e' as u16,
    b'f' as u16,
    b'i' as u16,
    0,
];

/// NUL-terminated UTF-16LE disable sentinel path: `\EFI\BOOT\jonas.off\0`.
pub const DISABLE_PATH_UTF16: &[u16] = &[
    b'\\' as u16,
    b'E' as u16,
    b'F' as u16,
    b'I' as u16,
    b'\\' as u16,
    b'B' as u16,
    b'O' as u16,
    b'O' as u16,
    b'T' as u16,
    b'\\' as u16,
    b'j' as u16,
    b'o' as u16,
    b'n' as u16,
    b'a' as u16,
    b's' as u16,
    b'.' as u16,
    b'o' as u16,
    b'f' as u16,
    b'f' as u16,
    0,
];

/// Maximum device-path byte length inspected for volume keys / self-skip matching.
const MAX_DP_BYTES: usize = 1024;

/// Whether the payload file should be deleted after reading.
#[cfg(not(feature = "simple"))]
const DELETE_AFTER_READ: bool = cfg!(feature = "delete-payload");

/// UEFI image entry-point calling convention (`EFI_IMAGE_ENTRY_POINT`).
pub type EfiImageEntryPoint =
    unsafe extern "efiapi" fn(image_handle: Handle, system_table: *mut SystemTable) -> EfiStatus;

/// One-shot ReadyToBoot dispatch state (single-core BSP).
struct DispatchState {
    dispatched: bool,
    rtb_event: Event,
}

static DISPATCH_STATE: SyncCell<DispatchState> = SyncCell::new(DispatchState {
    dispatched: false,
    rtb_event: ptr::null_mut(),
});

/// RAII guard releasing a UEFI `AllocatePool` / `LocateHandleBuffer` buffer.
struct PoolGuard {
    bs: *mut BootServices,
    ptr: *mut c_void,
}

impl PoolGuard {
    fn disarm(&mut self) -> *mut c_void {
        let p = self.ptr;
        self.ptr = ptr::null_mut();
        p
    }
}

impl Drop for PoolGuard {
    fn drop(&mut self) {
        if !self.bs.is_null() && !self.ptr.is_null() {
            // SAFETY: `self.ptr` was allocated on `self.bs` and has not been freed.
            unsafe {
                let free_pool = ptr::addr_of!((*self.bs).free_pool).read();
                let _ = free_pool(self.ptr);
            }
        }
    }
}

#[inline]
const fn ascii_fold_lower_u16(ch: u16) -> u16 {
    if ch >= b'A' as u16 && ch <= b'Z' as u16 {
        ch + (b'a' as u16 - b'A' as u16)
    } else {
        ch
    }
}

/// Checks whether a serialized UEFI FilePath device path matches `target_utf16_nul`
/// (ASCII case-insensitive), matching `jonas_filepath_dp_matches_target`.
#[must_use]
pub fn filepath_dp_bytes_match_target(dp_bytes: &[u8], target_utf16_nul: &[u16]) -> bool {
    let target = match target_utf16_nul.iter().position(|&c| c == 0) {
        Some(idx) => &target_utf16_nul[..idx],
        None => target_utf16_nul,
    };
    if target.is_empty() || dp_bytes.len() < END_DEVICE_PATH_LENGTH {
        return false;
    }

    let mut offset = 0usize;
    let mut matched = 0usize;
    let mut saw_filepath = false;

    loop {
        let Some(hdr_end) = offset.checked_add(END_DEVICE_PATH_LENGTH) else {
            return false;
        };
        if hdr_end > dp_bytes.len() || hdr_end > MAX_DP_BYTES {
            return false;
        }

        let ty = dp_bytes[offset];
        let sub_ty = dp_bytes[offset + 1];
        let node_len = u16::from_le_bytes([dp_bytes[offset + 2], dp_bytes[offset + 3]]) as usize;
        if node_len < END_DEVICE_PATH_LENGTH {
            return false;
        }
        let Some(next) = offset.checked_add(node_len) else {
            return false;
        };
        if next > dp_bytes.len() || next > MAX_DP_BYTES {
            return false;
        }

        if ty == END_DEVICE_PATH_TYPE && sub_ty == END_ENTIRE_DEVICE_PATH_SUBTYPE {
            return saw_filepath && matched == target.len();
        }
        if ty != MEDIA_DEVICE_PATH || sub_ty != MEDIA_FILEPATH_DP {
            return false;
        }

        let payload = &dp_bytes[hdr_end..next];
        if payload.len() < 2 || (payload.len() & 1) != 0 {
            return false;
        }
        let u16_count = payload.len() / 2;
        let last_ch = u16::from_le_bytes([payload[payload.len() - 2], payload[payload.len() - 1]]);
        if last_ch != 0 {
            return false;
        }
        let str_chars = u16_count - 1;
        if str_chars == 0 {
            return false;
        }

        if saw_filepath && matched > 0 && matched < target.len() {
            let first_ch = u16::from_le_bytes([payload[0], payload[1]]);
            if target[matched - 1] != b'\\' as u16 && first_ch != b'\\' as u16 {
                if target[matched] != b'\\' as u16 {
                    return false;
                }
                matched += 1;
            }
        }

        if str_chars > target.len() - matched {
            return false;
        }

        for i in 0..str_chars {
            let ch = u16::from_le_bytes([payload[i * 2], payload[i * 2 + 1]]);
            if ch == 0 {
                return false;
            }
            if ascii_fold_lower_u16(ch) != ascii_fold_lower_u16(target[matched]) {
                return false;
            }
            matched += 1;
        }

        saw_filepath = true;
        offset = next;
    }
}

/// Copies a live UEFI `EFI_DEVICE_PATH_PROTOCOL` into a bounded `Vec<u8>`.
#[cfg(not(feature = "simple"))]
unsafe fn copy_device_path_bytes(dp: *const DevicePathProtocol) -> Option<Vec<u8>> {
    if dp.is_null() {
        return None;
    }
    let base = dp.cast::<u8>();
    let mut offset = 0usize;
    loop {
        let hdr_end = offset.checked_add(END_DEVICE_PATH_LENGTH)?;
        if hdr_end > MAX_DP_BYTES {
            return None;
        }
        // SAFETY: Caller guarantees `dp` points to a valid End-terminated UEFI device path.
        let (ty, sub_ty, lo, hi) = unsafe {
            (
                ptr::read(base.add(offset)),
                ptr::read(base.add(offset + 1)),
                ptr::read(base.add(offset + 2)),
                ptr::read(base.add(offset + 3)),
            )
        };
        let node_len = u16::from_le_bytes([lo, hi]) as usize;
        if node_len < END_DEVICE_PATH_LENGTH {
            return None;
        }
        let next = offset.checked_add(node_len)?;
        if next > MAX_DP_BYTES {
            return None;
        }
        offset = next;
        if ty == END_DEVICE_PATH_TYPE && sub_ty == END_ENTIRE_DEVICE_PATH_SUBTYPE {
            // SAFETY: `[base, base + offset)` spans the validated End-terminated device path.
            let raw_slice = unsafe { slice::from_raw_parts(base, offset) };
            let mut out = Vec::new();
            out.try_reserve_exact(offset).ok()?;
            out.extend_from_slice(raw_slice);
            return Some(out);
        }
    }
}

/// Injectable file-read core implementing Requirement 2:
/// 1. Open `path` with `FileMode::READ` first as an existence check (never
///    creating a missing file) and reject directories.
/// 2. Close/drop that probe handle.
/// 3. Reopen `path` with `FileMode::ALL` (`READ | WRITE | CREATE`) so a
///    delete-after-read step works (falling back to `FileMode::READ` only when
///    the media rejects write opens with `WRITE_PROTECTED` / `ACCESS_DENIED`).
/// 4. Read all bytes via `read_all` (chunked loop until EOF).
/// 5. If `delete_after_read` is enabled and the handle was opened writable,
///    invoke `delete_file`; otherwise let the handle close cleanly on drop.
pub fn read_target_file_with<FHandle>(
    path: &'static [u16],
    delete_after_read: bool,
    mut open_file: impl FnMut(&'static [u16], u64, u64) -> Result<FHandle, EfiStatus>,
    is_directory: impl FnOnce(&FHandle) -> bool,
    read_all: impl FnOnce(&FHandle) -> Result<Vec<u8>, EfiStatus>,
    delete_file: impl FnOnce(&mut FHandle) -> EfiStatus,
) -> Result<Vec<u8>, EfiStatus> {
    // 1. Read-only existence check (never creates missing files).
    let probe = open_file(path, FileMode::READ, FileAttr::NONE)?;
    if is_directory(&probe) {
        drop(probe);
        return Err(EFI_LOAD_ERROR);
    }
    // 2. Close probe handle before reopening.
    drop(probe);

    // 3. Reopen read+write+create so delete-after-read works; fall back to
    //    read-only only on write-protected media.
    let (mut file, writable) = match open_file(path, FileMode::ALL, FileAttr::NONE) {
        Ok(f) => (f, true),
        Err(st) if st == EFI_WRITE_PROTECTED || st == EFI_ACCESS_DENIED => {
            (open_file(path, FileMode::READ, FileAttr::NONE)?, false)
        }
        Err(st) => return Err(st),
    };

    // 4. Chunked read loop until EOF.
    let bytes = read_all(&file);

    // 5. Optional delete-after-read (always closes handle on either branch).
    if delete_after_read && writable {
        let _ = delete_file(&mut file);
    } else {
        drop(file);
    }

    bytes
}

/// Reads `\EFI\BOOT\jonas.efi` from an opened volume root using
/// `uefi_boot::efi::file::File::{open, get_info, read_all, delete}`.
#[cfg(not(feature = "simple"))]
fn read_target_file_from_root(root: &File, delete_after_read: bool) -> Result<Vec<u8>, EfiStatus> {
    read_target_file_with(
        TARGET_PATH_UTF16,
        delete_after_read,
        |path, mode, attr| root.open(path, mode, attr),
        |probe| match probe.get_info() {
            Ok(info) => info
                .parsed()
                .is_some_and(|p| (p.header.attribute & FileAttr::DIRECTORY) != 0),
            Err(_) => false,
        },
        File::read_all,
        File::delete,
    )
}

/// Reads an open file in a single 64-KiB chunked loop until EOF (`Ok(0)`)
/// without invoking `GetInfo` or emitting any log output.
pub fn read_file_chunked_silent_with(
    mut read_chunk: impl FnMut(&mut [u8]) -> Result<usize, EfiStatus>,
) -> Result<Vec<u8>, EfiStatus> {
    const CHUNK_SIZE: usize = 64 * 1024;
    const MAX_TOTAL_SIZE: usize = DEFAULT_MAX_FILE_SIZE as usize;

    let mut scratch = Vec::new();
    scratch
        .try_reserve_exact(CHUNK_SIZE)
        .map_err(|_| EfiStatus::OUT_OF_RESOURCES)?;
    scratch.resize(CHUNK_SIZE, 0u8);

    let mut bytes = Vec::new();
    loop {
        let remaining = MAX_TOTAL_SIZE.saturating_sub(bytes.len());
        if remaining == 0 {
            let mut extra = [0u8; 1];
            return match read_chunk(&mut extra) {
                Ok(0) => Ok(bytes),
                Ok(_) => Err(EFI_LOAD_ERROR),
                Err(st) => Err(st),
            };
        }
        let to_read = remaining.min(CHUNK_SIZE);
        match read_chunk(&mut scratch[..to_read]) {
            Ok(0) => break,
            Ok(actual) => {
                if actual > to_read {
                    return Err(EfiStatus::ABORTED);
                }
                bytes
                    .try_reserve(actual)
                    .map_err(|_| EfiStatus::OUT_OF_RESOURCES)?;
                bytes.extend_from_slice(&scratch[..actual]);
            }
            Err(st) => return Err(st),
        }
    }

    Ok(bytes)
}

/// Opens a protocol via `BootServices::OpenProtocol(..., GET_PROTOCOL)`.
unsafe fn open_protocol_get(
    bs: *mut BootServices,
    handle: Handle,
    guid: &uefi_boot::efi::raw::Guid,
    agent_handle: Handle,
) -> Result<*mut c_void, EfiStatus> {
    let mut iface: *mut c_void = ptr::null_mut();
    // SAFETY: Caller guarantees `bs` is a live `BootServices` table.
    let st = unsafe {
        let open_proto = ptr::addr_of!((*bs).open_protocol).read();
        open_proto(
            handle,
            ptr::from_ref(guid),
            &raw mut iface,
            agent_handle,
            ptr::null_mut(),
            EFI_OPEN_PROTOCOL_GET_PROTOCOL,
        )
    };
    if !st.is_ok() {
        return Err(st);
    }
    if iface.is_null() {
        return Err(EFI_UNSUPPORTED);
    }
    Ok(iface)
}

/// Locates `EFI_MEMORY_ATTRIBUTE_PROTOCOL` if exposed by firmware.
unsafe fn locate_memory_attribute_protocol(bs: *mut BootServices) -> *mut MemoryAttributeProtocol {
    if bs.is_null() {
        return ptr::null_mut();
    }
    let guid = MEMORY_ATTRIBUTE_PROTOCOL_GUID;
    let mut iface: *mut c_void = ptr::null_mut();
    // SAFETY: Caller guarantees `bs` is a live `BootServices` table.
    let st = unsafe {
        let locate = ptr::addr_of!((*bs).locate_protocol).read();
        locate(&raw const guid, ptr::null_mut(), &raw mut iface)
    };
    if st.is_ok() && !iface.is_null() {
        iface.cast::<MemoryAttributeProtocol>()
    } else {
        ptr::null_mut()
    }
}

/// Allocates a `LoadedImageProtocol` and child `FilePath` in `EfiBootServicesData`,
/// installs `EFI_LOADED_IMAGE_PROTOCOL` on a fresh child handle, and invokes the
/// mapped PE32+ entry point directly.
///
/// Retains the mapped pages, `LoadedImageProtocol`, and `FilePath` when a
/// boot-service driver returns `EFI_SUCCESS` (or conservatively if protocol
/// uninstall fails); otherwise uninstalls and releases all child resources.
unsafe fn execute_mapped_image(
    bs: *mut BootServices,
    st: *mut SystemTable,
    mem_attr: *mut MemoryAttributeProtocol,
    parent_handle: Handle,
    device_handle: Handle,
    mapped: &mut MappedImage,
) -> (EfiStatus, bool) {
    if bs.is_null()
        || st.is_null()
        || mapped.base == 0
        || mapped.pages == 0
        || mapped.size_of_image == 0
        || u64::from(mapped.entry_rva) >= mapped.size_of_image
    {
        return (EFI_INVALID_PARAMETER, false);
    }

    let Some(entry_addr) = mapped.base.checked_add(u64::from(mapped.entry_rva)) else {
        return (EFI_INVALID_PARAMETER, false);
    };

    // SAFETY: Caller guarantees `bs` is a live `BootServices` table.
    let (alloc_pool, install_proto, uninstall_proto) = unsafe {
        (
            ptr::addr_of!((*bs).allocate_pool).read(),
            ptr::addr_of!((*bs).install_protocol_interface).read(),
            ptr::addr_of!((*bs).uninstall_protocol_interface).read(),
        )
    };

    // Build a UEFI FilePath device path for `\EFI\BOOT\jonas.efi` in EfiBootServicesData.
    let mut dp_guard = PoolGuard {
        bs,
        ptr: ptr::null_mut(),
    };
    if let Some(dp_bytes) = build_file_device_path_from_slice(None, TARGET_PATH_UTF16) {
        let mut dp_raw: *mut c_void = ptr::null_mut();
        // SAFETY: Allocating BootServicesData pool for child `LoadedImage->FilePath`.
        let dp_st = unsafe {
            alloc_pool(
                MEMORY_TYPE_BOOT_SERVICES_DATA,
                dp_bytes.len(),
                &raw mut dp_raw,
            )
        };
        if dp_st.is_ok() && !dp_raw.is_null() {
            // SAFETY: `dp_raw` holds `dp_bytes.len()` writable bytes.
            unsafe {
                ptr::copy_nonoverlapping(dp_bytes.as_ptr(), dp_raw.cast::<u8>(), dp_bytes.len());
            }
            dp_guard.ptr = dp_raw;
        }
    }

    // Allocate `EFI_LOADED_IMAGE_PROTOCOL` in `EfiBootServicesData`.
    let mut li_raw: *mut c_void = ptr::null_mut();
    // SAFETY: Allocating `LoadedImageProtocol` struct from BootServicesData pool.
    let li_st = unsafe {
        alloc_pool(
            MEMORY_TYPE_BOOT_SERVICES_DATA,
            size_of::<LoadedImageProtocol>(),
            &raw mut li_raw,
        )
    };
    if !li_st.is_ok() || li_raw.is_null() {
        // SAFETY: Releasing mapped pages on metadata allocation failure.
        unsafe { release_mapped_image(bs, mem_attr, mapped) };
        return (
            if li_st.is_error() {
                li_st
            } else {
                EfiStatus::OUT_OF_RESOURCES
            },
            false,
        );
    }
    let mut li_guard = PoolGuard { bs, ptr: li_raw };

    let loaded_image = LoadedImageProtocol {
        revision: EFI_LOADED_IMAGE_PROTOCOL_REVISION,
        parent_handle,
        system_table: st,
        device_handle,
        file_path: dp_guard.ptr.cast::<DevicePathProtocol>(),
        reserved: ptr::null_mut(),
        load_options_size: 0,
        load_options: ptr::null_mut(),
        image_base: mapped.base as usize as *mut c_void,
        image_size: mapped.size_of_image,
        image_code_type: MEMORY_TYPE_BOOT_SERVICES_CODE,
        image_data_type: MEMORY_TYPE_BOOT_SERVICES_DATA,
        unload: None,
    };
    // SAFETY: `li_raw` is an aligned `LoadedImageProtocol`-sized Boot Services pool allocation.
    unsafe {
        ptr::write(li_raw.cast::<LoadedImageProtocol>(), loaded_image);
    }

    let li_guid = LOADED_IMAGE_PROTOCOL_GUID;
    let mut child_handle: Handle = ptr::null_mut();
    // SAFETY: Installing `EFI_LOADED_IMAGE_PROTOCOL` on a newly created child handle.
    let inst_st = unsafe {
        install_proto(
            &raw mut child_handle,
            &raw const li_guid,
            EFI_NATIVE_INTERFACE,
            li_raw,
        )
    };
    if !inst_st.is_ok() || child_handle.is_null() {
        // SAFETY: Releasing mapped pages on protocol installation failure; `li_guard`
        // and `dp_guard` free pool allocations on drop.
        unsafe { release_mapped_image(bs, mem_attr, mapped) };
        return (
            if inst_st.is_error() {
                inst_st
            } else {
                EFI_LOAD_ERROR
            },
            false,
        );
    }

    #[cfg(not(feature = "simple"))]
    uefi_log!(
        "dxe-loader: calling child entry=0x{:x} base=0x{:x} size=0x{:x} wx={}",
        entry_addr,
        mapped.base,
        mapped.size_of_image,
        mapped.attrs_locked
    );

    // SAFETY: `entry_addr` is the validated, relocated, executable `AddressOfEntryPoint`
    // inside `mapped`, with `EFI_LOADED_IMAGE_PROTOCOL` installed on `child_handle`.
    let entry_fn: EfiImageEntryPoint = unsafe { transmute::<usize, EfiImageEntryPoint>(entry_addr as usize) };
    // SAFETY: Direct call into the mapped UEFI image's entry point using the `efiapi` ABI.
    let child_status = unsafe { entry_fn(child_handle, st) };

    #[cfg(not(feature = "simple"))]
    uefi_log!(
        "dxe-loader: child returned status=0x{:x} is_driver={}",
        child_status.value(),
        mapped.is_driver
    );

    if mapped.is_driver && child_status == EfiStatus::SUCCESS {
        // Resident boot-service driver: retain mapped pages, LoadedImageProtocol, and FilePath.
        let _ = li_guard.disarm();
        let _ = dp_guard.disarm();
        return (EfiStatus::SUCCESS, true);
    }

    // Non-driver or failed driver: uninstall LoadedImageProtocol before freeing resources.
    // SAFETY: Uninstalling the protocol we installed on `child_handle`.
    let uninst_st = unsafe { uninstall_proto(child_handle, &raw const li_guid, li_raw) };
    if !uninst_st.is_ok() {
        // Conservative retention: never free pages or metadata if uninstall failed.
        let _ = li_guard.disarm();
        let _ = dp_guard.disarm();
        return (
            if child_status.is_error() {
                child_status
            } else {
                uninst_st
            },
            true,
        );
    }

    // `li_guard` and `dp_guard` free pool memory on drop; release mapped pages now.
    // SAFETY: Protocol uninstalled cleanly; pages are no longer referenced.
    unsafe { release_mapped_image(bs, mem_attr, mapped) };
    (child_status, false)
}

#[cfg(not(feature = "simple"))]
struct CandidateVolume {
    handle: Handle,
    sort_key: Vec<u8>,
}

/// Enumerates all SFS volumes, validates FAT32 BPB, reads `\EFI\BOOT\jonas.efi`,
/// maps it with our custom PE32+ mapper, and invokes its entry point directly.
#[cfg(not(feature = "simple"))]
unsafe fn dispatch_all_volumes() -> EfiStatus {
    let bs = boot_services();
    let st = system_table();
    let own_handle = image_handle();
    if bs.is_null() || st.is_null() {
        return EFI_NOT_READY;
    }

    // Best-effort query of our own `LoadedImageProtocol` for self-skip detection.
    let (own_device_handle, own_is_target) = match Image::curr().info() {
        Ok(info_ptr) => {
            // SAFETY: `info_ptr` is a live `LoadedImageProtocol` returned by firmware.
            let (dev, fp) = unsafe {
                (
                    ptr::addr_of!((*info_ptr).device_handle).read(),
                    ptr::addr_of!((*info_ptr).file_path).read(),
                )
            };
            // SAFETY: `fp` is either null or firmware-owned device path memory.
            let is_target = unsafe { copy_device_path_bytes(fp.cast_const()) }
                .is_some_and(|b| filepath_dp_bytes_match_target(&b, TARGET_PATH_UTF16));
            (dev, is_target)
        }
        Err(_) => (ptr::null_mut(), false),
    };

    let sfs_guid = SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    let mut handle_count: usize = 0;
    let mut handles_ptr: *mut Handle = ptr::null_mut();

    // SAFETY: Enumerating all handles exposing `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL`.
    let loc_st = unsafe {
        let locate_handle_buffer = ptr::addr_of!((*bs).locate_handle_buffer).read();
        locate_handle_buffer(
            LOCATE_BY_PROTOCOL,
            &raw const sfs_guid,
            ptr::null_mut(),
            &raw mut handle_count,
            &raw mut handles_ptr,
        )
    };
    if loc_st == EfiStatus::NOT_FOUND
        || (loc_st.is_ok() && (handle_count == 0 || handles_ptr.is_null()))
    {
        if !handles_ptr.is_null() {
            let _free = PoolGuard {
                bs,
                ptr: handles_ptr.cast::<c_void>(),
            };
        }
        uefi_log!("dxe-loader: no SFS handles found");
        return EfiStatus::SUCCESS;
    }
    if !loc_st.is_ok() {
        if !handles_ptr.is_null() {
            let _free = PoolGuard {
                bs,
                ptr: handles_ptr.cast::<c_void>(),
            };
        }
        uefi_log!("dxe-loader: LocateHandleBuffer failed 0x{:x}", loc_st.value());
        return loc_st;
    }

    uefi_log!("dxe-loader: enumerated {} SFS handle(s)", handle_count);

    // Pass 1: discover FAT32 volumes, check `\EFI\BOOT\jonas.off`, collect candidates,
    // and free the LocateHandleBuffer array BEFORE invoking any child image.
    let mut disable_found = false;
    let mut candidates: Vec<CandidateVolume> = Vec::new();
    {
        let _handles_guard = PoolGuard {
            bs,
            ptr: handles_ptr.cast::<c_void>(),
        };

        for i in 0..handle_count {
            // SAFETY: `handles_ptr` contains `handle_count` handles from firmware.
            let vol_handle = unsafe { ptr::read(handles_ptr.add(i)) };
            if vol_handle.is_null() {
                continue;
            }

            // 1. Validate FAT32 BPB (`CountofClusters >= 65525`).
            // SAFETY: `bs`, `vol_handle`, and `own_handle` are live Boot Services objects.
            let bpb = match unsafe { fat32::is_volume_fat32(bs, vol_handle, own_handle) } {
                Ok(Some(info)) => {
                    uefi_log!(
                        "dxe-loader: vol[{}] FAT32 ok (clusters={})",
                        i,
                        info.cluster_count
                    );
                    info
                }
                Ok(None) => {
                    uefi_log!("dxe-loader: vol[{}] not FAT32, skipping", i);
                    continue;
                }
                Err(err) => {
                    if err != EfiStatus::NO_MEDIA && err != EFI_MEDIA_CHANGED && err != EFI_UNSUPPORTED {
                        uefi_log!("dxe-loader: vol[{}] BPB read err=0x{:x}", i, err.value());
                    }
                    continue;
                }
            };
            let _ = bpb;

            // Check `\EFI\BOOT\jonas.off` disable sentinel on every FAT32 volume.
            // SAFETY: Querying `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` on `vol_handle`.
            if let Ok(sfs_raw) = unsafe { open_protocol_get(bs, vol_handle, &sfs_guid, own_handle) } {
                // SAFETY: `OpenProtocol` returned a live `SimpleFileSystemProtocol`.
                let fs = unsafe { FileSystem::from_raw(sfs_raw.cast::<SimpleFileSystemProtocol>()) };
                if let Ok(root) = fs.volume() {
                    if root
                        .open(DISABLE_PATH_UTF16, FileMode::READ, FileAttr::NONE)
                        .is_ok()
                    {
                        disable_found = true;
                    }
                }
            }

            if disable_found {
                break;
            }

            // Skip self-candidate if we were loaded from `\EFI\BOOT\jonas.efi` on this volume.
            if own_is_target && !own_device_handle.is_null() && vol_handle == own_device_handle {
                uefi_log!("dxe-loader: vol[{}] skipping self-candidate", i);
                continue;
            }

            // Build canonical sort/dedup key from volume DevicePath (falling back to handle addr).
            let dp_guid = DEVICE_PATH_PROTOCOL_GUID;
            // SAFETY: Best-effort query of `EFI_DEVICE_PATH_PROTOCOL` on `vol_handle`.
            let sort_key = unsafe { open_protocol_get(bs, vol_handle, &dp_guid, own_handle) }
                .ok()
                .and_then(|iface| {
                    // SAFETY: `OpenProtocol` returned a live `DevicePathProtocol`.
                    unsafe { copy_device_path_bytes(iface.cast::<DevicePathProtocol>().cast_const()) }
                })
                .unwrap_or_else(|| (vol_handle as usize).to_le_bytes().to_vec());

            if !candidates.iter().any(|c| c.sort_key == sort_key) {
                candidates.push(CandidateVolume {
                    handle: vol_handle,
                    sort_key,
                });
            }
        }
    } // `_handles_guard` frees LocateHandleBuffer pool memory here.

    if disable_found {
        uefi_log!("dxe-loader: disable file found; skipping payloads");
        return EfiStatus::SUCCESS;
    }

    candidates.sort_by(|a, b| a.sort_key.cmp(&b.sort_key));

    // Locate `EFI_MEMORY_ATTRIBUTE_PROTOCOL` (refreshed at ReadyToBoot).
    // SAFETY: `bs` is live.
    let mem_attr = unsafe { locate_memory_attribute_protocol(bs) };
    uefi_log!(
        "dxe-loader: memory_attribute_protocol={}",
        if mem_attr.is_null() { "absent" } else { "present" }
    );

    let mut first_error = EfiStatus::SUCCESS;
    let mut retained_count = 0usize;

    for cand in &candidates {
        let vol_handle = cand.handle;

        // 2. Open volume root and read `\EFI\BOOT\jonas.efi` (probe READ -> reopen ALL -> chunked read_all).
        let raw_bytes = {
            // SAFETY: Querying `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` on `vol_handle`.
            let sfs_raw = match unsafe { open_protocol_get(bs, vol_handle, &sfs_guid, own_handle) } {
                Ok(p) => p,
                Err(_) => continue,
            };
            // SAFETY: `OpenProtocol` returned a live `SimpleFileSystemProtocol`.
            let fs = unsafe { FileSystem::from_raw(sfs_raw.cast::<SimpleFileSystemProtocol>()) };
            let root = match fs.volume() {
                Ok(r) => r,
                Err(_) => continue,
            };
            let res = read_target_file_from_root(&root, DELETE_AFTER_READ);
            drop(root); // Close volume root strictly before mapping/executing.
            match res {
                Ok(bytes) => bytes,
                Err(EfiStatus::NOT_FOUND) => continue,
                Err(st) => {
                    uefi_log!("dxe-loader: read jonas.efi failed 0x{:x}", st.value());
                    if first_error == EfiStatus::SUCCESS {
                        first_error = st;
                    }
                    continue;
                }
            }
        };

        if raw_bytes.is_empty() || (raw_bytes.len() as u64) > DEFAULT_MAX_FILE_SIZE {
            uefi_log!("dxe-loader: invalid payload size {}", raw_bytes.len());
            if first_error == EfiStatus::SUCCESS {
                first_error = EFI_LOAD_ERROR;
            }
            continue;
        }

        uefi_log!("dxe-loader: read {} bytes from jonas.efi", raw_bytes.len());

        // 3. Validate and map PE32+ image (EfiBootServicesCode, DIR64 relocs, W^X).
        let pe_info = match validate_pe32plus(&raw_bytes, &PePolicy::default()) {
            Ok(info) => info,
            Err(err) => {
                uefi_log!("dxe-loader: PE32+ validation failed: {:?}", err);
                if first_error == EfiStatus::SUCCESS {
                    first_error = err.to_efi_status();
                }
                continue;
            }
        };

        // SAFETY: `bs` and `mem_attr` are live; `raw_bytes` and `pe_info` are validated.
        let mut mapped = match unsafe { map_pe32plus(bs, mem_attr, &raw_bytes, &pe_info) } {
            Ok(m) => m,
            Err(st) => {
                uefi_log!("dxe-loader: PE32+ map failed 0x{:x}", st.value());
                if first_error == EfiStatus::SUCCESS {
                    first_error = st;
                }
                continue;
            }
        };

        // Free raw file bytes strictly BEFORE invoking child entry point.
        drop(raw_bytes);
        drop(pe_info);

        // 4. Install fresh `EFI_LOADED_IMAGE_PROTOCOL` on a new child handle and call entry point directly.
        // SAFETY: `mapped` is valid, relocated, and W^X-protected; `bs`, `st`, and handles are live.
        let (exec_st, retained) = unsafe {
            execute_mapped_image(bs, st, mem_attr, own_handle, vol_handle, &mut mapped)
        };
        if retained {
            retained_count += 1;
        }
        if exec_st.is_error() && first_error == EfiStatus::SUCCESS {
            first_error = exec_st;
        }
    }

    if retained_count > 0 {
        EfiStatus::SUCCESS
    } else {
        first_error
    }
}

/// Minimal DXE loader dispatch enabled by `--features simple`:
/// 1. Take the first volume exposing `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` (no FAT32 BPB check).
/// 2. Open `\EFI\BOOT\jonas.efi` and read it in one chunked loop until EOF.
/// 3. Validate and map the PE32+ image (skipping W^X when `EFI_MEMORY_ATTRIBUTE_PROTOCOL` is absent).
/// 4. Install `EFI_LOADED_IMAGE_PROTOCOL` on a new child handle and call the mapped entry.
/// 5. Emit no log output on any path; return status only.
#[cfg(feature = "simple")]
unsafe fn dispatch_simple() -> EfiStatus {
    let bs = boot_services();
    let st = system_table();
    let own_handle = image_handle();
    if bs.is_null() || st.is_null() {
        return EFI_NOT_READY;
    }

    let sfs_guid = SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    let mut handle_count: usize = 0;
    let mut handles_ptr: *mut Handle = ptr::null_mut();

    // SAFETY: Enumerating handles exposing `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL`.
    let loc_st = unsafe {
        let locate_handle_buffer = ptr::addr_of!((*bs).locate_handle_buffer).read();
        locate_handle_buffer(
            LOCATE_BY_PROTOCOL,
            &raw const sfs_guid,
            ptr::null_mut(),
            &raw mut handle_count,
            &raw mut handles_ptr,
        )
    };
    if !loc_st.is_ok() || handle_count == 0 || handles_ptr.is_null() {
        if !handles_ptr.is_null() {
            let _free = PoolGuard {
                bs,
                ptr: handles_ptr.cast::<c_void>(),
            };
        }
        return if loc_st.is_error() {
            loc_st
        } else {
            EfiStatus::NOT_FOUND
        };
    }

    let mut chosen: Option<(Handle, *mut SimpleFileSystemProtocol)> = None;
    {
        let _handles_guard = PoolGuard {
            bs,
            ptr: handles_ptr.cast::<c_void>(),
        };
        for i in 0..handle_count {
            // SAFETY: `handles_ptr` contains `handle_count` handles from firmware.
            let vol_handle = unsafe { ptr::read(handles_ptr.add(i)) };
            if vol_handle.is_null() {
                continue;
            }
            // SAFETY: Querying `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` on `vol_handle`.
            if let Ok(sfs_raw) = unsafe { open_protocol_get(bs, vol_handle, &sfs_guid, own_handle) }
            {
                chosen = Some((vol_handle, sfs_raw.cast::<SimpleFileSystemProtocol>()));
                break;
            }
        }
    }

    let Some((vol_handle, sfs_ptr)) = chosen else {
        return EfiStatus::NOT_FOUND;
    };

    // Open `\EFI\BOOT\jonas.efi`, read in one chunked loop until EOF, then close
    // both `file` and `root` strictly before mapping/executing.
    let raw_bytes = {
        // SAFETY: `OpenProtocol` returned a live `SimpleFileSystemProtocol`.
        let fs = unsafe { FileSystem::from_raw(sfs_ptr) };
        let root = match fs.volume() {
            Ok(r) => r,
            Err(st) => return st,
        };
        let file = match root.open(TARGET_PATH_UTF16, FileMode::READ, FileAttr::NONE) {
            Ok(f) => f,
            Err(st) => return st,
        };
        match read_file_chunked_silent_with(|buf| file.read(buf)) {
            Ok(bytes) => bytes,
            Err(st) => return st,
        }
    };

    if raw_bytes.is_empty() || (raw_bytes.len() as u64) > DEFAULT_MAX_FILE_SIZE {
        return EFI_LOAD_ERROR;
    }

    let pe_info = match validate_pe32plus(&raw_bytes, &PePolicy::default()) {
        Ok(info) => info,
        Err(err) => return err.to_efi_status(),
    };

    // SAFETY: `bs` is live.
    let mem_attr = unsafe { locate_memory_attribute_protocol(bs) };
    // SAFETY: `bs` and `mem_attr` (null or valid) are live; `raw_bytes` and `pe_info` are validated.
    let mut mapped = match unsafe { map_pe32plus(bs, mem_attr, &raw_bytes, &pe_info) } {
        Ok(m) => m,
        Err(st) => return st,
    };

    // Free raw file bytes strictly BEFORE invoking child entry point.
    drop(raw_bytes);
    drop(pe_info);

    // SAFETY: `mapped` is valid and relocated; `bs`, `st`, and handles are live.
    let (exec_st, _retained) =
        unsafe { execute_mapped_image(bs, st, mem_attr, own_handle, vol_handle, &mut mapped) };
    exec_st
}

#[inline]
unsafe fn dispatch_volumes() -> EfiStatus {
    #[cfg(feature = "simple")]
    {
        // SAFETY: Caller guarantees Boot Services are live on the single-core BSP.
        unsafe { dispatch_simple() }
    }
    #[cfg(not(feature = "simple"))]
    {
        // SAFETY: Caller guarantees Boot Services are live on the single-core BSP.
        unsafe { dispatch_all_volumes() }
    }
}

/// One-shot `EFI_EVENT_GROUP_READY_TO_BOOT` callback.
unsafe extern "efiapi" fn ready_to_boot_notify(event: Event, _context: *mut c_void) {
    let slot = DISPATCH_STATE.get();
    // SAFETY: Single-core BSP execution during UEFI Boot Services.
    let (already, stored_ev) = unsafe {
        let already = ptr::addr_of!((*slot).dispatched).read();
        let stored_ev = ptr::addr_of!((*slot).rtb_event).read();
        if !already {
            ptr::addr_of_mut!((*slot).dispatched).write(true);
            ptr::addr_of_mut!((*slot).rtb_event).write(ptr::null_mut());
        }
        (already, stored_ev)
    };
    if already {
        return;
    }

    #[cfg(not(feature = "simple"))]
    uefi_log!("dxe-loader: ReadyToBoot fired");
    // SAFETY: Boot Services are live at `TPL_CALLBACK` on the single-core BSP.
    let _ = unsafe { dispatch_volumes() };

    let ev_to_close = if !stored_ev.is_null() {
        stored_ev
    } else {
        event
    };
    let bs = boot_services();
    if !ev_to_close.is_null() && !bs.is_null() {
        // SAFETY: Closing our own one-shot ReadyToBoot event after callback execution.
        unsafe {
            let close_event = ptr::addr_of!((*bs).close_event).read();
            let _ = close_event(ev_to_close);
        }
    }
}

/// Live DXE driver entry point called by `efi_main`.
///
/// Validates `SystemTable`/`BootServices`, initializes `uefi_boot::efi` tables
/// (enabling `UefiPoolAllocator` and, on the default build, `uefi_log!`),
/// registers the one-shot `ReadyToBoot` callback (or falls back to synchronous
/// dispatch if `CreateEventEx` is unavailable), and returns `EFI_SUCCESS` so
/// DXE Core keeps the driver resident.
///
/// # Safety
/// - Must be called once by UEFI DXE Core on the single-core BSP during Boot
///   Services with valid `image_handle` and `system_table` pointers.
pub unsafe fn run_driver_entry(
    image_handle_in: Handle,
    system_table_in: *mut SystemTable,
) -> EfiStatus {
    // SAFETY: Caller guarantees `system_table_in` is null or a readable UEFI SystemTable.
    if image_handle_in.is_null() || !unsafe { validate_system_table(system_table_in) } {
        return EFI_NOT_READY;
    }

    // SAFETY: `system_table_in` passed signature checks and is live during Boot Services.
    unsafe {
        init_tables(image_handle_in, system_table_in);
    }

    #[cfg(not(feature = "simple"))]
    uefi_log!("dxe-loader: rust DXE driver entry");

    let slot = DISPATCH_STATE.get();
    // SAFETY: Single-core BSP initialization before event registration.
    unsafe {
        ptr::addr_of_mut!((*slot).dispatched).write(false);
        ptr::addr_of_mut!((*slot).rtb_event).write(ptr::null_mut());
    }

    let bs = boot_services();
    let rtb_guid = EFI_EVENT_GROUP_READY_TO_BOOT_GUID;
    let notify_fn: unsafe extern "efiapi" fn(Event, *mut c_void) = ready_to_boot_notify;
    let mut rtb_event: Event = ptr::null_mut();

    // SAFETY: Registering our one-shot `ReadyToBoot` callback via `CreateEventEx`.
    let ev_st = unsafe {
        let create_event_ex = ptr::addr_of!((*bs).create_event_ex).read();
        create_event_ex(
            EVT_NOTIFY_SIGNAL,
            TPL_CALLBACK,
            notify_fn as *mut c_void,
            ptr::null(),
            &raw const rtb_guid,
            &raw mut rtb_event,
        )
    };

    if ev_st.is_ok() && !rtb_event.is_null() {
        // SAFETY: Single-core BSP; check if callback already ran synchronously.
        let already_ran = unsafe { ptr::addr_of!((*slot).dispatched).read() };
        if already_ran {
            // SAFETY: Callback already ran; close the event handle now.
            unsafe {
                let close_event = ptr::addr_of!((*bs).close_event).read();
                let _ = close_event(rtb_event);
            }
        } else {
            // SAFETY: Storing event handle so `ready_to_boot_notify` closes it on fire.
            unsafe {
                ptr::addr_of_mut!((*slot).rtb_event).write(rtb_event);
            }
            #[cfg(not(feature = "simple"))]
            uefi_log!("dxe-loader: ReadyToBoot registered, returning EFI_SUCCESS");
        }
        return EfiStatus::SUCCESS;
    }

    // Fallback: firmware did not support `CreateEventEx` — dispatch synchronously now.
    #[cfg(not(feature = "simple"))]
    uefi_log!(
        "dxe-loader: CreateEventEx returned 0x{:x}; dispatching synchronously",
        ev_st.value()
    );
    // SAFETY: Single-core BSP; mark dispatched to prevent re-entry.
    unsafe {
        ptr::addr_of_mut!((*slot).dispatched).write(true);
        let _ = dispatch_volumes();
    }

    // Always return `EFI_SUCCESS` so DXE Core keeps the driver resident.
    EfiStatus::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use core::cell::RefCell;

    #[test]
    fn read_target_file_probes_readonly_then_reopens_all_and_optionally_deletes() {
        #[derive(Debug, PartialEq, Eq)]
        enum Ev {
            Open(u64, u64),
            DropHandle(usize),
            ReadAll(usize),
            Delete(usize),
        }

        struct FakeHandle<'a> {
            id: usize,
            events: &'a RefCell<Vec<Ev>>,
        }
        impl Drop for FakeHandle<'_> {
            fn drop(&mut self) {
                self.events.borrow_mut().push(Ev::DropHandle(self.id));
            }
        }

        // Case 1: delete_after_read = false (probes READ, drops probe, reopens ALL, reads, drops).
        let events = RefCell::new(Vec::new());
        let next_id = RefCell::new(0usize);
        let data = read_target_file_with(
            TARGET_PATH_UTF16,
            false,
            |path, mode, attr| {
                assert_eq!(path, TARGET_PATH_UTF16);
                let mut id = next_id.borrow_mut();
                *id += 1;
                events.borrow_mut().push(Ev::Open(mode, attr));
                Ok(FakeHandle {
                    id: *id,
                    events: &events,
                })
            },
            |_probe| false,
            |h| {
                events.borrow_mut().push(Ev::ReadAll(h.id));
                Ok(vec![0x4D, 0x5A, 0x90, 0x00])
            },
            |h| {
                events.borrow_mut().push(Ev::Delete(h.id));
                EfiStatus::SUCCESS
            },
        )
        .expect("probe+reopen read must succeed");

        assert_eq!(data, vec![0x4D, 0x5A, 0x90, 0x00]);
        assert_eq!(
            *events.borrow(),
            vec![
                Ev::Open(FileMode::READ, FileAttr::NONE),
                Ev::DropHandle(1),
                Ev::Open(FileMode::ALL, FileAttr::NONE),
                Ev::ReadAll(2),
                Ev::DropHandle(2),
            ]
        );

        // Case 2: delete_after_read = true invokes Delete on the reopened ALL handle.
        let del_events = RefCell::new(Vec::new());
        let del_id = RefCell::new(0usize);
        let data2 = read_target_file_with(
            TARGET_PATH_UTF16,
            true,
            |_path, mode, attr| {
                let mut id = del_id.borrow_mut();
                *id += 1;
                del_events.borrow_mut().push(Ev::Open(mode, attr));
                Ok(FakeHandle {
                    id: *id,
                    events: &del_events,
                })
            },
            |_probe| false,
            |h| {
                del_events.borrow_mut().push(Ev::ReadAll(h.id));
                Ok(vec![0xAA, 0xBB])
            },
            |h| {
                del_events.borrow_mut().push(Ev::Delete(h.id));
                EfiStatus::SUCCESS
            },
        )
        .expect("delete-after-read path must succeed");
        assert_eq!(data2, vec![0xAA, 0xBB]);
        assert_eq!(
            *del_events.borrow(),
            vec![
                Ev::Open(FileMode::READ, FileAttr::NONE),
                Ev::DropHandle(1),
                Ev::Open(FileMode::ALL, FileAttr::NONE),
                Ev::ReadAll(2),
                Ev::Delete(2),
                Ev::DropHandle(2),
            ]
        );

        // Case 3: Missing file fails at READ probe and NEVER calls Open(ALL).
        let miss_events = RefCell::new(Vec::new());
        let miss_res = read_target_file_with::<FakeHandle<'_>>(
            TARGET_PATH_UTF16,
            true,
            |_path, mode, attr| {
                miss_events.borrow_mut().push(Ev::Open(mode, attr));
                Err(EfiStatus::NOT_FOUND)
            },
            |_probe| false,
            |_h| Ok(Vec::new()),
            |_h| EfiStatus::SUCCESS,
        );
        assert_eq!(miss_res, Err(EfiStatus::NOT_FOUND));
        assert_eq!(*miss_events.borrow(), vec![Ev::Open(FileMode::READ, FileAttr::NONE)]);

        // Case 4: Write-protected media falls back cleanly to READ on reopen without deleting.
        let wp_events = RefCell::new(Vec::new());
        let wp_id = RefCell::new(0usize);
        let wp_res = read_target_file_with(
            TARGET_PATH_UTF16,
            true,
            |_path, mode, attr| {
                wp_events.borrow_mut().push(Ev::Open(mode, attr));
                if mode == FileMode::ALL {
                    return Err(EFI_WRITE_PROTECTED);
                }
                let mut id = wp_id.borrow_mut();
                *id += 1;
                Ok(FakeHandle {
                    id: *id,
                    events: &wp_events,
                })
            },
            |_probe| false,
            |h| {
                wp_events.borrow_mut().push(Ev::ReadAll(h.id));
                Ok(vec![1, 2, 3])
            },
            |h| {
                wp_events.borrow_mut().push(Ev::Delete(h.id));
                EfiStatus::SUCCESS
            },
        )
        .expect("write-protected fallback must succeed");
        assert_eq!(wp_res, vec![1, 2, 3]);
        assert_eq!(
            *wp_events.borrow(),
            vec![
                Ev::Open(FileMode::READ, FileAttr::NONE),
                Ev::DropHandle(1),
                Ev::Open(FileMode::ALL, FileAttr::NONE),
                Ev::Open(FileMode::READ, FileAttr::NONE),
                Ev::ReadAll(2),
                Ev::DropHandle(2),
            ]
        );
    }

    #[test]
    fn filepath_dp_matcher_handles_case_folding_and_non_matches() {
        let exact = build_file_device_path_from_slice(None, TARGET_PATH_UTF16).unwrap();
        assert!(filepath_dp_bytes_match_target(&exact, TARGET_PATH_UTF16));

        let lower_u16: Vec<u16> = "\\efi\\boot\\JONAS.EFI\0".encode_utf16().collect();
        let mixed = build_file_device_path_from_slice(None, &lower_u16).unwrap();
        assert!(filepath_dp_bytes_match_target(&mixed, TARGET_PATH_UTF16));

        let driver_u16: Vec<u16> = "\\EFI\\JONAS\\DRIVER.EFI\0".encode_utf16().collect();
        let other = build_file_device_path_from_slice(None, &driver_u16).unwrap();
        assert!(!filepath_dp_bytes_match_target(&other, TARGET_PATH_UTF16));
    }

    #[test]
    fn read_file_chunked_silent_streams_multi_chunk_eof_and_propagates_errors() {
        // Multi-chunk streaming (100 KiB payload across 64 KiB + 36 KiB + 0 EOF).
        let payload: Vec<u8> = (0..(100 * 1024usize)).map(|i| (i & 0xFF) as u8).collect();
        let mut cursor = 0usize;
        let mut calls = 0usize;
        let read_back = read_file_chunked_silent_with(|buf| {
            calls += 1;
            let rem = payload.len() - cursor;
            if rem == 0 {
                return Ok(0);
            }
            let n = rem.min(buf.len());
            buf[..n].copy_from_slice(&payload[cursor..cursor + n]);
            cursor += n;
            Ok(n)
        })
        .expect("multi-chunk silent read must succeed");
        assert_eq!(read_back, payload);
        assert_eq!(calls, 3);

        // Empty file returns empty Vec on immediate EOF.
        let empty = read_file_chunked_silent_with(|_| Ok(0)).expect("empty EOF must succeed");
        assert!(empty.is_empty());

        // Mid-stream I/O error returns Err instead of silently returning truncated bytes.
        let mut step = 0usize;
        let err_res = read_file_chunked_silent_with(|buf| {
            step += 1;
            if step == 1 {
                buf[..4].copy_from_slice(&[0x4D, 0x5A, 0x90, 0x00]);
                Ok(4)
            } else {
                Err(EFI_LOAD_ERROR)
            }
        });
        assert_eq!(err_res, Err(EFI_LOAD_ERROR));

        // Overreported byte count rejected with ABORTED.
        let over_res = read_file_chunked_silent_with(|buf| Ok(buf.len() + 1));
        assert_eq!(over_res, Err(EfiStatus::ABORTED));
    }
}
