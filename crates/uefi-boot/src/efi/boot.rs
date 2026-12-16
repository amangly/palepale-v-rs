//! UEFI boot-volume discovery, processor-count query, runtime-page allocation,
//! and boot-device file-path builder for `uefi-boot`.
//!
//! Reference sources (read-only):
//! - `reference-hyper-reV/uefi-boot/src/efi/boot.hpp`
//! - `reference-hyper-reV/uefi-boot/src/efi/boot.cpp`
//! - `reference-hyper-reV/uefi-boot/src/mem/heap.cpp` (`alloc_phys_pages`)
//! - EDK2 `MdePkg/Library/UefiDevicePathLib/DevicePathUtilities.c` (`FileDevicePath`)
//! - `docs/PORTING.md` §5 #69
//! - `docs/LIFETIMES.tsv` row 58

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;

use crate::arch::PhysAddr;
use crate::efi::file::{File, FileSystem};
use crate::efi::image::Image;
use crate::efi::status::EfiStatus;
use crate::efi::{Handle, ObjWrap, SyncCell, raw};

/// Non-owning boot-volume `EFI_FILE_PROTOCOL*` handle (`efi::boot_partition`).
///
/// Stored as [`ObjWrap`] (no `Drop`) rather than [`File`] so the static handle
/// is NEVER closed after `ExitBootServices`.
static BOOT_PARTITION: SyncCell<ObjWrap<raw::FileProtocol>> = SyncCell::new(ObjWrap::null());

/// Device handle backing the boot volume (`efi::boot_device`).
static BOOT_DEVICE: SyncCell<Handle> = SyncCell::new(ptr::null_mut());

/// Physical base address of this loaded `uefi-boot` image (`efi::curr_phys_base`).
///
/// Survives `ExitBootServices` for handoff in `BootInfo.boot_img.base`.
static CURR_PHYS_BASE: SyncCell<PhysAddr> = SyncCell::new(0);

/// Byte size of this loaded `uefi-boot` image (`efi::curr_img_size`).
///
/// Survives `ExitBootServices` for handoff in `BootInfo.boot_img.size`.
static CURR_IMG_SIZE: SyncCell<u64> = SyncCell::new(0);

/// Enabled logical processor count reported by `EFI_MP_SERVICES_PROTOCOL`
/// (`efi::cpu_count`), falling back to total count when firmware reports `0` enabled.
///
/// Survives `ExitBootServices` for handoff in `BootInfo.cpu_count`.
static CPU_COUNT: SyncCell<usize> = SyncCell::new(0);

/// Returns the non-owning `EFI_FILE_PROTOCOL*` handle for the boot volume.
///
/// Valid for Boot Services file operations strictly before `ExitBootServices`.
#[must_use]
#[inline]
pub fn boot_partition() -> ObjWrap<raw::FileProtocol> {
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe { ptr::read(BOOT_PARTITION.get()) }
}

/// Returns the UEFI device [`Handle`] for the boot volume.
#[must_use]
#[inline]
pub fn boot_device() -> Handle {
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe { ptr::read(BOOT_DEVICE.get()) }
}

/// Returns the snapshotted physical base address of the current `uefi-boot` image.
///
/// Safe to read after `ExitBootServices`.
#[must_use]
#[inline]
pub fn curr_phys_base() -> PhysAddr {
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe { ptr::read(CURR_PHYS_BASE.get()) }
}

/// Returns the snapshotted byte size of the current `uefi-boot` image.
///
/// Safe to read after `ExitBootServices`.
#[must_use]
#[inline]
pub fn curr_img_size() -> u64 {
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe { ptr::read(CURR_IMG_SIZE.get()) }
}

/// Returns the snapshotted logical processor count (`0` if MP Services was
/// unavailable or unqueried).
///
/// Safe to read after `ExitBootServices`.
#[must_use]
#[inline]
pub fn cpu_count() -> usize {
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe { ptr::read(CPU_COUNT.get()) }
}

/// Opens a file relative to the discovered boot volume without taking
/// ownership of [`boot_partition`].
///
/// Returns `Err(EfiStatus::ABORTED)` if UEFI Boot Services have already exited.
pub fn open_boot_file(path_utf16_nul: &[u16], mode: u64, attr: u64) -> Result<File, EfiStatus> {
    if crate::efi::boot_services().is_null() {
        return Err(EfiStatus::ABORTED);
    }

    // SAFETY: Boot Services are active; `boot_partition()` is either null
    // (rejected by `File::open_raw`) or the live boot volume opened in
    // `find_boot_info()`.
    unsafe { File::open_raw(boot_partition().native(), path_utf16_nul, mode, attr) }
}

/// Queries logical processors via `EFI_MP_SERVICES_PROTOCOL` and updates
/// [`cpu_count`] (`query_cpu_count` in `boot.cpp:14-27`).
///
/// Stores the `enabled` processor count (falling back to `total` if firmware
/// reports `enabled == 0`) so disabled/offline logical processors do not inflate
/// the vCPU table. On any failure (null `boot_services`, absent MP Services
/// protocol, or failed `GetNumberOfProcessors`), sets `cpu_count` to `0` and
/// returns the error [`EfiStatus`].
pub fn query_cpu_count() -> EfiStatus {
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe {
        ptr::write(CPU_COUNT.get(), 0);
    }

    let bs = crate::efi::boot_services();
    if bs.is_null() {
        return EfiStatus::ABORTED;
    }

    let guid = raw::MP_SERVICES_PROTOCOL_GUID;
    let mut mp_iface: *mut c_void = ptr::null_mut();

    // SAFETY: `bs` was installed by `efi::init_tables` and has not been cleared
    // by `mark_boot_services_exited`.
    let locate_stat = unsafe {
        let locate_protocol = ptr::addr_of!((*bs).locate_protocol).read();
        locate_protocol(&raw const guid, ptr::null_mut(), &raw mut mp_iface)
    };
    if locate_stat != EfiStatus::SUCCESS {
        return if locate_stat.is_error() {
            locate_stat
        } else {
            EfiStatus::ABORTED
        };
    }
    if mp_iface.is_null() {
        return EfiStatus::NOT_FOUND;
    }

    let mp = mp_iface.cast::<raw::MpServicesProtocol>();
    let mut total: usize = 0;
    let mut enabled: usize = 0;

    // SAFETY: `LocateProtocol` succeeded and returned a live `MpServicesProtocol`.
    let count_stat = unsafe {
        let get_num = ptr::addr_of!((*mp).get_number_of_processors).read();
        get_num(mp, &raw mut total, &raw mut enabled)
    };
    if count_stat != EfiStatus::SUCCESS {
        return if count_stat.is_error() {
            count_stat
        } else {
            EfiStatus::ABORTED
        };
    }

    let count = if enabled != 0 { enabled } else { total };
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe {
        ptr::write(CPU_COUNT.get(), count);
    }
    EfiStatus::SUCCESS
}

/// Resolves the boot volume and device handle via `LoadedImage->DeviceHandle`,
/// snapshots this image's physical base and size, and queries `cpu_count`
/// (`efi::find_boot_info` in `boot.cpp:30-62`).
///
/// Matches `boot.cpp:59-61`: if `EFI_MP_SERVICES_PROTOCOL` is unavailable,
/// `cpu_count()` is recorded as `0` and `find_boot_info()` still returns
/// [`EfiStatus::SUCCESS`].
pub fn find_boot_info() -> EfiStatus {
    let bs = crate::efi::boot_services();
    if bs.is_null() {
        return EfiStatus::ABORTED;
    }

    let curr = Image::curr();
    let curr_info = match curr.info() {
        Ok(info) => info,
        Err(stat) => return stat,
    };

    // SAFETY: `curr_info` is a live `LoadedImageProtocol` pointer returned by
    // `HandleProtocol` during Boot Services.
    let (dev, img_base, img_size) = unsafe {
        (
            ptr::addr_of!((*curr_info).device_handle).read(),
            ptr::addr_of!((*curr_info).image_base).read(),
            ptr::addr_of!((*curr_info).image_size).read(),
        )
    };

    let sfs_guid = raw::SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    let mut sfs_iface: *mut c_void = ptr::null_mut();

    // SAFETY: `bs` is valid during Boot Services.
    let stat = unsafe {
        let handle_protocol = ptr::addr_of!((*bs).handle_protocol).read();
        handle_protocol(dev, &raw const sfs_guid, &raw mut sfs_iface)
    };
    if !stat.is_ok() {
        return stat;
    }
    if sfs_iface.is_null() {
        return EfiStatus::ABORTED;
    }

    // SAFETY: `HandleProtocol` succeeded and returned a live
    // `SimpleFileSystemProtocol` pointer.
    let fs = unsafe { FileSystem::from_raw(sfs_iface.cast::<raw::SimpleFileSystemProtocol>()) };
    let vol = match fs.volume() {
        Ok(v) => v,
        Err(err) => return err,
    };

    // Transfer raw handle out of `File` without calling `Close` so the static
    // `BOOT_PARTITION` never runs a destructor after `ExitBootServices`.
    let raw_vol = vol.into_raw();

    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe {
        ptr::write(BOOT_PARTITION.get(), ObjWrap::new(raw_vol));
        ptr::write(BOOT_DEVICE.get(), dev);
        ptr::write(CURR_PHYS_BASE.get(), img_base.addr() as PhysAddr);
        ptr::write(CURR_IMG_SIZE.get(), img_size);
    }

    // Missing MP Services leaves `cpu_count() == 0` without failing boot discovery.
    let _ = query_cpu_count();

    EfiStatus::SUCCESS
}

/// Allocates `count` contiguous 4-KiB physical pages of
/// `EfiRuntimeServicesData` via `BootServices::AllocatePages(AllocateAnyPages, ...)`
/// (`alloc_phys_pages` in `uefi-boot/src/mem/heap.cpp:27-37`).
///
/// Signature bridges directly to `crate::mem::init_with`:
/// `unsafe { crate::mem::init_with(crate::efi::boot::alloc_runtime_pages) }`.
pub fn alloc_runtime_pages(count: usize) -> Result<PhysAddr, EfiStatus> {
    if count == 0 {
        return Err(raw::EFI_INVALID_PARAMETER);
    }

    let bs = crate::efi::boot_services();
    if bs.is_null() {
        return Err(EfiStatus::ABORTED);
    }

    let mut addr: raw::PhysicalAddress = 0;
    // SAFETY: `bs` is valid during Boot Services; `addr` is an aligned writable
    // `EFI_PHYSICAL_ADDRESS` out-parameter.
    let stat = unsafe {
        let allocate_pages = ptr::addr_of!((*bs).allocate_pages).read();
        allocate_pages(
            raw::ALLOCATE_ANY_PAGES,
            raw::MEMORY_TYPE_RUNTIME_SERVICES_DATA,
            count,
            &raw mut addr,
        )
    };

    if !stat.is_ok() {
        return Err(stat);
    }

    Ok(addr)
}

/// Builds a serialized UEFI File Device Path rooted at [`boot_device`] for
/// `path_utf16_nul` (matching EDK2 `FileDevicePath(efi::boot_device, path)`).
///
/// Queries `EFI_DEVICE_PATH_PROTOCOL` on [`boot_device`] when non-null; if the
/// boot device handle is null or does not expose `DevicePathProtocol`, falls
/// back to a standalone FilePath + End device path (matching EDK2
/// `DevicePathUtilities.c:893-897`).
///
/// Returns `None` if UEFI Boot Services have exited (`boot_services()` is null),
/// if the device path on [`boot_device`] is malformed, or if building/allocation
/// fails.
#[must_use]
pub fn build_boot_file_device_path(path_utf16_nul: &[u16]) -> Option<Vec<u8>> {
    let bs = crate::efi::boot_services();
    if bs.is_null() {
        return None;
    }

    let dev = boot_device();
    let mut prefix_ptr: *const raw::DevicePathProtocol = ptr::null();

    if !dev.is_null() {
        let dp_guid = raw::DEVICE_PATH_PROTOCOL_GUID;
        let mut dp_iface: *mut c_void = ptr::null_mut();
        // SAFETY: `bs` is valid during Boot Services.
        let stat = unsafe {
            let handle_protocol = ptr::addr_of!((*bs).handle_protocol).read();
            handle_protocol(dev, &raw const dp_guid, &raw mut dp_iface)
        };
        if stat.is_ok() && !dp_iface.is_null() {
            prefix_ptr = dp_iface.cast::<raw::DevicePathProtocol>().cast_const();
        }
    }

    // SAFETY: `prefix_ptr` is either null or a live `EFI_DEVICE_PATH_PROTOCOL`
    // returned by firmware `HandleProtocol` during Boot Services.
    unsafe { raw::build_file_device_path_bytes(prefix_ptr, path_utf16_nul) }
}

/// Resets all `efi::boot` globals to zero/null for host/Miri unit tests without
/// calling `Close` on `BOOT_PARTITION`.
///
/// # Safety
/// Caller must hold `crate::efi::test_sync::EfiTestGuard`.
#[cfg(test)]
pub(crate) unsafe fn reset_for_test() {
    // SAFETY: Serialized exclusively by `EfiTestGuard`.
    unsafe {
        ptr::write(BOOT_PARTITION.get(), ObjWrap::null());
        ptr::write(BOOT_DEVICE.get(), ptr::null_mut());
        ptr::write(CURR_PHYS_BASE.get(), 0);
        ptr::write(CURR_IMG_SIZE.get(), 0);
        ptr::write(CPU_COUNT.get(), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use core::cell::UnsafeCell;
    use core::mem::offset_of;

    use crate::efi::file::{FileAttr, FileMode};
    use crate::efi::test_sync::EfiTestGuard;

    #[repr(C)]
    struct MockRootFile {
        protocol: raw::FileProtocol,
        close_calls: usize,
        open_calls: usize,
    }

    unsafe extern "efiapi" fn mock_root_close(this: *mut raw::FileProtocol) -> EfiStatus {
        let mock = this.cast::<MockRootFile>();
        // SAFETY: `this` points to `MockRootFile.protocol` at offset 0.
        unsafe {
            *ptr::addr_of_mut!((*mock).close_calls) += 1;
        }
        EfiStatus::SUCCESS
    }

    unsafe extern "efiapi" fn mock_root_open(
        this: *mut raw::FileProtocol,
        _new_handle: *mut *mut raw::FileProtocol,
        _name: *const u16,
        _mode: u64,
        _attr: u64,
    ) -> EfiStatus {
        let mock = this.cast::<MockRootFile>();
        // SAFETY: `this` points to `MockRootFile.protocol` at offset 0.
        unsafe {
            *ptr::addr_of_mut!((*mock).open_calls) += 1;
        }
        EfiStatus::NOT_FOUND
    }

    #[repr(C)]
    struct MockBootFs {
        protocol: raw::SimpleFileSystemProtocol,
        root_ptr: *mut raw::FileProtocol,
        open_vol_status: EfiStatus,
    }

    unsafe extern "efiapi" fn mock_boot_open_volume(
        this: *mut raw::SimpleFileSystemProtocol,
        root: *mut *mut raw::FileProtocol,
    ) -> EfiStatus {
        let mock = this.cast::<MockBootFs>();
        // SAFETY: `this` points to `MockBootFs.protocol` at offset 0.
        unsafe {
            let status = ptr::addr_of!((*mock).open_vol_status).read();
            if status.is_ok() {
                ptr::write(root, ptr::addr_of!((*mock).root_ptr).read());
            }
            status
        }
    }

    #[repr(C)]
    struct MockMp {
        protocol: raw::MpServicesProtocol,
        total_cpus: usize,
        enabled_cpus: usize,
        status: EfiStatus,
        calls: usize,
    }

    unsafe extern "efiapi" fn mock_get_num_procs(
        this: *mut raw::MpServicesProtocol,
        total: *mut usize,
        enabled: *mut usize,
    ) -> EfiStatus {
        let mock = this.cast::<MockMp>();
        // SAFETY: `this` points to `MockMp.protocol` at offset 0.
        unsafe {
            *ptr::addr_of_mut!((*mock).calls) += 1;
            let status = ptr::addr_of!((*mock).status).read();
            if status.is_ok() {
                ptr::write(total, ptr::addr_of!((*mock).total_cpus).read());
                ptr::write(enabled, ptr::addr_of!((*mock).enabled_cpus).read());
            }
            status
        }
    }

    struct MockBootCtx {
        curr_handle: Handle,
        dev_handle: Handle,
        loaded_img_ptr: *mut raw::LoadedImageProtocol,
        sfs_ptr: *mut raw::SimpleFileSystemProtocol,
        dev_path_ptr: *mut raw::DevicePathProtocol,
        mp_ptr: *mut raw::MpServicesProtocol,
        mp_locate_status: EfiStatus,
        alloc_calls: usize,
        last_alloc_type: u32,
        last_mem_type: u32,
        last_pages: usize,
        alloc_result_addr: raw::PhysicalAddress,
        alloc_status: EfiStatus,
    }

    static MOCK_BOOT_CTX: SyncCell<*mut MockBootCtx> = SyncCell::new(ptr::null_mut());

    unsafe extern "efiapi" fn mock_boot_handle_protocol(
        handle: Handle,
        protocol: *const raw::Guid,
        iface: *mut *mut c_void,
    ) -> EfiStatus {
        // SAFETY: `protocol` points to caller's GUID.
        let guid = unsafe { ptr::read(protocol) };
        // SAFETY: Serialized by `EfiTestGuard`.
        let ctx = unsafe { &*ptr::read(MOCK_BOOT_CTX.get()) };

        if handle == ctx.curr_handle && guid == raw::LOADED_IMAGE_PROTOCOL_GUID {
            // SAFETY: `iface` is valid out-pointer.
            unsafe {
                ptr::write(iface, ctx.loaded_img_ptr.cast::<c_void>());
            }
            return EfiStatus::SUCCESS;
        }
        if handle == ctx.dev_handle && guid == raw::SIMPLE_FILE_SYSTEM_PROTOCOL_GUID {
            // SAFETY: `iface` is valid out-pointer.
            unsafe {
                ptr::write(iface, ctx.sfs_ptr.cast::<c_void>());
            }
            return EfiStatus::SUCCESS;
        }
        if handle == ctx.dev_handle && guid == raw::DEVICE_PATH_PROTOCOL_GUID {
            if ctx.dev_path_ptr.is_null() {
                return raw::EFI_UNSUPPORTED;
            }
            // SAFETY: `iface` is valid out-pointer.
            unsafe {
                ptr::write(iface, ctx.dev_path_ptr.cast::<c_void>());
            }
            return EfiStatus::SUCCESS;
        }

        raw::EFI_UNSUPPORTED
    }

    unsafe extern "efiapi" fn mock_boot_locate_protocol(
        protocol: *const raw::Guid,
        registration: *mut c_void,
        iface: *mut *mut c_void,
    ) -> EfiStatus {
        assert!(registration.is_null());
        // SAFETY: `protocol` points to `MP_SERVICES_PROTOCOL_GUID`.
        assert_eq!(unsafe { ptr::read(protocol) }, raw::MP_SERVICES_PROTOCOL_GUID);
        // SAFETY: Serialized by `EfiTestGuard`.
        let ctx = unsafe { &*ptr::read(MOCK_BOOT_CTX.get()) };
        if ctx.mp_locate_status == EfiStatus::SUCCESS {
            // SAFETY: `iface` is valid out-pointer.
            unsafe {
                ptr::write(iface, ctx.mp_ptr.cast::<c_void>());
            }
        }
        ctx.mp_locate_status
    }

    unsafe extern "efiapi" fn mock_boot_allocate_pages(
        alloc_type: u32,
        memory_type: u32,
        pages: usize,
        memory: *mut raw::PhysicalAddress,
    ) -> EfiStatus {
        // SAFETY: Serialized by `EfiTestGuard`.
        let ctx = unsafe { &mut *ptr::read(MOCK_BOOT_CTX.get()) };
        ctx.alloc_calls += 1;
        ctx.last_alloc_type = alloc_type;
        ctx.last_mem_type = memory_type;
        ctx.last_pages = pages;
        if ctx.alloc_status.is_ok() {
            // SAFETY: `memory` is valid out-pointer.
            unsafe {
                ptr::write(memory, ctx.alloc_result_addr);
            }
        }
        ctx.alloc_status
    }

    struct BootBsScope {
        _guard: EfiTestGuard,
        con_out_ptr: *mut raw::SimpleTextOutputProtocol,
        bs_ptr: *mut raw::BootServices,
        st_ptr: *mut raw::SystemTable,
        ctx_ptr: *mut MockBootCtx,
        loaded_img_ptr: *mut raw::LoadedImageProtocol,
    }

    impl Drop for BootBsScope {
        fn drop(&mut self) {
            // Reset all global pointers BEFORE freeing heap backing.
            // SAFETY: `_guard` remains held throughout `drop`.
            unsafe {
                ptr::write(MOCK_BOOT_CTX.get(), ptr::null_mut());
                crate::efi::boot::reset_for_test();
                crate::efi::reset_tables_for_test();
                drop(Box::from_raw(self.st_ptr));
                drop(Box::from_raw(self.bs_ptr));
                drop(Box::from_raw(self.con_out_ptr));
                drop(Box::from_raw(self.ctx_ptr));
                drop(Box::from_raw(self.loaded_img_ptr));
            }
        }
    }

    #[test]
    fn find_boot_info_device_path_and_mark_boot_services_exited() {
        assert_eq!(offset_of!(MockRootFile, protocol), 0);
        assert_eq!(offset_of!(MockBootFs, protocol), 0);
        assert_eq!(offset_of!(MockMp, protocol), 0);

        let guard = EfiTestGuard::acquire();

        let mut root_proto = raw::FileProtocol::stub();
        root_proto.close = mock_root_close;
        root_proto.open = mock_root_open;
        let root_cell = UnsafeCell::new(MockRootFile {
            protocol: root_proto,
            close_calls: 0,
            open_calls: 0,
        });
        let root_ptr = root_cell.get().cast::<raw::FileProtocol>();

        let mut fs_proto = raw::SimpleFileSystemProtocol::stub();
        fs_proto.open_volume = mock_boot_open_volume;
        let fs_cell = UnsafeCell::new(MockBootFs {
            protocol: fs_proto,
            root_ptr,
            open_vol_status: EfiStatus::SUCCESS,
        });

        let mut mp_proto = raw::MpServicesProtocol::stub();
        mp_proto.get_number_of_processors = mock_get_num_procs;
        let mp_cell = UnsafeCell::new(MockMp {
            protocol: mp_proto,
            total_cpus: 16,
            enabled_cpus: 14,
            status: EfiStatus::SUCCESS,
            calls: 0,
        });

        // One 6-byte PCI node followed by 4-byte End-Entire node.
        let dev_path_bytes: UnsafeCell<[u8; 10]> = UnsafeCell::new([
            0x01, 0x01, 0x06, 0x00, 0x00, 0x02, 0x7F, 0xFF, 0x04, 0x00,
        ]);

        let curr_h: Handle = ptr::without_provenance_mut(0x1010);
        let dev_h: Handle = ptr::without_provenance_mut(0x2020);
        let img_base: *mut c_void = ptr::without_provenance_mut(0x0000_0000_2000_0000);

        let mut loaded_img = Box::new(raw::LoadedImageProtocol::zeroed());
        loaded_img.device_handle = dev_h;
        loaded_img.image_base = img_base;
        loaded_img.image_size = 0x1_8000;
        let loaded_img_ptr = Box::into_raw(loaded_img);

        let ctx = Box::new(MockBootCtx {
            curr_handle: curr_h,
            dev_handle: dev_h,
            loaded_img_ptr,
            sfs_ptr: fs_cell.get().cast::<raw::SimpleFileSystemProtocol>(),
            dev_path_ptr: dev_path_bytes.get().cast::<raw::DevicePathProtocol>(),
            mp_ptr: mp_cell.get().cast::<raw::MpServicesProtocol>(),
            mp_locate_status: EfiStatus::SUCCESS,
            alloc_calls: 0,
            last_alloc_type: 0xFF,
            last_mem_type: 0xFF,
            last_pages: 0,
            alloc_result_addr: 0x0000_0000_4000_0000,
            alloc_status: EfiStatus::SUCCESS,
        });
        let ctx_ptr = Box::into_raw(ctx);

        let con_out_ptr = Box::into_raw(Box::new(raw::SimpleTextOutputProtocol::stub()));

        let mut bs = Box::new(raw::BootServices::stub());
        bs.handle_protocol = mock_boot_handle_protocol;
        bs.locate_protocol = mock_boot_locate_protocol;
        bs.allocate_pages = mock_boot_allocate_pages;
        let bs_ptr = Box::into_raw(bs);

        let mut st = Box::new(raw::SystemTable::zeroed());
        st.con_out = con_out_ptr;
        st.boot_services = bs_ptr;
        let st_ptr = Box::into_raw(st);

        // SAFETY: Serialized by `guard`; all raw pointers come from `Box::into_raw`
        // or live `UnsafeCell`s declared before `scope`.
        unsafe {
            ptr::write(MOCK_BOOT_CTX.get(), ctx_ptr);
            crate::efi::init_tables(curr_h, st_ptr);
        }
        let scope = BootBsScope {
            _guard: guard,
            con_out_ptr,
            bs_ptr,
            st_ptr,
            ctx_ptr,
            loaded_img_ptr,
        };

        assert_eq!(crate::efi::boot_services(), bs_ptr);
        assert_eq!(crate::efi::con_out(), con_out_ptr);

        assert_eq!(find_boot_info(), EfiStatus::SUCCESS);
        assert_eq!(boot_partition().native(), root_ptr);
        assert_eq!(boot_device(), dev_h);
        assert_eq!(curr_phys_base(), 0x0000_0000_2000_0000);
        assert_eq!(curr_img_size(), 0x1_8000);
        assert_eq!(cpu_count(), 14);
        // Boot volume handle was NOT closed when stored in static `BOOT_PARTITION`.
        // SAFETY: No active call.
        assert_eq!(
            unsafe { ptr::addr_of!((*root_cell.get()).close_calls).read() },
            0
        );

        // `open_boot_file` dispatches on `BOOT_PARTITION` without closing it.
        assert_eq!(
            open_boot_file(&[b'\\' as u16, b'a' as u16, 0], FileMode::READ, FileAttr::NONE).err(),
            Some(EfiStatus::NOT_FOUND)
        );
        // SAFETY: No active call.
        unsafe {
            assert_eq!(ptr::addr_of!((*root_cell.get()).open_calls).read(), 1);
            assert_eq!(ptr::addr_of!((*root_cell.get()).close_calls).read(), 0);
        }

        // `build_boot_file_device_path` prepends boot device's PCI node.
        let built = build_boot_file_device_path(&[b'\\' as u16, b'b' as u16, 0])
            .expect("boot file device path must build");
        assert_eq!(
            built.as_slice(),
            &[
                0x01, 0x01, 0x06, 0x00, 0x00, 0x02, // PCI prefix
                0x04, 0x04, 0x0A, 0x00, b'\\', 0x00, b'b', 0x00, 0x00, 0x00, // FilePath
                0x7F, 0xFF, 0x04, 0x00, // End
            ]
        );

        // Simulate ExitBootServices: boot_services and con_out become null,
        // while snapshotted boot metadata survives and BootServices helpers
        // refuse to dereference firmware tables.
        crate::efi::mark_boot_services_exited();
        assert!(crate::efi::boot_services().is_null());
        assert!(crate::efi::con_out().is_null());
        assert_eq!(crate::efi::image_handle(), curr_h);
        assert_eq!(crate::efi::system_table(), st_ptr);

        assert_eq!(curr_phys_base(), 0x0000_0000_2000_0000);
        assert_eq!(curr_img_size(), 0x1_8000);
        assert_eq!(cpu_count(), 14);
        assert_eq!(boot_device(), dev_h);
        assert_eq!(boot_partition().native(), root_ptr);

        assert_eq!(alloc_runtime_pages(1), Err(EfiStatus::ABORTED));
        assert_eq!(build_boot_file_device_path(&[b'a' as u16, 0]), None);
        assert_eq!(
            open_boot_file(&[b'a' as u16, 0], FileMode::READ, FileAttr::NONE).err(),
            Some(EfiStatus::ABORTED)
        );
        assert_eq!(query_cpu_count(), EfiStatus::ABORTED);
        assert_eq!(cpu_count(), 0);

        drop(scope);
        // Confirm `BOOT_PARTITION` was never closed even after scope teardown.
        // SAFETY: `scope` dropped; no live raw pointers remain.
        assert_eq!(
            unsafe { ptr::addr_of!((*root_cell.get()).close_calls).read() },
            0
        );
    }

    #[test]
    fn query_cpu_count_and_alloc_runtime_pages_edge_cases_and_mem_bridge() {
        let guard = EfiTestGuard::acquire();

        let mut root_proto = raw::FileProtocol::stub();
        root_proto.close = mock_root_close;
        let root_cell = UnsafeCell::new(MockRootFile {
            protocol: root_proto,
            close_calls: 0,
            open_calls: 0,
        });

        let mut fs_proto = raw::SimpleFileSystemProtocol::stub();
        fs_proto.open_volume = mock_boot_open_volume;
        let fs_cell = UnsafeCell::new(MockBootFs {
            protocol: fs_proto,
            root_ptr: root_cell.get().cast::<raw::FileProtocol>(),
            open_vol_status: EfiStatus::SUCCESS,
        });

        let mut mp_proto = raw::MpServicesProtocol::stub();
        mp_proto.get_number_of_processors = mock_get_num_procs;
        let mp_cell = UnsafeCell::new(MockMp {
            protocol: mp_proto,
            total_cpus: 8,
            enabled_cpus: 8,
            status: EfiStatus::SUCCESS,
            calls: 0,
        });

        let curr_h: Handle = ptr::without_provenance_mut(0x3030);
        let dev_h: Handle = ptr::without_provenance_mut(0x4040);

        let mut loaded_img = Box::new(raw::LoadedImageProtocol::zeroed());
        loaded_img.device_handle = dev_h;
        loaded_img.image_base = ptr::without_provenance_mut(0x1000_0000);
        loaded_img.image_size = 0x4000;
        let loaded_img_ptr = Box::into_raw(loaded_img);

        let ctx = Box::new(MockBootCtx {
            curr_handle: curr_h,
            dev_handle: dev_h,
            loaded_img_ptr,
            sfs_ptr: fs_cell.get().cast::<raw::SimpleFileSystemProtocol>(),
            dev_path_ptr: ptr::null_mut(),
            mp_ptr: mp_cell.get().cast::<raw::MpServicesProtocol>(),
            mp_locate_status: EfiStatus::NOT_FOUND,
            alloc_calls: 0,
            last_alloc_type: 0xFF,
            last_mem_type: 0xFF,
            last_pages: 0,
            alloc_result_addr: 0x0000_0000_8000_0000,
            alloc_status: EfiStatus::SUCCESS,
        });
        let ctx_ptr = Box::into_raw(ctx);

        let con_out_ptr = Box::into_raw(Box::new(raw::SimpleTextOutputProtocol::stub()));
        let mut bs = Box::new(raw::BootServices::stub());
        bs.handle_protocol = mock_boot_handle_protocol;
        bs.locate_protocol = mock_boot_locate_protocol;
        bs.allocate_pages = mock_boot_allocate_pages;
        let bs_ptr = Box::into_raw(bs);

        let mut st = Box::new(raw::SystemTable::zeroed());
        st.con_out = con_out_ptr;
        st.boot_services = bs_ptr;
        let st_ptr = Box::into_raw(st);

        // SAFETY: Serialized by `guard`; raw pointers remain valid for `scope`.
        unsafe {
            ptr::write(MOCK_BOOT_CTX.get(), ctx_ptr);
            crate::efi::init_tables(curr_h, st_ptr);
        }
        let scope = BootBsScope {
            _guard: guard,
            con_out_ptr,
            bs_ptr,
            st_ptr,
            ctx_ptr,
            loaded_img_ptr,
        };

        // Missing MP Services: query_cpu_count returns NOT_FOUND and cpu_count == 0,
        // while find_boot_info still succeeds (`boot.cpp:59-61` parity).
        assert_eq!(query_cpu_count(), EfiStatus::NOT_FOUND);
        assert_eq!(cpu_count(), 0);
        assert_eq!(find_boot_info(), EfiStatus::SUCCESS);
        assert_eq!(cpu_count(), 0);

        // When MP Services is present, query_cpu_count prefers enabled count,
        // falls back to total when enabled == 0, and resets to 0 on error.
        // SAFETY: No active call.
        unsafe {
            (*scope.ctx_ptr).mp_locate_status = EfiStatus::SUCCESS;
        }
        assert_eq!(query_cpu_count(), EfiStatus::SUCCESS);
        assert_eq!(cpu_count(), 8);

        // Enabled < total -> stores enabled (12, not 16).
        // SAFETY: No active call.
        unsafe {
            ptr::write(ptr::addr_of_mut!((*mp_cell.get()).total_cpus), 16);
            ptr::write(ptr::addr_of_mut!((*mp_cell.get()).enabled_cpus), 12);
        }
        assert_eq!(query_cpu_count(), EfiStatus::SUCCESS);
        assert_eq!(cpu_count(), 12);

        // Enabled == 0 with non-zero total -> falls back to total (16).
        // SAFETY: No active call.
        unsafe {
            ptr::write(ptr::addr_of_mut!((*mp_cell.get()).enabled_cpus), 0);
        }
        assert_eq!(query_cpu_count(), EfiStatus::SUCCESS);
        assert_eq!(cpu_count(), 16);

        // Both enabled == 0 and total == 0 -> stores 0.
        // SAFETY: No active call.
        unsafe {
            ptr::write(ptr::addr_of_mut!((*mp_cell.get()).total_cpus), 0);
            ptr::write(ptr::addr_of_mut!((*mp_cell.get()).enabled_cpus), 0);
        }
        assert_eq!(query_cpu_count(), EfiStatus::SUCCESS);
        assert_eq!(cpu_count(), 0);

        // Restore non-zero count then verify GetNumberOfProcessors failure resets cpu_count to 0.
        // SAFETY: No active call.
        unsafe {
            ptr::write(ptr::addr_of_mut!((*mp_cell.get()).total_cpus), 8);
            ptr::write(ptr::addr_of_mut!((*mp_cell.get()).enabled_cpus), 6);
        }
        assert_eq!(query_cpu_count(), EfiStatus::SUCCESS);
        assert_eq!(cpu_count(), 6);

        // SAFETY: No active call.
        unsafe {
            ptr::write(
                ptr::addr_of_mut!((*mp_cell.get()).status),
                raw::EFI_DEVICE_ERROR,
            );
        }
        assert_eq!(query_cpu_count(), raw::EFI_DEVICE_ERROR);
        assert_eq!(cpu_count(), 0);

        // `alloc_runtime_pages(0)` rejects zero pages before calling firmware.
        assert_eq!(alloc_runtime_pages(0), Err(raw::EFI_INVALID_PARAMETER));
        // SAFETY: No active call.
        assert_eq!(unsafe { (*scope.ctx_ptr).alloc_calls }, 0);

        // `alloc_runtime_pages(8192)` requests AllocateAnyPages + EfiRuntimeServicesData.
        let base = alloc_runtime_pages(shared::heap::HVA_HEAP_PAGE_COUNT)
            .expect("alloc_runtime_pages must succeed");
        assert_eq!(base, 0x0000_0000_8000_0000);
        // SAFETY: No active call.
        unsafe {
            let c = &*scope.ctx_ptr;
            assert_eq!(c.alloc_calls, 1);
            assert_eq!(c.last_alloc_type, raw::ALLOCATE_ANY_PAGES);
            assert_eq!(c.last_mem_type, raw::MEMORY_TYPE_RUNTIME_SERVICES_DATA);
            assert_eq!(c.last_pages, 8192);
        }

        // Propagates AllocatePages failure.
        // SAFETY: No active call.
        unsafe {
            (*scope.ctx_ptr).alloc_status = EfiStatus::OUT_OF_RESOURCES;
        }
        assert_eq!(alloc_runtime_pages(16), Err(EfiStatus::OUT_OF_RESOURCES));

        // Direct signature compatibility witness bridging `alloc_runtime_pages`
        // into `crate::mem::init_with` without mutating `mem` statics.
        let alloc_fn: fn(usize) -> Result<PhysAddr, EfiStatus> = alloc_runtime_pages;
        let init_bridge: unsafe fn(fn(usize) -> Result<PhysAddr, EfiStatus>) -> EfiStatus =
            crate::mem::init_with;
        let retained_alloc: *const () = core::hint::black_box(alloc_fn as *const ());
        let retained_init: *const () = core::hint::black_box(init_bridge as *const ());
        assert!(!retained_alloc.is_null());
        assert!(!retained_init.is_null());

        // Fallback when boot device lacks DevicePathProtocol builds standalone FilePath.
        let standalone = build_boot_file_device_path(&[b'x' as u16, 0])
            .expect("fallback standalone device path must build");
        assert_eq!(
            standalone.as_slice(),
            &[
                0x04, 0x04, 0x08, 0x00, b'x', 0x00, 0x00, 0x00, 0x7F, 0xFF, 0x04, 0x00
            ]
        );

        drop(scope);
    }
}
