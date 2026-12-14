//! Native UEFI `EFI_LOADED_IMAGE_PROTOCOL` and image load/start wrapper for
//! `uefi-boot`.
//!
//! Reference sources (read-only):
//! - `reference-hyper-reV/uefi-boot/src/efi/image.hpp`
//! - EDK2 `MdePkg/Include/Protocol/LoadedImage.h`
//! - EDK2 `MdePkg/Include/Uefi/UefiSpec.h` (`LoadImage`, `StartImage`)
//! - `docs/PORTING.md` §5 #69
//! - `docs/LIFETIMES.tsv` row 56

use core::ffi::c_void;
use core::mem::{align_of, needs_drop, size_of};
use core::ptr;

use crate::efi::file::File;
use crate::efi::status::EfiStatus;
use crate::efi::{Handle, HandleObj, raw};

/// Non-owning wrapper over an `EFI_HANDLE` representing a loaded UEFI image
/// (`efi::image`, `image.hpp:21-126`).
///
/// Mirrors `efi::image : public handle_obj`: copying or dropping an [`Image`]
/// never unloads the image or invokes Boot Services. All protocol/service
/// methods require active UEFI Boot Services and return an error [`EfiStatus`]
/// if `crate::efi::boot_services()` is null.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Image {
    handle: HandleObj,
}

impl Image {
    /// Returns an [`Image`] wrapping the current image's `EFI_HANDLE`
    /// (`efi::image::curr`, `image.hpp:81-84`).
    #[must_use]
    #[inline]
    pub fn curr() -> Self {
        Self::from_handle(crate::efi::image_handle())
    }

    /// Constructs a non-owning [`Image`] from a raw UEFI image [`Handle`].
    #[must_use]
    #[inline]
    pub const fn from_handle(handle: Handle) -> Self {
        Self {
            handle: HandleObj::new(handle),
        }
    }

    /// Returns the underlying raw UEFI image [`Handle`].
    #[must_use]
    #[inline]
    pub const fn handle(&self) -> Handle {
        self.handle.native()
    }

    /// Queries `EFI_LOADED_IMAGE_PROTOCOL` on this image handle
    /// (`efi::image::info`, `image.hpp:43-55`).
    pub fn info(&self) -> Result<*mut raw::LoadedImageProtocol, EfiStatus> {
        let bs = crate::efi::boot_services();
        if bs.is_null() {
            return Err(EfiStatus::ABORTED);
        }

        let guid = raw::LOADED_IMAGE_PROTOCOL_GUID;
        let mut iface: *mut c_void = ptr::null_mut();

        // SAFETY: `bs` was installed by `efi::init_tables` and has not been
        // cleared by `mark_boot_services_exited`.
        let stat = unsafe {
            let handle_protocol = ptr::addr_of!((*bs).handle_protocol).read();
            handle_protocol(self.handle.native(), &raw const guid, &raw mut iface)
        };

        if !stat.is_ok() {
            return Err(stat);
        }
        if iface.is_null() {
            return Err(EfiStatus::ABORTED);
        }

        Ok(iface.cast::<raw::LoadedImageProtocol>())
    }

    /// Returns the loaded image's base address (`LoadedImage->ImageBase`,
    /// `image.hpp:66-69`).
    pub fn base_addr(&self) -> Result<*mut u8, EfiStatus> {
        let info_ptr = self.info()?;
        // SAFETY: `info_ptr` is a valid `LoadedImageProtocol` pointer returned
        // by `HandleProtocol`.
        let base = unsafe { ptr::addr_of!((*info_ptr).image_base).read() };
        Ok(base.cast::<u8>())
    }

    /// Returns the loaded image's byte size (`LoadedImage->ImageSize`,
    /// `image.hpp:71-74`).
    pub fn size(&self) -> Result<u64, EfiStatus> {
        let info_ptr = self.info()?;
        // SAFETY: `info_ptr` is a valid `LoadedImageProtocol` pointer returned
        // by `HandleProtocol`.
        let img_size = unsafe { ptr::addr_of!((*info_ptr).image_size).read() };
        Ok(img_size)
    }

    /// Loads a UEFI PE image from an in-memory byte slice via
    /// `BootServices::LoadImage(FALSE, gImageHandle, NULL, buf, len, &out)`
    /// (`efi::image::load(span)`, `image.hpp:86-97`).
    pub fn load_from_bytes(buf: &[u8]) -> Result<Self, EfiStatus> {
        let bs = crate::efi::boot_services();
        if bs.is_null() {
            return Err(EfiStatus::ABORTED);
        }

        let mut img_handle: Handle = ptr::null_mut();
        // SAFETY: `bs` is valid during Boot Services; `buf` is a live readable
        // slice of `buf.len()` bytes; `img_handle` is a valid out-pointer.
        let stat = unsafe {
            let load_image = ptr::addr_of!((*bs).load_image).read();
            load_image(
                raw::FALSE,
                crate::efi::image_handle(),
                ptr::null(),
                buf.as_ptr().cast::<c_void>(),
                buf.len(),
                &raw mut img_handle,
            )
        };

        if !stat.is_ok() {
            return Err(stat);
        }
        if img_handle.is_null() {
            return Err(EfiStatus::ABORTED);
        }

        Ok(Self::from_handle(img_handle))
    }

    /// Reads the entire file via [`File::read_all`] and loads it via
    /// [`Self::load_from_bytes`] (`efi::image::load(const file&)`,
    /// `image.hpp:99-107`).
    pub fn load_from_file(file: &File) -> Result<Self, EfiStatus> {
        let buf = file.read_all()?;
        Self::load_from_bytes(&buf)
    }

    /// Loads a UEFI PE image from a raw UEFI device path via
    /// `BootServices::LoadImage(FALSE, parent_handle, dev_path, NULL, 0, &out)`.
    ///
    /// # Safety
    /// - `dev_path` must be null (returns `Err(EFI_INVALID_PARAMETER)`) or
    ///   point to a valid, End-terminated serialized UEFI device path that
    ///   remains readable for the duration of `LoadImage`.
    unsafe fn load_from_device_path_with_parent(
        dev_path: *const raw::DevicePathProtocol,
        parent_handle: Handle,
    ) -> Result<Self, EfiStatus> {
        if dev_path.is_null() {
            return Err(raw::EFI_INVALID_PARAMETER);
        }

        let bs = crate::efi::boot_services();
        if bs.is_null() {
            return Err(EfiStatus::ABORTED);
        }

        let mut img_handle: Handle = ptr::null_mut();
        // SAFETY: Caller guarantees `dev_path` points to a valid serialized
        // UEFI device path; `bs` is valid during Boot Services.
        let stat = unsafe {
            let load_image = ptr::addr_of!((*bs).load_image).read();
            load_image(
                raw::FALSE,
                parent_handle,
                dev_path,
                ptr::null(),
                0,
                &raw mut img_handle,
            )
        };

        if !stat.is_ok() {
            return Err(stat);
        }
        if img_handle.is_null() {
            return Err(EfiStatus::ABORTED);
        }

        Ok(Self::from_handle(img_handle))
    }

    /// Loads a UEFI PE image from a raw UEFI device path via
    /// `BootServices::LoadImage(FALSE, gImageHandle, dev_path, NULL, 0, &out)`
    /// (`efi::image::load(EFI_DEVICE_PATH_PROTOCOL*)`, `image.hpp:110-120`).
    ///
    /// # Safety
    /// - `dev_path` must be null (returns `Err(EFI_INVALID_PARAMETER)`) or
    ///   point to a valid, End-terminated serialized UEFI device path that
    ///   remains readable for the duration of `LoadImage`.
    pub unsafe fn load_from_device_path(
        dev_path: *const raw::DevicePathProtocol,
    ) -> Result<Self, EfiStatus> {
        // SAFETY: Caller upholds `load_from_device_path` preconditions for
        // `dev_path`.
        unsafe { Self::load_from_device_path_with_parent(dev_path, crate::efi::image_handle()) }
    }

    /// Validates a serialized UEFI device path byte slice and loads the target
    /// image via `BootServices::LoadImage`.
    pub fn load_from_device_path_bytes(dev_path_bytes: &[u8]) -> Result<Self, EfiStatus> {
        if raw::validated_device_path_prefix_len(dev_path_bytes).is_none() {
            return Err(raw::EFI_INVALID_PARAMETER);
        }

        // A manually mapped image handle has no DXE core private data, so
        // passing it to `LoadImage` fails firmware handle validation. Prefer
        // `EFI_LOADED_IMAGE_PROTOCOL.ParentHandle` (firmware-issued) and fall
        // back to the current handle if unavailable or null.
        let curr = Self::curr();
        let parent_handle = match curr.info() {
            Ok(info_ptr) => {
                // SAFETY: `info_ptr` is a valid `LoadedImageProtocol` pointer
                // returned by `HandleProtocol`.
                let parent = unsafe { ptr::addr_of!((*info_ptr).parent_handle).read() };
                if parent.is_null() {
                    curr.handle()
                } else {
                    parent
                }
            }
            Err(_) => curr.handle(),
        };

        // SAFETY: `dev_path_bytes` was just validated as a complete
        // End-terminated UEFI device path, and `DevicePathProtocol` has
        // alignment 1.
        unsafe {
            Self::load_from_device_path_with_parent(
                dev_path_bytes.as_ptr().cast::<raw::DevicePathProtocol>(),
                parent_handle,
            )
        }
    }

    /// Transfers control to this loaded image via
    /// `BootServices::StartImage(handle, NULL, NULL)`
    /// (`efi::image::start`, `image.hpp:122-125`).
    pub fn start(&self) -> EfiStatus {
        let bs = crate::efi::boot_services();
        if bs.is_null() {
            return EfiStatus::ABORTED;
        }

        // SAFETY: `bs` is valid during Boot Services.
        unsafe {
            let start_image = ptr::addr_of!((*bs).start_image).read();
            start_image(self.handle.native(), ptr::null_mut(), ptr::null_mut())
        }
    }
}

const _: () = {
    assert!(size_of::<Image>() == size_of::<Handle>());
    assert!(align_of::<Image>() == align_of::<Handle>());
    assert!(!needs_drop::<Image>());
};

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::UnsafeCell;
    use core::mem::offset_of;

    use crate::efi::file_info;
    use crate::efi::test_sync::EfiTestGuard;
    use crate::efi::SyncCell;

    struct MockImageBsCtx {
        expected_handle: Handle,
        loaded_info_ptr: *mut raw::LoadedImageProtocol,
        handle_proto_status: EfiStatus,
        load_calls: usize,
        last_boot_policy: raw::Boolean,
        last_parent: Handle,
        last_dev_path_ptr: *const raw::DevicePathProtocol,
        last_source_bytes: Vec<u8>,
        load_result_handle: Handle,
        load_status: EfiStatus,
        start_calls: usize,
        last_started_handle: Handle,
        start_status: EfiStatus,
    }

    static MOCK_IMG_CTX: SyncCell<*mut MockImageBsCtx> = SyncCell::new(ptr::null_mut());

    unsafe extern "efiapi" fn mock_img_handle_protocol(
        handle: Handle,
        protocol: *const raw::Guid,
        iface: *mut *mut c_void,
    ) -> EfiStatus {
        // SAFETY: `protocol` points to `LOADED_IMAGE_PROTOCOL_GUID`.
        assert_eq!(unsafe { ptr::read(protocol) }, raw::LOADED_IMAGE_PROTOCOL_GUID);
        // SAFETY: Serialized by `EfiTestGuard`.
        let ctx = unsafe { &*ptr::read(MOCK_IMG_CTX.get()) };
        if handle != ctx.expected_handle {
            return raw::EFI_UNSUPPORTED;
        }
        if ctx.handle_proto_status.is_ok() {
            // SAFETY: `iface` is valid out-pointer.
            unsafe {
                ptr::write(iface, ctx.loaded_info_ptr.cast::<c_void>());
            }
        }
        ctx.handle_proto_status
    }

    unsafe extern "efiapi" fn mock_img_load_image(
        boot_policy: raw::Boolean,
        parent_image_handle: Handle,
        device_path: *const raw::DevicePathProtocol,
        source_buffer: *const c_void,
        source_size: usize,
        image_handle: *mut Handle,
    ) -> EfiStatus {
        // SAFETY: Serialized by `EfiTestGuard`.
        let ctx = unsafe { &mut *ptr::read(MOCK_IMG_CTX.get()) };
        ctx.load_calls += 1;
        ctx.last_boot_policy = boot_policy;
        ctx.last_parent = parent_image_handle;
        ctx.last_dev_path_ptr = device_path;
        ctx.last_source_bytes.clear();
        if !source_buffer.is_null() && source_size > 0 {
            // SAFETY: Caller passes valid `source_buffer` of `source_size` bytes.
            let slice = unsafe { core::slice::from_raw_parts(source_buffer.cast::<u8>(), source_size) };
            ctx.last_source_bytes.extend_from_slice(slice);
        }
        if ctx.load_status.is_ok() {
            // SAFETY: `image_handle` is a valid out-pointer.
            unsafe {
                ptr::write(image_handle, ctx.load_result_handle);
            }
        }
        ctx.load_status
    }

    unsafe extern "efiapi" fn mock_img_start_image(
        image_handle: Handle,
        exit_data_size: *mut usize,
        exit_data: *mut *mut u16,
    ) -> EfiStatus {
        assert!(exit_data_size.is_null());
        assert!(exit_data.is_null());
        // SAFETY: Serialized by `EfiTestGuard`.
        let ctx = unsafe { &mut *ptr::read(MOCK_IMG_CTX.get()) };
        ctx.start_calls += 1;
        ctx.last_started_handle = image_handle;
        ctx.start_status
    }

    struct ImgBsScope {
        _guard: EfiTestGuard,
        bs_ptr: *mut raw::BootServices,
        st_ptr: *mut raw::SystemTable,
        ctx_ptr: *mut MockImageBsCtx,
        info_ptr: *mut raw::LoadedImageProtocol,
    }

    impl Drop for ImgBsScope {
        fn drop(&mut self) {
            // Clear globals before reclaiming heap allocations.
            // SAFETY: `_guard` remains held throughout `drop`.
            unsafe {
                ptr::write(MOCK_IMG_CTX.get(), ptr::null_mut());
                crate::efi::reset_tables_for_test();
                drop(Box::from_raw(self.st_ptr));
                drop(Box::from_raw(self.bs_ptr));
                drop(Box::from_raw(self.ctx_ptr));
                drop(Box::from_raw(self.info_ptr));
            }
        }
    }

    fn setup_img_scope(curr_handle: Handle, loaded_handle: Handle, base: *mut c_void, size: u64) -> ImgBsScope {
        let guard = EfiTestGuard::acquire();

        let mut info = Box::new(raw::LoadedImageProtocol::zeroed());
        info.revision = raw::EFI_LOADED_IMAGE_PROTOCOL_REVISION;
        info.image_base = base;
        info.image_size = size;
        let info_ptr = Box::into_raw(info);

        let ctx = Box::new(MockImageBsCtx {
            expected_handle: curr_handle,
            loaded_info_ptr: info_ptr,
            handle_proto_status: EfiStatus::SUCCESS,
            load_calls: 0,
            last_boot_policy: 0xFF,
            last_parent: ptr::null_mut(),
            last_dev_path_ptr: ptr::null(),
            last_source_bytes: Vec::new(),
            load_result_handle: loaded_handle,
            load_status: EfiStatus::SUCCESS,
            start_calls: 0,
            last_started_handle: ptr::null_mut(),
            start_status: EfiStatus::SUCCESS,
        });
        let ctx_ptr = Box::into_raw(ctx);

        let mut bs = Box::new(raw::BootServices::stub());
        bs.handle_protocol = mock_img_handle_protocol;
        bs.load_image = mock_img_load_image;
        bs.start_image = mock_img_start_image;
        let bs_ptr = Box::into_raw(bs);

        let mut st = Box::new(raw::SystemTable::zeroed());
        st.boot_services = bs_ptr;
        let st_ptr = Box::into_raw(st);

        // SAFETY: Serialized by `guard`; all raw pointers come from `Box::into_raw`.
        unsafe {
            ptr::write(MOCK_IMG_CTX.get(), ctx_ptr);
            crate::efi::init_tables(curr_handle, st_ptr);
        }

        ImgBsScope {
            _guard: guard,
            bs_ptr,
            st_ptr,
            ctx_ptr,
            info_ptr,
        }
    }

    #[test]
    fn image_info_base_size_and_exit_boot_services_guard() {
        let curr_h: Handle = ptr::without_provenance_mut(0x1111);
        let child_h: Handle = ptr::without_provenance_mut(0x2222);
        let img_base: *mut c_void = ptr::without_provenance_mut(0x0000_0001_4000_0000);
        let scope = setup_img_scope(curr_h, child_h, img_base, 0x3_4000);

        let curr = Image::curr();
        assert_eq!(curr.handle(), curr_h);
        assert_eq!(curr.info(), Ok(scope.info_ptr));
        assert_eq!(curr.base_addr(), Ok(img_base.cast::<u8>()));
        assert_eq!(curr.size(), Ok(0x3_4000));

        // Unknown handle propagates HandleProtocol error.
        let other = Image::from_handle(ptr::without_provenance_mut(0x9999));
        assert_eq!(other.info(), Err(raw::EFI_UNSUPPORTED));
        assert_eq!(other.base_addr(), Err(raw::EFI_UNSUPPORTED));
        assert_eq!(other.size(), Err(raw::EFI_UNSUPPORTED));

        // After mark_boot_services_exited(), all BootServices calls fail cleanly.
        crate::efi::mark_boot_services_exited();
        assert_eq!(curr.info(), Err(EfiStatus::ABORTED));
        assert_eq!(Image::load_from_bytes(b"MZ"), Err(EfiStatus::ABORTED));
        assert_eq!(curr.start(), EfiStatus::ABORTED);

        drop(scope);
    }

    #[repr(C)]
    struct SimpleMockFile {
        protocol: raw::FileProtocol,
        payload: [u8; 4],
        read_pos: usize,
        info_bytes: [u8; 84],
        close_calls: usize,
    }

    unsafe extern "efiapi" fn simple_mock_get_info(
        this: *mut raw::FileProtocol,
        _ty: *const raw::Guid,
        size: *mut usize,
        buf: *mut c_void,
    ) -> EfiStatus {
        let mock = this.cast::<SimpleMockFile>();
        // SAFETY: `this` points to `SimpleMockFile.protocol` at offset 0.
        unsafe {
            let info_ptr = ptr::addr_of!((*mock).info_bytes).cast::<u8>();
            let info_len = 84usize;
            if buf.is_null() {
                ptr::write(size, info_len);
                return EfiStatus::BUFFER_TOO_SMALL;
            }
            let cap = ptr::read(size);
            let n = cap.min(info_len);
            ptr::copy_nonoverlapping(info_ptr, buf.cast::<u8>(), n);
            ptr::write(size, n);
            EfiStatus::SUCCESS
        }
    }

    unsafe extern "efiapi" fn simple_mock_read(
        this: *mut raw::FileProtocol,
        size: *mut usize,
        buf: *mut c_void,
    ) -> EfiStatus {
        let mock = this.cast::<SimpleMockFile>();
        // SAFETY: `this` points to `SimpleMockFile.protocol` at offset 0.
        unsafe {
            let cap = ptr::read(size);
            let pos_ptr = ptr::addr_of_mut!((*mock).read_pos);
            let pos = ptr::read(pos_ptr);
            let avail = 4usize.saturating_sub(pos);
            let n = cap.min(avail);
            if n > 0 {
                ptr::copy_nonoverlapping(
                    ptr::addr_of!((*mock).payload).cast::<u8>().add(pos),
                    buf.cast::<u8>(),
                    n,
                );
                ptr::write(pos_ptr, pos + n);
            }
            ptr::write(size, n);
            EfiStatus::SUCCESS
        }
    }

    unsafe extern "efiapi" fn simple_mock_close(this: *mut raw::FileProtocol) -> EfiStatus {
        let mock = this.cast::<SimpleMockFile>();
        // SAFETY: `this` points to `SimpleMockFile.protocol` at offset 0.
        unsafe {
            *ptr::addr_of_mut!((*mock).close_calls) += 1;
        }
        EfiStatus::SUCCESS
    }

    #[test]
    fn image_load_from_bytes_file_device_path_and_start() {
        assert_eq!(offset_of!(SimpleMockFile, protocol), 0);

        let curr_h: Handle = ptr::without_provenance_mut(0x3333);
        let loaded_h: Handle = ptr::without_provenance_mut(0x4444);
        let scope = setup_img_scope(curr_h, loaded_h, ptr::null_mut(), 0);

        // 1. load_from_bytes
        let loaded = Image::load_from_bytes(b"MZ\x90\x00").expect("load_from_bytes must succeed");
        assert_eq!(loaded.handle(), loaded_h);
        // SAFETY: No active call.
        unsafe {
            let c = &*scope.ctx_ptr;
            assert_eq!(c.load_calls, 1);
            assert_eq!(c.last_boot_policy, raw::FALSE);
            assert_eq!(c.last_parent, curr_h);
            assert!(c.last_dev_path_ptr.is_null());
            assert_eq!(c.last_source_bytes.as_slice(), b"MZ\x90\x00");
        }

        // 2. load_from_file
        let mut info_bytes = [0u8; 84];
        info_bytes[0..8].copy_from_slice(&84u64.to_le_bytes());
        info_bytes[8..16].copy_from_slice(&4u64.to_le_bytes());
        info_bytes[file_info::HEADER_SIZE] = b'a';
        info_bytes[file_info::HEADER_SIZE + 1] = 0;
        info_bytes[file_info::HEADER_SIZE + 2] = 0;
        info_bytes[file_info::HEADER_SIZE + 3] = 0;

        let mut fproto = raw::FileProtocol::stub();
        fproto.get_info = simple_mock_get_info;
        fproto.read = simple_mock_read;
        fproto.close = simple_mock_close;
        let mock_file = UnsafeCell::new(SimpleMockFile {
            protocol: fproto,
            payload: *b"PE\x00\x00",
            read_pos: 0,
            info_bytes,
            close_calls: 0,
        });
        // SAFETY: `mock_file` stays live for the block and is closed on drop.
        let file = unsafe { File::from_raw(mock_file.get().cast::<raw::FileProtocol>()) };
        let loaded_from_file =
            Image::load_from_file(&file).expect("load_from_file must read and load bytes");
        assert_eq!(loaded_from_file.handle(), loaded_h);
        // SAFETY: No active call.
        unsafe {
            let c = &*scope.ctx_ptr;
            assert_eq!(c.load_calls, 2);
            assert_eq!(c.last_source_bytes.as_slice(), b"PE\x00\x00");
        }
        drop(file);
        // SAFETY: No active call.
        assert_eq!(
            unsafe { ptr::addr_of!((*mock_file.get()).close_calls).read() },
            1
        );

        // 3. load_from_device_path & load_from_device_path_bytes
        // Null raw pointer and malformed bytes must be rejected before calling LoadImage.
        // SAFETY: Null pointer is explicitly rejected without dereference.
        assert_eq!(
            unsafe { Image::load_from_device_path(ptr::null()) },
            Err(raw::EFI_INVALID_PARAMETER)
        );
        assert_eq!(
            Image::load_from_device_path_bytes(&[0x04, 0x04, 0x06, 0x00]),
            Err(raw::EFI_INVALID_PARAMETER)
        );
        // SAFETY: No active call.
        assert_eq!(unsafe { (*scope.ctx_ptr).load_calls }, 2);

        let dp = raw::build_file_device_path_from_slice(
            None,
            &[b'\\' as u16, b'b' as u16, 0],
        )
        .expect("valid standalone device path");
        let loaded_dp = Image::load_from_device_path_bytes(&dp)
            .expect("load_from_device_path_bytes must succeed");
        assert_eq!(loaded_dp.handle(), loaded_h);
        // SAFETY: No active call.
        unsafe {
            let c = &*scope.ctx_ptr;
            assert_eq!(c.load_calls, 3);
            assert_eq!(c.last_boot_policy, raw::FALSE);
            assert_eq!(c.last_parent, curr_h);
            assert_eq!(
                c.last_dev_path_ptr,
                dp.as_ptr().cast::<raw::DevicePathProtocol>()
            );
            assert!(c.last_source_bytes.is_empty());
        }

        // 3b. When `LoadedImageProtocol.parent_handle` is non-null, prefer it
        // over the current handle; when HandleProtocol fails, fall back to
        // `curr_h`.
        let parent_h: Handle = ptr::without_provenance_mut(0x5555);
        // SAFETY: No active call.
        unsafe {
            (*scope.info_ptr).parent_handle = parent_h;
        }
        let loaded_dp_parent = Image::load_from_device_path_bytes(&dp)
            .expect("load_from_device_path_bytes with parent_handle must succeed");
        assert_eq!(loaded_dp_parent.handle(), loaded_h);
        // SAFETY: No active call.
        unsafe {
            let c = &*scope.ctx_ptr;
            assert_eq!(c.load_calls, 4);
            assert_eq!(c.last_parent, parent_h);
            (*scope.ctx_ptr).handle_proto_status = raw::EFI_UNSUPPORTED;
        }
        let loaded_dp_fallback = Image::load_from_device_path_bytes(&dp)
            .expect("load_from_device_path_bytes fallback must succeed");
        assert_eq!(loaded_dp_fallback.handle(), loaded_h);
        // SAFETY: No active call.
        unsafe {
            let c = &*scope.ctx_ptr;
            assert_eq!(c.load_calls, 5);
            assert_eq!(c.last_parent, curr_h);
            (*scope.ctx_ptr).handle_proto_status = EfiStatus::SUCCESS;
            (*scope.info_ptr).parent_handle = ptr::null_mut();
        }

        // 4. start() dispatches StartImage and propagates non-success status.
        assert_eq!(loaded_dp.start(), EfiStatus::SUCCESS);
        // SAFETY: No active call.
        unsafe {
            let c = &mut *scope.ctx_ptr;
            assert_eq!(c.start_calls, 1);
            assert_eq!(c.last_started_handle, loaded_h);
            c.start_status = EfiStatus::NOT_FOUND;
            c.load_status = EfiStatus::OUT_OF_RESOURCES;
        }
        assert_eq!(loaded_dp.start(), EfiStatus::NOT_FOUND);
        assert_eq!(
            Image::load_from_bytes(&vec![0x4D, 0x5A]),
            Err(EfiStatus::OUT_OF_RESOURCES)
        );

        drop(scope);
    }
}
