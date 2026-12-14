//! Native UEFI `EFI_FILE_PROTOCOL` and `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL`
//! wrappers for `uefi-boot`.
//!
//! Reference sources (read-only):
//! - `reference-hyper-reV/uefi-boot/src/efi/file.hpp`
//! - `reference-hyper-reV/uefi-boot/src/efi/file.cpp`
//! - EDK2 `MdePkg/Include/Protocol/SimpleFileSystem.h`
//! - EDK2 `MdePkg/Include/Guid/FileInfo.h`
//! - `docs/PORTING.md` §5 #69
//! - `docs/LIFETIMES.tsv` row 54

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;

use crate::efi::file_info::{self, FileInfo};
use crate::efi::status::EfiStatus;
use crate::efi::{Handle, ObjWrap, raw};

/// UEFI `EFI_FILE_PROTOCOL.Open` mode flags (`efi::file::mode`, `file.hpp:71-79`).
pub struct FileMode;

impl FileMode {
    /// `EFI_FILE_MODE_READ` (`0x1`).
    pub const READ: u64 = raw::EFI_FILE_MODE_READ;

    /// `EFI_FILE_MODE_WRITE` (`0x2`).
    pub const WRITE: u64 = raw::EFI_FILE_MODE_WRITE;

    /// `EFI_FILE_MODE_CREATE` (`0x8000_0000_0000_0000`).
    pub const CREATE: u64 = raw::EFI_FILE_MODE_CREATE;

    /// `EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE`.
    pub const READ_WRITE: u64 = Self::READ | Self::WRITE;

    /// `EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | EFI_FILE_MODE_CREATE`.
    pub const ALL: u64 = Self::READ | Self::WRITE | Self::CREATE;
}

/// UEFI `EFI_FILE_PROTOCOL` file attribute flags (`efi::file::attr`, `file.hpp:81-88`).
pub struct FileAttr;

impl FileAttr {
    /// No attribute bits set (`0`).
    pub const NONE: u64 = 0;

    /// `EFI_FILE_READ_ONLY` (`0x1`).
    pub const READ_ONLY: u64 = raw::EFI_FILE_READ_ONLY;

    /// `EFI_FILE_HIDDEN` (`0x2`).
    pub const HIDDEN: u64 = raw::EFI_FILE_HIDDEN;

    /// `EFI_FILE_SYSTEM` (`0x4`).
    pub const SYSTEM: u64 = raw::EFI_FILE_SYSTEM;

    /// Alias matching `efi::file::attr_file_system` (`EFI_FILE_SYSTEM`, `0x4`).
    pub const FILE_SYSTEM: u64 = raw::EFI_FILE_SYSTEM;

    /// `EFI_FILE_DIRECTORY` (`0x10`).
    pub const DIRECTORY: u64 = raw::EFI_FILE_DIRECTORY;

    /// `EFI_FILE_ARCHIVE` (`0x20`).
    pub const ARCHIVE: u64 = raw::EFI_FILE_ARCHIVE;

    /// `EFI_FILE_VALID_ATTR` (`0x37`).
    pub const VALID_ATTR: u64 = raw::EFI_FILE_VALID_ATTR;
}

/// Owned byte buffer holding a serialized UEFI `EFI_FILE_INFO` record
/// (`efi::file::info_holder`, `file.hpp:56-69`).
///
/// Replaces the reference C++ unchecked `reinterpret_cast<info*>(buf.data())`
/// overlay with explicit unaligned-safe decoding via [`FileInfoBuf::parsed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInfoBuf {
    raw: Vec<u8>,
}

impl FileInfoBuf {
    /// Wraps an owned serialized `EFI_FILE_INFO` byte buffer.
    #[must_use]
    #[inline]
    pub fn from_vec(raw: Vec<u8>) -> Self {
        Self { raw }
    }

    /// Parses the serialized `EFI_FILE_INFO` bytes into an unaligned-safe
    /// [`FileInfo`] view borrowing this buffer.
    #[must_use]
    #[inline]
    pub fn parsed(&self) -> Option<FileInfo<'_>> {
        FileInfo::from_bytes(&self.raw)
    }

    /// Returns the raw serialized `EFI_FILE_INFO` bytes.
    #[must_use]
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Returns mutable access to the raw serialized `EFI_FILE_INFO` bytes
    /// (for in-place timestamp/attribute updates before [`File::set_info`]).
    #[must_use]
    #[inline]
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        &mut self.raw
    }

    /// Consumes this buffer and returns the underlying `Vec<u8>`.
    #[must_use]
    #[inline]
    pub fn into_vec(self) -> Vec<u8> {
        self.raw
    }
}

/// Move-only owning wrapper over an `EFI_FILE_PROTOCOL*` handle
/// (`efi::file`, `file.hpp:21-111`, `file.cpp:7-157`).
///
/// Dropping a non-null [`File`] calls `EFI_FILE_PROTOCOL.Close`. For static
/// boot-volume handles that outlive `ExitBootServices` (such as
/// `efi::boot::boot_partition`), transfer ownership out via [`File::into_raw`]
/// or [`File::forget_handle`] so `Drop` never invokes Boot Services firmware
/// pointers after `ExitBootServices`.
pub struct File {
    inner: ObjWrap<raw::FileProtocol>,
}

impl File {
    /// Constructs an empty (null) [`File`] handle.
    #[must_use]
    #[inline]
    pub const fn null() -> Self {
        Self {
            inner: ObjWrap::null(),
        }
    }

    /// Takes ownership of a raw `EFI_FILE_PROTOCOL*` handle.
    ///
    /// # Safety
    /// - `native` must be null or a valid, exclusively owned pointer to a live
    ///   `EFI_FILE_PROTOCOL` instance obtained during UEFI Boot Services.
    /// - The returned [`File`] must be closed, deleted, dropped, or disarmed
    ///   via [`Self::into_raw`] / [`Self::forget_handle`] strictly before
    ///   `ExitBootServices`.
    #[must_use]
    #[inline]
    pub const unsafe fn from_raw(native: *mut raw::FileProtocol) -> Self {
        Self {
            inner: ObjWrap::new(native),
        }
    }

    /// Returns the underlying raw `EFI_FILE_PROTOCOL*` pointer without
    /// transferring ownership.
    #[must_use]
    #[inline]
    pub const fn as_raw(&self) -> *mut raw::FileProtocol {
        self.inner.native()
    }

    /// Returns `true` if this handle is null (closed, deleted, or empty).
    #[must_use]
    #[inline]
    pub const fn is_null(&self) -> bool {
        self.inner.native().is_null()
    }

    /// Releases ownership of the raw `EFI_FILE_PROTOCOL*` pointer and clears
    /// `self` to null so [`Drop`] will NOT call `Close`.
    #[must_use]
    #[inline]
    pub fn into_raw(mut self) -> *mut raw::FileProtocol {
        self.inner.take().native()
    }

    /// Releases ownership as an opaque [`Handle`] without calling `Close` on
    /// drop, ensuring static handles (such as `boot_partition`) never invoke
    /// Boot Services after `ExitBootServices`.
    #[must_use]
    #[inline]
    pub fn forget_handle(mut self) -> Handle {
        self.inner.take().native().cast::<c_void>()
    }

    /// Opens a child file relative to a raw non-owning `EFI_FILE_PROTOCOL*`
    /// directory/volume handle without taking ownership of `native`.
    ///
    /// # Safety
    /// - `native` must be null (returns `Err(EFI_INVALID_PARAMETER)`) or a
    ///   valid pointer to a live `EFI_FILE_PROTOCOL` during UEFI Boot Services.
    pub unsafe fn open_raw(
        native: *mut raw::FileProtocol,
        name_utf16_nul: &[u16],
        mode: u64,
        attr: u64,
    ) -> Result<Self, EfiStatus> {
        if native.is_null() || !name_utf16_nul.contains(&0) {
            return Err(raw::EFI_INVALID_PARAMETER);
        }

        let mut child: *mut raw::FileProtocol = ptr::null_mut();
        // SAFETY: Caller guarantees `native` points to a live `FileProtocol`
        // vtable; `name_utf16_nul` was verified to contain a NUL terminator
        // within its slice bounds; `child` is a valid aligned out-pointer.
        let stat = unsafe {
            let open_fn = ptr::addr_of!((*native).open).read();
            open_fn(native, &raw mut child, name_utf16_nul.as_ptr(), mode, attr)
        };

        if !stat.is_ok() {
            return Err(stat);
        }
        if child.is_null() {
            return Err(EfiStatus::ABORTED);
        }

        Ok(Self {
            inner: ObjWrap::new(child),
        })
    }

    /// Opens a file or directory relative to `self` (`efi::file::open`,
    /// `file.cpp:30-42`).
    ///
    /// `name_utf16_nul` must contain a UTF-16 `0` NUL terminator within the
    /// slice; returns `Err(EFI_INVALID_PARAMETER)` otherwise.
    pub fn open(&self, name_utf16_nul: &[u16], mode: u64, attr: u64) -> Result<Self, EfiStatus> {
        // SAFETY: `self.inner` holds either null or a live `FileProtocol`
        // established at construction.
        unsafe { Self::open_raw(self.inner.native(), name_utf16_nul, mode, attr) }
    }

    /// Reads up to `buf.len()` bytes into `buf` and returns the number of bytes
    /// actually read (`efi::file::read`, `file.cpp:44-54`).
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, EfiStatus> {
        let native = self.inner.native();
        if native.is_null() {
            return Err(raw::EFI_INVALID_PARAMETER);
        }

        let mut size = buf.len();
        // SAFETY: `native` points to a live `FileProtocol`; `buf` is a live
        // writable slice of `size` bytes.
        let stat = unsafe {
            let read_fn = ptr::addr_of!((*native).read).read();
            read_fn(native, &raw mut size, buf.as_mut_ptr().cast::<c_void>())
        };

        if !stat.is_ok() {
            return Err(stat);
        }
        if size > buf.len() {
            return Err(EfiStatus::ABORTED);
        }

        Ok(size)
    }

    /// Reads the file contents into an owned byte vector in 64 KiB chunks until
    /// EOF, using [`Self::size`] only as a capacity hint so firmware reporting
    /// `FileSize == 0` still streams the file.
    pub fn read_all(&self) -> Result<Vec<u8>, EfiStatus> {
        const CHUNK_SIZE: usize = 64 * 1024;
        const MAX_TOTAL_SIZE: usize = 64 * 1024 * 1024;

        if self.inner.native().is_null() {
            return Err(raw::EFI_INVALID_PARAMETER);
        }

        let hint = match self.size() {
            Ok(file_size) => {
                crate::uefi_log!("file: size -> {}", file_size);
                usize::try_from(file_size)
                    .unwrap_or(MAX_TOTAL_SIZE)
                    .min(MAX_TOTAL_SIZE)
            }
            Err(stat) => {
                crate::uefi_log!("file: size hint err=0x{:x}", stat.value());
                0
            }
        };

        let mut bytes = Vec::new();
        if hint > 0 {
            let _ = bytes.try_reserve(hint);
        }

        let mut scratch = Vec::new();
        scratch
            .try_reserve_exact(CHUNK_SIZE)
            .map_err(|_| EfiStatus::OUT_OF_RESOURCES)?;
        scratch.resize(CHUNK_SIZE, 0u8);

        while bytes.len() < MAX_TOTAL_SIZE {
            let to_read = (MAX_TOTAL_SIZE - bytes.len()).min(scratch.len());
            match self.read(&mut scratch[..to_read]) {
                Ok(0) => {
                    crate::uefi_log!("file: chunk 0 -> {}", bytes.len());
                    break;
                }
                Ok(actual) => {
                    bytes
                        .try_reserve(actual)
                        .map_err(|_| EfiStatus::OUT_OF_RESOURCES)?;
                    bytes.extend_from_slice(&scratch[..actual]);
                    crate::uefi_log!("file: chunk {} -> {}", actual, bytes.len());
                }
                Err(stat) => {
                    crate::uefi_log!("file: chunk err=0x{:x} -> {}", stat.value(), bytes.len());
                    if bytes.is_empty() {
                        return Err(stat);
                    }
                    break;
                }
            }
        }

        Ok(bytes)
    }

    /// Writes `buf` to the file and returns the number of bytes actually
    /// written (`efi::file::write`, `file.cpp:68-78`).
    pub fn write(&self, buf: &[u8]) -> Result<usize, EfiStatus> {
        let native = self.inner.native();
        if native.is_null() {
            return Err(raw::EFI_INVALID_PARAMETER);
        }

        let mut size = buf.len();
        // SAFETY: `native` points to a live `FileProtocol`; `buf` is a live
        // readable slice of `size` bytes.
        let stat = unsafe {
            let write_fn = ptr::addr_of!((*native).write).read();
            write_fn(native, &raw mut size, buf.as_ptr().cast::<c_void>())
        };

        if !stat.is_ok() {
            return Err(stat);
        }
        if size > buf.len() {
            return Err(EfiStatus::ABORTED);
        }

        Ok(size)
    }

    /// Closes the file handle and clears `self` to null even on error
    /// (`efi::file::close`, `file.cpp:80-88`).
    ///
    /// Calling `close` on an already-closed/null handle is an idempotent no-op
    /// returning [`EfiStatus::SUCCESS`].
    pub fn close(&mut self) -> EfiStatus {
        let native = self.inner.take().native();
        if native.is_null() {
            return EfiStatus::SUCCESS;
        }

        // SAFETY: `native` was owned by `self` and has been removed from
        // `self.inner` before invoking `Close`, preventing double-close even
        // on failure or unwind.
        unsafe {
            let close_fn = ptr::addr_of!((*native).close).read();
            close_fn(native)
        }
    }

    /// Closes and deletes the file and clears `self` to null even on error
    /// (`efi::file::delete_`, `file.cpp:90-98`).
    pub fn delete(&mut self) -> EfiStatus {
        let native = self.inner.take().native();
        if native.is_null() {
            return raw::EFI_INVALID_PARAMETER;
        }

        // SAFETY: `native` was owned by `self` and has been removed from
        // `self.inner` before invoking `Delete` (UEFI `Delete` always closes
        // the handle regardless of status).
        unsafe {
            let delete_fn = ptr::addr_of!((*native).delete).read();
            delete_fn(native)
        }
    }

    /// Returns the file's logical byte size from [`Self::get_info`]
    /// (`efi::file::size`, `file.cpp:100-107`, returning `Err` instead of
    /// asserting on metadata failure).
    pub fn size(&self) -> Result<u64, EfiStatus> {
        let info = self.get_info()?;
        let parsed = info.parsed().ok_or(EfiStatus::ABORTED)?;
        Ok(parsed.header.file_size)
    }

    /// Queries `EFI_FILE_INFO` for this handle (`efi::file::get_info`,
    /// `file.cpp:109-127`).
    ///
    /// **Fixes reference `file.cpp:124` bug:** validates BOTH the initial
    /// `EFI_BUFFER_TOO_SMALL` probe status (plus required size bounds) AND the
    /// second `GetInfo` return status and returned byte length before exposing
    /// the buffer.
    pub fn get_info(&self) -> Result<FileInfoBuf, EfiStatus> {
        let native = self.inner.native();
        if native.is_null() {
            return Err(raw::EFI_INVALID_PARAMETER);
        }

        let info_type = raw::FILE_INFO_GUID;
        let mut required_size: usize = 0;

        // SAFETY: `native` points to a live `FileProtocol`; null buffer with
        // `*buffer_size == 0` is the UEFI size-probe protocol for `GetInfo`.
        let get_info_fn = unsafe { ptr::addr_of!((*native).get_info).read() };
        let probe_stat = unsafe {
            get_info_fn(
                native,
                &raw const info_type,
                &raw mut required_size,
                ptr::null_mut(),
            )
        };
        crate::uefi_log!(
            "file: probe required_size={} status=0x{:x}",
            required_size,
            probe_stat.value()
        );

        if probe_stat != EfiStatus::BUFFER_TOO_SMALL {
            return Err(if probe_stat.is_error() {
                probe_stat
            } else {
                EfiStatus::ABORTED
            });
        }

        if required_size < file_info::MIN_RECORD_SIZE {
            return Err(EfiStatus::ABORTED);
        }

        let mut buf = Vec::new();
        buf.try_reserve_exact(required_size)
            .map_err(|_| EfiStatus::OUT_OF_RESOURCES)?;
        buf.resize(required_size, 0u8);

        let mut out_size = required_size;
        // SAFETY: `buf` is a live writable buffer of `out_size` bytes.
        let stat = unsafe {
            get_info_fn(
                native,
                &raw const info_type,
                &raw mut out_size,
                buf.as_mut_ptr().cast::<c_void>(),
            )
        };
        crate::uefi_log!("file: out_size={} status=0x{:x}", out_size, stat.value());

        if !stat.is_ok() {
            return Err(stat);
        }
        if out_size > buf.len() {
            return Err(EfiStatus::ABORTED);
        }

        buf.truncate(out_size);
        let info_buf = FileInfoBuf { raw: buf };
        if let Some(parsed) = info_buf.parsed() {
            crate::uefi_log!(
                "file: info file_size={} phys={} attr=0x{:x} size_field={}",
                parsed.header.file_size,
                parsed.header.physical_size,
                parsed.header.attribute,
                parsed.header.size_of_info
            );
            let mut name_buf = [0u8; 96];
            let mut name_len = 0usize;
            for unit in parsed.file_name_units() {
                if name_len >= name_buf.len() {
                    break;
                }
                name_buf[name_len] = if (0x20..=0x7E).contains(&unit) {
                    unit as u8
                } else {
                    b'.'
                };
                name_len += 1;
            }
            if let Ok(name_ascii) = core::str::from_utf8(&name_buf[..name_len]) {
                crate::uefi_log!("file: name={}", name_ascii);
            }
        }
        Ok(info_buf)
    }

    /// Updates `EFI_FILE_INFO` on this handle (`efi::file::set_info`,
    /// `file.cpp:129-136`).
    pub fn set_info(&mut self, info: &FileInfoBuf) -> EfiStatus {
        let native = self.inner.native();
        if native.is_null() {
            return raw::EFI_INVALID_PARAMETER;
        }

        let info_type = raw::FILE_INFO_GUID;
        let bytes = info.as_bytes();

        // SAFETY: `native` points to a live `FileProtocol`; `bytes` is a live
        // readable byte slice of length `bytes.len()`.
        unsafe {
            let set_info_fn = ptr::addr_of!((*native).set_info).read();
            set_info_fn(
                native,
                &raw const info_type,
                bytes.len(),
                bytes.as_ptr().cast::<c_void>(),
            )
        }
    }

    /// Searches every exposed UEFI Simple File System volume and returns the
    /// first matching opened [`File`] (`efi::file::find`, `file.cpp:138-157`).
    ///
    /// **Fixes reference `file.cpp:145` bug:** opens `path_utf16_nul` on each
    /// volume root via `root.open(...)` rather than calling `root.find(...)`
    /// recursively.
    #[must_use]
    pub fn find(path_utf16_nul: &[u16], mode: u64, attr: u64) -> Option<Self> {
        if !path_utf16_nul.contains(&0) {
            return None;
        }

        let mut result: Option<Self> = None;
        let _ = FileSystem::foreach_vol(|root| match root.open(path_utf16_nul, mode, attr) {
            Ok(file) => {
                result = Some(file);
                true
            }
            Err(_) => false,
        });
        result
    }
}

impl Drop for File {
    fn drop(&mut self) {
        if !self.inner.native().is_null() {
            let _ = self.close();
        }
    }
}

/// Non-owning wrapper over `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL*`
/// (`efi::file_system`, `file.hpp:113-170`, `file.cpp:159-169`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSystem {
    inner: ObjWrap<raw::SimpleFileSystemProtocol>,
}

/// RAII guard ensuring a buffer returned by `LocateHandleBuffer` is always
/// released via `BootServices::free_pool`, even if the caller's callback panics.
struct PoolFreeGuard {
    bs: *mut raw::BootServices,
    buf: *mut c_void,
}

impl Drop for PoolFreeGuard {
    fn drop(&mut self) {
        if !self.bs.is_null() && !self.buf.is_null() {
            // SAFETY: `self.buf` was returned by `LocateHandleBuffer` on the
            // live `BootServices` table `self.bs` and has not yet been freed.
            unsafe {
                let free_pool = ptr::addr_of!((*self.bs).free_pool).read();
                let _ = free_pool(self.buf);
            }
        }
    }
}

impl FileSystem {
    /// Constructs a null [`FileSystem`] wrapper.
    #[must_use]
    #[inline]
    pub const fn null() -> Self {
        Self {
            inner: ObjWrap::null(),
        }
    }

    /// Wraps a raw `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL*` pointer.
    ///
    /// # Safety
    /// - `native` must be null or a valid pointer to a live
    ///   `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` instance during UEFI Boot Services.
    #[must_use]
    #[inline]
    pub const unsafe fn from_raw(native: *mut raw::SimpleFileSystemProtocol) -> Self {
        Self {
            inner: ObjWrap::new(native),
        }
    }

    /// Returns the underlying raw `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL*` pointer.
    #[must_use]
    #[inline]
    pub const fn as_raw(&self) -> *mut raw::SimpleFileSystemProtocol {
        self.inner.native()
    }

    /// Opens the root directory of this volume (`efi::file_system::volume`,
    /// `file.cpp:159-169`).
    pub fn volume(&self) -> Result<File, EfiStatus> {
        let native = self.inner.native();
        if native.is_null() {
            return Err(raw::EFI_INVALID_PARAMETER);
        }

        let mut root: *mut raw::FileProtocol = ptr::null_mut();
        // SAFETY: `native` points to a live `SimpleFileSystemProtocol`; `root`
        // is a valid aligned out-pointer.
        let stat = unsafe {
            let open_volume = ptr::addr_of!((*native).open_volume).read();
            open_volume(native, &raw mut root)
        };

        if !stat.is_ok() {
            return Err(stat);
        }
        if root.is_null() {
            return Err(EfiStatus::ABORTED);
        }

        // SAFETY: `OpenVolume` succeeded and returned an exclusively owned
        // root `EFI_FILE_PROTOCOL*` handle.
        Ok(unsafe { File::from_raw(root) })
    }

    /// Invokes `f(&fs)` for every `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` handle
    /// exposed by firmware, stopping early when `f` returns `true`
    /// (`efi::file_system::foreach`, `file.hpp:123-153`).
    pub fn foreach<F>(mut f: F) -> EfiStatus
    where
        F: FnMut(&FileSystem) -> bool,
    {
        let bs = crate::efi::boot_services();
        if bs.is_null() {
            return EfiStatus::ABORTED;
        }

        let guid = raw::SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
        let mut count: usize = 0;
        let mut handles: *mut Handle = ptr::null_mut();

        // SAFETY: `bs` was registered via `efi::init_tables` and has not been
        // cleared by `mark_boot_services_exited`.
        let stat = unsafe {
            let locate_handle_buffer = ptr::addr_of!((*bs).locate_handle_buffer).read();
            locate_handle_buffer(
                raw::LOCATE_BY_PROTOCOL,
                &raw const guid,
                ptr::null_mut(),
                &raw mut count,
                &raw mut handles,
            )
        };

        if !stat.is_ok() {
            return stat;
        }

        let _pool_guard = PoolFreeGuard {
            bs,
            buf: handles.cast::<c_void>(),
        };

        if count > 0 && handles.is_null() {
            return EfiStatus::ABORTED;
        }

        // SAFETY: `bs` is valid and `handle_protocol` is read by value.
        let handle_protocol = unsafe { ptr::addr_of!((*bs).handle_protocol).read() };

        for i in 0..count {
            // SAFETY: `handles` contains `count` valid `Handle` entries
            // returned by `LocateHandleBuffer`.
            let handle = unsafe { ptr::read(handles.add(i)) };
            let mut iface: *mut c_void = ptr::null_mut();
            // SAFETY: Querying `SIMPLE_FILE_SYSTEM_PROTOCOL_GUID` on `handle`.
            let proto_stat = unsafe { handle_protocol(handle, &raw const guid, &raw mut iface) };
            if !proto_stat.is_ok() || iface.is_null() {
                continue;
            }

            // SAFETY: `HandleProtocol` succeeded and populated `iface` with a
            // live `SimpleFileSystemProtocol` pointer.
            let fs = unsafe { FileSystem::from_raw(iface.cast::<raw::SimpleFileSystemProtocol>()) };
            if f(&fs) {
                break;
            }
        }

        EfiStatus::SUCCESS
    }

    /// Invokes `f(&root)` for every openable volume root directory, stopping
    /// early when `f` returns `true` (`efi::file_system::foreach_vol`,
    /// `file.hpp:158-169`).
    pub fn foreach_vol<F>(mut f: F) -> EfiStatus
    where
        F: FnMut(&File) -> bool,
    {
        Self::foreach(|fs| match fs.volume() {
            Ok(vol) => f(&vol),
            Err(_) => false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::vec;
    use core::cell::UnsafeCell;
    use core::mem::offset_of;

    use crate::efi::SyncCell;
    use crate::efi::test_sync::EfiTestGuard;

    struct MockFileState {
        data: Vec<u8>,
        read_pos: usize,
        read_limit: Option<usize>,
        read_overreport: Option<usize>,
        read_status: EfiStatus,
        written: Vec<u8>,
        write_status: EfiStatus,
        info_bytes: Vec<u8>,
        probe_status: EfiStatus,
        probe_size_override: Option<usize>,
        second_info_status: EfiStatus,
        second_info_size_override: Option<usize>,
        get_info_calls: usize,
        set_info_calls: usize,
        last_set_info: Vec<u8>,
        open_calls: usize,
        last_open_name: Vec<u16>,
        last_open_mode: u64,
        last_open_attr: u64,
        open_result_child: *mut raw::FileProtocol,
        open_status: EfiStatus,
        close_calls: usize,
        close_status: EfiStatus,
        delete_calls: usize,
        delete_status: EfiStatus,
    }

    impl MockFileState {
        fn new(data: &[u8]) -> Self {
            Self {
                data: data.to_vec(),
                read_pos: 0,
                read_limit: None,
                read_overreport: None,
                read_status: EfiStatus::SUCCESS,
                written: Vec::new(),
                write_status: EfiStatus::SUCCESS,
                info_bytes: make_valid_file_info(data.len() as u64, &[b'f' as u16, 0]),
                probe_status: EfiStatus::BUFFER_TOO_SMALL,
                probe_size_override: None,
                second_info_status: EfiStatus::SUCCESS,
                second_info_size_override: None,
                get_info_calls: 0,
                set_info_calls: 0,
                last_set_info: Vec::new(),
                open_calls: 0,
                last_open_name: Vec::new(),
                last_open_mode: 0,
                last_open_attr: 0,
                open_result_child: ptr::null_mut(),
                open_status: EfiStatus::NOT_FOUND,
                close_calls: 0,
                close_status: EfiStatus::SUCCESS,
                delete_calls: 0,
                delete_status: EfiStatus::SUCCESS,
            }
        }
    }

    #[repr(C)]
    struct MockFile {
        protocol: raw::FileProtocol,
        state: MockFileState,
    }

    fn make_valid_file_info(file_size: u64, name_utf16_nul: &[u16]) -> Vec<u8> {
        let total = file_info::HEADER_SIZE + name_utf16_nul.len() * 2;
        let mut buf = vec![0u8; total];
        buf[0..8].copy_from_slice(&(total as u64).to_le_bytes());
        buf[8..16].copy_from_slice(&file_size.to_le_bytes());
        buf[16..24].copy_from_slice(&file_size.to_le_bytes());
        buf[72..80].copy_from_slice(&FileAttr::ARCHIVE.to_le_bytes());
        for (idx, &unit) in name_utf16_nul.iter().enumerate() {
            let off = file_info::HEADER_SIZE + idx * 2;
            buf[off..off + 2].copy_from_slice(&unit.to_le_bytes());
        }
        buf
    }

    unsafe extern "efiapi" fn mock_file_open(
        this: *mut raw::FileProtocol,
        new_handle: *mut *mut raw::FileProtocol,
        file_name: *const u16,
        open_mode: u64,
        attributes: u64,
    ) -> EfiStatus {
        let mock = this.cast::<MockFile>();
        // SAFETY: `this` points to `MockFile.protocol` at offset 0 inside an
        // `UnsafeCell<MockFile>` whose provenance covers the whole struct.
        let st = unsafe { &mut *ptr::addr_of_mut!((*mock).state) };
        st.open_calls += 1;
        st.last_open_mode = open_mode;
        st.last_open_attr = attributes;
        st.last_open_name.clear();

        let mut i = 0usize;
        loop {
            // SAFETY: Caller (`File::open`) verified NUL termination within the slice.
            let unit = unsafe { ptr::read(file_name.add(i)) };
            st.last_open_name.push(unit);
            if unit == 0 {
                break;
            }
            i += 1;
        }

        if st.open_status.is_ok() {
            // SAFETY: `new_handle` is a valid out-pointer from `File::open_raw`.
            unsafe {
                ptr::write(new_handle, st.open_result_child);
            }
        }
        st.open_status
    }

    unsafe extern "efiapi" fn mock_file_close(this: *mut raw::FileProtocol) -> EfiStatus {
        let mock = this.cast::<MockFile>();
        // SAFETY: `this` points to `MockFile` at offset 0.
        let st = unsafe { &mut *ptr::addr_of_mut!((*mock).state) };
        st.close_calls += 1;
        st.close_status
    }

    unsafe extern "efiapi" fn mock_file_delete(this: *mut raw::FileProtocol) -> EfiStatus {
        let mock = this.cast::<MockFile>();
        // SAFETY: `this` points to `MockFile` at offset 0.
        let st = unsafe { &mut *ptr::addr_of_mut!((*mock).state) };
        st.delete_calls += 1;
        st.delete_status
    }

    unsafe extern "efiapi" fn mock_file_read(
        this: *mut raw::FileProtocol,
        buffer_size: *mut usize,
        buffer: *mut c_void,
    ) -> EfiStatus {
        let mock = this.cast::<MockFile>();
        // SAFETY: `this` points to `MockFile` at offset 0.
        let st = unsafe { &mut *ptr::addr_of_mut!((*mock).state) };
        if !st.read_status.is_ok() {
            return st.read_status;
        }

        // SAFETY: `buffer_size` is a valid in/out pointer from `File::read`.
        let req = unsafe { ptr::read(buffer_size) };
        let end = match st.read_limit {
            Some(lim) => st.data.len().min(lim),
            None => st.data.len(),
        };
        let avail = end.saturating_sub(st.read_pos);
        let to_copy = req.min(avail);
        if to_copy > 0 {
            // SAFETY: `buffer` has at least `req >= to_copy` writable bytes.
            unsafe {
                ptr::copy_nonoverlapping(
                    st.data.as_ptr().add(st.read_pos),
                    buffer.cast::<u8>(),
                    to_copy,
                );
            }
            st.read_pos += to_copy;
        }
        let reported = st.read_overreport.unwrap_or(to_copy);
        // SAFETY: `buffer_size` is writable.
        unsafe {
            ptr::write(buffer_size, reported);
        }
        EfiStatus::SUCCESS
    }

    unsafe extern "efiapi" fn mock_file_write(
        this: *mut raw::FileProtocol,
        buffer_size: *mut usize,
        buffer: *const c_void,
    ) -> EfiStatus {
        let mock = this.cast::<MockFile>();
        // SAFETY: `this` points to `MockFile` at offset 0.
        let st = unsafe { &mut *ptr::addr_of_mut!((*mock).state) };
        if !st.write_status.is_ok() {
            return st.write_status;
        }

        // SAFETY: `buffer_size` is valid and `buffer` has `len` readable bytes.
        let len = unsafe { ptr::read(buffer_size) };
        st.written.clear();
        if len > 0 {
            // SAFETY: `buffer` is valid for `len` bytes.
            let slice = unsafe { core::slice::from_raw_parts(buffer.cast::<u8>(), len) };
            st.written.extend_from_slice(slice);
        }
        EfiStatus::SUCCESS
    }

    unsafe extern "efiapi" fn mock_file_get_info(
        this: *mut raw::FileProtocol,
        info_type: *const raw::Guid,
        buffer_size: *mut usize,
        buffer: *mut c_void,
    ) -> EfiStatus {
        // SAFETY: `info_type` points to caller's `FILE_INFO_GUID`.
        let guid = unsafe { ptr::read(info_type) };
        assert_eq!(guid, raw::FILE_INFO_GUID);

        let mock = this.cast::<MockFile>();
        // SAFETY: `this` points to `MockFile` at offset 0.
        let st = unsafe { &mut *ptr::addr_of_mut!((*mock).state) };
        st.get_info_calls += 1;

        // SAFETY: `buffer_size` is valid in/out pointer.
        let cap = unsafe { ptr::read(buffer_size) };
        if buffer.is_null() {
            let needed = st.probe_size_override.unwrap_or(st.info_bytes.len());
            // SAFETY: `buffer_size` is writable.
            unsafe {
                ptr::write(buffer_size, needed);
            }
            return st.probe_status;
        }

        let copy_len = cap.min(st.info_bytes.len());
        if copy_len > 0 {
            // Populate viable bytes even when testing second-call error status so
            // only the status check can reject the failure.
            // SAFETY: `buffer` is valid for `cap >= copy_len` bytes.
            unsafe {
                ptr::copy_nonoverlapping(st.info_bytes.as_ptr(), buffer.cast::<u8>(), copy_len);
            }
        }
        let reported = st.second_info_size_override.unwrap_or(copy_len);
        // SAFETY: `buffer_size` is writable.
        unsafe {
            ptr::write(buffer_size, reported);
        }
        st.second_info_status
    }

    unsafe extern "efiapi" fn mock_file_set_info(
        this: *mut raw::FileProtocol,
        info_type: *const raw::Guid,
        buffer_size: usize,
        buffer: *const c_void,
    ) -> EfiStatus {
        // SAFETY: `info_type` points to caller's `FILE_INFO_GUID`.
        let guid = unsafe { ptr::read(info_type) };
        assert_eq!(guid, raw::FILE_INFO_GUID);

        let mock = this.cast::<MockFile>();
        // SAFETY: `this` points to `MockFile` at offset 0.
        let st = unsafe { &mut *ptr::addr_of_mut!((*mock).state) };
        st.set_info_calls += 1;
        st.last_set_info.clear();
        if buffer_size > 0 {
            // SAFETY: `buffer` is valid for `buffer_size` bytes.
            let slice = unsafe { core::slice::from_raw_parts(buffer.cast::<u8>(), buffer_size) };
            st.last_set_info.extend_from_slice(slice);
        }
        EfiStatus::SUCCESS
    }

    fn make_mock_file(data: &[u8]) -> UnsafeCell<MockFile> {
        assert_eq!(offset_of!(MockFile, protocol), 0);
        let mut proto = raw::FileProtocol::stub();
        proto.open = mock_file_open;
        proto.close = mock_file_close;
        proto.delete = mock_file_delete;
        proto.read = mock_file_read;
        proto.write = mock_file_write;
        proto.get_info = mock_file_get_info;
        proto.set_info = mock_file_set_info;
        UnsafeCell::new(MockFile {
            protocol: proto,
            state: MockFileState::new(data),
        })
    }

    #[test]
    fn file_open_read_write_set_info_and_drop_vs_forget_handle() {
        let root_cell = make_mock_file(b"");
        let child_cell = make_mock_file(b"hello-uefi");
        let child_ptr = child_cell.get().cast::<raw::FileProtocol>();

        // Configure `root_cell` to open `child_ptr`.
        // SAFETY: Exclusive test access before any call.
        unsafe {
            let st = &mut *ptr::addr_of_mut!((*root_cell.get()).state);
            st.open_result_child = child_ptr;
            st.open_status = EfiStatus::SUCCESS;
        }

        // SAFETY: `root_cell` stays live for the entire test; `forget_handle`
        // disarms drop below.
        let root = unsafe { File::from_raw(root_cell.get().cast::<raw::FileProtocol>()) };

        // Reject missing NUL terminator without calling firmware.
        assert_eq!(
            root.open(&[b'a' as u16], FileMode::READ, FileAttr::NONE)
                .err(),
            Some(raw::EFI_INVALID_PARAMETER)
        );
        // SAFETY: No active call.
        assert_eq!(
            unsafe { (*ptr::addr_of!((*root_cell.get()).state)).open_calls },
            0
        );

        let path = [b'\\' as u16, b'f' as u16, 0];
        let mut child = root
            .open(&path, FileMode::ALL, FileAttr::FILE_SYSTEM)
            .expect("valid open must succeed");
        assert_eq!(child.as_raw(), child_ptr);

        // Verify `read_all`, `write`, `set_info`, and short-read truncation.
        let all = child.read_all().expect("read_all must succeed");
        assert_eq!(all.as_slice(), b"hello-uefi");

        let written = child.write(b"patch-bytes").expect("write must succeed");
        assert_eq!(written, 11);
        // SAFETY: No active call.
        assert_eq!(
            unsafe { &(*ptr::addr_of!((*child_cell.get()).state)).written },
            b"patch-bytes"
        );

        let mut info = child.get_info().expect("get_info must succeed");
        assert_eq!(info.parsed().expect("valid info").header.file_size, 10);
        info.as_mut_bytes()[72..80].copy_from_slice(&FileAttr::SYSTEM.to_le_bytes());
        assert_eq!(child.set_info(&info), EfiStatus::SUCCESS);
        // SAFETY: No active call.
        assert_eq!(
            unsafe { (*ptr::addr_of!((*child_cell.get()).state)).set_info_calls },
            1
        );

        // Short read truncates `read_all` cleanly; overreported read fails.
        // SAFETY: No active call.
        unsafe {
            let st = &mut *ptr::addr_of_mut!((*child_cell.get()).state);
            st.read_pos = 0;
            st.read_limit = Some(5);
        }
        assert_eq!(child.read_all().expect("short read_all"), b"hello");

        // SAFETY: No active call.
        unsafe {
            (*ptr::addr_of_mut!((*child_cell.get()).state)).read_overreport = Some(99);
        }
        let mut small = [0u8; 4];
        assert_eq!(child.read(&mut small), Err(EfiStatus::ABORTED));

        // Dropping `child` calls `Close` exactly once.
        drop(child);
        // SAFETY: No active call.
        assert_eq!(
            unsafe { (*ptr::addr_of!((*child_cell.get()).state)).close_calls },
            1
        );

        // `forget_handle` releases raw pointer without calling `Close` on drop.
        let forgotten = root.forget_handle();
        assert_eq!(forgotten, root_cell.get().cast::<c_void>());
        // SAFETY: No active call.
        assert_eq!(
            unsafe { (*ptr::addr_of!((*root_cell.get()).state)).close_calls },
            0
        );

        // Explicit `close()` on error still clears handle so `Drop` never double-closes.
        // SAFETY: `child_cell` is still live.
        unsafe {
            let st = &mut *ptr::addr_of_mut!((*child_cell.get()).state);
            st.close_calls = 0;
            st.close_status = raw::EFI_DEVICE_ERROR;
        }
        // SAFETY: `child_cell` is live for this scope.
        let mut f_close = unsafe { File::from_raw(child_ptr) };
        assert_eq!(f_close.close(), raw::EFI_DEVICE_ERROR);
        assert!(f_close.is_null());
        assert_eq!(f_close.close(), EfiStatus::SUCCESS);
        drop(f_close);
        // SAFETY: No active call.
        assert_eq!(
            unsafe { (*ptr::addr_of!((*child_cell.get()).state)).close_calls },
            1
        );

        // `delete()` clears handle so `Drop` never calls `Close` after `Delete`.
        // SAFETY: `child_cell` is still live.
        unsafe {
            let st = &mut *ptr::addr_of_mut!((*child_cell.get()).state);
            st.close_calls = 0;
            st.delete_calls = 0;
        }
        // SAFETY: `child_cell` is live for this scope.
        let mut f_del = unsafe { File::from_raw(child_ptr) };
        assert_eq!(f_del.delete(), EfiStatus::SUCCESS);
        assert!(f_del.is_null());
        drop(f_del);
        // SAFETY: No active call.
        unsafe {
            let st = &*ptr::addr_of!((*child_cell.get()).state);
            assert_eq!(st.delete_calls, 1);
            assert_eq!(st.close_calls, 0);
        }
    }

    #[test]
    fn file_get_info_checks_probe_and_second_call_status() {
        let cell = make_mock_file(b"0123456789abcdef");
        // SAFETY: `cell` remains live for the full test; disarmed before end.
        let file = unsafe { File::from_raw(cell.get().cast::<raw::FileProtocol>()) };

        // 1. Probe error other than BUFFER_TOO_SMALL propagates without second call.
        // SAFETY: No active call.
        unsafe {
            let st = &mut *ptr::addr_of_mut!((*cell.get()).state);
            st.probe_status = EfiStatus::NO_MEDIA;
            st.get_info_calls = 0;
        }
        assert_eq!(file.get_info(), Err(EfiStatus::NO_MEDIA));
        // SAFETY: No active call.
        assert_eq!(
            unsafe { (*ptr::addr_of!((*cell.get()).state)).get_info_calls },
            1
        );

        // 2. Unexpected probe SUCCESS is rejected with ABORTED (never Ok).
        // SAFETY: No active call.
        unsafe {
            let st = &mut *ptr::addr_of_mut!((*cell.get()).state);
            st.probe_status = EfiStatus::SUCCESS;
            st.get_info_calls = 0;
        }
        assert_eq!(file.get_info(), Err(EfiStatus::ABORTED));
        // SAFETY: No active call.
        assert_eq!(
            unsafe { (*ptr::addr_of!((*cell.get()).state)).get_info_calls },
            1
        );

        // 3. Undersized probe size (< 82B MIN_RECORD_SIZE) rejected without second call.
        // SAFETY: No active call.
        unsafe {
            let st = &mut *ptr::addr_of_mut!((*cell.get()).state);
            st.probe_status = EfiStatus::BUFFER_TOO_SMALL;
            st.probe_size_override = Some(file_info::MIN_RECORD_SIZE - 1);
            st.get_info_calls = 0;
        }
        assert_eq!(file.get_info(), Err(EfiStatus::ABORTED));
        // SAFETY: No active call.
        assert_eq!(
            unsafe { (*ptr::addr_of!((*cell.get()).state)).get_info_calls },
            1
        );

        // 4. Regression witness for reference `file.cpp:124` bug: probe returns
        // BUFFER_TOO_SMALL with valid size, mock populates valid record bytes,
        // and the second GetInfo call returns EFI_DEVICE_ERROR -> MUST return Err!
        // SAFETY: No active call.
        unsafe {
            let st = &mut *ptr::addr_of_mut!((*cell.get()).state);
            st.probe_status = EfiStatus::BUFFER_TOO_SMALL;
            st.probe_size_override = None;
            st.second_info_status = raw::EFI_DEVICE_ERROR;
            st.second_info_size_override = None;
            st.get_info_calls = 0;
        }
        assert_eq!(file.get_info(), Err(raw::EFI_DEVICE_ERROR));
        // SAFETY: No active call.
        assert_eq!(
            unsafe { (*ptr::addr_of!((*cell.get()).state)).get_info_calls },
            2
        );

        // 5. Overreported output length on second call is rejected.
        // SAFETY: No active call.
        unsafe {
            let st = &mut *ptr::addr_of_mut!((*cell.get()).state);
            st.second_info_status = EfiStatus::SUCCESS;
            st.second_info_size_override = Some(st.info_bytes.len() + 1);
        }
        assert_eq!(file.get_info(), Err(EfiStatus::ABORTED));

        // 6. Positive control: valid probe + valid second call succeeds and parses.
        // SAFETY: No active call.
        unsafe {
            let st = &mut *ptr::addr_of_mut!((*cell.get()).state);
            st.second_info_status = EfiStatus::SUCCESS;
            st.second_info_size_override = None;
            st.get_info_calls = 0;
        }
        let info = file.get_info().expect("valid two-call get_info must succeed");
        // SAFETY: No active call.
        assert_eq!(
            unsafe { (*ptr::addr_of!((*cell.get()).state)).get_info_calls },
            2
        );
        let parsed = info.parsed().expect("returned bytes must parse");
        assert_eq!(parsed.header.file_size, 16);
        assert_eq!(file.size(), Ok(16));

        let _ = file.into_raw();
    }

    #[repr(C)]
    struct MockFs {
        protocol: raw::SimpleFileSystemProtocol,
        volume_status: EfiStatus,
        root: *mut raw::FileProtocol,
        open_volume_calls: usize,
    }

    unsafe extern "efiapi" fn mock_open_volume(
        this: *mut raw::SimpleFileSystemProtocol,
        root: *mut *mut raw::FileProtocol,
    ) -> EfiStatus {
        let mock = this.cast::<MockFs>();
        // SAFETY: `this` points to `MockFs.protocol` at offset 0.
        unsafe {
            let calls = ptr::addr_of_mut!((*mock).open_volume_calls);
            *calls += 1;
            let status = ptr::addr_of!((*mock).volume_status).read();
            if status.is_ok() {
                ptr::write(root, ptr::addr_of!((*mock).root).read());
            }
            status
        }
    }

    struct MockFindCtx {
        handle_count: usize,
        fs_map: Vec<(Handle, *mut raw::SimpleFileSystemProtocol)>,
        locate_calls: usize,
        free_pool_calls: usize,
        freed_ptr: *mut c_void,
        allocated_handles_ptr: *mut Handle,
    }

    static MOCK_FIND_CTX: SyncCell<*mut MockFindCtx> = SyncCell::new(ptr::null_mut());

    unsafe extern "efiapi" fn mock_locate_handle_buffer(
        search_type: u32,
        protocol: *const raw::Guid,
        _search_key: *mut c_void,
        no_handles: *mut usize,
        buffer: *mut *mut Handle,
    ) -> EfiStatus {
        assert_eq!(search_type, raw::LOCATE_BY_PROTOCOL);
        // SAFETY: `protocol` points to `SIMPLE_FILE_SYSTEM_PROTOCOL_GUID`.
        assert_eq!(
            unsafe { ptr::read(protocol) },
            raw::SIMPLE_FILE_SYSTEM_PROTOCOL_GUID
        );

        // SAFETY: Serialized by `EfiTestGuard`; `MOCK_FIND_CTX` is live for this scope.
        let ctx = unsafe { &mut *ptr::read(MOCK_FIND_CTX.get()) };
        ctx.locate_calls += 1;
        // SAFETY: Out-pointers are valid.
        unsafe {
            ptr::write(no_handles, ctx.handle_count);
            ptr::write(buffer, ctx.allocated_handles_ptr);
        }
        EfiStatus::SUCCESS
    }

    unsafe extern "efiapi" fn mock_handle_protocol(
        handle: Handle,
        protocol: *const raw::Guid,
        iface: *mut *mut c_void,
    ) -> EfiStatus {
        // SAFETY: `protocol` points to `SIMPLE_FILE_SYSTEM_PROTOCOL_GUID`.
        assert_eq!(unsafe { ptr::read(protocol) }, raw::SIMPLE_FILE_SYSTEM_PROTOCOL_GUID);
        // SAFETY: Serialized by `EfiTestGuard`.
        let ctx = unsafe { &*ptr::read(MOCK_FIND_CTX.get()) };
        for &(h, fs_ptr) in &ctx.fs_map {
            if h == handle {
                // SAFETY: `iface` is valid out-pointer.
                unsafe {
                    ptr::write(iface, fs_ptr.cast::<c_void>());
                }
                return EfiStatus::SUCCESS;
            }
        }
        raw::EFI_UNSUPPORTED
    }

    unsafe extern "efiapi" fn mock_free_pool(buf: *mut c_void) -> EfiStatus {
        // SAFETY: Serialized by `EfiTestGuard`.
        let ctx = unsafe { &mut *ptr::read(MOCK_FIND_CTX.get()) };
        ctx.free_pool_calls += 1;
        ctx.freed_ptr = buf;
        EfiStatus::SUCCESS
    }

    struct FindBsScope {
        _guard: EfiTestGuard,
        bs_ptr: *mut raw::BootServices,
        st_ptr: *mut raw::SystemTable,
        ctx_ptr: *mut MockFindCtx,
    }

    impl Drop for FindBsScope {
        fn drop(&mut self) {
            // Reset global table & context pointers BEFORE freeing heap backing.
            // SAFETY: `_guard` remains held throughout `drop`, and all three
            // pointers were created via `Box::into_raw`.
            unsafe {
                ptr::write(MOCK_FIND_CTX.get(), ptr::null_mut());
                crate::efi::reset_tables_for_test();
                drop(Box::from_raw(self.st_ptr));
                drop(Box::from_raw(self.bs_ptr));
                drop(Box::from_raw(self.ctx_ptr));
            }
        }
    }

    #[test]
    fn file_find_opens_across_volumes_without_recursion_and_frees_pool() {
        assert_eq!(offset_of!(MockFs, protocol), 0);

        // When boot_services is null, foreach returns ABORTED and find returns None.
        let guard = EfiTestGuard::acquire();
        assert_eq!(FileSystem::foreach(|_| false), EfiStatus::ABORTED);
        assert!(File::find(&[b'x' as u16, 0], FileMode::READ, FileAttr::NONE).is_none());

        let root_miss_cell = make_mock_file(b"");
        let root_hit_cell = make_mock_file(b"");
        let target_cell = make_mock_file(b"payload");
        let root_untouched_cell = make_mock_file(b"");

        let target_ptr = target_cell.get().cast::<raw::FileProtocol>();
        // SAFETY: Exclusive setup before calls.
        unsafe {
            (*ptr::addr_of_mut!((*root_miss_cell.get()).state)).open_status = EfiStatus::NOT_FOUND;
            let hit_st = &mut *ptr::addr_of_mut!((*root_hit_cell.get()).state);
            hit_st.open_status = EfiStatus::SUCCESS;
            hit_st.open_result_child = target_ptr;
            (*ptr::addr_of_mut!((*root_untouched_cell.get()).state)).open_status =
                EfiStatus::NOT_FOUND;
        }

        let make_fs = |status: EfiStatus, root: *mut raw::FileProtocol| {
            let mut proto = raw::SimpleFileSystemProtocol::stub();
            proto.open_volume = mock_open_volume;
            UnsafeCell::new(MockFs {
                protocol: proto,
                volume_status: status,
                root,
                open_volume_calls: 0,
            })
        };

        let fs_fail_vol = make_fs(EfiStatus::NO_MEDIA, ptr::null_mut());
        let fs_miss = make_fs(
            EfiStatus::SUCCESS,
            root_miss_cell.get().cast::<raw::FileProtocol>(),
        );
        let fs_hit = make_fs(
            EfiStatus::SUCCESS,
            root_hit_cell.get().cast::<raw::FileProtocol>(),
        );
        let fs_untouched = make_fs(
            EfiStatus::SUCCESS,
            root_untouched_cell.get().cast::<raw::FileProtocol>(),
        );

        let h0: Handle = ptr::without_provenance_mut(0x100);
        let h1: Handle = ptr::without_provenance_mut(0x200);
        let h2: Handle = ptr::without_provenance_mut(0x300);
        let h3: Handle = ptr::without_provenance_mut(0x400);
        let h4: Handle = ptr::without_provenance_mut(0x500);

        let handle_array: UnsafeCell<[Handle; 5]> = UnsafeCell::new([h0, h1, h2, h3, h4]);
        let handle_array_ptr: *mut Handle = handle_array.get().cast::<Handle>();

        let ctx = Box::new(MockFindCtx {
            handle_count: 5,
            fs_map: vec![
                // h0 intentionally absent -> HandleProtocol fails and is skipped
                (h1, fs_fail_vol.get().cast::<raw::SimpleFileSystemProtocol>()),
                (h2, fs_miss.get().cast::<raw::SimpleFileSystemProtocol>()),
                (h3, fs_hit.get().cast::<raw::SimpleFileSystemProtocol>()),
                (h4, fs_untouched.get().cast::<raw::SimpleFileSystemProtocol>()),
            ],
            locate_calls: 0,
            free_pool_calls: 0,
            freed_ptr: ptr::null_mut(),
            allocated_handles_ptr: handle_array_ptr,
        });
        let ctx_ptr = Box::into_raw(ctx);

        let mut bs = Box::new(raw::BootServices::stub());
        bs.locate_handle_buffer = mock_locate_handle_buffer;
        bs.handle_protocol = mock_handle_protocol;
        bs.free_pool = mock_free_pool;
        let bs_ptr = Box::into_raw(bs);

        let mut st = Box::new(raw::SystemTable::zeroed());
        st.boot_services = bs_ptr;
        let st_ptr = Box::into_raw(st);

        // SAFETY: Serialized by `guard`; all raw pointers come from `Box::into_raw`
        // (no post-derivation `Box` retag) and remain live until `scope` drops.
        unsafe {
            ptr::write(MOCK_FIND_CTX.get(), ctx_ptr);
            crate::efi::init_tables(ptr::without_provenance_mut(0xAA), st_ptr);
        }
        let scope = FindBsScope {
            _guard: guard,
            bs_ptr,
            st_ptr,
            ctx_ptr,
        };

        // Regression witness for `file.cpp:145` infinite recursion: `File::find`
        // must call `LocateHandleBuffer` ONCE and `root.open(...)` on each volume
        // until the hit, stopping before `fs_untouched`!
        let query = [b'\\' as u16, b'e' as u16, b'f' as u16, b'i' as u16, 0];
        let found = File::find(&query, FileMode::READ, FileAttr::NONE)
            .expect("File::find must locate target on volume h3");
        assert_eq!(found.as_raw(), target_ptr);
        assert_eq!(found.read_all().expect("found file readable"), b"payload");

        // SAFETY: No active call.
        unsafe {
            let c = &*scope.ctx_ptr;
            assert_eq!(c.locate_calls, 1);
            assert_eq!(c.free_pool_calls, 1);
            assert_eq!(c.freed_ptr, handle_array_ptr.cast::<c_void>());

            let miss_st = &*ptr::addr_of!((*root_miss_cell.get()).state);
            assert_eq!(miss_st.open_calls, 1);
            assert_eq!(miss_st.last_open_name, query);
            assert_eq!(miss_st.close_calls, 1);

            let hit_st = &*ptr::addr_of!((*root_hit_cell.get()).state);
            assert_eq!(hit_st.open_calls, 1);
            assert_eq!(hit_st.close_calls, 1);

            // Early stop: h4 was never opened!
            assert_eq!(
                ptr::addr_of!((*fs_untouched.get()).open_volume_calls).read(),
                0
            );
            assert_eq!(
                ptr::addr_of!((*root_untouched_cell.get()).state)
                    .as_ref()
                    .expect("live")
                    .open_calls,
                0
            );
            // Returned child is still open until caller drops it.
            assert_eq!(
                ptr::addr_of!((*target_cell.get()).state)
                    .as_ref()
                    .expect("live")
                    .close_calls,
                0
            );
        }

        drop(found);
        // SAFETY: No active call.
        assert_eq!(
            unsafe { (*ptr::addr_of!((*target_cell.get()).state)).close_calls },
            1
        );

        drop(scope);
    }
}
