//! Move-only RAII remote virtual memory management (`VirtualAllocEx`, `VirtualProtectEx`,
//! `VirtualQueryEx`, `VirtualFreeEx`, `ReadProcessMemory`, `WriteProcessMemory`).
//!
//! Provides an injectable [`RemoteAllocBackend`] trait with a zero-overhead native Win32
//! implementation ([`NativeRemoteAllocBackend`]) and a thread-local test mock seam matching
//! `nt/alloc.rs`.

use core::fmt;
use core::mem::{align_of, size_of};

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION,
};
#[cfg(any(not(test), not(miri)))]
use windows_sys::Win32::Foundation::GetLastError;
#[cfg(any(not(test), not(miri)))]
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
#[cfg(any(not(test), not(miri)))]
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, VirtualProtectEx, VirtualQueryEx,
};

// Compile-time x64 ABI and layout assertions.
const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(cfg!(target_endian = "little"));
    assert!(size_of::<HANDLE>() == 8);
    assert!(size_of::<MEMORY_BASIC_INFORMATION>() == 48);
    assert!(align_of::<MEMORY_BASIC_INFORMATION>() == 8);
};

/// Snapshot of a remote virtual memory region returned by `VirtualQueryEx`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemoteMemoryInfo {
    pub base_address: u64,
    pub allocation_base: u64,
    pub allocation_protect: u32,
    pub region_size: usize,
    pub state: u32,
    pub protect: u32,
    pub mem_type: u32,
}

/// Errors produced by remote virtual memory allocation, protection, query, and free operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteAllocError {
    /// Process handle is null or `INVALID_HANDLE_VALUE`.
    InvalidHandle,
    /// Allocation, protection, or release size is invalid (`0`, `> isize::MAX`, or non-zero `MEM_RELEASE`).
    InvalidSize(usize),
    /// Requested subrange `[offset, offset + len)` overflows or exceeds the owned allocation size.
    SubrangeOutOfBounds {
        offset: usize,
        len: usize,
        region_size: usize,
    },
    /// Operation attempted on a `RemoteAlloc` whose ownership was already freed or released.
    AlreadyFreed,
    /// `VirtualAllocEx` failed or returned a null remote base address.
    AllocFailed {
        size: usize,
        protect: u32,
        win32_error: u32,
    },
    /// `VirtualProtectEx` failed.
    ProtectFailed {
        address: u64,
        size: usize,
        new_protect: u32,
        win32_error: u32,
    },
    /// `VirtualQueryEx` failed or returned fewer bytes than `MEMORY_BASIC_INFORMATION`.
    QueryFailed { address: u64, win32_error: u32 },
    /// `VirtualFreeEx` failed.
    FreeFailed { address: u64, win32_error: u32 },
    /// `ReadProcessMemory` failed or returned a short read.
    ReadFailed {
        address: u64,
        len: usize,
        win32_error: u32,
    },
    /// `WriteProcessMemory` failed or returned a short write.
    WriteFailed {
        address: u64,
        len: usize,
        win32_error: u32,
    },
}

impl fmt::Display for RemoteAllocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHandle => write!(f, "invalid remote process handle"),
            Self::InvalidSize(size) => write!(f, "invalid remote memory size: {size}"),
            Self::SubrangeOutOfBounds {
                offset,
                len,
                region_size,
            } => write!(
                f,
                "remote subrange [0x{offset:x}..+0x{len:x}) exceeds region size 0x{region_size:x}"
            ),
            Self::AlreadyFreed => write!(f, "remote allocation has already been freed or released"),
            Self::AllocFailed {
                size,
                protect,
                win32_error,
            } => write!(
                f,
                "VirtualAllocEx(size=0x{size:x}, protect=0x{protect:x}) failed: win32_error={win32_error}"
            ),
            Self::ProtectFailed {
                address,
                size,
                new_protect,
                win32_error,
            } => write!(
                f,
                "VirtualProtectEx(addr=0x{address:x}, size=0x{size:x}, protect=0x{new_protect:x}) failed: win32_error={win32_error}"
            ),
            Self::QueryFailed {
                address,
                win32_error,
            } => write!(
                f,
                "VirtualQueryEx(addr=0x{address:x}) failed: win32_error={win32_error}"
            ),
            Self::FreeFailed {
                address,
                win32_error,
            } => write!(
                f,
                "VirtualFreeEx(addr=0x{address:x}) failed: win32_error={win32_error}"
            ),
            Self::ReadFailed {
                address,
                len,
                win32_error,
            } => write!(
                f,
                "ReadProcessMemory(addr=0x{address:x}, len=0x{len:x}) failed: win32_error={win32_error}"
            ),
            Self::WriteFailed {
                address,
                len,
                win32_error,
            } => write!(
                f,
                "WriteProcessMemory(addr=0x{address:x}, len=0x{len:x}) failed: win32_error={win32_error}"
            ),
        }
    }
}

impl std::error::Error for RemoteAllocError {}

/// Injectable Win32 backend for remote virtual-memory operations.
///
/// Each method returns `Ok(result)` on Win32 success or `Err(win32_error)` on failure.
pub trait RemoteAllocBackend {
    /// # Safety
    /// `process` must be a valid open process handle with `PROCESS_VM_OPERATION` access.
    unsafe fn virtual_alloc_ex(
        &self,
        process: HANDLE,
        address: u64,
        size: usize,
        alloc_type: u32,
        protect: u32,
    ) -> Result<u64, u32>;

    /// # Safety
    /// `process` must be a valid open process handle with `PROCESS_VM_OPERATION` access.
    unsafe fn virtual_protect_ex(
        &self,
        process: HANDLE,
        address: u64,
        size: usize,
        new_protect: u32,
    ) -> Result<u32, u32>;

    /// # Safety
    /// `process` must be a valid open process handle with `PROCESS_QUERY_INFORMATION` access.
    unsafe fn virtual_query_ex(
        &self,
        process: HANDLE,
        address: u64,
    ) -> Result<RemoteMemoryInfo, u32>;

    /// # Safety
    /// `process` must be a valid open process handle with `PROCESS_VM_OPERATION` access,
    /// and `address` must be valid for `free_type` in `process`.
    unsafe fn virtual_free_ex(
        &self,
        process: HANDLE,
        address: u64,
        size: usize,
        free_type: u32,
    ) -> Result<(), u32>;

    /// Reads up to `out.len()` bytes from `process` at remote virtual address `address` via
    /// `ReadProcessMemory`, returning the number of bytes read on success or the Win32 error code.
    ///
    /// # Safety
    /// `process` must be a valid open process handle with `PROCESS_VM_READ` access.
    unsafe fn read_process_memory(
        &self,
        process: HANDLE,
        address: u64,
        out: &mut [u8],
    ) -> Result<usize, u32>;

    /// Writes up to `data.len()` bytes into `process` at remote virtual address `address` via
    /// `WriteProcessMemory`, returning the number of bytes written on success or the Win32 error
    /// code.
    ///
    /// # Safety
    /// `process` must be a valid open process handle with `PROCESS_VM_WRITE` and
    /// `PROCESS_VM_OPERATION` access.
    unsafe fn write_process_memory(
        &self,
        process: HANDLE,
        address: u64,
        data: &[u8],
    ) -> Result<usize, u32>;
}

/// Native Win32 implementation of [`RemoteAllocBackend`] backed by `kernel32.dll`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NativeRemoteAllocBackend;

#[cfg(any(not(test), not(miri)))]
impl RemoteAllocBackend for NativeRemoteAllocBackend {
    #[inline]
    unsafe fn virtual_alloc_ex(
        &self,
        process: HANDLE,
        address: u64,
        size: usize,
        alloc_type: u32,
        protect: u32,
    ) -> Result<u64, u32> {
        let addr_ptr = core::ptr::without_provenance::<core::ffi::c_void>(address as usize);
        // SAFETY: `address` is a remote-process virtual address hint (never dereferenced
        // locally); caller guarantees `process` is a valid process handle.
        let base = unsafe { VirtualAllocEx(process, addr_ptr, size, alloc_type, protect) };
        if base.is_null() {
            // SAFETY: `GetLastError` reads the calling thread's Win32 error code.
            Err(unsafe { GetLastError() })
        } else {
            Ok(base.addr() as u64)
        }
    }

    #[inline]
    unsafe fn virtual_protect_ex(
        &self,
        process: HANDLE,
        address: u64,
        size: usize,
        new_protect: u32,
    ) -> Result<u32, u32> {
        let addr_ptr = core::ptr::without_provenance::<core::ffi::c_void>(address as usize);
        let mut old_protect: u32 = 0;
        // SAFETY: `old_protect` is a valid aligned writable `*mut u32`; `address` is a
        // remote-process virtual address.
        let ok = unsafe {
            VirtualProtectEx(process, addr_ptr, size, new_protect, &raw mut old_protect)
        };
        if ok == 0 {
            // SAFETY: `GetLastError` reads the calling thread's Win32 error code.
            Err(unsafe { GetLastError() })
        } else {
            Ok(old_protect)
        }
    }

    #[inline]
    unsafe fn virtual_query_ex(
        &self,
        process: HANDLE,
        address: u64,
    ) -> Result<RemoteMemoryInfo, u32> {
        let addr_ptr = core::ptr::without_provenance::<core::ffi::c_void>(address as usize);
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: `&raw mut mbi` points to a valid initialized aligned `MEMORY_BASIC_INFORMATION`.
        let written = unsafe {
            VirtualQueryEx(
                process,
                addr_ptr,
                &raw mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if written < size_of::<MEMORY_BASIC_INFORMATION>() {
            // SAFETY: `GetLastError` reads the calling thread's Win32 error code.
            return Err(unsafe { GetLastError() });
        }
        Ok(RemoteMemoryInfo {
            base_address: mbi.BaseAddress.addr() as u64,
            allocation_base: mbi.AllocationBase.addr() as u64,
            allocation_protect: mbi.AllocationProtect,
            region_size: mbi.RegionSize,
            state: mbi.State,
            protect: mbi.Protect,
            mem_type: mbi.Type,
        })
    }

    #[inline]
    unsafe fn virtual_free_ex(
        &self,
        process: HANDLE,
        address: u64,
        size: usize,
        free_type: u32,
    ) -> Result<(), u32> {
        let addr_ptr = core::ptr::without_provenance_mut::<core::ffi::c_void>(address as usize);
        // SAFETY: `address` is a remote-process virtual address and `process` is a valid handle.
        let ok = unsafe { VirtualFreeEx(process, addr_ptr, size, free_type) };
        if ok == 0 {
            // SAFETY: `GetLastError` reads the calling thread's Win32 error code.
            Err(unsafe { GetLastError() })
        } else {
            Ok(())
        }
    }

    #[inline]
    unsafe fn read_process_memory(
        &self,
        process: HANDLE,
        address: u64,
        out: &mut [u8],
    ) -> Result<usize, u32> {
        if out.is_empty() {
            return Ok(0);
        }
        let addr_ptr = core::ptr::without_provenance::<core::ffi::c_void>(address as usize);
        let mut bytes_read: usize = 0;
        // SAFETY: `address` is a remote-process virtual address (never dereferenced locally),
        // `out.as_mut_ptr()` is valid for `out.len()` writable bytes, `bytes_read` is a valid
        // aligned writable `*mut usize`, and caller guarantees `process` is a valid process handle.
        let ok = unsafe {
            ReadProcessMemory(
                process,
                addr_ptr,
                out.as_mut_ptr().cast::<core::ffi::c_void>(),
                out.len(),
                &raw mut bytes_read,
            )
        };
        if ok == 0 {
            // SAFETY: `GetLastError` reads the calling thread's Win32 error code.
            Err(unsafe { GetLastError() })
        } else {
            Ok(bytes_read)
        }
    }

    #[inline]
    unsafe fn write_process_memory(
        &self,
        process: HANDLE,
        address: u64,
        data: &[u8],
    ) -> Result<usize, u32> {
        if data.is_empty() {
            return Ok(0);
        }
        let addr_ptr = core::ptr::without_provenance::<core::ffi::c_void>(address as usize);
        let mut bytes_written: usize = 0;
        // SAFETY: `address` is a remote-process virtual address (never dereferenced locally),
        // `data.as_ptr()` is valid for `data.len()` readable bytes, `bytes_written` is a valid
        // aligned writable `*mut usize`, and caller guarantees `process` is a valid process handle.
        let ok = unsafe {
            WriteProcessMemory(
                process,
                addr_ptr,
                data.as_ptr().cast::<core::ffi::c_void>(),
                data.len(),
                &raw mut bytes_written,
            )
        };
        if ok == 0 {
            // SAFETY: `GetLastError` reads the calling thread's Win32 error code.
            Err(unsafe { GetLastError() })
        } else {
            Ok(bytes_written)
        }
    }
}

#[inline]
fn is_valid_process_handle(handle: HANDLE) -> bool {
    !handle.is_null() && handle != INVALID_HANDLE_VALUE
}

#[cfg(not(test))]
type ActiveBackendHandle = NativeRemoteAllocBackend;

#[cfg(test)]
type ActiveBackendHandle = test_backend::BackendHandle;

#[cfg(not(test))]
#[inline]
fn acquire_backend() -> ActiveBackendHandle {
    NativeRemoteAllocBackend
}

#[cfg(test)]
#[inline]
fn acquire_backend() -> ActiveBackendHandle {
    test_backend::active_backend()
}

/// Allocates a region in `process` via `VirtualAllocEx`.
///
/// # Safety
/// `process` must be a valid open process handle with `PROCESS_VM_OPERATION` access.
pub unsafe fn remote_alloc(
    process: HANDLE,
    preferred_base: u64,
    size: usize,
    alloc_type: u32,
    protect: u32,
) -> Result<u64, RemoteAllocError> {
    if !is_valid_process_handle(process) {
        return Err(RemoteAllocError::InvalidHandle);
    }
    if size == 0 || size > isize::MAX as usize {
        return Err(RemoteAllocError::InvalidSize(size));
    }
    let backend = acquire_backend();
    // SAFETY: Caller upholds `remote_alloc`'s process handle validity contract.
    #[cfg(not(test))]
    let res = unsafe { backend.virtual_alloc_ex(process, preferred_base, size, alloc_type, protect) };
    // SAFETY: Caller upholds `remote_alloc`'s process handle validity contract.
    #[cfg(test)]
    let res = unsafe {
        backend
            .as_ref()
            .virtual_alloc_ex(process, preferred_base, size, alloc_type, protect)
    };

    match res {
        Ok(0) => Err(RemoteAllocError::AllocFailed {
            size,
            protect,
            win32_error: 0,
        }),
        Ok(base) => Ok(base),
        Err(win32_error) => Err(RemoteAllocError::AllocFailed {
            size,
            protect,
            win32_error,
        }),
    }
}

/// Changes protection on `[address, address + size)` in `process` via `VirtualProtectEx`,
/// returning the previous page protection flags.
///
/// # Safety
/// `process` must be a valid open process handle with `PROCESS_VM_OPERATION` access.
pub unsafe fn remote_protect(
    process: HANDLE,
    address: u64,
    size: usize,
    new_protect: u32,
) -> Result<u32, RemoteAllocError> {
    if !is_valid_process_handle(process) {
        return Err(RemoteAllocError::InvalidHandle);
    }
    if size == 0 || size > isize::MAX as usize {
        return Err(RemoteAllocError::InvalidSize(size));
    }
    let backend = acquire_backend();
    // SAFETY: Caller upholds `remote_protect`'s process handle validity contract.
    #[cfg(not(test))]
    let res = unsafe { backend.virtual_protect_ex(process, address, size, new_protect) };
    // SAFETY: Caller upholds `remote_protect`'s process handle validity contract.
    #[cfg(test)]
    let res = unsafe {
        backend
            .as_ref()
            .virtual_protect_ex(process, address, size, new_protect)
    };

    res.map_err(|win32_error| RemoteAllocError::ProtectFailed {
        address,
        size,
        new_protect,
        win32_error,
    })
}

/// Queries the remote memory region containing `address` via `VirtualQueryEx`.
///
/// # Safety
/// `process` must be a valid open process handle with `PROCESS_QUERY_INFORMATION` access.
pub unsafe fn remote_query(
    process: HANDLE,
    address: u64,
) -> Result<RemoteMemoryInfo, RemoteAllocError> {
    if !is_valid_process_handle(process) {
        return Err(RemoteAllocError::InvalidHandle);
    }
    let backend = acquire_backend();
    // SAFETY: Caller upholds `remote_query`'s process handle validity contract.
    #[cfg(not(test))]
    let res = unsafe { backend.virtual_query_ex(process, address) };
    // SAFETY: Caller upholds `remote_query`'s process handle validity contract.
    #[cfg(test)]
    let res = unsafe { backend.as_ref().virtual_query_ex(process, address) };

    res.map_err(|win32_error| RemoteAllocError::QueryFailed {
        address,
        win32_error,
    })
}

/// Frees or decommits a region in `process` via `VirtualFreeEx`.
///
/// Enforces the Win32 invariant that `MEM_RELEASE` must pass `size == 0`.
///
/// # Safety
/// `process` must be a valid open process handle with `PROCESS_VM_OPERATION` access, and
/// `address` must be valid for the requested `free_type` in `process`.
pub unsafe fn remote_free(
    process: HANDLE,
    address: u64,
    size: usize,
    free_type: u32,
) -> Result<(), RemoteAllocError> {
    if !is_valid_process_handle(process) {
        return Err(RemoteAllocError::InvalidHandle);
    }
    if (free_type & MEM_RELEASE) != 0 && size != 0 {
        return Err(RemoteAllocError::InvalidSize(size));
    }
    let backend = acquire_backend();
    // SAFETY: Caller upholds `remote_free`'s process handle and address validity contract.
    #[cfg(not(test))]
    let res = unsafe { backend.virtual_free_ex(process, address, size, free_type) };
    // SAFETY: Caller upholds `remote_free`'s process handle and address validity contract.
    #[cfg(test)]
    let res = unsafe {
        backend
            .as_ref()
            .virtual_free_ex(process, address, size, free_type)
    };

    res.map_err(|win32_error| RemoteAllocError::FreeFailed {
        address,
        win32_error,
    })
}

/// Reads bytes from `process` at remote virtual address `address` via `ReadProcessMemory`.
///
/// # Safety
/// `process` must be a valid open process handle with `PROCESS_VM_READ` access.
pub unsafe fn remote_read(
    process: HANDLE,
    address: u64,
    out: &mut [u8],
) -> Result<usize, RemoteAllocError> {
    if !is_valid_process_handle(process) {
        return Err(RemoteAllocError::InvalidHandle);
    }
    if out.is_empty() {
        return Ok(0);
    }
    let backend = acquire_backend();
    // SAFETY: Caller upholds `remote_read`'s process handle validity contract.
    #[cfg(not(test))]
    let res = unsafe { backend.read_process_memory(process, address, out) };
    // SAFETY: Caller upholds `remote_read`'s process handle validity contract.
    #[cfg(test)]
    let res = unsafe { backend.as_ref().read_process_memory(process, address, out) };

    res.map_err(|win32_error| RemoteAllocError::ReadFailed {
        address,
        len: out.len(),
        win32_error,
    })
}

/// Writes bytes into `process` at remote virtual address `address` via `WriteProcessMemory`.
///
/// # Safety
/// `process` must be a valid open process handle with `PROCESS_VM_WRITE` and
/// `PROCESS_VM_OPERATION` access.
pub unsafe fn remote_write(
    process: HANDLE,
    address: u64,
    data: &[u8],
) -> Result<usize, RemoteAllocError> {
    if !is_valid_process_handle(process) {
        return Err(RemoteAllocError::InvalidHandle);
    }
    if data.is_empty() {
        return Ok(0);
    }
    let backend = acquire_backend();
    // SAFETY: Caller upholds `remote_write`'s process handle validity contract.
    #[cfg(not(test))]
    let res = unsafe { backend.write_process_memory(process, address, data) };
    // SAFETY: Caller upholds `remote_write`'s process handle validity contract.
    #[cfg(test)]
    let res = unsafe { backend.as_ref().write_process_memory(process, address, data) };

    res.map_err(|win32_error| RemoteAllocError::WriteFailed {
        address,
        len: data.len(),
        win32_error,
    })
}

/// Move-only RAII owner of a committed `VirtualAllocEx` region in another process.
///
/// Frees the allocation once via `VirtualFreeEx(process, base, 0, MEM_RELEASE)` on
/// [`Self::free`], [`Self::reset`], or `Drop`. Callers storing `RemoteAlloc` alongside an
/// [`crate::nt::process::OwnedProcessHandle`] must declare `RemoteAlloc` fields BEFORE the
/// process handle so Rust's top-to-bottom drop order releases remote memory before closing the
/// process handle.
pub struct RemoteAlloc {
    process: HANDLE,
    base: u64,
    size: usize,
    protect: u32,
    #[cfg(test)]
    backend: Option<ActiveBackendHandle>,
}

impl fmt::Debug for RemoteAlloc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteAlloc")
            .field("process", &self.process)
            .field("base", &format_args!("0x{:x}", self.base))
            .field("size", &self.size)
            .field("protect", &format_args!("0x{:x}", self.protect))
            .finish()
    }
}

impl RemoteAlloc {
    #[cfg(not(test))]
    #[inline]
    fn backend_ref(&self) -> &NativeRemoteAllocBackend {
        &NativeRemoteAllocBackend
    }

    #[cfg(test)]
    #[inline]
    fn backend_ref(&self) -> &dyn RemoteAllocBackend {
        self.backend
            .as_ref()
            .expect("live test RemoteAlloc must retain its allocating backend")
            .as_ref()
    }

    /// Allocates `size` bytes of committed (`MEM_COMMIT | MEM_RESERVE`) memory in `process`
    /// with protection `protect`.
    ///
    /// # Safety
    /// `process` must remain a live, valid process handle with `PROCESS_VM_OPERATION` access
    /// until this `RemoteAlloc` is freed, released, or dropped.
    pub unsafe fn alloc(
        process: HANDLE,
        size: usize,
        protect: u32,
    ) -> Result<Self, RemoteAllocError> {
        // SAFETY: Forwarded to caller's `RemoteAlloc::alloc` contract.
        unsafe { Self::alloc_at(process, 0, size, protect) }
    }

    /// Allocates `size` bytes of committed (`MEM_COMMIT | MEM_RESERVE`) memory in `process`
    /// at optional `preferred_base` (`0` lets Windows choose).
    ///
    /// # Safety
    /// `process` must remain a live, valid process handle with `PROCESS_VM_OPERATION` access
    /// until this `RemoteAlloc` is freed, released, or dropped.
    pub unsafe fn alloc_at(
        process: HANDLE,
        preferred_base: u64,
        size: usize,
        protect: u32,
    ) -> Result<Self, RemoteAllocError> {
        if !is_valid_process_handle(process) {
            return Err(RemoteAllocError::InvalidHandle);
        }
        if size == 0 || size > isize::MAX as usize {
            return Err(RemoteAllocError::InvalidSize(size));
        }

        let backend = acquire_backend();
        // SAFETY: Caller upholds `RemoteAlloc::alloc_at`'s live process handle contract.
        #[cfg(not(test))]
        let res = unsafe {
            backend.virtual_alloc_ex(
                process,
                preferred_base,
                size,
                MEM_COMMIT | MEM_RESERVE,
                protect,
            )
        };
        // SAFETY: Caller upholds `RemoteAlloc::alloc_at`'s live process handle contract.
        #[cfg(test)]
        let res = unsafe {
            backend.as_ref().virtual_alloc_ex(
                process,
                preferred_base,
                size,
                MEM_COMMIT | MEM_RESERVE,
                protect,
            )
        };

        let base = match res {
            Ok(0) => {
                return Err(RemoteAllocError::AllocFailed {
                    size,
                    protect,
                    win32_error: 0,
                });
            }
            Ok(addr) => addr,
            Err(win32_error) => {
                return Err(RemoteAllocError::AllocFailed {
                    size,
                    protect,
                    win32_error,
                });
            }
        };

        Ok(Self {
            process,
            base,
            size,
            protect,
            #[cfg(test)]
            backend: Some(backend),
        })
    }

    /// Returns `true` if this owner currently holds a live remote allocation.
    #[inline]
    pub fn is_valid(&self) -> bool {
        self.base != 0
    }

    /// Returns the remote virtual base address (`0` if freed or released).
    #[inline]
    pub fn base(&self) -> u64 {
        self.base
    }

    /// Returns the requested allocation size in bytes (`0` if freed or released).
    #[inline]
    pub fn size(&self) -> usize {
        self.size
    }

    /// Returns the last whole-region protection applied through this wrapper (`0` if empty).
    #[inline]
    pub fn protect(&self) -> u32 {
        self.protect
    }

    /// Updates page protection over the entire owned region via `VirtualProtectEx`, returning
    /// the previous protection flags on success.
    pub fn set_protect(&mut self, new_protect: u32) -> Result<u32, RemoteAllocError> {
        if self.base == 0 {
            return Err(RemoteAllocError::AlreadyFreed);
        }
        // SAFETY: `self.process` stays valid for the lifetime of this `RemoteAlloc` per
        // construction contract, and `[self.base, self.base + self.size)` is owned by `self`.
        let old = unsafe {
            self.backend_ref()
                .virtual_protect_ex(self.process, self.base, self.size, new_protect)
        }
        .map_err(|win32_error| RemoteAllocError::ProtectFailed {
            address: self.base,
            size: self.size,
            new_protect,
            win32_error,
        })?;
        self.protect = new_protect;
        Ok(old)
    }

    /// Updates page protection over a validated subrange `[base + offset, base + offset + len)`
    /// via `VirtualProtectEx`, returning the previous protection flags on success.
    pub fn set_subrange_protect(
        &self,
        offset: usize,
        len: usize,
        new_protect: u32,
    ) -> Result<u32, RemoteAllocError> {
        if self.base == 0 {
            return Err(RemoteAllocError::AlreadyFreed);
        }
        if len == 0 {
            return Err(RemoteAllocError::InvalidSize(0));
        }
        let end = offset
            .checked_add(len)
            .ok_or(RemoteAllocError::SubrangeOutOfBounds {
                offset,
                len,
                region_size: self.size,
            })?;
        if end > self.size {
            return Err(RemoteAllocError::SubrangeOutOfBounds {
                offset,
                len,
                region_size: self.size,
            });
        }
        let addr = self
            .base
            .checked_add(offset as u64)
            .ok_or(RemoteAllocError::SubrangeOutOfBounds {
                offset,
                len,
                region_size: self.size,
            })?;
        // SAFETY: `self.process` stays valid for `self`'s lifetime and `[addr, addr + len)`
        // lies strictly inside the owned remote allocation.
        unsafe {
            self.backend_ref()
                .virtual_protect_ex(self.process, addr, len, new_protect)
        }
        .map_err(|win32_error| RemoteAllocError::ProtectFailed {
            address: addr,
            size: len,
            new_protect,
            win32_error,
        })
    }

    /// Queries the live remote memory attributes at `self.base()` via `VirtualQueryEx`.
    pub fn query(&self) -> Result<RemoteMemoryInfo, RemoteAllocError> {
        if self.base == 0 {
            return Err(RemoteAllocError::AlreadyFreed);
        }
        // SAFETY: `self.process` stays valid for `self`'s lifetime.
        unsafe { self.backend_ref().virtual_query_ex(self.process, self.base) }.map_err(
            |win32_error| RemoteAllocError::QueryFailed {
                address: self.base,
                win32_error,
            },
        )
    }

    /// Explicitly frees the remote region via `VirtualFreeEx(process, base, 0, MEM_RELEASE)`
    /// and reports any OS error.
    ///
    /// Disarms ownership before invoking `VirtualFreeEx` so `Drop` never issues a duplicate free
    /// even if `VirtualFreeEx` fails or unwinds.
    pub fn free(mut self) -> Result<(), RemoteAllocError> {
        if self.base == 0 {
            return Err(RemoteAllocError::AlreadyFreed);
        }
        let process = self.process;
        let base = self.base;
        self.base = 0;
        self.size = 0;
        self.protect = 0;
        #[cfg(test)]
        let backend = self
            .backend
            .take()
            .expect("live test RemoteAlloc must retain its allocating backend");

        // SAFETY: `base` is an owned remote allocation in live `process`, freed once here.
        #[cfg(not(test))]
        let res = unsafe { NativeRemoteAllocBackend.virtual_free_ex(process, base, 0, MEM_RELEASE) };
        // SAFETY: `base` is an owned remote allocation in live `process`, freed once here.
        #[cfg(test)]
        let res = unsafe { backend.as_ref().virtual_free_ex(process, base, 0, MEM_RELEASE) };

        res.map_err(|win32_error| RemoteAllocError::FreeFailed {
            address: base,
            win32_error,
        })
    }

    /// Immediately frees the remote region (if live), ignoring any Win32 free error.
    ///
    /// Disarms ownership before calling `VirtualFreeEx` so later `Drop` performs no retry.
    pub fn reset(&mut self) {
        if self.base == 0 {
            return;
        }
        let process = self.process;
        let base = self.base;
        self.base = 0;
        self.size = 0;
        self.protect = 0;
        #[cfg(test)]
        let backend = self
            .backend
            .take()
            .expect("live test RemoteAlloc must retain its allocating backend");

        // SAFETY: `base` is an owned remote allocation in live `process`, freed once here.
        #[cfg(not(test))]
        unsafe {
            let _ = NativeRemoteAllocBackend.virtual_free_ex(process, base, 0, MEM_RELEASE);
        }
        // SAFETY: `base` is an owned remote allocation in live `process`, freed once here.
        #[cfg(test)]
        unsafe {
            let _ = backend.as_ref().virtual_free_ex(process, base, 0, MEM_RELEASE);
        }
    }

    /// Relinquishes ownership without freeing the remote region and returns its base address
    /// (`0` if already freed/released).
    #[must_use]
    pub fn release(&mut self) -> u64 {
        let base = self.base;
        self.base = 0;
        self.size = 0;
        self.protect = 0;
        #[cfg(test)]
        let _ = self.backend.take();
        base
    }
}

impl Drop for RemoteAlloc {
    fn drop(&mut self) {
        self.reset();
    }
}

#[cfg(test)]
pub(crate) mod test_backend {
    use core::cell::RefCell;
    use std::rc::Rc;

    #[cfg(not(miri))]
    use super::NativeRemoteAllocBackend;
    use super::RemoteAllocBackend;

    pub(super) const ABSENT_BACKEND_PANIC: &str =
        "nt::remote_alloc test backend is not installed; select an explicit mock scope";

    pub(crate) type BackendHandle = Rc<dyn RemoteAllocBackend>;

    thread_local! {
        static ACTIVE_BACKEND: RefCell<Option<BackendHandle>> = const { RefCell::new(None) };
    }

    struct BackendScopeGuard {
        prev: Option<BackendHandle>,
    }

    impl Drop for BackendScopeGuard {
        fn drop(&mut self) {
            let prev = self.prev.take();
            let old = ACTIVE_BACKEND.with(|slot| slot.replace(prev));
            drop(old);
        }
    }

    pub(super) fn active_backend() -> BackendHandle {
        ACTIVE_BACKEND.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(Rc::clone)
                .expect(ABSENT_BACKEND_PANIC)
        })
    }

    /// Installs `backend` on the current thread for the dynamic extent of `f`,
    /// restoring any previous backend on normal return and panic unwind.
    pub(crate) fn with_backend<R>(backend: BackendHandle, f: impl FnOnce() -> R) -> R {
        let prev = ACTIVE_BACKEND.with(|slot| slot.replace(Some(backend)));
        let _guard = BackendScopeGuard { prev };
        f()
    }

    /// Convenience wrapper around [`with_backend`] for owned mock implementations.
    pub(crate) fn with_mock<B: RemoteAllocBackend + 'static, R>(
        backend: B,
        f: impl FnOnce() -> R,
    ) -> R {
        with_backend(Rc::new(backend), f)
    }

    #[cfg(not(miri))]
    #[allow(dead_code)]
    pub(crate) fn with_native_backend<R>(f: impl FnOnce() -> R) -> R {
        with_backend(Rc::new(NativeRemoteAllocBackend), f)
    }
}

#[cfg(test)]
mod tests {
    use core::cell::RefCell;
    use std::collections::HashMap;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_ENOUGH_MEMORY, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_PRIVATE, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_READONLY, PAGE_READWRITE,
    };

    use super::test_backend::{ABSENT_BACKEND_PANIC, with_backend, with_mock};
    use super::{
        RemoteAlloc, RemoteAllocBackend, RemoteAllocError, RemoteMemoryInfo, remote_alloc,
        remote_free, remote_protect, remote_query, remote_read, remote_write,
    };

    const FAKE_PROC: HANDLE = core::ptr::without_provenance_mut(0x3004);

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Event {
        Alloc {
            process: usize,
            preferred: u64,
            size: usize,
            alloc_type: u32,
            protect: u32,
            returned: u64,
        },
        Protect {
            process: usize,
            address: u64,
            size: usize,
            new_protect: u32,
            old_protect: u32,
        },
        Query {
            process: usize,
            address: u64,
        },
        Free {
            process: usize,
            address: u64,
            size: usize,
            free_type: u32,
        },
        Read {
            process: usize,
            address: u64,
            len: usize,
        },
        Write {
            process: usize,
            address: u64,
            len: usize,
        },
    }

    struct Region {
        size: usize,
        alloc_protect: u32,
        protect: u32,
        bytes: Vec<u8>,
    }

    struct MockRemoteState {
        next_base: u64,
        regions: HashMap<u64, Region>,
        events: Vec<Event>,
        fail_alloc: Option<u32>,
        fail_protect: Option<u32>,
        fail_query: Option<u32>,
        fail_free: Option<u32>,
        fail_read: Option<u32>,
        fail_write: Option<u32>,
    }

    #[derive(Clone)]
    struct MockRemoteBackend {
        state: Rc<RefCell<MockRemoteState>>,
    }

    impl MockRemoteBackend {
        fn new() -> Self {
            Self {
                state: Rc::new(RefCell::new(MockRemoteState {
                    next_base: 0x0000_0200_0001_0000,
                    regions: HashMap::new(),
                    events: Vec::new(),
                    fail_alloc: None,
                    fail_protect: None,
                    fail_query: None,
                    fail_free: None,
                    fail_read: None,
                    fail_write: None,
                })),
            }
        }
    }

    impl RemoteAllocBackend for MockRemoteBackend {
        unsafe fn virtual_alloc_ex(
            &self,
            process: HANDLE,
            address: u64,
            size: usize,
            alloc_type: u32,
            protect: u32,
        ) -> Result<u64, u32> {
            let mut st = self.state.borrow_mut();
            if let Some(err) = st.fail_alloc {
                return Err(err);
            }
            let base = if address != 0 {
                address
            } else {
                let assigned = st.next_base;
                st.next_base += ((size as u64).next_multiple_of(0x1000)).max(0x10000);
                assigned
            };
            st.regions.insert(
                base,
                Region {
                    size,
                    alloc_protect: protect,
                    protect,
                    bytes: vec![0u8; size],
                },
            );
            st.events.push(Event::Alloc {
                process: process.addr(),
                preferred: address,
                size,
                alloc_type,
                protect,
                returned: base,
            });
            Ok(base)
        }

        unsafe fn virtual_protect_ex(
            &self,
            process: HANDLE,
            address: u64,
            size: usize,
            new_protect: u32,
        ) -> Result<u32, u32> {
            let mut st = self.state.borrow_mut();
            if let Some(err) = st.fail_protect {
                return Err(err);
            }
            let (&base, reg) = st
                .regions
                .iter_mut()
                .find(|&(&b, ref r)| address >= b && address < b + r.size as u64)
                .ok_or(ERROR_INVALID_PARAMETER)?;
            let _ = base;
            let old = reg.protect;
            reg.protect = new_protect;
            st.events.push(Event::Protect {
                process: process.addr(),
                address,
                size,
                new_protect,
                old_protect: old,
            });
            Ok(old)
        }

        unsafe fn virtual_query_ex(
            &self,
            process: HANDLE,
            address: u64,
        ) -> Result<RemoteMemoryInfo, u32> {
            let mut st = self.state.borrow_mut();
            st.events.push(Event::Query {
                process: process.addr(),
                address,
            });
            if let Some(err) = st.fail_query {
                return Err(err);
            }
            let (&base, reg) = st
                .regions
                .iter()
                .find(|&(&b, r)| address >= b && address < b + r.size as u64)
                .ok_or(ERROR_INVALID_PARAMETER)?;
            Ok(RemoteMemoryInfo {
                base_address: base,
                allocation_base: base,
                allocation_protect: reg.alloc_protect,
                region_size: reg.size,
                state: MEM_COMMIT,
                protect: reg.protect,
                mem_type: MEM_PRIVATE,
            })
        }

        unsafe fn virtual_free_ex(
            &self,
            process: HANDLE,
            address: u64,
            size: usize,
            free_type: u32,
        ) -> Result<(), u32> {
            let mut st = self.state.borrow_mut();
            st.events.push(Event::Free {
                process: process.addr(),
                address,
                size,
                free_type,
            });
            if let Some(err) = st.fail_free {
                return Err(err);
            }
            if st.regions.remove(&address).is_none() {
                return Err(ERROR_INVALID_PARAMETER);
            }
            Ok(())
        }

        unsafe fn read_process_memory(
            &self,
            process: HANDLE,
            address: u64,
            out: &mut [u8],
        ) -> Result<usize, u32> {
            let mut st = self.state.borrow_mut();
            st.events.push(Event::Read {
                process: process.addr(),
                address,
                len: out.len(),
            });
            if let Some(err) = st.fail_read {
                return Err(err);
            }
            if out.is_empty() {
                return Ok(0);
            }
            let Some((&base, reg)) = st
                .regions
                .iter()
                .find(|&(&b, r)| address >= b && address < b + r.size as u64)
            else {
                return Err(ERROR_INVALID_PARAMETER);
            };
            let off = (address - base) as usize;
            let end = off.checked_add(out.len()).ok_or(ERROR_INVALID_PARAMETER)?;
            if end > reg.bytes.len() {
                return Err(ERROR_INVALID_PARAMETER);
            }
            out.copy_from_slice(&reg.bytes[off..end]);
            Ok(out.len())
        }

        unsafe fn write_process_memory(
            &self,
            process: HANDLE,
            address: u64,
            data: &[u8],
        ) -> Result<usize, u32> {
            let mut st = self.state.borrow_mut();
            st.events.push(Event::Write {
                process: process.addr(),
                address,
                len: data.len(),
            });
            if let Some(err) = st.fail_write {
                return Err(err);
            }
            if data.is_empty() {
                return Ok(0);
            }
            let Some((&base, reg)) = st
                .regions
                .iter_mut()
                .find(|&(&b, ref r)| address >= b && address < b + r.size as u64)
            else {
                return Err(ERROR_INVALID_PARAMETER);
            };
            let off = (address - base) as usize;
            let end = off.checked_add(data.len()).ok_or(ERROR_INVALID_PARAMETER)?;
            if end > reg.bytes.len() {
                return Err(ERROR_INVALID_PARAMETER);
            }
            reg.bytes[off..end].copy_from_slice(data);
            Ok(data.len())
        }
    }

    #[test]
    fn alloc_query_protect_and_free_ordering() {
        let mock = MockRemoteBackend::new();

        with_backend(Rc::new(mock.clone()), || {
            // SAFETY: Mock process handle stays live for the lifetime of `region`.
            let mut region = unsafe { RemoteAlloc::alloc(FAKE_PROC, 0x2000, PAGE_READWRITE) }
                .expect("remote alloc should succeed");
            let base = region.base();
            assert!(region.is_valid());
            assert_eq!(base, 0x0000_0200_0001_0000);
            assert_eq!(region.size(), 0x2000);
            assert_eq!(region.protect(), PAGE_READWRITE);

            // Query sees initial RW protection.
            let info0 = region.query().expect("query before protect");
            assert_eq!(info0.base_address, base);
            assert_eq!(info0.region_size, 0x2000);
            assert_eq!(info0.protect, PAGE_READWRITE);
            assert_eq!(info0.state, MEM_COMMIT);

            // Transition RW -> RX (W^X staging pattern).
            let old = region
                .set_protect(PAGE_EXECUTE_READ)
                .expect("protect RW -> RX");
            assert_eq!(old, PAGE_READWRITE);
            assert_eq!(region.protect(), PAGE_EXECUTE_READ);

            // Query reflects updated protection.
            let info1 = region.query().expect("query after protect");
            assert_eq!(info1.protect, PAGE_EXECUTE_READ);

            // Subrange protect checks bounds before calling backend.
            assert_eq!(
                region.set_subrange_protect(0x1000, 0x1001, PAGE_READONLY),
                Err(RemoteAllocError::SubrangeOutOfBounds {
                    offset: 0x1000,
                    len: 0x1001,
                    region_size: 0x2000,
                })
            );
            let old_sub = region
                .set_subrange_protect(0x1000, 0x1000, PAGE_READONLY)
                .expect("valid subrange protect");
            assert_eq!(old_sub, PAGE_EXECUTE_READ);

            // Drop frees automatically in exact order.
            drop(region);
        });

        let events = mock.state.borrow().events.clone();
        assert_eq!(
            events,
            vec![
                Event::Alloc {
                    process: FAKE_PROC.addr(),
                    preferred: 0,
                    size: 0x2000,
                    alloc_type: MEM_COMMIT | MEM_RESERVE,
                    protect: PAGE_READWRITE,
                    returned: 0x0000_0200_0001_0000,
                },
                Event::Query {
                    process: FAKE_PROC.addr(),
                    address: 0x0000_0200_0001_0000,
                },
                Event::Protect {
                    process: FAKE_PROC.addr(),
                    address: 0x0000_0200_0001_0000,
                    size: 0x2000,
                    new_protect: PAGE_EXECUTE_READ,
                    old_protect: PAGE_READWRITE,
                },
                Event::Query {
                    process: FAKE_PROC.addr(),
                    address: 0x0000_0200_0001_0000,
                },
                Event::Protect {
                    process: FAKE_PROC.addr(),
                    address: 0x0000_0200_0001_1000,
                    size: 0x1000,
                    new_protect: PAGE_READONLY,
                    old_protect: PAGE_EXECUTE_READ,
                },
                Event::Free {
                    process: FAKE_PROC.addr(),
                    address: 0x0000_0200_0001_0000,
                    size: 0,
                    free_type: MEM_RELEASE,
                },
            ]
        );
        assert!(mock.state.borrow().regions.is_empty());
    }

    #[test]
    fn explicit_free_release_failed_free_no_retry_and_validation_guards() {
        let mock = MockRemoteBackend::new();

        with_backend(Rc::new(mock.clone()), || {
            // Invalid handles and sizes rejected before invoking backend.
            // SAFETY: Exercising pre-OS validation guards on mock backend.
            unsafe {
                assert_eq!(
                    RemoteAlloc::alloc(core::ptr::null_mut(), 0x1000, PAGE_READWRITE).unwrap_err(),
                    RemoteAllocError::InvalidHandle
                );
                assert_eq!(
                    RemoteAlloc::alloc(INVALID_HANDLE_VALUE, 0x1000, PAGE_READWRITE).unwrap_err(),
                    RemoteAllocError::InvalidHandle
                );
                assert_eq!(
                    RemoteAlloc::alloc(FAKE_PROC, 0, PAGE_READWRITE).unwrap_err(),
                    RemoteAllocError::InvalidSize(0)
                );
                assert_eq!(
                    remote_free(FAKE_PROC, 0x1000, 0x1000, MEM_RELEASE).unwrap_err(),
                    RemoteAllocError::InvalidSize(0x1000)
                );
            }
            assert!(mock.state.borrow().events.is_empty());

            // Release relinquishes ownership without calling VirtualFreeEx.
            // SAFETY: Mock backend.
            let mut released = unsafe { RemoteAlloc::alloc(FAKE_PROC, 0x1000, PAGE_READWRITE) }
                .expect("alloc for release");
            let raw_addr = released.release();
            assert_ne!(raw_addr, 0);
            assert!(!released.is_valid());
            assert_eq!(released.query(), Err(RemoteAllocError::AlreadyFreed));
            assert_eq!(
                released.set_protect(PAGE_READONLY),
                Err(RemoteAllocError::AlreadyFreed)
            );
            drop(released);
            assert!(mock.state.borrow().regions.contains_key(&raw_addr));

            // Free via free helper succeeds.
            // SAFETY: Mock backend.
            unsafe {
                remote_free(FAKE_PROC, raw_addr, 0, MEM_RELEASE).expect("manual remote_free");
            }

            // Failed explicit free reports error and does NOT retry on Drop.
            // SAFETY: Mock backend.
            let region = unsafe { RemoteAlloc::alloc(FAKE_PROC, 0x1000, PAGE_EXECUTE_READWRITE) }
                .expect("alloc for failed free");
            let fail_addr = region.base();
            mock.state.borrow_mut().fail_free = Some(ERROR_ACCESS_DENIED);
            let err = region.free().unwrap_err();
            assert_eq!(
                err,
                RemoteAllocError::FreeFailed {
                    address: fail_addr,
                    win32_error: ERROR_ACCESS_DENIED,
                }
            );
            let free_count = mock
                .state
                .borrow()
                .events
                .iter()
                .filter(|e| matches!(e, Event::Free { address, .. } if *address == fail_addr))
                .count();
            assert_eq!(free_count, 1);

            // Free-standing error propagation checks.
            mock.state.borrow_mut().fail_alloc = Some(ERROR_NOT_ENOUGH_MEMORY);
            // SAFETY: Mock backend.
            unsafe {
                assert_eq!(
                    remote_alloc(
                        FAKE_PROC,
                        0,
                        0x1000,
                        MEM_COMMIT | MEM_RESERVE,
                        PAGE_READWRITE
                    ),
                    Err(RemoteAllocError::AllocFailed {
                        size: 0x1000,
                        protect: PAGE_READWRITE,
                        win32_error: ERROR_NOT_ENOUGH_MEMORY,
                    })
                );
                mock.state.borrow_mut().fail_protect = Some(ERROR_ACCESS_DENIED);
                assert_eq!(
                    remote_protect(FAKE_PROC, fail_addr, 0x1000, PAGE_READONLY),
                    Err(RemoteAllocError::ProtectFailed {
                        address: fail_addr,
                        size: 0x1000,
                        new_protect: PAGE_READONLY,
                        win32_error: ERROR_ACCESS_DENIED,
                    })
                );
                mock.state.borrow_mut().fail_query = Some(ERROR_INVALID_PARAMETER);
                assert_eq!(
                    remote_query(FAKE_PROC, fail_addr),
                    Err(RemoteAllocError::QueryFailed {
                        address: fail_addr,
                        win32_error: ERROR_INVALID_PARAMETER,
                    })
                );

                // `remote_read` / `remote_write` validation, round-trip, and error propagation.
                mock.state.borrow_mut().fail_alloc = None;
                mock.state.borrow_mut().fail_free = None;
                let rw_region = RemoteAlloc::alloc(FAKE_PROC, 0x1000, PAGE_READWRITE)
                    .expect("alloc for read/write");
                let rw_base = rw_region.base();
                assert_eq!(
                    remote_write(core::ptr::null_mut(), rw_base, &[1u8]).unwrap_err(),
                    RemoteAllocError::InvalidHandle
                );
                assert_eq!(
                    remote_read(INVALID_HANDLE_VALUE, rw_base, &mut [0u8; 1]).unwrap_err(),
                    RemoteAllocError::InvalidHandle
                );
                assert_eq!(remote_write(FAKE_PROC, rw_base, &[]).expect("empty write"), 0);
                assert_eq!(
                    remote_read(FAKE_PROC, rw_base, &mut []).expect("empty read"),
                    0
                );
                assert_eq!(
                    remote_write(FAKE_PROC, rw_base + 4, &[0xDE, 0xAD, 0xBE, 0xEF])
                        .expect("remote_write"),
                    4
                );
                let mut readback = [0u8; 4];
                assert_eq!(
                    remote_read(FAKE_PROC, rw_base + 4, &mut readback).expect("remote_read"),
                    4
                );
                assert_eq!(readback, [0xDE, 0xAD, 0xBE, 0xEF]);

                mock.state.borrow_mut().fail_write = Some(ERROR_ACCESS_DENIED);
                assert_eq!(
                    remote_write(FAKE_PROC, rw_base, &[0u8]),
                    Err(RemoteAllocError::WriteFailed {
                        address: rw_base,
                        len: 1,
                        win32_error: ERROR_ACCESS_DENIED,
                    })
                );
                mock.state.borrow_mut().fail_read = Some(ERROR_ACCESS_DENIED);
                assert_eq!(
                    remote_read(FAKE_PROC, rw_base, &mut [0u8; 1]),
                    Err(RemoteAllocError::ReadFailed {
                        address: rw_base,
                        len: 1,
                        win32_error: ERROR_ACCESS_DENIED,
                    })
                );
                drop(rw_region);
            }
        });
    }

    #[test]
    fn unwind_frees_remote_alloc_and_absent_backend_panics() {
        let absent = catch_unwind(|| {
            // SAFETY: Panics before OS access because no test backend is installed.
            let _ = unsafe { RemoteAlloc::alloc(FAKE_PROC, 0x1000, PAGE_READWRITE) };
        });
        let msg = absent.expect_err("must panic without backend");
        let text = msg
            .downcast_ref::<&'static str>()
            .copied()
            .or_else(|| msg.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("");
        assert!(text.contains(ABSENT_BACKEND_PANIC), "got: {text}");

        let mock = MockRemoteBackend::new();
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            with_mock(mock.clone(), || {
                // SAFETY: Mock backend.
                let _region = unsafe { RemoteAlloc::alloc(FAKE_PROC, 0x1000, PAGE_READWRITE) }
                    .expect("alloc");
                panic!("simulated unwind");
            });
        }));
        assert!(unwound.is_err());
        assert!(mock.state.borrow().regions.is_empty());
        assert_eq!(mock.state.borrow().events.len(), 2);
        assert!(matches!(mock.state.borrow().events[0], Event::Alloc { .. }));
        assert!(matches!(mock.state.borrow().events[1], Event::Free { .. }));
    }
}
