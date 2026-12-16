//! Pure-Rust UEFI primitives for `uefi-boot`.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/efi/obj.hpp`
//! - EDK2 `vendor/visual-uefi/edk2/MdePkg/Include/Uefi/UefiBaseType.h` (`EFI_HANDLE`)
//! - EDK2 `vendor/visual-uefi/edk2/MdePkg/Include/Base.h` (`VOID`)

pub mod boot;
pub mod boot_key;
pub mod file;
pub mod file_info;
pub mod image;
pub mod image_info;
pub mod raw;
pub mod status;

use core::cell::UnsafeCell;

use core::ffi::c_void;
use core::fmt;
use core::mem::{align_of, offset_of, size_of};
use core::ptr;

/// Native UEFI opaque handle (`EFI_HANDLE`).
///
/// Primary ABI definition: EDK2 `MdePkg/Include/Uefi/UefiBaseType.h:37`
/// (`typedef VOID *EFI_HANDLE;`) with `MdePkg/Include/Base.h:336`
/// (`#define VOID void`).
///
/// Mechanical port of `efi::handle` (`uefi-boot/src/efi/obj.hpp:46`).
pub type Handle = *mut c_void;

/// Transparent, non-owning wrapper over a nullable native UEFI pointer (`*mut T`).
///
/// Mechanical port of `efi::obj_wrap<T>` (`uefi-boot/src/efi/obj.hpp:8-44`).
///
/// This type is a pure raw-pointer storage foundation:
/// - It stores `*mut T` verbatim and preserves raw pointer provenance (including null).
/// - It has no `Drop` implementation, never dereferences or frees its pointee, and
///   performs no firmware calls or pointer validation.
/// - Holding an `ObjWrap<T>` establishes neither pointee lifetime/validity nor
///   UEFI Boot Services availability.
/// - Copy and clone perform a shallow pointer copy without requiring `T: Copy` or
///   `T: Clone`.
/// - It does not implement `Send` or `Sync`.
#[repr(transparent)]
pub struct ObjWrap<T> {
    native: *mut T,
}

/// Transparent wrapper over a native UEFI [`Handle`] (`EFI_HANDLE`).
///
/// Mechanical port of `efi::handle_obj` (`uefi-boot/src/efi/obj.hpp:48`).
pub type HandleObj = ObjWrap<c_void>;

impl<T> ObjWrap<T> {
    /// Constructs a null wrapper (`efi::obj_wrap<T>()` default constructor).
    #[must_use]
    #[inline]
    pub const fn null() -> Self {
        Self {
            native: ptr::null_mut(),
        }
    }

    /// Constructs a wrapper from a raw native pointer, preserving provenance
    /// (`efi::obj_wrap<T>(T native)`).
    ///
    /// Accepts null or non-null pointers without dereferencing or validating the
    /// target.
    #[must_use]
    #[inline]
    pub const fn new(native: *mut T) -> Self {
        Self { native }
    }

    /// Returns the stored raw native pointer verbatim (`efi::obj_wrap<T>::native()`).
    #[must_use]
    #[inline]
    pub const fn native(self) -> *mut T {
        self.native
    }

    /// Transfers the stored raw pointer out of `self` into a new wrapper and clears
    /// `self` to null.
    ///
    /// Mechanical counterpart to the C++ move constructor
    /// `efi::obj_wrap<T>::obj_wrap(obj_wrap&& other)` (`obj.hpp:20-24`), where
    /// ordinary Rust copy/move semantics leave a still-live source untouched.
    #[must_use]
    #[inline]
    pub const fn take(&mut self) -> Self {
        let native = self.native;
        self.native = ptr::null_mut();
        Self { native }
    }

    /// Overwrites `self` with the raw pointer transferred out of `other` and clears
    /// `other` to null.
    ///
    /// Mechanical counterpart to C++ move assignment
    /// `efi::obj_wrap<T>::operator=(obj_wrap&& other)` (`obj.hpp:26-35`) for
    /// distinct wrappers. Unlike C++, Rust statically rejects aliasing the same
    /// wrapper as both `&mut self` and `other: &mut Self` (constructing aliased
    /// `&mut` references is undefined behavior), so there is no runtime
    /// `this != &other` self-move branch; a no-op self-transfer in safe Rust is
    /// expressed as `wrap = wrap.take()`.
    #[inline]
    pub const fn take_from(&mut self, other: &mut Self) {
        self.native = other.native;
        other.native = ptr::null_mut();
    }
}

impl<T> Copy for ObjWrap<T> {}

impl<T> Clone for ObjWrap<T> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Default for ObjWrap<T> {
    #[inline]
    fn default() -> Self {
        Self::null()
    }
}

impl<T> PartialEq for ObjWrap<T> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.native == other.native
    }
}

impl<T> Eq for ObjWrap<T> {}

impl<T> fmt::Debug for ObjWrap<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjWrap")
            .field("native", &self.native)
            .finish()
    }
}

impl<T> From<*mut T> for ObjWrap<T> {
    #[inline]
    fn from(native: *mut T) -> Self {
        Self::new(native)
    }
}

const _: () = assert!(size_of::<Handle>() == size_of::<*mut c_void>());
const _: () = assert!(align_of::<Handle>() == align_of::<*mut c_void>());
const _: () = assert!(size_of::<HandleObj>() == size_of::<Handle>());
const _: () = assert!(align_of::<HandleObj>() == align_of::<Handle>());
const _: () = assert!(offset_of!(HandleObj, native) == 0);

const _: () = assert!(size_of::<ObjWrap<u8>>() == size_of::<*mut u8>());
const _: () = assert!(align_of::<ObjWrap<u8>>() == align_of::<*mut u8>());
const _: () = assert!(offset_of!(ObjWrap<u8>, native) == 0);

const _: () = assert!(size_of::<ObjWrap<u64>>() == size_of::<*mut u64>());
const _: () = assert!(align_of::<ObjWrap<u64>>() == align_of::<*mut u64>());
const _: () = assert!(offset_of!(ObjWrap<u64>, native) == 0);

const _: () = assert!(HandleObj::null().native().is_null());
const _: () = assert!(ObjWrap::<u8>::null().native().is_null());
const _: () = assert!(HandleObj::new(ptr::null_mut()).native().is_null());

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<Handle>() == 8);
    assert!(align_of::<Handle>() == 8);
    assert!(size_of::<HandleObj>() == 8);
    assert!(align_of::<HandleObj>() == 8);
    assert!(size_of::<ObjWrap<u8>>() == 8);
    assert!(align_of::<ObjWrap<u8>>() == 8);
    assert!(size_of::<ObjWrap<u64>>() == 8);
    assert!(align_of::<ObjWrap<u64>>() == 8);
};

/// Single-core / externally synchronized interior-mutable static wrapper
/// (`docs/PORTING.md` §1).
///
/// Replaces Rust 2024's forbidden `&mut static mut` references without using
/// unstable `core::cell::SyncUnsafeCell`. Access exclusively via `.get()`.
#[repr(transparent)]
pub(crate) struct SyncCell<T>(UnsafeCell<T>);

// SAFETY: `uefi-boot` executes single-core on the BSP, and host/Miri unit tests
// serialize access to `efi` globals via `test_sync::EfiTestGuard`.
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    pub(crate) const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }

    pub(crate) const fn get(&self) -> *mut T {
        self.0.get()
    }
}

struct EfiTables {
    image_handle: Handle,
    system_table: *mut raw::SystemTable,
    runtime_services: *mut raw::RuntimeServices,
    boot_services: *mut raw::BootServices,
    con_out: *mut raw::SimpleTextOutputProtocol,
}

static EFI_TABLES: SyncCell<EfiTables> = SyncCell::new(EfiTables {
    image_handle: ptr::null_mut(),
    system_table: ptr::null_mut(),
    runtime_services: ptr::null_mut(),
    boot_services: ptr::null_mut(),
    con_out: ptr::null_mut(),
});

/// Initializes the global UEFI image handle and system/runtime/boot/console
/// table pointers from `efi_main(image_handle, system_table)` (`PORTING.md` §5 #69).
///
/// If `system_table` is null, clears `runtime_services`, `boot_services`, and
/// `con_out` to null without dereferencing `system_table`.
///
/// # Safety
/// - Must be called in single-core BSP UEFI boot context (or externally
///   serialized host tests) with no concurrent readers or writers of `efi`
///   table globals.
/// - If `system_table` is non-null, it must point to a valid, readable
///   `EFI_SYSTEM_TABLE` whose `boot_services` and `con_out` pointers remain
///   valid until [`mark_boot_services_exited`] is called.
pub unsafe fn init_tables(image_handle: Handle, system_table: *mut raw::SystemTable) {
    let (runtime_services, boot_services, con_out) = if system_table.is_null() {
        (ptr::null_mut(), ptr::null_mut(), ptr::null_mut())
    } else {
        // SAFETY: Caller guarantees non-null `system_table` points to a live,
        // readable `EFI_SYSTEM_TABLE`.
        unsafe {
            (
                ptr::addr_of!((*system_table).runtime_services).read(),
                ptr::addr_of!((*system_table).boot_services).read(),
                ptr::addr_of!((*system_table).con_out).read(),
            )
        }
    };

    let slot = EFI_TABLES.get();
    // SAFETY: Caller guarantees exclusive single-core BSP (or serialized) access.
    unsafe {
        ptr::addr_of_mut!((*slot).image_handle).write(image_handle);
        ptr::addr_of_mut!((*slot).system_table).write(system_table);
        ptr::addr_of_mut!((*slot).runtime_services).write(runtime_services);
        ptr::addr_of_mut!((*slot).boot_services).write(boot_services);
        ptr::addr_of_mut!((*slot).con_out).write(con_out);
    }
}

/// Returns the registered UEFI `EFI_HANDLE` for this image (`gImageHandle`).
#[must_use]
#[inline]
pub fn image_handle() -> Handle {
    let slot = EFI_TABLES.get();
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe { ptr::addr_of!((*slot).image_handle).read() }
}

/// Returns the registered `EFI_SYSTEM_TABLE*` pointer (`gST`).
#[must_use]
#[inline]
pub fn system_table() -> *mut raw::SystemTable {
    let slot = EFI_TABLES.get();
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe { ptr::addr_of!((*slot).system_table).read() }
}

/// Returns the registered `EFI_RUNTIME_SERVICES*` pointer (`gRT`), or null
/// before [`init_tables`].
#[must_use]
#[inline]
pub fn runtime_services() -> *mut raw::RuntimeServices {
    let slot = EFI_TABLES.get();
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe { ptr::addr_of!((*slot).runtime_services).read() }
}

/// Fixed vendor GUID for the `JonasStage` UEFI runtime progress variable:
/// `{4A4F4E41-5354-4147-4500-4A4F4E415301}`.
#[cfg(any(feature = "debug-markers", test))]
pub const JONAS_STAGE_VENDOR_GUID: raw::Guid = raw::Guid::new(
    0x4a4f_4e41,
    0x5354,
    0x4147,
    [0x45, 0x00, 0x4a, 0x4f, 0x4e, 0x41, 0x53, 0x01],
);

/// NUL-terminated UTF-16LE name `L"JonasStage"`.
#[cfg(any(feature = "debug-markers", test))]
const JONAS_STAGE_VAR_NAME: [u16; 11] = [
    b'J' as u16,
    b'o' as u16,
    b'n' as u16,
    b'a' as u16,
    b's' as u16,
    b'S' as u16,
    b't' as u16,
    b'a' as u16,
    b'g' as u16,
    b'e' as u16,
    0,
];

/// Variable attributes: `NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS`.
#[cfg(any(feature = "debug-markers", test))]
const JONAS_STAGE_VAR_ATTRS: u32 = raw::EFI_VARIABLE_NON_VOLATILE
    | raw::EFI_VARIABLE_BOOTSERVICE_ACCESS
    | raw::EFI_VARIABLE_RUNTIME_ACCESS;

/// Records a single progress byte in the non-volatile UEFI runtime variable
/// `JonasStage` using `gRT->SetVariable`.
///
/// Performs zero UEFI Boot Services calls and zero heap allocations, and
/// silently ignores null runtime-services pointers or firmware errors.
#[cfg(any(feature = "debug-markers", test))]
pub fn record_stage(stage: u8) {
    let rt = runtime_services();
    if rt.is_null() {
        return;
    }

    // SAFETY: `rt` was captured from `EFI_SYSTEM_TABLE::RuntimeServices` during
    // `init_tables` and points to a live `EFI_RUNTIME_SERVICES` table; reading
    // `Option<SetVariableFn>` safely handles a null function pointer.
    let Some(set_variable) = (unsafe { ptr::addr_of!((*rt).set_variable).read() }) else {
        return;
    };

    let mut name = JONAS_STAGE_VAR_NAME;
    let mut guid = JONAS_STAGE_VENDOR_GUID;
    let mut data: [u8; 1] = [stage];

    // SAFETY: `name` is NUL-terminated UTF-16LE, `guid` is a valid `EFI_GUID`,
    // and `data` is a 1-byte buffer valid for the duration of `SetVariable`.
    let _ = unsafe {
        set_variable(
            name.as_mut_ptr(),
            &raw mut guid,
            JONAS_STAGE_VAR_ATTRS,
            data.len(),
            data.as_mut_ptr().cast::<c_void>(),
        )
    };
}

/// Capacity of the in-memory pending stage queue used while a non-firmware
/// `CR3` is active and `gRT->SetVariable` cannot safely be invoked.
#[cfg(any(feature = "debug-markers", test))]
const MAX_PENDING_STAGES: usize = 4;

/// Fixed-capacity pending progress stage buffer flushed once `orig_cr3` is
/// restored.
#[cfg(any(feature = "debug-markers", test))]
struct PendingStages {
    buf: [u8; MAX_PENDING_STAGES],
    len: usize,
}

#[cfg(any(feature = "debug-markers", test))]
static PENDING_STAGES: SyncCell<PendingStages> = SyncCell::new(PendingStages {
    buf: [0; MAX_PENDING_STAGES],
    len: 0,
});

/// Queues a single progress byte into the static in-memory pending buffer
/// without making any firmware calls or allocations.
///
/// Intended for post-`ExitBootServices` execution while a non-firmware `CR3`
/// is active and `gRT->SetVariable` is not mapped. Pending bytes are written
/// out later by [`flush_queued_stages`] once `orig_cr3` is restored. Bytes
/// beyond the 4-byte buffer capacity are silently dropped.
#[cfg(any(feature = "debug-markers", test))]
pub fn queue_stage(stage: u8) {
    let slot = PENDING_STAGES.get();
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe {
        let len = ptr::addr_of!((*slot).len).read();
        if len < MAX_PENDING_STAGES {
            ptr::addr_of_mut!((*slot).buf)
                .cast::<u8>()
                .add(len)
                .write(stage);
            ptr::addr_of_mut!((*slot).len).write(len + 1);
        }
    }
}

/// Flushes every queued stage byte through [`record_stage`] in FIFO order and
/// clears the pending buffer.
///
/// Must only be invoked when the original firmware runtime address space
/// (`orig_cr3`) is active.
#[cfg(any(feature = "debug-markers", test))]
pub fn flush_queued_stages() {
    let slot = PENDING_STAGES.get();
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    let (buf, len) = unsafe {
        let len = ptr::addr_of!((*slot).len).read();
        let buf = ptr::addr_of!((*slot).buf).read();
        ptr::addr_of_mut!((*slot).len).write(0);
        ptr::addr_of_mut!((*slot).buf).write([0; MAX_PENDING_STAGES]);
        (buf, len)
    };
    let count = len.min(MAX_PENDING_STAGES);
    for &stage in &buf[..count] {
        record_stage(stage);
    }
}

/// NUL-terminated UTF-16LE name `L"JonasInfo"`.
#[cfg(any(feature = "debug-markers", test))]
const JONAS_INFO_VAR_NAME: [u16; 10] = [
    b'J' as u16,
    b'o' as u16,
    b'n' as u16,
    b'a' as u16,
    b's' as u16,
    b'I' as u16,
    b'n' as u16,
    b'f' as u16,
    b'o' as u16,
    0,
];

/// Fixed byte length of the `JonasInfo` UEFI runtime diagnostic variable.
pub const JONAS_INFO_LEN: usize = 40;

/// Diagnostic context snapshot written to the `JonasInfo` UEFI runtime variable.
///
/// Wire layout (40 bytes, little-endian):
/// - byte `0`: `branch_id`
/// - bytes `1..8`: zero padding
/// - bytes `8..16`: `entry_point` argument
/// - bytes `16..24`: candidate executable code base
/// - bytes `24..32`: candidate executable code size
/// - bytes `32..40`: discovered VMEXIT handler offset (or `0`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JonasInfo {
    pub branch_id: u8,
    pub entry_point: u64,
    pub code_base: u64,
    pub code_size: u64,
    pub handler_off: u64,
}

impl JonasInfo {
    /// Constructs a [`JonasInfo`] diagnostic payload.
    #[must_use]
    #[inline]
    pub const fn new(
        branch_id: u8,
        entry_point: u64,
        code_base: u64,
        code_size: u64,
        handler_off: u64,
    ) -> Self {
        Self {
            branch_id,
            entry_point,
            code_base,
            code_size,
            handler_off,
        }
    }

    /// Encodes the 40-byte little-endian payload stored in `JonasInfo`.
    #[must_use]
    #[inline]
    pub const fn to_bytes(self) -> [u8; JONAS_INFO_LEN] {
        let ep = self.entry_point.to_le_bytes();
        let cb = self.code_base.to_le_bytes();
        let cs = self.code_size.to_le_bytes();
        let ho = self.handler_off.to_le_bytes();
        [
            self.branch_id,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            ep[0],
            ep[1],
            ep[2],
            ep[3],
            ep[4],
            ep[5],
            ep[6],
            ep[7],
            cb[0],
            cb[1],
            cb[2],
            cb[3],
            cb[4],
            cb[5],
            cb[6],
            cb[7],
            cs[0],
            cs[1],
            cs[2],
            cs[3],
            cs[4],
            cs[5],
            cs[6],
            cs[7],
            ho[0],
            ho[1],
            ho[2],
            ho[3],
            ho[4],
            ho[5],
            ho[6],
            ho[7],
        ]
    }
}

/// Records a 40-byte diagnostic payload in the non-volatile UEFI runtime
/// variable `JonasInfo` using `gRT->SetVariable`.
///
/// Uses the same vendor GUID and attributes (`NON_VOLATILE | BOOTSERVICE_ACCESS
/// | RUNTIME_ACCESS`) as [`record_stage`]. Performs zero UEFI Boot Services
/// calls and zero heap allocations, and silently ignores null runtime-services
/// pointers or firmware errors.
#[cfg(any(feature = "debug-markers", test))]
pub fn record_info(info: JonasInfo) {
    let rt = runtime_services();
    if rt.is_null() {
        return;
    }

    // SAFETY: `rt` was captured from `EFI_SYSTEM_TABLE::RuntimeServices` during
    // `init_tables` and points to a live `EFI_RUNTIME_SERVICES` table; reading
    // `Option<SetVariableFn>` safely handles a null function pointer.
    let Some(set_variable) = (unsafe { ptr::addr_of!((*rt).set_variable).read() }) else {
        return;
    };

    let mut name = JONAS_INFO_VAR_NAME;
    let mut guid = JONAS_STAGE_VENDOR_GUID;
    let mut data = info.to_bytes();

    // SAFETY: `name` is NUL-terminated UTF-16LE, `guid` is a valid `EFI_GUID`,
    // and `data` is a 40-byte buffer valid for the duration of `SetVariable`.
    let _ = unsafe {
        set_variable(
            name.as_mut_ptr(),
            &raw mut guid,
            JONAS_STAGE_VAR_ATTRS,
            data.len(),
            data.as_mut_ptr().cast::<c_void>(),
        )
    };
}

/// Returns the registered `EFI_BOOT_SERVICES*` pointer (`gBS`), or null before
/// [`init_tables`] or after [`mark_boot_services_exited`].
#[must_use]
#[inline]
pub fn boot_services() -> *mut raw::BootServices {
    let slot = EFI_TABLES.get();
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe { ptr::addr_of!((*slot).boot_services).read() }
}

/// Returns the registered `EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL*` (`ConOut`) pointer,
/// or null before [`init_tables`] or after [`mark_boot_services_exited`].
#[must_use]
#[inline]
pub fn con_out() -> *mut raw::SimpleTextOutputProtocol {
    let slot = EFI_TABLES.get();
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe { ptr::addr_of!((*slot).con_out).read() }
}

/// Clears `boot_services` and `con_out` pointers to null after
/// `ExitBootServices`, preventing any post-`ExitBootServices` code path
/// (allocator, logger, protocol helpers) from dereferencing invalid Boot
/// Services firmware pointers.
#[inline]
pub fn mark_boot_services_exited() {
    let slot = EFI_TABLES.get();
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe {
        ptr::addr_of_mut!((*slot).boot_services).write(ptr::null_mut());
        ptr::addr_of_mut!((*slot).con_out).write(ptr::null_mut());
    }
}

/// Resets all global UEFI table pointers to null for host/Miri unit tests.
///
/// # Safety
/// Caller must hold `test_sync::EfiTestGuard`.
#[cfg(test)]
pub(crate) unsafe fn reset_tables_for_test() {
    let slot = EFI_TABLES.get();
    // SAFETY: Serialized exclusively by `EfiTestGuard`.
    unsafe {
        ptr::addr_of_mut!((*slot).image_handle).write(ptr::null_mut());
        ptr::addr_of_mut!((*slot).system_table).write(ptr::null_mut());
        ptr::addr_of_mut!((*slot).runtime_services).write(ptr::null_mut());
        ptr::addr_of_mut!((*slot).boot_services).write(ptr::null_mut());
        ptr::addr_of_mut!((*slot).con_out).write(ptr::null_mut());
    }
    let pending = PENDING_STAGES.get();
    // SAFETY: Serialized exclusively by `EfiTestGuard`.
    unsafe {
        ptr::addr_of_mut!((*pending).len).write(0);
        ptr::addr_of_mut!((*pending).buf).write([0; MAX_PENDING_STAGES]);
    }
}

#[cfg(test)]
pub(crate) mod test_sync {
    extern crate std;

    use self::std::sync::{Mutex, MutexGuard};

    static EFI_TEST_LOCK: Mutex<()> = Mutex::new(());

    pub(crate) struct EfiTestGuard {
        _lock: MutexGuard<'static, ()>,
    }

    impl EfiTestGuard {
        pub(crate) fn acquire() -> Self {
            let lock = EFI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            // SAFETY: `lock` exclusively serializes all host/Miri tests
            // touching `efi` table and `efi::boot` globals.
            unsafe {
                super::reset_tables_for_test();
                super::boot::reset_for_test();
                super::boot_key::reset_for_test();
            }
            Self { _lock: lock }
        }
    }

    impl Drop for EfiTestGuard {
        fn drop(&mut self) {
            // SAFETY: `self._lock` remains held until after `Drop::drop`
            // finishes and fields are subsequently dropped.
            unsafe {
                super::boot_key::reset_for_test();
                super::boot::reset_for_test();
                super::reset_tables_for_test();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use core::mem::needs_drop;

    struct NonCopyOpaque {
        tag: u32,
    }

    struct DropSentinel<'a> {
        drops: &'a Cell<usize>,
    }

    impl Drop for DropSentinel<'_> {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
        }
    }

    struct CountingWriter(usize);

    impl fmt::Write for CountingWriter {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            self.0 += s.len();
            Ok(())
        }
    }

    fn assert_wrapper_traits<T: Copy + Clone + Default + PartialEq + Eq + fmt::Debug>() {}

    #[test]
    fn layout_matches_native_pointers_and_efi_handle() {
        assert_eq!(size_of::<Handle>(), size_of::<*mut c_void>());
        assert_eq!(align_of::<Handle>(), align_of::<*mut c_void>());
        assert_eq!(size_of::<HandleObj>(), size_of::<Handle>());
        assert_eq!(align_of::<HandleObj>(), align_of::<Handle>());
        assert_eq!(offset_of!(HandleObj, native), 0);

        assert_eq!(size_of::<ObjWrap<u8>>(), size_of::<*mut u8>());
        assert_eq!(align_of::<ObjWrap<u8>>(), align_of::<*mut u8>());
        assert_eq!(offset_of!(ObjWrap<u8>, native), 0);

        assert_eq!(size_of::<ObjWrap<u64>>(), size_of::<*mut u64>());
        assert_eq!(align_of::<ObjWrap<u64>>(), align_of::<*mut u64>());
        assert_eq!(offset_of!(ObjWrap<u64>, native), 0);

        assert_eq!(
            size_of::<ObjWrap<NonCopyOpaque>>(),
            size_of::<*mut NonCopyOpaque>()
        );
        assert_eq!(
            align_of::<ObjWrap<NonCopyOpaque>>(),
            align_of::<*mut NonCopyOpaque>()
        );
        assert_eq!(offset_of!(ObjWrap<NonCopyOpaque>, native), 0);

        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<Handle>(), 8);
            assert_eq!(align_of::<Handle>(), 8);
            assert_eq!(size_of::<HandleObj>(), 8);
            assert_eq!(align_of::<HandleObj>(), 8);
        }
    }

    #[test]
    fn null_default_and_raw_construction_native_access() {
        let null_typed = ObjWrap::<u32>::null();
        let default_typed = ObjWrap::<u32>::default();
        let raw_null_typed = ObjWrap::<u32>::new(ptr::null_mut());
        let from_null_typed = ObjWrap::<u32>::from(ptr::null_mut());

        assert!(null_typed.native().is_null());
        assert_eq!(null_typed.native(), ptr::null_mut());
        assert_eq!(default_typed, null_typed);
        assert_eq!(raw_null_typed, null_typed);
        assert_eq!(from_null_typed, null_typed);

        let null_handle = HandleObj::null();
        let default_handle = HandleObj::default();
        let raw_null_handle = HandleObj::new(ptr::null_mut());
        let from_null_handle = HandleObj::from(ptr::null_mut());

        assert!(null_handle.native().is_null());
        assert_eq!(null_handle.native(), ptr::null_mut());
        assert_eq!(default_handle, null_handle);
        assert_eq!(raw_null_handle, null_handle);
        assert_eq!(from_null_handle, null_handle);

        let mut value: u32 = 0x1234_5678;
        let ptr_value: *mut u32 = &raw mut value;
        let wrapped = ObjWrap::new(ptr_value);
        let from_wrapped = ObjWrap::from(ptr_value);
        assert!(!wrapped.native().is_null());
        assert_eq!(wrapped.native(), ptr_value);
        assert_eq!(from_wrapped, wrapped);
        assert_ne!(wrapped, null_typed);

        let raw_handle: Handle = ptr_value.cast::<c_void>();
        let wrapped_handle = HandleObj::new(raw_handle);
        let from_wrapped_handle = HandleObj::from(raw_handle);
        assert!(!wrapped_handle.native().is_null());
        assert_eq!(wrapped_handle.native(), raw_handle);
        assert_eq!(from_wrapped_handle, wrapped_handle);
        assert_ne!(wrapped_handle, null_handle);
    }

    #[test]
    fn pointer_identity_and_provenance_with_live_aligned_objects() {
        let mut first: u64 = 0xDEAD_BEEF_CAFE_BABE;
        let mut second: u64 = 0x0123_4567_89AB_CDEF;
        let ptr_first: *mut u64 = &raw mut first;
        let ptr_second: *mut u64 = &raw mut second;

        let wrap_first = ObjWrap::new(ptr_first);
        let wrap_second = ObjWrap::new(ptr_second);
        assert_eq!(wrap_first.native(), ptr_first);
        assert_eq!(wrap_second.native(), ptr_second);
        assert_ne!(wrap_first, wrap_second);
        assert_ne!(wrap_first.native(), wrap_second.native());

        // SAFETY: `ptr_first` points to live aligned local `first`, and no Rust
        // reference to `first` is active while accessing through `wrap_first`.
        unsafe {
            assert_eq!(*wrap_first.native(), 0xDEAD_BEEF_CAFE_BABE);
            *wrap_first.native() = 0xAAAA_BBBB_CCCC_DDDD;
        }

        let handle_second: Handle = ptr_second.cast::<c_void>();
        let wrap_handle = HandleObj::new(handle_second);
        assert_eq!(wrap_handle.native(), handle_second);

        // SAFETY: `wrap_handle` preserves the provenance of live aligned local
        // `second`, and no Rust reference to `second` is active during access.
        unsafe {
            let typed = wrap_handle.native().cast::<u64>();
            assert_eq!(*typed, 0x0123_4567_89AB_CDEF);
            *typed = 0x1111_2222_3333_4444;
        }

        assert_eq!(first, 0xAAAA_BBBB_CCCC_DDDD);
        assert_eq!(second, 0x1111_2222_3333_4444);
    }

    #[test]
    fn shallow_copies_and_clone_preserve_source() {
        let mut target: u64 = 0x55AA_33CC;
        let ptr_target: *mut u64 = &raw mut target;

        let original = ObjWrap::new(ptr_target);
        let mut copied = original;
        let cloned = Clone::clone(&original);
        let mut assigned = ObjWrap::<u64>::null();
        assert!(assigned.native().is_null());
        assigned = original;

        assert_eq!(original.native(), ptr_target);
        assert_eq!(copied.native(), ptr_target);
        assert_eq!(cloned.native(), ptr_target);
        assert_eq!(assigned.native(), ptr_target);

        let moved = copied.take();
        assert!(copied.native().is_null());
        assert_eq!(moved.native(), ptr_target);
        assert_eq!(original.native(), ptr_target);
        assert_eq!(cloned.native(), ptr_target);
        assert_eq!(assigned.native(), ptr_target);

        let raw_handle: Handle = ptr_target.cast::<c_void>();
        let handle_orig = HandleObj::new(raw_handle);
        let handle_copy = handle_orig;
        let handle_clone = Clone::clone(&handle_orig);
        assert_eq!(handle_orig.native(), raw_handle);
        assert_eq!(handle_copy.native(), raw_handle);
        assert_eq!(handle_clone.native(), raw_handle);
    }

    #[test]
    fn non_copy_opaque_pointee_compile_and_copy_witnesses() {
        assert_wrapper_traits::<ObjWrap<NonCopyOpaque>>();
        assert_wrapper_traits::<HandleObj>();

        let default_opaque = ObjWrap::<NonCopyOpaque>::default();
        assert!(default_opaque.native().is_null());

        let mut opaque = NonCopyOpaque { tag: 0x5A5A_1234 };
        let ptr_opaque: *mut NonCopyOpaque = &raw mut opaque;

        let original = ObjWrap::new(ptr_opaque);
        let from_opaque = ObjWrap::from(ptr_opaque);
        let copied = original;
        let cloned = Clone::clone(&original);
        assert_eq!(original, from_opaque);
        assert_eq!(original, copied);
        assert_eq!(original, cloned);
        assert_eq!(copied.native(), ptr_opaque);

        let mut writer = CountingWriter(0);
        assert!(fmt::write(&mut writer, format_args!("{copied:?}")).is_ok());
        assert!(writer.0 > 0);

        // SAFETY: `copied` preserves the provenance of live aligned local
        // `opaque`, and no Rust reference to `opaque` is active during the read.
        unsafe {
            assert_eq!((*copied.native()).tag, 0x5A5A_1234);
        }
    }

    #[test]
    fn explicit_transfer_clears_source_and_handles_overwrite_and_empty_edges() {
        let mut first: u64 = 10;
        let mut second: u64 = 20;
        let ptr_first: *mut u64 = &raw mut first;
        let ptr_second: *mut u64 = &raw mut second;

        // Move-constructor counterpart: `take` transfers pointer and nulls source.
        let mut src = ObjWrap::new(ptr_first);
        let mut dst = src.take();
        assert!(src.native().is_null());
        assert_eq!(src, ObjWrap::null());
        assert_eq!(dst.native(), ptr_first);

        // SAFETY: `dst` still carries provenance for live local `first`.
        unsafe {
            assert_eq!(*dst.native(), 10);
        }

        // Move-assignment counterpart into a null destination transfers pointer
        // and clears source to null.
        let mut null_dst = ObjWrap::<u64>::null();
        let mut fresh_src = ObjWrap::new(ptr_first);
        null_dst.take_from(&mut fresh_src);
        assert!(fresh_src.native().is_null());
        assert_eq!(null_dst.native(), ptr_first);

        // Move-assignment counterpart into a non-null destination overwrites `dst`
        // and clears `other` to null without modifying either pointee.
        let mut other = ObjWrap::new(ptr_second);
        dst.take_from(&mut other);
        assert!(other.native().is_null());
        assert_eq!(dst.native(), ptr_second);

        // SAFETY: `dst` now carries provenance for live local `second`.
        unsafe {
            assert_eq!(*dst.native(), 20);
        }

        // Transferring from a null source into a non-null destination clears `dst`.
        let mut empty = ObjWrap::<u64>::null();
        dst.take_from(&mut empty);
        assert!(dst.native().is_null());
        assert!(empty.native().is_null());

        // Repeated transfers from an already-null wrapper stay null.
        let taken_empty_1 = empty.take();
        let taken_empty_2 = empty.take();
        assert!(taken_empty_1.native().is_null());
        assert!(taken_empty_2.native().is_null());
        dst.take_from(&mut empty);
        assert!(dst.native().is_null());
        assert!(empty.native().is_null());

        // Safe Rust self-transfer counterpart (`take_from(&mut a, &mut a)` is
        // statically prevented by Rust's non-aliasing `&mut` borrow rules).
        let mut self_transfer = ObjWrap::new(ptr_first);
        self_transfer = self_transfer.take();
        assert_eq!(self_transfer.native(), ptr_first);

        // HandleObj explicit transfer parity.
        let raw_h1: Handle = ptr_first.cast::<c_void>();
        let raw_h2: Handle = ptr_second.cast::<c_void>();
        let mut h_src = HandleObj::new(raw_h1);
        let mut h_dst = h_src.take();
        assert!(h_src.native().is_null());
        assert_eq!(h_dst.native(), raw_h1);

        let mut h_other = HandleObj::new(raw_h2);
        h_dst.take_from(&mut h_other);
        assert!(h_other.native().is_null());
        assert_eq!(h_dst.native(), raw_h2);

        assert_eq!(first, 10);
        assert_eq!(second, 20);
    }

    #[test]
    fn non_owning_drop_does_not_drop_pointee() {
        assert!(needs_drop::<DropSentinel<'_>>());
        assert!(!needs_drop::<ObjWrap<DropSentinel<'_>>>());
        assert!(!needs_drop::<HandleObj>());

        let drops = Cell::new(0usize);
        let mut sentinel = DropSentinel { drops: &drops };
        let ptr_sentinel: *mut DropSentinel<'_> = &raw mut sentinel;

        {
            let mut w1 = ObjWrap::new(ptr_sentinel);
            let w2 = w1;
            let mut w3 = w1.take();
            let mut empty = ObjWrap::<DropSentinel<'_>>::null();
            assert!(w1.native().is_null());
            assert_eq!(w2.native(), ptr_sentinel);
            assert_eq!(w3.native(), ptr_sentinel);
            w3.take_from(&mut empty);
            assert!(w3.native().is_null());
        }

        assert_eq!(drops.get(), 0);
        drop(sentinel);
        assert_eq!(drops.get(), 1);
    }

    #[test]
    fn const_api_witnesses() {
        const NULL_HANDLE: HandleObj = HandleObj::null();
        const FROM_NULL_PTR: HandleObj = HandleObj::new(ptr::null_mut());
        const NON_NULL_U8: ObjWrap<u8> = ObjWrap::new(ptr::without_provenance_mut(0x1000));
        const NULL_IS_NULL: bool = NULL_HANDLE.native().is_null();
        const FROM_NULL_IS_NULL: bool = FROM_NULL_PTR.native().is_null();
        const NON_NULL_IS_NULL: bool = NON_NULL_U8.native().is_null();

        const fn const_transfer() -> (ObjWrap<u8>, ObjWrap<u8>, ObjWrap<u8>, ObjWrap<u8>) {
            let mut src = ObjWrap::new(ptr::without_provenance_mut::<u8>(0x2000));
            let taken = src.take();

            let mut src2 = ObjWrap::new(ptr::without_provenance_mut::<u8>(0x3000));
            let mut dst = ObjWrap::new(ptr::without_provenance_mut::<u8>(0x4000));
            dst.take_from(&mut src2);
            (src, taken, src2, dst)
        }

        const TRANSFER: (ObjWrap<u8>, ObjWrap<u8>, ObjWrap<u8>, ObjWrap<u8>) = const_transfer();
        const TRANSFER_NULL_FLAGS: (bool, bool, bool, bool) = (
            TRANSFER.0.native().is_null(),
            TRANSFER.1.native().is_null(),
            TRANSFER.2.native().is_null(),
            TRANSFER.3.native().is_null(),
        );

        assert!(NULL_IS_NULL);
        assert!(FROM_NULL_IS_NULL);
        assert!(!NON_NULL_IS_NULL);
        assert_eq!(NULL_HANDLE, FROM_NULL_PTR);
        assert_eq!(NON_NULL_U8.native(), ptr::without_provenance_mut(0x1000));
        assert_eq!(TRANSFER_NULL_FLAGS, (true, false, true, false));
        assert!(TRANSFER.0.native().is_null());
        assert_eq!(TRANSFER.1.native(), ptr::without_provenance_mut(0x2000));
        assert!(TRANSFER.2.native().is_null());
        assert_eq!(TRANSFER.3.native(), ptr::without_provenance_mut(0x3000));
    }
}

#[cfg(test)]
mod table_tests {
    use super::*;
    use crate::efi::test_sync::EfiTestGuard;

    #[test]
    fn init_tables_and_mark_boot_services_exited_lifecycle() {
        let _guard = EfiTestGuard::acquire();

        assert!(image_handle().is_null());
        assert!(system_table().is_null());
        assert!(boot_services().is_null());
        assert!(con_out().is_null());

        let mut bs = raw::BootServices::stub();
        let mut co = raw::SimpleTextOutputProtocol::stub();
        let bs_ptr: *mut raw::BootServices = &raw mut bs;
        let co_ptr: *mut raw::SimpleTextOutputProtocol = &raw mut co;

        let mut st = raw::SystemTable::zeroed();
        st.boot_services = bs_ptr;
        st.con_out = co_ptr;
        let st_ptr: *mut raw::SystemTable = &raw mut st;
        let img_h: Handle = ptr::without_provenance_mut(0x5555);

        // SAFETY: Serialized by `_guard`; `st_ptr`, `bs_ptr`, and `co_ptr` live
        // through the end of this function, and `_guard` resets globals on drop.
        unsafe {
            init_tables(img_h, st_ptr);
        }

        assert_eq!(image_handle(), img_h);
        assert_eq!(system_table(), st_ptr);
        assert_eq!(boot_services(), bs_ptr);
        assert_eq!(con_out(), co_ptr);

        mark_boot_services_exited();
        assert_eq!(image_handle(), img_h);
        assert_eq!(system_table(), st_ptr);
        assert!(boot_services().is_null());
        assert!(con_out().is_null());

        // Passing a null SystemTable clears boot_services and con_out cleanly.
        // SAFETY: Null `system_table` is explicitly permitted without dereference.
        unsafe {
            init_tables(ptr::without_provenance_mut(0x7777), ptr::null_mut());
        }
        assert_eq!(image_handle(), ptr::without_provenance_mut(0x7777));
        assert!(system_table().is_null());
        assert!(boot_services().is_null());
        assert!(con_out().is_null());
    }

    #[test]
    fn record_info_writes_40_byte_payload_with_expected_name_guid_and_attrs() {
        let _guard = EfiTestGuard::acquire();

        static CAPTURED_NAME: SyncCell<[u16; 10]> = SyncCell::new([0u16; 10]);
        static CAPTURED_GUID: SyncCell<raw::Guid> = SyncCell::new(raw::Guid::new(0, 0, 0, [0; 8]));
        static CAPTURED_ATTRS: SyncCell<u32> = SyncCell::new(0);
        static CAPTURED_LEN: SyncCell<usize> = SyncCell::new(0);
        static CAPTURED_DATA: SyncCell<[u8; JONAS_INFO_LEN]> = SyncCell::new([0u8; JONAS_INFO_LEN]);

        unsafe extern "efiapi" fn mock_set_variable(
            variable_name: *mut u16,
            vendor_guid: *mut raw::Guid,
            attributes: u32,
            data_size: usize,
            data: *mut c_void,
        ) -> status::EfiStatus {
            // SAFETY: Serialized by `_guard`; `record_info` passes valid pointers.
            unsafe {
                ptr::copy_nonoverlapping(variable_name, (*CAPTURED_NAME.get()).as_mut_ptr(), 10);
                ptr::write(CAPTURED_GUID.get(), ptr::read(vendor_guid));
                ptr::write(CAPTURED_ATTRS.get(), attributes);
                ptr::write(CAPTURED_LEN.get(), data_size);
                if data_size == JONAS_INFO_LEN {
                    ptr::copy_nonoverlapping(
                        data.cast::<u8>(),
                        (*CAPTURED_DATA.get()).as_mut_ptr(),
                        JONAS_INFO_LEN,
                    );
                }
            }
            status::EfiStatus::SUCCESS
        }

        let mut rt = raw::RuntimeServices {
            hdr: raw::TableHeader::default(),
            get_time: ptr::null(),
            set_time: ptr::null(),
            get_wakeup_time: ptr::null(),
            set_wakeup_time: ptr::null(),
            set_virtual_address_map: ptr::null(),
            convert_pointer: ptr::null(),
            get_variable: ptr::null(),
            get_next_variable_name: ptr::null(),
            set_variable: Some(mock_set_variable),
        };
        let mut st = raw::SystemTable::zeroed();
        st.runtime_services = &raw mut rt;

        // SAFETY: Serialized by `_guard`; `st` and `rt` live across `record_info`.
        unsafe {
            init_tables(ptr::null_mut(), &raw mut st);
        }

        let info = JonasInfo::new(
            3,
            0xFFFF_F800_1234_5678,
            0xFFFF_F800_1200_0000,
            0x0000_0000_0045_0000,
            0x0000_0000_0001_2340,
        );
        record_info(info);

        // SAFETY: Serialized by `_guard`.
        unsafe {
            assert_eq!(ptr::read(CAPTURED_NAME.get()), JONAS_INFO_VAR_NAME);
            assert_eq!(ptr::read(CAPTURED_GUID.get()), JONAS_STAGE_VENDOR_GUID);
            assert_eq!(ptr::read(CAPTURED_ATTRS.get()), JONAS_STAGE_VAR_ATTRS);
            assert_eq!(ptr::read(CAPTURED_LEN.get()), 40);
            let bytes = ptr::read(CAPTURED_DATA.get());
            assert_eq!(bytes[0], 3);
            assert_eq!(&bytes[1..8], &[0u8; 7]);
            assert_eq!(
                u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
                0xFFFF_F800_1234_5678
            );
            assert_eq!(
                u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
                0xFFFF_F800_1200_0000
            );
            assert_eq!(
                u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
                0x0000_0000_0045_0000
            );
            assert_eq!(
                u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
                0x0000_0000_0001_2340
            );
        }
    }

    #[test]
    fn queue_stage_defers_firmware_writes_until_flush_and_clears_buffer() {
        let _guard = EfiTestGuard::acquire();

        static CALL_COUNT: SyncCell<usize> = SyncCell::new(0);
        static CAPTURED_STAGES: SyncCell<[u8; 8]> = SyncCell::new([0u8; 8]);
        static CAPTURED_NAME: SyncCell<[u16; 11]> = SyncCell::new([0u16; 11]);
        static CAPTURED_GUID: SyncCell<raw::Guid> = SyncCell::new(raw::Guid::new(0, 0, 0, [0; 8]));
        static CAPTURED_ATTRS: SyncCell<u32> = SyncCell::new(0);
        static CAPTURED_LEN: SyncCell<usize> = SyncCell::new(0);

        // SAFETY: Serialized by `_guard`.
        unsafe {
            ptr::write(CALL_COUNT.get(), 0);
            ptr::write(CAPTURED_STAGES.get(), [0u8; 8]);
        }

        unsafe extern "efiapi" fn mock_set_variable(
            variable_name: *mut u16,
            vendor_guid: *mut raw::Guid,
            attributes: u32,
            data_size: usize,
            data: *mut c_void,
        ) -> status::EfiStatus {
            // SAFETY: Serialized by `_guard`; `record_stage` passes valid pointers.
            unsafe {
                let idx = ptr::read(CALL_COUNT.get());
                ptr::copy_nonoverlapping(variable_name, (*CAPTURED_NAME.get()).as_mut_ptr(), 11);
                ptr::write(CAPTURED_GUID.get(), ptr::read(vendor_guid));
                ptr::write(CAPTURED_ATTRS.get(), attributes);
                ptr::write(CAPTURED_LEN.get(), data_size);
                if data_size == 1 && idx < 8 {
                    let byte = ptr::read(data.cast::<u8>());
                    (*CAPTURED_STAGES.get())[idx] = byte;
                }
                ptr::write(CALL_COUNT.get(), idx + 1);
            }
            status::EfiStatus::SUCCESS
        }

        let mut rt = raw::RuntimeServices {
            hdr: raw::TableHeader::default(),
            get_time: ptr::null(),
            set_time: ptr::null(),
            get_wakeup_time: ptr::null(),
            set_wakeup_time: ptr::null(),
            set_virtual_address_map: ptr::null(),
            convert_pointer: ptr::null(),
            get_variable: ptr::null(),
            get_next_variable_name: ptr::null(),
            set_variable: Some(mock_set_variable),
        };
        let mut st = raw::SystemTable::zeroed();
        st.runtime_services = &raw mut rt;

        // SAFETY: Serialized by `_guard`; `st` and `rt` live across the test.
        unsafe {
            init_tables(ptr::null_mut(), &raw mut st);
        }

        // Queueing performs zero firmware calls even when gRT->SetVariable is set.
        queue_stage(0x41);
        queue_stage(0x42);
        // SAFETY: Serialized by `_guard`.
        assert_eq!(unsafe { ptr::read(CALL_COUNT.get()) }, 0);

        // Flush emits queued stages in FIFO order via `record_stage` and clears the buffer.
        flush_queued_stages();
        // SAFETY: Serialized by `_guard`.
        unsafe {
            assert_eq!(ptr::read(CALL_COUNT.get()), 2);
            assert_eq!(&ptr::read(CAPTURED_STAGES.get())[..2], &[0x41, 0x42]);
            assert_eq!(ptr::read(CAPTURED_NAME.get()), JONAS_STAGE_VAR_NAME);
            assert_eq!(ptr::read(CAPTURED_GUID.get()), JONAS_STAGE_VENDOR_GUID);
            assert_eq!(ptr::read(CAPTURED_ATTRS.get()), JONAS_STAGE_VAR_ATTRS);
            assert_eq!(ptr::read(CAPTURED_LEN.get()), 1);
        }

        // Second flush is a no-op because the buffer was cleared.
        flush_queued_stages();
        // SAFETY: Serialized by `_guard`.
        assert_eq!(unsafe { ptr::read(CALL_COUNT.get()) }, 2);

        // Capacity bound: only the first 4 bytes are retained; overflow is ignored.
        queue_stage(0x51);
        queue_stage(0x52);
        queue_stage(0x53);
        queue_stage(0x54);
        queue_stage(0x55);
        flush_queued_stages();
        // SAFETY: Serialized by `_guard`.
        unsafe {
            assert_eq!(ptr::read(CALL_COUNT.get()), 6);
            assert_eq!(
                &ptr::read(CAPTURED_STAGES.get())[..6],
                &[0x41, 0x42, 0x51, 0x52, 0x53, 0x54]
            );
        }
    }
}
