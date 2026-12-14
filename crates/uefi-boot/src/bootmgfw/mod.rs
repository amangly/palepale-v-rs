//! UEFI Windows Boot Manager (`bootmgfw.efi`) restore, launch, and image-loader
//! detour orchestration for `uefi-boot`.
//!
//! Reference sources (read-only):
//! - `reference-hyper-reV/uefi-boot/src/bootmgfw/bootmgfw.hpp`
//! - `reference-hyper-reV/uefi-boot/src/bootmgfw/bootmgfw.cpp`
//! - `docs/PORTING.md` §3.6, §5 #1, #42, #74
//! - `docs/LIFETIMES.tsv` rows 54, 56, 58, 59, 60, 61

#[cfg(not(target_arch = "x86_64"))]
compile_error!("uefi-boot::bootmgfw is x86_64-only");

use alloc::vec::Vec;
use core::mem::{self, offset_of, size_of};
use core::ptr;
use core::slice;

use pe::ImageRef;

use crate::efi::SyncCell;
use crate::efi::boot::{build_boot_file_device_path, open_boot_file};
use crate::efi::file::{File, FileAttr, FileInfoBuf, FileMode};
use crate::efi::file_info::{EFI_TIME_SIZE, FileInfoHeader, MIN_RECORD_SIZE};
use crate::efi::image::Image;
use crate::efi::status::EfiStatus;
use crate::hook::load_pe_img::{BlFileInfo, LoadPeImgFn};
use crate::hook::{Hook, STUB_SIZE};
use crate::sig;

/// UTF-16LE NUL-terminated path to the Windows Boot Manager on the EFI System
/// Partition (`BOOTMGFW_PATH` in `bootmgfw.cpp:17`).
pub const BOOTMGFW_PATH: &[u16] = &[
    b'\\' as u16,
    b'e' as u16,
    b'f' as u16,
    b'i' as u16,
    b'\\' as u16,
    b'm' as u16,
    b'i' as u16,
    b'c' as u16,
    b'r' as u16,
    b'o' as u16,
    b's' as u16,
    b'o' as u16,
    b'f' as u16,
    b't' as u16,
    b'\\' as u16,
    b'b' as u16,
    b'o' as u16,
    b'o' as u16,
    b't' as u16,
    b'\\' as u16,
    b'b' as u16,
    b'o' as u16,
    b'o' as u16,
    b't' as u16,
    b'm' as u16,
    b'g' as u16,
    b'f' as u16,
    b'w' as u16,
    b'.' as u16,
    b'e' as u16,
    b'f' as u16,
    b'i' as u16,
    0,
];

/// UTF-16LE NUL-terminated path to the backed-up original Windows Boot Manager
/// (`ORIG_BOOTMGFW_PATH` in `bootmgfw.cpp:18`).
pub const ORIG_BOOTMGFW_PATH: &[u16] = &[
    b'\\' as u16,
    b'e' as u16,
    b'f' as u16,
    b'i' as u16,
    b'\\' as u16,
    b'm' as u16,
    b'i' as u16,
    b'c' as u16,
    b'r' as u16,
    b'o' as u16,
    b's' as u16,
    b'o' as u16,
    b'f' as u16,
    b't' as u16,
    b'\\' as u16,
    b'b' as u16,
    b'o' as u16,
    b'o' as u16,
    b't' as u16,
    b'\\' as u16,
    b'b' as u16,
    b'o' as u16,
    b'o' as u16,
    b't' as u16,
    b'm' as u16,
    b'g' as u16,
    b'f' as u16,
    b'w' as u16,
    b'.' as u16,
    b'o' as u16,
    b'r' as u16,
    b'i' as u16,
    b'g' as u16,
    b'i' as u16,
    b'n' as u16,
    b'a' as u16,
    b'l' as u16,
    b'.' as u16,
    b'e' as u16,
    b'f' as u16,
    b'i' as u16,
    0,
];

/// Case-sensitive UTF-16 substring matched against loaded boot-library file
/// names (`L"winload.efi"` in `bootmgfw.cpp:72`).
const WINLOAD_NAME_UTF16: &[u16] = &[
    b'w' as u16,
    b'i' as u16,
    b'n' as u16,
    b'l' as u16,
    b'o' as u16,
    b'a' as u16,
    b'd' as u16,
    b'.' as u16,
    b'e' as u16,
    b'f' as u16,
    b'i' as u16,
];

const LOG_WINLOAD_HOOKS_OK: &str = "successfully placed winload hooks (Anjay Mabar)";
const LOG_WINLOAD_HOOKS_FAILED: &str = "failed to place winload hooks";

const CREATE_TIME_OFF: usize = offset_of!(FileInfoHeader, create_time);
const CREATE_TIME_END: usize = CREATE_TIME_OFF + EFI_TIME_SIZE;
const MOD_TIME_OFF: usize = offset_of!(FileInfoHeader, modification_time);
const MOD_TIME_END: usize = MOD_TIME_OFF + EFI_TIME_SIZE;

/// Active inline hook on `bootmgfw.efi`'s `ImgpLoadPeImage` routine
/// (`load_pe_image_hk` in `bootmgfw.cpp:22`, `docs/LIFETIMES.tsv` row 61).
static LOAD_PE_IMAGE_HK: SyncCell<Option<Hook>> = SyncCell::new(None);

/// Performs exact case-sensitive raw UTF-16 code-unit substring matching
/// (matching `cstd::wstring_view::contains`).
#[must_use]
#[inline]
pub fn contains_utf16(haystack: &[u16], needle: &[u16]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// Validates both `EFI_FILE_INFO` buffers via [`FileInfoBuf::parsed`] and
/// copies `create_time` and `modification_time` verbatim from `orig_info` into
/// `boot_info` without disturbing any other fields (`bootmgfw.cpp:35-36`,
/// `docs/PORTING.md` §5 #74).
///
/// Returns `Err(EfiStatus::ABORTED)` without mutating `boot_info` if either
/// buffer fails `FileInfoBuf::parsed()` validation.
pub fn copy_file_timestamps(
    boot_info: &mut FileInfoBuf,
    orig_info: &FileInfoBuf,
) -> Result<(), EfiStatus> {
    if boot_info.parsed().is_none() || orig_info.parsed().is_none() {
        return Err(EfiStatus::ABORTED);
    }

    let orig_bytes = orig_info.as_bytes();
    let boot_bytes = boot_info.as_mut_bytes();

    boot_bytes[CREATE_TIME_OFF..CREATE_TIME_END]
        .copy_from_slice(&orig_bytes[CREATE_TIME_OFF..CREATE_TIME_END]);
    boot_bytes[MOD_TIME_OFF..MOD_TIME_END]
        .copy_from_slice(&orig_bytes[MOD_TIME_OFF..MOD_TIME_END]);

    Ok(())
}

/// Parses a mapped `bootmgfw.efi` byte slice via [`pe::ImageRef`], scans code
/// sections for [`sig::LOAD_PE_IMG`], and verifies that the resolved target
/// offset accommodates a full [`STUB_SIZE`]-byte inline hook inside the image.
#[must_use]
pub fn find_load_pe_img_offset(image_bytes: &[u8]) -> Option<usize> {
    let img = ImageRef::from_bytes(image_bytes)?;
    let target_off = sig::LOAD_PE_IMG.find(&img)?;
    let target_end = target_off.checked_add(STUB_SIZE)?;
    if target_end > image_bytes.len() {
        return None;
    }
    Some(target_off)
}

/// Injectable core for `restore_file_attr` (`bootmgfw.cpp:24-39`).
///
/// Queries metadata for both files, validates both buffers, copies
/// `create_time` and `modification_time` from `orig_file` into `boot_file`'s
/// `EFI_FILE_INFO` record, and applies the updated metadata via `set_boot_info`.
pub fn restore_file_attr_with<B, O, FGetBoot, FGetOrig, FSetBoot>(
    boot_file: &mut B,
    orig_file: &O,
    get_boot_info: FGetBoot,
    get_orig_info: FGetOrig,
    set_boot_info: FSetBoot,
) -> EfiStatus
where
    FGetBoot: FnOnce(&B) -> Result<FileInfoBuf, EfiStatus>,
    FGetOrig: FnOnce(&O) -> Result<FileInfoBuf, EfiStatus>,
    FSetBoot: FnOnce(&mut B, &FileInfoBuf) -> EfiStatus,
{
    let mut boot_info = match get_boot_info(boot_file) {
        Ok(info) => info,
        Err(stat) => return stat,
    };
    let orig_info = match get_orig_info(orig_file) {
        Ok(info) => info,
        Err(stat) => return stat,
    };

    if let Err(stat) = copy_file_timestamps(&mut boot_info, &orig_info) {
        return stat;
    }

    set_boot_info(boot_file, &boot_info)
}

fn restore_file_attr(boot_file: &mut File, orig_file: &File) -> EfiStatus {
    restore_file_attr_with(
        boot_file,
        orig_file,
        File::get_info,
        File::get_info,
        File::set_info,
    )
}

/// Injectable core for `restore_file` (`bootmgfw.cpp:41-59`).
///
/// Reads the full backup image from `orig_file`, writes all bytes to
/// `boot_file` (rejecting short writes with [`EfiStatus::ABORTED`] before
/// deleting the backup), restores timestamps via `restore_attr`, and deletes
/// `orig_file`.
pub fn restore_file_with<B, O, FReadOrig, FWriteBoot, FRestoreAttr, FDeleteOrig>(
    boot_file: &mut B,
    orig_file: &mut O,
    read_orig: FReadOrig,
    write_boot: FWriteBoot,
    restore_attr: FRestoreAttr,
    delete_orig: FDeleteOrig,
) -> EfiStatus
where
    FReadOrig: FnOnce(&O) -> Result<Vec<u8>, EfiStatus>,
    FWriteBoot: FnOnce(&B, &[u8]) -> Result<usize, EfiStatus>,
    FRestoreAttr: FnOnce(&mut B, &O) -> EfiStatus,
    FDeleteOrig: FnOnce(&mut O) -> EfiStatus,
{
    let orig_buf = match read_orig(orig_file) {
        Ok(buf) => buf,
        Err(stat) => return stat,
    };

    match write_boot(boot_file, &orig_buf) {
        Ok(written) if written == orig_buf.len() => {}
        Ok(_) => return EfiStatus::ABORTED,
        Err(stat) => return stat,
    }

    let stat = restore_attr(boot_file, orig_file);
    if !stat.is_ok() {
        return stat;
    }

    delete_orig(orig_file)
}

fn restore_file(boot_file: &mut File, orig_file: &mut File) -> EfiStatus {
    restore_file_with(
        boot_file,
        orig_file,
        File::read_all,
        File::write,
        restore_file_attr,
        File::delete,
    )
}

/// Injectable core for `load_pe_image_detour` (`bootmgfw.cpp:61-85`).
///
/// Disables the inline hook, forwards all 15 arguments to `call_orig`, checks
/// whether `file_info->name()` contains UTF-16 `"winload.efi"` (case-sensitive,
/// null-safe), and either invokes `place_winload(*img)` + `log_msg(...)` or
/// re-enables the hook before returning `call_orig`'s status verbatim.
///
/// # Safety
/// - If `file_info` is non-null, it must point to a valid, aligned
///   [`BlFileInfo`] whose `raw_file_name` satisfies [`BlFileInfo::name`]'s
///   safety contract for the duration of the post-call filename inspection.
/// - If `file_info` matches `"winload.efi"` and `img` is non-null, `img` must
///   point to a valid, aligned, initialized `*mut u8` output slot populated by
///   `call_orig`.
#[allow(clippy::too_many_arguments)]
pub unsafe fn load_pe_image_detour_with<FDisable, FCallOrig, FPlaceWinload, FLog, FEnable>(
    file_info: *mut BlFileInfo,
    a2: i32,
    img: *mut *mut u8,
    img_size: *mut u32,
    a5: *mut u64,
    a6: *mut u32,
    a7: *mut u32,
    a8: u64,
    a9: u64,
    a10: u64,
    a11: u64,
    a12: u64,
    a13: u64,
    a14: u64,
    a15: u64,
    disable_hook: FDisable,
    call_orig: FCallOrig,
    place_winload: FPlaceWinload,
    log_msg: FLog,
    enable_hook: FEnable,
) -> u64
where
    FDisable: FnOnce(),
    FCallOrig: FnOnce(
        *mut BlFileInfo,
        i32,
        *mut *mut u8,
        *mut u32,
        *mut u64,
        *mut u32,
        *mut u32,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
    ) -> u64,
    FPlaceWinload: FnOnce(*mut u8) -> EfiStatus,
    FLog: FnOnce(&str),
    FEnable: FnOnce(),
{
    disable_hook();

    let ret_val = call_orig(
        file_info, a2, img, img_size, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15,
    );

    let is_winload = if file_info.is_null() {
        false
    } else {
        // SAFETY: Caller guarantees non-null `file_info` points to a live,
        // aligned `BlFileInfo` whose `raw_file_name` (when non-null) is valid
        // NUL-terminated UTF-16 storage for the duration of this borrow.
        unsafe {
            (*file_info)
                .name()
                .is_some_and(|name| contains_utf16(name, WINLOAD_NAME_UTF16))
        }
    };

    if is_winload {
        let stat = if img.is_null() {
            EfiStatus::NOT_FOUND
        } else {
            // SAFETY: Caller guarantees non-null `img` points to a readable,
            // aligned `*mut u8` output slot populated by `call_orig`.
            let loaded_img = unsafe { ptr::read(img) };
            place_winload(loaded_img)
        };

        if stat.is_ok() {
            log_msg(LOG_WINLOAD_HOOKS_OK);
        } else {
            log_msg(LOG_WINLOAD_HOOKS_FAILED);
        }
    } else {
        enable_hook();
    }

    ret_val
}

#[allow(clippy::too_many_arguments)]
unsafe extern "efiapi" fn load_pe_image_detour(
    file_info: *mut BlFileInfo,
    a2: i32,
    img: *mut *mut u8,
    img_size: *mut u32,
    a5: *mut u64,
    a6: *mut u32,
    a7: *mut u32,
    a8: u64,
    a9: u64,
    a10: u64,
    a11: u64,
    a12: u64,
    a13: u64,
    a14: u64,
    a15: u64,
) -> u64 {
    crate::uefi_log!("ib-payload: winload detour entered");

    // SAFETY: Single-core BSP UEFI Boot Services execution; `LOAD_PE_IMAGE_HK`
    // was installed by `place_hooks` before `bootmgfw.efi` started.
    let Some(hk) = (unsafe { ptr::read(LOAD_PE_IMAGE_HK.get()) }) else {
        return 0;
    };
    let target_ptr = hk.target();
    if target_ptr.is_null() {
        return 0;
    }

    // SAFETY: `target_ptr` is `bootmgfw.efi`'s original `ImgpLoadPeImage`
    // entry point matching the 15-argument `LoadPeImgFn` ABI.
    let orig_fn: LoadPeImgFn = unsafe { mem::transmute::<*mut u8, LoadPeImgFn>(target_ptr) };

    let mut rearmed = false;
    #[cfg(feature = "debug-markers")]
    let stage_30_recorded = core::cell::Cell::new(false);

    // SAFETY: Windows Boot Manager upholds `LoadPeImgFn` pointer contracts for
    // `file_info` and `img`, and CPL 0 single-core BSP invariants hold for
    // `Hook::disable`, `Hook::enable`, and `crate::winload::place_hooks`.
    let ret_val = unsafe {
        load_pe_image_detour_with(
            file_info,
            a2,
            img,
            img_size,
            a5,
            a6,
            a7,
            a8,
            a9,
            a10,
            a11,
            a12,
            a13,
            a14,
            a15,
            || {
                // SAFETY: `hk` is the active installed hook on `ImgpLoadPeImage`.
                hk.disable()
            },
            |fi, p2, p_img, p_sz, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15| {
                let pre_match = if fi.is_null() {
                    false
                } else {
                    // SAFETY: Windows Boot Manager passes a live, aligned
                    // `BlFileInfo` whose `raw_file_name` (when non-null) is
                    // NUL-terminated UTF-16.
                    (*fi)
                        .name()
                        .is_some_and(|name| contains_utf16(name, WINLOAD_NAME_UTF16))
                };
                crate::uefi_log!("ib-payload: winload match = {pre_match}");
                #[cfg(feature = "debug-markers")]
                if pre_match {
                    stage_30_recorded.set(true);
                    crate::efi::record_stage(0x30);
                }
                // SAFETY: `hk.disable()` restored the original prologue at `orig_fn`.
                let status = orig_fn(
                    fi, p2, p_img, p_sz, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15,
                );
                crate::uefi_log!("ib-payload: orig load -> 0x{status:x}");
                status
            },
            |loaded_img| {
                #[cfg(feature = "debug-markers")]
                if !stage_30_recorded.get() {
                    crate::efi::record_stage(0x30);
                }
                // SAFETY: `loaded_img` is the PE base pointer returned by
                // `bootmgfw.efi`'s `ImgpLoadPeImage` for `winload.efi`.
                let status = crate::winload::place_hooks(loaded_img);
                crate::uefi_log!("ib-payload: winload hooks -> 0x{:x}", status.value());
                #[cfg(feature = "debug-markers")]
                if status.is_ok() {
                    crate::efi::record_stage(0x31);
                }
                status
            },
            |msg| crate::uefi_log!("{msg}"),
            || {
                rearmed = true;
                // SAFETY: `hk` remains valid to re-arm after a non-`winload.efi` call.
                hk.enable()
            },
        )
    };

    if !rearmed {
        // SAFETY: `winload.efi` has been processed once; write the saved
        // original bytes back to `bootmgfw.efi`'s `ImgpLoadPeImage` site and
        // clear `LOAD_PE_IMAGE_HK` so `bootmgfw.efi` returns to its unmodified
        // state.
        unsafe {
            hk.disable();
            ptr::write(LOAD_PE_IMAGE_HK.get(), None);
        }
        crate::uefi_log!("ib-payload: restored bootmgfw bytes");
    }

    ret_val
}

/// Injectable core for `place_hooks` (`bootmgfw.cpp:87-98`).
///
/// Validates `[img_base, img_base + img_size)`, scans the mapped PE32+ image
/// for [`sig::LOAD_PE_IMG`] inside a narrow read-only scope (dropping `&[u8]`
/// and [`pe::ImageRef`] strictly before writing), and invokes
/// `install_hook(target_ptr, detour)`.
///
/// # Safety
/// - If `img_base` is non-null and `0 < img_size <= isize::MAX as usize`,
///   `[img_base, img_base + img_size)` must belong to one live mapped object of
///   initialized readable bytes with no concurrent writes during scanning.
/// - `install_hook` receives `(target, detour)` where `target` inherits
///   `img_base`'s mutable provenance and `[target, target + STUB_SIZE)` lies
///   strictly within `[img_base, img_base + img_size)`.
pub unsafe fn place_hooks_with<FInstall>(
    img_base: *mut u8,
    img_size: usize,
    detour: *const u8,
    install_hook: FInstall,
) -> EfiStatus
where
    FInstall: FnOnce(*mut u8, *const u8),
{
    if img_base.is_null()
        || img_size == 0
        || img_size > isize::MAX as usize
        || img_base.addr().checked_add(img_size).is_none()
    {
        return EfiStatus::NOT_FOUND;
    }

    // End the shared `&[u8]` / `ImageRef` borrow strictly before `install_hook`
    // writes through `img_base` (`docs/PORTING.md` §5 #42, #74).
    let (target_off, sig_bytes, sig_len) = {
        // SAFETY: Caller guarantees `[img_base, img_base + img_size)` is a
        // single live allocation of initialized readable bytes with no
        // concurrent writes.
        let bytes = unsafe { slice::from_raw_parts(img_base.cast_const(), img_size) };
        let Some(off) = find_load_pe_img_offset(bytes) else {
            return EfiStatus::NOT_FOUND;
        };
        let avail = (bytes.len() - off).min(16);
        let mut preview = [0u8; 16];
        preview[..avail].copy_from_slice(&bytes[off..off + avail]);
        (off, preview, avail)
    };

    crate::uefi_log!("ib-payload: sig offset = 0x{target_off:x}");
    let mut hex_buf = [0u8; 48];
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut pos = 0usize;
    let mut idx = 0usize;
    while idx < sig_len {
        if idx > 0 {
            hex_buf[pos] = b' ';
            pos += 1;
        }
        let b = sig_bytes[idx];
        hex_buf[pos] = HEX[(b >> 4) as usize];
        hex_buf[pos + 1] = HEX[(b & 0x0f) as usize];
        pos += 2;
        idx += 1;
    }
    if let Ok(hex_str) = core::str::from_utf8(&hex_buf[..pos]) {
        crate::uefi_log!("ib-payload: sig bytes = {hex_str}");
    }

    // SAFETY: `find_load_pe_img_offset` verified
    // `target_off + STUB_SIZE <= img_size`, so `img_base.add(target_off)` stays
    // in bounds and retains `img_base`'s mutable provenance.
    let target = unsafe { img_base.add(target_off) };
    install_hook(target, detour);
    EfiStatus::SUCCESS
}

/// Scans a loaded `bootmgfw.efi` [`Image`] for [`sig::LOAD_PE_IMG`] and
/// installs `load_pe_image_detour` via [`Hook::create`] (`bootmgfw.cpp:87-98`).
///
/// # Safety
/// - Must execute pre-`ExitBootServices` on the single-core BSP at CPL 0 with
///   all [`Hook::create`] / `arch::write_protected` preconditions satisfied.
/// - `bootmgfw` must refer to a newly loaded, quiescent `bootmgfw.efi` image.
unsafe fn place_hooks(bootmgfw: &Image) -> EfiStatus {
    let Ok(base) = bootmgfw.base_addr() else {
        return EfiStatus::NOT_FOUND;
    };
    let Ok(size_u64) = bootmgfw.size() else {
        return EfiStatus::NOT_FOUND;
    };
    let Ok(size) = usize::try_from(size_u64) else {
        return EfiStatus::NOT_FOUND;
    };

    let detour_fn: LoadPeImgFn = load_pe_image_detour;
    let detour_ptr = (detour_fn as *const ()).cast::<u8>();

    // SAFETY: `bootmgfw` is a newly loaded UEFI image whose `LoadedImageProtocol`
    // reports its mapped `[base, base + size)`. Caller guarantees single-core
    // BSP CPL 0 quiescence for `Hook::create` and writing `LOAD_PE_IMAGE_HK`.
    unsafe {
        place_hooks_with(base, size, detour_ptr, |target, detour| {
            // SAFETY: `place_hooks_with` dropped all `&[u8]` borrows before
            // invoking this closure and verified `[target, target + STUB_SIZE)`
            // lies inside the loaded image.
            let hk = Hook::create(target, detour);
            ptr::write(LOAD_PE_IMAGE_HK.get(), Some(hk));
        })
    }
}

/// `EFI_INTERFACE_TYPE::EFI_NATIVE_INTERFACE` (`UefiSpec.h`).
#[cfg(any(feature = "ib-payload", feature = "bs-startimage-hook", test))]
const EFI_NATIVE_INTERFACE: u32 = 0;

/// Private UEFI protocol GUID for the explicit `ib-payload` <-> `ib-loader`
/// `bootmgfw.efi` hook hand-off (`4a8b3e12-7c94-4d5f-9a21-6e0f8b4c3d72`).
///
/// Integration contract: must remain byte-for-byte identical to
/// `IB_BOOTMGFW_HOOK_GUID` in `secure-chain/crates/ib-loader/src/bootmgfw.rs`.
#[cfg(any(feature = "ib-payload", feature = "bs-startimage-hook", test))]
pub const IB_BOOTMGFW_HOOK_GUID: crate::efi::raw::Guid = crate::efi::raw::Guid::new(
    0x4a8b_3e12,
    0x7c94,
    0x4d5f,
    [0x9a, 0x21, 0x6e, 0x0f, 0x8b, 0x4c, 0x3d, 0x72],
);

/// Function pointer type stored in [`IbBootmgfwHookProtocol::hook_bootmgfw`].
#[cfg(any(feature = "ib-payload", feature = "bs-startimage-hook", test))]
pub type IbHookBootmgfwFn =
    unsafe extern "efiapi" fn(image_handle: crate::efi::Handle) -> EfiStatus;

/// Private one-function UEFI protocol published by `uefi-boot` (under
/// `ib-payload`) on the outer loader's image handle so `ib-loader` can invoke
/// [`place_hooks`] directly on the freshly loaded `bootmgfw.efi` image handle
/// between `LoadImage` and `StartImage`.
///
/// Integration contract: ABI layout and [`IB_BOOTMGFW_HOOK_GUID`] must remain
/// identical to `IbBootmgfwHookProtocol` in
/// `secure-chain/crates/ib-loader/src/bootmgfw.rs`.
#[cfg(any(feature = "ib-payload", feature = "bs-startimage-hook", test))]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IbBootmgfwHookProtocol {
    /// Places `uefi-boot`'s `ImgpLoadPeImage` inline hook on the loaded
    /// `bootmgfw.efi` image identified by `image_handle`.
    pub hook_bootmgfw: IbHookBootmgfwFn,
}

/// Static protocol table installed on `crate::efi::image_handle()` by
/// [`arm_ib_chainload_hook`]. Outlives the payload entry point under
/// `ib-loader`'s `resident-payload` mode.
#[cfg(any(feature = "ib-payload", feature = "bs-startimage-hook", test))]
static IB_BOOTMGFW_HOOK_PROTO: SyncCell<IbBootmgfwHookProtocol> =
    SyncCell::new(IbBootmgfwHookProtocol {
        hook_bootmgfw: ib_hook_bootmgfw,
    });

/// Injectable core for [`ib_hook_bootmgfw`].
///
/// Logs invocation, wraps `image_handle` in [`Image::from_handle`], invokes
/// `place_hooks_fn(&img)`, logs the returned status in uppercase hex, and
/// returns that status verbatim.
#[cfg(any(feature = "ib-payload", feature = "bs-startimage-hook", test))]
fn ib_hook_bootmgfw_with<FPlace>(
    image_handle: crate::efi::Handle,
    place_hooks_fn: FPlace,
) -> EfiStatus
where
    FPlace: FnOnce(&Image) -> EfiStatus,
{
    crate::uefi_log!("ib-payload: bootmgfw hook invoked");
    let img = Image::from_handle(image_handle);
    let status = place_hooks_fn(&img);
    crate::uefi_log!(
        "ib-payload: bootmgfw place_hooks -> 0x{:X}",
        status.value()
    );
    status
}

/// Protocol callback exposed via [`IB_BOOTMGFW_HOOK_PROTO`] and invoked by
/// `ib-loader` between `LoadImage(bootmgfw)` and `StartImage(bootmgfw)`.
///
/// # Safety
/// - Must be invoked pre-`ExitBootServices` on the single-core BSP at CPL 0
///   with `image_handle` identifying a freshly loaded, quiescent `bootmgfw.efi`
///   image and all [`place_hooks`] / [`Hook::create`] preconditions satisfied.
#[cfg(any(feature = "ib-payload", feature = "bs-startimage-hook", test))]
unsafe extern "efiapi" fn ib_hook_bootmgfw(image_handle: crate::efi::Handle) -> EfiStatus {
    ib_hook_bootmgfw_with(image_handle, |img| {
        // SAFETY: Caller (`ib-loader`) upholds single-core BSP
        // pre-`ExitBootServices` CPL 0 and quiescent `bootmgfw.efi`
        // preconditions for `place_hooks`.
        unsafe { place_hooks(img) }
    })
}

/// Injectable core for [`arm_ib_chainload_hook`].
///
/// Returns [`EfiStatus::NOT_FOUND`] without calling Boot Services when `bs`,
/// `handle`, or `proto` is null. Otherwise installs `proto` on `handle` under
/// [`IB_BOOTMGFW_HOOK_GUID`] with [`EFI_NATIVE_INTERFACE`] via
/// `(*bs).install_protocol_interface` and returns its status verbatim.
///
/// # Safety
/// - When non-null, `bs` must point to a live, aligned `EFI_BOOT_SERVICES`
///   table valid for the duration of this call.
/// - `proto` must outlive the protocol installation (e.g. `'static` storage
///   retained until `UninstallProtocolInterface`).
#[cfg(any(feature = "ib-payload", feature = "bs-startimage-hook", test))]
unsafe fn arm_ib_chainload_hook_with(
    bs: *mut crate::efi::raw::BootServices,
    handle: crate::efi::Handle,
    proto: *mut IbBootmgfwHookProtocol,
) -> EfiStatus {
    if bs.is_null() || handle.is_null() || proto.is_null() {
        return EfiStatus::NOT_FOUND;
    }

    let mut target_handle = handle;
    let guid = IB_BOOTMGFW_HOOK_GUID;
    // SAFETY: Caller guarantees `bs` is a live Boot Services table,
    // `target_handle` is a valid non-null UEFI handle, and `proto` outlives
    // the protocol installation.
    unsafe {
        let install = ptr::addr_of!((*bs).install_protocol_interface).read();
        install(
            &raw mut target_handle,
            &raw const guid,
            EFI_NATIVE_INTERFACE,
            proto.cast::<core::ffi::c_void>(),
        )
    }
}

/// Installs the private [`IB_BOOTMGFW_HOOK_GUID`] protocol on
/// `crate::efi::image_handle()` (the outer `ib-loader`'s image handle) so
/// `ib-loader` can invoke [`place_hooks`] directly on the freshly loaded
/// `bootmgfw.efi` image handle between `LoadImage` and `StartImage`. Used only
/// in `ib-payload` mode, where `uefi-boot` returns after installing the
/// protocol so the outer loader performs the single `bootmgfw.efi` launch.
///
/// # Safety
/// - Must run pre-`ExitBootServices` on the single-core BSP after
///   `efi::init_tables`, with the payload image kept resident until after
///   `ib-loader` invokes and uninstalls the protocol, and with `place_hooks` /
///   `Hook::create` CPL 0 `CR0.WP` preconditions satisfied for the eventual
///   `bootmgfw.efi` patch.
#[cfg(any(feature = "ib-payload", feature = "bs-startimage-hook", test))]
pub unsafe fn arm_ib_chainload_hook() -> EfiStatus {
    let bs = crate::efi::boot_services();
    let handle = crate::efi::image_handle();
    let proto = IB_BOOTMGFW_HOOK_PROTO.get();

    // SAFETY: Single-core BSP pre-`ExitBootServices` execution before the
    // protocol is published; refresh the function pointer at runtime via
    // RIP-relative address formation, then install `IB_BOOTMGFW_HOOK_PROTO` on
    // `handle` via `bs`.
    let status = unsafe {
        ptr::write(
            proto,
            IbBootmgfwHookProtocol {
                hook_bootmgfw: ib_hook_bootmgfw,
            },
        );
        arm_ib_chainload_hook_with(bs, handle, proto)
    };
    if status.is_ok() {
        crate::uefi_log!("ib-payload: bootmgfw hook protocol installed");
    } else {
        crate::uefi_log!(
            "ib-payload: bootmgfw hook protocol install failed (0x{:X})",
            status.value()
        );
    }
    status
}

#[cfg(feature = "bs-startimage-hook")]
type StartImageFn = unsafe extern "efiapi" fn(
    image_handle: crate::efi::Handle,
    exit_data_size: *mut usize,
    exit_data: *mut *mut u16,
) -> EfiStatus;

#[cfg(feature = "bs-startimage-hook")]
static ORIG_START_IMAGE: SyncCell<Option<StartImageFn>> = SyncCell::new(None);

#[cfg(feature = "bs-startimage-hook")]
static START_IMAGE_HOOK_FIRED: SyncCell<bool> = SyncCell::new(false);

#[cfg(feature = "bs-startimage-hook")]
static START_IMAGE_DETOUR_ENTERED: SyncCell<bool> = SyncCell::new(false);

/// Writes `BootServices->start_image` through the `CR0.WP`-protected copy and
/// refreshes [`raw::BootServices`]'s header CRC32 so the modified table stays
/// self-consistent for firmware consumers.
///
/// # Safety
/// - Must run pre-`ExitBootServices` on the single-core BSP at CPL 0 with the
///   live Boot Services table.
/// - Must satisfy [`crate::arch::write_protected`] preconditions for the table
///   header and `start_image` slot.
#[cfg(feature = "bs-startimage-hook")]
unsafe fn write_start_image(bs: *mut crate::efi::raw::BootServices, next: StartImageFn) {
    // SAFETY: Caller upholds `write_protected` preconditions for the live table.
    unsafe {
        crate::arch::write_protected(
            ptr::addr_of_mut!((*bs).start_image).cast::<u8>(),
            ptr::addr_of!(next).cast::<u8>(),
            core::mem::size_of::<StartImageFn>(),
        );
    }

    // SAFETY: `bs` is the live table; `calculate_crc32` is installed by firmware.
    let calc = unsafe { ptr::addr_of!((*bs).calculate_crc32).read() };
    // SAFETY: The header CRC32 field is part of the same live table.
    unsafe {
        ptr::write(ptr::addr_of_mut!((*bs).hdr.crc32), 0u32);
    }

    let mut crc: u32 = 0;
    // SAFETY: The whole table is readable for the duration of this call.
    let stat = unsafe {
        calc(
            bs.cast_const().cast::<core::ffi::c_void>(),
            core::mem::size_of::<crate::efi::raw::BootServices>(),
            &raw mut crc,
        )
    };
    if stat.is_ok() {
        // SAFETY: The header CRC32 field is part of the same live table.
        unsafe {
            ptr::write(ptr::addr_of_mut!((*bs).hdr.crc32), crc);
        }
    }
}

#[cfg(feature = "bs-startimage-hook")]
const BOOTMGFW_FILE_NAME_ASCII: &[u8] = b"bootmgfw";

#[cfg(feature = "bs-startimage-hook")]
const MAX_STARTIMAGE_DP_NODES: usize = 4096;

#[cfg(feature = "bs-startimage-hook")]
unsafe fn device_path_contains_bootmgfw(
    file_path: *const crate::efi::raw::DevicePathProtocol,
) -> bool {
    if file_path.is_null() {
        return false;
    }

    let base = file_path.cast::<u8>();
    let mut offset = 0usize;
    let mut nodes = 0usize;

    loop {
        if nodes >= MAX_STARTIMAGE_DP_NODES {
            return false;
        }
        let Some(header_end) = offset.checked_add(crate::efi::raw::END_DEVICE_PATH_LENGTH) else {
            return false;
        };
        if header_end > isize::MAX as usize {
            return false;
        }

        // SAFETY: Caller guarantees non-null `file_path` points to a live,
        // readable UEFI device path sequence; `u8` reads have alignment 1.
        let (ty, sub_ty, len_lo, len_hi) = unsafe {
            (
                ptr::read(base.add(offset)),
                ptr::read(base.add(offset + 1)),
                ptr::read(base.add(offset + 2)),
                ptr::read(base.add(offset + 3)),
            )
        };
        let node_len = u16::from_le_bytes([len_lo, len_hi]) as usize;

        if ty == crate::efi::raw::END_DEVICE_PATH_TYPE
            && sub_ty == crate::efi::raw::END_ENTIRE_DEVICE_PATH_SUBTYPE
        {
            return false;
        }

        if node_len < crate::efi::raw::END_DEVICE_PATH_LENGTH {
            return false;
        }
        let Some(next) = offset.checked_add(node_len) else {
            return false;
        };
        if next > isize::MAX as usize {
            return false;
        }

        if ty == crate::efi::raw::MEDIA_DEVICE_PATH
            && sub_ty == crate::efi::raw::MEDIA_FILEPATH_DP
        {
            let payload_len = node_len - crate::efi::raw::END_DEVICE_PATH_LENGTH;
            let unit_count = payload_len / 2;
            // SAFETY: `header_end <= next <= isize::MAX as usize` within the
            // live UEFI device path node.
            let payload = unsafe { base.add(header_end) };

            let mut str_len = 0usize;
            while str_len < unit_count {
                // SAFETY: `2 * str_len + 1 < payload_len`, inside this node.
                let unit = unsafe {
                    let lo = ptr::read(payload.add(str_len * 2));
                    let hi = ptr::read(payload.add(str_len * 2 + 1));
                    u16::from_le_bytes([lo, hi])
                };
                if unit == 0 {
                    break;
                }
                str_len += 1;
            }

            let needle = BOOTMGFW_FILE_NAME_ASCII;
            if str_len >= needle.len() {
                let max_start = str_len - needle.len();
                let mut start = 0usize;
                while start <= max_start {
                    let mut matched = true;
                    let mut j = 0usize;
                    while j < needle.len() {
                        // SAFETY: `start + j < str_len <= unit_count`.
                        let unit = unsafe {
                            let idx = (start + j) * 2;
                            let lo = ptr::read(payload.add(idx));
                            let hi = ptr::read(payload.add(idx + 1));
                            u16::from_le_bytes([lo, hi])
                        };
                        let lower = if unit <= 0x7F {
                            (unit as u8).to_ascii_lowercase() as u16
                        } else {
                            unit
                        };
                        if lower != needle[j] as u16 {
                            matched = false;
                            break;
                        }
                        j += 1;
                    }
                    if matched {
                        return true;
                    }
                    start += 1;
                }
            }
        }

        offset = next;
        nodes += 1;
    }
}

#[cfg(feature = "bs-startimage-hook")]
unsafe fn log_start_image_file_path(file_path: *const crate::efi::raw::DevicePathProtocol) {
    if file_path.is_null() {
        crate::uefi_log!("ib-payload: path = <null>");
        return;
    }

    let base = file_path.cast::<u8>();
    let mut offset = 0usize;
    let mut nodes = 0usize;
    let mut filepath_dist: Option<usize> = None;
    let mut total_bytes: Option<usize> = None;
    let mut first_hdr: Option<(u8, u8, usize)> = None;

    loop {
        if nodes >= MAX_STARTIMAGE_DP_NODES {
            break;
        }
        let Some(header_end) = offset.checked_add(crate::efi::raw::END_DEVICE_PATH_LENGTH) else {
            break;
        };
        if header_end > isize::MAX as usize {
            break;
        }

        // SAFETY: Caller guarantees non-null `file_path` points to a live,
        // readable UEFI device path sequence; `u8` reads have alignment 1.
        let (ty, sub_ty, len_lo, len_hi) = unsafe {
            (
                ptr::read(base.add(offset)),
                ptr::read(base.add(offset + 1)),
                ptr::read(base.add(offset + 2)),
                ptr::read(base.add(offset + 3)),
            )
        };
        let node_len = u16::from_le_bytes([len_lo, len_hi]) as usize;
        if first_hdr.is_none() {
            first_hdr = Some((ty, sub_ty, node_len));
        }

        if ty == crate::efi::raw::END_DEVICE_PATH_TYPE
            && sub_ty == crate::efi::raw::END_ENTIRE_DEVICE_PATH_SUBTYPE
        {
            total_bytes = Some(header_end);
            break;
        }

        if node_len < crate::efi::raw::END_DEVICE_PATH_LENGTH {
            break;
        }
        let Some(next) = offset.checked_add(node_len) else {
            break;
        };
        if next > isize::MAX as usize {
            break;
        }

        if filepath_dist.is_none()
            && ty == crate::efi::raw::MEDIA_DEVICE_PATH
            && sub_ty == crate::efi::raw::MEDIA_FILEPATH_DP
        {
            filepath_dist = Some(offset);
        }

        offset = next;
        nodes += 1;
    }

    let mut buf = [0u8; 256];
    let max_units = match total_bytes {
        Some(len) => (len / 2).min(200),
        None => 200,
    };
    let mut i = 0usize;
    while i < max_units {
        // SAFETY: Reading up to 200 UTF-16LE code units via byte reads
        // (alignment 1) from the non-null `file_path` pointer.
        let unit = unsafe {
            let lo = ptr::read(base.add(i * 2));
            let hi = ptr::read(base.add(i * 2 + 1));
            u16::from_le_bytes([lo, hi])
        };
        buf[i] = if (0x20..=0x7E).contains(&unit) {
            unit as u8
        } else {
            b'.'
        };
        i += 1;
    }
    buf[i] = 0;

    if let Ok(path_str) = core::str::from_utf8(&buf[..i]) {
        crate::uefi_log!("ib-payload: path = {path_str}");
    }

    if let Some(dist) = filepath_dist {
        crate::uefi_log!("ib-payload: filepath node dist = {dist}");
    } else if let Some((ty, sub_ty, node_len)) = first_hdr {
        crate::uefi_log!(
            "ib-payload: filepath node dist = none (first=0x{ty:02x}/0x{sub_ty:02x} len={node_len} nodes={nodes})"
        );
    }
}

#[cfg(feature = "bs-startimage-hook")]
unsafe extern "efiapi" fn bs_start_image_detour(
    image_handle: crate::efi::Handle,
    exit_data_size: *mut usize,
    exit_data: *mut *mut u16,
) -> EfiStatus {
    if !unsafe { ptr::read(START_IMAGE_DETOUR_ENTERED.get()) } {
        // SAFETY: Single-core BSP execution; mark first detour entry logged.
        unsafe {
            ptr::write(START_IMAGE_DETOUR_ENTERED.get(), true);
        }
        crate::uefi_log!("ib-payload: bs_start_image_detour entered");
    }

    // SAFETY: Single-core BSP pre-`ExitBootServices` execution; `ORIG_START_IMAGE`
    // was saved before installing this detour in `BootServices->StartImage`.
    let Some(orig) = (unsafe { ptr::read(ORIG_START_IMAGE.get()) }) else {
        return EfiStatus::ABORTED;
    };

    let img = Image::from_handle(image_handle);
    let is_bootmgfw = if image_handle.is_null() {
        false
    } else {
        match img.info() {
            Ok(info_ptr) => {
                crate::uefi_log!("ib-payload: detour info ok");
                // SAFETY: `info_ptr` is a valid `LoadedImageProtocol` pointer
                // returned by `HandleProtocol`.
                let file_path = unsafe { ptr::addr_of!((*info_ptr).file_path).read() };
                // SAFETY: When non-null, `file_path` is firmware-owned UEFI
                // device path memory for `image_handle`.
                unsafe { log_start_image_file_path(file_path.cast_const()) };
                // SAFETY: When non-null, `file_path` is firmware-owned UEFI
                // device path memory for `image_handle`.
                unsafe { device_path_contains_bootmgfw(file_path.cast_const()) }
            }
            Err(status) => {
                let code = status.value();
                crate::uefi_log!("ib-payload: detour info err 0x{code:x}");
                false
            }
        }
    };
    crate::uefi_log!("ib-payload: detour path match = {is_bootmgfw}");

    if is_bootmgfw && !unsafe { ptr::read(START_IMAGE_HOOK_FIRED.get()) } {
        #[cfg(feature = "debug-markers")]
        crate::efi::record_stage(0x20);
        // SAFETY: Single-core BSP execution; mark one-shot flag true and
        // restore `BootServices->StartImage` before placing hooks and calling
        // the original `StartImage`.
        unsafe {
            ptr::write(START_IMAGE_HOOK_FIRED.get(), true);
        }
        let bs = crate::efi::boot_services();
        if !bs.is_null() {
            // SAFETY: `bs` is the live UEFI Boot Services table; restore the
            // original `StartImage` function pointer and refresh the table CRC.
            unsafe {
                write_start_image(bs, orig);
            }
        }
        // SAFETY: Caller/firmware upholds pre-`ExitBootServices` BSP CPL 0
        // preconditions for `place_hooks` on the quiescent `bootmgfw.efi`
        // image before transferring control to its entry point.
        let status = unsafe { place_hooks(&img) };
        crate::uefi_log!("ib-payload: place_hooks -> 0x{:x}", status.value());
        #[cfg(feature = "debug-markers")]
        if status.is_ok() {
            crate::efi::record_stage(0x21);
        }
    } else {
        crate::uefi_log!("ib-payload: detour forwarding without match");
    }

    // SAFETY: Forwarding all arguments verbatim to the saved original `StartImage`.
    unsafe { orig(image_handle, exit_data_size, exit_data) }
}

/// Saves `BootServices->StartImage` into a static, installs
/// `bs_start_image_detour` into that slot, installs the existing hook protocol,
/// and returns [`EfiStatus::SUCCESS`].
///
/// # Safety
/// - Must run pre-`ExitBootServices` on the single-core BSP after
///   `efi::init_tables`, with the image kept resident while the hook is armed.
#[cfg(feature = "bs-startimage-hook")]
pub unsafe fn install_bs_startimage_hook() -> EfiStatus {
    let bs = crate::efi::boot_services();
    if !bs.is_null() {
        // SAFETY: `bs` is the live UEFI Boot Services table on the single-core BSP.
        unsafe {
            let orig = ptr::addr_of!((*bs).start_image).read();
            ptr::write(ORIG_START_IMAGE.get(), Some(orig));
            ptr::write(START_IMAGE_HOOK_FIRED.get(), false);
            ptr::write(START_IMAGE_DETOUR_ENTERED.get(), false);
            write_start_image(bs, bs_start_image_detour);
        }
    }

    // SAFETY: Caller upholds `arm_ib_chainload_hook` preconditions.
    let _ = unsafe { arm_ib_chainload_hook() };
    EfiStatus::SUCCESS
}

/// Injectable core for [`start_hooked`] (`start_original_manager` in
/// `bootmgfw.cpp:100-127`).
///
/// Builds the UEFI device path for [`BOOTMGFW_PATH`] (returning
/// [`EfiStatus::OUT_OF_RESOURCES`] if `None`), loads the image, drops the
/// transient device-path buffer immediately after load, installs hooks via
/// `place_hooks`, and transfers control via `start_image`.
pub fn start_hooked_with<Img, FBuildPath, FLoadImage, FPlaceHooks, FStartImage>(
    build_dev_path: FBuildPath,
    load_image: FLoadImage,
    place_hooks: FPlaceHooks,
    start_image: FStartImage,
) -> EfiStatus
where
    FBuildPath: FnOnce(&[u16]) -> Option<Vec<u8>>,
    FLoadImage: FnOnce(&[u8]) -> Result<Img, EfiStatus>,
    FPlaceHooks: FnOnce(&Img) -> EfiStatus,
    FStartImage: FnOnce(&Img) -> EfiStatus,
{
    let Some(dev_path_bytes) = build_dev_path(BOOTMGFW_PATH) else {
        return EfiStatus::OUT_OF_RESOURCES;
    };

    let boot_img = {
        let loaded = load_image(&dev_path_bytes);
        drop(dev_path_bytes);
        match loaded {
            Ok(img) => img,
            Err(stat) => return stat,
        }
    };

    let stat = place_hooks(&boot_img);
    if !stat.is_ok() {
        return stat;
    }

    start_image(&boot_img)
}

/// Loads `\efi\microsoft\boot\bootmgfw.efi` from the boot volume without
/// modifying on-disk files, hooks its PE image loader, and starts it
/// (`bootmgfw::start_hooked` in `bootmgfw.cpp:124-127`).
///
/// # Safety
/// - Must execute pre-`ExitBootServices` on the single-core BSP after
///   `efi::init_tables` and `efi::boot::find_boot_info` have succeeded.
/// - Must satisfy CPL 0 `CR0.WP` (`arch::write_protected`) preconditions for
///   patching the loaded `bootmgfw.efi` image.
pub unsafe fn start_hooked() -> EfiStatus {
    start_hooked_with(
        build_boot_file_device_path,
        Image::load_from_device_path_bytes,
        |boot_img| {
            // SAFETY: Caller upholds all `start_hooked` single-core BSP /
            // pre-`ExitBootServices` / CPL 0 preconditions.
            unsafe { place_hooks(boot_img) }
        },
        Image::start,
    )
}

/// Injectable core for [`restore_and_start_hooked`] (`bootmgfw.cpp:129-143`,
/// `efi/file.hpp:90-92`).
///
/// Opens [`ORIG_BOOTMGFW_PATH`] and [`BOOTMGFW_PATH`] with [`FileMode::ALL`]
/// and [`FileAttr::FILE_SYSTEM`] (returning [`EfiStatus::NOT_FOUND`] if either
/// open fails), invokes `restore(&mut boot_file, &mut orig_file)`, drops both
/// file handles strictly before calling `start()` (flushing restored contents
/// before `LoadImage` and ensuring no `File::drop` executes
/// post-`ExitBootServices`), and delegates to `start`.
pub fn restore_and_start_hooked_with<F, FOpen, FRestore, FStart>(
    mut open_file: FOpen,
    restore: FRestore,
    start: FStart,
) -> EfiStatus
where
    FOpen: FnMut(&[u16], u64, u64) -> Result<F, EfiStatus>,
    FRestore: FnOnce(&mut F, &mut F) -> EfiStatus,
    FStart: FnOnce() -> EfiStatus,
{
    let stat = {
        let Ok(mut orig_file) =
            open_file(ORIG_BOOTMGFW_PATH, FileMode::ALL, FileAttr::FILE_SYSTEM)
        else {
            return EfiStatus::NOT_FOUND;
        };
        let Ok(mut boot_file) = open_file(BOOTMGFW_PATH, FileMode::ALL, FileAttr::FILE_SYSTEM)
        else {
            return EfiStatus::NOT_FOUND;
        };

        restore(&mut boot_file, &mut orig_file)
    };

    if !stat.is_ok() {
        return stat;
    }

    start()
}

/// Restores `\efi\microsoft\boot\bootmgfw.efi` from
/// `\efi\microsoft\boot\bootmgfw.original.efi` (contents + `create_time` /
/// `modification_time`), deletes the backup file, closes handles before image
/// load, and launches the hooked Windows Boot Manager
/// (`bootmgfw::restore_and_start_hooked` in `bootmgfw.cpp:129-143`).
///
/// # Safety
/// - Must execute pre-`ExitBootServices` on the single-core BSP after
///   `efi::init_tables` and `efi::boot::find_boot_info` have succeeded.
/// - Must satisfy CPL 0 `CR0.WP` (`arch::write_protected`) preconditions for
///   patching the loaded `bootmgfw.efi` image.
pub unsafe fn restore_and_start_hooked() -> EfiStatus {
    restore_and_start_hooked_with(open_boot_file, restore_file, || {
        // SAFETY: Caller upholds all `restore_and_start_hooked` preconditions.
        unsafe { start_hooked() }
    })
}

// Compile-time UTF-16 path, FileInfoHeader timestamp offset, and detour ABI pins.
const _: () = {
    const fn utf16_matches_ascii_nul(wide: &[u16], ascii: &[u8]) -> bool {
        if wide.len() != ascii.len() + 1 {
            return false;
        }
        let mut i = 0usize;
        while i < ascii.len() {
            if wide[i] != ascii[i] as u16 || wide[i] == 0 {
                return false;
            }
            i += 1;
        }
        wide[ascii.len()] == 0
    }

    const fn utf16_matches_ascii(wide: &[u16], ascii: &[u8]) -> bool {
        if wide.len() != ascii.len() {
            return false;
        }
        let mut i = 0usize;
        while i < ascii.len() {
            if wide[i] != ascii[i] as u16 {
                return false;
            }
            i += 1;
        }
        true
    }

    assert!(BOOTMGFW_PATH.len() == 33);
    assert!(utf16_matches_ascii_nul(
        BOOTMGFW_PATH,
        b"\\efi\\microsoft\\boot\\bootmgfw.efi"
    ));

    assert!(ORIG_BOOTMGFW_PATH.len() == 42);
    assert!(utf16_matches_ascii_nul(
        ORIG_BOOTMGFW_PATH,
        b"\\efi\\microsoft\\boot\\bootmgfw.original.efi"
    ));

    assert!(WINLOAD_NAME_UTF16.len() == 11);
    assert!(utf16_matches_ascii(WINLOAD_NAME_UTF16, b"winload.efi"));

    assert!(CREATE_TIME_OFF == 24);
    assert!(CREATE_TIME_END == 40);
    assert!(MOD_TIME_OFF == 56);
    assert!(MOD_TIME_END == 72);
    assert!(EFI_TIME_SIZE == 16);
    assert!(MOD_TIME_END <= MIN_RECORD_SIZE);

    assert!(size_of::<*mut u8>() == size_of::<LoadPeImgFn>());
    let _: LoadPeImgFn = load_pe_image_detour;
};

#[cfg(any(feature = "ib-payload", feature = "bs-startimage-hook", test))]
const _: () = {
    assert!(size_of::<IbBootmgfwHookProtocol>() == size_of::<IbHookBootmgfwFn>());
    assert!(size_of::<IbBootmgfwHookProtocol>() == 8);
    assert!(mem::align_of::<IbBootmgfwHookProtocol>() == 8);
    assert!(offset_of!(IbBootmgfwHookProtocol, hook_bootmgfw) == 0);
    assert!(size_of::<crate::efi::raw::Guid>() == 16);
    assert!(IB_BOOTMGFW_HOOK_GUID.data1 == 0x4a8b_3e12);
    assert!(IB_BOOTMGFW_HOOK_GUID.data2 == 0x7c94);
    assert!(IB_BOOTMGFW_HOOK_GUID.data3 == 0x4d5f);
    assert!(matches!(
        IB_BOOTMGFW_HOOK_GUID.data4,
        [0x9a, 0x21, 0x6e, 0x0f, 0x8b, 0x4c, 0x3d, 0x72]
    ));
    let _: IbHookBootmgfwFn = ib_hook_bootmgfw;
};

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::{Cell, RefCell, UnsafeCell};
    use core::ffi::c_void;
    use core::hint::black_box;
    use pe::{
        DataDirectories, DataDirectory, DosHeader, FileHeader, NtHeaders, OptionalHeader64,
        SectionCharacteristics, SectionHeader,
    };

    use crate::efi::{file_info, raw};
    use crate::hook::encode_stub;

    fn make_file_info_buf(
        file_size: u64,
        physical_size: u64,
        create_time: [u8; EFI_TIME_SIZE],
        last_access_time: [u8; EFI_TIME_SIZE],
        modification_time: [u8; EFI_TIME_SIZE],
        attribute: u64,
        name_utf16_nul: &[u16],
    ) -> FileInfoBuf {
        let total = file_info::HEADER_SIZE + name_utf16_nul.len() * 2;
        let mut buf = vec![0u8; total];
        buf[0..8].copy_from_slice(&(total as u64).to_le_bytes());
        buf[8..16].copy_from_slice(&file_size.to_le_bytes());
        buf[16..24].copy_from_slice(&physical_size.to_le_bytes());
        buf[CREATE_TIME_OFF..CREATE_TIME_END].copy_from_slice(&create_time);
        buf[40..56].copy_from_slice(&last_access_time);
        buf[MOD_TIME_OFF..MOD_TIME_END].copy_from_slice(&modification_time);
        buf[72..80].copy_from_slice(&attribute.to_le_bytes());
        for (idx, &unit) in name_utf16_nul.iter().enumerate() {
            let off = file_info::HEADER_SIZE + idx * 2;
            buf[off..off + 2].copy_from_slice(&unit.to_le_bytes());
        }
        FileInfoBuf::from_vec(buf)
    }

    #[repr(align(16))]
    struct AlignedBacking<const N: usize>(UnsafeCell<[u8; N]>);

    impl<const N: usize> AlignedBacking<N> {
        fn new(bytes: [u8; N]) -> Self {
            Self(UnsafeCell::new(bytes))
        }

        fn as_mut_ptr(&self) -> *mut u8 {
            self.0.get().cast::<u8>()
        }

        fn read_slice_copy(&self, start: usize, len: usize) -> Vec<u8> {
            let base = self.0.get().cast::<u8>().cast_const();
            let mut out = vec![0u8; len];
            for (i, slot) in out.iter_mut().enumerate() {
                // SAFETY: Caller supplies an in-bounds range within `self.0`
                // and no conflicting `&mut` borrow is active.
                *slot = unsafe { ptr::read(base.add(start + i)) };
            }
            out
        }
    }

    struct SyntheticPeBuilder {
        buf: Vec<u8>,
        lfanew: usize,
        sections: Vec<SectionHeader>,
    }

    impl SyntheticPeBuilder {
        fn new(image_size: usize, lfanew: usize) -> Self {
            Self {
                buf: vec![0u8; image_size],
                lfanew,
                sections: Vec::new(),
            }
        }

        fn write_struct<T: Copy>(&mut self, offset: usize, val: &T) {
            let len = size_of::<T>();
            let dst = &mut self.buf[offset..offset + len];
            // SAFETY: `dst` has exact length `size_of::<T>()` and
            // `write_unaligned` requires only byte alignment.
            unsafe {
                ptr::write_unaligned(dst.as_mut_ptr().cast::<T>(), *val);
            }
        }

        fn add_section(
            &mut self,
            name: &[u8],
            rva: u32,
            virtual_size: u32,
            characteristics: u32,
            data: &[u8],
        ) {
            let mut short_name = [0u8; 8];
            let copy_len = name.len().min(8);
            short_name[..copy_len].copy_from_slice(&name[..copy_len]);

            self.sections.push(SectionHeader {
                short_name,
                virtual_size,
                virtual_address: rva,
                size_of_raw_data: virtual_size,
                pointer_to_raw_data: rva,
                pointer_to_relocations: 0,
                pointer_to_linenumbers: 0,
                number_of_relocations: 0,
                number_of_linenumbers: 0,
                characteristics: SectionCharacteristics(characteristics),
            });

            if !data.is_empty() {
                let start = rva as usize;
                self.buf[start..start + data.len()].copy_from_slice(data);
            }
        }

        fn build(mut self) -> Vec<u8> {
            let dos = DosHeader {
                magic: DosHeader::DOS_MAGIC,
                cblp: 0,
                cp: 0,
                crlc: 0,
                cparhdr: 0,
                minalloc: 0,
                maxalloc: 0,
                ss: 0,
                sp: 0,
                csum: 0,
                ip: 0,
                cs: 0,
                lfarlc: 0,
                ovno: 0,
                res: [0; 4],
                oemid: 0,
                oeminfo: 0,
                res2: [0; 10],
                lfanew: self.lfanew as i32,
            };
            self.write_struct(0, &dos);

            let nt = NtHeaders {
                signature: NtHeaders::NT_SIGNATURE,
                file_hdr: FileHeader {
                    machine: FileHeader::MACHINE_X64,
                    number_of_sections: self.sections.len() as u16,
                    time_date_stamp: 0,
                    pointer_to_symbol_table: 0,
                    number_of_symbols: 0,
                    size_of_optional_header: size_of::<OptionalHeader64>() as u16,
                    characteristics: 0x0022,
                },
                optional_hdr: OptionalHeader64 {
                    magic: OptionalHeader64::HDR64_MAGIC,
                    major_linker_version: 14,
                    minor_linker_version: 0,
                    size_of_code: 0x200,
                    size_of_initialized_data: 0x100,
                    size_of_uninitialized_data: 0,
                    address_of_entry_point: 0x300,
                    base_of_code: 0x300,
                    image_base: 0x0000_0001_4000_0000,
                    section_alignment: 0x1000,
                    file_alignment: 0x200,
                    major_operating_system_version: 10,
                    minor_operating_system_version: 0,
                    major_image_version: 0,
                    minor_image_version: 0,
                    major_subsystem_version: 10,
                    minor_subsystem_version: 0,
                    win32_version_value: 0,
                    size_of_image: self.buf.len() as u32,
                    size_of_headers: 0x200,
                    check_sum: 0,
                    subsystem: 10,
                    dll_characteristics: 0,
                    size_of_stack_reserve: 0x10_0000,
                    size_of_stack_commit: 0x1000,
                    size_of_heap_reserve: 0x10_0000,
                    size_of_heap_commit: 0x1000,
                    loader_flags: 0,
                    number_of_rva_and_sizes: DataDirectory::COUNT as u32,
                    data_dirs: DataDirectories::default(),
                },
            };
            self.write_struct(self.lfanew, &nt);

            let sec_base = self.lfanew + size_of::<NtHeaders>();
            for (idx, sec) in self.sections.clone().iter().enumerate() {
                self.write_struct(sec_base + idx * SectionHeader::SIZE, sec);
            }

            self.buf
        }
    }

    fn make_load_pe_img_pattern(rel_disp: i32) -> [u8; 21] {
        let disp = rel_disp.to_le_bytes();
        [
            0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp+0x30], rax
            0xE8, disp[0], disp[1], disp[2], disp[3], // call rel32 (rva_off=6, rip_off=10)
            0x8B, 0xD8, // mov ebx, eax
            0xEB, 0x08, // jmp +8
            0xBB, 0x01, 0x00, 0x00, 0xC0, // mov ebx, 0xC0000001
            0x48, 0x8B, // mov ...
        ]
    }

    #[test]
    fn path_and_abi_constants_match_utf16_goldens() {
        let expected_boot: Vec<u16> = "\\efi\\microsoft\\boot\\bootmgfw.efi\0"
            .encode_utf16()
            .collect();
        let expected_orig: Vec<u16> = "\\efi\\microsoft\\boot\\bootmgfw.original.efi\0"
            .encode_utf16()
            .collect();
        let expected_winload: Vec<u16> = "winload.efi".encode_utf16().collect();

        assert_eq!(BOOTMGFW_PATH, expected_boot.as_slice());
        assert_eq!(ORIG_BOOTMGFW_PATH, expected_orig.as_slice());
        assert_eq!(WINLOAD_NAME_UTF16, expected_winload.as_slice());
        assert_eq!(BOOTMGFW_PATH.last(), Some(&0));
        assert_eq!(ORIG_BOOTMGFW_PATH.last(), Some(&0));
        assert!(!BOOTMGFW_PATH[..BOOTMGFW_PATH.len() - 1].contains(&0));
        assert!(!ORIG_BOOTMGFW_PATH[..ORIG_BOOTMGFW_PATH.len() - 1].contains(&0));

        assert_eq!(CREATE_TIME_OFF, 24);
        assert_eq!(MOD_TIME_OFF, 56);
        assert_eq!(EFI_TIME_SIZE, 16);

        // `contains_utf16`: empty needle, full Windows path, case sensitivity,
        // shorter haystack, and raw unpaired surrogates preserved verbatim.
        assert!(contains_utf16(&[], &[]));
        assert!(contains_utf16(&[0xD800], &[]));
        assert!(!contains_utf16(&[], WINLOAD_NAME_UTF16));
        assert!(!contains_utf16(
            &"winload.ef".encode_utf16().collect::<Vec<u16>>(),
            WINLOAD_NAME_UTF16
        ));
        assert!(contains_utf16(
            &"\\Windows\\System32\\winload.efi"
                .encode_utf16()
                .collect::<Vec<u16>>(),
            WINLOAD_NAME_UTF16
        ));
        assert!(!contains_utf16(
            &"\\Windows\\System32\\WINLOAD.EFI"
                .encode_utf16()
                .collect::<Vec<u16>>(),
            WINLOAD_NAME_UTF16
        ));
        let mut with_surrogate = vec![0xD800u16, b'\\' as u16];
        with_surrogate.extend_from_slice(WINLOAD_NAME_UTF16);
        with_surrogate.push(0xDC00u16);
        assert!(contains_utf16(&with_surrogate, WINLOAD_NAME_UTF16));
    }

    #[test]
    fn copy_file_timestamps_updates_only_create_and_modification_times() {
        let boot_create = [0x11u8; EFI_TIME_SIZE];
        let boot_access = [0x22u8; EFI_TIME_SIZE];
        let boot_mod = [0x33u8; EFI_TIME_SIZE];

        let orig_create: [u8; EFI_TIME_SIZE] = [
            0xEA, 0x07, 0x0C, 0x09, 0x08, 0x1E, 0x2D, 0xA1, 0x78, 0x56, 0x34, 0x12, 0x20, 0xFE,
            0x01, 0xB2,
        ];
        let orig_access = [0x77u8; EFI_TIME_SIZE];
        let orig_mod: [u8; EFI_TIME_SIZE] = [
            0xEB, 0x07, 0x01, 0x02, 0x03, 0x04, 0x05, 0xC3, 0x10, 0x20, 0x30, 0x40, 0xA0, 0x05,
            0x02, 0xD4,
        ];

        let boot_name: Vec<u16> = "bootmgfw.efi\0".encode_utf16().collect();
        let orig_name: Vec<u16> = "bootmgfw.original.efi\0".encode_utf16().collect();

        let mut boot_info = make_file_info_buf(
            0x1234,
            0x2000,
            boot_create,
            boot_access,
            boot_mod,
            FileAttr::ARCHIVE,
            &boot_name,
        );
        let orig_info = make_file_info_buf(
            0x9999,
            0xA000,
            orig_create,
            orig_access,
            orig_mod,
            FileAttr::SYSTEM | FileAttr::READ_ONLY,
            &orig_name,
        );

        let before_boot = boot_info.as_bytes().to_vec();
        assert_eq!(copy_file_timestamps(&mut boot_info, &orig_info), Ok(()));

        let after_boot = boot_info.as_bytes();
        // Unrelated prefix fields, last_access_time, attribute, and filename
        // must remain byte-for-byte identical.
        assert_eq!(&after_boot[0..24], &before_boot[0..24]);
        assert_eq!(&after_boot[CREATE_TIME_OFF..CREATE_TIME_END], &orig_create);
        assert_eq!(&after_boot[40..56], &boot_access);
        assert_eq!(&after_boot[MOD_TIME_OFF..MOD_TIME_END], &orig_mod);
        assert_eq!(&after_boot[72..], &before_boot[72..]);

        let parsed = boot_info.parsed().expect("updated boot_info must still parse");
        assert_eq!(parsed.header.file_size, 0x1234);
        assert_eq!(parsed.header.physical_size, 0x2000);
        assert_eq!(parsed.header.attribute, FileAttr::ARCHIVE);
        assert_eq!(parsed.header.create_time.year, 2026);
        assert_eq!(parsed.header.modification_time.year, 2027);

        // Negative control 1: malformed `orig_info` (missing NUL) rejects
        // without mutating `boot_info`.
        let mut bad_orig_bytes = orig_info.as_bytes().to_vec();
        let last = bad_orig_bytes.len();
        bad_orig_bytes[last - 2] = b'X';
        bad_orig_bytes[last - 1] = 0;
        let bad_orig = FileInfoBuf::from_vec(bad_orig_bytes);
        assert!(bad_orig.parsed().is_none());

        let mut untouched_boot = make_file_info_buf(
            0x1234,
            0x2000,
            boot_create,
            boot_access,
            boot_mod,
            FileAttr::ARCHIVE,
            &boot_name,
        );
        let snap = untouched_boot.as_bytes().to_vec();
        assert_eq!(
            copy_file_timestamps(&mut untouched_boot, &bad_orig),
            Err(EfiStatus::ABORTED)
        );
        assert_eq!(untouched_boot.as_bytes(), snap.as_slice());

        // Negative control 2: malformed `boot_info` (truncated below 82 bytes)
        // rejects without mutation; positive repair succeeds.
        let mut short_boot = FileInfoBuf::from_vec(vec![0xAAu8; 80]);
        assert!(short_boot.parsed().is_none());
        assert_eq!(
            copy_file_timestamps(&mut short_boot, &orig_info),
            Err(EfiStatus::ABORTED)
        );
        assert_eq!(short_boot.as_bytes(), &[0xAAu8; 80]);
        assert_eq!(copy_file_timestamps(&mut untouched_boot, &orig_info), Ok(()));
    }

    #[test]
    fn restore_file_and_attr_order_and_error_short_circuits() {
        let orig_create = [0x41u8; EFI_TIME_SIZE];
        let orig_mod = [0x42u8; EFI_TIME_SIZE];
        let boot_info_base = make_file_info_buf(
            4,
            4096,
            [0x10u8; EFI_TIME_SIZE],
            [0x20u8; EFI_TIME_SIZE],
            [0x30u8; EFI_TIME_SIZE],
            FileAttr::ARCHIVE,
            &[b'b' as u16, 0],
        );
        let orig_info_base = make_file_info_buf(
            4,
            4096,
            orig_create,
            [0x99u8; EFI_TIME_SIZE],
            orig_mod,
            FileAttr::SYSTEM,
            &[b'o' as u16, 0],
        );

        // 1. Happy path: exact sequence and non-error warning return from delete.
        let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        let written_payload: RefCell<Vec<u8>> = RefCell::new(Vec::new());
        let applied_info: RefCell<Option<FileInfoBuf>> = RefCell::new(None);
        let mut boot_handle = 1u32;
        let mut orig_handle = 2u32;
        let warn_status = EfiStatus::from_raw(4);

        let stat = restore_file_with(
            &mut boot_handle,
            &mut orig_handle,
            |orig| {
                assert_eq!(*orig, 2);
                events.borrow_mut().push("read_orig");
                Ok(vec![0x4D, 0x5A, 0x90, 0x00])
            },
            |boot, data| {
                assert_eq!(*boot, 1);
                events.borrow_mut().push("write_boot");
                *written_payload.borrow_mut() = data.to_vec();
                Ok(data.len())
            },
            |boot, orig| {
                restore_file_attr_with(
                    boot,
                    orig,
                    |_| {
                        events.borrow_mut().push("get_boot_info");
                        Ok(boot_info_base.clone())
                    },
                    |_| {
                        events.borrow_mut().push("get_orig_info");
                        Ok(orig_info_base.clone())
                    },
                    |_, updated| {
                        events.borrow_mut().push("set_boot_info");
                        *applied_info.borrow_mut() = Some(updated.clone());
                        EfiStatus::SUCCESS
                    },
                )
            },
            |orig| {
                assert_eq!(*orig, 2);
                events.borrow_mut().push("delete_orig");
                warn_status
            },
        );
        assert_eq!(stat, warn_status);
        assert!(stat.is_ok());
        assert_eq!(
            events.borrow().as_slice(),
            &[
                "read_orig",
                "write_boot",
                "get_boot_info",
                "get_orig_info",
                "set_boot_info",
                "delete_orig",
            ]
        );
        assert_eq!(written_payload.borrow().as_slice(), &[0x4D, 0x5A, 0x90, 0x00]);
        let set_buf = applied_info.borrow().clone().expect("set_info must be called");
        assert_eq!(&set_buf.as_bytes()[CREATE_TIME_OFF..CREATE_TIME_END], &orig_create);
        assert_eq!(&set_buf.as_bytes()[MOD_TIME_OFF..MOD_TIME_END], &orig_mod);

        // 2. read_orig error short-circuits before write/attr/delete.
        let e2: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        assert_eq!(
            restore_file_with(
                &mut boot_handle,
                &mut orig_handle,
                |_| {
                    e2.borrow_mut().push("read_orig");
                    Err(EfiStatus::NO_MEDIA)
                },
                |_, _| {
                    e2.borrow_mut().push("write_boot");
                    Ok(0)
                },
                |_, _| {
                    e2.borrow_mut().push("restore_attr");
                    EfiStatus::SUCCESS
                },
                |_| {
                    e2.borrow_mut().push("delete_orig");
                    EfiStatus::SUCCESS
                },
            ),
            EfiStatus::NO_MEDIA
        );
        assert_eq!(e2.borrow().as_slice(), &["read_orig"]);

        // 3. write_boot error and short write both abort before attr/delete.
        let e3: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        assert_eq!(
            restore_file_with(
                &mut boot_handle,
                &mut orig_handle,
                |_| {
                    e3.borrow_mut().push("read_orig");
                    Ok(vec![1, 2, 3, 4])
                },
                |_, _| {
                    e3.borrow_mut().push("write_boot_err");
                    Err(EfiStatus::OUT_OF_RESOURCES)
                },
                |_, _| {
                    e3.borrow_mut().push("restore_attr");
                    EfiStatus::SUCCESS
                },
                |_| {
                    e3.borrow_mut().push("delete_orig");
                    EfiStatus::SUCCESS
                },
            ),
            EfiStatus::OUT_OF_RESOURCES
        );
        assert_eq!(e3.borrow().as_slice(), &["read_orig", "write_boot_err"]);

        let e3_short: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        assert_eq!(
            restore_file_with(
                &mut boot_handle,
                &mut orig_handle,
                |_| {
                    e3_short.borrow_mut().push("read_orig");
                    Ok(vec![1, 2, 3, 4])
                },
                |_, _| {
                    e3_short.borrow_mut().push("write_boot_short");
                    Ok(3)
                },
                |_, _| {
                    e3_short.borrow_mut().push("restore_attr");
                    EfiStatus::SUCCESS
                },
                |_| {
                    e3_short.borrow_mut().push("delete_orig");
                    EfiStatus::SUCCESS
                },
            ),
            EfiStatus::ABORTED
        );
        assert_eq!(
            e3_short.borrow().as_slice(),
            &["read_orig", "write_boot_short"]
        );

        // 4. Attribute error short-circuits (get_boot_info, get_orig_info,
        //    malformed info, set_boot_info) never delete `orig_file`.
        let e4a: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        assert_eq!(
            restore_file_attr_with(
                &mut boot_handle,
                &orig_handle,
                |_| {
                    e4a.borrow_mut().push("get_boot");
                    Err(EfiStatus::NOT_FOUND)
                },
                |_| {
                    e4a.borrow_mut().push("get_orig");
                    Ok(orig_info_base.clone())
                },
                |_, _| {
                    e4a.borrow_mut().push("set_boot");
                    EfiStatus::SUCCESS
                },
            ),
            EfiStatus::NOT_FOUND
        );
        assert_eq!(e4a.borrow().as_slice(), &["get_boot"]);

        let e4b: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        assert_eq!(
            restore_file_attr_with(
                &mut boot_handle,
                &orig_handle,
                |_| {
                    e4b.borrow_mut().push("get_boot");
                    Ok(boot_info_base.clone())
                },
                |_| {
                    e4b.borrow_mut().push("get_orig");
                    Err(EfiStatus::BUFFER_TOO_SMALL)
                },
                |_, _| {
                    e4b.borrow_mut().push("set_boot");
                    EfiStatus::SUCCESS
                },
            ),
            EfiStatus::BUFFER_TOO_SMALL
        );
        assert_eq!(e4b.borrow().as_slice(), &["get_boot", "get_orig"]);

        let e4c: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        assert_eq!(
            restore_file_with(
                &mut boot_handle,
                &mut orig_handle,
                |_| Ok(vec![0xAA, 0xBB]),
                |_, d| Ok(d.len()),
                |boot, orig| {
                    restore_file_attr_with(
                        boot,
                        orig,
                        |_| {
                            e4c.borrow_mut().push("get_boot");
                            Ok(boot_info_base.clone())
                        },
                        |_| {
                            e4c.borrow_mut().push("get_orig_bad");
                            Ok(FileInfoBuf::from_vec(vec![0u8; 40]))
                        },
                        |_, _| {
                            e4c.borrow_mut().push("set_boot");
                            EfiStatus::SUCCESS
                        },
                    )
                },
                |_| {
                    e4c.borrow_mut().push("delete_orig");
                    EfiStatus::SUCCESS
                },
            ),
            EfiStatus::ABORTED
        );
        assert_eq!(e4c.borrow().as_slice(), &["get_boot", "get_orig_bad"]);

        let e4d: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        assert_eq!(
            restore_file_with(
                &mut boot_handle,
                &mut orig_handle,
                |_| Ok(vec![0xCC]),
                |_, d| Ok(d.len()),
                |boot, orig| {
                    restore_file_attr_with(
                        boot,
                        orig,
                        |_| Ok(boot_info_base.clone()),
                        |_| Ok(orig_info_base.clone()),
                        |_, _| {
                            e4d.borrow_mut().push("set_boot_err");
                            EfiStatus::ABORTED
                        },
                    )
                },
                |_| {
                    e4d.borrow_mut().push("delete_orig");
                    EfiStatus::SUCCESS
                },
            ),
            EfiStatus::ABORTED
        );
        assert_eq!(e4d.borrow().as_slice(), &["set_boot_err"]);

        // 5. delete_orig error propagates directly.
        assert_eq!(
            restore_file_with(
                &mut boot_handle,
                &mut orig_handle,
                |_| Ok(vec![0xDD]),
                |_, d| Ok(d.len()),
                |_, _| EfiStatus::SUCCESS,
                |_| EfiStatus::NO_MEDIA,
            ),
            EfiStatus::NO_MEDIA
        );
    }

    #[repr(C)]
    struct MockEfiFile {
        protocol: raw::FileProtocol,
        data: Vec<u8>,
        read_pos: usize,
        written: Vec<u8>,
        info_bytes: Vec<u8>,
        set_info_bytes: Vec<u8>,
        close_calls: usize,
        delete_calls: usize,
    }

    unsafe extern "efiapi" fn mock_efi_read(
        this: *mut raw::FileProtocol,
        buffer_size: *mut usize,
        buffer: *mut c_void,
    ) -> EfiStatus {
        let mock = this.cast::<MockEfiFile>();
        // SAFETY: `this` points to `MockEfiFile.protocol` at offset 0.
        let st = unsafe { &mut *mock };
        // SAFETY: `buffer_size` is a valid in/out pointer from `File::read`.
        let req = unsafe { ptr::read(buffer_size) };
        let avail = st.data.len().saturating_sub(st.read_pos);
        let to_copy = req.min(avail);
        // SAFETY: `buffer` is valid for `to_copy` writable bytes.
        unsafe {
            if to_copy > 0 {
                ptr::copy_nonoverlapping(
                    st.data.as_ptr().add(st.read_pos),
                    buffer.cast::<u8>(),
                    to_copy,
                );
                st.read_pos += to_copy;
            }
            ptr::write(buffer_size, to_copy);
        }
        EfiStatus::SUCCESS
    }

    unsafe extern "efiapi" fn mock_efi_write(
        this: *mut raw::FileProtocol,
        buffer_size: *mut usize,
        buffer: *const c_void,
    ) -> EfiStatus {
        let mock = this.cast::<MockEfiFile>();
        // SAFETY: `this` points to `MockEfiFile.protocol` at offset 0.
        let st = unsafe { &mut *mock };
        // SAFETY: `buffer_size` is a valid in/out pointer from `File::write`.
        let len = unsafe { ptr::read(buffer_size) };
        // SAFETY: `buffer` is valid for `len` readable bytes.
        let bytes = unsafe { slice::from_raw_parts(buffer.cast::<u8>(), len) };
        st.written.clear();
        st.written.extend_from_slice(bytes);
        EfiStatus::SUCCESS
    }

    unsafe extern "efiapi" fn mock_efi_get_info(
        this: *mut raw::FileProtocol,
        info_type: *const raw::Guid,
        buffer_size: *mut usize,
        buffer: *mut c_void,
    ) -> EfiStatus {
        // SAFETY: `File::get_info` passes a live `FILE_INFO_GUID`.
        assert_eq!(unsafe { ptr::read(info_type) }, raw::FILE_INFO_GUID);
        let mock = this.cast::<MockEfiFile>();
        // SAFETY: `this` points to `MockEfiFile.protocol` at offset 0.
        let st = unsafe { &*mock };
        let needed = st.info_bytes.len();
        // SAFETY: `buffer_size` is valid.
        let cap = unsafe { ptr::read(buffer_size) };
        if buffer.is_null() || cap < needed {
            // SAFETY: `buffer_size` is valid out-pointer.
            unsafe { ptr::write(buffer_size, needed) };
            return EfiStatus::BUFFER_TOO_SMALL;
        }
        // SAFETY: `buffer` is valid for `needed` writable bytes.
        unsafe {
            ptr::copy_nonoverlapping(st.info_bytes.as_ptr(), buffer.cast::<u8>(), needed);
            ptr::write(buffer_size, needed);
        }
        EfiStatus::SUCCESS
    }

    unsafe extern "efiapi" fn mock_efi_set_info(
        this: *mut raw::FileProtocol,
        info_type: *const raw::Guid,
        buffer_size: usize,
        buffer: *const c_void,
    ) -> EfiStatus {
        // SAFETY: `File::set_info` passes a live `FILE_INFO_GUID`.
        assert_eq!(unsafe { ptr::read(info_type) }, raw::FILE_INFO_GUID);
        let mock = this.cast::<MockEfiFile>();
        // SAFETY: `this` points to `MockEfiFile.protocol` at offset 0.
        let st = unsafe { &mut *mock };
        // SAFETY: `buffer` is valid for `buffer_size` readable bytes.
        let bytes = unsafe { slice::from_raw_parts(buffer.cast::<u8>(), buffer_size) };
        st.set_info_bytes = bytes.to_vec();
        EfiStatus::SUCCESS
    }

    unsafe extern "efiapi" fn mock_efi_close(this: *mut raw::FileProtocol) -> EfiStatus {
        let mock = this.cast::<MockEfiFile>();
        // SAFETY: `this` points to `MockEfiFile.protocol` at offset 0.
        unsafe {
            (*mock).close_calls += 1;
        }
        EfiStatus::SUCCESS
    }

    unsafe extern "efiapi" fn mock_efi_delete(this: *mut raw::FileProtocol) -> EfiStatus {
        let mock = this.cast::<MockEfiFile>();
        // SAFETY: `this` points to `MockEfiFile.protocol` at offset 0.
        unsafe {
            (*mock).delete_calls += 1;
        }
        EfiStatus::SUCCESS
    }

    #[test]
    fn restore_file_end_to_end_on_mock_efi_file_protocol() {
        assert_eq!(offset_of!(MockEfiFile, protocol), 0);

        let mut proto = raw::FileProtocol::stub();
        proto.read = mock_efi_read;
        proto.write = mock_efi_write;
        proto.get_info = mock_efi_get_info;
        proto.set_info = mock_efi_set_info;
        proto.close = mock_efi_close;
        proto.delete = mock_efi_delete;

        let orig_payload = vec![0x4D, 0x5A, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let orig_create = [0xA1u8; EFI_TIME_SIZE];
        let orig_mod = [0xB2u8; EFI_TIME_SIZE];
        let boot_access = [0x55u8; EFI_TIME_SIZE];

        let boot_cell = UnsafeCell::new(MockEfiFile {
            protocol: proto,
            data: vec![0xEE; 4],
            read_pos: 0,
            written: Vec::new(),
            info_bytes: make_file_info_buf(
                4,
                4096,
                [0x01u8; EFI_TIME_SIZE],
                boot_access,
                [0x03u8; EFI_TIME_SIZE],
                FileAttr::ARCHIVE,
                &[b'b' as u16, 0],
            )
            .into_vec(),
            set_info_bytes: Vec::new(),
            close_calls: 0,
            delete_calls: 0,
        });
        let orig_cell = UnsafeCell::new(MockEfiFile {
            protocol: proto,
            data: orig_payload.clone(),
            read_pos: 0,
            written: Vec::new(),
            info_bytes: make_file_info_buf(
                orig_payload.len() as u64,
                4096,
                orig_create,
                [0xCCu8; EFI_TIME_SIZE],
                orig_mod,
                FileAttr::SYSTEM,
                &[b'o' as u16, 0],
            )
            .into_vec(),
            set_info_bytes: Vec::new(),
            close_calls: 0,
            delete_calls: 0,
        });

        {
            // SAFETY: Both `UnsafeCell<MockEfiFile>` values stay live until
            // after `boot_file` and `orig_file` drop at the end of this block.
            let mut boot_file =
                unsafe { File::from_raw(boot_cell.get().cast::<raw::FileProtocol>()) };
            let mut orig_file =
                unsafe { File::from_raw(orig_cell.get().cast::<raw::FileProtocol>()) };

            assert_eq!(restore_file(&mut boot_file, &mut orig_file), EfiStatus::SUCCESS);
            // `orig_file.delete()` clears handle so Drop will NOT call Close.
            assert!(orig_file.is_null());
            assert!(!boot_file.is_null());
        }

        // SAFETY: Both `File` handles have been dropped; exclusive access.
        unsafe {
            let b = &*boot_cell.get();
            let o = &*orig_cell.get();
            assert_eq!(b.written, orig_payload);
            assert_eq!(&b.set_info_bytes[CREATE_TIME_OFF..CREATE_TIME_END], &orig_create);
            assert_eq!(&b.set_info_bytes[40..56], &boot_access);
            assert_eq!(&b.set_info_bytes[MOD_TIME_OFF..MOD_TIME_END], &orig_mod);
            assert_eq!(b.close_calls, 1);
            assert_eq!(b.delete_calls, 0);
            assert_eq!(o.delete_calls, 1);
            assert_eq!(o.close_calls, 0);
        }
    }

    #[test]
    fn place_hooks_with_scans_mapped_pe_and_writes_without_aliasing() {
        // 4-byte-aligned `lfanew = 0x44`, decoy pattern in `.data` (must be
        // skipped by `skip_data = true`), real pattern in `.text` (`CNT_CODE`)
        // at offset `0x320`:
        //   match = 0x320, rip = 0x320 + 10 = 0x32A, target = 0x380 -> disp = +0x56.
        const IMG_LEN: usize = 0x400;
        let mut pe = SyntheticPeBuilder::new(IMG_LEN, 0x44);
        let decoy = make_load_pe_img_pattern(0x10);
        pe.add_section(
            b".data",
            0x200,
            0x100,
            SectionCharacteristics::CNT_INIT_DATA | SectionCharacteristics::MEM_READ,
            &decoy,
        );

        let mut text = vec![0x90u8; 0x100];
        let pat = make_load_pe_img_pattern(0x56);
        text[0x20..0x20 + pat.len()].copy_from_slice(&pat);
        // Distinct prologue sentinel bytes at target offset 0x380 (= text[0x80..0x8E]).
        let sentinel: [u8; STUB_SIZE] = [
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24,
        ];
        text[0x80..0x80 + STUB_SIZE].copy_from_slice(&sentinel);
        pe.add_section(
            b".text",
            0x300,
            0x100,
            SectionCharacteristics::CNT_CODE | SectionCharacteristics::MEM_EXECUTE,
            &text,
        );

        let raw_vec = pe.build();
        let mut arr = [0u8; IMG_LEN];
        arr.copy_from_slice(&raw_vec);
        let backing = AlignedBacking::new(arr);
        let base = backing.as_mut_ptr();
        let detour: *const u8 = ptr::without_provenance(0x0000_0001_8000_ABCD);

        // Positive case: finds 0x380 (skipping `.data` decoy) and writes the
        // 14-byte jump stub directly through `target` without Miri aliasing UB.
        let installed_target: Cell<*mut u8> = Cell::new(ptr::null_mut());
        let stat = unsafe {
            place_hooks_with(base, IMG_LEN, detour, |target, dt| {
                assert_eq!(dt, detour);
                installed_target.set(target);
                let stub = encode_stub(dt.addr());
                // SAFETY: `place_hooks_with` dropped `&[u8]` strictly before
                // calling this closure and verified 14 bytes in bounds.
                ptr::copy_nonoverlapping(stub.as_ptr(), target, STUB_SIZE);
            })
        };
        assert_eq!(stat, EfiStatus::SUCCESS);
        // SAFETY: `0x380` is in bounds of `backing`.
        assert_eq!(installed_target.get(), unsafe { base.add(0x380) });
        assert_eq!(
            backing.read_slice_copy(0x380, STUB_SIZE),
            encode_stub(detour.addr()).to_vec()
        );
        // Neighboring bytes remain undisturbed.
        assert_eq!(backing.read_slice_copy(0x37F, 1), vec![0x90]);
        assert_eq!(backing.read_slice_copy(0x380 + STUB_SIZE, 1), vec![0x90]);

        // Negative displacement boundary: target at exact `IMG_LEN - STUB_SIZE`
        // (`0x3F2`) succeeds, whereas `IMG_LEN - STUB_SIZE + 1` (`0x3F3`, only
        // 13 bytes remaining) is rejected with `NOT_FOUND` without installing.
        let mut pe_edge = SyntheticPeBuilder::new(IMG_LEN, 0x44);
        let mut edge_text = vec![0x90u8; 0x100];
        // match at 0x320, rip = 0x32A; target 0x3F3 -> disp = +0xC9 (OOB by 1 byte).
        let oob_pat = make_load_pe_img_pattern(0xC9);
        edge_text[0x20..0x20 + oob_pat.len()].copy_from_slice(&oob_pat);
        pe_edge.add_section(
            b".text",
            0x300,
            0x100,
            SectionCharacteristics::CNT_CODE | SectionCharacteristics::MEM_EXECUTE,
            &edge_text,
        );
        let mut edge_vec = pe_edge.build();
        assert_eq!(find_load_pe_img_offset(&edge_vec), None);

        // Positive repair: reduce displacement by 1 (`0xC8` -> target `0x3F2`,
        // exact 14 bytes remaining).
        edge_vec[0x326..0x32A].copy_from_slice(&0xC8i32.to_le_bytes());
        assert_eq!(find_load_pe_img_offset(&edge_vec), Some(IMG_LEN - STUB_SIZE));

        // Null base, zero size, non-PE bytes, and data-only pattern all return
        // `NOT_FOUND` without invoking `install_hook`.
        let calls = Cell::new(0usize);
        // SAFETY: Null base and zero size are rejected before dereference.
        unsafe {
            assert_eq!(
                place_hooks_with(ptr::null_mut(), IMG_LEN, detour, |_, _| {
                    calls.set(calls.get() + 1);
                }),
                EfiStatus::NOT_FOUND
            );
            assert_eq!(
                place_hooks_with(base, 0, detour, |_, _| {
                    calls.set(calls.get() + 1);
                }),
                EfiStatus::NOT_FOUND
            );
        }
        let non_pe = AlignedBacking::new([0xCCu8; 64]);
        // SAFETY: `non_pe` is a live 64-byte allocation.
        unsafe {
            assert_eq!(
                place_hooks_with(non_pe.as_mut_ptr(), 64, detour, |_, _| {
                    calls.set(calls.get() + 1);
                }),
                EfiStatus::NOT_FOUND
            );
        }
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn load_pe_image_detour_with_winload_match_and_non_match_lifecycle() {
        let mut winload_path: Vec<u16> = "\\Windows\\System32\\winload.efi\0"
            .encode_utf16()
            .collect();
        let mut file_info = BlFileInfo {
            pad: [0x5Au8; 24],
            raw_file_name: winload_path.as_mut_ptr(),
        };
        let mut out_img: *mut u8 = ptr::null_mut();
        let mut out_img_size: u32 = 0;
        let mut a5: u64 = 0x55;
        let mut a6: u32 = 0x66;
        let mut a7: u32 = 0x77;
        let fake_winload_base: *mut u8 = ptr::without_provenance_mut(0x0000_0001_2000_0000);

        // Case A: matches `winload.efi` and `winload::place_hooks` succeeds.
        let events_a: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        let logged_a: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        let passed_img_a: Cell<*mut u8> = Cell::new(ptr::null_mut());
        // SAFETY: `file_info` and `out_img` point to live aligned locals.
        let ret_a = unsafe {
            load_pe_image_detour_with(
                &raw mut file_info,
                -42,
                &raw mut out_img,
                &raw mut out_img_size,
                &raw mut a5,
                &raw mut a6,
                &raw mut a7,
                8,
                9,
                10,
                11,
                12,
                13,
                14,
                15,
                || events_a.borrow_mut().push("disable"),
                |fi, p2, p_img, p_sz, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15| {
                    events_a.borrow_mut().push("call_orig");
                    assert!(!fi.is_null());
                    assert_eq!(p2, -42);
                    assert_eq!((p8, p9, p10, p11, p12, p13, p14, p15), (8, 9, 10, 11, 12, 13, 14, 15));
                    // SAFETY: Out-slots point to live aligned locals.
                    ptr::write(p_img, fake_winload_base);
                    ptr::write(p_sz, 0x20_0000);
                    assert_eq!(ptr::read(p5), 0x55);
                    assert_eq!(ptr::read(p6), 0x66);
                    assert_eq!(ptr::read(p7), 0x77);
                    0x1234_5678_9ABC_DEF0
                },
                |loaded| {
                    events_a.borrow_mut().push("place_winload");
                    passed_img_a.set(loaded);
                    EfiStatus::SUCCESS
                },
                |msg| {
                    events_a.borrow_mut().push("log");
                    assert_eq!(msg, LOG_WINLOAD_HOOKS_OK);
                    logged_a.borrow_mut().push("ok");
                },
                || events_a.borrow_mut().push("enable"),
            )
        };
        assert_eq!(ret_a, 0x1234_5678_9ABC_DEF0);
        assert_eq!(passed_img_a.get(), fake_winload_base);
        assert_eq!(
            events_a.borrow().as_slice(),
            &["disable", "call_orig", "place_winload", "log"]
        );
        assert_eq!(logged_a.borrow().as_slice(), &["ok"]);

        // Case B: matches `winload.efi` and `winload::place_hooks` fails ->
        // logs failure message and does NOT re-enable the hook.
        let events_b: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        // SAFETY: `file_info` and `out_img` remain valid.
        let ret_b = unsafe {
            load_pe_image_detour_with(
                &raw mut file_info,
                1,
                &raw mut out_img,
                &raw mut out_img_size,
                &raw mut a5,
                &raw mut a6,
                &raw mut a7,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                || events_b.borrow_mut().push("disable"),
                |_, _, _, _, _, _, _, _, _, _, _, _, _, _, _| {
                    events_b.borrow_mut().push("call_orig");
                    0xC000_0001
                },
                |_| {
                    events_b.borrow_mut().push("place_winload");
                    EfiStatus::NOT_FOUND
                },
                |msg| {
                    events_b.borrow_mut().push("log");
                    assert_eq!(msg, LOG_WINLOAD_HOOKS_FAILED);
                },
                || events_b.borrow_mut().push("enable"),
            )
        };
        assert_eq!(ret_b, 0xC000_0001);
        assert_eq!(
            events_b.borrow().as_slice(),
            &["disable", "call_orig", "place_winload", "log"]
        );

        // Case C: matches `winload.efi` with null `img` out-pointer -> does not
        // dereference null, skips `place_winload`, logs failure, no re-enable.
        let events_c: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        // SAFETY: `file_info` is valid; null `img` is explicitly checked.
        let ret_c = unsafe {
            load_pe_image_detour_with(
                &raw mut file_info,
                2,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                || events_c.borrow_mut().push("disable"),
                |_, _, _, _, _, _, _, _, _, _, _, _, _, _, _| {
                    events_c.borrow_mut().push("call_orig");
                    7
                },
                |_| {
                    events_c.borrow_mut().push("place_winload");
                    EfiStatus::SUCCESS
                },
                |msg| {
                    events_c.borrow_mut().push("log");
                    assert_eq!(msg, LOG_WINLOAD_HOOKS_FAILED);
                },
                || events_c.borrow_mut().push("enable"),
            )
        };
        assert_eq!(ret_c, 7);
        assert_eq!(events_c.borrow().as_slice(), &["disable", "call_orig", "log"]);

        // Case D: non-matching filename, wrong-case `"WINLOAD.EFI"`, null
        // `file_info`, and null `raw_file_name` all re-enable the hook.
        let mut other_path: Vec<u16> = "\\Windows\\System32\\bootres.dll\0"
            .encode_utf16()
            .collect();
        let mut upper_path: Vec<u16> = "\\Windows\\System32\\WINLOAD.EFI\0"
            .encode_utf16()
            .collect();
        let mut other_fi = BlFileInfo {
            pad: [0; 24],
            raw_file_name: other_path.as_mut_ptr(),
        };
        let mut upper_fi = BlFileInfo {
            pad: [0; 24],
            raw_file_name: upper_path.as_mut_ptr(),
        };
        let mut null_name_fi = BlFileInfo::zeroed();

        let non_match_ptrs: [*mut BlFileInfo; 4] = [
            &raw mut other_fi,
            &raw mut upper_fi,
            &raw mut null_name_fi,
            ptr::null_mut(),
        ];

        for (idx, fi_ptr) in non_match_ptrs.into_iter().enumerate() {
            let events_d: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
            // SAFETY: Each pointer is either null or points to a live local `BlFileInfo`.
            let ret_d = unsafe {
                load_pe_image_detour_with(
                    fi_ptr,
                    idx as i32,
                    &raw mut out_img,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    || events_d.borrow_mut().push("disable"),
                    |_, _, _, _, _, _, _, _, _, _, _, _, _, _, _| {
                        events_d.borrow_mut().push("call_orig");
                        0x100 + idx as u64
                    },
                    |_| {
                        events_d.borrow_mut().push("place_winload");
                        EfiStatus::SUCCESS
                    },
                    |_| events_d.borrow_mut().push("log"),
                    || events_d.borrow_mut().push("enable"),
                )
            };
            assert_eq!(ret_d, 0x100 + idx as u64);
            assert_eq!(
                events_d.borrow().as_slice(),
                &["disable", "call_orig", "enable"]
            );
        }
    }

    struct DropWitness<'a> {
        label: &'static str,
        events: &'a RefCell<Vec<&'static str>>,
    }

    impl Drop for DropWitness<'_> {
        fn drop(&mut self) {
            self.events.borrow_mut().push(self.label);
        }
    }

    #[test]
    fn start_hooked_and_restore_and_start_hooked_orchestration_and_retention() {
        // 1. `start_hooked_with` happy path and each error short-circuit.
        let s_events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        let stat = start_hooked_with(
            |path| {
                assert_eq!(path, BOOTMGFW_PATH);
                s_events.borrow_mut().push("build_path");
                Some(vec![0x7F, 0xFF, 0x04, 0x00])
            },
            |dp| {
                assert_eq!(dp, &[0x7F, 0xFF, 0x04, 0x00]);
                s_events.borrow_mut().push("load_image");
                Ok(0x42usize)
            },
            |img| {
                assert_eq!(*img, 0x42);
                s_events.borrow_mut().push("place_hooks");
                EfiStatus::SUCCESS
            },
            |img| {
                assert_eq!(*img, 0x42);
                s_events.borrow_mut().push("start_image");
                EfiStatus::SUCCESS
            },
        );
        assert_eq!(stat, EfiStatus::SUCCESS);
        assert_eq!(
            s_events.borrow().as_slice(),
            &["build_path", "load_image", "place_hooks", "start_image"]
        );

        assert_eq!(
            start_hooked_with::<usize, _, _, _, _>(
                |_| None,
                |_| panic!("load_image must not run on missing device path"),
                |_| panic!("place_hooks must not run"),
                |_| panic!("start_image must not run"),
            ),
            EfiStatus::OUT_OF_RESOURCES
        );
        assert_eq!(
            start_hooked_with::<usize, _, _, _, _>(
                |_| Some(vec![0x7F, 0xFF, 0x04, 0x00]),
                |_| Err(EfiStatus::NO_MEDIA),
                |_| panic!("place_hooks must not run on load failure"),
                |_| panic!("start_image must not run"),
            ),
            EfiStatus::NO_MEDIA
        );
        assert_eq!(
            start_hooked_with(
                |_| Some(vec![0x7F, 0xFF, 0x04, 0x00]),
                |_| Ok(1usize),
                |_| EfiStatus::NOT_FOUND,
                |_| panic!("start_image must not run when place_hooks fails"),
            ),
            EfiStatus::NOT_FOUND
        );

        // 2. `restore_and_start_hooked_with` closes both file handles strictly
        //    BEFORE invoking `start()` (enforcing flush before LoadImage and no
        //    post-ExitBootServices Drop).
        let r_events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        let r_stat = restore_and_start_hooked_with(
            |path, mode, attr| {
                assert_eq!(mode, FileMode::ALL);
                assert_eq!(attr, FileAttr::FILE_SYSTEM);
                if path == ORIG_BOOTMGFW_PATH {
                    r_events.borrow_mut().push("open_orig");
                    Ok(DropWitness {
                        label: "drop_orig",
                        events: &r_events,
                    })
                } else {
                    assert_eq!(path, BOOTMGFW_PATH);
                    r_events.borrow_mut().push("open_boot");
                    Ok(DropWitness {
                        label: "drop_boot",
                        events: &r_events,
                    })
                }
            },
            |boot, orig| {
                assert_eq!(boot.label, "drop_boot");
                assert_eq!(orig.label, "drop_orig");
                r_events.borrow_mut().push("restore");
                EfiStatus::SUCCESS
            },
            || {
                r_events.borrow_mut().push("start");
                EfiStatus::SUCCESS
            },
        );
        assert_eq!(r_stat, EfiStatus::SUCCESS);
        assert_eq!(
            r_events.borrow().as_slice(),
            &[
                "open_orig",
                "open_boot",
                "restore",
                "drop_boot",
                "drop_orig",
                "start",
            ]
        );

        // Missing orig -> returns NOT_FOUND without opening boot_file or starting.
        let e_orig: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        assert_eq!(
            restore_and_start_hooked_with::<(), _, _, _>(
                |path, _, _| {
                    assert_eq!(path, ORIG_BOOTMGFW_PATH);
                    e_orig.borrow_mut().push("open_orig_fail");
                    Err(EfiStatus::ABORTED)
                },
                |_, _| panic!("restore must not run"),
                || panic!("start must not run"),
            ),
            EfiStatus::NOT_FOUND
        );
        assert_eq!(e_orig.borrow().as_slice(), &["open_orig_fail"]);

        // Missing boot -> drops orig_file and returns NOT_FOUND without starting.
        let e_boot: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        assert_eq!(
            restore_and_start_hooked_with(
                |path, _, _| {
                    if path == ORIG_BOOTMGFW_PATH {
                        e_boot.borrow_mut().push("open_orig");
                        Ok(DropWitness {
                            label: "drop_orig",
                            events: &e_boot,
                        })
                    } else {
                        assert_eq!(path, BOOTMGFW_PATH);
                        e_boot.borrow_mut().push("open_boot_fail");
                        Err(EfiStatus::NO_MEDIA)
                    }
                },
                |_, _| panic!("restore must not run"),
                || panic!("start must not run"),
            ),
            EfiStatus::NOT_FOUND
        );
        assert_eq!(
            e_boot.borrow().as_slice(),
            &["open_orig", "open_boot_fail", "drop_orig"]
        );

        // Restore failure -> drops both handles and propagates status without starting.
        let e_res: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        assert_eq!(
            restore_and_start_hooked_with(
                |path, _, _| {
                    let label = if path == ORIG_BOOTMGFW_PATH {
                        "drop_orig"
                    } else {
                        "drop_boot"
                    };
                    Ok(DropWitness {
                        label,
                        events: &e_res,
                    })
                },
                |_, _| {
                    e_res.borrow_mut().push("restore_fail");
                    EfiStatus::OUT_OF_RESOURCES
                },
                || panic!("start must not run on restore failure"),
            ),
            EfiStatus::OUT_OF_RESOURCES
        );
        assert_eq!(
            e_res.borrow().as_slice(),
            &["restore_fail", "drop_boot", "drop_orig"]
        );

        // Non-invoked opaque function-pointer retention witnesses for production
        // entry points (converts signature-pinned fn pointers to `*const ()`
        // before nullness observation to avoid `useless_ptr_null_checks`).
        let start_fn: unsafe fn() -> EfiStatus = start_hooked;
        let restore_start_fn: unsafe fn() -> EfiStatus = restore_and_start_hooked;
        let detour_fn: LoadPeImgFn = load_pe_image_detour;
        assert!(!black_box(start_fn as *const ()).is_null());
        assert!(!black_box(restore_start_fn as *const ()).is_null());
        assert!(!black_box(detour_fn as *const ()).is_null());
    }

    #[test]
    fn load_pe_image_detour_with_embedded_nul_and_post_call_orig_file_info_mutation() {
        // 1. Embedded-NUL filename witnesses (matching `winload`'s coverage):
        //    - NUL splitting `"winload.efi"` (`"winl\0oad.efi\0"`) must NOT match.
        //    - NUL preceding `"winload.efi"` (`"boot\0\\winload.efi\0"`) must NOT match.
        //    Both must re-enable the hook without calling `place_winload` or `log_msg`.
        let mut split_nul: Vec<u16> = vec![
            b'w' as u16,
            b'i' as u16,
            b'n' as u16,
            b'l' as u16,
            0x0000,
            b'o' as u16,
            b'a' as u16,
            b'd' as u16,
            b'.' as u16,
            b'e' as u16,
            b'f' as u16,
            b'i' as u16,
            0x0000,
        ];
        let mut hidden_after_nul: Vec<u16> = vec![
            b'b' as u16,
            b'o' as u16,
            b'o' as u16,
            b't' as u16,
            0x0000,
            b'\\' as u16,
            b'w' as u16,
            b'i' as u16,
            b'n' as u16,
            b'l' as u16,
            b'o' as u16,
            b'a' as u16,
            b'd' as u16,
            b'.' as u16,
            b'e' as u16,
            b'f' as u16,
            b'i' as u16,
            0x0000,
        ];
        let mut out_img: *mut u8 = ptr::without_provenance_mut(0x9000);

        for (idx, buf) in [&mut split_nul, &mut hidden_after_nul].into_iter().enumerate() {
            let mut fi = BlFileInfo {
                pad: [idx as u8; 24],
                raw_file_name: buf.as_mut_ptr(),
            };
            let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
            // SAFETY: `fi` and `out_img` are live aligned locals with NUL-terminated UTF-16 name.
            let ret = unsafe {
                load_pe_image_detour_with(
                    &raw mut fi,
                    idx as i32,
                    &raw mut out_img,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    || events.borrow_mut().push("disable"),
                    |_, _, _, _, _, _, _, _, _, _, _, _, _, _, _| {
                        events.borrow_mut().push("call_orig");
                        0x200 + idx as u64
                    },
                    |_| {
                        events.borrow_mut().push("place_winload");
                        EfiStatus::SUCCESS
                    },
                    |_| events.borrow_mut().push("log"),
                    || events.borrow_mut().push("enable"),
                )
            };
            assert_eq!(ret, 0x200 + idx as u64);
            assert_eq!(
                events.borrow().as_slice(),
                &["disable", "call_orig", "enable"]
            );
        }

        // Positive control for NUL termination: `"\\Windows\\System32\\winload.efi\0extra\0"`
        // matches before the first NUL and leaves the hook disabled.
        let mut trailing_after_nul: Vec<u16> = "\\Windows\\System32\\winload.efi\0extra\0"
            .encode_utf16()
            .collect();
        let mut fi_pos = BlFileInfo {
            pad: [0u8; 24],
            raw_file_name: trailing_after_nul.as_mut_ptr(),
        };
        let events_pos: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        // SAFETY: `fi_pos` and `out_img` are live aligned locals.
        let ret_pos = unsafe {
            load_pe_image_detour_with(
                &raw mut fi_pos,
                3,
                &raw mut out_img,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                || events_pos.borrow_mut().push("disable"),
                |_, _, _, _, _, _, _, _, _, _, _, _, _, _, _| {
                    events_pos.borrow_mut().push("call_orig");
                    0x203
                },
                |loaded| {
                    assert_eq!(loaded, out_img);
                    events_pos.borrow_mut().push("place_winload");
                    EfiStatus::SUCCESS
                },
                |msg| {
                    assert_eq!(msg, LOG_WINLOAD_HOOKS_OK);
                    events_pos.borrow_mut().push("log");
                },
                || events_pos.borrow_mut().push("enable"),
            )
        };
        assert_eq!(ret_pos, 0x203);
        assert_eq!(
            events_pos.borrow().as_slice(),
            &["disable", "call_orig", "place_winload", "log"]
        );

        // 2. Post-`call_orig` `file_info` mutation witness (matching `winload`):
        //    Case A: `file_info.raw_file_name` starts null and `*img` starts null;
        //    `call_orig` populates both to `"\\Windows\\System32\\winload.efi\0"`
        //    and `late_img_val`. Proves `file_info` is inspected strictly AFTER
        //    `call_orig` returns.
        let file_info_cell = UnsafeCell::new(BlFileInfo::zeroed());
        let mut late_name: Vec<u16> = "\\Windows\\System32\\winload.efi\0"
            .encode_utf16()
            .collect();
        let late_name_ptr = late_name.as_mut_ptr();
        let mut late_backing = [0x5Au8; 8];
        let late_img_val = late_backing.as_mut_ptr();
        let out_img_cell = UnsafeCell::new(ptr::null_mut::<u8>());

        let events_mut_a: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        let observed_img: Cell<*mut u8> = Cell::new(ptr::null_mut());
        // SAFETY: `file_info_cell` and `out_img_cell` live through the call and
        // are mutated solely via raw pointers inside `call_orig` before post-call
        // inspection.
        let ret_mut_a = unsafe {
            load_pe_image_detour_with(
                file_info_cell.get(),
                4,
                out_img_cell.get(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                || events_mut_a.borrow_mut().push("disable"),
                |fi, _, p_img, _, _, _, _, _, _, _, _, _, _, _, _| {
                    events_mut_a.borrow_mut().push("call_orig");
                    // SAFETY: `fi` and `p_img` derive from `UnsafeCell::get`.
                    ptr::addr_of_mut!((*fi).raw_file_name).write(late_name_ptr);
                    ptr::write(p_img, late_img_val);
                    0xD4
                },
                |loaded| {
                    events_mut_a.borrow_mut().push("place_winload");
                    observed_img.set(loaded);
                    EfiStatus::SUCCESS
                },
                |msg| {
                    assert_eq!(msg, LOG_WINLOAD_HOOKS_OK);
                    events_mut_a.borrow_mut().push("log");
                },
                || events_mut_a.borrow_mut().push("enable"),
            )
        };
        assert_eq!(ret_mut_a, 0xD4);
        assert_eq!(observed_img.get(), late_img_val);
        assert_eq!(
            events_mut_a.borrow().as_slice(),
            &["disable", "call_orig", "place_winload", "log"]
        );

        //    Case B: `file_info.raw_file_name` starts matching `"winload.efi"`,
        //    then `call_orig` replaces it with `"bootres.dll"`. Proves the detour
        //    does not cache the pre-call filename and re-enables the hook.
        let mut other_name: Vec<u16> = "\\Windows\\System32\\bootres.dll\0"
            .encode_utf16()
            .collect();
        let other_name_ptr = other_name.as_mut_ptr();
        let file_info_cell_b = UnsafeCell::new(BlFileInfo {
            pad: [0u8; 24],
            raw_file_name: late_name_ptr,
        });
        let events_mut_b: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        // SAFETY: `file_info_cell_b` and `out_img_cell` live through the call.
        let ret_mut_b = unsafe {
            load_pe_image_detour_with(
                file_info_cell_b.get(),
                5,
                out_img_cell.get(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                || events_mut_b.borrow_mut().push("disable"),
                |fi, _, _, _, _, _, _, _, _, _, _, _, _, _, _| {
                    events_mut_b.borrow_mut().push("call_orig");
                    // SAFETY: `fi` derives from `UnsafeCell::get`.
                    ptr::addr_of_mut!((*fi).raw_file_name).write(other_name_ptr);
                    0xD5
                },
                |_| {
                    events_mut_b.borrow_mut().push("place_winload");
                    EfiStatus::SUCCESS
                },
                |_| events_mut_b.borrow_mut().push("log"),
                || events_mut_b.borrow_mut().push("enable"),
            )
        };
        assert_eq!(ret_mut_b, 0xD5);
        assert_eq!(
            events_mut_b.borrow().as_slice(),
            &["disable", "call_orig", "enable"]
        );
    }

    /// `EFI_OPEN_PROTOCOL_GET_PROTOCOL` attribute (`UefiSpec.h`).
    const EFI_OPEN_PROTOCOL_GET_PROTOCOL: u32 = 0x0000_0002;

    struct MockIbProtoDb {
        install_calls: usize,
        install_status: EfiStatus,
        last_install_interface_type: u32,
        installed_handle: crate::efi::Handle,
        installed_guid: Option<raw::Guid>,
        installed_interface: *mut c_void,
        open_calls: usize,
        uninstall_calls: usize,
        bootmgfw_handle: crate::efi::Handle,
        bootmgfw_loaded_info: *mut raw::LoadedImageProtocol,
        handle_proto_calls: usize,
        last_handle_proto_handle: crate::efi::Handle,
    }

    static MOCK_IB_PROTO_DB: SyncCell<*mut MockIbProtoDb> = SyncCell::new(ptr::null_mut());

    struct MockIbHookState {
        calls: usize,
        last_handle: crate::efi::Handle,
        installed_target: *mut u8,
        detour: *const u8,
    }

    static MOCK_IB_HOOK_STATE: SyncCell<*mut MockIbHookState> = SyncCell::new(ptr::null_mut());

    /// Resets the `ib-payload` hand-off protocol static and test mock pointers.
    ///
    /// # Safety
    /// Caller must hold `crate::efi::test_sync::EfiTestGuard`.
    unsafe fn reset_ib_handoff_statics_for_test() {
        // SAFETY: Serialized exclusively by `EfiTestGuard`.
        unsafe {
            ptr::write(
                IB_BOOTMGFW_HOOK_PROTO.get(),
                IbBootmgfwHookProtocol {
                    hook_bootmgfw: ib_hook_bootmgfw,
                },
            );
            ptr::write(MOCK_IB_PROTO_DB.get(), ptr::null_mut());
            ptr::write(MOCK_IB_HOOK_STATE.get(), ptr::null_mut());
        }
    }

    struct IbTestGuard {
        _efi_guard: crate::efi::test_sync::EfiTestGuard,
    }

    impl IbTestGuard {
        fn acquire() -> Self {
            let guard = crate::efi::test_sync::EfiTestGuard::acquire();
            // SAFETY: `guard` exclusively serializes access to `IB_*` statics.
            unsafe {
                reset_ib_handoff_statics_for_test();
            }
            Self { _efi_guard: guard }
        }
    }

    impl Drop for IbTestGuard {
        fn drop(&mut self) {
            // SAFETY: `self._efi_guard` remains held throughout `drop`.
            unsafe {
                reset_ib_handoff_statics_for_test();
            }
        }
    }

    unsafe extern "efiapi" fn mock_ib_install_protocol_interface(
        handle: *mut crate::efi::Handle,
        protocol: *const raw::Guid,
        interface_type: u32,
        interface: *mut c_void,
    ) -> EfiStatus {
        // SAFETY: Serialized by `IbTestGuard`; `MOCK_IB_PROTO_DB` points to a
        // live `UnsafeCell<MockIbProtoDb>` for the duration of this test call.
        let db_ptr = unsafe { ptr::read(MOCK_IB_PROTO_DB.get()) };
        assert!(!db_ptr.is_null());
        assert!(!handle.is_null());
        assert!(!protocol.is_null());
        // SAFETY: Exclusive access serialized by `IbTestGuard`.
        unsafe {
            let db = &mut *db_ptr;
            db.install_calls += 1;
            db.last_install_interface_type = interface_type;
            if db.install_status.is_ok() {
                db.installed_handle = ptr::read(handle);
                db.installed_guid = Some(ptr::read(protocol));
                db.installed_interface = interface;
            }
            db.install_status
        }
    }

    unsafe extern "efiapi" fn mock_ib_open_protocol(
        handle: crate::efi::Handle,
        protocol: *const raw::Guid,
        interface: *mut *mut c_void,
        _agent_handle: crate::efi::Handle,
        _controller_handle: crate::efi::Handle,
        attributes: u32,
    ) -> EfiStatus {
        assert_eq!(attributes, EFI_OPEN_PROTOCOL_GET_PROTOCOL);
        assert!(!protocol.is_null());
        assert!(!interface.is_null());
        // SAFETY: Serialized by `IbTestGuard`.
        let db_ptr = unsafe { ptr::read(MOCK_IB_PROTO_DB.get()) };
        assert!(!db_ptr.is_null());
        // SAFETY: Exclusive access serialized by `IbTestGuard`.
        unsafe {
            let db = &mut *db_ptr;
            db.open_calls += 1;
            let requested = ptr::read(protocol);
            if db.installed_handle == handle && db.installed_guid == Some(requested) {
                ptr::write(interface, db.installed_interface);
                EfiStatus::SUCCESS
            } else {
                ptr::write(interface, ptr::null_mut());
                raw::EFI_UNSUPPORTED
            }
        }
    }

    unsafe extern "efiapi" fn mock_ib_uninstall_protocol_interface(
        handle: crate::efi::Handle,
        protocol: *const raw::Guid,
        interface: *mut c_void,
    ) -> EfiStatus {
        assert!(!protocol.is_null());
        // SAFETY: Serialized by `IbTestGuard`.
        let db_ptr = unsafe { ptr::read(MOCK_IB_PROTO_DB.get()) };
        assert!(!db_ptr.is_null());
        // SAFETY: Exclusive access serialized by `IbTestGuard`.
        unsafe {
            let db = &mut *db_ptr;
            db.uninstall_calls += 1;
            let requested = ptr::read(protocol);
            if db.installed_handle == handle
                && db.installed_guid == Some(requested)
                && db.installed_interface == interface
            {
                db.installed_handle = ptr::null_mut();
                db.installed_guid = None;
                db.installed_interface = ptr::null_mut();
                EfiStatus::SUCCESS
            } else {
                EfiStatus::NOT_FOUND
            }
        }
    }

    unsafe extern "efiapi" fn mock_ib_handle_protocol(
        handle: crate::efi::Handle,
        protocol: *const raw::Guid,
        interface: *mut *mut c_void,
    ) -> EfiStatus {
        assert!(!protocol.is_null());
        assert!(!interface.is_null());
        // SAFETY: Serialized by `IbTestGuard`.
        let db_ptr = unsafe { ptr::read(MOCK_IB_PROTO_DB.get()) };
        assert!(!db_ptr.is_null());
        // SAFETY: Exclusive access serialized by `IbTestGuard`.
        unsafe {
            let db = &mut *db_ptr;
            db.handle_proto_calls += 1;
            db.last_handle_proto_handle = handle;
            if ptr::read(protocol) == raw::LOADED_IMAGE_PROTOCOL_GUID
                && handle == db.bootmgfw_handle
                && !db.bootmgfw_loaded_info.is_null()
            {
                ptr::write(interface, db.bootmgfw_loaded_info.cast::<c_void>());
                EfiStatus::SUCCESS
            } else {
                ptr::write(interface, ptr::null_mut());
                raw::EFI_UNSUPPORTED
            }
        }
    }

    /// Host-safe `IbHookBootmgfwFn` exercising `ib_hook_bootmgfw_with` ->
    /// `Image::base_addr`/`Image::size` -> `place_hooks_with` on a synthetic
    /// `bootmgfw.efi` PE buffer without invoking CPL-0 `CR0.WP` instructions.
    unsafe extern "efiapi" fn mock_ib_hook_bootmgfw_host(
        image_handle: crate::efi::Handle,
    ) -> EfiStatus {
        // SAFETY: Serialized by `IbTestGuard`; `MOCK_IB_HOOK_STATE` points to
        // a live `UnsafeCell<MockIbHookState>` for the duration of this test.
        let state_ptr = unsafe { ptr::read(MOCK_IB_HOOK_STATE.get()) };
        assert!(!state_ptr.is_null());
        ib_hook_bootmgfw_with(image_handle, |img| {
            // SAFETY: Exclusive access serialized by `IbTestGuard`.
            let detour = unsafe {
                let st = &mut *state_ptr;
                st.calls += 1;
                st.last_handle = img.handle();
                st.detour
            };
            let Ok(base) = img.base_addr() else {
                return EfiStatus::NOT_FOUND;
            };
            let Ok(size_u64) = img.size() else {
                return EfiStatus::NOT_FOUND;
            };
            let Ok(size) = usize::try_from(size_u64) else {
                return EfiStatus::NOT_FOUND;
            };
            // SAFETY: Test fixture registers a live `AlignedBacking` PE buffer
            // in `LoadedImageProtocol`.
            unsafe {
                place_hooks_with(base, size, detour, |target, dt| {
                    (*state_ptr).installed_target = target;
                    let stub = encode_stub(dt.addr());
                    ptr::copy_nonoverlapping(stub.as_ptr(), target, STUB_SIZE);
                })
            }
        })
    }

    #[test]
    fn ib_handoff_arm_installs_protocol_and_handles_null_and_error_paths() {
        let _guard = IbTestGuard::acquire();

        let owner_handle: crate::efi::Handle = ptr::without_provenance_mut(0x1B00_10AD);
        let non_matching_handle: crate::efi::Handle = ptr::without_provenance_mut(0xB007_0001);
        let non_pe_backing = AlignedBacking::new([0xCCu8; 64]);
        let mut non_matching_info = raw::LoadedImageProtocol::zeroed();
        non_matching_info.revision = raw::EFI_LOADED_IMAGE_PROTOCOL_REVISION;
        non_matching_info.image_base = non_pe_backing.as_mut_ptr().cast::<c_void>();
        non_matching_info.image_size = 64;
        let info_cell = UnsafeCell::new(non_matching_info);

        let db_cell = UnsafeCell::new(MockIbProtoDb {
            install_calls: 0,
            install_status: EfiStatus::SUCCESS,
            last_install_interface_type: u32::MAX,
            installed_handle: ptr::null_mut(),
            installed_guid: None,
            installed_interface: ptr::null_mut(),
            open_calls: 0,
            uninstall_calls: 0,
            bootmgfw_handle: non_matching_handle,
            bootmgfw_loaded_info: info_cell.get(),
            handle_proto_calls: 0,
            last_handle_proto_handle: ptr::null_mut(),
        });
        // SAFETY: Serialized by `_guard`; cleared on drop.
        unsafe {
            ptr::write(MOCK_IB_PROTO_DB.get(), db_cell.get());
        }

        // Negative control 1: uninitialized (null) BootServices returns NOT_FOUND
        // without calling `install_protocol_interface`.
        // SAFETY: Serialized by `_guard`; null BootServices is explicitly rejected.
        assert_eq!(unsafe { arm_ib_chainload_hook() }, EfiStatus::NOT_FOUND);
        // SAFETY: Serialized by `_guard`.
        assert_eq!(unsafe { (*db_cell.get()).install_calls }, 0);

        let mut stub_bs = raw::BootServices::stub();
        stub_bs.install_protocol_interface = mock_ib_install_protocol_interface;
        stub_bs.handle_protocol = mock_ib_handle_protocol;
        let bs_cell = UnsafeCell::new(stub_bs);
        let mut stub_st = raw::SystemTable::zeroed();
        stub_st.boot_services = bs_cell.get();
        let st_cell = UnsafeCell::new(stub_st);

        // Negative control 2: null `image_handle` with live BootServices returns
        // NOT_FOUND rather than allocating an anonymous handle.
        // SAFETY: Serialized by `_guard`; `st_cell` and `bs_cell` live through test.
        unsafe {
            crate::efi::init_tables(ptr::null_mut(), st_cell.get());
            assert_eq!(arm_ib_chainload_hook(), EfiStatus::NOT_FOUND);
            assert_eq!((*db_cell.get()).install_calls, 0);
        }

        // Negative control 3: null protocol pointer in `arm_ib_chainload_hook_with`
        // returns NOT_FOUND without calling `install_protocol_interface`.
        // SAFETY: Serialized by `_guard`.
        unsafe {
            assert_eq!(
                arm_ib_chainload_hook_with(bs_cell.get(), owner_handle, ptr::null_mut()),
                EfiStatus::NOT_FOUND
            );
            assert_eq!((*db_cell.get()).install_calls, 0);
        }

        // Negative control 4: Boot Services `install_protocol_interface` error is
        // propagated verbatim without recording an installed protocol.
        // SAFETY: Serialized by `_guard`.
        unsafe {
            crate::efi::init_tables(owner_handle, st_cell.get());
            (*db_cell.get()).install_status = EfiStatus::OUT_OF_RESOURCES;
            assert_eq!(arm_ib_chainload_hook(), EfiStatus::OUT_OF_RESOURCES);
            assert_eq!((*db_cell.get()).install_calls, 1);
            assert!((*db_cell.get()).installed_guid.is_none());
            (*db_cell.get()).install_status = EfiStatus::SUCCESS;
        }

        // Positive control: `arm_ib_chainload_hook` installs `IB_BOOTMGFW_HOOK_PROTO`
        // on `owner_handle` with `IB_BOOTMGFW_HOOK_GUID` and `EFI_NATIVE_INTERFACE`.
        // SAFETY: Serialized by `_guard`; `st_cell` and `bs_cell` are live.
        let stat = unsafe { arm_ib_chainload_hook() };
        assert_eq!(stat, EfiStatus::SUCCESS);

        // SAFETY: Serialized by `_guard`; `db_cell` and `IB_BOOTMGFW_HOOK_PROTO` are live.
        let installed_proto = unsafe {
            let db = &*db_cell.get();
            assert_eq!(db.install_calls, 2);
            assert_eq!(db.last_install_interface_type, EFI_NATIVE_INTERFACE);
            assert_eq!(db.installed_handle, owner_handle);
            assert_eq!(db.installed_guid, Some(IB_BOOTMGFW_HOOK_GUID));
            assert_eq!(
                db.installed_interface,
                IB_BOOTMGFW_HOOK_PROTO.get().cast::<c_void>()
            );
            let proto = ptr::read(db.installed_interface.cast::<IbBootmgfwHookProtocol>());
            assert!(ptr::fn_addr_eq(
                proto.hook_bootmgfw,
                ib_hook_bootmgfw as IbHookBootmgfwFn
            ));
            proto
        };

        // Invoke the real production `ib_hook_bootmgfw` callback on a synthetic
        // handle backed by non-PE bytes (so `place_hooks` queries `LoadedImageProtocol`
        // and returns `NOT_FOUND` cleanly without touching CPL-0 `CR0.WP`).
        // SAFETY: Serialized by `_guard`; `non_matching_info` and `non_pe_backing` are live.
        let real_cb_stat = unsafe { (installed_proto.hook_bootmgfw)(non_matching_handle) };
        assert_eq!(real_cb_stat, EfiStatus::NOT_FOUND);
        // SAFETY: Serialized by `_guard`.
        unsafe {
            let db = &*db_cell.get();
            assert!(db.handle_proto_calls >= 1);
            assert_eq!(db.last_handle_proto_handle, non_matching_handle);
        }

        // Non-invoked function-pointer retention witnesses for production `ib-payload` entrypoints.
        let arm_fn: unsafe fn() -> EfiStatus = arm_ib_chainload_hook;
        let hook_fn: IbHookBootmgfwFn = ib_hook_bootmgfw;
        assert!(!black_box(arm_fn as *const ()).is_null());
        assert!(!black_box(hook_fn as *const ()).is_null());
    }

    #[test]
    fn ib_handoff_open_invoke_hooks_synthetic_bootmgfw_and_uninstalls() {
        let _guard = IbTestGuard::acquire();

        // Build a scannable synthetic `bootmgfw.efi` PE32+ image containing
        // `sig::LOAD_PE_IMG` in `.text` (matching at 0x320 -> target 0x380).
        const IMG_LEN: usize = 0x400;
        let mut pe = SyntheticPeBuilder::new(IMG_LEN, 0x44);
        let mut text = vec![0x90u8; 0x100];
        let pat = make_load_pe_img_pattern(0x56);
        text[0x20..0x20 + pat.len()].copy_from_slice(&pat);
        let orig_prologue: [u8; STUB_SIZE] = [
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24,
        ];
        text[0x80..0x80 + STUB_SIZE].copy_from_slice(&orig_prologue);
        pe.add_section(
            b".text",
            0x300,
            0x100,
            SectionCharacteristics::CNT_CODE | SectionCharacteristics::MEM_EXECUTE,
            &text,
        );
        let raw_vec = pe.build();
        let mut arr = [0u8; IMG_LEN];
        arr.copy_from_slice(&raw_vec);
        let bootmgfw_backing = AlignedBacking::new(arr);

        let owner_handle: crate::efi::Handle = ptr::without_provenance_mut(0x1B00_5AFE);
        let bootmgfw_handle: crate::efi::Handle = ptr::without_provenance_mut(0xB007_CAFE);
        let expected_detour: *const u8 = ptr::without_provenance(0x0000_0001_9000_5678);

        let mut loaded_info = raw::LoadedImageProtocol::zeroed();
        loaded_info.revision = raw::EFI_LOADED_IMAGE_PROTOCOL_REVISION;
        loaded_info.image_base = bootmgfw_backing.as_mut_ptr().cast::<c_void>();
        loaded_info.image_size = IMG_LEN as u64;
        let info_cell = UnsafeCell::new(loaded_info);

        let db_cell = UnsafeCell::new(MockIbProtoDb {
            install_calls: 0,
            install_status: EfiStatus::SUCCESS,
            last_install_interface_type: u32::MAX,
            installed_handle: ptr::null_mut(),
            installed_guid: None,
            installed_interface: ptr::null_mut(),
            open_calls: 0,
            uninstall_calls: 0,
            bootmgfw_handle,
            bootmgfw_loaded_info: info_cell.get(),
            handle_proto_calls: 0,
            last_handle_proto_handle: ptr::null_mut(),
        });
        let hook_state_cell = UnsafeCell::new(MockIbHookState {
            calls: 0,
            last_handle: ptr::null_mut(),
            installed_target: ptr::null_mut(),
            detour: expected_detour,
        });

        let mut stub_bs = raw::BootServices::stub();
        stub_bs.install_protocol_interface = mock_ib_install_protocol_interface;
        stub_bs.open_protocol = mock_ib_open_protocol;
        stub_bs.uninstall_protocol_interface = mock_ib_uninstall_protocol_interface;
        stub_bs.handle_protocol = mock_ib_handle_protocol;
        let bs_cell = UnsafeCell::new(stub_bs);
        let mut stub_st = raw::SystemTable::zeroed();
        stub_st.boot_services = bs_cell.get();
        let st_cell = UnsafeCell::new(stub_st);

        let proto_cell = UnsafeCell::new(IbBootmgfwHookProtocol {
            hook_bootmgfw: mock_ib_hook_bootmgfw_host,
        });

        // SAFETY: Serialized by `_guard`; all cells live through this function
        // and `_guard::drop` resets all statics.
        unsafe {
            ptr::write(MOCK_IB_PROTO_DB.get(), db_cell.get());
            ptr::write(MOCK_IB_HOOK_STATE.get(), hook_state_cell.get());
            crate::efi::init_tables(owner_handle, st_cell.get());
        }

        // (a) Payload installs the protocol on `owner_handle` via `install_protocol_interface`.
        // SAFETY: Serialized by `_guard`; `bs_cell` and `proto_cell` are live.
        let arm_stat =
            unsafe { arm_ib_chainload_hook_with(bs_cell.get(), owner_handle, proto_cell.get()) };
        assert_eq!(arm_stat, EfiStatus::SUCCESS);

        // (b) Simulate `ib-loader` between `load_image` and `start_image`:
        //     open `IB_BOOTMGFW_HOOK_GUID` on `owner_handle` and invoke `hook_bootmgfw(bootmgfw_handle)`.
        let hook_guid = IB_BOOTMGFW_HOOK_GUID;
        let mut opened_iface: *mut c_void = ptr::null_mut();
        // SAFETY: Serialized by `_guard`; `bs_cell` is live.
        let open_stat = unsafe {
            let open = ptr::addr_of!((*bs_cell.get()).open_protocol).read();
            open(
                owner_handle,
                &raw const hook_guid,
                &raw mut opened_iface,
                owner_handle,
                ptr::null_mut(),
                EFI_OPEN_PROTOCOL_GET_PROTOCOL,
            )
        };
        assert_eq!(open_stat, EfiStatus::SUCCESS);
        assert_eq!(opened_iface, proto_cell.get().cast::<c_void>());

        // SAFETY: `opened_iface` points to live `proto_cell`.
        let hook_fn = unsafe { ptr::read(opened_iface.cast::<IbBootmgfwHookProtocol>()).hook_bootmgfw };
        // SAFETY: `hook_fn` is `mock_ib_hook_bootmgfw_host` and all fixtures are live.
        let hook_stat = unsafe { hook_fn(bootmgfw_handle) };
        assert_eq!(hook_stat, EfiStatus::SUCCESS);

        // Verify `place_hooks` ran exactly once on `bootmgfw_handle` and patched
        // the exact resolved `ImgpLoadPeImage` target at offset `0x380`.
        // SAFETY: Serialized by `_guard`.
        unsafe {
            let hs = &*hook_state_cell.get();
            assert_eq!(hs.calls, 1);
            assert_eq!(hs.last_handle, bootmgfw_handle);
            assert_eq!(hs.installed_target, bootmgfw_backing.as_mut_ptr().add(0x380));
        }
        assert_eq!(
            bootmgfw_backing.read_slice_copy(0x380, STUB_SIZE),
            encode_stub(expected_detour.addr()).to_vec()
        );
        assert_eq!(bootmgfw_backing.read_slice_copy(0x37F, 1), vec![0x90]);
        assert_eq!(
            bootmgfw_backing.read_slice_copy(0x380 + STUB_SIZE, 1),
            vec![0x90]
        );

        // (c) Simulate `ib-loader` uninstalling the protocol before `start_image`:
        //     uninstall succeeds, and a subsequent `open_protocol` fails cleanly.
        // SAFETY: Serialized by `_guard`; `bs_cell` is live.
        let uninstall_stat = unsafe {
            let uninstall = ptr::addr_of!((*bs_cell.get()).uninstall_protocol_interface).read();
            uninstall(owner_handle, &raw const hook_guid, opened_iface)
        };
        assert_eq!(uninstall_stat, EfiStatus::SUCCESS);

        let mut reopen_iface: *mut c_void = ptr::without_provenance_mut(0xDEAD);
        // SAFETY: Serialized by `_guard`; `bs_cell` is live.
        let reopen_stat = unsafe {
            let open = ptr::addr_of!((*bs_cell.get()).open_protocol).read();
            open(
                owner_handle,
                &raw const hook_guid,
                &raw mut reopen_iface,
                owner_handle,
                ptr::null_mut(),
                EFI_OPEN_PROTOCOL_GET_PROTOCOL,
            )
        };
        assert_eq!(reopen_stat, raw::EFI_UNSUPPORTED);
        assert!(reopen_iface.is_null());

        // Second uninstall on already-removed protocol fails with NOT_FOUND.
        // SAFETY: Serialized by `_guard`; `bs_cell` is live.
        let second_uninstall = unsafe {
            let uninstall = ptr::addr_of!((*bs_cell.get()).uninstall_protocol_interface).read();
            uninstall(owner_handle, &raw const hook_guid, opened_iface)
        };
        assert_eq!(second_uninstall, EfiStatus::NOT_FOUND);

        // SAFETY: Serialized by `_guard`.
        unsafe {
            let db = &*db_cell.get();
            assert_eq!(db.install_calls, 1);
            assert_eq!(db.open_calls, 2);
            assert_eq!(db.uninstall_calls, 2);
            assert!(db.installed_guid.is_none());
            assert!(db.installed_interface.is_null());
        }
    }

    #[test]
    fn ib_handoff_propagates_place_hooks_status_and_pins_guid_wire_bytes() {
        let _guard = IbTestGuard::acquire();

        // 1. `ib_hook_bootmgfw_with` forwards the exact `Image` handle and
        //    propagates both success and distinct error statuses verbatim.
        let expected_handle: crate::efi::Handle = ptr::without_provenance_mut(0x5555_AAAA);
        for expected_status in [
            EfiStatus::SUCCESS,
            EfiStatus::NOT_FOUND,
            EfiStatus::ABORTED,
            EfiStatus::OUT_OF_RESOURCES,
        ] {
            let calls = Cell::new(0usize);
            let observed_handle = Cell::new(ptr::null_mut());
            let returned = ib_hook_bootmgfw_with(expected_handle, |img| {
                calls.set(calls.get() + 1);
                observed_handle.set(img.handle());
                expected_status
            });
            assert_eq!(returned, expected_status);
            assert_eq!(calls.get(), 1);
            assert_eq!(observed_handle.get(), expected_handle);
        }

        // 2. Pin `IB_BOOTMGFW_HOOK_GUID` 16-byte UEFI little-endian wire layout
        //    (`4a8b3e12-7c94-4d5f-9a21-6e0f8b4c3d72`) so it stays byte-identical
        //    to `ib-loader`'s `uefi::guid!("4a8b3e12-7c94-4d5f-9a21-6e0f8b4c3d72")`.
        let mut wire = [0u8; 16];
        wire[0..4].copy_from_slice(&IB_BOOTMGFW_HOOK_GUID.data1.to_le_bytes());
        wire[4..6].copy_from_slice(&IB_BOOTMGFW_HOOK_GUID.data2.to_le_bytes());
        wire[6..8].copy_from_slice(&IB_BOOTMGFW_HOOK_GUID.data3.to_le_bytes());
        wire[8..16].copy_from_slice(&IB_BOOTMGFW_HOOK_GUID.data4);
        assert_eq!(
            wire,
            [
                0x12, 0x3e, 0x8b, 0x4a, 0x94, 0x7c, 0x5f, 0x4d, 0x9a, 0x21, 0x6e, 0x0f, 0x8b,
                0x4c, 0x3d, 0x72,
            ]
        );
        assert_eq!(size_of::<IbBootmgfwHookProtocol>(), 8);
        assert_eq!(mem::align_of::<IbBootmgfwHookProtocol>(), 8);
        assert_eq!(offset_of!(IbBootmgfwHookProtocol, hook_bootmgfw), 0);
    }
}
