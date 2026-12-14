//! Windows OS loader (`winload.efi`) Boot Services hook stage for `uefi-boot`.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/winload/winload.hpp` (8 lines)
//! - `reference-hyper-reV/uefi-boot/src/winload/winload.cpp` (45 lines)
//! - `docs/PORTING.md` §3.6 and §5 #74 (`winload` Boot Services hook stage)
//! - `docs/LIFETIMES.tsv` row 62 (`uefi_boot::winload::LOAD_PE_IMAGE_HK`)
//!
//! # Boot-Stage & Provenance Notes
//! - Executes strictly pre-`ExitBootServices` on the single-core BSP while
//!   `winload.efi` loads `hvloader.efi` / `hvloader.dll` via `BlImgLoadPEImageEx`.
//! - [`place_hooks`] safely probes the mapped PE32+ image's `size_of_image`
//!   via bounded unaligned reads, scans for [`crate::sig::LOAD_PE_IMG`] using
//!   [`pe::ImageRef`], drops all shared `&[u8]`/`ImageRef` borrows strictly
//!   before calling [`Hook::create`], and validates that the resolved target
//!   accommodates [`crate::hook::STUB_SIZE`] bytes inside `[img, img + size_of_image)`.
//! - `load_pe_image_detour` disables the hook, forwards all 15 arguments to the
//!   original `LoadPeImgFn`, performs null-safe raw UTF-16 code-unit substring
//!   matching for `"hvloader"` via [`BlFileInfo::name`], and either hands `*img`
//!   (checking `img` non-null) to [`crate::hvloader::place_hooks`] or re-enables
//!   the hook before returning the original status value verbatim.

#[cfg(not(target_arch = "x86_64"))]
compile_error!("uefi-boot::winload is x86_64-only");

use core::mem::{align_of, needs_drop, offset_of, size_of};
use core::ptr;
use core::slice;

use pe::{DataDirectory, DosHeader, FileHeader, ImageRef, NtHeaders, OptionalHeader64};

use crate::efi::SyncCell;
use crate::efi::status::EfiStatus;
use crate::hook::load_pe_img::{BlFileInfo, LoadPeImgFn};
use crate::hook::{self, Hook};
use crate::sig;

/// Active `winload.efi` `BlImgLoadPEImageEx` inline hook
/// (`(anon)::load_pe_image_hk` in `uefi-boot/src/winload/winload.cpp:9`,
/// `docs/LIFETIMES.tsv` row 62).
static LOAD_PE_IMAGE_HK: SyncCell<Option<Hook>> = SyncCell::new(None);

/// Case-sensitive UTF-16 code-unit needle matching `L"hvloader"`
/// (`uefi-boot/src/winload/winload.cpp:22`).
pub const HVLOADER_SUBSTR: [u16; 8] = [
    b'h' as u16,
    b'v' as u16,
    b'l' as u16,
    b'o' as u16,
    b'a' as u16,
    b'd' as u16,
    b'e' as u16,
    b'r' as u16,
];

/// Bundles the 15 raw arguments passed to `BlImgLoadPEImageEx` ([`LoadPeImgFn`])
/// for forwarding through [`load_pe_image_detour_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadPeImgArgs {
    pub file_info: *mut BlFileInfo,
    pub a2: i32,
    pub img: *mut *mut u8,
    pub img_size: *mut u32,
    pub a5: *mut u64,
    pub a6: *mut u32,
    pub a7: *mut u32,
    pub a8: u64,
    pub a9: u64,
    pub a10: u64,
    pub a11: u64,
    pub a12: u64,
    pub a13: u64,
    pub a14: u64,
    pub a15: u64,
}

/// Returns `true` if `haystack` contains `needle` as a contiguous raw UTF-16
/// code-unit subsequence (exact, case-sensitive, matching C++
/// `wstring_view::contains`).
///
/// An empty `needle` always matches (`true`). Preserves arbitrary `u16` code
/// units (including unpaired surrogates) without UTF-8 conversion.
#[must_use]
#[inline]
pub fn utf16_contains(haystack: &[u16], needle: &[u16]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// Returns `true` if `name` contains the case-sensitive UTF-16 substring
/// `"hvloader"` ([`HVLOADER_SUBSTR`]).
#[must_use]
#[inline]
pub fn is_hvloader_name(name: &[u16]) -> bool {
    utf16_contains(name, &HVLOADER_SUBSTR)
}

/// Safely probes the mapped PE32+ image size (`OptionalHeader64::size_of_image`)
/// from raw image base pointer `img` using bounded unaligned reads without
/// forming aligned header references.
///
/// Returns `None` if `img` is null, fails DOS/NT/PE32+ header validation,
/// declares an undersized or inconsistent optional header, or produces an
/// overflowing or undersized `size_of_image`.
///
/// # Safety
/// - If `img` is null, returns `None` without dereferencing.
/// - If `img` is non-null, `[img, img + size_of::<DosHeader>())` must be
///   readable initialized bytes within one live allocation, and if the DOS
///   header is valid with `lfanew >= size_of::<DosHeader>()`,
///   `[img + lfanew, img + lfanew + NtHeaders::FIXED_SIZE)` must likewise be
///   readable initialized bytes within that same allocation with no concurrent
///   writes.
unsafe fn probe_mapped_pe_image_size(img: *const u8) -> Option<usize> {
    if img.is_null() {
        return None;
    }

    img.addr().checked_add(size_of::<DosHeader>())?;

    // SAFETY: Caller guarantees non-null `img` spans at least `DosHeader` (64B)
    // of readable initialized bytes; `read_unaligned` requires only alignment 1.
    let dos = unsafe { ptr::read_unaligned(img.cast::<DosHeader>()) };
    if !dos.ok() || dos.lfanew < 0 {
        return None;
    }

    let lfanew = usize::try_from(dos.lfanew).ok()?;
    if lfanew < size_of::<DosHeader>() {
        return None;
    }

    let prefix_end = lfanew.checked_add(NtHeaders::FIXED_SIZE)?;
    if prefix_end > isize::MAX as usize {
        return None;
    }
    img.addr().checked_add(prefix_end)?;

    // SAFETY: Caller guarantees a valid DOS `lfanew` points to initialized
    // readable NT header fixed prefix (`0x88` bytes) within the same mapped
    // image allocation with no concurrent writes.
    let prefix = unsafe {
        ptr::read_unaligned(img.add(lfanew).cast::<[u8; NtHeaders::FIXED_SIZE]>())
    };

    let signature = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
    if signature != NtHeaders::NT_SIGNATURE {
        return None;
    }

    // SAFETY: `prefix` has length `NtHeaders::FIXED_SIZE` (`0x88`), and
    // `FILE_HEADER_OFFSET + size_of::<FileHeader>() == 0x18 <= 0x88`.
    let file_hdr = unsafe {
        ptr::read_unaligned(
            prefix
                .as_ptr()
                .add(NtHeaders::FILE_HEADER_OFFSET)
                .cast::<FileHeader>(),
        )
    };
    let opt_size = usize::from(file_hdr.size_of_optional_header);
    if opt_size < OptionalHeader64::FIXED_SIZE {
        return None;
    }

    let magic_off = NtHeaders::OPTIONAL_HEADER_OFFSET + offset_of!(OptionalHeader64, magic);
    let magic = u16::from_le_bytes([prefix[magic_off], prefix[magic_off + 1]]);
    if magic != OptionalHeader64::HDR64_MAGIC {
        return None;
    }

    let num_dirs_off =
        NtHeaders::OPTIONAL_HEADER_OFFSET + OptionalHeader64::NUMBER_OF_RVA_AND_SIZES_OFFSET;
    let num_dirs = u32::from_le_bytes([
        prefix[num_dirs_off],
        prefix[num_dirs_off + 1],
        prefix[num_dirs_off + 2],
        prefix[num_dirs_off + 3],
    ]);
    let num_dirs_usize = usize::try_from(num_dirs).ok()?;
    let advertised_dir_bytes = num_dirs_usize.checked_mul(size_of::<DataDirectory>())?;
    if advertised_dir_bytes > opt_size - OptionalHeader64::FIXED_SIZE {
        return None;
    }

    let opt_end = lfanew
        .checked_add(NtHeaders::OPTIONAL_HEADER_OFFSET)?
        .checked_add(opt_size)?;

    let size_off = NtHeaders::OPTIONAL_HEADER_OFFSET + offset_of!(OptionalHeader64, size_of_image);
    let size_of_image = u32::from_le_bytes([
        prefix[size_off],
        prefix[size_off + 1],
        prefix[size_off + 2],
        prefix[size_off + 3],
    ]) as usize;

    if size_of_image < opt_end || size_of_image > isize::MAX as usize {
        return None;
    }
    img.addr().checked_add(size_of_image)?;

    Some(size_of_image)
}

/// Probes the mapped PE32+ image at `img`, scans code sections for
/// [`sig::LOAD_PE_IMG`], drops the transient `&[u8]` and [`ImageRef`] borrows
/// before returning, and validates that `[target, target + hook::STUB_SIZE)`
/// lies within `[img, img + size_of_image)`.
///
/// # Safety
/// Caller guarantees `img` is either null or points to a live mapped PE32+
/// image spanning at least `DosHeader` (and, when valid, `size_of_image`
/// initialized readable bytes) with no concurrent writes during the scan.
unsafe fn find_load_pe_img_target(img: *mut u8) -> Option<*mut u8> {
    // SAFETY: Caller upholds mapped-image readability preconditions for `img`.
    let size_of_image = unsafe { probe_mapped_pe_image_size(img.cast_const()) }?;

    // Strictly scope the shared `&[u8]` and `ImageRef` inside this block so
    // all shared references end BEFORE any mutable hook write through `img`.
    let (target_off, sig_bytes, sig_len) = {
        // SAFETY: `probe_mapped_pe_image_size` verified `img` is non-null,
        // `size_of_image <= isize::MAX`, and `img + size_of_image` does not
        // wrap; caller guarantees `[img, img + size_of_image)` is live,
        // initialized, readable, and free of concurrent writes during scan.
        let image_bytes = unsafe { slice::from_raw_parts(img.cast_const(), size_of_image) };
        let image = ImageRef::from_bytes(image_bytes)?;
        let off = sig::LOAD_PE_IMG.find(&image)?;
        let target_end = off.checked_add(hook::STUB_SIZE)?;
        if target_end > size_of_image {
            return None;
        }
        let avail = (image_bytes.len() - off).min(16);
        let mut preview = [0u8; 16];
        preview[..avail].copy_from_slice(&image_bytes[off..off + avail]);
        (off, preview, avail)
    };

    crate::uefi_log!("ib-payload: winload sig offset = 0x{target_off:x}");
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
        crate::uefi_log!("ib-payload: winload sig bytes = {hex_str}");
    }

    // SAFETY: `target_off < target_end <= size_of_image` inside the live
    // mapped image allocation, retaining `img`'s mutable provenance.
    Some(unsafe { img.add(target_off) })
}

/// Injectable core for [`place_hooks`], shared between production and host/Miri
/// unit tests (`docs/PORTING.md` §5 #74).
///
/// Probes `img`, resolves [`sig::LOAD_PE_IMG`] (dropping all shared PE borrows
/// before invoking `install_hook`), and invokes `install_hook(target, detour)`
/// on match. Returns [`EfiStatus::NOT_FOUND`] without calling `install_hook` if
/// `img` is null, invalid, or lacks a valid in-bounds [`sig::LOAD_PE_IMG`] match.
///
/// # Safety
/// - Caller upholds mapped-image readability preconditions for `img` (if non-null).
/// - `install_hook(target, detour)` must be sound for the resolved in-bounds
///   `target` pointer inside `[img, img + size_of_image)`.
pub unsafe fn place_hooks_with(
    img: *mut u8,
    detour: *const u8,
    install_hook: impl FnOnce(*mut u8, *const u8),
) -> EfiStatus {
    // SAFETY: Caller upholds mapped-image readability preconditions for `img`.
    let Some(target) = (unsafe { find_load_pe_img_target(img) }) else {
        return EfiStatus::NOT_FOUND;
    };

    install_hook(target, detour);
    EfiStatus::SUCCESS
}

/// Injectable core for `load_pe_image_detour`, shared between production and
/// host/Miri unit tests (`docs/PORTING.md` §5 #74).
///
/// Exact execution order matching `uefi-boot/src/winload/winload.cpp:17-31`:
/// 1. `disable_hook()`
/// 2. `ret_val = call_orig(args)`
/// 3. Inspect `args.file_info` (null-safe) via [`BlFileInfo::name`] using
///    case-sensitive raw UTF-16 code-unit substring matching for `"hvloader"`
///    ([`HVLOADER_SUBSTR`]):
///    - If matched: if `args.img` is non-null, reads `*args.img` and invokes
///      `on_hvloader(loaded_img)`. Leaves the hook disabled.
///    - Otherwise: invokes `enable_hook()`.
/// 4. Returns `ret_val` verbatim.
///
/// # Safety
/// - If `args.file_info` is non-null, it must point to a live, aligned
///   [`BlFileInfo`] whose `raw_file_name` satisfies [`BlFileInfo::name`]
///   preconditions after `call_orig` returns.
/// - If `args.file_info` matches `"hvloader"` and `args.img` is non-null,
///   `args.img` must point to a live, aligned, initialized `*mut u8` output
///   slot readable after `call_orig` returns.
pub unsafe fn load_pe_image_detour_with(
    args: LoadPeImgArgs,
    disable_hook: impl FnOnce(),
    call_orig: impl FnOnce(LoadPeImgArgs) -> u64,
    on_hvloader: impl FnOnce(*mut u8) -> EfiStatus,
    enable_hook: impl FnOnce(),
) -> u64 {
    disable_hook();

    let ret_val = call_orig(args);

    let matched = if args.file_info.is_null() {
        false
    } else {
        // SAFETY: Caller guarantees non-null `args.file_info` points to a live,
        // aligned `BlFileInfo` with no conflicting `&mut` references after
        // `call_orig` returns.
        let info = unsafe { &*args.file_info };
        // SAFETY: Caller guarantees `info.raw_file_name` is either null or
        // points to valid NUL-terminated UTF-16 storage for this borrow.
        unsafe { info.name() }.is_some_and(is_hvloader_name)
    };

    if matched {
        if !args.img.is_null() {
            // SAFETY: Caller guarantees non-null `args.img` points to a live,
            // aligned, initialized `*mut u8` output slot after `call_orig`.
            let loaded_img = unsafe { ptr::read(args.img) };
            let _ = on_hvloader(loaded_img);
        }
    } else {
        enable_hook();
    }

    ret_val
}

/// `BlImgLoadPEImageEx` inline hook detour installed inside `winload.efi`
/// (`(anon)::load_pe_image_detour` in `uefi-boot/src/winload/winload.cpp:11-32`).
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
    #[cfg(target_os = "uefi")]
    // SAFETY: Executing inside `winload.efi` at CPL 0 where winload's page
    // tables are active and UEFI `ConOut` is unmapped; write directly to COM1
    // without invoking Boot Services.
    unsafe {
        crate::hvloader::com1_write_bytes(b"ib-payload: hvloader detour entered\r\n");
    }

    // SAFETY: Single-core BSP execution during UEFI Boot Services.
    let Some(hk) = (unsafe { ptr::read(LOAD_PE_IMAGE_HK.get()) }) else {
        return 0;
    };
    let target_ptr = hk.target();
    if target_ptr.is_null() {
        return 0;
    }

    let args = LoadPeImgArgs {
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
    };

    let mut rearmed = false;

    // SAFETY: `hk` was installed by `place_hooks` on a valid `LoadPeImgFn`
    // entry point; single-core BSP execution guarantees no concurrent hook
    // mutations; `args` carry the live Boot Library parameters.
    let ret_val = unsafe {
        load_pe_image_detour_with(
            args,
            || {
                // SAFETY: `hk` targets a live mapped `winload.efi` function
                // entry with CPL 0 `CR0.WP` preconditions upheld on BSP.
                hk.disable();
            },
            |a| {
                #[cfg(target_os = "uefi")]
                {
                    let mut name_buf = [0u8; 64];
                    let mut name_len = 0usize;
                    let pre_match = if a.file_info.is_null() {
                        false
                    } else {
                        // SAFETY: Windows OS loader passes a live, aligned
                        // `BlFileInfo` whose `raw_file_name` (when non-null) is
                        // NUL-terminated UTF-16.
                        let info = &*a.file_info;
                        info.name().is_some_and(|name| {
                            let take = name.len().min(name_buf.len());
                            let mut i = 0usize;
                            while i < take {
                                let u = name[i];
                                name_buf[i] = if (0x20..=0x7E).contains(&u) {
                                    u as u8
                                } else {
                                    b'.'
                                };
                                i += 1;
                            }
                            name_len = take;
                            is_hvloader_name(name)
                        })
                    };
                    // SAFETY: CPL 0 COM1 diagnostic log under winload page tables.
                    crate::hvloader::com1_write_bytes(b"ib-payload: hvloader match = ");
                    crate::hvloader::com1_write_bytes(if pre_match { b"true" } else { b"false" });
                    if let Ok(name_str) = core::str::from_utf8(&name_buf[..name_len]) {
                        crate::hvloader::com1_write_bytes(b" (");
                        crate::hvloader::com1_write_bytes(name_str.as_bytes());
                        crate::hvloader::com1_write_bytes(b")\r\n");
                    } else {
                        crate::hvloader::com1_write_bytes(b"\r\n");
                    }
                }
                // SAFETY: `target_ptr` is non-null and points to the restored
                // original `LoadPeImgFn` entry (`hk.disable()` just ran).
                let orig: LoadPeImgFn = core::mem::transmute::<*mut u8, LoadPeImgFn>(target_ptr);
                let status = orig(
                    a.file_info,
                    a.a2,
                    a.img,
                    a.img_size,
                    a.a5,
                    a.a6,
                    a.a7,
                    a.a8,
                    a.a9,
                    a.a10,
                    a.a11,
                    a.a12,
                    a.a13,
                    a.a14,
                    a.a15,
                );
                #[cfg(target_os = "uefi")]
                // SAFETY: CPL 0 COM1 diagnostic log under winload page tables.
                crate::hvloader::com1_write_hex_line(
                    b"ib-payload: hvloader orig load -> ",
                    status as usize,
                );
                status
            },
            |loaded_img| {
                #[cfg(feature = "stage1-only")]
                let status = {
                    let _ = loaded_img;
                    EfiStatus::SUCCESS
                };
                #[cfg(not(feature = "stage1-only"))]
                // SAFETY: Single-core BSP execution during UEFI Boot Services;
                // `loaded_img` is the mapped `hvloader` base returned by
                // `BlImgLoadPEImageEx` (or null, which `hvloader::place_hooks`
                // rejects with `EfiStatus::NOT_FOUND`).
                let status = crate::hvloader::place_hooks(loaded_img);
                #[cfg(target_os = "uefi")]
                {
                    // SAFETY: CPL 0 COM1 diagnostic log under winload page tables.
                    crate::hvloader::com1_write_hex_line(
                        b"ib-payload: hvloader hooks -> ",
                        status.value(),
                    );
                    if status.is_ok() {
                        crate::hvloader::com1_write_bytes(b"ib-payload: stages complete\r\n");
                    }
                }
                status
            },
            || {
                rearmed = true;
                // SAFETY: `hk` targets a live mapped `winload.efi` function
                // entry with CPL 0 `CR0.WP` preconditions upheld on BSP.
                hk.enable();
            },
        )
    };

    if !rearmed {
        // SAFETY: `hvloader` has been processed once; write the saved original
        // bytes back to `winload.efi`'s `BlImgLoadPEImageEx` site and clear
        // `LOAD_PE_IMAGE_HK` so `winload.efi` returns to its unmodified state.
        unsafe {
            hk.disable();
            ptr::write(LOAD_PE_IMAGE_HK.get(), None);
        }
        #[cfg(target_os = "uefi")]
        // SAFETY: CPL 0 COM1 diagnostic log under winload page tables.
        unsafe {
            crate::hvloader::com1_write_bytes(b"ib-payload: restored winload bytes\r\n");
        }
    }

    ret_val
}

/// Scans the mapped `winload.efi` PE32+ image for [`sig::LOAD_PE_IMG`] and
/// installs the inline [`LoadPeImgFn`] hook redirecting to
/// `load_pe_image_detour` (`winload::place_hooks` in
/// `uefi-boot/src/winload/winload.cpp:35-45`).
///
/// Returns [`EfiStatus::NOT_FOUND`] without modifying `LOAD_PE_IMAGE_HK` if
/// `img` is null, does not begin with a valid mapped PE32+ image, does not
/// contain [`sig::LOAD_PE_IMG`], or resolves to a target outside
/// `[img, img + size_of_image - hook::STUB_SIZE]`.
///
/// # Safety
/// - Must execute single-core on the BSP during UEFI Boot Services with no
///   concurrent accesses to `LOAD_PE_IMAGE_HK` or the mapped `winload.efi`
///   image.
/// - If `img` is non-null, it must point to a live mapped PE32+ image with
///   valid read/write provenance spanning at least `DosHeader`, the declared
///   NT headers (when valid), and `OptionalHeader64::size_of_image` bytes.
/// - All [`Hook::create`] / [`crate::arch::write_protected`] CPL 0 `CR0.WP`
///   and code-patching quiescence preconditions must hold when the signature
///   matches.
pub unsafe fn place_hooks(img: *mut u8) -> EfiStatus {
    let detour: LoadPeImgFn = load_pe_image_detour;
    let detour_ptr = (detour as *const ()).cast::<u8>();

    // SAFETY: Caller upholds mapped-image readability, single-core BSP access
    // to `LOAD_PE_IMAGE_HK`, and `Hook::create` CPL 0 `CR0.WP` preconditions.
    // `find_load_pe_img_target` drops `&[u8]` and `ImageRef` before invoking
    // the closure and guarantees `[target, target + hook::STUB_SIZE)` lies
    // inside `[img, img + size_of_image)`.
    unsafe {
        place_hooks_with(img, detour_ptr, |target, detour_addr| {
            // SAFETY: Single-core BSP execution; `[target, target + STUB_SIZE)`
            // lies inside the mapped `winload.efi` image with no active shared
            // references, and CPL 0 `CR0.WP` preconditions hold.
            let hk = Hook::create(target, detour_addr);
            ptr::write(LOAD_PE_IMAGE_HK.get(), Some(hk));
        })
    }
}

// Compile-time UTF-16 needle, ABI signature, and carrier layout pins.
const _: () = {
    const EXPECTED_HVLOADER: [u16; 8] = [
        0x0068, // 'h'
        0x0076, // 'v'
        0x006C, // 'l'
        0x006F, // 'o'
        0x0061, // 'a'
        0x0064, // 'd'
        0x0065, // 'e'
        0x0072, // 'r'
    ];

    assert!(HVLOADER_SUBSTR.len() == 8);
    let mut i = 0usize;
    while i < 8 {
        assert!(HVLOADER_SUBSTR[i] == EXPECTED_HVLOADER[i]);
        i += 1;
    }

    assert!(align_of::<LoadPeImgArgs>() == 8);
    assert!(!needs_drop::<LoadPeImgArgs>());

    // Pin exact production entry point and detour ABI signatures.
    let _: unsafe fn(*mut u8) -> EfiStatus = place_hooks;
    let _: LoadPeImgFn = load_pe_image_detour;
};

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::{Cell, RefCell, UnsafeCell};

    use pe::{DataDirectories, SectionCharacteristics, SectionHeader};

    use super::*;

    #[repr(align(8))]
    struct AlignedImageBacking<const N: usize>(UnsafeCell<[u8; N]>);

    impl<const N: usize> AlignedImageBacking<N> {
        fn from_slice(bytes: &[u8]) -> Self {
            assert_eq!(bytes.len(), N);
            let mut arr = [0u8; N];
            arr.copy_from_slice(bytes);
            Self(UnsafeCell::new(arr))
        }

        fn as_mut_ptr(&self) -> *mut u8 {
            self.0.get().cast::<u8>()
        }

        fn snapshot(&self) -> [u8; N] {
            let mut out = [0u8; N];
            let base = self.0.get().cast::<u8>().cast_const();
            let mut i = 0usize;
            while i < N {
                // SAFETY: `self.0` holds `N` initialized bytes accessed solely
                // through raw pointers derived from `UnsafeCell::get`.
                out[i] = unsafe { ptr::read(base.add(i)) };
                i += 1;
            }
            out
        }
    }

    /// Minimal synthetic PE32+ image builder with configurable 4-byte-aligned
    /// `lfanew` and optional compact optional header size.
    struct SyntheticPeBuilder {
        buf: Vec<u8>,
        lfanew: usize,
        size_of_optional_header: u16,
        number_of_rva_and_sizes: u32,
        sections: Vec<SectionHeader>,
    }

    impl SyntheticPeBuilder {
        fn new(image_size: usize, lfanew: usize) -> Self {
            Self {
                buf: vec![0u8; image_size],
                lfanew,
                size_of_optional_header: size_of::<OptionalHeader64>() as u16,
                number_of_rva_and_sizes: DataDirectory::COUNT as u32,
                sections: Vec::new(),
            }
        }

        fn compact(image_size: usize, lfanew: usize) -> Self {
            Self {
                buf: vec![0u8; image_size],
                lfanew,
                size_of_optional_header: OptionalHeader64::FIXED_SIZE as u16,
                number_of_rva_and_sizes: 0,
                sections: Vec::new(),
            }
        }

        fn write_struct<T: Copy>(&mut self, offset: usize, val: &T) {
            let len = size_of::<T>();
            let dst = &mut self.buf[offset..offset + len];
            // SAFETY: `dst` has exact length `size_of::<T>()` and
            // `write_unaligned` requires only alignment 1.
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
            let image_len = self.buf.len() as u32;
            let num_sections = self.sections.len() as u16;
            let opt_size = self.size_of_optional_header;
            let num_dirs = self.number_of_rva_and_sizes;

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
                    number_of_sections: num_sections,
                    time_date_stamp: 0,
                    pointer_to_symbol_table: 0,
                    number_of_symbols: 0,
                    size_of_optional_header: opt_size,
                    characteristics: 0x0022,
                },
                optional_hdr: OptionalHeader64 {
                    magic: OptionalHeader64::HDR64_MAGIC,
                    major_linker_version: 14,
                    minor_linker_version: 0,
                    size_of_code: 0x300,
                    size_of_initialized_data: 0x100,
                    size_of_uninitialized_data: 0,
                    address_of_entry_point: 0x200,
                    base_of_code: 0x200,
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
                    size_of_image: image_len,
                    size_of_headers: 0x200,
                    check_sum: 0,
                    subsystem: 10,
                    dll_characteristics: 0,
                    size_of_stack_reserve: 0x10_0000,
                    size_of_stack_commit: 0x1000,
                    size_of_heap_reserve: 0x10_0000,
                    size_of_heap_commit: 0x1000,
                    loader_flags: 0,
                    number_of_rva_and_sizes: num_dirs,
                    data_dirs: DataDirectories::default(),
                },
            };

            let write_len = (NtHeaders::OPTIONAL_HEADER_OFFSET + usize::from(opt_size))
                .min(size_of::<NtHeaders>());
            let mut raw_nt = [0u8; size_of::<NtHeaders>()];
            // SAFETY: `raw_nt` has exact length `size_of::<NtHeaders>()`.
            unsafe {
                ptr::write_unaligned(raw_nt.as_mut_ptr().cast::<NtHeaders>(), nt);
            }
            self.buf[self.lfanew..self.lfanew + write_len].copy_from_slice(&raw_nt[..write_len]);

            let sec_base = self.lfanew + NtHeaders::OPTIONAL_HEADER_OFFSET + usize::from(opt_size);
            for idx in 0..self.sections.len() {
                let sec = self.sections[idx];
                self.write_struct(sec_base + idx * SectionHeader::SIZE, &sec);
            }

            self.buf
        }
    }

    /// Encodes a 21-byte `sig::LOAD_PE_IMG` match sequence with the supplied
    /// signed 32-bit `call rel32` displacement (`rva_off = 6, rip_off = 10`).
    fn encode_load_pe_img_site(disp32: i32) -> [u8; 21] {
        let d = disp32.to_le_bytes();
        [
            0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+20h], rax
            0xE8, d[0], d[1], d[2], d[3], // call rel32 (rva_off=6, rip_off=10)
            0x8B, 0xD8, // mov ebx, eax
            0xEB, 0x04, // jmp short +4
            0xBB, 0x11, 0x22, 0x33, 0x44, // mov ebx, imm32
            0x48, 0x8B, // mov r64, ...
        ]
    }

    /// Builds a valid 0x600-byte mapped PE32+ image with 4-byte-aligned
    /// `lfanew = 0x44`, a `.data` decoy pattern, and a `.text` pattern at
    /// `match_off` resolving via `disp32`.
    fn build_winload_fixture(match_off: usize, disp32: i32, prologue_off: Option<usize>) -> Vec<u8> {
        let mut builder = SyntheticPeBuilder::new(0x600, 0x44);

        let mut data_sec = vec![0x55u8; 0x100];
        let decoy = encode_load_pe_img_site(0x0000_0020);
        data_sec[0x10..0x10 + decoy.len()].copy_from_slice(&decoy);
        builder.add_section(
            b".data",
            0x200,
            0x100,
            SectionCharacteristics::CNT_INIT_DATA
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_WRITE,
            &data_sec,
        );

        let mut text_sec = vec![0x90u8; 0x300];
        let site = encode_load_pe_img_site(disp32);
        let rel_match = match_off - 0x300;
        text_sec[rel_match..rel_match + site.len()].copy_from_slice(&site);

        if let Some(target_off) = prologue_off {
            let rel_target = target_off - 0x300;
            const PROLOGUE: [u8; hook::STUB_SIZE] = [
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24,
            ];
            text_sec[rel_target..rel_target + hook::STUB_SIZE].copy_from_slice(&PROLOGUE);
            if rel_target > 0 {
                text_sec[rel_target - 1] = 0xAA;
            }
            if rel_target + hook::STUB_SIZE < text_sec.len() {
                text_sec[rel_target + hook::STUB_SIZE] = 0xBB;
            }
        }

        builder.add_section(
            b".text",
            0x300,
            0x300,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ,
            &text_sec,
        );

        builder.build()
    }

    fn utf16_ascii(s: &str) -> Vec<u16> {
        let mut out: Vec<u16> = s.bytes().map(u16::from).collect();
        out.push(0);
        out
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum DetourEvent {
        Disable,
        OrigCall,
        HvloaderPlaceHooks(*mut u8),
        Enable,
    }

    #[test]
    fn utf16_contains_and_hvloader_matching_rules() {
        assert_eq!(
            HVLOADER_SUBSTR,
            [0x0068, 0x0076, 0x006C, 0x006F, 0x0061, 0x0064, 0x0065, 0x0072]
        );

        // Positive controls: exact, path-prefixed, extension-suffixed, and with surrogates.
        assert!(is_hvloader_name(&[
            b'h' as u16,
            b'v' as u16,
            b'l' as u16,
            b'o' as u16,
            b'a' as u16,
            b'd' as u16,
            b'e' as u16,
            b'r' as u16,
        ]));
        let full_path = utf16_ascii("\\Windows\\System32\\hvloader.efi");
        assert!(is_hvloader_name(&full_path[..full_path.len() - 1]));
        let dll_path = utf16_ascii("\\EFI\\Microsoft\\Boot\\hvloader.dll");
        assert!(is_hvloader_name(&dll_path[..dll_path.len() - 1]));

        let with_surrogates: [u16; 11] = [
            0xD800,
            b'h' as u16,
            b'v' as u16,
            b'l' as u16,
            b'o' as u16,
            b'a' as u16,
            b'd' as u16,
            b'e' as u16,
            b'r' as u16,
            0xDFFF,
            0xFFFF,
        ];
        assert!(is_hvloader_name(&with_surrogates));

        // Negative controls: case mismatch, truncation, empty, broken by surrogate.
        for non_match in [
            "",
            "hvl",
            "hvloade",
            "vloader",
            "HVLOADER",
            "Hvloader",
            "hvloadeR",
            "\\Windows\\System32\\HVLOADER.EFI",
            "\\Windows\\System32\\HvLoader.efi",
            "\\Windows\\System32\\winload.efi",
            "\\Windows\\System32\\ntoskrnl.exe",
        ] {
            let units = utf16_ascii(non_match);
            assert!(
                !is_hvloader_name(&units[..units.len() - 1]),
                "unexpected match for {non_match}"
            );
        }

        let broken_surrogate: [u16; 9] = [
            b'h' as u16,
            b'v' as u16,
            b'l' as u16,
            0xD800,
            b'o' as u16,
            b'a' as u16,
            b'd' as u16,
            b'e' as u16,
            b'r' as u16,
        ];
        assert!(!is_hvloader_name(&broken_surrogate));

        // Empty needle semantics match C++ `wstring_view::contains(L"")`.
        assert!(utf16_contains(&[], &[]));
        assert!(utf16_contains(&[0x0041], &[]));
        assert!(!utf16_contains(&[], &[0x0041]));
    }

    #[test]
    fn place_hooks_with_finds_load_pe_img_drops_borrows_and_installs_hook() {
        // 1. Forward displacement (`match_off = 0x320`, `rip = 0x32A`, `target = 0x400`, `disp = +0xD6`).
        let fwd_bytes = build_winload_fixture(0x320, 0x0000_00D6, Some(0x400));
        let fwd_backing = AlignedImageBacking::<0x600>::from_slice(&fwd_bytes);
        let fwd_img = fwd_backing.as_mut_ptr();
        let detour_ptr: *const u8 = ptr::without_provenance(0x0000_0001_8000_4321);
        let expected_stub = hook::encode_stub(detour_ptr.addr());

        let recorded_target = Cell::new(ptr::null_mut::<u8>());
        let recorded_detour = Cell::new(ptr::null::<u8>());
        let install_calls = Cell::new(0usize);

        // SAFETY: `fwd_img` points to a live 0x600-byte mapped PE32+ fixture in `AlignedImageBacking`.
        let status = unsafe {
            place_hooks_with(fwd_img, detour_ptr, |target, detour| {
                install_calls.set(install_calls.get() + 1);
                recorded_target.set(target);
                recorded_detour.set(detour);

                // Writing all 14 stub bytes through `target` directly proves
                // under Miri that `&[u8]`/`ImageRef` ended before `install_hook`
                // and that `target` retained mutable provenance from `fwd_img`.
                let stub = hook::encode_stub(detour.addr());
                let mut i = 0usize;
                while i < hook::STUB_SIZE {
                    // SAFETY: `[target, target + 14)` lies inside `fwd_backing`.
                    ptr::write(target.add(i), stub[i]);
                    i += 1;
                }
            })
        };

        assert_eq!(status, EfiStatus::SUCCESS);
        assert_eq!(install_calls.get(), 1);
        // SAFETY: Offset `0x400` lies within `fwd_backing`.
        assert_eq!(recorded_target.get(), unsafe { fwd_img.add(0x400) });
        assert_eq!(recorded_detour.get(), detour_ptr);

        let snap = fwd_backing.snapshot();
        assert_eq!(snap[0x3FF], 0xAA);
        assert_eq!(&snap[0x400..0x400 + hook::STUB_SIZE], &expected_stub);
        assert_eq!(snap[0x400 + hook::STUB_SIZE], 0xBB);

        // 2. Backward displacement (`match_off = 0x360`, `rip = 0x36A`, `target = 0x310`, `disp = -0x5A`).
        let bwd_bytes = build_winload_fixture(0x360, -0x5A, Some(0x310));
        let bwd_backing = AlignedImageBacking::<0x600>::from_slice(&bwd_bytes);
        let bwd_img = bwd_backing.as_mut_ptr();
        let bwd_target = Cell::new(ptr::null_mut::<u8>());

        // SAFETY: `bwd_img` points to a live 0x600-byte mapped PE32+ fixture.
        let bwd_status = unsafe {
            place_hooks_with(bwd_img, detour_ptr, |target, detour| {
                bwd_target.set(target);
                let stub = hook::encode_stub(detour.addr());
                let mut i = 0usize;
                while i < hook::STUB_SIZE {
                    // SAFETY: `[target, target + 14)` lies inside `bwd_backing`.
                    ptr::write(target.add(i), stub[i]);
                    i += 1;
                }
            })
        };

        assert_eq!(bwd_status, EfiStatus::SUCCESS);
        // SAFETY: Offset `0x310` lies within `bwd_backing`.
        assert_eq!(bwd_target.get(), unsafe { bwd_img.add(0x310) });
        let bwd_snap = bwd_backing.snapshot();
        assert_eq!(bwd_snap[0x30F], 0xAA);
        assert_eq!(&bwd_snap[0x310..0x310 + hook::STUB_SIZE], &expected_stub);
        assert_eq!(bwd_snap[0x310 + hook::STUB_SIZE], 0xBB);

        // 3. Compact PE32+ optional header (`size_of_optional_header = 0x70`, `number_of_rva_and_sizes = 0`).
        let mut compact_builder = SyntheticPeBuilder::compact(0x400, 0x44);
        let mut compact_text = vec![0x90u8; 0x200];
        let compact_site = encode_load_pe_img_site(0x0000_0066); // rip = 0x21A -> target = 0x280
        compact_text[0x10..0x10 + compact_site.len()].copy_from_slice(&compact_site);
        compact_builder.add_section(
            b".text",
            0x200,
            0x200,
            SectionCharacteristics::CNT_CODE | SectionCharacteristics::MEM_EXECUTE,
            &compact_text,
        );
        let compact_bytes = compact_builder.build();
        let compact_backing = AlignedImageBacking::<0x400>::from_slice(&compact_bytes);
        let compact_img = compact_backing.as_mut_ptr();
        let compact_target = Cell::new(ptr::null_mut::<u8>());

        // SAFETY: `compact_img` points to a live 0x400-byte compact PE32+ fixture.
        let compact_status = unsafe {
            place_hooks_with(compact_img, detour_ptr, |target, _| {
                compact_target.set(target);
            })
        };
        assert_eq!(compact_status, EfiStatus::SUCCESS);
        // SAFETY: Offset `0x280` lies within `compact_backing`.
        assert_eq!(compact_target.get(), unsafe { compact_img.add(0x280) });

        // Bounded native-only non-invoked function-pointer retention witness
        // (`AGENTS.md` §4.11): forces native codegen of `place_hooks` and
        // `load_pe_image_detour` without invoking CPL 0 instructions or
        // triggering `useless_ptr_null_checks`.
        #[cfg(not(miri))]
        {
            let public_place_hooks: unsafe fn(*mut u8) -> EfiStatus = place_hooks;
            let public_detour: LoadPeImgFn = load_pe_image_detour;

            let retained_place_hooks: *const () =
                core::hint::black_box(public_place_hooks as *const ());
            let retained_detour: *const () = core::hint::black_box(public_detour as *const ());

            assert!(!retained_place_hooks.is_null());
            assert!(!retained_detour.is_null());
        }
    }

    #[test]
    fn place_hooks_with_rejects_null_malformed_pe_missing_sig_and_oob_target() {
        let detour_ptr: *const u8 = ptr::without_provenance(0x1234_5678);

        // 1. Null image pointer.
        let called = Cell::new(false);
        // SAFETY: Null pointer is checked before any dereference.
        let null_stat = unsafe {
            place_hooks_with(ptr::null_mut(), detour_ptr, |_, _| {
                called.set(true);
            })
        };
        assert_eq!(null_stat, EfiStatus::NOT_FOUND);
        assert!(!called.get());

        // Start from a verified working positive PE fixture and mutate one field per case.
        let base_valid = build_winload_fixture(0x320, 0x0000_00D6, Some(0x400));

        let assert_rejected = |mutated: Vec<u8>, label: &str| {
            let backing = AlignedImageBacking::<0x600>::from_slice(&mutated);
            let hit = Cell::new(false);
            // SAFETY: `backing` holds 0x600 initialized bytes.
            let stat = unsafe {
                place_hooks_with(backing.as_mut_ptr(), detour_ptr, |_, _| {
                    hit.set(true);
                })
            };
            assert_eq!(stat, EfiStatus::NOT_FOUND, "case '{label}' must fail");
            assert!(!hit.get(), "case '{label}' must not call install_hook");
        };

        // 2. Bad DOS magic.
        let mut bad_dos = base_valid.clone();
        bad_dos[0] = b'L';
        assert_rejected(bad_dos, "bad_dos_magic");

        // 3. Negative lfanew.
        let mut neg_lfanew = base_valid.clone();
        neg_lfanew[0x3C..0x40].copy_from_slice(&(-1i32).to_le_bytes());
        assert_rejected(neg_lfanew, "negative_lfanew");

        // 4. Overlapping DOS/NT headers (`lfanew = 0x3C < 0x40`).
        let mut overlap_lfanew = base_valid.clone();
        overlap_lfanew[0x3C..0x40].copy_from_slice(&0x3Ci32.to_le_bytes());
        assert_rejected(overlap_lfanew, "overlapping_lfanew");

        // 5. Bad NT signature.
        let mut bad_nt = base_valid.clone();
        bad_nt[0x44] = b'X';
        assert_rejected(bad_nt, "bad_nt_signature");

        // 6. Bad PE32+ optional magic (PE32 `0x010B` instead of `0x020B`).
        let mut bad_opt_magic = base_valid.clone();
        let magic_off = 0x44 + NtHeaders::OPTIONAL_HEADER_OFFSET;
        bad_opt_magic[magic_off..magic_off + 2].copy_from_slice(&0x010Bu16.to_le_bytes());
        assert_rejected(bad_opt_magic, "bad_pe32_plus_magic");

        // 7. Undersized `size_of_optional_header` (`0x6F < 0x70`).
        let mut small_opt = base_valid.clone();
        let opt_size_off =
            0x44 + NtHeaders::FILE_HEADER_OFFSET + offset_of!(FileHeader, size_of_optional_header);
        small_opt[opt_size_off..opt_size_off + 2].copy_from_slice(&0x006Fu16.to_le_bytes());
        assert_rejected(small_opt, "undersized_optional_header");

        // 8. `number_of_rva_and_sizes` exceeds declared optional header capacity (`17 > 16`).
        let mut bad_num_dirs = base_valid.clone();
        let num_dirs_off =
            0x44 + NtHeaders::OPTIONAL_HEADER_OFFSET + OptionalHeader64::NUMBER_OF_RVA_AND_SIZES_OFFSET;
        bad_num_dirs[num_dirs_off..num_dirs_off + 4].copy_from_slice(&17u32.to_le_bytes());
        assert_rejected(bad_num_dirs, "excess_data_directories");

        // 9. Undersized `size_of_image` (smaller than end of optional header).
        let mut tiny_img_size = base_valid.clone();
        let size_off =
            0x44 + NtHeaders::OPTIONAL_HEADER_OFFSET + offset_of!(OptionalHeader64, size_of_image);
        tiny_img_size[size_off..size_off + 4].copy_from_slice(&0x100u32.to_le_bytes());
        assert_rejected(tiny_img_size, "undersized_size_of_image");

        // 10. Signature present only in `.data`, absent from `.text`.
        let mut no_sig_in_text = base_valid.clone();
        no_sig_in_text[0x320] = 0x90;
        assert_rejected(no_sig_in_text, "missing_sig_in_code_section");

        // 11. Resolved target 1 byte too close to end of image (`0x5F3 + 14 = 0x601 > 0x600`).
        let oob_short = build_winload_fixture(0x320, 0x0000_02C9, None);
        assert_rejected(oob_short, "target_truncated_by_1_byte");

        // Positive boundary control: exact fit (`0x5F2 + 14 = 0x600`).
        let exact_end = build_winload_fixture(0x320, 0x0000_02C8, None);
        let exact_backing = AlignedImageBacking::<0x600>::from_slice(&exact_end);
        let exact_target = Cell::new(ptr::null_mut::<u8>());
        // SAFETY: `exact_backing` holds a valid 0x600-byte PE32+ fixture.
        let exact_stat = unsafe {
            place_hooks_with(exact_backing.as_mut_ptr(), detour_ptr, |target, _| {
                exact_target.set(target);
            })
        };
        assert_eq!(exact_stat, EfiStatus::SUCCESS);
        // SAFETY: Offset `0x5F2` lies within `exact_backing`.
        assert_eq!(exact_target.get(), unsafe { exact_backing.as_mut_ptr().add(0x5F2) });

        // 12. Wrapping negative displacement (`0x32A - 0x400` wraps below 0).
        let wrapped_neg = build_winload_fixture(0x320, -0x400, None);
        assert_rejected(wrapped_neg, "wrapped_negative_target");
    }

    #[test]
    fn detour_with_hvloader_match_disables_calls_orig_and_hooks_hvloader_without_reenable() {
        let mut wide_name = utf16_ascii("\\Windows\\System32\\hvloader.efi");
        // Append extra trailing code units after NUL to confirm termination at first NUL.
        wide_name.extend_from_slice(&[b'X' as u16, b'Y' as u16, 0]);

        let mut file_info = BlFileInfo {
            pad: [0x3Cu8; 24],
            raw_file_name: wide_name.as_mut_ptr(),
        };
        let mut hvloader_dummy = [0u8; 16];
        let expected_hvloader_ptr = hvloader_dummy.as_mut_ptr();

        let mut out_img: *mut u8 = ptr::null_mut();
        let mut out_img_size: u32 = 0x1111_2222;
        let mut out_a5: u64 = 0x5555_6666_7777_8888;
        let mut out_a6: u32 = 0xAAAA_BBBB;
        let mut out_a7: u32 = 0xCCCC_DDDD;

        let input_args = LoadPeImgArgs {
            file_info: &raw mut file_info,
            a2: -42,
            img: &raw mut out_img,
            img_size: &raw mut out_img_size,
            a5: &raw mut out_a5,
            a6: &raw mut out_a6,
            a7: &raw mut out_a7,
            a8: 0x0808_0808_0808_0808,
            a9: 0x0909_0909_0909_0909,
            a10: 0x0A0A_0A0A_0A0A_0A0A,
            a11: 0x0B0B_0B0B_0B0B_0B0B,
            a12: 0x0C0C_0C0C_0C0C_0C0C,
            a13: 0x0D0D_0D0D_0D0D_0D0D,
            a14: 0x0E0E_0E0E_0E0E_0E0E,
            a15: 0x0F0F_0F0F_0F0F_0F0F,
        };

        let events = RefCell::new(Vec::<DetourEvent>::new());
        let captured_args = RefCell::new(None::<LoadPeImgArgs>);
        const EXPECTED_RET: u64 = 0xC000_0001_DEAD_BEEF;

        // SAFETY: `file_info` and `out_img` are live, aligned, and valid for
        // the full duration of `load_pe_image_detour_with`.
        let ret = unsafe {
            load_pe_image_detour_with(
                input_args,
                || {
                    events.borrow_mut().push(DetourEvent::Disable);
                },
                |a| {
                    events.borrow_mut().push(DetourEvent::OrigCall);
                    *captured_args.borrow_mut() = Some(a);
                    // Simulate `BlImgLoadPEImageEx` populating `*img`.
                    // SAFETY: `a.img` points to local `out_img`.
                    ptr::write(a.img, expected_hvloader_ptr);
                    EXPECTED_RET
                },
                |loaded_img| {
                    events
                        .borrow_mut()
                        .push(DetourEvent::HvloaderPlaceHooks(loaded_img));
                    // Return an error status to verify `detour` still returns `EXPECTED_RET`.
                    EfiStatus::NOT_FOUND
                },
                || {
                    events.borrow_mut().push(DetourEvent::Enable);
                },
            )
        };

        assert_eq!(ret, EXPECTED_RET);
        assert_eq!(captured_args.borrow().as_ref(), Some(&input_args));
        assert_eq!(
            *events.borrow(),
            vec![
                DetourEvent::Disable,
                DetourEvent::OrigCall,
                DetourEvent::HvloaderPlaceHooks(expected_hvloader_ptr),
            ]
        );

        // Second match case: surrogate code units surrounding "hvloader" with `*img == null`.
        let mut surrogate_name: [u16; 11] = [
            0xD800,
            b'h' as u16,
            b'v' as u16,
            b'l' as u16,
            b'o' as u16,
            b'a' as u16,
            b'd' as u16,
            b'e' as u16,
            b'r' as u16,
            0xDFFF,
            0x0000,
        ];
        let mut file_info_surrogate = BlFileInfo {
            pad: [0u8; 24],
            raw_file_name: surrogate_name.as_mut_ptr(),
        };
        let mut null_loaded_img: *mut u8 = ptr::null_mut();
        let surrogate_args = LoadPeImgArgs {
            file_info: &raw mut file_info_surrogate,
            img: &raw mut null_loaded_img,
            ..input_args
        };

        events.borrow_mut().clear();
        // SAFETY: `file_info_surrogate` and `null_loaded_img` are live and aligned.
        let ret2 = unsafe {
            load_pe_image_detour_with(
                surrogate_args,
                || events.borrow_mut().push(DetourEvent::Disable),
                |_| {
                    events.borrow_mut().push(DetourEvent::OrigCall);
                    0x42
                },
                |loaded_img| {
                    events
                        .borrow_mut()
                        .push(DetourEvent::HvloaderPlaceHooks(loaded_img));
                    EfiStatus::NOT_FOUND
                },
                || events.borrow_mut().push(DetourEvent::Enable),
            )
        };
        assert_eq!(ret2, 0x42);
        assert_eq!(
            *events.borrow(),
            vec![
                DetourEvent::Disable,
                DetourEvent::OrigCall,
                DetourEvent::HvloaderPlaceHooks(ptr::null_mut()),
            ]
        );
    }

    #[test]
    fn detour_with_non_matching_case_mismatch_and_embedded_nul_reenables_hook() {
        let cases: [(&str, Vec<u16>); 5] = [
            ("ntoskrnl", utf16_ascii("\\Windows\\System32\\ntoskrnl.exe")),
            ("uppercase", utf16_ascii("\\Windows\\System32\\HVLOADER.EFI")),
            ("mixed_case", utf16_ascii("\\Windows\\System32\\Hvloader.efi")),
            (
                "embedded_nul_splits_needle",
                vec![
                    b'h' as u16,
                    b'v' as u16,
                    b'l' as u16,
                    0x0000,
                    b'o' as u16,
                    b'a' as u16,
                    b'd' as u16,
                    b'e' as u16,
                    b'r' as u16,
                    0x0000,
                ],
            ),
            ("empty_string", vec![0x0000]),
        ];

        for (idx, (label, mut name_buf)) in cases.into_iter().enumerate() {
            let mut file_info = BlFileInfo {
                pad: [idx as u8; 24],
                raw_file_name: name_buf.as_mut_ptr(),
            };
            let mut out_img: *mut u8 = ptr::without_provenance_mut(0x9000 + idx);
            let args = LoadPeImgArgs {
                file_info: &raw mut file_info,
                a2: idx as i32,
                img: &raw mut out_img,
                img_size: ptr::null_mut(),
                a5: ptr::null_mut(),
                a6: ptr::null_mut(),
                a7: ptr::null_mut(),
                a8: 1,
                a9: 2,
                a10: 3,
                a11: 4,
                a12: 5,
                a13: 6,
                a14: 7,
                a15: 8,
            };

            let events = RefCell::new(Vec::<DetourEvent>::new());
            let expected_ret = 0x1000u64 + idx as u64;

            // SAFETY: `file_info` and `name_buf` are live, aligned, and NUL-terminated.
            let ret = unsafe {
                load_pe_image_detour_with(
                    args,
                    || events.borrow_mut().push(DetourEvent::Disable),
                    |_| {
                        events.borrow_mut().push(DetourEvent::OrigCall);
                        expected_ret
                    },
                    |loaded_img| {
                        events
                            .borrow_mut()
                            .push(DetourEvent::HvloaderPlaceHooks(loaded_img));
                        EfiStatus::SUCCESS
                    },
                    || events.borrow_mut().push(DetourEvent::Enable),
                )
            };

            assert_eq!(ret, expected_ret, "case '{label}' must return orig value");
            assert_eq!(
                *events.borrow(),
                vec![
                    DetourEvent::Disable,
                    DetourEvent::OrigCall,
                    DetourEvent::Enable,
                ],
                "case '{label}' must re-enable without calling hvloader::place_hooks"
            );
        }
    }

    #[test]
    fn detour_with_null_file_info_null_raw_name_null_img_and_post_orig_mutation() {
        let base_args = LoadPeImgArgs {
            file_info: ptr::null_mut(),
            a2: 7,
            img: ptr::null_mut(),
            img_size: ptr::null_mut(),
            a5: ptr::null_mut(),
            a6: ptr::null_mut(),
            a7: ptr::null_mut(),
            a8: 0,
            a9: 0,
            a10: 0,
            a11: 0,
            a12: 0,
            a13: 0,
            a14: 0,
            a15: 0,
        };

        // Case A: null `file_info` -> safe no-deref, re-enables hook.
        let events = RefCell::new(Vec::<DetourEvent>::new());
        // SAFETY: Null `file_info` and null `img` are handled without dereference.
        let ret_a = unsafe {
            load_pe_image_detour_with(
                base_args,
                || events.borrow_mut().push(DetourEvent::Disable),
                |_| {
                    events.borrow_mut().push(DetourEvent::OrigCall);
                    0xA1
                },
                |p| {
                    events.borrow_mut().push(DetourEvent::HvloaderPlaceHooks(p));
                    EfiStatus::SUCCESS
                },
                || events.borrow_mut().push(DetourEvent::Enable),
            )
        };
        assert_eq!(ret_a, 0xA1);
        assert_eq!(
            *events.borrow(),
            vec![
                DetourEvent::Disable,
                DetourEvent::OrigCall,
                DetourEvent::Enable,
            ]
        );

        // Case B: non-null `file_info` with null `raw_file_name` -> re-enables hook.
        let mut null_name_info = BlFileInfo::zeroed();
        let args_b = LoadPeImgArgs {
            file_info: &raw mut null_name_info,
            ..base_args
        };
        events.borrow_mut().clear();
        // SAFETY: `null_name_info` is live and aligned; `raw_file_name` is null.
        let ret_b = unsafe {
            load_pe_image_detour_with(
                args_b,
                || events.borrow_mut().push(DetourEvent::Disable),
                |_| {
                    events.borrow_mut().push(DetourEvent::OrigCall);
                    0xB2
                },
                |p| {
                    events.borrow_mut().push(DetourEvent::HvloaderPlaceHooks(p));
                    EfiStatus::SUCCESS
                },
                || events.borrow_mut().push(DetourEvent::Enable),
            )
        };
        assert_eq!(ret_b, 0xB2);
        assert_eq!(
            *events.borrow(),
            vec![
                DetourEvent::Disable,
                DetourEvent::OrigCall,
                DetourEvent::Enable,
            ]
        );

        // Case C: matching `"hvloader"` name with null `img` out-parameter ->
        // no null dereference, no `on_hvloader`, and hook stays disabled.
        let mut hv_name = utf16_ascii("\\Windows\\System32\\hvloader.efi");
        let mut hv_info = BlFileInfo {
            pad: [0u8; 24],
            raw_file_name: hv_name.as_mut_ptr(),
        };
        let args_c = LoadPeImgArgs {
            file_info: &raw mut hv_info,
            img: ptr::null_mut(),
            ..base_args
        };
        events.borrow_mut().clear();
        // SAFETY: `hv_info` is live and aligned; null `img` is checked before deref.
        let ret_c = unsafe {
            load_pe_image_detour_with(
                args_c,
                || events.borrow_mut().push(DetourEvent::Disable),
                |_| {
                    events.borrow_mut().push(DetourEvent::OrigCall);
                    0xC3
                },
                |p| {
                    events.borrow_mut().push(DetourEvent::HvloaderPlaceHooks(p));
                    EfiStatus::SUCCESS
                },
                || events.borrow_mut().push(DetourEvent::Enable),
            )
        };
        assert_eq!(ret_c, 0xC3);
        assert_eq!(
            *events.borrow(),
            vec![DetourEvent::Disable, DetourEvent::OrigCall]
        );

        // Case D: `file_info.raw_file_name` and `*img` are populated only inside
        // `call_orig` -> proves inspection happens strictly AFTER `call_orig`.
        let file_info_cell = UnsafeCell::new(BlFileInfo::zeroed());
        let mut late_name = utf16_ascii("hvloader.efi");
        let late_name_ptr = late_name.as_mut_ptr();
        let mut late_backing = [0x5Au8; 8];
        let late_img_val = late_backing.as_mut_ptr();
        let out_img_cell = UnsafeCell::new(ptr::null_mut::<u8>());

        let args_d = LoadPeImgArgs {
            file_info: file_info_cell.get(),
            img: out_img_cell.get(),
            ..base_args
        };
        events.borrow_mut().clear();
        // SAFETY: `file_info_cell` and `out_img_cell` live through the call and
        // are mutated only through their raw pointers inside `call_orig` before
        // `load_pe_image_detour_with` inspects them.
        let ret_d = unsafe {
            load_pe_image_detour_with(
                args_d,
                || events.borrow_mut().push(DetourEvent::Disable),
                |a| {
                    events.borrow_mut().push(DetourEvent::OrigCall);
                    // SAFETY: `a.file_info` and `a.img` come from `UnsafeCell::get`.
                    ptr::addr_of_mut!((*a.file_info).raw_file_name).write(late_name_ptr);
                    ptr::write(a.img, late_img_val);
                    0xD4
                },
                |p| {
                    events.borrow_mut().push(DetourEvent::HvloaderPlaceHooks(p));
                    EfiStatus::SUCCESS
                },
                || events.borrow_mut().push(DetourEvent::Enable),
            )
        };
        assert_eq!(ret_d, 0xD4);
        assert_eq!(
            *events.borrow(),
            vec![
                DetourEvent::Disable,
                DetourEvent::OrigCall,
                DetourEvent::HvloaderPlaceHooks(late_img_val),
            ]
        );
    }
}
