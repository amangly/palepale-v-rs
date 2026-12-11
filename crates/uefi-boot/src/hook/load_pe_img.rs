//! Windows Boot Library file descriptor (`BlFileInfo`) and PE image loader
//! callback ABI (`LoadPeImgFn`) used by `bootmgfw.efi` / `winload.efi` hooks.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/hook/load_pe_img.hpp`
//! - `reference-hyper-reV/vendor/cstd/src/string_view.hpp` (`cstd::wstring_view`
//!   constructor calling `cstd::crt::wcslen` in
//!   `reference-hyper-reV/vendor/cstd/src/crt.hpp` for NUL-terminated UTF-16
//!   code-unit scanning)
//! - `reference-hyper-reV/vendor/pe/include/pe/image.hpp` (`pe::image` thin
//!   mapped-image base pointer semantics)
//! - `docs/PORTING.md` §3.6 and `docs/LIFETIMES.tsv` row 58

use core::mem::{align_of, needs_drop, offset_of, size_of};
use core::ptr;
use core::slice;

/// Windows Boot Library file descriptor passed to `BlImgLoadPEImageEx`.
///
/// Mechanical port of `struct bl_file_info`
/// (`uefi-boot/src/hook/load_pe_img.hpp:6-15`):
/// - `+0x00`: `pad: [u8; 24]`
/// - `+0x18`: `raw_file_name: *mut u16` (nullable pointer to NUL-terminated
///   Windows UTF-16 code units)
///
/// Non-owning ABI descriptor (`!Send`, `!Sync`, no `Drop`): copying or dropping
/// a `BlFileInfo` never reads, mutates, or frees the backing filename buffer.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlFileInfo {
    /// Leading opaque Windows Boot Library header bytes (`pad[24]`).
    pub pad: [u8; 24],
    /// Raw nullable pointer to a NUL-terminated Windows UTF-16 filename buffer.
    pub raw_file_name: *mut u16,
}

impl BlFileInfo {
    /// Returns a zeroed `BlFileInfo` with `pad` zero-filled and
    /// `raw_file_name` set to null.
    #[must_use]
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            pad: [0u8; 24],
            raw_file_name: ptr::null_mut(),
        }
    }

    /// Borrows `raw_file_name` as a slice of Windows UTF-16 code units up to
    /// (and excluding) the first `0u16` NUL terminator.
    ///
    /// Mechanical counterpart to `bl_file_info::name()` returning
    /// `cstd::wstring_view` (`uefi-boot/src/hook/load_pe_img.hpp:11-14`):
    /// performs a raw `u16` NUL-terminator scan with no UTF-8 conversion and no
    /// allocation. The returned borrow lifetime is tied to `&self`.
    ///
    /// # Null handling
    /// If `self.raw_file_name` is null, returns `None` without dereferencing
    /// the pointer. A null `raw_file_name` field is **not** treated as a valid
    /// empty string (contrast with a non-null pointer to `[0u16]`, which
    /// returns `Some(&[])`).
    ///
    /// # Safety
    /// - If `self.raw_file_name` is null, this call is sound and returns `None`
    ///   without accessing memory.
    /// - If `self.raw_file_name` is non-null, the caller must guarantee all of
    ///   the following:
    ///   - `self.raw_file_name` is properly aligned for `u16`
    ///     (`align_of::<u16>() == 2`) and carries valid read provenance within
    ///     a single allocated object spanning from `self.raw_file_name` through
    ///     and including its first `0u16` NUL terminator.
    ///   - Every `u16` code unit from `self.raw_file_name` up to and including
    ///     that first `0u16` terminator is readable and initialized.
    ///   - The full byte extent through the terminating NUL
    ///     (`(len + 1) * size_of::<u16>()`) is at most `isize::MAX as usize`
    ///     and does not wrap the address space.
    ///   - For the entire lifetime of the returned `&[u16]` slice (bounded by
    ///     `&self`), the referenced backing storage remains live and immutable:
    ///     no writes, no data races, and no conflicting `&mut` references may
    ///     alias it.
    #[must_use]
    #[inline]
    pub unsafe fn name(&self) -> Option<&[u16]> {
        let ptr = self.raw_file_name.cast_const();
        if ptr.is_null() {
            return None;
        }

        let mut len = 0usize;
        // SAFETY: Caller guarantees `ptr` is non-null, aligned to
        // `align_of::<u16>()`, points into a single allocated object of
        // readable initialized `u16` code units terminated by `0u16` within
        // `isize::MAX` bytes without wrapping, and remains live and immutable
        // (no races or conflicting `&mut` references) for the lifetime of the
        // returned slice.
        unsafe {
            while ptr::read(ptr.add(len)) != 0 {
                len += 1;
            }
            Some(slice::from_raw_parts(ptr, len))
        }
    }
}

impl Default for BlFileInfo {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

/// 15-argument UEFI/Windows Boot Library PE image loader function pointer ABI
/// (`BlImgLoadPEImageEx`).
///
/// Mechanical port of `using load_pe_img_fn`
/// (`uefi-boot/src/hook/load_pe_img.hpp:17-32`) under `docs/PORTING.md` §3.6
/// and `docs/LIFETIMES.tsv` row 58.
///
/// The `img` out-parameter (`*mut *mut u8`) corresponds to C++ `pe::image**`:
/// in `vendor/pe/include/pe/image.hpp`, `pe::image*` is a thin non-owning
/// pointer directly to the base byte of the mapped PE image in memory, **not**
/// a Rust `pe::ImageRef` / `pe::ImageMut` fat descriptor.
pub type LoadPeImgFn = unsafe extern "efiapi" fn(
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
) -> u64;

// Compile-time ABI layout and thin-representation witnesses (independent literals).
const _: () = {
    assert!(size_of::<BlFileInfo>() == 32);
    assert!(align_of::<BlFileInfo>() == 8);
    assert!(offset_of!(BlFileInfo, pad) == 0);
    assert!(offset_of!(BlFileInfo, raw_file_name) == 0x18);
    assert!(!needs_drop::<BlFileInfo>());

    assert!(size_of::<LoadPeImgFn>() == 8);
    assert!(align_of::<LoadPeImgFn>() == 8);
    assert!(size_of::<Option<LoadPeImgFn>>() == 8);
    assert!(align_of::<Option<LoadPeImgFn>>() == 8);
    assert!(!needs_drop::<LoadPeImgFn>());

    // Thin non-owning mapped-image base pointer and out-parameter slot.
    assert!(size_of::<*mut u8>() == 8);
    assert!(align_of::<*mut u8>() == 8);
    assert!(size_of::<*mut *mut u8>() == 8);
    assert!(align_of::<*mut *mut u8>() == 8);

    let zeroed = BlFileInfo::zeroed();
    assert!(zeroed.raw_file_name.is_null());
    let mut i = 0usize;
    while i < 24 {
        assert!(zeroed.pad[i] == 0);
        i += 1;
    }
};

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::format;
    use self::std::panic::{AssertUnwindSafe, catch_unwind};
    use self::std::thread_local;
    use super::*;
    use core::cell::{Cell, UnsafeCell};
    use core::hint::black_box;
    use core::marker::PhantomData;
    use core::mem::MaybeUninit;

    const CAPTURED_NAME_CAP: usize = 32;
    const EMPTY_U16: &[u16] = &[];
    const POISON_PAD: [u8; 24] = [0xEEu8; 24];
    const POISON_NAME_LEN: usize = usize::MAX;
    const POISON_NAME_UNIT: u16 = 0xBEEF;
    const POISON_A2: i32 = 0x5A5A_5A5A;
    const POISON_INITIAL_IMG_SIZE: u32 = 0xDEAD_BEE1;
    const POISON_INITIAL_A5: u64 = 0xDEAD_BEE2_DEAD_BEE2;
    const POISON_INITIAL_A6: u32 = 0xDEAD_BEE3;
    const POISON_INITIAL_A7: u32 = 0xDEAD_BEE4;
    const POISON_A8: u64 = 0xDEAD_0008_DEAD_0008;
    const POISON_A9: u64 = 0xDEAD_0009_DEAD_0009;
    const POISON_A10: u64 = 0xDEAD_000A_DEAD_000A;
    const POISON_A11: u64 = 0xDEAD_000B_DEAD_000B;
    const POISON_A12: u64 = 0xDEAD_000C_DEAD_000C;
    const POISON_A13: u64 = 0xDEAD_000D_DEAD_000D;
    const POISON_A14: u64 = 0xDEAD_000E_DEAD_000E;
    const POISON_A15: u64 = 0xDEAD_000F_DEAD_000F;
    const UNCAPTURED_RETURN_FALLBACK: u64 = 0xBAD0_CA11_DEAD_F00D;

    #[repr(C, align(8))]
    struct AlignedWideBacking<const N: usize>([u16; N]);

    #[repr(C, align(8))]
    struct AlignedUninitWideBacking<const N: usize>([MaybeUninit<u16>; N]);

    struct CapturedCall {
        call_count: usize,
        file_info: *mut BlFileInfo,
        file_info_pad: [u8; 24],
        file_info_raw_name: *mut u16,
        file_name_present: Option<bool>,
        file_name_len: usize,
        file_name_units: [u16; CAPTURED_NAME_CAP],
        a2: i32,
        img: *mut *mut u8,
        initial_img: *mut u8,
        img_size: *mut u32,
        initial_img_size: u32,
        a5: *mut u64,
        initial_a5: u64,
        a6: *mut u32,
        initial_a6: u32,
        a7: *mut u32,
        initial_a7: u32,
        a8: u64,
        a9: u64,
        a10: u64,
        a11: u64,
        a12: u64,
        a13: u64,
        a14: u64,
        a15: u64,
        configured_out_img: *mut u8,
        configured_out_img_size: u32,
        configured_out_a5: u64,
        configured_out_a6: u32,
        configured_out_a7: u32,
        configured_return: u64,
    }

    impl CapturedCall {
        fn new(
            out_img: *mut u8,
            out_img_size: u32,
            out_a5: u64,
            out_a6: u32,
            out_a7: u32,
            return_value: u64,
        ) -> Self {
            Self {
                call_count: 0,
                file_info: ptr::without_provenance_mut(0xF010),
                file_info_pad: POISON_PAD,
                file_info_raw_name: ptr::without_provenance_mut(0xF020),
                file_name_present: None,
                file_name_len: POISON_NAME_LEN,
                file_name_units: [POISON_NAME_UNIT; CAPTURED_NAME_CAP],
                a2: POISON_A2,
                img: ptr::without_provenance_mut(0xF030),
                initial_img: ptr::without_provenance_mut(0xF040),
                img_size: ptr::without_provenance_mut(0xF050),
                initial_img_size: POISON_INITIAL_IMG_SIZE,
                a5: ptr::without_provenance_mut(0xF060),
                initial_a5: POISON_INITIAL_A5,
                a6: ptr::without_provenance_mut(0xF070),
                initial_a6: POISON_INITIAL_A6,
                a7: ptr::without_provenance_mut(0xF080),
                initial_a7: POISON_INITIAL_A7,
                a8: POISON_A8,
                a9: POISON_A9,
                a10: POISON_A10,
                a11: POISON_A11,
                a12: POISON_A12,
                a13: POISON_A13,
                a14: POISON_A14,
                a15: POISON_A15,
                configured_out_img: out_img,
                configured_out_img_size: out_img_size,
                configured_out_a5: out_a5,
                configured_out_a6: out_a6,
                configured_out_a7: out_a7,
                configured_return: return_value,
            }
        }
    }

    thread_local! {
        static CAPTURE_SLOT: Cell<*mut CapturedCall> = const { Cell::new(ptr::null_mut()) };
    }

    fn capture_slot_raw() -> *mut CapturedCall {
        CAPTURE_SLOT.with(Cell::get)
    }

    struct CaptureGuard {
        prev: *mut CapturedCall,
    }

    impl CaptureGuard {
        /// Installs `slot` into thread-local capture storage after asserting
        /// `slot` is non-null and entry state is clean, restoring the previous
        /// slot on drop.
        ///
        /// # Safety
        /// `slot` must be non-null (null is rejected before installation) and
        /// remain valid for exclusive mutable access by the test
        /// `extern "efiapi"` callback for the lifetime of the returned guard,
        /// with no outer Rust references aliasing `slot` while the callback
        /// executes.
        unsafe fn install(slot: *mut CapturedCall) -> Self {
            assert!(!slot.is_null(), "capture slot must be non-null");
            let prev = CAPTURE_SLOT.with(|cell| {
                let old = cell.get();
                assert!(old.is_null(), "capture slot must be clean on entry");
                cell.set(slot);
                old
            });
            Self { prev }
        }
    }

    impl Drop for CaptureGuard {
        fn drop(&mut self) {
            let _ = CAPTURE_SLOT.try_with(|cell| cell.set(self.prev));
        }
    }

    /// Short-lived loan guard that temporarily replaces `CAPTURE_SLOT` with
    /// null while `&mut CapturedCall` is live inside `record_load_pe_img` and
    /// restores the slot on drop after the mutable borrow ends.
    struct CaptureLoan {
        slot: *mut CapturedCall,
    }

    impl CaptureLoan {
        fn take() -> Option<Self> {
            let slot = CAPTURE_SLOT
                .try_with(|cell| cell.replace(ptr::null_mut()))
                .unwrap_or(ptr::null_mut());
            if slot.is_null() {
                None
            } else {
                Some(Self { slot })
            }
        }

        fn as_ptr(&self) -> *mut CapturedCall {
            self.slot
        }
    }

    impl Drop for CaptureLoan {
        fn drop(&mut self) {
            let _ = CAPTURE_SLOT.try_with(|cell| cell.set(self.slot));
        }
    }

    /// Foreign-ABI test callback matching [`LoadPeImgFn`].
    ///
    /// Never panics or unwinds across `extern "efiapi"`: temporarily takes the
    /// thread-local capture slot while recording all received arguments and raw
    /// out-slot updates, then restores the slot via `CaptureLoan::drop` after
    /// the mutable borrow ends so assertions run strictly after returning to
    /// Rust.
    #[allow(clippy::too_many_arguments)]
    unsafe extern "efiapi" fn record_load_pe_img(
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
        let Some(loan) = CaptureLoan::take() else {
            return UNCAPTURED_RETURN_FALLBACK;
        };

        let ret = {
            // SAFETY: `CaptureGuard::install` guarantees `loan.as_ptr()` points
            // to a live, aligned, exclusively accessible `CapturedCall` with no
            // outer Rust references active during the callback, and
            // `CaptureLoan` keeps `CAPTURE_SLOT` null for the entire lifetime
            // of this `&mut` borrow.
            let out = unsafe { &mut *loan.as_ptr() };
            out.call_count = out.call_count.wrapping_add(1);
            out.file_info = file_info;
            out.a2 = a2;
            out.img = img;
            out.img_size = img_size;
            out.a5 = a5;
            out.a6 = a6;
            out.a7 = a7;
            out.a8 = a8;
            out.a9 = a9;
            out.a10 = a10;
            out.a11 = a11;
            out.a12 = a12;
            out.a13 = a13;
            out.a14 = a14;
            out.a15 = a15;

            if !file_info.is_null() {
                // SAFETY: Test caller supplies a valid, aligned `BlFileInfo`
                // with no conflicting `&mut` references during the callback.
                let info = unsafe { &*file_info };
                out.file_info_pad = info.pad;
                out.file_info_raw_name = info.raw_file_name;

                // SAFETY: Test caller guarantees `raw_file_name` is either null
                // or points to valid, aligned, initialized NUL-terminated
                // UTF-16 storage for the duration of the callback.
                if let Some(units) = unsafe { info.name() } {
                    out.file_name_present = Some(true);
                    out.file_name_len = units.len();
                    for (slot, &unit) in out.file_name_units.iter_mut().zip(units.iter()) {
                        *slot = unit;
                    }
                } else {
                    out.file_name_present = Some(false);
                    out.file_name_len = 0;
                }
            }

            if !img.is_null() {
                // SAFETY: Test caller supplies a valid, aligned, initialized
                // `*mut u8` output slot with exclusive access during callback.
                unsafe {
                    out.initial_img = ptr::read(img);
                    ptr::write(img, out.configured_out_img);
                }
            }

            if !img_size.is_null() {
                // SAFETY: Test caller supplies a valid, aligned, initialized
                // `u32` output slot with exclusive access during callback.
                unsafe {
                    out.initial_img_size = ptr::read(img_size);
                    ptr::write(img_size, out.configured_out_img_size);
                }
            }

            if !a5.is_null() {
                // SAFETY: Test caller supplies a valid, aligned, initialized
                // `u64` output slot with exclusive access during callback.
                unsafe {
                    out.initial_a5 = ptr::read(a5);
                    ptr::write(a5, out.configured_out_a5);
                }
            }

            if !a6.is_null() {
                // SAFETY: Test caller supplies a valid, aligned, initialized
                // `u32` output slot with exclusive access during callback.
                unsafe {
                    out.initial_a6 = ptr::read(a6);
                    ptr::write(a6, out.configured_out_a6);
                }
            }

            if !a7.is_null() {
                // SAFETY: Test caller supplies a valid, aligned, initialized
                // `u32` output slot with exclusive access during callback.
                unsafe {
                    out.initial_a7 = ptr::read(a7);
                    ptr::write(a7, out.configured_out_a7);
                }
            }

            out.configured_return
        };

        drop(loan);
        ret
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn forward_load_pe_img(
        func: LoadPeImgFn,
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
        let indirect = black_box(func);
        // SAFETY: Caller upholds the `LoadPeImgFn` pointer and ABI contracts.
        unsafe {
            indirect(
                file_info, a2, img, img_size, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15,
            )
        }
    }

    #[test]
    fn bl_file_info_layout_and_raw_representation_literals() {
        assert_eq!(size_of::<BlFileInfo>(), 32);
        assert_eq!(align_of::<BlFileInfo>(), 8);
        assert_eq!(offset_of!(BlFileInfo, pad), 0);
        assert_eq!(offset_of!(BlFileInfo, raw_file_name), 24);
        assert_eq!(offset_of!(BlFileInfo, raw_file_name), 0x18);
        assert!(!needs_drop::<BlFileInfo>());

        assert_eq!(size_of::<LoadPeImgFn>(), 8);
        assert_eq!(align_of::<LoadPeImgFn>(), 8);
        assert_eq!(size_of::<Option<LoadPeImgFn>>(), 8);
        assert_eq!(align_of::<Option<LoadPeImgFn>>(), 8);
        assert!(!needs_drop::<LoadPeImgFn>());

        // PE out-parameter is a thin pointer-to-pointer to mapped image bytes,
        // distinct from Rust's fat `pe::ImageRef` / `pe::ImageMut` descriptors.
        assert_eq!(size_of::<*mut u8>(), 8);
        assert_eq!(align_of::<*mut u8>(), 8);
        assert_eq!(size_of::<*mut *mut u8>(), 8);
        assert_eq!(align_of::<*mut *mut u8>(), 8);
        assert_ne!(size_of::<pe::ImageRef<'static>>(), size_of::<*mut u8>());
        assert_ne!(size_of::<pe::ImageMut<'static>>(), size_of::<*mut u8>());

        let zeroed = BlFileInfo::zeroed();
        let default = BlFileInfo::default();
        assert_eq!(zeroed, default);
        assert_eq!(zeroed.pad, [0u8; 24]);
        assert!(zeroed.raw_file_name.is_null());

        let mut wide: [u16; 2] = [0x0041, 0x0000];
        let wide_ptr = (&raw mut wide).cast::<u16>();
        let pad: [u8; 24] = [
            0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD,
            0xAE, 0xAF, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7,
        ];
        let info = BlFileInfo {
            pad,
            raw_file_name: wide_ptr,
        };

        let base = (&raw const info).cast::<u8>();
        let pad_ptr = (&raw const info.pad).cast::<u8>();
        let name_field_ptr = (&raw const info.raw_file_name).cast::<u8>();
        // SAFETY: `pad_ptr`, `name_field_ptr`, and `base` derive from the same
        // live `BlFileInfo` allocation; offsets 0..24 hold initialized `pad`
        // bytes and offset 24 (`0x18`) holds an aligned `*mut u16`.
        unsafe {
            assert_eq!(pad_ptr.offset_from(base), 0);
            assert_eq!(name_field_ptr.offset_from(base), 24);
            for (idx, &expected) in pad.iter().enumerate() {
                assert_eq!(ptr::read(base.add(idx)), expected);
            }
            let stored_ptr = ptr::read(base.add(24).cast::<*mut u16>());
            assert_eq!(stored_ptr, wide_ptr);
            assert_eq!(ptr::read(stored_ptr), 0x0041);
        }
    }

    #[test]
    fn bl_file_info_null_raw_name_is_not_empty_string() {
        let null_zeroed = BlFileInfo::zeroed();
        let null_with_pad = BlFileInfo {
            pad: [0x5Au8; 24],
            raw_file_name: ptr::null_mut(),
        };

        // SAFETY: Null `raw_file_name` is explicitly checked and returns `None`
        // without dereferencing.
        let zeroed_name = unsafe { null_zeroed.name() };
        // SAFETY: Null `raw_file_name` is explicitly checked and returns `None`
        // without dereferencing.
        let padded_name = unsafe { null_with_pad.name() };

        assert_eq!(zeroed_name, None);
        assert_eq!(padded_name, None);

        // Positive control: a non-null NUL-terminated empty UTF-16 string
        // produces `Some(&[])`, distinct from `None`.
        let mut empty_buf: [u16; 1] = [0u16];
        let empty_ptr = (&raw mut empty_buf).cast::<u16>();
        let empty_info = BlFileInfo {
            pad: [0x5Au8; 24],
            raw_file_name: empty_ptr,
        };

        // SAFETY: `empty_ptr` points to a live, aligned, initialized `[0u16]`
        // buffer for the duration of the borrow.
        let empty_name = unsafe { empty_info.name() };
        assert_eq!(empty_name, Some(EMPTY_U16));
        assert_ne!(zeroed_name, empty_name);
        assert_ne!(padded_name, empty_name);
        assert_eq!(empty_name.unwrap().as_ptr(), empty_ptr.cast_const());
    }

    #[test]
    fn bl_file_info_name_empty_nonempty_surrogates_and_embedded_nul() {
        // Empty terminated string followed by non-zero trailing code units.
        let mut leading_nul: [u16; 4] = [0x0000, 0x0058, 0x0059, 0x0000];
        let leading_nul_ptr = (&raw mut leading_nul).cast::<u16>();
        let leading_nul_info = BlFileInfo {
            pad: [0x11u8; 24],
            raw_file_name: leading_nul_ptr,
        };
        // SAFETY: `leading_nul_ptr` points to live, aligned, NUL-terminated
        // UTF-16 storage for the duration of the borrow.
        let leading_slice = unsafe { leading_nul_info.name() }.unwrap();
        assert_eq!(leading_slice, EMPTY_U16);
        assert_eq!(leading_slice.as_ptr(), leading_nul_ptr.cast_const());

        // Typical Windows Boot Manager path (`\Windows\System32\winload.efi`).
        const WINLOAD_EXPECTED: [u16; 29] = [
            b'\\' as u16,
            b'W' as u16,
            b'i' as u16,
            b'n' as u16,
            b'd' as u16,
            b'o' as u16,
            b'w' as u16,
            b's' as u16,
            b'\\' as u16,
            b'S' as u16,
            b'y' as u16,
            b's' as u16,
            b't' as u16,
            b'e' as u16,
            b'm' as u16,
            b'3' as u16,
            b'2' as u16,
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
        ];
        let mut winload_path: [u16; 30] = [
            b'\\' as u16,
            b'W' as u16,
            b'i' as u16,
            b'n' as u16,
            b'd' as u16,
            b'o' as u16,
            b'w' as u16,
            b's' as u16,
            b'\\' as u16,
            b'S' as u16,
            b'y' as u16,
            b's' as u16,
            b't' as u16,
            b'e' as u16,
            b'm' as u16,
            b'3' as u16,
            b'2' as u16,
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
        let winload_ptr = (&raw mut winload_path).cast::<u16>();
        let winload_info = BlFileInfo {
            pad: [0x22u8; 24],
            raw_file_name: winload_ptr,
        };
        // SAFETY: `winload_ptr` points to live, aligned, initialized
        // NUL-terminated UTF-16 storage for the duration of the borrow.
        let winload_slice = unsafe { winload_info.name() }.unwrap();
        assert_eq!(winload_slice.len(), 29);
        assert_eq!(winload_slice, &WINLOAD_EXPECTED[..]);
        assert_eq!(winload_slice.as_ptr(), winload_ptr.cast_const());

        // Non-ASCII BMP, valid surrogate pair, lone high/low surrogates, and
        // extreme non-zero code units must pass through verbatim without UTF-8
        // conversion or replacement characters.
        let mut surrogate_buf: [u16; 9] = [
            0x0001, // lowest non-NUL code unit
            0x00E9, // BMP non-ASCII
            0xD83D, // high surrogate (paired)
            0xDE00, // low surrogate (paired)
            0xD800, // unpaired high surrogate
            0xDC00, // unpaired low surrogate
            0xDFFF, // highest low surrogate
            0xFFFF, // highest 16-bit code unit
            0x0000, // terminator
        ];
        let surrogate_ptr = (&raw mut surrogate_buf).cast::<u16>();
        let surrogate_info = BlFileInfo {
            pad: [0x33u8; 24],
            raw_file_name: surrogate_ptr,
        };
        // SAFETY: `surrogate_ptr` points to live, aligned, initialized
        // NUL-terminated UTF-16 storage for the duration of the borrow.
        let surrogate_slice = unsafe { surrogate_info.name() }.unwrap();
        assert_eq!(
            surrogate_slice,
            &[
                0x0001u16, 0x00E9, 0xD83D, 0xDE00, 0xD800, 0xDC00, 0xDFFF, 0xFFFF
            ][..]
        );
        assert_eq!(surrogate_slice.as_ptr(), surrogate_ptr.cast_const());

        // First embedded NUL terminates scanning immediately; trailing code
        // units (including surrogates and later NULs) are excluded.
        let mut embedded_nul: [u16; 7] = [0x0048, 0x0076, 0xD800, 0x0000, 0x0058, 0xDC00, 0x0000];
        let embedded_ptr = (&raw mut embedded_nul).cast::<u16>();
        let embedded_info = BlFileInfo {
            pad: [0x44u8; 24],
            raw_file_name: embedded_ptr,
        };
        // SAFETY: `embedded_ptr` points to live, aligned, initialized
        // NUL-terminated UTF-16 storage for the duration of the borrow.
        let embedded_slice = unsafe { embedded_info.name() }.unwrap();
        assert_eq!(embedded_slice, &[0x0048u16, 0x0076, 0xD800][..]);
        assert_eq!(embedded_slice.len(), 3);
        assert_eq!(embedded_slice.as_ptr(), embedded_ptr.cast_const());
    }

    #[test]
    fn bl_file_info_name_borrowed_identity_and_non_ownership() {
        // Use `UnsafeCell` so retained raw pointers in `BlFileInfo` keep
        // consistent provenance across caller-side mutations between borrows.
        let backing: UnsafeCell<[u16; 6]> = UnsafeCell::new([
            b'h' as u16,
            b'v' as u16,
            b'l' as u16,
            b'o' as u16,
            b'a' as u16,
            0x0000,
        ]);
        let backing_ptr = backing.get().cast::<u16>();

        let original = BlFileInfo {
            pad: [0x7Eu8; 24],
            raw_file_name: backing_ptr,
        };

        // Shallow copy/clone and dropping copies do not own or alter `backing`.
        {
            let copied = original;
            let cloned = Clone::clone(&original);
            assert_eq!(copied, original);
            assert_eq!(cloned, original);
            assert_eq!(copied.raw_file_name, backing_ptr);
            assert_eq!(cloned.raw_file_name, backing_ptr);

            // SAFETY: `backing_ptr` points to live, aligned, initialized
            // NUL-terminated storage with no mutation during the borrow.
            let view = unsafe { copied.name() }.unwrap();
            assert!(ptr::eq(view.as_ptr(), backing_ptr.cast_const()));
            assert_eq!(
                view,
                &[
                    b'h' as u16,
                    b'v' as u16,
                    b'l' as u16,
                    b'o' as u16,
                    b'a' as u16
                ][..]
            );
        }

        // Caller retains ownership of `backing`; mutating it through the same
        // raw provenance after the borrow ends is observed by a subsequent
        // `name()` call on `original`.
        // SAFETY: No `&[u16]` borrow of `backing` is live; index 2 is in bounds
        // of the 6-element `UnsafeCell<[u16; 6]>`.
        unsafe {
            ptr::write(backing_ptr.add(2), 0x0000);
        }
        {
            // SAFETY: `backing` remains live, aligned, initialized, and
            // terminated at index 2 with no concurrent mutation during borrow.
            let shortened = unsafe { original.name() }.unwrap();
            assert!(ptr::eq(shortened.as_ptr(), backing_ptr.cast_const()));
            assert_eq!(shortened, &[b'h' as u16, b'v' as u16][..]);
        }

        // SAFETY: No `&[u16]` borrow of `backing` is live; indices 0..=4 are in
        // bounds of the 6-element `UnsafeCell<[u16; 6]>`.
        unsafe {
            ptr::write(backing_ptr.add(0), b'B' as u16);
            ptr::write(backing_ptr.add(1), b'O' as u16);
            ptr::write(backing_ptr.add(2), b'O' as u16);
            ptr::write(backing_ptr.add(3), b'T' as u16);
            ptr::write(backing_ptr.add(4), 0x0000);
        }
        // SAFETY: `backing` remains live, aligned, initialized, and terminated
        // at index 4 with no concurrent mutation during this borrow.
        let updated = unsafe { original.name() }.unwrap();
        assert!(ptr::eq(updated.as_ptr(), backing_ptr.cast_const()));
        assert_eq!(
            updated,
            &[b'B' as u16, b'O' as u16, b'O' as u16, b'T' as u16][..]
        );
    }

    #[test]
    fn load_pe_img_fn_signature_forwarding_widths_order_and_raw_out_slots() {
        let mut name_backing = AlignedWideBacking([
            0xA5A5u16,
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
        ]);
        let expected_pad: [u8; 24] = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D,
            0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        ];
        // SAFETY: Index 1 is within `AlignedWideBacking<[u16; 13]>` and yields
        // deliberate exact 2-byte (non-4-byte) `u16` alignment.
        let name_ptr = unsafe { (&raw mut name_backing.0).cast::<u16>().add(1) };
        assert_eq!(name_ptr.addr() % 2, 0);
        assert_eq!(name_ptr.addr() % 4, 2);

        let mut file_info = BlFileInfo {
            pad: expected_pad,
            raw_file_name: name_ptr,
        };
        let file_info_ptr: *mut BlFileInfo = &raw mut file_info;

        let mut initial_img_bytes: [u8; 4] = [0x11, 0x22, 0x33, 0x44];
        let mut loaded_img_bytes: [u8; 4] = [b'M', b'Z', 0x90, 0x00];
        let initial_img_ptr = (&raw mut initial_img_bytes).cast::<u8>();
        let loaded_img_ptr = (&raw mut loaded_img_bytes).cast::<u8>();

        let mut img_slot: *mut u8 = initial_img_ptr;
        let img_ptr: *mut *mut u8 = &raw mut img_slot;
        let mut img_size: u32 = 0x9111_2222;
        let img_size_ptr: *mut u32 = &raw mut img_size;
        let mut a5: u64 = 0x5501_5502_5503_5504;
        let a5_ptr: *mut u64 = &raw mut a5;
        let mut a6: u32 = 0x6601_6602;
        let a6_ptr: *mut u32 = &raw mut a6;
        let mut a7: u32 = 0x7701_7702;
        let a7_ptr: *mut u32 = &raw mut a7;

        let expected_a2: i32 = -0x1234_5678;
        let expected_a8: u64 = 0x8800_0008_8000_0008;
        let expected_a9: u64 = 0x9900_0009_9000_0009;
        let expected_a10: u64 = 0xAA00_000A_A000_000A;
        let expected_a11: u64 = 0xBB00_000B_B000_000B;
        let expected_a12: u64 = 0xCC00_000C_C000_000C;
        let expected_a13: u64 = 0xDD00_000D_D000_000D;
        let expected_a14: u64 = 0xEE00_000E_E000_000E;
        let expected_a15: u64 = 0xFF00_000F_F000_000F;

        let expected_out_img_size: u32 = 0x801A_4000;
        let expected_out_a5: u64 = 0xA501_A502_A503_A504;
        let expected_out_a6: u32 = 0xA601_A602;
        let expected_out_a7: u32 = 0xA701_A702;
        let expected_return: u64 = 0xF00D_CAFE_1234_5678;

        // Ensure all 6 pointer arguments and all 8 `u64` scalar arguments are
        // strictly pairwise distinct before forwarding.
        let ptr_addrs = [
            file_info_ptr.addr(),
            img_ptr.addr(),
            img_size_ptr.addr(),
            a5_ptr.addr(),
            a6_ptr.addr(),
            a7_ptr.addr(),
        ];
        for i in 0..ptr_addrs.len() {
            for j in (i + 1)..ptr_addrs.len() {
                assert_ne!(ptr_addrs[i], ptr_addrs[j]);
            }
        }
        let scalar_args = [
            expected_a8,
            expected_a9,
            expected_a10,
            expected_a11,
            expected_a12,
            expected_a13,
            expected_a14,
            expected_a15,
        ];
        for i in 0..scalar_args.len() {
            assert_ne!(scalar_args[i] & (1u64 << 63), 0);
            for j in (i + 1)..scalar_args.len() {
                assert_ne!(scalar_args[i], scalar_args[j]);
            }
        }

        let callback: LoadPeImgFn = record_load_pe_img;
        let maybe_none: Option<LoadPeImgFn> = None;
        let maybe_some: Option<LoadPeImgFn> = Some(callback);
        assert!(maybe_none.is_none());
        assert!(maybe_some.is_some());

        let mut capture = CapturedCall::new(
            loaded_img_ptr,
            expected_out_img_size,
            expected_out_a5,
            expected_out_a6,
            expected_out_a7,
            expected_return,
        );
        let capture_ptr: *mut CapturedCall = &raw mut capture;

        // SAFETY: `capture_ptr` points to live stack storage with no outer
        // references while `guard` is active and `forward_load_pe_img` runs.
        let guard = unsafe { CaptureGuard::install(capture_ptr) };

        // SAFETY: All pointer arguments point to live, aligned, initialized
        // local slots owned by this test with exclusive access during the call.
        let ret = unsafe {
            forward_load_pe_img(
                maybe_some.unwrap(),
                file_info_ptr,
                expected_a2,
                img_ptr,
                img_size_ptr,
                a5_ptr,
                a6_ptr,
                a7_ptr,
                expected_a8,
                expected_a9,
                expected_a10,
                expected_a11,
                expected_a12,
                expected_a13,
                expected_a14,
                expected_a15,
            )
        };
        drop(guard);

        assert_eq!(ret, expected_return);
        assert_eq!(capture.call_count, 1);
        assert_eq!(capture.file_info, file_info_ptr);
        assert_eq!(capture.file_info_pad, expected_pad);
        assert_eq!(capture.file_info_raw_name, name_ptr);
        assert_eq!(capture.file_name_present, Some(true));
        assert_eq!(capture.file_name_len, 11);
        assert_eq!(
            &capture.file_name_units[..11],
            &[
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
            ][..]
        );
        assert_eq!(
            &capture.file_name_units[11..],
            &[POISON_NAME_UNIT; CAPTURED_NAME_CAP - 11][..]
        );
        assert_eq!(capture.a2, expected_a2);
        assert_eq!(capture.img, img_ptr);
        assert_eq!(capture.initial_img, initial_img_ptr);
        assert_eq!(capture.img_size, img_size_ptr);
        assert_eq!(capture.initial_img_size, 0x9111_2222);
        assert_eq!(capture.a5, a5_ptr);
        assert_eq!(capture.initial_a5, 0x5501_5502_5503_5504);
        assert_eq!(capture.a6, a6_ptr);
        assert_eq!(capture.initial_a6, 0x6601_6602);
        assert_eq!(capture.a7, a7_ptr);
        assert_eq!(capture.initial_a7, 0x7701_7702);
        assert_eq!(capture.a8, expected_a8);
        assert_eq!(capture.a9, expected_a9);
        assert_eq!(capture.a10, expected_a10);
        assert_eq!(capture.a11, expected_a11);
        assert_eq!(capture.a12, expected_a12);
        assert_eq!(capture.a13, expected_a13);
        assert_eq!(capture.a14, expected_a14);
        assert_eq!(capture.a15, expected_a15);

        // Verify raw output slots were updated in place and `*img` carries live
        // thin-pointer provenance to the mapped image bytes.
        assert_eq!(img_slot, loaded_img_ptr);
        // SAFETY: `img_slot` equals `loaded_img_ptr`, pointing to live
        // initialized 4-byte `loaded_img_bytes` with no conflicting `&mut`.
        let observed_bytes = unsafe {
            [
                ptr::read(img_slot),
                ptr::read(img_slot.add(1)),
                ptr::read(img_slot.add(2)),
                ptr::read(img_slot.add(3)),
            ]
        };
        assert_eq!(observed_bytes, [b'M', b'Z', 0x90, 0x00]);
        assert_eq!(initial_img_bytes, [0x11, 0x22, 0x33, 0x44]);
        assert_eq!(name_backing.0[0], 0xA5A5);
        assert_eq!(img_size, expected_out_img_size);
        assert_eq!(a5, expected_out_a5);
        assert_eq!(a6, expected_out_a6);
        assert_eq!(a7, expected_out_a7);

        // Second calls: verify `i32::MIN` / `i32::MAX` extrema, bit-31 `u32`
        // image sizes, distinct high-bit `a8..=a15` scalars, pointer identities,
        // `pad`, raw PE out bytes, and null `raw_file_name` handling across the
        // foreign ABI boundary using fresh per-call raw output slots so every
        // write carries un-popped provenance.
        let edge_cases: [([u8; 24], i32, u32, u32, u64, [u64; 8]); 2] = [
            (
                [0u8; 24],
                i32::MIN,
                0x8000_0500,
                0xF000_1000,
                0x0000_0000_0000_0000u64,
                [
                    0x8100_0000_0000_0001,
                    0x9200_0000_0000_0002,
                    0xA300_0000_0000_0003,
                    0xB400_0000_0000_0004,
                    0xC500_0000_0000_0005,
                    0xD600_0000_0000_0006,
                    0xE700_0000_0000_0007,
                    0xF800_0000_0000_0008,
                ],
            ),
            (
                [0x5Cu8; 24],
                i32::MAX,
                0x9000_0500,
                0xFFFF_FFFF,
                0xFFFF_FFFF_FFFF_FFFFu64,
                [
                    0x8000_0000_0000_0011,
                    0x9100_0000_0000_0022,
                    0xA200_0000_0000_0033,
                    0xB300_0000_0000_0044,
                    0xC400_0000_0000_0055,
                    0xD500_0000_0000_0066,
                    0xE600_0000_0000_0077,
                    0xFFFF_FFFF_FFFF_FF88,
                ],
            ),
        ];

        for (
            expected_edge_pad,
            a2_edge,
            in_img_size_edge,
            out_img_size_edge,
            ret_edge,
            edge_scalars,
        ) in edge_cases
        {
            let mut null_name_info = BlFileInfo {
                pad: expected_edge_pad,
                raw_file_name: ptr::null_mut(),
            };
            let null_name_info_ptr: *mut BlFileInfo = &raw mut null_name_info;

            let mut edge_in_bytes: [u8; 2] = [0xAA, 0xBB];
            let mut edge_out_bytes: [u8; 2] = [0xCC, 0xDD];
            let edge_in_ptr = (&raw mut edge_in_bytes).cast::<u8>();
            let edge_out_ptr = (&raw mut edge_out_bytes).cast::<u8>();

            let mut edge_img_slot: *mut u8 = edge_in_ptr;
            let edge_img_ptr: *mut *mut u8 = &raw mut edge_img_slot;
            let mut edge_img_size: u32 = in_img_size_edge;
            let edge_img_size_ptr: *mut u32 = &raw mut edge_img_size;
            let mut edge_a5: u64 = 0x0000_0000_0000_0005;
            let edge_a5_ptr: *mut u64 = &raw mut edge_a5;
            let mut edge_a6: u32 = 0x0000_0006;
            let edge_a6_ptr: *mut u32 = &raw mut edge_a6;
            let mut edge_a7: u32 = 0x0000_0007;
            let edge_a7_ptr: *mut u32 = &raw mut edge_a7;

            let edge_ptr_addrs = [
                null_name_info_ptr.addr(),
                edge_img_ptr.addr(),
                edge_img_size_ptr.addr(),
                edge_a5_ptr.addr(),
                edge_a6_ptr.addr(),
                edge_a7_ptr.addr(),
            ];
            for i in 0..edge_ptr_addrs.len() {
                for j in (i + 1)..edge_ptr_addrs.len() {
                    assert_ne!(edge_ptr_addrs[i], edge_ptr_addrs[j]);
                }
            }
            for i in 0..edge_scalars.len() {
                assert_ne!(edge_scalars[i] & (1u64 << 63), 0);
                for j in (i + 1)..edge_scalars.len() {
                    assert_ne!(edge_scalars[i], edge_scalars[j]);
                }
            }

            let mut edge_capture = CapturedCall::new(
                edge_out_ptr,
                out_img_size_edge,
                0x0102_0304_0506_0708,
                0x0000_0001,
                0x0000_0002,
                ret_edge,
            );
            let edge_capture_ptr: *mut CapturedCall = &raw mut edge_capture;

            // SAFETY: `edge_capture_ptr` is exclusively owned by the callback
            // until `edge_guard` is dropped.
            let edge_guard = unsafe { CaptureGuard::install(edge_capture_ptr) };

            // SAFETY: All pointer arguments point to live, aligned, initialized
            // local slots; `null_name_info.raw_file_name` is null (checked).
            let edge_ret = unsafe {
                forward_load_pe_img(
                    callback,
                    null_name_info_ptr,
                    a2_edge,
                    edge_img_ptr,
                    edge_img_size_ptr,
                    edge_a5_ptr,
                    edge_a6_ptr,
                    edge_a7_ptr,
                    edge_scalars[0],
                    edge_scalars[1],
                    edge_scalars[2],
                    edge_scalars[3],
                    edge_scalars[4],
                    edge_scalars[5],
                    edge_scalars[6],
                    edge_scalars[7],
                )
            };
            drop(edge_guard);

            assert_eq!(edge_ret, ret_edge);
            assert_eq!(edge_capture.call_count, 1);
            assert_eq!(edge_capture.file_info, null_name_info_ptr);
            assert_eq!(edge_capture.file_info_pad, expected_edge_pad);
            assert!(edge_capture.file_info_raw_name.is_null());
            assert_eq!(edge_capture.file_name_present, Some(false));
            assert_eq!(edge_capture.file_name_len, 0);
            assert_eq!(
                edge_capture.file_name_units,
                [POISON_NAME_UNIT; CAPTURED_NAME_CAP]
            );
            assert_eq!(edge_capture.a2, a2_edge);
            assert_eq!(edge_capture.img, edge_img_ptr);
            assert_eq!(edge_capture.initial_img, edge_in_ptr);
            assert_eq!(edge_capture.img_size, edge_img_size_ptr);
            assert_eq!(edge_capture.initial_img_size, in_img_size_edge);
            assert_eq!(edge_capture.a5, edge_a5_ptr);
            assert_eq!(edge_capture.initial_a5, 0x0000_0000_0000_0005);
            assert_eq!(edge_capture.a6, edge_a6_ptr);
            assert_eq!(edge_capture.initial_a6, 0x0000_0006);
            assert_eq!(edge_capture.a7, edge_a7_ptr);
            assert_eq!(edge_capture.initial_a7, 0x0000_0007);
            assert_eq!(edge_capture.a8, edge_scalars[0]);
            assert_eq!(edge_capture.a9, edge_scalars[1]);
            assert_eq!(edge_capture.a10, edge_scalars[2]);
            assert_eq!(edge_capture.a11, edge_scalars[3]);
            assert_eq!(edge_capture.a12, edge_scalars[4]);
            assert_eq!(edge_capture.a13, edge_scalars[5]);
            assert_eq!(edge_capture.a14, edge_scalars[6]);
            assert_eq!(edge_capture.a15, edge_scalars[7]);

            assert_eq!(edge_img_slot, edge_out_ptr);
            // SAFETY: `edge_img_slot` equals `edge_out_ptr`, pointing to live
            // initialized 2-byte `edge_out_bytes` with no conflicting `&mut`.
            let observed_edge_bytes =
                unsafe { [ptr::read(edge_img_slot), ptr::read(edge_img_slot.add(1))] };
            assert_eq!(observed_edge_bytes, [0xCC, 0xDD]);
            assert_eq!(edge_in_bytes, [0xAA, 0xBB]);
            assert_eq!(edge_img_size, out_img_size_edge);
            assert_eq!(edge_a5, 0x0102_0304_0506_0708);
            assert_eq!(edge_a6, 0x0000_0001);
            assert_eq!(edge_a7, 0x0000_0002);
        }
    }

    #[test]
    fn bl_file_info_and_load_pe_img_fn_trait_bounds() {
        trait FallbackSend {
            const IS_SEND: bool = false;
        }
        struct SendProbe<T: ?Sized> {
            _marker: PhantomData<T>,
        }
        impl<T: ?Sized> FallbackSend for SendProbe<T> {}
        impl<T: ?Sized + Send> SendProbe<T> {
            const IS_SEND: bool = true;
        }

        trait FallbackSync {
            const IS_SYNC: bool = false;
        }
        struct SyncProbe<T: ?Sized> {
            _marker: PhantomData<T>,
        }
        impl<T: ?Sized> FallbackSync for SyncProbe<T> {}
        impl<T: ?Sized + Sync> SyncProbe<T> {
            const IS_SYNC: bool = true;
        }

        fn assert_bl_file_info_positive_bounds<T>()
        where
            T: Copy + Clone + Default + core::fmt::Debug + PartialEq + Eq,
        {
        }
        fn assert_load_pe_img_fn_positive_bounds<T>()
        where
            T: Copy + Clone + PartialEq + Eq + Send + Sync,
        {
        }

        assert_bl_file_info_positive_bounds::<BlFileInfo>();
        assert_load_pe_img_fn_positive_bounds::<LoadPeImgFn>();
        assert!(!format!("{:?}", BlFileInfo::zeroed()).is_empty());

        // Compile-time negative witness for `BlFileInfo: !Send + !Sync` paired
        // with positive (`u64`, `LoadPeImgFn`) and negative (`*mut u16`)
        // controls.
        const _: () = {
            assert!(SendProbe::<u64>::IS_SEND);
            assert!(SyncProbe::<u64>::IS_SYNC);
            assert!(SendProbe::<LoadPeImgFn>::IS_SEND);
            assert!(SyncProbe::<LoadPeImgFn>::IS_SYNC);
            assert!(!SendProbe::<*mut u16>::IS_SEND);
            assert!(!SyncProbe::<*mut u16>::IS_SYNC);
            assert!(!SendProbe::<BlFileInfo>::IS_SEND);
            assert!(!SyncProbe::<BlFileInfo>::IS_SYNC);
        };

        assert!(SendProbe::<u64>::IS_SEND);
        assert!(SyncProbe::<u64>::IS_SYNC);
        assert!(SendProbe::<LoadPeImgFn>::IS_SEND);
        assert!(SyncProbe::<LoadPeImgFn>::IS_SYNC);
        assert!(!SendProbe::<*mut u16>::IS_SEND);
        assert!(!SyncProbe::<*mut u16>::IS_SYNC);
        assert!(!SendProbe::<BlFileInfo>::IS_SEND);
        assert!(!SyncProbe::<BlFileInfo>::IS_SYNC);
    }

    #[test]
    fn bl_file_info_name_exact_two_byte_alignment_and_uninit_tail() {
        // Deliberate exact 2-byte (non-4-byte) alignment from an 8-byte-aligned
        // backing array offset by one `u16`.
        let mut aligned_backing = AlignedWideBacking([
            0xA5A5u16,
            b'h' as u16,
            b'v' as u16,
            0xD83D,
            0xDE00,
            0x0000,
            0x5A5A,
        ]);
        // SAFETY: Index 1 is strictly inside `AlignedWideBacking<[u16; 7]>`.
        let aligned2_ptr = unsafe { (&raw mut aligned_backing.0).cast::<u16>().add(1) };
        assert_eq!(aligned2_ptr.addr() % 2, 0);
        assert_eq!(aligned2_ptr.addr() % 4, 2);

        let aligned2_info = BlFileInfo {
            pad: [0x61u8; 24],
            raw_file_name: aligned2_ptr,
        };
        // SAFETY: `aligned2_ptr` is aligned to `align_of::<u16>() == 2` and
        // points to live, initialized, NUL-terminated UTF-16 code units.
        let aligned2_slice = unsafe { aligned2_info.name() }.unwrap();
        assert_eq!(
            aligned2_slice,
            &[b'h' as u16, b'v' as u16, 0xD83D, 0xDE00][..]
        );
        assert_eq!(aligned2_slice.as_ptr(), aligned2_ptr.cast_const());
        assert_eq!(aligned_backing.0[0], 0xA5A5);
        assert_eq!(aligned_backing.0[6], 0x5A5A);

        // Positive bounded-read control at exact 2-byte alignment: uninitialized
        // leading prefix and uninitialized tail strictly after the first NUL
        // terminator remain unread.
        let mut uninit_backing = AlignedUninitWideBacking([MaybeUninit::<u16>::uninit(); 8]);
        uninit_backing.0[1] = MaybeUninit::new(b'w' as u16);
        uninit_backing.0[2] = MaybeUninit::new(0xD800);
        uninit_backing.0[3] = MaybeUninit::new(0xFFFF);
        uninit_backing.0[4] = MaybeUninit::new(0x0000);
        // SAFETY: Index 1 is strictly inside `AlignedUninitWideBacking<8>`;
        // `MaybeUninit<u16>` is `#[repr(transparent)]` over `u16`.
        let uninit_ptr = unsafe {
            (&raw mut uninit_backing.0)
                .cast::<MaybeUninit<u16>>()
                .add(1)
        }
        .cast::<u16>();
        assert_eq!(uninit_ptr.addr() % 2, 0);
        assert_eq!(uninit_ptr.addr() % 4, 2);

        let uninit_info = BlFileInfo {
            pad: [0x62u8; 24],
            raw_file_name: uninit_ptr,
        };
        // SAFETY: `uninit_ptr` is aligned to 2 bytes and every `u16` from
        // `uninit_ptr` through and including its first `0u16` terminator
        // (indices 1..=4) is initialized and immutable during this borrow.
        let uninit_slice = unsafe { uninit_info.name() }.unwrap();
        assert_eq!(uninit_slice, &[b'w' as u16, 0xD800, 0xFFFF][..]);
        assert_eq!(uninit_slice.as_ptr(), uninit_ptr.cast_const());

        // Empty NUL-terminated string at exact 2-byte alignment with
        // uninitialized prefix and tail.
        let mut empty_uninit = AlignedUninitWideBacking([MaybeUninit::<u16>::uninit(); 4]);
        empty_uninit.0[1] = MaybeUninit::new(0x0000);
        // SAFETY: Index 1 is strictly inside `AlignedUninitWideBacking<4>`.
        let empty_uninit_ptr =
            unsafe { (&raw mut empty_uninit.0).cast::<MaybeUninit<u16>>().add(1) }.cast::<u16>();
        assert_eq!(empty_uninit_ptr.addr() % 2, 0);
        assert_eq!(empty_uninit_ptr.addr() % 4, 2);

        let empty_uninit_info = BlFileInfo {
            pad: [0x63u8; 24],
            raw_file_name: empty_uninit_ptr,
        };
        // SAFETY: Index 1 holds an initialized `0u16` terminator aligned to 2
        // bytes and immutable during this borrow.
        let empty_uninit_slice = unsafe { empty_uninit_info.name() }.unwrap();
        assert_eq!(empty_uninit_slice, EMPTY_U16);
        assert_eq!(empty_uninit_slice.as_ptr(), empty_uninit_ptr.cast_const());
    }

    #[test]
    fn capture_guard_null_dirty_reject_unwind_restore_and_loan_lifecycle() {
        assert!(capture_slot_raw().is_null());
        assert!(CaptureLoan::take().is_none());
        assert!(capture_slot_raw().is_null());

        // Uncaptured callback returns the nonzero fallback sentinel and leaves
        // caller out-slots untouched.
        let mut uncaptured_in_byte: [u8; 1] = [0x11];
        let uncaptured_in_ptr = (&raw mut uncaptured_in_byte).cast::<u8>();
        let mut uncaptured_img_slot: *mut u8 = uncaptured_in_ptr;
        let mut uncaptured_img_size: u32 = 0x8000_0111;
        // SAFETY: All non-null pointer arguments point to live, aligned,
        // initialized local slots owned by this test.
        let uncaptured_ret = unsafe {
            forward_load_pe_img(
                record_load_pe_img,
                ptr::null_mut(),
                -1,
                &raw mut uncaptured_img_slot,
                &raw mut uncaptured_img_size,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                0x8000_0000_0000_0001,
                0x9000_0000_0000_0002,
                0xA000_0000_0000_0003,
                0xB000_0000_0000_0004,
                0xC000_0000_0000_0005,
                0xD000_0000_0000_0006,
                0xE000_0000_0000_0007,
                0xF000_0000_0000_0008,
            )
        };
        assert_eq!(uncaptured_ret, UNCAPTURED_RETURN_FALLBACK);
        assert_ne!(uncaptured_ret, 0);
        assert_eq!(uncaptured_img_slot, uncaptured_in_ptr);
        assert_eq!(uncaptured_img_size, 0x8000_0111);
        assert!(capture_slot_raw().is_null());

        // Explicit null rejection on a clean slot before installation.
        let null_clean = catch_unwind(|| {
            // SAFETY: Null slot is rejected by `CaptureGuard::install` before
            // installing or dereferencing.
            let _guard = unsafe { CaptureGuard::install(ptr::null_mut()) };
        });
        assert!(null_clean.is_err());
        assert!(capture_slot_raw().is_null());

        // Active outer guard: reject both null and dirty non-null re-entry
        // without disturbing the outer slot, and verify CaptureLoan behavior.
        let mut outer_out_byte: [u8; 1] = [0x22];
        let outer_out_ptr = (&raw mut outer_out_byte).cast::<u8>();
        let mut outer_capture = CapturedCall::new(
            outer_out_ptr,
            0x8000_0222,
            0xA500_0000_0000_0222,
            0x8600_0222,
            0x8700_0222,
            0xFEED_FACE_8000_0222,
        );
        let outer_ptr: *mut CapturedCall = &raw mut outer_capture;

        let mut other_out_byte: [u8; 1] = [0x33];
        let other_out_ptr = (&raw mut other_out_byte).cast::<u8>();
        let mut other_capture = CapturedCall::new(
            other_out_ptr,
            0x8000_0333,
            0xA500_0000_0000_0333,
            0x8600_0333,
            0x8700_0333,
            0xFEED_FACE_8000_0333,
        );
        let other_ptr: *mut CapturedCall = &raw mut other_capture;

        // SAFETY: `outer_ptr` points to live stack storage with no outer
        // references until `outer_guard` drops.
        let outer_guard = unsafe { CaptureGuard::install(outer_ptr) };
        assert_eq!(capture_slot_raw(), outer_ptr);

        // Null rejection must not disturb the active outer slot.
        let null_while_active = catch_unwind(|| {
            // SAFETY: Null slot is rejected before touching TLS.
            let _guard = unsafe { CaptureGuard::install(ptr::null_mut()) };
        });
        assert!(null_while_active.is_err());
        assert_eq!(capture_slot_raw(), outer_ptr);

        // Dirty-entry rejection with a distinct non-null slot must not disturb
        // the active outer slot or run an inner Drop.
        let dirty_while_active = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `other_ptr` is non-null and live, and `install` rejects
            // dirty TLS before storing `other_ptr`.
            let _guard = unsafe { CaptureGuard::install(other_ptr) };
        }));
        assert!(dirty_while_active.is_err());
        assert_eq!(capture_slot_raw(), outer_ptr);

        // Shared loan guard temporarily clears TLS to null, blocks a second
        // loan or callback capture while active, and restores on drop.
        let loan = CaptureLoan::take().expect("active capture slot must loan");
        assert_eq!(loan.as_ptr(), outer_ptr);
        assert!(capture_slot_raw().is_null());
        assert!(CaptureLoan::take().is_none());

        let mut loaned_in_byte: [u8; 1] = [0x44];
        let loaned_in_ptr = (&raw mut loaned_in_byte).cast::<u8>();
        let mut loaned_img_slot: *mut u8 = loaned_in_ptr;
        let mut loaned_img_size: u32 = 0x8000_0444;
        // SAFETY: All non-null pointer arguments point to live local slots.
        let loaned_ret = unsafe {
            forward_load_pe_img(
                record_load_pe_img,
                ptr::null_mut(),
                -2,
                &raw mut loaned_img_slot,
                &raw mut loaned_img_size,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                0x8100_0000_0000_0001,
                0x9100_0000_0000_0002,
                0xA100_0000_0000_0003,
                0xB100_0000_0000_0004,
                0xC100_0000_0000_0005,
                0xD100_0000_0000_0006,
                0xE100_0000_0000_0007,
                0xF100_0000_0000_0008,
            )
        };
        assert_eq!(loaned_ret, UNCAPTURED_RETURN_FALLBACK);
        assert_eq!(loaned_img_slot, loaned_in_ptr);
        assert_eq!(loaned_img_size, 0x8000_0444);
        assert!(capture_slot_raw().is_null());

        drop(loan);
        assert_eq!(capture_slot_raw(), outer_ptr);

        // Loan drop restores the outer slot even across a Rust unwind outside
        // the foreign ABI.
        let loan_unwind = catch_unwind(|| {
            let _unwind_loan = CaptureLoan::take().expect("active slot must loan");
            assert!(capture_slot_raw().is_null());
            panic!("simulated unwind while capture slot is loaned");
        });
        assert!(loan_unwind.is_err());
        assert_eq!(capture_slot_raw(), outer_ptr);

        // Outer guard remains intact and captures normally after rejections and
        // loan restoration.
        let mut outer_in_byte: [u8; 1] = [0x55];
        let outer_in_ptr = (&raw mut outer_in_byte).cast::<u8>();
        let mut outer_img_slot: *mut u8 = outer_in_ptr;
        let mut outer_img_size: u32 = 0x8000_0555;
        // SAFETY: All non-null pointer arguments point to live local slots.
        let outer_ret = unsafe {
            forward_load_pe_img(
                record_load_pe_img,
                ptr::null_mut(),
                -3,
                &raw mut outer_img_slot,
                &raw mut outer_img_size,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                0x8200_0000_0000_0001,
                0x9200_0000_0000_0002,
                0xA200_0000_0000_0003,
                0xB200_0000_0000_0004,
                0xC200_0000_0000_0005,
                0xD200_0000_0000_0006,
                0xE200_0000_0000_0007,
                0xF200_0000_0000_0008,
            )
        };
        assert_eq!(outer_ret, 0xFEED_FACE_8000_0222);
        assert_eq!(outer_img_slot, outer_out_ptr);
        assert_eq!(outer_img_size, 0x8000_0222);
        assert_eq!(capture_slot_raw(), outer_ptr);

        drop(outer_guard);
        assert!(capture_slot_raw().is_null());
        assert_eq!(outer_capture.call_count, 1);
        assert_eq!(outer_capture.a2, -3);
        assert_eq!(outer_capture.initial_img, outer_in_ptr);
        assert_eq!(outer_capture.initial_img_size, 0x8000_0555);
        assert_eq!(other_capture.call_count, 0);

        // Normal restoration verified: callback is uncaptured again after drop.
        let mut after_drop_img_size: u32 = 0x8000_0666;
        // SAFETY: Non-null `img_size` points to a live local `u32`.
        let after_drop_ret = unsafe {
            forward_load_pe_img(
                record_load_pe_img,
                ptr::null_mut(),
                -4,
                ptr::null_mut(),
                &raw mut after_drop_img_size,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                0x8300_0000_0000_0001,
                0x9300_0000_0000_0002,
                0xA300_0000_0000_0003,
                0xB300_0000_0000_0004,
                0xC300_0000_0000_0005,
                0xD300_0000_0000_0006,
                0xE300_0000_0000_0007,
                0xF300_0000_0000_0008,
            )
        };
        assert_eq!(after_drop_ret, UNCAPTURED_RETURN_FALLBACK);
        assert_eq!(after_drop_img_size, 0x8000_0666);
        assert_eq!(outer_capture.call_count, 1);

        // Unwind restoration of CaptureGuard (panic strictly in Rust after
        // foreign callback returns, never across `extern "efiapi"`).
        let mut unwind_in_byte: [u8; 1] = [0x66];
        let unwind_in_ptr = (&raw mut unwind_in_byte).cast::<u8>();
        let mut unwind_out_byte: [u8; 1] = [0x77];
        let unwind_out_ptr = (&raw mut unwind_out_byte).cast::<u8>();
        let mut unwind_capture = CapturedCall::new(
            unwind_out_ptr,
            0x8000_0777,
            0xA500_0000_0000_0777,
            0x8600_0777,
            0x8700_0777,
            0xCAFE_BABE_8000_0777,
        );
        let unwind_ptr: *mut CapturedCall = &raw mut unwind_capture;

        let unwind_res = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `unwind_ptr` points to live stack storage for the scope
            // of `_unwind_guard`; no outer references to `unwind_capture` exist
            // until after `catch_unwind` returns and `_unwind_guard` has dropped.
            let _unwind_guard = unsafe { CaptureGuard::install(unwind_ptr) };
            assert_eq!(capture_slot_raw(), unwind_ptr);

            let mut unwind_img_slot: *mut u8 = unwind_in_ptr;
            let mut unwind_img_size: u32 = 0x8000_0667;
            // SAFETY: All non-null pointer arguments point to live local slots.
            let ret = unsafe {
                forward_load_pe_img(
                    record_load_pe_img,
                    ptr::null_mut(),
                    -5,
                    &raw mut unwind_img_slot,
                    &raw mut unwind_img_size,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    0x8400_0000_0000_0001,
                    0x9400_0000_0000_0002,
                    0xA400_0000_0000_0003,
                    0xB400_0000_0000_0004,
                    0xC400_0000_0000_0005,
                    0xD400_0000_0000_0006,
                    0xE400_0000_0000_0007,
                    0xF400_0000_0000_0008,
                )
            };
            assert_eq!(ret, 0xCAFE_BABE_8000_0777);
            assert_eq!(unwind_img_slot, unwind_out_ptr);
            assert_eq!(unwind_img_size, 0x8000_0777);
            panic!("simulated unwind after foreign callback");
        }));
        assert!(unwind_res.is_err());
        assert!(capture_slot_raw().is_null());
        assert_eq!(unwind_capture.call_count, 1);
        assert_eq!(unwind_capture.a2, -5);
        assert_eq!(unwind_capture.initial_img, unwind_in_ptr);
        assert_eq!(unwind_capture.initial_img_size, 0x8000_0667);

        // Uncaptured callback after unwind returns fallback without touching
        // `unwind_capture`.
        let mut after_unwind_img_size: u32 = 0x8000_0778;
        // SAFETY: Non-null `img_size` points to a live local `u32`.
        let after_unwind_ret = unsafe {
            forward_load_pe_img(
                record_load_pe_img,
                ptr::null_mut(),
                -7,
                ptr::null_mut(),
                &raw mut after_unwind_img_size,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                0x8600_0000_0000_0001,
                0x9600_0000_0000_0002,
                0xA600_0000_0000_0003,
                0xB600_0000_0000_0004,
                0xC600_0000_0000_0005,
                0xD600_0000_0000_0006,
                0xE600_0000_0000_0007,
                0xF600_0000_0000_0008,
            )
        };
        assert_eq!(after_unwind_ret, UNCAPTURED_RETURN_FALLBACK);
        assert_eq!(after_unwind_img_size, 0x8000_0778);
        assert_eq!(unwind_capture.call_count, 1);

        // Clean reuse after unwind: a new guard installs and captures cleanly,
        // then restores TLS to null on normal drop.
        let mut reuse_out_byte: [u8; 1] = [0x88];
        let reuse_out_ptr = (&raw mut reuse_out_byte).cast::<u8>();
        let mut reuse_capture = CapturedCall::new(
            reuse_out_ptr,
            0x8000_0888,
            0xA500_0000_0000_0888,
            0x8600_0888,
            0x8700_0888,
            0xD00D_F00D_8000_0888,
        );
        let reuse_ptr: *mut CapturedCall = &raw mut reuse_capture;
        // SAFETY: `reuse_ptr` points to live stack storage with no outer
        // references until `reuse_guard` drops.
        let reuse_guard = unsafe { CaptureGuard::install(reuse_ptr) };
        assert_eq!(capture_slot_raw(), reuse_ptr);

        let mut reuse_in_byte: [u8; 1] = [0x99];
        let reuse_in_ptr = (&raw mut reuse_in_byte).cast::<u8>();
        let mut reuse_img_slot: *mut u8 = reuse_in_ptr;
        let mut reuse_img_size: u32 = 0x8000_0999;
        // SAFETY: All non-null pointer arguments point to live local slots.
        let reuse_ret = unsafe {
            forward_load_pe_img(
                record_load_pe_img,
                ptr::null_mut(),
                -6,
                &raw mut reuse_img_slot,
                &raw mut reuse_img_size,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                0x8500_0000_0000_0001,
                0x9500_0000_0000_0002,
                0xA500_0000_0000_0003,
                0xB500_0000_0000_0004,
                0xC500_0000_0000_0005,
                0xD500_0000_0000_0006,
                0xE500_0000_0000_0007,
                0xF500_0000_0000_0008,
            )
        };
        drop(reuse_guard);
        assert!(capture_slot_raw().is_null());
        assert_eq!(reuse_ret, 0xD00D_F00D_8000_0888);
        assert_eq!(reuse_img_slot, reuse_out_ptr);
        assert_eq!(reuse_img_size, 0x8000_0888);
        assert_eq!(reuse_capture.call_count, 1);
        assert_eq!(reuse_capture.a2, -6);
        assert_eq!(reuse_capture.initial_img, reuse_in_ptr);
        assert_eq!(reuse_capture.initial_img_size, 0x8000_0999);
        assert_eq!(unwind_capture.call_count, 1);
    }
}
