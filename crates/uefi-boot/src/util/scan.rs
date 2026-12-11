//! Signed 32-bit RIP-relative displacement patching, resolution, and PE image
//! signature-relative scanning helpers for `uefi-boot`.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/util/scan.hpp` (57 lines)
//! - `reference-hyper-reV/uefi-boot/src/deps/cstd_crt.cpp` (`memcpy` `wp_guard`
//!   semantics)
//! - `reference-hyper-reV/vendor/pe/include/pe/image.hpp` & `sig.hpp`
//!   (`pe::image::sig_scan` default options: `skip_pageable = false`,
//!   `skip_data = true`)
//! - `docs/PORTING.md` §3.4, §3.6, §5 #1 (`uefi-boot` `CR0.WP` Write
//!   Protection Trap), and §5 #41 (Relative-displacement read effects and view
//!   adaptation)
//!
//! # Reference-CRT `CR0.WP` Adaptation Note (`docs/PORTING.md` §5 #41)
//!
//! Reference `scan.hpp:24` calls `cstd::crt::memcpy(&rva, base + rva_off, sizeof(rva))`
//! to perform an unaligned/aliasing-safe 4-byte load into a stack local. Because
//! `uefi-boot/src/deps/cstd_crt.cpp:28-32` wraps every `cstd::crt::memcpy` in
//! `arch::wp_guard`, the C++ reference incidentally reads, clears `CR0.WP`, and
//! restores `CR0` even for this read-only resolution into writable stack memory.
//!
//! Under `docs/PORTING.md` §5 #1 and #41, [`patch_rel`] still routes **every**
//! 4-byte write (including unchanged bytes) through [`crate::arch::write_protected`]
//! (`CR0.WP` guarded), and no other CRT call or code-write path receives an
//! exemption. By contrast, read-only displacement decoding in [`resolve_rel`],
//! [`resolve_rel_mut`], [`resolve_rel_addr`], and the safe slice/PE-view paths
//! ([`resolve_rel_offset`], [`scan_rel`], [`scan_rel_mut`]) deliberately decodes
//! four initialized, stable bytes as unaligned little-endian `i32` without
//! touching `CR0.WP`. This intentionally omits the reference's incidental CPL 0
//! `CR0` serialization effect and is **not** hardware side-effect equivalence; a
//! caller needing serialization must establish it separately.
//!
//! # PE View Adaptation Note (`docs/PORTING.md` §5 #41)
//!
//! In C++, `pe::image*` is a thin pointer directly to a mapped image base in
//! memory, whereas Rust [`pe::ImageRef`] and [`pe::ImageMut`] are safe borrowed
//! byte-slice descriptors whose `sig_scan` returns `Option<usize>` image-relative
//! offsets (with `ScanOptions::default()`: `skip_data = true`,
//! `skip_pageable = false`) and accepts `&[Option<u8>]` without heap allocation.
//! Accordingly, [`resolve_rel_offset`], [`scan_rel`] (const view), and
//! [`scan_rel_mut`] (mutable view) share the same §5 #41 read-only decoding and
//! view-adaptation boundary: they validate the 4 displacement bytes before a
//! safe slice read, perform no `CR0.WP` transition/serialization, and return
//! `Option<usize>` image-relative offsets with target bounds kept separate from
//! decoding (a resolved offset may wrap or lie outside the image and neither
//! validates a dereference nor adds `OptionalHeader64::image_base`).

#[cfg(not(target_arch = "x86_64"))]
compile_error!("uefi-boot::util::scan is x86_64-only");

use core::mem::size_of;
use core::ptr;

use pe::{ImageMut, ImageRef};

/// Encodes the signed 32-bit little-endian RIP-relative displacement matching
/// C++ `static_cast<int32_t>(new_target - (base + rip_off))`.
///
/// Computes `rip = base_addr.wrapping_add(rip_off as usize)` and truncates
/// `new_target_addr.wrapping_sub(rip)` to its low 32 bits as a two's-complement
/// `i32` in little-endian byte order.
#[must_use]
#[inline]
const fn encode_rel_disp(base_addr: usize, new_target_addr: usize, rip_off: u32) -> [u8; 4] {
    let rip = base_addr.wrapping_add(rip_off as usize);
    let expected_rva = new_target_addr.wrapping_sub(rip) as i32;
    expected_rva.to_le_bytes()
}

/// Applies x86-64 RIP-relative address arithmetic matching C++
/// `reinterpret_cast<uintptr_t>(base + rip_off) + rva`:
/// `(base_addr + rip_off) + sign_extend(rva)` modulo `2^64`.
#[must_use]
#[inline]
const fn apply_rel_disp(base_addr: usize, rip_off: u32, rva: i32) -> usize {
    base_addr
        .wrapping_add(rip_off as usize)
        .wrapping_add_signed(rva as isize)
}

/// Reads a 4-byte little-endian signed 32-bit displacement from `base + rva_off`
/// without requiring 4-byte alignment and without forming a Rust reference.
///
/// # Safety
/// - `base` must be non-null and carry valid read provenance for a single
///   allocated/mapped object spanning from `base` through
///   `base + (rva_off as usize) + 4` without wrapping the address space.
/// - All 4 bytes in `[base + rva_off, base + rva_off + 4)` must be initialized
///   and valid for reads, with no concurrent writes, data races, or conflicting
///   `&mut` references during the call.
#[must_use]
#[inline]
unsafe fn read_rel_disp(base: *const u8, rva_off: u32) -> i32 {
    // SAFETY: Caller guarantees `[base, base + rva_off + 4)` stays within one
    // allocated object without wrapping and holds 4 initialized readable bytes
    // with `base`'s read provenance and no conflicting writes.
    let rva_bytes = unsafe {
        let rva_ptr = base.add(rva_off as usize).cast::<[u8; 4]>();
        ptr::read_unaligned(rva_ptr)
    };
    i32::from_le_bytes(rva_bytes)
}

/// Shared displacement-encoding and forwarding core for [`patch_rel`] and host
/// tests.
///
/// Computes the 4-byte little-endian displacement via [`encode_rel_disp`] and
/// forwards `(base.add(rva_off as usize), bytes.as_ptr(), 4)` to `write_fn`
/// without forming any Rust `&mut` reference to live code.
///
/// # Safety
/// - `base` must be non-null and `base.add(rva_off as usize)` must stay within
///   the same allocated/mapped object as `base` without wrapping.
/// - Calling `write_fn(dst, src, 4)` with `dst = base.add(rva_off as usize)`
///   and `src` pointing to a live, initialized 4-byte stack array disjoint from
///   `dst` must be sound.
#[inline]
unsafe fn patch_rel_with<F>(
    base: *mut u8,
    new_target: *const u8,
    rva_off: u32,
    rip_off: u32,
    write_fn: F,
) where
    F: FnOnce(*mut u8, *const u8, usize),
{
    let bytes = encode_rel_disp(base.addr(), new_target.addr(), rip_off);
    // SAFETY: Caller guarantees `base.add(rva_off as usize)` lies in bounds of
    // `base`'s allocated/mapped object without wrapping.
    let dst = unsafe { base.add(rva_off as usize) };
    write_fn(dst, bytes.as_ptr(), size_of::<i32>());
}

/// Patches a 32-bit RIP-relative displacement at `base + rva_off` so the
/// instruction whose next-RIP lies at `base + rip_off` targets `new_target`,
/// routing every 4-byte write (including unchanged bytes) through
/// [`crate::arch::write_protected`] (`CR0.WP` guarded).
///
/// Mechanical port of `util::patch_rel` (`uefi-boot/src/util/scan.hpp:10-18`)
/// under `docs/PORTING.md` §5 #1 and #41.
///
/// # Safety
/// - **Hardware / `CR0.WP` contract:** All [`crate::arch::write_protected`] and
///   [`crate::arch::WpGuard::new`] preconditions must hold on the current
///   `x86_64` CPL 0 logical processor (CPL 0 execution, clearing `CR0.WP` is
///   legal for the active CPU mode, execution stays on the same logical
///   processor, and no interfering `CR0` updates occur until `write_protected`
///   restores `CR0` before returning).
/// - **Destination extent, alignment, provenance, and aliasing:**
///   - `base` must be non-null and carry valid write provenance within a single
///     allocated/mapped object spanning from `base` through
///     `base + (rva_off as usize) + 4` without wrapping the address space.
///   - `[base + rva_off, base + rva_off + 4)` must be valid for 4 contiguous
///     byte writes once `CR0.WP` is cleared (byte alignment 1 suffices; no
///     4-byte alignment is required).
///   - No active Rust references (`&` or `&mut`) or concurrent CPU/DMA accesses
///     may race with `[base + rva_off, base + rva_off + 4)` during the call.
/// - **`new_target` / `rip_off` and truncation vs inaccessible foreign target:**
///   - Neither `new_target` nor `base + rip_off` is dereferenced. `new_target`
///     may refer to a different allocation, an inaccessible foreign address, or
///     a raw numeric address without dereferenceable provenance, and
///     `base.addr() + rip_off` need not lie within `base`'s allocation.
///   - Address arithmetic wraps modulo `2^64` and truncates the signed delta
///     `new_target.addr().wrapping_sub(base.addr().wrapping_add(rip_off as usize))`
///     to its low 32 bits (`i32`, little-endian), matching reference C++
///     `static_cast<int32_t>(new_target - rip)`. Ensuring the signed delta fits
///     in `i32::MIN..=i32::MAX` and that `new_target` is an accessible,
///     properly synchronized executable target is the caller's responsibility.
#[inline]
pub unsafe fn patch_rel(base: *mut u8, new_target: *const u8, rva_off: u32, rip_off: u32) {
    // SAFETY: Caller upholds all `patch_rel` destination extent/provenance and
    // `arch::write_protected` hardware `CR0.WP` contracts. `patch_rel_with`
    // passes `dst = base.add(rva_off as usize)`, a live initialized 4-byte
    // stack source disjoint from `dst`, and `len = 4` directly to
    // `arch::write_protected`.
    unsafe {
        patch_rel_with(base, new_target, rva_off, rip_off, |dst, src, len| {
            crate::arch::write_protected(dst, src, len);
        });
    }
}

/// Resolves a signed 32-bit little-endian RIP-relative displacement at
/// `base + rva_off` relative to `base + rip_off`, returning a `*const u8`
/// target pointer carrying `base`'s provenance.
///
/// Const-pointer counterpart to `util::resolve_rel<const uint8_t*>`
/// (`uefi-boot/src/util/scan.hpp:20-34`). Per `docs/PORTING.md` §5 #41, performs
/// an unaligned 4-byte read without toggling `CR0.WP` (omitting incidental `CR0`
/// serialization; callers needing serialization must establish it separately).
///
/// # Safety
/// - **Source extent, alignment, initialized bytes, provenance, and aliasing:**
///   - `base` must be non-null and carry valid read provenance within a single
///     allocated/mapped object spanning from `base` through
///     `base + (rva_off as usize) + 4` without wrapping the address space.
///   - All 4 bytes in `[base + rva_off, base + rva_off + 4)` must be
///     initialized and valid for reads (byte alignment 1 suffices; no 4-byte
///     alignment is required).
///   - No concurrent writes, data races, or conflicting `&mut` references may
///     alias `[base + rva_off, base + rva_off + 4)` during the call.
/// - **Output pointer lifetime, provenance, and wraparound vs foreign target:**
///   - The returned pointer is computed via
///     `base.wrapping_byte_add(rip_off as usize).wrapping_byte_offset(rva as isize)`,
///     preserving `base`'s read provenance with exact 32-bit sign extension and
///     modulo-`2^64` wrapping; computing the pointer never dereferences
///     `base + rip_off` or the resolved address.
///   - Returning a pointer does **not** prove the target is in bounds,
///     accessible, non-wrapped, or within `base`'s allocation. Callers may
///     dereference the returned pointer only if the resolved address lies
///     within the live allocation/mapping authorized by `base`'s provenance
///     for the caller's access lifetime (and not an inaccessible foreign target
///     or wrapped address).
#[must_use]
#[inline]
pub unsafe fn resolve_rel(base: *const u8, rva_off: u32, rip_off: u32) -> *const u8 {
    // SAFETY: Caller guarantees `[base, base + rva_off + 4)` is within one
    // allocated object without wrapping and contains 4 initialized readable
    // bytes with no conflicting writes.
    let rva = unsafe { read_rel_disp(base, rva_off) };
    base.wrapping_byte_add(rip_off as usize)
        .wrapping_byte_offset(rva as isize)
}

/// Resolves a signed 32-bit little-endian RIP-relative displacement at
/// `base + rva_off` relative to `base + rip_off`, returning a `*mut u8` target
/// pointer carrying `base`'s mutable provenance.
///
/// Mutable-pointer counterpart to `util::resolve_rel<uint8_t*>`
/// (`uefi-boot/src/util/scan.hpp:20-34`). Taking `base: *mut u8` preserves
/// strict mutable provenance without casting `*const u8` to `*mut u8`. Per
/// `docs/PORTING.md` §5 #41, performs an unaligned 4-byte read without toggling
/// `CR0.WP` (omitting incidental `CR0` serialization; callers needing
/// serialization must establish it separately).
///
/// # Safety
/// - **Source extent, alignment, initialized bytes, provenance, and aliasing:**
///   - `base` must be non-null and carry valid read provenance (and write
///     provenance if the caller will write through the returned pointer) within
///     a single allocated/mapped object spanning from `base` through
///     `base + (rva_off as usize) + 4` without wrapping the address space.
///   - All 4 bytes in `[base + rva_off, base + rva_off + 4)` must be
///     initialized and valid for reads (byte alignment 1 suffices; no 4-byte
///     alignment is required).
///   - No concurrent writes, data races, or conflicting `&mut` references may
///     alias `[base + rva_off, base + rva_off + 4)` during the call.
/// - **Output pointer lifetime, provenance, and wraparound vs foreign target:**
///   - The returned pointer is computed via
///     `base.wrapping_byte_add(rip_off as usize).wrapping_byte_offset(rva as isize)`,
///     preserving `base`'s mutable provenance with exact 32-bit sign extension
///     and modulo-`2^64` wrapping; computing the pointer never dereferences
///     `base + rip_off` or the resolved address.
///   - Returning a pointer does **not** prove the target is in bounds,
///     accessible, writable, non-wrapped, or within `base`'s allocation.
///     Callers may dereference or write through the returned pointer only if
///     the resolved address lies within the live allocation/mapping authorized
///     by `base`'s provenance for the caller's access lifetime.
#[must_use]
#[inline]
pub unsafe fn resolve_rel_mut(base: *mut u8, rva_off: u32, rip_off: u32) -> *mut u8 {
    // SAFETY: Caller guarantees `[base, base + rva_off + 4)` is within one
    // allocated object without wrapping and contains 4 initialized readable
    // bytes with no conflicting writes. `cast_const()` retains raw provenance
    // without creating a Rust `&` reference, preserving `base`'s mutability.
    let rva = unsafe { read_rel_disp(base.cast_const(), rva_off) };
    base.wrapping_byte_add(rip_off as usize)
        .wrapping_byte_offset(rva as isize)
}

/// Resolves a signed 32-bit little-endian RIP-relative displacement at
/// `base + rva_off` relative to `base + rip_off`, returning the resolved target
/// address as a raw integral `usize` (`uintptr_t`).
///
/// Integral-return counterpart to `util::resolve_rel<uintptr_t>`
/// (`uefi-boot/src/util/scan.hpp:20-34`). Per `docs/PORTING.md` §5 #41, performs
/// an unaligned 4-byte read without toggling `CR0.WP` (omitting incidental `CR0`
/// serialization; callers needing serialization must establish it separately).
///
/// # Safety
/// - **Source extent, alignment, initialized bytes, provenance, and aliasing:**
///   - `base` must be non-null and carry valid read provenance within a single
///     allocated/mapped object spanning from `base` through
///     `base + (rva_off as usize) + 4` without wrapping the address space.
///   - All 4 bytes in `[base + rva_off, base + rva_off + 4)` must be
///     initialized and valid for reads (byte alignment 1 suffices; no 4-byte
///     alignment is required).
///   - No concurrent writes, data races, or conflicting `&mut` references may
///     alias `[base + rva_off, base + rva_off + 4)` during the call.
/// - **Numeric address semantics:**
///   - The returned `usize` is a plain address value computed with exact
///     32-bit sign extension and modulo-`2^64` wrapping; it carries no pointer
///     provenance and does not establish that a readable or writable object
///     exists at that numeric address.
#[must_use]
#[inline]
pub unsafe fn resolve_rel_addr(base: *const u8, rva_off: u32, rip_off: u32) -> usize {
    // SAFETY: Caller guarantees `[base, base + rva_off + 4)` is within one
    // allocated object without wrapping and contains 4 initialized readable
    // bytes with no conflicting writes.
    let rva = unsafe { read_rel_disp(base, rva_off) };
    apply_rel_disp(base.addr(), rip_off, rva)
}

/// Safe bounds-checked relative-offset resolution over a byte slice.
///
/// Shares the `docs/PORTING.md` §5 #41 read-only decoding boundary (no `CR0.WP`
/// transition or serialization; callers needing serialization must establish it
/// separately). Reads the 4-byte little-endian signed 32-bit displacement at
/// `base_off + rva_off` within `bytes` and returns
/// `(base_off + rip_off) + sign_extend(rva)` modulo `2^64`.
///
/// Returns `None` if `base_off + rva_off + 4` overflows `usize` or exceeds
/// `bytes.len()`. The resolved offset itself is computed with exact wrapping
/// and sign-extension rules and is **not** clamped or guaranteed to lie within
/// `0..bytes.len()`; callers indexing `bytes` or adding to a mapped image base
/// must validate target bounds separately.
#[must_use]
#[inline]
pub fn resolve_rel_offset(
    bytes: &[u8],
    base_off: usize,
    rva_off: u32,
    rip_off: u32,
) -> Option<usize> {
    let rva_start = base_off.checked_add(rva_off as usize)?;
    let rva_end = rva_start.checked_add(size_of::<i32>())?;
    let rva_slice = bytes.get(rva_start..rva_end)?;
    let rva = i32::from_le_bytes([rva_slice[0], rva_slice[1], rva_slice[2], rva_slice[3]]);
    Some(apply_rel_disp(base_off, rip_off, rva))
}

/// Scans a read-only PE32+ image view for `pattern` (using [`ImageRef::sig_scan`]
/// defaults: skips non-code sections, scans pageable code sections) and
/// resolves its signed 32-bit RIP-relative displacement into an image-relative
/// byte offset.
///
/// Const-view counterpart to `util::scan_rel(const pe::image*, ...)`
/// (`uefi-boot/src/util/scan.hpp:47-56`) under `docs/PORTING.md` §5 #41 (same
/// read-only decoding and view-adaptation boundary: no `CR0.WP` transition or
/// serialization, checked 4-byte displacement read, and target bounds separate
/// from decoding so the returned offset may wrap or lie outside the image).
///
/// Returns `None` if `pattern` is empty, does not match any code section, or
/// the 4-byte displacement at `match_off + rva_off` extends past the image
/// buffer. The returned `usize` is an actual image-relative offset (never
/// adding `OptionalHeader64::image_base` and never returning a raw pointer
/// derived from the borrowed [`ImageRef`]).
#[must_use]
#[inline]
pub fn scan_rel(
    img: &ImageRef<'_>,
    pattern: &[Option<u8>],
    rva_off: u32,
    rip_off: u32,
) -> Option<usize> {
    let base_off = img.sig_scan(pattern)?;
    resolve_rel_offset(img.as_bytes(), base_off, rva_off, rip_off)
}

/// Scans a mutable PE32+ image view for `pattern` (using [`ImageMut::sig_scan`]
/// defaults: skips non-code sections, scans pageable code sections) and
/// resolves its signed 32-bit RIP-relative displacement into an image-relative
/// byte offset.
///
/// Mutable-view counterpart to `util::scan_rel(pe::image*, ...)`
/// (`uefi-boot/src/util/scan.hpp:36-45`) under `docs/PORTING.md` §5 #41 (same
/// read-only decoding and view-adaptation boundary: no `CR0.WP` transition or
/// serialization, checked 4-byte displacement read, and target bounds separate
/// from decoding so the returned offset may wrap or lie outside the image).
/// Takes `&ImageMut<'_>` (matching [`ImageMut::sig_scan`] and accepting
/// `&mut ImageMut<'_>` by coercion) and returns an image-relative
/// `Option<usize>` offset rather than a raw mapped pointer derived from the
/// borrowed [`ImageMut`].
#[must_use]
#[inline]
pub fn scan_rel_mut(
    img: &ImageMut<'_>,
    pattern: &[Option<u8>],
    rva_off: u32,
    rip_off: u32,
) -> Option<usize> {
    scan_rel(&img.as_ref(), pattern, rva_off, rip_off)
}

// Compile-time width, signature, and pure displacement-math pins.
const _: () = {
    const fn eq4(a: [u8; 4], b: [u8; 4]) -> bool {
        a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3]
    }

    assert!(size_of::<usize>() == 8);
    assert!(size_of::<isize>() == 8);
    assert!(size_of::<i32>() == 4);
    assert!(size_of::<u32>() == 4);
    assert!(size_of::<*const u8>() == 8);
    assert!(size_of::<*mut u8>() == 8);

    // Pin exact production WP helper signature without invoking CPL 0 assembly.
    let _: unsafe fn(*mut u8, *const u8, usize) = crate::arch::write_protected;

    // Independent literal encoding pins (LE i32 + wrapping + truncation).
    assert!(eq4(
        encode_rel_disp(0x1000, 0x1025, 5),
        [0x20, 0x00, 0x00, 0x00]
    ));
    assert!(eq4(
        encode_rel_disp(0x2000, 0x1FF5, 5),
        [0xF0, 0xFF, 0xFF, 0xFF]
    ));
    assert!(eq4(
        encode_rel_disp(0x3000, 0x3005, 5),
        [0x00, 0x00, 0x00, 0x00]
    ));
    assert!(eq4(
        encode_rel_disp(0x1000, 0x8000_1004, 5),
        [0xFF, 0xFF, 0xFF, 0x7F]
    ));
    assert!(eq4(
        encode_rel_disp(0x9000_0000, 0x1000_0005, 5),
        [0x00, 0x00, 0x00, 0x80]
    ));
    // Truncation past i32 boundaries and >32-bit deltas.
    assert!(eq4(
        encode_rel_disp(0x1000, 0x8000_1005, 5),
        [0x00, 0x00, 0x00, 0x80]
    ));
    assert!(eq4(
        encode_rel_disp(0x9000_0000, 0x1000_0004, 5),
        [0xFF, 0xFF, 0xFF, 0x7F]
    ));
    assert!(eq4(
        encode_rel_disp(0x1000, 0x0000_0001_0000_100A, 5),
        [0x05, 0x00, 0x00, 0x00]
    ));
    // 64-bit base + rip_off wraparound.
    assert!(eq4(
        encode_rel_disp(usize::MAX - 3, 0x16, 10),
        [0x10, 0x00, 0x00, 0x00]
    ));

    // Independent literal decoding pins (sign extension + 64-bit wraparound).
    assert!(apply_rel_disp(0x1000, 5, 0x20) == 0x1025);
    assert!(apply_rel_disp(0x2000, 5, -0x10) == 0x1FF5);
    assert!(apply_rel_disp(0x3000, 5, 0) == 0x3005);
    assert!(apply_rel_disp(0x1000, 5, i32::MAX) == 0x0000_0000_8000_1004);
    assert!(apply_rel_disp(0x1000, 5, i32::MIN) == 0xFFFF_FFFF_8000_1005);
    assert!(apply_rel_disp(0x10, 5, -0x20) == 0xFFFF_FFFF_FFFF_FFF5);
    assert!(apply_rel_disp(0xFFFF_FFFF_FFFF_FFF8, 10, 0x10) == 0x12);

    // High-bit `u32` `rip_off` (`0x8000_0000` and `u32::MAX`) pins.
    // Note: in `encode_rel_disp`, adding or subtracting `2^32` vanishes modulo
    // `2^32` on low-32-bit truncation, so these encoding pins check wrapping
    // arithmetic rather than `u32` sign-vs-zero extension of `rip_off`.
    assert!(eq4(
        encode_rel_disp(0x1000, 0x8000_1020, 0x8000_0000),
        [0x20, 0x00, 0x00, 0x00]
    ));
    assert!(eq4(
        encode_rel_disp(0x1000, 0x0000_0001_0000_0FEF, u32::MAX),
        [0xF0, 0xFF, 0xFF, 0xFF]
    ));

    // Full-width 64-bit `apply_rel_disp` pins distinguish unsigned zero
    // extension of `u32` `rip_off` from sign extension (which differs by 2^32).
    assert!(apply_rel_disp(0x1000, 0x8000_0000, 0) == 0x0000_0000_8000_1000);
    assert!(apply_rel_disp(0x1000, 0x8000_0000, -0x1010) == 0x0000_0000_7FFF_FFF0);
    assert!(apply_rel_disp(0x1000, 0x8000_0000, i32::MIN) == 0x0000_0000_0000_1000);
    assert!(apply_rel_disp(0x1000, u32::MAX, 0) == 0x0000_0001_0000_0FFF);
    assert!(apply_rel_disp(0x1000, u32::MAX, 1) == 0x0000_0001_0000_1000);
    assert!(apply_rel_disp(0x1000, u32::MAX, -1) == 0x0000_0001_0000_0FFE);
    assert!(apply_rel_disp(0xFFFF_FFFF_8000_0010, 0x8000_0000, 0x20) == 0x0000_0000_0000_0030);
};

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::vec;
    use self::std::vec::Vec;
    use super::*;
    use core::cell::{RefCell, UnsafeCell};
    use core::mem::MaybeUninit;
    use pe::{
        DataDirectories, DataDirectory, DosHeader, FileHeader, NtHeaders, OptionalHeader64,
        ScanOptions, SectionCharacteristics, SectionHeader, sig,
    };

    #[repr(align(8))]
    struct AlignedBacking<const N: usize>(UnsafeCell<[u8; N]>);

    impl<const N: usize> AlignedBacking<N> {
        const fn new(bytes: [u8; N]) -> Self {
            Self(UnsafeCell::new(bytes))
        }

        fn as_mut_ptr(&self) -> *mut u8 {
            self.0.get().cast::<u8>()
        }

        fn as_ptr(&self) -> *const u8 {
            self.0.get().cast::<u8>().cast_const()
        }

        fn snapshot(&self) -> [u8; N] {
            let mut out = [0u8; N];
            let base = self.as_ptr();
            let mut i = 0usize;
            while i < N {
                // SAFETY: `self.0` is a live initialized `[u8; N]` accessed
                // solely through raw pointers derived from `UnsafeCell::get`.
                out[i] = unsafe { ptr::read(base.add(i)) };
                i += 1;
            }
            out
        }
    }

    #[repr(align(8))]
    struct AlignedSliceBuf<const N: usize>([u8; N]);

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RecordedWrite {
        dst: *mut u8,
        bytes: [u8; 4],
        len: usize,
    }

    struct MockWriteRecorder {
        writes: RefCell<Vec<RecordedWrite>>,
    }

    impl MockWriteRecorder {
        fn new() -> Self {
            Self {
                writes: RefCell::new(Vec::new()),
            }
        }

        /// Bounded mock replacement for `arch::write_protected` used exclusively
        /// with `patch_rel_with` in host/Miri tests.
        ///
        /// Verifies exact 4-byte length and disjoint `src`/`dst`, copies the
        /// bytes via raw pointer operations preserving provenance, and records
        /// `(dst, bytes, len)` for argument-identity assertions.
        ///
        /// # Safety
        /// `dst` must be valid for 4 contiguous byte writes with raw write
        /// provenance and no conflicting Rust references; `src` must be valid
        /// for `len` initialized byte reads.
        unsafe fn apply_and_record(&self, dst: *mut u8, src: *const u8, len: usize) {
            assert_eq!(len, 4, "patch_rel must forward exact 4-byte write");
            assert!(!dst.is_null(), "forwarded dst must be non-null");
            assert!(!src.is_null(), "forwarded src must be non-null");

            let dst_addr = dst.addr();
            let src_addr = src.addr();
            let dst_end = dst_addr.checked_add(len).expect("dst range must not wrap");
            let src_end = src_addr.checked_add(len).expect("src range must not wrap");
            assert!(
                src_end <= dst_addr || dst_end <= src_addr,
                "forwarded stack src must be disjoint from dst"
            );

            let mut captured = [0u8; 4];
            let mut i = 0usize;
            while i < 4 {
                // SAFETY: Caller guarantees `[src, src + 4)` is initialized and
                // readable and `[dst, dst + 4)` is writable with compatible
                // raw provenance and no conflicting Rust references.
                unsafe {
                    let b = ptr::read(src.add(i));
                    captured[i] = b;
                    ptr::write(dst.add(i), b);
                }
                i += 1;
            }

            self.writes.borrow_mut().push(RecordedWrite {
                dst,
                bytes: captured,
                len,
            });
        }

        fn recorded(&self) -> Vec<RecordedWrite> {
            self.writes.borrow().clone()
        }
    }

    /// Minimal synthetic PE32+ image builder with configurable 4-byte-aligned
    /// `lfanew` and nonzero preferred `OptionalHeader64::image_base`.
    struct SyntheticPeBuilder {
        buf: Vec<u8>,
        lfanew: usize,
        image_base: u64,
        sections: Vec<SectionHeader>,
    }

    impl SyntheticPeBuilder {
        fn new(image_size: usize, lfanew: usize, image_base: u64) -> Self {
            Self {
                buf: vec![0u8; image_size],
                lfanew,
                image_base,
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

            let start = rva as usize;
            self.buf[start..start + data.len()].copy_from_slice(data);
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
                    size_of_code: 0x100,
                    size_of_initialized_data: 0x100,
                    size_of_uninitialized_data: 0,
                    address_of_entry_point: 0x200,
                    base_of_code: 0x200,
                    image_base: self.image_base,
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

    #[test]
    fn resolve_rel_positive_negative_and_zero_deltas_preserve_provenance() {
        let mut init = [0xCCu8; 64];
        // Target bytes inside the same allocation.
        init[7] = 0xB3;
        init[40] = 0xA7;
        init[55] = 0xD9;

        // Forward `call rel32` at offset 16 (disp at misaligned offset 17):
        // rip = 16 + 5 = 21; target = 40 -> disp = +19 = 0x0000_0013 (LE: 13 00 00 00).
        init[16] = 0xE8;
        init[17] = 0x13;
        init[18] = 0x00;
        init[19] = 0x00;
        init[20] = 0x00;

        // Backward `call rel32` at offset 35 (disp at offset 36):
        // rip = 35 + 5 = 40; target = 7 -> disp = -33 = 0xFFFF_FFDF (LE: DF FF FF FF).
        init[35] = 0xE8;
        init[36] = 0xDF;
        init[37] = 0xFF;
        init[38] = 0xFF;
        init[39] = 0xFF;

        // Zero-delta `load_pe_img`-shaped sequence at offset 45 (rva_off=6 -> offset 51,
        // misaligned 3 mod 4; rip_off=10 -> offset 55).
        init[51] = 0x00;
        init[52] = 0x00;
        init[53] = 0x00;
        init[54] = 0x00;

        let backing = AlignedBacking::new(init);
        let root_const = backing.as_ptr();
        let root_mut = backing.as_mut_ptr();

        // Positive delta: const, mut, and integral address forms agree and retain provenance.
        // SAFETY: `backing` is a live initialized 64-byte allocation; all
        // offsets lie strictly inside `backing`.
        unsafe {
            let base_pos = root_const.add(16);
            let target_const = resolve_rel(base_pos, 1, 5);
            let target_mut = resolve_rel_mut(root_mut.add(16), 1, 5);
            let target_addr = resolve_rel_addr(base_pos, 1, 5);

            let expected_const = root_const.add(40);
            let expected_mut = root_mut.add(40);
            assert_eq!(target_const, expected_const);
            assert_eq!(target_mut, expected_mut);
            assert_eq!(target_addr, expected_const.addr());
            assert_eq!(ptr::read(target_const), 0xA7);
            ptr::write(target_mut, 0x5C);
            assert_eq!(ptr::read(expected_const), 0x5C);

            // Negative delta: resolves backward to offset 7 and retains writable provenance.
            let base_neg = root_const.add(35);
            let neg_const = resolve_rel(base_neg, 1, 5);
            let neg_mut = resolve_rel_mut(root_mut.add(35), 1, 5);
            let neg_addr = resolve_rel_addr(base_neg, 1, 5);

            let expected_neg_const = root_const.add(7);
            let expected_neg_mut = root_mut.add(7);
            assert_eq!(neg_const, expected_neg_const);
            assert_eq!(neg_mut, expected_neg_mut);
            assert_eq!(neg_addr, expected_neg_const.addr());
            assert_eq!(ptr::read(neg_const), 0xB3);
            ptr::write(neg_mut, 0x6E);
            assert_eq!(ptr::read(expected_neg_const), 0x6E);

            // Zero delta with `rva_off = 6, rip_off = 10` at misaligned byte offset 51.
            let base_zero = root_const.add(45);
            let zero_const = resolve_rel(base_zero, 6, 10);
            let zero_mut = resolve_rel_mut(root_mut.add(45), 6, 10);
            let zero_addr = resolve_rel_addr(base_zero, 6, 10);

            let expected_zero = root_const.add(55);
            assert_eq!(zero_const, expected_zero);
            assert_eq!(zero_mut, root_mut.add(55));
            assert_eq!(zero_addr, expected_zero.addr());
            assert_eq!(ptr::read(zero_const), 0xD9);

            // `rip_off = 0` with `rva_off = 4` (offset 13 + 4 = 17, disp = +0x13 -> 13 + 0 + 19 = 32).
            let base_rip0 = root_const.add(13);
            assert_eq!(resolve_rel(base_rip0, 4, 0), root_const.add(32));
            assert_eq!(resolve_rel_addr(base_rip0, 4, 0), root_const.add(32).addr());
        }
    }

    #[test]
    fn resolve_rel_i32_boundaries_endianness_and_all_misaligned_offsets() {
        // Test every byte alignment (0, 1, 2, 3 mod 4) with adjacent sentinel bytes
        // flanking the 4-byte displacement to prove exact LE unaligned reads.
        let cases: [([u8; 4], isize); 6] = [
            ([0xFF, 0xFF, 0xFF, 0x7F], 0x7FFF_FFFFisize), // i32::MAX
            ([0x00, 0x00, 0x00, 0x80], -0x8000_0000isize), // i32::MIN
            ([0xFF, 0xFF, 0xFF, 0xFF], -1isize),          // -1
            ([0x01, 0x00, 0x00, 0x00], 1isize),           // +1
            ([0x78, 0x56, 0x34, 0x12], 0x1234_5678isize), // distinct LE positive bytes
            ([0x88, 0xA9, 0xCB, 0xED], -0x1234_5678isize), // distinct LE negative bytes
        ];

        for align_off in 0u32..4u32 {
            for (disp_bytes, expected_delta) in cases {
                let mut init = [0xAAu8; 32];
                // Place distinct sentinels immediately before and after the 4-byte field.
                let field_off = (4 + align_off) as usize;
                init[field_off - 1] = 0x55;
                init[field_off] = disp_bytes[0];
                init[field_off + 1] = disp_bytes[1];
                init[field_off + 2] = disp_bytes[2];
                init[field_off + 3] = disp_bytes[3];
                init[field_off + 4] = 0x33;

                let backing = AlignedBacking::new(init);
                let base_const = backing.as_ptr();
                let base_mut = backing.as_mut_ptr();
                let rva_off = field_off as u32;
                let rip_off = rva_off + 4;

                // Confirm test fixture genuinely exercises the target alignment mod 4.
                assert_eq!((base_const.addr() + field_off) % 4, align_off as usize);

                // SAFETY: `[base, base + field_off + 4)` lies inside the live
                // 32-byte initialized `AlignedBacking`. The returned pointers
                // are compared by address/equality only and never dereferenced.
                unsafe {
                    let got_const = resolve_rel(base_const, rva_off, rip_off);
                    let got_mut = resolve_rel_mut(base_mut, rva_off, rip_off);
                    let got_addr = resolve_rel_addr(base_const, rva_off, rip_off);

                    let expected_addr = base_const
                        .addr()
                        .wrapping_add(rip_off as usize)
                        .wrapping_add_signed(expected_delta);

                    assert_eq!(got_const.addr(), expected_addr);
                    assert_eq!(got_mut.addr(), expected_addr);
                    assert_eq!(got_addr, expected_addr);
                    assert_eq!(
                        got_const,
                        base_const
                            .wrapping_byte_add(rip_off as usize)
                            .wrapping_byte_offset(expected_delta)
                    );
                    assert_eq!(
                        got_mut,
                        base_mut
                            .wrapping_byte_add(rip_off as usize)
                            .wrapping_byte_offset(expected_delta)
                    );
                }
            }
        }
    }

    #[test]
    fn patch_rel_forwards_exact_four_bytes_argument_identity_and_preserves_sentinels() {
        let mut init = [0u8; 64];
        for (idx, slot) in init.iter_mut().enumerate() {
            *slot = 0xA0u8.wrapping_add(idx as u8);
        }

        // Exercise all 4 byte alignments (0, 1, 2, 3 mod 4) for `base + rva_off`.
        let cases: [(usize, u32, u32, usize, [u8; 4]); 4] = [
            // base=8, rva_off=1 -> dst=9 (1 mod 4), rip=13, target=45 -> delta=+32 (0x20)
            (8, 1, 5, 45, [0x20, 0x00, 0x00, 0x00]),
            // base=16, rva_off=6 -> dst=22 (2 mod 4), rip=26, target=6 -> delta=-20 (0xFFFF_FFEC)
            (16, 6, 10, 6, [0xEC, 0xFF, 0xFF, 0xFF]),
            // base=30, rva_off=1 -> dst=31 (3 mod 4), rip=35, target=35 -> delta=0
            (30, 1, 5, 35, [0x00, 0x00, 0x00, 0x00]),
            // base=44, rva_off=4 -> dst=48 (0 mod 4), rip=44, target=12 -> delta=-32 (0xFFFF_FFE0)
            (44, 4, 0, 12, [0xE0, 0xFF, 0xFF, 0xFF]),
        ];

        for (base_off, rva_off, rip_off, target_off, expected_bytes) in cases {
            let backing = AlignedBacking::new(init);
            let recorder = MockWriteRecorder::new();

            // SAFETY: `backing` is a live 64-byte `UnsafeCell` buffer; all
            // offsets stay within `0..64` and `recorder` performs raw copies
            // without conflicting references.
            unsafe {
                let base = backing.as_mut_ptr().add(base_off);
                let target = backing.as_ptr().add(target_off);
                let expected_dst = base.add(rva_off as usize);

                patch_rel_with(base, target, rva_off, rip_off, |dst, src, len| {
                    recorder.apply_and_record(dst, src, len);
                });

                let writes = recorder.recorded();
                assert_eq!(writes.len(), 1);
                assert_eq!(writes[0].dst, expected_dst);
                assert_eq!(writes[0].bytes, expected_bytes);
                assert_eq!(writes[0].len, 4);

                // Every byte outside `[base_off + rva_off, base_off + rva_off + 4)`
                // must remain bit-for-bit identical to the initial sentinels.
                let mut expected_buf = init;
                let patch_start = base_off + rva_off as usize;
                expected_buf[patch_start..patch_start + 4].copy_from_slice(&expected_bytes);
                assert_eq!(backing.snapshot(), expected_buf);

                // Round-trip resolution lands back on `target` exactly.
                assert_eq!(resolve_rel(base.cast_const(), rva_off, rip_off), target);
                assert_eq!(
                    resolve_rel_addr(base.cast_const(), rva_off, rip_off),
                    target.addr()
                );
            }
        }

        // Bounded native-only non-invoked function-pointer escape: retains the
        // actual public `patch_rel` -> `arch::write_protected` -> `CR0`
        // transport for native codegen without ever invoking CPL 0 operations.
        // All semantic assertions above remain active under Miri; emitted
        // instruction checks and CPL 0 execution remain separate gates
        // (`PORTING.md` §5 #41).
        #[cfg(not(miri))]
        {
            let public_patch_rel: unsafe fn(*mut u8, *const u8, u32, u32) = patch_rel;
            let retained: *const () = core::hint::black_box(public_patch_rel as *const ());
            assert!(!retained.is_null());
        }
    }

    #[test]
    fn patch_rel_i32_boundaries_truncation_and_inaccessible_foreign_target() {
        let mut init = [0u8; 32];
        for (idx, slot) in init.iter_mut().enumerate() {
            *slot = 0x50u8.wrapping_add(idx as u8);
        }

        // Exercise exact i32 boundaries, signed overflow/underflow truncation,
        // and high-32-bit truncation using synthetic inaccessible foreign
        // targets (`without_provenance`, never dereferenced).
        let cases: [(usize, [u8; 4]); 7] = [
            (0x0000_0000_7FFF_FFFFusize, [0xFF, 0xFF, 0xFF, 0x7F]), // +i32::MAX
            (0xFFFF_FFFF_8000_0000usize, [0x00, 0x00, 0x00, 0x80]), // i32::MIN (-2^31)
            (0x0000_0000_8000_0000usize, [0x00, 0x00, 0x00, 0x80]), // +2^31 truncates to i32::MIN
            (0xFFFF_FFFF_7FFF_FFFFusize, [0xFF, 0xFF, 0xFF, 0x7F]), // -(2^31 + 1) truncates to i32::MAX
            (0x0000_0001_0000_0005usize, [0x05, 0x00, 0x00, 0x00]), // >32-bit positive truncates to +5
            (0xFFFF_FFFE_FFFF_FFFBusize, [0xFB, 0xFF, 0xFF, 0xFF]), // >32-bit negative truncates to -5
            (0x0000_0000_1234_5678usize, [0x78, 0x56, 0x34, 0x12]), // distinct LE byte order
        ];

        for (unsigned_delta, expected_bytes) in cases {
            let backing = AlignedBacking::new(init);
            let recorder = MockWriteRecorder::new();

            // Misaligned base (`+3`) and odd `rva_off` (`+2` -> total offset 5, 1 mod 4).
            let base_off = 3usize;
            let rva_off = 2u32;
            let rip_off = 6u32;

            // SAFETY: `[base, base + rva_off + 4)` lies inside the 32-byte
            // `AlignedBacking`. `foreign_target` is never dereferenced.
            unsafe {
                let base = backing.as_mut_ptr().add(base_off);
                let rip_addr = base.addr().wrapping_add(rip_off as usize);
                let foreign_target: *const u8 =
                    ptr::without_provenance(rip_addr.wrapping_add(unsigned_delta));

                patch_rel_with(base, foreign_target, rva_off, rip_off, |dst, src, len| {
                    recorder.apply_and_record(dst, src, len);
                });

                let writes = recorder.recorded();
                assert_eq!(writes.len(), 1);
                assert_eq!(writes[0].dst, base.add(rva_off as usize));
                assert_eq!(writes[0].bytes, expected_bytes);
                assert_eq!(writes[0].len, 4);

                let mut expected_buf = init;
                expected_buf[5..9].copy_from_slice(&expected_bytes);
                assert_eq!(backing.snapshot(), expected_buf);
            }
        }

        // Direct check of 64-bit `base + rip_off` wraparound in shared encoder.
        assert_eq!(
            encode_rel_disp(usize::MAX - 3, 0x16, 10),
            [0x10, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn resolve_rel_and_patch_rel_round_trip_mut_pointer_in_single_object() {
        let mut init = [0x90u8; 64];
        init[2] = 0x11;
        init[45] = 0x22;
        // Initial forward call at offset 9 (disp at offset 10, rip = 14 -> target 45, disp = +31).
        init[9] = 0xE8;
        init[10] = 0x1F;
        init[11] = 0x00;
        init[12] = 0x00;
        init[13] = 0x00;
        // Flanking sentinels around displacement bytes 10..14.
        init[8] = 0xAA;
        init[14] = 0xBB;

        let backing = AlignedBacking::new(init);
        let recorder = MockWriteRecorder::new();

        // SAFETY: All accesses lie within the 64-byte `AlignedBacking`.
        unsafe {
            let call_site = backing.as_mut_ptr().add(9);
            let orig_target = resolve_rel_mut(call_site, 1, 5);
            assert_eq!(orig_target, backing.as_mut_ptr().add(45));
            assert_eq!(ptr::read(orig_target), 0x22);

            // Retarget backward to offset 2: delta = 2 - 14 = -12 = 0xFFFF_FFF4 (LE: F4 FF FF FF).
            let new_target = backing.as_ptr().add(2);
            patch_rel_with(call_site, new_target, 1, 5, |dst, src, len| {
                recorder.apply_and_record(dst, src, len);
            });

            let writes = recorder.recorded();
            assert_eq!(writes.len(), 1);
            assert_eq!(writes[0].dst, call_site.add(1));
            assert_eq!(writes[0].bytes, [0xF4, 0xFF, 0xFF, 0xFF]);
            assert_eq!(writes[0].len, 4);

            // Adjacent bytes untouched.
            let snap = backing.snapshot();
            assert_eq!(snap[8], 0xAA);
            assert_eq!(snap[9], 0xE8);
            assert_eq!(snap[14], 0xBB);

            // Re-resolving yields offset 2 with live mutable provenance.
            let patched_target = resolve_rel_mut(call_site, 1, 5);
            assert_eq!(patched_target, backing.as_mut_ptr().add(2));
            assert_eq!(ptr::read(patched_target), 0x11);
            ptr::write(patched_target, 0x77);
            assert_eq!(backing.snapshot()[2], 0x77);
        }
    }

    #[test]
    fn resolve_rel_offset_valid_and_validated_malformed_bounds() {
        let mut buf = [0xEEu8; 16];
        // Valid 4-byte displacement at exact tail `12..16`: disp = -0x20 (LE: E0 FF FF FF).
        buf[12] = 0xE0;
        buf[13] = 0xFF;
        buf[14] = 0xFF;
        buf[15] = 0xFF;

        // Positive control: `base_off (11) + rva_off (1) + 4 == 16 == buf.len()`.
        // `11 + 5 + (-0x20) = 16 - 32 = -16 mod 2^64 = 0xFFFF_FFFF_FFFF_FFF0`.
        assert_eq!(
            resolve_rel_offset(&buf, 11, 1, 5),
            Some(0xFFFF_FFFF_FFFF_FFF0usize)
        );

        // Positive control with in-bounds result: `base_off = 11, rva_off = 1, rip_off = 0x25`:
        // `11 + 0x25 - 0x20 = 16`.
        assert_eq!(resolve_rel_offset(&buf, 11, 1, 0x25), Some(16));

        // Validated out-of-bounds / overflow rejections.
        assert_eq!(resolve_rel_offset(&buf, 12, 1, 5), None); // 12 + 1 + 4 = 17 > 16
        assert_eq!(resolve_rel_offset(&buf, 16, 0, 4), None); // base_off == len
        assert_eq!(resolve_rel_offset(&buf, usize::MAX - 2, 3, 5), None); // base_off + rva_off overflow
        assert_eq!(resolve_rel_offset(&buf, usize::MAX - 3, 0, 5), None); // rva_start + 4 overflow
        assert_eq!(resolve_rel_offset(&[], 0, 0, 0), None);

        // Direct `base_off == 0` and exact `Some(0)` target witnesses with
        // independent nonzero and OOB controls:
        // - `[0..4]`  = +0x44 (LE: 44 00 00 00) -> `0 + 0 + 0x44 = Some(0x44)`
        // - `[4..8]`  = 0     (LE: 00 00 00 00) -> `0 + 0 + 0 = Some(0)`
        // - `[8..12]` = -13   (LE: F3 FF FF FF) -> `0 + 13 - 13 = Some(0)`,
        //   `8 + 5 - 13 = Some(0)`, and `8 + 6 - 13 = Some(1)`
        let mut zero_buf = [0xAAu8; 16];
        zero_buf[0..4].copy_from_slice(&[0x44, 0x00, 0x00, 0x00]);
        zero_buf[4..8].copy_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        zero_buf[8..12].copy_from_slice(&[0xF3, 0xFF, 0xFF, 0xFF]);
        assert_eq!(resolve_rel_offset(&zero_buf, 0, 4, 0), Some(0));
        assert_eq!(resolve_rel_offset(&zero_buf, 0, 8, 13), Some(0));
        assert_eq!(resolve_rel_offset(&zero_buf, 8, 0, 5), Some(0));
        assert_eq!(resolve_rel_offset(&zero_buf, 0, 0, 0), Some(0x44));
        assert_eq!(resolve_rel_offset(&zero_buf, 8, 0, 6), Some(1));
        assert_eq!(resolve_rel_offset(&zero_buf, 0, 13, 0), None); // 0 + 13 + 4 = 17 > 16
    }

    #[test]
    fn scan_rel_const_and_mut_pe_positive_miss_section_filter_and_image_offset_not_preferred_base()
    {
        const PREFERRED_BASE: u64 = 0x0000_0001_4000_0000;

        // `lfanew = 0x44` (4-byte aligned, not 8-byte aligned) matching real MSVC PE32+ images.
        let mut builder = SyntheticPeBuilder::new(0x400, 0x44, PREFERRED_BASE);

        // Non-code `.data` section at RVA 0x200 containing a decoy of the exact same
        // pattern with a different displacement (+0x7777). Must be skipped by default
        // (`ScanOptions::default().skip_data == true`).
        let mut data_sec = [0x00u8; 0x80];
        data_sec[0x10..0x18].copy_from_slice(&[
            0x48, 0x8B, 0x05, 0x77, 0x77, 0x00, 0x00, 0xC3, // decoy
        ]);
        builder.add_section(
            b".data",
            0x200,
            0x80,
            SectionCharacteristics::CNT_INIT_DATA
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_WRITE,
            &data_sec,
        );

        // Pageable code section (`CNT_CODE` without `MEM_NOT_PAGED`) at RVA 0x300.
        // Must be scanned by default (`ScanOptions::default().skip_pageable == false`).
        let mut code_sec = [0x90u8; 0x100];
        // Match 1 at section offset 0x13 -> image offset 0x313 (misaligned disp at 0x316):
        // `48 8B 05 <+0x40> C3`, rva_off = 3, rip_off = 7 -> 0x313 + 7 + 0x40 = 0x35A.
        code_sec[0x13..0x1B].copy_from_slice(&[0x48, 0x8B, 0x05, 0x40, 0x00, 0x00, 0x00, 0xC3]);
        // Match 2 (`load_pe_img`-style `rva_off = 6, rip_off = 10`, negative delta -0x24)
        // at section offset 0x80 -> image offset 0x380 -> 0x380 + 10 - 0x24 = 0x366.
        code_sec[0x80..0x8B].copy_from_slice(&[
            0x48, 0x89, 0x44, 0x24, 0x20, 0xE8, 0xDC, 0xFF, 0xFF, 0xFF, 0x8B,
        ]);
        builder.add_section(
            b"PAGE",
            0x300,
            0x100,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ,
            &code_sec,
        );

        let mut pe_bytes = builder.build();

        let pat_pos = sig!("48 8B 05 ? ? ? ? C3");
        let pat_neg = sig!("48 89 44 24 ? E8 ? ? ? ? 8B");
        let pat_miss = sig!("DE AD BE EF CA FE");

        // Const `ImageRef` adapter: verifies actual image-relative offset (NOT preferred base).
        {
            let img_ref = ImageRef::from_bytes(&pe_bytes).expect("valid synthetic PE32+");
            assert_eq!(img_ref.image_base(), PREFERRED_BASE);

            let got_pos = scan_rel(&img_ref, &pat_pos, 3, 7);
            assert_eq!(got_pos, Some(0x35A));
            assert_ne!(got_pos, Some((PREFERRED_BASE as usize) + 0x35A));

            let got_neg = scan_rel(&img_ref, &pat_neg, 6, 10);
            assert_eq!(got_neg, Some(0x366));
            assert_ne!(got_neg, Some((PREFERRED_BASE as usize) + 0x366));

            assert_eq!(scan_rel(&img_ref, &pat_miss, 1, 5), None);
            assert_eq!(scan_rel(&img_ref, &[], 1, 5), None);
        }

        // Unaligned 1-byte-offset PE buffer check under Miri (`addr % 2 == 1`).
        {
            let mut aligned = AlignedSliceBuf([0u8; 0x408]);
            aligned.0[1..1 + pe_bytes.len()].copy_from_slice(&pe_bytes);
            let unaligned_slice = &aligned.0[1..1 + pe_bytes.len()];
            assert_eq!(unaligned_slice.as_ptr().addr() % 2, 1);

            let img_ref = ImageRef::from_bytes(unaligned_slice).expect("valid unaligned PE32+");
            assert_eq!(scan_rel(&img_ref, &pat_pos, 3, 7), Some(0x35A));
            assert_eq!(scan_rel(&img_ref, &pat_neg, 6, 10), Some(0x366));
        }

        // Mutable `ImageMut` adapter (via both `&ImageMut` and `&mut ImageMut` coercion).
        {
            let mut img_mut = ImageMut::from_bytes(&mut pe_bytes).expect("valid mutable PE32+");
            assert_eq!(img_mut.image_base(), PREFERRED_BASE);

            assert_eq!(scan_rel_mut(&img_mut, &pat_pos, 3, 7), Some(0x35A));
            assert_eq!(scan_rel_mut(&mut img_mut, &pat_neg, 6, 10), Some(0x366));
            assert_eq!(scan_rel_mut(&img_mut, &pat_miss, 1, 5), None);
            assert_eq!(scan_rel_mut(&img_mut, &[], 1, 5), None);
        }
    }

    #[test]
    fn scan_rel_last_valid_match_and_truncated_displacement_bounds() {
        const PREFERRED_BASE: u64 = 0xFFFF_F800_1234_0000;

        // `.text` occupies `[0x200, 0x220)` right up to the end of the image buffer (`0x220`).
        let mut builder = SyntheticPeBuilder::new(0x220, 0x44, PREFERRED_BASE);
        let mut text = [0x90u8; 0x20];

        // Place a 5-byte `call rel32` at the exact final valid match offset:
        // section offset `0x20 - 5 = 0x1B` -> image offset `0x21B`.
        // `rip = 0x21B + 5 = 0x220`; disp = `-0x1B` (LE: E5 FF FF FF) -> target `0x205`.
        text[0x1B..0x20].copy_from_slice(&[0xE8, 0xE5, 0xFF, 0xFF, 0xFF]);

        builder.add_section(
            b".text",
            0x200,
            0x20,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_NOT_PAGED,
            &text,
        );

        let mut pe_bytes = builder.build();
        let last_call_pat = sig!("E8 ? ? ? ?");
        let tail_pat = sig!("E8 E5 FF FF FF");

        // Last-valid-offset match succeeds for both const and mutable adapters.
        {
            let img_ref = ImageRef::from_bytes(&pe_bytes).expect("valid synthetic PE32+");
            assert_eq!(scan_rel(&img_ref, &last_call_pat, 1, 5), Some(0x205));
            assert_eq!(scan_rel(&img_ref, &tail_pat, 1, 5), Some(0x205));

            // Positive control matched at `0x21B`, `rva_off = 1` ends at `0x220 == len`.
            // Shifting `rva_off` by 1 byte (`rva_off = 2`) makes `rva_end = 0x221 > 0x220`:
            // validated displacement bounds must reject cleanly with `None`.
            assert_eq!(scan_rel(&img_ref, &tail_pat, 2, 6), None);
            assert_eq!(scan_rel(&img_ref, &tail_pat, u32::MAX, 5), None);
        }

        {
            let img_mut = ImageMut::from_bytes(&mut pe_bytes).expect("valid mutable PE32+");
            assert_eq!(scan_rel_mut(&img_mut, &last_call_pat, 1, 5), Some(0x205));
            assert_eq!(scan_rel_mut(&img_mut, &tail_pat, 2, 6), None);
            assert_eq!(scan_rel_mut(&img_mut, &tail_pat, u32::MAX, 5), None);
        }
    }

    #[repr(align(8))]
    struct AlignedUninit<const N: usize>([MaybeUninit<u8>; N]);

    #[test]
    fn patch_rel_unchanged_four_bytes_still_forwards_protected_write() {
        let mut init = [0u8; 32];
        for (idx, slot) in init.iter_mut().enumerate() {
            *slot = 0x30u8.wrapping_add(idx as u8);
        }

        // base_off = 5, rva_off = 2 -> dst at offset 7 (misaligned 3 mod 4),
        // rip = 5 + 6 = 11, target = 29 -> delta = +18 = 0x0000_0012.
        let expected_bytes = [0x12u8, 0x00, 0x00, 0x00];
        init[7..11].copy_from_slice(&expected_bytes);

        let backing = AlignedBacking::new(init);
        let recorder = MockWriteRecorder::new();

        // SAFETY: `backing` is a live 32-byte `UnsafeCell` buffer; all offsets
        // lie within `0..32` and `recorder` accesses only raw pointers.
        unsafe {
            let base = backing.as_mut_ptr().add(5);
            let target = backing.as_ptr().add(29);
            let expected_dst = base.add(2);

            // Call twice even though `dst` already holds the exact 4 bytes:
            // `patch_rel` must unconditionally forward both protected writes.
            patch_rel_with(base, target, 2, 6, |dst, src, len| {
                recorder.apply_and_record(dst, src, len);
            });
            patch_rel_with(base, target, 2, 6, |dst, src, len| {
                recorder.apply_and_record(dst, src, len);
            });

            let writes = recorder.recorded();
            assert_eq!(writes.len(), 2);
            assert_eq!(
                writes[0],
                RecordedWrite {
                    dst: expected_dst,
                    bytes: expected_bytes,
                    len: 4,
                }
            );
            assert_eq!(
                writes[1],
                RecordedWrite {
                    dst: expected_dst,
                    bytes: expected_bytes,
                    len: 4,
                }
            );

            // Both the 4 target bytes and all flanking sentinel bytes match `init`.
            let snap = backing.snapshot();
            assert_eq!(snap[6], 0x36);
            assert_eq!(snap[11], 0x3B);
            assert_eq!(snap, init);
            assert_eq!(resolve_rel(base.cast_const(), 2, 6), target);
        }
    }

    #[test]
    fn resolve_and_patch_rel_maybe_uninit_bounds_readonly_and_exclusive_mut_provenance() {
        // 1. Immutable read-only buffer (no `UnsafeCell`, no `mut`) for `resolve_rel`
        // and `resolve_rel_addr`, including live dereference of the returned `*const u8`.
        static RO_BUF: [u8; 24] = [
            0xCC, 0xCC, 0xCC, 0xCC, 0xE8, 0x0B, 0x00, 0x00, // base=4, disp +11 at 5..9
            0x00, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, // rip=9, target=20
            0xCC, 0xCC, 0xCC, 0xCC, 0x5D, 0xCC, 0xCC, 0xCC, // target byte 0x5D at 20
        ];
        // SAFETY: `RO_BUF` is a live immutable static of 24 initialized bytes.
        unsafe {
            let ro_root = RO_BUF.as_ptr();
            let ro_base = ro_root.add(4);
            let got_const = resolve_rel(ro_base, 1, 5);
            let got_addr = resolve_rel_addr(ro_base, 1, 5);
            let expected = ro_root.add(20);
            assert_eq!(got_const, expected);
            assert_eq!(got_addr, expected.addr());
            assert_eq!(ptr::read(got_const), 0x5D);
        }

        // 2. Immutable `MaybeUninit` with uninit prefix and uninit tail: only the
        // 4 actual read bytes `[7..11]` are initialized; stray reads fail Miri.
        let ro_uninit_mid = {
            let mut raw = [MaybeUninit::<u8>::uninit(); 24];
            // disp = -0x20 (LE: E0 FF FF FF) at misaligned offset 7 (3 mod 4).
            raw[7] = MaybeUninit::new(0xE0);
            raw[8] = MaybeUninit::new(0xFF);
            raw[9] = MaybeUninit::new(0xFF);
            raw[10] = MaybeUninit::new(0xFF);
            AlignedUninit(raw)
        };
        // SAFETY: `[base + 5, base + 9)` = `[7..11]` holds 4 initialized bytes
        // inside `ro_uninit_mid`. Returned pointer is observed by address/equality only.
        unsafe {
            let root = ro_uninit_mid.0.as_ptr().cast::<u8>();
            let base = root.add(2);
            assert_eq!(base.add(5).addr() % 4, 3);
            let got_const = resolve_rel(base, 5, 9);
            let got_addr = resolve_rel_addr(base, 5, 9);
            let expected = base.wrapping_byte_add(9).wrapping_byte_offset(-0x20);
            assert_eq!(got_const, expected);
            assert_eq!(got_addr, expected.addr());
        }

        // 3. `MaybeUninit` at exact allocation end (uninit prefix `[0..3]`, initialized
        // displacement `[3..7]` right against the 7-byte allocation end, zero tail),
        // tested for both immutable (`resolve_rel`/`resolve_rel_addr`) and mutable
        // (`resolve_rel_mut`) origins.
        let ro_uninit_end = {
            let mut raw = [MaybeUninit::<u8>::uninit(); 7];
            // disp = +0x14 (LE: 14 00 00 00) at offset 3..7.
            raw[3] = MaybeUninit::new(0x14);
            raw[4] = MaybeUninit::new(0x00);
            raw[5] = MaybeUninit::new(0x00);
            raw[6] = MaybeUninit::new(0x00);
            AlignedUninit(raw)
        };
        // SAFETY: `[base + 1, base + 5)` = `[3..7]` holds 4 initialized bytes up to
        // exact allocation end. Returned pointer is never dereferenced.
        unsafe {
            let root = ro_uninit_end.0.as_ptr().cast::<u8>();
            let base = root.add(2);
            let expected = base.wrapping_byte_add(5).wrapping_byte_offset(0x14);
            assert_eq!(resolve_rel(base, 1, 5), expected);
            assert_eq!(resolve_rel_addr(base, 1, 5), expected.addr());
        }

        let mut rw_uninit_end = AlignedUninit([MaybeUninit::<u8>::uninit(); 7]);
        rw_uninit_end.0[3] = MaybeUninit::new(0x14);
        rw_uninit_end.0[4] = MaybeUninit::new(0x00);
        rw_uninit_end.0[5] = MaybeUninit::new(0x00);
        rw_uninit_end.0[6] = MaybeUninit::new(0x00);
        // SAFETY: `[base + 1, base + 5)` = `[3..7]` holds 4 initialized bytes up to
        // exact allocation end. Returned pointer is never dereferenced.
        unsafe {
            let root = rw_uninit_end.0.as_mut_ptr().cast::<u8>();
            let base = root.add(2);
            let expected_mut = base.wrapping_byte_add(5).wrapping_byte_offset(0x14);
            let got_mut = resolve_rel_mut(base, 1, 5);
            assert_eq!(got_mut, expected_mut);
            assert_eq!(got_mut.addr(), expected_mut.addr());
        }

        // 4. `patch_rel_with` into completely uninitialized `MaybeUninit` storage
        // (both with uninit prefix+tail and at exact allocation end). Neither
        // `patch_rel_with` nor `MockWriteRecorder::apply_and_record` reads `dst`
        // before writing or forms Rust references over uninit bytes.
        let mut patch_uninit_mid = AlignedUninit([MaybeUninit::<u8>::uninit(); 16]);
        let recorder_mid = MockWriteRecorder::new();
        // SAFETY: `base.add(3)` = offset 5 has 4 writable bytes `[5..9]` inside the
        // 16-byte allocation; `target` is never dereferenced; only written `[5..9]`
        // are read afterward.
        unsafe {
            let root = patch_uninit_mid.0.as_mut_ptr().cast::<u8>();
            let base = root.add(2);
            let rip_addr = base.addr().wrapping_add(7);
            let target: *const u8 = ptr::without_provenance(rip_addr.wrapping_add(0x0000_0034));

            patch_rel_with(base, target, 3, 7, |dst, src, len| {
                recorder_mid.apply_and_record(dst, src, len);
            });

            let writes = recorder_mid.recorded();
            assert_eq!(writes.len(), 1);
            assert_eq!(writes[0].dst, root.add(5));
            assert_eq!(writes[0].bytes, [0x34, 0x00, 0x00, 0x00]);
            assert_eq!(writes[0].len, 4);

            assert_eq!(
                [
                    ptr::read(root.add(5)),
                    ptr::read(root.add(6)),
                    ptr::read(root.add(7)),
                    ptr::read(root.add(8)),
                ],
                [0x34, 0x00, 0x00, 0x00]
            );
            assert_eq!(resolve_rel_addr(base.cast_const(), 3, 7), target.addr());
        }

        let mut patch_uninit_end = AlignedUninit([MaybeUninit::<u8>::uninit(); 9]);
        let recorder_end = MockWriteRecorder::new();
        // SAFETY: `base.add(3)` = offset 5 has 4 writable bytes `[5..9]` right at
        // exact allocation end; only `[5..9]` are read after the write.
        unsafe {
            let root = patch_uninit_end.0.as_mut_ptr().cast::<u8>();
            let base = root.add(2);
            let rip_addr = base.addr().wrapping_add(7);
            let target: *const u8 = ptr::without_provenance(rip_addr.wrapping_sub(0x0000_0018));

            patch_rel_with(base, target, 3, 7, |dst, src, len| {
                recorder_end.apply_and_record(dst, src, len);
            });

            let writes = recorder_end.recorded();
            assert_eq!(writes.len(), 1);
            assert_eq!(writes[0].dst, root.add(5));
            assert_eq!(writes[0].bytes, [0xE8, 0xFF, 0xFF, 0xFF]);
            assert_eq!(writes[0].len, 4);

            assert_eq!(
                [
                    ptr::read(root.add(5)),
                    ptr::read(root.add(6)),
                    ptr::read(root.add(7)),
                    ptr::read(root.add(8)),
                ],
                [0xE8, 0xFF, 0xFF, 0xFF]
            );
            assert_eq!(resolve_rel_addr(base.cast_const(), 3, 7), target.addr());
        }

        // 5. Exclusive `&mut` origin (no `UnsafeCell`) where `resolve_rel_mut` returns
        // a pointer *inside* the 4-byte displacement itself, followed by live write.
        let mut excl_inside = [0xAAu8; 32];
        // base = 8, rva_off = 1 (disp bytes 9..13), rip_off = 5 (rip = 13),
        // disp = -3 (LE: FD FF FF FF) -> target = 10 (inside 9..13).
        excl_inside[9..13].copy_from_slice(&[0xFD, 0xFF, 0xFF, 0xFF]);
        let inside_base_addr: usize;
        let inside_got_addr: usize;
        // SAFETY: Single exclusive `&mut excl_inside` origin; `[8, 13)` is initialized
        // and the resolved target at index 10 lies inside `excl_inside` with no
        // conflicting references.
        unsafe {
            let root = excl_inside.as_mut_ptr();
            let base = root.add(8);
            inside_base_addr = base.addr();
            let target_mut = resolve_rel_mut(base, 1, 5);
            inside_got_addr = target_mut.addr();
            assert_eq!(ptr::read(target_mut), 0xFF);
            ptr::write(target_mut, 0x5A);
        }
        assert_eq!(inside_got_addr, inside_base_addr + 2);
        assert_eq!(excl_inside[8], 0xAA);
        assert_eq!(excl_inside[9], 0xFD);
        assert_eq!(excl_inside[10], 0x5A);
        assert_eq!(excl_inside[11], 0xFF);
        assert_eq!(excl_inside[12], 0xFF);
        assert_eq!(excl_inside[13], 0xAA);

        // 6. Exclusive `&mut` origin for zero-delta `resolve_rel_mut` with live write.
        let mut excl_zero = [0xCCu8; 32];
        // base = 5, rva_off = 6 (disp bytes 11..15 = 0), rip_off = 10 -> target = 15.
        excl_zero[11..15].copy_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        excl_zero[15] = 0xD9;
        let zero_base_addr: usize;
        let zero_got_addr: usize;
        // SAFETY: Single exclusive `&mut excl_zero` origin; `[5, 16)` is initialized
        // and the resolved target at index 15 lies inside `excl_zero` with no
        // conflicting references.
        unsafe {
            let root = excl_zero.as_mut_ptr();
            let base = root.add(5);
            zero_base_addr = base.addr();
            let zero_mut = resolve_rel_mut(base, 6, 10);
            zero_got_addr = zero_mut.addr();
            assert_eq!(ptr::read(zero_mut), 0xD9);
            ptr::write(zero_mut, 0x42);
        }
        assert_eq!(zero_got_addr, zero_base_addr + 10);
        assert_eq!(excl_zero[14], 0x00);
        assert_eq!(excl_zero[15], 0x42);
        assert_eq!(excl_zero[16], 0xCC);
    }

    #[test]
    fn rip_off_high_bit_full_width_and_small_buffer_out_of_bounds_intermediate_round_trip() {
        // 1. Runtime full-width 64-bit checks for high-bit `u32` `rip_off` values
        // (`0x8000_0000` and `u32::MAX`): unsigned zero-extension differs by `2^32`
        // from erroneous sign-extension across `apply_rel_disp`, `resolve_rel*`,
        // and `resolve_rel_offset`. Resolved target pointers (returning in bounds
        // for case 2 after an out-of-bounds intermediate; out of bounds for the
        // other three cases) are observed by address/equality only and never
        // dereferenced.
        let high_rip_cases: [(u32, [u8; 4], i32, usize); 4] = [
            (
                0x8000_0000,
                [0x20, 0x00, 0x00, 0x00],
                0x20,
                0x0000_0000_8000_0023,
            ),
            (
                0x8000_0000,
                [0x00, 0x00, 0x00, 0x80],
                i32::MIN,
                0x0000_0000_0000_0003,
            ),
            (u32::MAX, [0x01, 0x00, 0x00, 0x00], 1, 0x0000_0001_0000_0003),
            (
                u32::MAX,
                [0xF0, 0xFF, 0xFF, 0xFF],
                -0x10,
                0x0000_0000_FFFF_FFF2,
            ),
        ];

        for (rip_off, disp_bytes, disp_val, expected_slice_off) in high_rip_cases {
            let mut slice_buf = [0xAAu8; 16];
            // base_off = 3, rva_off = 2 -> disp at 5..9.
            slice_buf[5..9].copy_from_slice(&disp_bytes);

            let wrong_sign_ext_off = 3usize
                .wrapping_add((rip_off as i32) as isize as usize)
                .wrapping_add_signed(disp_val as isize);
            assert_ne!(expected_slice_off, wrong_sign_ext_off);

            assert_eq!(apply_rel_disp(3, rip_off, disp_val), expected_slice_off);
            assert_eq!(
                resolve_rel_offset(&slice_buf, 3, 2, rip_off),
                Some(expected_slice_off)
            );

            let backing = AlignedBacking::new(slice_buf);
            // SAFETY: `[base, base + 2 + 4)` = `[3..9)` lies inside the 16-byte
            // initialized `AlignedBacking`. Case 2's final pointer returns in
            // bounds (at `base`, offset 3) even though its intermediate
            // `base + 0x8000_0000` is out of bounds; the other three cases remain
            // out of bounds. All resolved pointers are observed solely by
            // address/equality and never dereferenced.
            unsafe {
                let base_const = backing.as_ptr().add(3);
                let base_mut = backing.as_mut_ptr().add(3);
                let expected_addr = backing.as_ptr().addr().wrapping_add(expected_slice_off);
                let wrong_sign_ext_addr = base_const
                    .addr()
                    .wrapping_add((rip_off as i32) as isize as usize)
                    .wrapping_add_signed(disp_val as isize);
                assert_ne!(expected_addr, wrong_sign_ext_addr);

                let got_const = resolve_rel(base_const, 2, rip_off);
                let got_mut = resolve_rel_mut(base_mut, 2, rip_off);
                let got_addr = resolve_rel_addr(base_const, 2, rip_off);

                assert_eq!(got_const.addr(), expected_addr);
                assert_eq!(got_mut.addr(), expected_addr);
                assert_eq!(got_addr, expected_addr);
                assert_eq!(
                    got_const,
                    base_const
                        .wrapping_byte_add(rip_off as usize)
                        .wrapping_byte_offset(disp_val as isize)
                );
                assert_eq!(
                    got_mut,
                    base_mut
                        .wrapping_byte_add(rip_off as usize)
                        .wrapping_byte_offset(disp_val as isize)
                );
            }

            // Runtime `patch_rel_with` forwarding with high-bit `rip_off` and an
            // out-of-bounds foreign target (address only). Note: low-32-bit patch
            // encoding erases any `±2^32` sign-vs-zero difference in `rip_off`, so
            // this verifies forwarding/encoding rather than distinguishing that
            // equivalent mutant (which the full-width resolution checks above do).
            let mut patch_init = [0xBBu8; 16];
            patch_init[4] = 0x11;
            patch_init[9] = 0x22;
            let patch_backing = AlignedBacking::new(patch_init);
            let recorder = MockWriteRecorder::new();
            // SAFETY: `[base + 2, base + 6)` = `[5..9)` lies inside the 16-byte
            // `AlignedBacking`; `foreign_target` is never dereferenced.
            unsafe {
                let base = patch_backing.as_mut_ptr().add(3);
                let rip_addr = base.addr().wrapping_add(rip_off as usize);
                let target_addr = rip_addr.wrapping_add_signed(disp_val as isize);
                let foreign_target: *const u8 = ptr::without_provenance(target_addr);

                patch_rel_with(base, foreign_target, 2, rip_off, |dst, src, len| {
                    recorder.apply_and_record(dst, src, len);
                });

                let writes = recorder.recorded();
                assert_eq!(writes.len(), 1);
                assert_eq!(writes[0].dst, base.add(2));
                assert_eq!(writes[0].bytes, disp_bytes);
                assert_eq!(writes[0].len, 4);

                let mut expected_buf = patch_init;
                expected_buf[5..9].copy_from_slice(&disp_bytes);
                assert_eq!(patch_backing.snapshot(), expected_buf);
            }
        }

        // 2. Small-buffer round-trip with `rip_off = 0x1000` (far outside the 32-byte
        // allocation) and `disp = -0x1000` landing back in bounds at `base + 0`:
        // live read/write through the resolved pointers verifies `wrapping_byte_add`
        // + `wrapping_byte_offset` rather than UB in-bounds `add(rip_off)`.
        let mut small_buf = [0xAAu8; 32];
        small_buf[4] = 0x5E;
        let recorder = MockWriteRecorder::new();
        let base_addr: usize;
        let const_addr: usize;
        let mut_addr: usize;
        // SAFETY: Single exclusive `&mut small_buf` origin; `[base, base + 5)` =
        // `[4..9)` lies inside `small_buf`. Intermediate `base + 0x1000` is never
        // dereferenced and `-0x1000` returns strictly to in-bounds `small_buf[4]`.
        unsafe {
            let root = small_buf.as_mut_ptr();
            let base = root.add(4);
            base_addr = base.addr();

            patch_rel_with(base, base.cast_const(), 1, 0x1000, |dst, src, len| {
                recorder.apply_and_record(dst, src, len);
            });

            let writes = recorder.recorded();
            assert_eq!(writes.len(), 1);
            assert_eq!(writes[0].dst, base.add(1));
            assert_eq!(writes[0].bytes, [0x00, 0xF0, 0xFF, 0xFF]);
            assert_eq!(writes[0].len, 4);

            let resolved_const = resolve_rel(base.cast_const(), 1, 0x1000);
            const_addr = resolved_const.addr();
            assert_eq!(resolved_const, base.cast_const());
            assert_eq!(ptr::read(resolved_const), 0x5E);

            assert_eq!(resolve_rel_addr(base.cast_const(), 1, 0x1000), base_addr);

            let resolved_mut = resolve_rel_mut(base, 1, 0x1000);
            mut_addr = resolved_mut.addr();
            assert_eq!(resolved_mut, base);
            assert_eq!(ptr::read(resolved_mut), 0x5E);
            ptr::write(resolved_mut, 0xC3);
        }
        assert_eq!(const_addr, base_addr);
        assert_eq!(mut_addr, base_addr);
        assert_eq!(small_buf[3], 0xAA);
        assert_eq!(small_buf[4], 0xC3);
        assert_eq!(&small_buf[5..9], &[0x00, 0xF0, 0xFF, 0xFF]);
        assert_eq!(small_buf[9], 0xAA);
        assert_eq!(resolve_rel_offset(&small_buf, 4, 1, 0x1000), Some(4));
    }

    #[test]
    fn scan_rel_data_only_positive_control_wrap_past_image_and_unaligned_image_mut() {
        const PREFERRED_BASE: u64 = 0x0000_0001_8000_0000;

        // Image length `0x380`, 4-byte-aligned `lfanew = 0x44`.
        let mut builder = SyntheticPeBuilder::new(0x380, 0x44, PREFERRED_BASE);

        // Non-code `.data` section at RVA `0x200` holding a unique data-only pattern
        // absent from `.text`. Default `scan_rel` / `scan_rel_mut` (`skip_data: true`)
        // must return `None`, while `sig_scan_with(..., skip_data: false)` proves the
        // pattern actually matches at `0x210`.
        let mut data_sec = [0x00u8; 0x80];
        data_sec[0x10..0x18].copy_from_slice(&[0x4C, 0x8D, 0x15, 0x20, 0x00, 0x00, 0x00, 0xC3]);
        builder.add_section(
            b".data",
            0x200,
            0x80,
            SectionCharacteristics::CNT_INIT_DATA
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_WRITE,
            &data_sec,
        );

        // Code section `.text` at RVA `0x280..0x380` with:
        // - Match A at section offset `0x10` (image offset `0x290`, rip = `0x297`):
        //   `disp = +0x0001_0000` -> resolved offset `0x0001_0297` (> image len `0x380`).
        // - Match B at section offset `0x30` (image offset `0x2B0`, rip = `0x2B7`):
        //   `disp = -0x0000_1000` (LE: 00 F0 FF FF) -> wrapped offset
        //   `0xFFFF_FFFF_FFFF_F2B7`.
        // - Match C at section offset `0x50` (image offset `0x2D0`, rip = `0x2D7`):
        //   `disp = -0x2D7` (LE: 29 FD FF FF) -> exact resolved offset `0` (`Some(0)`).
        // - Match D at section offset `0x70` (image offset `0x2F0`, rip = `0x2F7`):
        //   `disp = -0x2F6` (LE: 0A FD FF FF) -> nearby nonzero offset `1` (`Some(1)`).
        // - Match E at section offset `0x90` (image offset `0x310`, rip = `0x317`):
        //   `disp = -0x318` (LE: E8 FC FF FF) -> nearby wrapped nonzero offset
        //   `0xFFFF_FFFF_FFFF_FFFF` (`Some(usize::MAX)`).
        let mut text_sec = [0x90u8; 0x100];
        text_sec[0x10..0x18].copy_from_slice(&[0x48, 0x8D, 0x05, 0x00, 0x00, 0x01, 0x00, 0xC3]);
        text_sec[0x30..0x38].copy_from_slice(&[0x48, 0x8D, 0x0D, 0x00, 0xF0, 0xFF, 0xFF, 0xC3]);
        text_sec[0x50..0x58].copy_from_slice(&[0x48, 0x8D, 0x15, 0x29, 0xFD, 0xFF, 0xFF, 0xC3]);
        text_sec[0x70..0x78].copy_from_slice(&[0x48, 0x8D, 0x1D, 0x0A, 0xFD, 0xFF, 0xFF, 0xC3]);
        text_sec[0x90..0x98].copy_from_slice(&[0x48, 0x8D, 0x25, 0xE8, 0xFC, 0xFF, 0xFF, 0xC3]);
        builder.add_section(
            b".text",
            0x280,
            0x100,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_NOT_PAGED,
            &text_sec,
        );

        let mut pe_bytes = builder.build();
        assert_eq!(pe_bytes.len(), 0x380);

        let pat_data_only = sig!("4C 8D 15 ? ? ? ? C3");
        let pat_past_image = sig!("48 8D 05 ? ? ? ? C3");
        let pat_wrap_underflow = sig!("48 8D 0D ? ? ? ? C3");
        let pat_zero_target = sig!("48 8D 15 ? ? ? ? C3");
        let pat_near_one = sig!("48 8D 1D ? ? ? ? C3");
        let pat_near_neg_one = sig!("48 8D 25 ? ? ? ? C3");
        let pat_zero_miss = sig!("48 8D 15 ? ? ? ? C2");
        let include_data = ScanOptions {
            skip_pageable: false,
            skip_data: false,
        };

        // Const `ImageRef` wrapper checks.
        {
            let img_ref = ImageRef::from_bytes(&pe_bytes).expect("valid synthetic PE32+");
            assert_eq!(
                img_ref.sig_scan_with(&pat_data_only, include_data),
                Some(0x210)
            );
            assert_eq!(scan_rel(&img_ref, &pat_data_only, 3, 7), None);
            assert_eq!(scan_rel(&img_ref, &pat_past_image, 3, 7), Some(0x0001_0297));
            assert_eq!(
                scan_rel(&img_ref, &pat_wrap_underflow, 3, 7),
                Some(0xFFFF_FFFF_FFFF_F2B7)
            );
            assert_eq!(img_ref.sig_scan(&pat_zero_target), Some(0x2D0));
            assert_eq!(scan_rel(&img_ref, &pat_zero_target, 3, 7), Some(0));
            assert_ne!(
                scan_rel(&img_ref, &pat_zero_target, 3, 7),
                Some(PREFERRED_BASE as usize)
            );
            assert_eq!(scan_rel(&img_ref, &pat_near_one, 3, 7), Some(1));
            assert_eq!(
                scan_rel(&img_ref, &pat_near_neg_one, 3, 7),
                Some(0xFFFF_FFFF_FFFF_FFFFusize)
            );
            assert_eq!(scan_rel(&img_ref, &pat_zero_miss, 3, 7), None);
        }

        // Mutable `ImageMut` wrapper checks (aligned backing).
        {
            let mut img_mut = ImageMut::from_bytes(&mut pe_bytes).expect("valid mutable PE32+");
            assert_eq!(
                img_mut.sig_scan_with(&pat_data_only, include_data),
                Some(0x210)
            );
            assert_eq!(scan_rel_mut(&img_mut, &pat_data_only, 3, 7), None);
            assert_eq!(
                scan_rel_mut(&img_mut, &pat_past_image, 3, 7),
                Some(0x0001_0297)
            );
            assert_eq!(
                scan_rel_mut(&mut img_mut, &pat_wrap_underflow, 3, 7),
                Some(0xFFFF_FFFF_FFFF_F2B7)
            );
            assert_eq!(scan_rel_mut(&img_mut, &pat_zero_target, 3, 7), Some(0));
            assert_eq!(scan_rel_mut(&mut img_mut, &pat_zero_target, 3, 7), Some(0));
            assert_ne!(
                scan_rel_mut(&img_mut, &pat_zero_target, 3, 7),
                Some(PREFERRED_BASE as usize)
            );
            assert_eq!(scan_rel_mut(&img_mut, &pat_near_one, 3, 7), Some(1));
            assert_eq!(
                scan_rel_mut(&mut img_mut, &pat_near_neg_one, 3, 7),
                Some(0xFFFF_FFFF_FFFF_FFFFusize)
            );
            assert_eq!(scan_rel_mut(&img_mut, &pat_zero_miss, 3, 7), None);
        }

        // Unaligned 1-byte-offset `ImageMut` check over explicitly 8-byte-aligned backing.
        {
            let mut aligned = AlignedSliceBuf([0u8; 0x388]);
            aligned.0[1..1 + pe_bytes.len()].copy_from_slice(&pe_bytes);
            let unaligned_mut = &mut aligned.0[1..1 + pe_bytes.len()];
            assert_eq!(unaligned_mut.as_ptr().addr() % 2, 1);

            let mut img_mut =
                ImageMut::from_bytes(unaligned_mut).expect("valid unaligned mutable PE32+");
            assert_eq!(img_mut.image_base(), PREFERRED_BASE);
            assert_eq!(
                img_mut.sig_scan_with(&pat_data_only, include_data),
                Some(0x210)
            );
            assert_eq!(scan_rel_mut(&img_mut, &pat_data_only, 3, 7), None);
            assert_eq!(
                scan_rel_mut(&img_mut, &pat_past_image, 3, 7),
                Some(0x0001_0297)
            );
            assert_eq!(
                scan_rel_mut(&mut img_mut, &pat_wrap_underflow, 3, 7),
                Some(0xFFFF_FFFF_FFFF_F2B7)
            );
            assert_eq!(scan_rel(&img_mut.as_ref(), &pat_zero_target, 3, 7), Some(0));
            assert_eq!(scan_rel_mut(&img_mut, &pat_zero_target, 3, 7), Some(0));
            assert_eq!(scan_rel_mut(&mut img_mut, &pat_zero_target, 3, 7), Some(0));
            assert_eq!(scan_rel(&img_mut.as_ref(), &pat_near_one, 3, 7), Some(1));
            assert_eq!(scan_rel_mut(&img_mut, &pat_near_one, 3, 7), Some(1));
            assert_eq!(
                scan_rel(&img_mut.as_ref(), &pat_near_neg_one, 3, 7),
                Some(0xFFFF_FFFF_FFFF_FFFFusize)
            );
            assert_eq!(
                scan_rel_mut(&mut img_mut, &pat_near_neg_one, 3, 7),
                Some(0xFFFF_FFFF_FFFF_FFFFusize)
            );
            assert_eq!(scan_rel(&img_mut.as_ref(), &pat_zero_miss, 3, 7), None);
            assert_eq!(scan_rel_mut(&img_mut, &pat_zero_miss, 3, 7), None);
        }

        // Direct PE32+ match-site RVA 0 witness via an intact MZ DOS header
        // covered by a `CNT_CODE` `.hdr` section spanning `0..0x40` (`lfanew = 0x44`):
        // - `mz_pat` (`4D 5A`) matches at RVA 0:
        //   - `rva_off = 2, rip_off = 0` reads intact zero DOS bytes `[2..6]` -> `Some(0)`
        //   - `rva_off = 0x3C, rip_off = 0` reads intact `lfanew = 0x44` at `[0x3C..0x40]` -> `Some(0x44)`
        // - `nz_hdr_pat` (`5A 00`) matches at RVA 1 (nonzero match-site control):
        //   - `rva_off = 1, rip_off = 0` reads `[2..6]` (`0`) -> `Some(1)`
        //   - `rva_off = 0x3B, rip_off = 0` reads `[0x3C..0x40]` (`0x44`) -> `Some(0x45)`
        // - `mz_miss_pat` (`4D 5B`) misses cleanly with `None` on the intact image.
        let mut hdr_builder = SyntheticPeBuilder::new(0x200, 0x44, PREFERRED_BASE);
        hdr_builder.add_section(
            b".hdr",
            0,
            0x40,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_NOT_PAGED,
            &[],
        );
        let hdr_pe_bytes = hdr_builder.build();
        assert_eq!(hdr_pe_bytes.len(), 0x200);
        assert_eq!(&hdr_pe_bytes[0..2], &[0x4D, 0x5A]);
        assert_eq!(&hdr_pe_bytes[2..6], &[0x00, 0x00, 0x00, 0x00]);
        assert_eq!(&hdr_pe_bytes[0x3C..0x40], &[0x44, 0x00, 0x00, 0x00]);

        let mz_pat = sig!("4D 5A");
        let nz_hdr_pat = sig!("5A 00");
        let mz_miss_pat = sig!("4D 5B");

        // Aligned (`addr % 8 == 0`) match-site RVA 0 checks across const and mutable views.
        {
            let mut aligned_hdr = AlignedSliceBuf([0u8; 0x200]);
            aligned_hdr.0.copy_from_slice(&hdr_pe_bytes);
            assert_eq!(aligned_hdr.0.as_ptr().addr() % 8, 0);

            {
                let hdr_ref = ImageRef::from_bytes(&aligned_hdr.0)
                    .expect("valid aligned PE32+ with RVA-0 .hdr section");
                assert_eq!(hdr_ref.image_base(), PREFERRED_BASE);
                assert_eq!(hdr_ref.lfanew(), 0x44);
                assert_eq!(hdr_ref.sig_scan(&mz_pat), Some(0));
                assert_eq!(hdr_ref.sig_scan(&nz_hdr_pat), Some(1));
                assert_eq!(hdr_ref.sig_scan(&mz_miss_pat), None);

                assert_eq!(resolve_rel_offset(hdr_ref.as_bytes(), 0, 2, 0), Some(0));
                assert_eq!(
                    resolve_rel_offset(hdr_ref.as_bytes(), 0, 0x3C, 0),
                    Some(0x44)
                );

                assert_eq!(scan_rel(&hdr_ref, &mz_pat, 2, 0), Some(0));
                assert_ne!(
                    scan_rel(&hdr_ref, &mz_pat, 2, 0),
                    Some(PREFERRED_BASE as usize)
                );
                assert_eq!(scan_rel(&hdr_ref, &mz_pat, 0x3C, 0), Some(0x44));
                assert_ne!(
                    scan_rel(&hdr_ref, &mz_pat, 0x3C, 0),
                    Some((PREFERRED_BASE as usize).wrapping_add(0x44))
                );
                assert_eq!(scan_rel(&hdr_ref, &nz_hdr_pat, 1, 0), Some(1));
                assert_eq!(scan_rel(&hdr_ref, &nz_hdr_pat, 0x3B, 0), Some(0x45));
                assert_eq!(scan_rel(&hdr_ref, &mz_miss_pat, 2, 0), None);
                assert_eq!(scan_rel(&hdr_ref, &mz_miss_pat, 0x3C, 0), None);
            }

            {
                let mut hdr_mut = ImageMut::from_bytes(&mut aligned_hdr.0)
                    .expect("valid aligned ImageMut with RVA-0 .hdr section");
                assert_eq!(hdr_mut.image_base(), PREFERRED_BASE);
                assert_eq!(hdr_mut.lfanew(), 0x44);
                assert_eq!(hdr_mut.sig_scan(&mz_pat), Some(0));
                assert_eq!(hdr_mut.sig_scan(&nz_hdr_pat), Some(1));
                assert_eq!(hdr_mut.sig_scan(&mz_miss_pat), None);

                assert_eq!(scan_rel_mut(&hdr_mut, &mz_pat, 2, 0), Some(0));
                assert_eq!(scan_rel_mut(&mut hdr_mut, &mz_pat, 2, 0), Some(0));
                assert_ne!(
                    scan_rel_mut(&hdr_mut, &mz_pat, 2, 0),
                    Some(PREFERRED_BASE as usize)
                );
                assert_eq!(scan_rel_mut(&hdr_mut, &mz_pat, 0x3C, 0), Some(0x44));
                assert_eq!(scan_rel_mut(&mut hdr_mut, &mz_pat, 0x3C, 0), Some(0x44));
                assert_eq!(scan_rel_mut(&hdr_mut, &nz_hdr_pat, 1, 0), Some(1));
                assert_eq!(scan_rel_mut(&mut hdr_mut, &nz_hdr_pat, 0x3B, 0), Some(0x45));
                assert_eq!(scan_rel_mut(&hdr_mut, &mz_miss_pat, 2, 0), None);
                assert_eq!(scan_rel_mut(&mut hdr_mut, &mz_miss_pat, 0x3C, 0), None);
            }
        }

        // One-byte-offset (`addr % 2 == 1`) match-site RVA 0 checks over explicitly
        // 8-byte-aligned backing across const and mutable views.
        {
            let mut unaligned_hdr_buf = AlignedSliceBuf([0u8; 0x208]);
            assert_eq!(unaligned_hdr_buf.0.as_ptr().addr() % 8, 0);
            unaligned_hdr_buf.0[1..1 + hdr_pe_bytes.len()].copy_from_slice(&hdr_pe_bytes);
            let unaligned_hdr = &mut unaligned_hdr_buf.0[1..1 + hdr_pe_bytes.len()];
            assert_eq!(unaligned_hdr.as_ptr().addr() % 2, 1);

            {
                let hdr_ref = ImageRef::from_bytes(unaligned_hdr)
                    .expect("valid unaligned PE32+ with RVA-0 .hdr section");
                assert_eq!(hdr_ref.image_base(), PREFERRED_BASE);
                assert_eq!(hdr_ref.lfanew(), 0x44);
                assert_eq!(hdr_ref.sig_scan(&mz_pat), Some(0));
                assert_eq!(hdr_ref.sig_scan(&nz_hdr_pat), Some(1));
                assert_eq!(hdr_ref.sig_scan(&mz_miss_pat), None);

                assert_eq!(resolve_rel_offset(hdr_ref.as_bytes(), 0, 2, 0), Some(0));
                assert_eq!(
                    resolve_rel_offset(hdr_ref.as_bytes(), 0, 0x3C, 0),
                    Some(0x44)
                );

                assert_eq!(scan_rel(&hdr_ref, &mz_pat, 2, 0), Some(0));
                assert_eq!(scan_rel(&hdr_ref, &mz_pat, 0x3C, 0), Some(0x44));
                assert_eq!(scan_rel(&hdr_ref, &nz_hdr_pat, 1, 0), Some(1));
                assert_eq!(scan_rel(&hdr_ref, &nz_hdr_pat, 0x3B, 0), Some(0x45));
                assert_eq!(scan_rel(&hdr_ref, &mz_miss_pat, 2, 0), None);
                assert_eq!(scan_rel(&hdr_ref, &mz_miss_pat, 0x3C, 0), None);
            }

            {
                let mut hdr_mut = ImageMut::from_bytes(unaligned_hdr)
                    .expect("valid unaligned ImageMut with RVA-0 .hdr section");
                assert_eq!(hdr_mut.image_base(), PREFERRED_BASE);
                assert_eq!(hdr_mut.lfanew(), 0x44);

                assert_eq!(scan_rel(&hdr_mut.as_ref(), &mz_pat, 2, 0), Some(0));
                assert_eq!(scan_rel_mut(&hdr_mut, &mz_pat, 2, 0), Some(0));
                assert_eq!(scan_rel_mut(&mut hdr_mut, &mz_pat, 2, 0), Some(0));
                assert_eq!(scan_rel(&hdr_mut.as_ref(), &mz_pat, 0x3C, 0), Some(0x44));
                assert_eq!(scan_rel_mut(&hdr_mut, &mz_pat, 0x3C, 0), Some(0x44));
                assert_eq!(scan_rel_mut(&mut hdr_mut, &mz_pat, 0x3C, 0), Some(0x44));
                assert_eq!(scan_rel(&hdr_mut.as_ref(), &nz_hdr_pat, 1, 0), Some(1));
                assert_eq!(scan_rel_mut(&hdr_mut, &nz_hdr_pat, 1, 0), Some(1));
                assert_eq!(
                    scan_rel(&hdr_mut.as_ref(), &nz_hdr_pat, 0x3B, 0),
                    Some(0x45)
                );
                assert_eq!(scan_rel_mut(&mut hdr_mut, &nz_hdr_pat, 0x3B, 0), Some(0x45));
                assert_eq!(scan_rel(&hdr_mut.as_ref(), &mz_miss_pat, 2, 0), None);
                assert_eq!(scan_rel_mut(&hdr_mut, &mz_miss_pat, 2, 0), None);
                assert_eq!(scan_rel(&hdr_mut.as_ref(), &mz_miss_pat, 0x3C, 0), None);
                assert_eq!(scan_rel_mut(&mut hdr_mut, &mz_miss_pat, 0x3C, 0), None);
            }
        }
    }
}
