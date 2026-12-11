//! Inline 14-byte `push`/`mov`/`ret` hook controller and Windows Boot Library
//! PE image-loader hook ABI for `uefi-boot`.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/hook/hook.hpp` (75 lines)
//! - `reference-hyper-reV/uefi-boot/src/deps/cstd_crt.cpp` (`memcpy` `wp_guard`
//!   semantics)
//! - `docs/PORTING.md` §5 #1 (`uefi-boot` `CR0.WP` Write Protection Trap),
//!   §5 #41 (read-only copy adaptation), and §5 #58 (`uefi-boot` inline `Hook`)
//! - `docs/LIFETIMES.tsv` row 59 (`uefi_boot::hook::Hook`)
//!
//! # Reference-CRT `CR0.WP` Adaptation Note (`docs/PORTING.md` §5 #1, #41, #58)
//!
//! Reference `hook.hpp:38-42` calls `cstd::crt::memcpy` (which wraps `__movsb`
//! in `arch::wp_guard`) both when assembling the 14-byte jump thunk into local
//! stack/member buffers and when snapshotting the original 14 bytes from
//! `target` into `orig_bytes_`.
//!
//! Under `docs/PORTING.md` §5 #1, #41, and #58:
//! - [`encode_stub`] assembles the 14-byte jump thunk purely by value without
//!   touching `CR0.WP`.
//! - Snapshotting the 14 original bytes from `target` into `orig_bytes` during
//!   [`Hook::create`] uses raw volatile byte loads (`core::ptr::read_volatile`)
//!   without forming a Rust `&[u8]` reference and without clearing `CR0.WP`.
//!   This deliberately omits the reference's incidental CPL 0 `CR0`
//!   serialization effect on read-only stack copies and is **not** hardware
//!   side-effect equivalence; a caller needing serialization prior to the
//!   snapshot must establish it separately.
//! - Every 14-byte write to `target` in [`Hook::enable`] and [`Hook::disable`]
//!   (including the initial enable inside [`Hook::create`] and repeated calls
//!   with unchanged bytes) unconditionally routes through
//!   [`crate::arch::write_protected`] (`CR0.WP` guarded via [`crate::arch::WpGuard`]).

#[cfg(not(target_arch = "x86_64"))]
compile_error!("uefi-boot::hook is x86_64-only");

use core::mem::{align_of, needs_drop, size_of};
use core::ptr;

pub mod load_pe_img;

/// Exact byte length of the x86-64 absolute 64-bit `push`/`mov`/`ret` jump
/// thunk (`hook::stub_size = 14` in `uefi-boot/src/hook/hook.hpp:70`).
pub const STUB_SIZE: usize = 14;

/// Encodes the 14-byte x86-64 absolute jump thunk targeting `detour`:
///
/// ```text
/// 68 <lo32>              ; push imm32 (sign-extended to 64 bits on stack)
/// C7 44 24 04 <hi32>     ; mov dword ptr [rsp + 4], imm32
/// C3                     ; ret
/// ```
///
/// Mechanical pure-value replacement for `union parted_addr` and the stub
/// assembly in `hook::hook(void*, void*)` (`uefi-boot/src/hook/hook.hpp:6-40`).
/// Preserves exact little-endian low/high 32-bit half encoding without union
/// type punning or register clobbers.
#[must_use]
#[inline]
pub const fn encode_stub(detour: usize) -> [u8; STUB_SIZE] {
    let lo = (detour as u32).to_le_bytes();
    let hi = (((detour as u64) >> 32) as u32).to_le_bytes();
    [
        0x68, lo[0], lo[1], lo[2], lo[3], // push lo32
        0xC7, 0x44, 0x24, 0x04, hi[0], hi[1], hi[2], hi[3], // mov dword ptr [rsp+4], hi32
        0xC3, // ret
    ]
}

/// Reads [`STUB_SIZE`] (14) contiguous bytes from `target` in ascending order
/// using raw volatile byte loads without forming a Rust reference and without
/// toggling `CR0.WP` (`docs/PORTING.md` §5 #41, #58).
///
/// # Safety
/// - `target` must be non-null and carry valid read provenance within a single
///   allocated/mapped object spanning `[target, target + STUB_SIZE)` without
///   wrapping the address space.
/// - All [`STUB_SIZE`] (14) bytes in `[target, target + STUB_SIZE)` must be
///   initialized and valid for reads (byte alignment 1 suffices), with no
///   concurrent writes, data races, or conflicting `&mut` references during the
///   call.
#[must_use]
#[inline]
unsafe fn read_orig_bytes(target: *const u8) -> [u8; STUB_SIZE] {
    let mut orig_bytes = [0u8; STUB_SIZE];
    let mut i = 0usize;
    while i < STUB_SIZE {
        // SAFETY: Caller guarantees `[target, target + STUB_SIZE)` lies within
        // one live object without wrapping and contains 14 initialized readable
        // bytes with valid raw read provenance and no conflicting writes.
        orig_bytes[i] = unsafe { ptr::read_volatile(target.add(i)) };
        i += 1;
    }
    orig_bytes
}

/// Inline 14-byte UEFI/boot-stage code hook controller.
///
/// Mechanical port of `class hook` (`uefi-boot/src/hook/hook.hpp:17-75`) under
/// `docs/PORTING.md` §5 #1, #41, and #58 and `docs/LIFETIMES.tsv` row 59.
///
/// Non-owning controller (`!Send`, `!Sync`, no `Drop`): callers explicitly
/// install via [`Hook::create`] (which snapshots the original 14 bytes and
/// immediately enables the hook) and toggle via [`Hook::disable`] /
/// [`Hook::enable`]. Every code-page write goes through
/// [`crate::arch::write_protected`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hook {
    target: *mut u8,
    orig_bytes: [u8; STUB_SIZE],
    stub_bytes: [u8; STUB_SIZE],
}

impl Hook {
    /// Constructs an empty (uninstalled) [`Hook`] with a null target pointer
    /// and zeroed original/stub byte buffers (`hook::hook() = default`).
    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self {
            target: ptr::null_mut(),
            orig_bytes: [0u8; STUB_SIZE],
            stub_bytes: [0u8; STUB_SIZE],
        }
    }

    /// Private shared creation core used by [`Self::create`] and host/Miri
    /// unit tests.
    ///
    /// Encodes `detour.addr()` via [`encode_stub`], snapshots 14 original bytes
    /// from `target` via [`read_orig_bytes`] (without `CR0.WP` toggling), and
    /// immediately applies `stub_bytes` through `write_fn`.
    ///
    /// # Safety
    /// - `target` must be non-null and carry valid read provenance within a
    ///   single allocated/mapped object spanning `[target, target + STUB_SIZE)`
    ///   without wrapping the address space.
    /// - All [`STUB_SIZE`] (14) bytes in `[target, target + STUB_SIZE)` must be
    ///   initialized and valid for reads, with no concurrent writes, data
    ///   races, or conflicting `&mut` references during the snapshot.
    /// - `write_fn` must safely handle `(target, stub_bytes.as_ptr(), STUB_SIZE)`
    ///   where `stub_bytes` is a live, initialized 14-byte stack array disjoint
    ///   from `target`.
    #[must_use]
    #[inline]
    unsafe fn create_with(
        target: *mut u8,
        detour: *const u8,
        write_fn: impl FnOnce(*mut u8, *const u8, usize),
    ) -> Self {
        let stub_bytes = encode_stub(detour.addr());
        // SAFETY: Caller guarantees `[target, target + STUB_SIZE)` is non-null,
        // in bounds of one live object without wrapping, and holds 14
        // initialized readable bytes with valid raw provenance and no
        // conflicting writes. `cast_const()` retains raw provenance without
        // forming a Rust reference.
        let orig_bytes = unsafe { read_orig_bytes(target.cast_const()) };
        let hook = Self {
            target,
            orig_bytes,
            stub_bytes,
        };
        hook.enable_with(write_fn);
        hook
    }

    /// Private shared enable core used by [`Self::enable`] and host/Miri unit
    /// tests. Unconditionally forwards `(self.target, self.stub_bytes.as_ptr(),
    /// STUB_SIZE)` to `write_fn`.
    #[inline]
    fn enable_with(&self, write_fn: impl FnOnce(*mut u8, *const u8, usize)) {
        write_fn(self.target, self.stub_bytes.as_ptr(), STUB_SIZE);
    }

    /// Private shared disable core used by [`Self::disable`] and host/Miri unit
    /// tests. Unconditionally forwards `(self.target, self.orig_bytes.as_ptr(),
    /// STUB_SIZE)` to `write_fn`.
    #[inline]
    fn disable_with(&self, write_fn: impl FnOnce(*mut u8, *const u8, usize)) {
        write_fn(self.target, self.orig_bytes.as_ptr(), STUB_SIZE);
    }

    /// Snapshots 14 original bytes at `target`, encodes the 14-byte jump thunk
    /// to `detour`, and immediately installs the thunk via
    /// [`crate::arch::write_protected`] (`hook::create` in
    /// `uefi-boot/src/hook/hook.hpp:22-50`).
    ///
    /// Reading the original 14 bytes from `target` uses raw volatile byte loads
    /// without clearing `CR0.WP` (`docs/PORTING.md` §5 #41, #58); installing
    /// the 14-byte stub unconditionally enters [`crate::arch::write_protected`]
    /// (`docs/PORTING.md` §5 #1).
    ///
    /// # Safety
    /// - **Hardware / `CR0.WP` contract (`WpGuard` / `write_protected`):** All
    ///   [`crate::arch::write_protected`] and [`crate::arch::WpGuard::new`]
    ///   preconditions must hold on the current `x86_64` CPL 0 logical
    ///   processor (CPL 0 execution, clearing `CR0.WP` is legal for the active
    ///   CPU mode — e.g., compatible with `CR4.CET`, execution remains on the
    ///   same logical processor, and no interfering `CR0` updates occur until
    ///   `write_protected` restores `CR0` before returning).
    /// - **Target extent, provenance, initialization, and alignment:**
    ///   - `target` must be non-null and carry valid read and write provenance
    ///     within a single allocated/mapped object spanning
    ///     `[target, target + STUB_SIZE)` (14 contiguous bytes) without
    ///     wrapping the address space.
    ///   - All 14 bytes in `[target, target + STUB_SIZE)` must be initialized
    ///     and valid for reads before the call (byte alignment 1 suffices), and
    ///     valid for writes once `CR0.WP` is cleared (mapped present memory;
    ///     page-table read-only protection is bypassed by `WpGuard`).
    /// - **No aliasing or concurrent races:** No active Rust references (`&` or
    ///   `&mut`) and no concurrent CPU, interrupt/NMI, or DMA accesses may
    ///   read or write `[target, target + STUB_SIZE)` during the snapshot or
    ///   patch write.
    /// - **Detour address and instruction-cache / execution quiescence:**
    ///   - `create` observes only the numeric address `detour.addr()` and
    ///     never dereferences `detour`. Ensuring `detour` is a valid, live,
    ///     ABI-compatible executable entry point is the caller's
    ///     responsibility.
    ///   - Because the 14-byte thunk is written byte-by-byte (`__movsb`
    ///     semantics), no processor may concurrently fetch or execute
    ///     instructions overlapping `[target, target + STUB_SIZE)` during the
    ///     patch, the overwritten prologue must safely accommodate a 14-byte
    ///     inline jump, and the caller must establish any required
    ///     instruction-cache / cross-core serialization before executing
    ///     `target`.
    #[must_use]
    #[inline]
    pub unsafe fn create(target: *mut u8, detour: *const u8) -> Self {
        let write_fn = |dst, src, len| {
            // SAFETY: Caller upholds all `Hook::create` target provenance,
            // non-aliasing, quiescence, and `arch::write_protected` CPL 0
            // `CR0.WP` preconditions. `create_with` supplies `(target,
            // hook.stub_bytes.as_ptr(), STUB_SIZE)` where `hook.stub_bytes` is
            // a live, initialized 14-byte stack array disjoint from `target`.
            unsafe {
                crate::arch::write_protected(dst, src, len);
            }
        };
        // SAFETY: Caller guarantees `target` is non-null, in bounds of one live
        // object spanning `[target, target + STUB_SIZE)` without wrapping, and
        // holds 14 initialized readable bytes with no conflicting writes.
        unsafe { Self::create_with(target, detour, write_fn) }
    }

    /// Writes the 14-byte jump thunk (`stub_bytes`) to `self.target`
    /// unconditionally through [`crate::arch::write_protected`]
    /// (`hook::enable` in `uefi-boot/src/hook/hook.hpp:52-55`,
    /// `docs/PORTING.md` §5 #1).
    ///
    /// # Safety
    /// - **Hardware / `CR0.WP` contract (`WpGuard` / `write_protected`):** All
    ///   [`crate::arch::write_protected`] and [`crate::arch::WpGuard::new`]
    ///   preconditions must hold on the current `x86_64` CPL 0 logical
    ///   processor (CPL 0 execution, clearing `CR0.WP` is legal for the active
    ///   CPU mode, execution remains on the same logical processor, and no
    ///   interfering `CR0` updates occur until `write_protected` restores
    ///   `CR0` before returning).
    /// - **Target provenance and validity:** `self.target` must be non-null
    ///   (not an [`Self::empty`] / default hook) and carry valid write
    ///   provenance within a single live allocated/mapped object spanning
    ///   `[self.target, self.target + STUB_SIZE)` (14 contiguous bytes, byte
    ///   alignment 1 suffices, non-wrapping), valid for writes once `CR0.WP`
    ///   is cleared.
    /// - **No aliasing or concurrent races:** `[self.target, self.target +
    ///   STUB_SIZE)` must be disjoint from `self` (specifically
    ///   `self.stub_bytes`), with no active Rust references (`&` or `&mut`)
    ///   and no concurrent CPU, interrupt/NMI, or DMA accesses racing on
    ///   `[self.target, self.target + STUB_SIZE)`.
    /// - **Instruction-cache / execution quiescence:** No processor may
    ///   concurrently fetch or execute instructions overlapping
    ///   `[self.target, self.target + STUB_SIZE)` while the 14-byte thunk is
    ///   written byte-by-byte; the encoded detour target must remain live and
    ///   executable; and the caller must establish any required cross-core
    ///   instruction-stream serialization before executing `self.target`.
    #[inline]
    pub unsafe fn enable(&self) {
        self.enable_with(|dst, src, len| {
            // SAFETY: Caller upholds all `Hook::enable` target provenance,
            // non-aliasing (including `self` disjoint from `self.target`),
            // quiescence, and `arch::write_protected` CPL 0 `CR0.WP`
            // preconditions. `enable_with` supplies `(self.target,
            // self.stub_bytes.as_ptr(), STUB_SIZE)`.
            unsafe {
                crate::arch::write_protected(dst, src, len);
            }
        });
    }

    /// Restores the saved 14 original bytes (`orig_bytes`) to `self.target`
    /// unconditionally through [`crate::arch::write_protected`]
    /// (`hook::disable` in `uefi-boot/src/hook/hook.hpp:57-60`,
    /// `docs/PORTING.md` §5 #1).
    ///
    /// # Safety
    /// - **Hardware / `CR0.WP` contract (`WpGuard` / `write_protected`):** All
    ///   [`crate::arch::write_protected`] and [`crate::arch::WpGuard::new`]
    ///   preconditions must hold on the current `x86_64` CPL 0 logical
    ///   processor (CPL 0 execution, clearing `CR0.WP` is legal for the active
    ///   CPU mode, execution remains on the same logical processor, and no
    ///   interfering `CR0` updates occur until `write_protected` restores
    ///   `CR0` before returning).
    /// - **Target provenance and validity:** `self.target` must be non-null
    ///   (not an [`Self::empty`] / default hook) and carry valid write
    ///   provenance within a single live allocated/mapped object spanning
    ///   `[self.target, self.target + STUB_SIZE)` (14 contiguous bytes, byte
    ///   alignment 1 suffices, non-wrapping), valid for writes once `CR0.WP`
    ///   is cleared.
    /// - **No aliasing or concurrent races:** `[self.target, self.target +
    ///   STUB_SIZE)` must be disjoint from `self` (specifically
    ///   `self.orig_bytes`), with no active Rust references (`&` or `&mut`)
    ///   and no concurrent CPU, interrupt/NMI, or DMA accesses racing on
    ///   `[self.target, self.target + STUB_SIZE)`.
    /// - **Instruction-cache / execution quiescence:** No processor may
    ///   concurrently fetch or execute instructions overlapping
    ///   `[self.target, self.target + STUB_SIZE)` while the 14 original bytes
    ///   are restored byte-by-byte, and the caller must establish any required
    ///   cross-core instruction-stream serialization before executing restored
    ///   code at `self.target`.
    #[inline]
    pub unsafe fn disable(&self) {
        self.disable_with(|dst, src, len| {
            // SAFETY: Caller upholds all `Hook::disable` target provenance,
            // non-aliasing (including `self` disjoint from `self.target`),
            // quiescence, and `arch::write_protected` CPL 0 `CR0.WP`
            // preconditions. `disable_with` supplies `(self.target,
            // self.orig_bytes.as_ptr(), STUB_SIZE)`.
            unsafe {
                crate::arch::write_protected(dst, src, len);
            }
        });
    }

    /// Returns the raw hooked target pointer (`hook::target()` in
    /// `uefi-boot/src/hook/hook.hpp:62-66`).
    #[must_use]
    #[inline]
    pub const fn target(&self) -> *mut u8 {
        self.target
    }

    /// Returns the 14 original bytes captured from `target` at hook creation.
    #[must_use]
    #[inline]
    pub const fn orig_bytes(&self) -> &[u8; STUB_SIZE] {
        &self.orig_bytes
    }

    /// Returns the 14-byte jump thunk encoded for this hook's detour target.
    #[must_use]
    #[inline]
    pub const fn stub_bytes(&self) -> &[u8; STUB_SIZE] {
        &self.stub_bytes
    }
}

impl Default for Hook {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

// Compile-time layout, width, signature, and const-eval encoding pins.
const _: () = {
    const fn eq14(a: [u8; STUB_SIZE], b: [u8; STUB_SIZE]) -> bool {
        let mut i = 0usize;
        while i < STUB_SIZE {
            if a[i] != b[i] {
                return false;
            }
            i += 1;
        }
        true
    }

    assert!(STUB_SIZE == 14);
    assert!(size_of::<[u8; STUB_SIZE]>() == 14);
    assert!(size_of::<usize>() == 8);
    assert!(size_of::<*mut u8>() == 8);
    assert!(size_of::<*const u8>() == 8);
    // `Hook` stores `*mut u8` (8B, align 8) + two `[u8; 14]` arrays (28B, align 1):
    // 36 payload bytes rounded up to alignment 8 yields 40 bytes in every field order.
    assert!(size_of::<Hook>() == 40);
    assert!(align_of::<Hook>() == 8);
    assert!(!needs_drop::<Hook>());

    // Pin exact production WP helper signature without invoking CPL 0 assembly.
    let _: unsafe fn(*mut u8, *const u8, usize) = crate::arch::write_protected;

    // Const evaluation of `Hook::empty()` and accessors.
    let empty = Hook::empty();
    assert!(empty.target().is_null());
    assert!(eq14(*empty.orig_bytes(), [0u8; STUB_SIZE]));
    assert!(eq14(*empty.stub_bytes(), [0u8; STUB_SIZE]));

    // Independent literal const-eval golden vectors for `encode_stub`.
    assert!(eq14(
        encode_stub(0x0000_0000_0000_0000),
        [
            0x68, 0x00, 0x00, 0x00, 0x00, // push 0
            0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, // mov dword ptr [rsp+4], 0
            0xC3, // ret
        ],
    ));
    assert!(eq14(
        encode_stub(0xFFFF_FFFF_FFFF_FFFF),
        [
            0x68, 0xFF, 0xFF, 0xFF, 0xFF, // push 0xFFFFFFFF
            0xC7, 0x44, 0x24, 0x04, 0xFF, 0xFF, 0xFF, 0xFF, // mov dword ptr [rsp+4], 0xFFFFFFFF
            0xC3, // ret
        ],
    ));
    assert!(eq14(
        encode_stub(0x0123_4567_89AB_CDEF),
        [
            0x68, 0xEF, 0xCD, 0xAB, 0x89, // push 0x89ABCDEF
            0xC7, 0x44, 0x24, 0x04, 0x67, 0x45, 0x23, 0x01, // mov dword ptr [rsp+4], 0x01234567
            0xC3, // ret
        ],
    ));
    assert!(eq14(
        encode_stub(0x1234_5678_8765_4321),
        [
            0x68, 0x21, 0x43, 0x65, 0x87, // push 0x87654321 (hook.hpp template literal)
            0xC7, 0x44, 0x24, 0x04, 0x78, 0x56, 0x34, 0x12, // mov dword ptr [rsp+4], 0x12345678
            0xC3, // ret
        ],
    ));
    assert!(eq14(
        encode_stub(0xFFFF_F800_1234_5678),
        [
            0x68, 0x78, 0x56, 0x34, 0x12, // push 0x12345678
            0xC7, 0x44, 0x24, 0x04, 0x00, 0xF8, 0xFF, 0xFF, // mov dword ptr [rsp+4], 0xFFFFF800
            0xC3, // ret
        ],
    ));
};

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::format;
    use self::std::vec::Vec;
    use super::*;
    use core::cell::{RefCell, UnsafeCell};
    use core::mem::MaybeUninit;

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
                // strictly through raw pointers derived from `UnsafeCell::get`.
                out[i] = unsafe { ptr::read(base.add(i)) };
                i += 1;
            }
            out
        }
    }

    #[repr(align(8))]
    struct AlignedUninitBacking<const N: usize>(UnsafeCell<[MaybeUninit<u8>; N]>);

    impl<const N: usize> AlignedUninitBacking<N> {
        const fn uninit() -> Self {
            Self(UnsafeCell::new([MaybeUninit::uninit(); N]))
        }

        fn as_mut_ptr(&self) -> *mut u8 {
            self.0.get().cast::<u8>()
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RecordedWrite {
        dst: *mut u8,
        src: *const u8,
        bytes: [u8; STUB_SIZE],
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

        /// Bounded mock replacement for `arch::write_protected` used
        /// exclusively with `create_with` / `enable_with` / `disable_with` in
        /// host/Miri unit tests.
        ///
        /// Verifies exact 14-byte length, non-null pointers, and disjoint
        /// `src`/`dst` ranges, copies all 14 bytes via raw pointer accesses
        /// preserving provenance, and records `(dst, src, bytes, len)`.
        ///
        /// # Safety
        /// `dst` must be valid for 14 contiguous byte writes with raw write
        /// provenance and no conflicting Rust references; `src` must be valid
        /// for `len` initialized byte reads.
        unsafe fn apply_and_record(&self, dst: *mut u8, src: *const u8, len: usize) {
            assert_eq!(len, STUB_SIZE, "Hook must forward exact 14-byte write");
            assert!(!dst.is_null(), "forwarded dst must be non-null");
            assert!(!src.is_null(), "forwarded src must be non-null");

            let dst_addr = dst.addr();
            let src_addr = src.addr();
            let dst_end = dst_addr.checked_add(len).expect("dst range must not wrap");
            let src_end = src_addr.checked_add(len).expect("src range must not wrap");
            assert!(
                src_end <= dst_addr || dst_end <= src_addr,
                "forwarded Hook source must be disjoint from dst"
            );

            let mut captured = [0u8; STUB_SIZE];
            let mut i = 0usize;
            while i < STUB_SIZE {
                // SAFETY: Caller guarantees `[src, src + STUB_SIZE)` is
                // initialized and readable and `[dst, dst + STUB_SIZE)` is
                // writable with compatible raw provenance and no conflicting
                // Rust references.
                unsafe {
                    let b = ptr::read(src.add(i));
                    captured[i] = b;
                    ptr::write(dst.add(i), b);
                }
                i += 1;
            }

            self.writes.borrow_mut().push(RecordedWrite {
                dst,
                src,
                bytes: captured,
                len,
            });
        }

        fn recorded(&self) -> Vec<RecordedWrite> {
            self.writes.borrow().clone()
        }
    }

    #[test]
    fn layout_constants_empty_default_and_accessors() {
        assert_eq!(STUB_SIZE, 14);
        assert_eq!(size_of::<[u8; STUB_SIZE]>(), 14);
        assert_eq!(size_of::<Hook>(), 40);
        assert_eq!(align_of::<Hook>(), 8);
        assert!(!needs_drop::<Hook>());

        const EMPTY_CONST: Hook = Hook::empty();
        let empty = Hook::empty();
        let default = Hook::default();
        assert_eq!(EMPTY_CONST, empty);
        assert_eq!(empty, default);
        assert!(empty.target().is_null());
        assert!(default.target().is_null());
        assert_eq!(empty.orig_bytes(), &[0u8; 14]);
        assert_eq!(empty.stub_bytes(), &[0u8; 14]);
        assert_eq!(default.orig_bytes(), &[0u8; 14]);
        assert_eq!(default.stub_bytes(), &[0u8; 14]);

        // Debug formatting must never dereference the null target pointer.
        let dbg = format!("{empty:?}");
        assert!(dbg.contains("Hook"));

        // Accessor checks after installing a hook via `create_with`.
        const ORIG: [u8; 14] = [
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24,
        ];
        const EXPECTED_STUB: [u8; 14] = [
            0x68, 0xEF, 0xCD, 0xAB, 0x89, // push 0x89ABCDEF
            0xC7, 0x44, 0x24, 0x04, 0x67, 0x45, 0x23, 0x01, // mov dword ptr [rsp+4], 0x01234567
            0xC3, // ret
        ];
        let backing = AlignedBacking::new(ORIG);
        let target = backing.as_mut_ptr();
        let detour: *const u8 = ptr::without_provenance(0x0123_4567_89AB_CDEF);
        let recorder = MockWriteRecorder::new();

        let hook = {
            let write_fn = |dst, src, len| {
                // SAFETY: `target` points to the 14-byte writable `AlignedBacking`.
                unsafe {
                    recorder.apply_and_record(dst, src, len);
                }
            };
            // SAFETY: `target` points to 14 initialized bytes in `AlignedBacking`.
            unsafe { Hook::create_with(target, detour, write_fn) }
        };

        assert_eq!(hook.target(), target);
        assert_eq!(hook.orig_bytes(), &ORIG);
        assert_eq!(hook.stub_bytes(), &EXPECTED_STUB);
        assert_ne!(hook, Hook::empty());

        // Shallow Copy / Clone preserves exact target and byte snapshots.
        let copied = hook;
        let cloned = Clone::clone(&hook);
        assert_eq!(copied, hook);
        assert_eq!(cloned, hook);
        assert_eq!(copied.target(), target);
        assert_eq!(copied.orig_bytes(), &ORIG);
        assert_eq!(copied.stub_bytes(), &EXPECTED_STUB);
    }

    #[test]
    fn encode_stub_independent_literal_goldens_and_const_eval() {
        // Explicit `const` evaluation pins across distinct address classes.
        const STUB_ZERO: [u8; STUB_SIZE] = encode_stub(0x0000_0000_0000_0000);
        const STUB_ALL_ONES: [u8; STUB_SIZE] = encode_stub(0xFFFF_FFFF_FFFF_FFFF);
        const STUB_DISTINCT: [u8; STUB_SIZE] = encode_stub(0x0123_4567_89AB_CDEF);
        const STUB_REF_TEMPLATE: [u8; STUB_SIZE] = encode_stub(0x1234_5678_8765_4321);
        const STUB_LO_SIGN_POS: [u8; STUB_SIZE] = encode_stub(0x0000_0000_7FFF_FFFF);
        const STUB_LO_SIGN_NEG: [u8; STUB_SIZE] = encode_stub(0x0000_0000_8000_0000);
        const STUB_HI_ONE: [u8; STUB_SIZE] = encode_stub(0x0000_0001_0000_0000);
        const STUB_KERNEL_VA: [u8; STUB_SIZE] = encode_stub(0xFFFF_F800_1234_5678);

        assert_eq!(
            STUB_ZERO,
            [
                0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, 0xC3,
            ]
        );
        assert_eq!(
            STUB_ALL_ONES,
            [
                0x68, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x44, 0x24, 0x04, 0xFF, 0xFF, 0xFF, 0xFF, 0xC3,
            ]
        );
        assert_eq!(
            STUB_DISTINCT,
            [
                0x68, 0xEF, 0xCD, 0xAB, 0x89, 0xC7, 0x44, 0x24, 0x04, 0x67, 0x45, 0x23, 0x01, 0xC3,
            ]
        );
        assert_eq!(
            STUB_REF_TEMPLATE,
            [
                0x68, 0x21, 0x43, 0x65, 0x87, 0xC7, 0x44, 0x24, 0x04, 0x78, 0x56, 0x34, 0x12, 0xC3,
            ]
        );
        assert_eq!(
            STUB_LO_SIGN_POS,
            [
                0x68, 0xFF, 0xFF, 0xFF, 0x7F, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, 0xC3,
            ]
        );
        assert_eq!(
            STUB_LO_SIGN_NEG,
            [
                0x68, 0x00, 0x00, 0x00, 0x80, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, 0xC3,
            ]
        );
        assert_eq!(
            STUB_HI_ONE,
            [
                0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x01, 0x00, 0x00, 0x00, 0xC3,
            ]
        );
        assert_eq!(
            STUB_KERNEL_VA,
            [
                0x68, 0x78, 0x56, 0x34, 0x12, 0xC7, 0x44, 0x24, 0x04, 0x00, 0xF8, 0xFF, 0xFF, 0xC3,
            ]
        );

        // Runtime independent literal golden table covering zero, all-ones,
        // distinct bytes, low bit 31 sign transitions with both high halves,
        // high-half boundaries, canonical UEFI/kernel VAs, and single-byte
        // lane isolation across all 8 address bytes.
        let cases: [(usize, [u8; STUB_SIZE]); 23] = [
            (
                0x0000_0000_0000_0000,
                [
                    0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00,
                    0xC3,
                ],
            ),
            (
                0xFFFF_FFFF_FFFF_FFFF,
                [
                    0x68, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x44, 0x24, 0x04, 0xFF, 0xFF, 0xFF, 0xFF,
                    0xC3,
                ],
            ),
            (
                0x0123_4567_89AB_CDEF,
                [
                    0x68, 0xEF, 0xCD, 0xAB, 0x89, 0xC7, 0x44, 0x24, 0x04, 0x67, 0x45, 0x23, 0x01,
                    0xC3,
                ],
            ),
            (
                0x1234_5678_8765_4321,
                [
                    0x68, 0x21, 0x43, 0x65, 0x87, 0xC7, 0x44, 0x24, 0x04, 0x78, 0x56, 0x34, 0x12,
                    0xC3,
                ],
            ),
            // Low bit 31 sign-bit transitions (hi = 0x0000_0000 and hi = 0xFFFF_FFFF).
            (
                0x0000_0000_7FFF_FFFF,
                [
                    0x68, 0xFF, 0xFF, 0xFF, 0x7F, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00,
                    0xC3,
                ],
            ),
            (
                0x0000_0000_8000_0000,
                [
                    0x68, 0x00, 0x00, 0x00, 0x80, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00,
                    0xC3,
                ],
            ),
            (
                0x0000_0000_FFFF_FFFF,
                [
                    0x68, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00,
                    0xC3,
                ],
            ),
            (
                0xFFFF_FFFF_7FFF_FFFF,
                [
                    0x68, 0xFF, 0xFF, 0xFF, 0x7F, 0xC7, 0x44, 0x24, 0x04, 0xFF, 0xFF, 0xFF, 0xFF,
                    0xC3,
                ],
            ),
            (
                0xFFFF_FFFF_8000_0000,
                [
                    0x68, 0x00, 0x00, 0x00, 0x80, 0xC7, 0x44, 0x24, 0x04, 0xFF, 0xFF, 0xFF, 0xFF,
                    0xC3,
                ],
            ),
            // High-half boundaries.
            (
                0x0000_0001_0000_0000,
                [
                    0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x01, 0x00, 0x00, 0x00,
                    0xC3,
                ],
            ),
            (
                0x7FFF_FFFF_0000_0000,
                [
                    0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0xFF, 0xFF, 0xFF, 0x7F,
                    0xC3,
                ],
            ),
            (
                0x8000_0000_0000_0000,
                [
                    0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x80,
                    0xC3,
                ],
            ),
            (
                0xFFFF_FFFF_0000_0000,
                [
                    0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0xFF, 0xFF, 0xFF, 0xFF,
                    0xC3,
                ],
            ),
            // Canonical kernel & lower-half UEFI virtual addresses.
            (
                0xFFFF_F800_1234_5678,
                [
                    0x68, 0x78, 0x56, 0x34, 0x12, 0xC7, 0x44, 0x24, 0x04, 0x00, 0xF8, 0xFF, 0xFF,
                    0xC3,
                ],
            ),
            (
                0x0000_7FFF_ABCD_EF01,
                [
                    0x68, 0x01, 0xEF, 0xCD, 0xAB, 0xC7, 0x44, 0x24, 0x04, 0xFF, 0x7F, 0x00, 0x00,
                    0xC3,
                ],
            ),
            // Single-byte lane isolation for all 8 address bytes.
            (
                0x0000_0000_0000_00A1,
                [
                    0x68, 0xA1, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00,
                    0xC3,
                ],
            ),
            (
                0x0000_0000_0000_B200,
                [
                    0x68, 0x00, 0xB2, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00,
                    0xC3,
                ],
            ),
            (
                0x0000_0000_00C3_0000,
                [
                    0x68, 0x00, 0x00, 0xC3, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00,
                    0xC3,
                ],
            ),
            (
                0x0000_0000_D400_0000,
                [
                    0x68, 0x00, 0x00, 0x00, 0xD4, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00,
                    0xC3,
                ],
            ),
            (
                0x0000_00E5_0000_0000,
                [
                    0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0xE5, 0x00, 0x00, 0x00,
                    0xC3,
                ],
            ),
            (
                0x0000_F600_0000_0000,
                [
                    0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x00, 0xF6, 0x00, 0x00,
                    0xC3,
                ],
            ),
            (
                0x0017_0000_0000_0000,
                [
                    0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x17, 0x00,
                    0xC3,
                ],
            ),
            (
                0x2800_0000_0000_0000,
                [
                    0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x28,
                    0xC3,
                ],
            ),
        ];

        for (detour, expected) in cases {
            assert_eq!(encode_stub(detour), expected);
        }
    }

    #[test]
    fn hook_lifecycle_create_disable_reenable_and_canary_preservation() {
        const SITE_OFF: usize = 16;
        const ORIG: [u8; STUB_SIZE] = [
            0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48,
        ];
        const DETOUR_ADDR: usize = 0xFFFF_F800_1234_5678;
        const EXPECTED_STUB: [u8; STUB_SIZE] = [
            0x68, 0x78, 0x56, 0x34, 0x12, // push 0x12345678
            0xC7, 0x44, 0x24, 0x04, 0x00, 0xF8, 0xFF, 0xFF, // mov dword ptr [rsp+4], 0xFFFFF800
            0xC3, // ret
        ];

        let mut initial = [0u8; 48];
        for (idx, slot) in initial.iter_mut().enumerate() {
            *slot = 0xA0u8.wrapping_add(idx as u8);
        }
        initial[SITE_OFF..SITE_OFF + STUB_SIZE].copy_from_slice(&ORIG);

        let mut expected_enabled = initial;
        expected_enabled[SITE_OFF..SITE_OFF + STUB_SIZE].copy_from_slice(&EXPECTED_STUB);

        let backing = AlignedBacking::new(initial);
        let recorder = MockWriteRecorder::new();
        // SAFETY: `SITE_OFF` lies strictly inside the 48-byte `AlignedBacking`.
        let target = unsafe { backing.as_mut_ptr().add(SITE_OFF) };
        let detour: *const u8 = ptr::without_provenance(DETOUR_ADDR);

        // 1. Create: snapshots original 14 bytes and writes the 14-byte jump thunk.
        let hook = {
            let write_fn = |dst, src, len| {
                // SAFETY: `[target, target + 14)` lies inside `backing` with raw provenance.
                unsafe {
                    recorder.apply_and_record(dst, src, len);
                }
            };
            // SAFETY: `[target, target + 14)` holds 14 initialized bytes inside `backing`.
            unsafe { Hook::create_with(target, detour, write_fn) }
        };

        assert_eq!(hook.target(), target);
        assert_eq!(hook.orig_bytes(), &ORIG);
        assert_eq!(hook.stub_bytes(), &EXPECTED_STUB);
        assert_eq!(backing.snapshot(), expected_enabled);
        {
            let writes = recorder.recorded();
            assert_eq!(writes.len(), 1);
            assert_eq!(writes[0].dst, target);
            assert!(!writes[0].src.is_null());
            assert_eq!(writes[0].bytes, EXPECTED_STUB);
            assert_eq!(writes[0].len, 14);
        }

        // 2. Disable: restores exact original 14 bytes and preserves all 34 canaries.
        hook.disable_with(|dst, src, len| {
            // SAFETY: `[target, target + 14)` lies inside `backing` with raw provenance.
            unsafe {
                recorder.apply_and_record(dst, src, len);
            }
        });
        assert_eq!(backing.snapshot(), initial);
        assert_eq!(hook.orig_bytes(), &ORIG);
        assert_eq!(hook.stub_bytes(), &EXPECTED_STUB);
        {
            let writes = recorder.recorded();
            assert_eq!(writes.len(), 2);
            assert_eq!(
                writes[1],
                RecordedWrite {
                    dst: target,
                    src: hook.orig_bytes().as_ptr(),
                    bytes: ORIG,
                    len: 14,
                }
            );
        }

        // 3. Re-enable: re-applies exact 14-byte jump thunk and preserves canaries.
        hook.enable_with(|dst, src, len| {
            // SAFETY: `[target, target + 14)` lies inside `backing` with raw provenance.
            unsafe {
                recorder.apply_and_record(dst, src, len);
            }
        });
        assert_eq!(backing.snapshot(), expected_enabled);
        {
            let writes = recorder.recorded();
            assert_eq!(writes.len(), 3);
            assert_eq!(
                writes[2],
                RecordedWrite {
                    dst: target,
                    src: hook.stub_bytes().as_ptr(),
                    bytes: EXPECTED_STUB,
                    len: 14,
                }
            );
        }

        // 4. Second disable: restores exact original bytes again.
        hook.disable_with(|dst, src, len| {
            // SAFETY: `[target, target + 14)` lies inside `backing` with raw provenance.
            unsafe {
                recorder.apply_and_record(dst, src, len);
            }
        });
        assert_eq!(backing.snapshot(), initial);
        {
            let writes = recorder.recorded();
            assert_eq!(writes.len(), 4);
            assert_eq!(
                writes[3],
                RecordedWrite {
                    dst: target,
                    src: hook.orig_bytes().as_ptr(),
                    bytes: ORIG,
                    len: 14,
                }
            );
        }

        // Bounded native-only non-invoked function-pointer retention block:
        // retains the actual public `Hook::create` / `Hook::enable` /
        // `Hook::disable` -> `arch::write_protected` -> `CR0` transport for
        // native codegen without ever invoking CPL 0 instructions, casting the
        // signature-pinned function pointers to `*const ()` before `black_box`
        // to avoid `useless_ptr_null_checks`. All semantic assertions above
        // remain active under Miri (`PORTING.md` §5 #41, #58).
        #[cfg(not(miri))]
        {
            let public_create: unsafe fn(*mut u8, *const u8) -> Hook = Hook::create;
            let public_enable: unsafe fn(&Hook) = Hook::enable;
            let public_disable: unsafe fn(&Hook) = Hook::disable;

            let retained_create: *const () = core::hint::black_box(public_create as *const ());
            let retained_enable: *const () = core::hint::black_box(public_enable as *const ());
            let retained_disable: *const () = core::hint::black_box(public_disable as *const ());

            assert!(!retained_create.is_null());
            assert!(!retained_enable.is_null());
            assert!(!retained_disable.is_null());
        }
    }

    #[test]
    fn hook_idempotent_repeated_enable_disable_and_unchanged_bytes() {
        const SITE_OFF: usize = 5;
        const ORIG: [u8; STUB_SIZE] = [
            0x55, 0x48, 0x8B, 0xEC, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x89, 0x4D, 0x10, 0x33, 0xC0,
        ];
        const DETOUR_ADDR: usize = 0x0000_0001_8000_4321;
        const EXPECTED_STUB: [u8; STUB_SIZE] = [
            0x68, 0x21, 0x43, 0x00, 0x80, // push 0x80004321
            0xC7, 0x44, 0x24, 0x04, 0x01, 0x00, 0x00, 0x00, // mov dword ptr [rsp+4], 0x00000001
            0xC3, // ret
        ];

        let mut initial = [0xEEu8; 32];
        initial[SITE_OFF..SITE_OFF + STUB_SIZE].copy_from_slice(&ORIG);
        let mut expected_enabled = initial;
        expected_enabled[SITE_OFF..SITE_OFF + STUB_SIZE].copy_from_slice(&EXPECTED_STUB);

        let backing = AlignedBacking::new(initial);
        let recorder = MockWriteRecorder::new();
        // SAFETY: `SITE_OFF` lies strictly inside the 32-byte `AlignedBacking`.
        let target = unsafe { backing.as_mut_ptr().add(SITE_OFF) };
        let detour: *const u8 = ptr::without_provenance(DETOUR_ADDR);

        let hook = {
            let write_fn = |dst, src, len| {
                // SAFETY: `[target, target + 14)` lies inside `backing`.
                unsafe {
                    recorder.apply_and_record(dst, src, len);
                }
            };
            // SAFETY: `[target, target + 14)` holds 14 initialized bytes inside `backing`.
            unsafe { Hook::create_with(target, detour, write_fn) }
        };

        // Repeated enable while already enabled unconditionally forwards 14 bytes each time.
        hook.enable_with(|dst, src, len| {
            // SAFETY: `[target, target + 14)` lies inside `backing`.
            unsafe {
                recorder.apply_and_record(dst, src, len);
            }
        });
        hook.enable_with(|dst, src, len| {
            // SAFETY: `[target, target + 14)` lies inside `backing`.
            unsafe {
                recorder.apply_and_record(dst, src, len);
            }
        });
        assert_eq!(backing.snapshot(), expected_enabled);

        // Repeated disable while already disabled unconditionally forwards 14 bytes each time.
        hook.disable_with(|dst, src, len| {
            // SAFETY: `[target, target + 14)` lies inside `backing`.
            unsafe {
                recorder.apply_and_record(dst, src, len);
            }
        });
        hook.disable_with(|dst, src, len| {
            // SAFETY: `[target, target + 14)` lies inside `backing`.
            unsafe {
                recorder.apply_and_record(dst, src, len);
            }
        });
        assert_eq!(backing.snapshot(), initial);

        let writes = recorder.recorded();
        assert_eq!(writes.len(), 5);
        for w in &writes[0..3] {
            assert_eq!(w.dst, target);
            assert_eq!(w.bytes, EXPECTED_STUB);
            assert_eq!(w.len, 14);
        }
        assert_eq!(writes[1].src, hook.stub_bytes().as_ptr());
        assert_eq!(writes[2].src, hook.stub_bytes().as_ptr());
        for w in &writes[3..5] {
            assert_eq!(w.dst, target);
            assert_eq!(w.src, hook.orig_bytes().as_ptr());
            assert_eq!(w.bytes, ORIG);
            assert_eq!(w.len, 14);
        }

        // Case 2: target already holds the exact stub bytes, and `detour` is a
        // real pointer to an uninitialized stack slot (proving `create_with`
        // observes only `detour.addr()` without reading `detour` and still
        // forwards every write unconditionally).
        let uninit_detour = MaybeUninit::<u8>::uninit();
        let live_detour = uninit_detour.as_ptr();
        let addr = live_detour.addr();
        let lo = (addr as u32).to_le_bytes();
        let hi = (((addr as u64) >> 32) as u32).to_le_bytes();
        let preseeded_stub: [u8; STUB_SIZE] = [
            0x68, lo[0], lo[1], lo[2], lo[3], 0xC7, 0x44, 0x24, 0x04, hi[0], hi[1], hi[2], hi[3],
            0xC3,
        ];

        let mut same_init = [0x5Au8; 24];
        same_init[3..3 + STUB_SIZE].copy_from_slice(&preseeded_stub);
        let same_backing = AlignedBacking::new(same_init);
        let same_recorder = MockWriteRecorder::new();
        // SAFETY: Offset 3 lies inside the 24-byte `same_backing`.
        let same_target = unsafe { same_backing.as_mut_ptr().add(3) };

        let same_hook = {
            let write_fn = |dst, src, len| {
                // SAFETY: `[same_target, same_target + 14)` lies inside `same_backing`.
                unsafe {
                    same_recorder.apply_and_record(dst, src, len);
                }
            };
            // SAFETY: `[same_target, same_target + 14)` holds 14 initialized bytes.
            unsafe { Hook::create_with(same_target, live_detour, write_fn) }
        };
        assert_eq!(same_hook.orig_bytes(), &preseeded_stub);
        assert_eq!(same_hook.stub_bytes(), &preseeded_stub);

        same_hook.disable_with(|dst, src, len| {
            // SAFETY: `[same_target, same_target + 14)` lies inside `same_backing`.
            unsafe {
                same_recorder.apply_and_record(dst, src, len);
            }
        });
        same_hook.enable_with(|dst, src, len| {
            // SAFETY: `[same_target, same_target + 14)` lies inside `same_backing`.
            unsafe {
                same_recorder.apply_and_record(dst, src, len);
            }
        });

        assert_eq!(same_backing.snapshot(), same_init);
        let same_writes = same_recorder.recorded();
        assert_eq!(same_writes.len(), 3);
        for w in &same_writes {
            assert_eq!(w.dst, same_target);
            assert_eq!(w.bytes, preseeded_stub);
            assert_eq!(w.len, 14);
        }
        assert_eq!(same_writes[1].src, same_hook.orig_bytes().as_ptr());
        assert_eq!(same_writes[2].src, same_hook.stub_bytes().as_ptr());
    }

    #[test]
    fn hook_unaligned_offsets_exact_bounds_and_maybe_uninit_flanks() {
        const ORIG: [u8; STUB_SIZE] = [
            0x48, 0x83, 0xEC, 0x28, 0x48, 0x8B, 0x05, 0x11, 0x22, 0x33, 0x44, 0x48, 0x85, 0xC0,
        ];
        const DETOUR_ADDR: usize = 0x0123_4567_89AB_CDEF;
        const EXPECTED_STUB: [u8; STUB_SIZE] = [
            0x68, 0xEF, 0xCD, 0xAB, 0x89, 0xC7, 0x44, 0x24, 0x04, 0x67, 0x45, 0x23, 0x01, 0xC3,
        ];
        let detour: *const u8 = ptr::without_provenance(DETOUR_ADDR);

        // 1. Exhaustively test every byte alignment `0..8 mod 8` on an
        // explicitly 8-byte-aligned `UnsafeCell` backing with flanking canaries.
        for align_off in 0usize..8usize {
            let site_off = 8 + align_off;
            let mut initial = [0u8; 32];
            for (idx, slot) in initial.iter_mut().enumerate() {
                *slot = 0x30u8.wrapping_add(idx as u8);
            }
            initial[site_off..site_off + STUB_SIZE].copy_from_slice(&ORIG);

            let mut expected_enabled = initial;
            expected_enabled[site_off..site_off + STUB_SIZE].copy_from_slice(&EXPECTED_STUB);

            let backing = AlignedBacking::new(initial);
            assert_eq!(backing.as_ptr().addr() % 8, 0);
            // SAFETY: `site_off` (`8..16`) + 14 (`22..30`) lies inside the 32-byte allocation.
            let target = unsafe { backing.as_mut_ptr().add(site_off) };
            assert_eq!(target.addr() % 8, align_off);

            let recorder = MockWriteRecorder::new();
            let hook = {
                let write_fn = |dst, src, len| {
                    // SAFETY: `[target, target + 14)` lies inside `backing`.
                    unsafe {
                        recorder.apply_and_record(dst, src, len);
                    }
                };
                // SAFETY: `[target, target + 14)` holds 14 initialized bytes.
                unsafe { Hook::create_with(target, detour, write_fn) }
            };
            assert_eq!(backing.snapshot(), expected_enabled);

            hook.disable_with(|dst, src, len| {
                // SAFETY: `[target, target + 14)` lies inside `backing`.
                unsafe {
                    recorder.apply_and_record(dst, src, len);
                }
            });
            assert_eq!(backing.snapshot(), initial);

            hook.enable_with(|dst, src, len| {
                // SAFETY: `[target, target + 14)` lies inside `backing`.
                unsafe {
                    recorder.apply_and_record(dst, src, len);
                }
            });
            assert_eq!(backing.snapshot(), expected_enabled);

            hook.disable_with(|dst, src, len| {
                // SAFETY: `[target, target + 14)` lies inside `backing`.
                unsafe {
                    recorder.apply_and_record(dst, src, len);
                }
            });
            assert_eq!(backing.snapshot(), initial);

            let writes = recorder.recorded();
            assert_eq!(writes.len(), 4);
            assert_eq!(writes[0].dst, target);
            assert_eq!(writes[0].bytes, EXPECTED_STUB);
            assert_eq!(writes[0].len, 14);
            assert_eq!(writes[1].dst, target);
            assert_eq!(writes[1].src, hook.orig_bytes().as_ptr());
            assert_eq!(writes[1].bytes, ORIG);
            assert_eq!(writes[1].len, 14);
            assert_eq!(writes[2].dst, target);
            assert_eq!(writes[2].src, hook.stub_bytes().as_ptr());
            assert_eq!(writes[2].bytes, EXPECTED_STUB);
            assert_eq!(writes[2].len, 14);
            assert_eq!(writes[3].dst, target);
            assert_eq!(writes[3].src, hook.orig_bytes().as_ptr());
            assert_eq!(writes[3].bytes, ORIG);
            assert_eq!(writes[3].len, 14);
        }

        // 2. Exact 14-byte allocation (zero leading/trailing slack) proves no
        // out-of-bounds overread or overwrite under Miri.
        let exact_backing = AlignedBacking::new(ORIG);
        let exact_target = exact_backing.as_mut_ptr();
        let exact_recorder = MockWriteRecorder::new();
        let exact_hook = {
            let write_fn = |dst, src, len| {
                // SAFETY: `[exact_target, exact_target + 14)` is the full 14-byte allocation.
                unsafe {
                    exact_recorder.apply_and_record(dst, src, len);
                }
            };
            // SAFETY: `[exact_target, exact_target + 14)` is fully initialized.
            unsafe { Hook::create_with(exact_target, detour, write_fn) }
        };
        assert_eq!(exact_backing.snapshot(), EXPECTED_STUB);
        exact_hook.disable_with(|dst, src, len| {
            // SAFETY: `[exact_target, exact_target + 14)` is the full 14-byte allocation.
            unsafe {
                exact_recorder.apply_and_record(dst, src, len);
            }
        });
        assert_eq!(exact_backing.snapshot(), ORIG);
        exact_hook.enable_with(|dst, src, len| {
            // SAFETY: `[exact_target, exact_target + 14)` is the full 14-byte allocation.
            unsafe {
                exact_recorder.apply_and_record(dst, src, len);
            }
        });
        assert_eq!(exact_backing.snapshot(), EXPECTED_STUB);
        assert_eq!(exact_recorder.recorded().len(), 3);

        // 3. Uninitialized flanking bytes around a misaligned (`7 mod 8`)
        // 14-byte target in `AlignedUninitBacking<32>`: any stray read/write of
        // `[0..7]` or `[21..32]` fails Miri immediately.
        let uninit_backing = AlignedUninitBacking::<32>::uninit();
        let uninit_base = uninit_backing.as_mut_ptr();
        assert_eq!(uninit_base.addr() % 8, 0);
        // SAFETY: Offset 7 lies inside the 32-byte `uninit_backing`.
        let uninit_target = unsafe { uninit_base.add(7) };
        assert_eq!(uninit_target.addr() % 8, 7);

        let mut i = 0usize;
        while i < STUB_SIZE {
            // SAFETY: `[uninit_target, uninit_target + 14)` lies inside `uninit_backing`.
            unsafe {
                ptr::write(uninit_target.add(i), ORIG[i]);
            }
            i += 1;
        }

        let read_14 = |base: *const u8| -> [u8; STUB_SIZE] {
            let mut out = [0u8; STUB_SIZE];
            let mut idx = 0usize;
            while idx < STUB_SIZE {
                // SAFETY: Caller passes `uninit_target` whose 14 bytes are initialized.
                out[idx] = unsafe { ptr::read(base.add(idx)) };
                idx += 1;
            }
            out
        };

        let uninit_recorder = MockWriteRecorder::new();
        let uninit_hook = {
            let write_fn = |dst, src, len| {
                // SAFETY: `[uninit_target, uninit_target + 14)` lies inside `uninit_backing`.
                unsafe {
                    uninit_recorder.apply_and_record(dst, src, len);
                }
            };
            // SAFETY: `[uninit_target, uninit_target + 14)` holds 14 initialized bytes.
            unsafe { Hook::create_with(uninit_target, detour, write_fn) }
        };
        assert_eq!(uninit_hook.orig_bytes(), &ORIG);
        assert_eq!(uninit_hook.stub_bytes(), &EXPECTED_STUB);
        assert_eq!(read_14(uninit_target.cast_const()), EXPECTED_STUB);

        uninit_hook.disable_with(|dst, src, len| {
            // SAFETY: `[uninit_target, uninit_target + 14)` lies inside `uninit_backing`.
            unsafe {
                uninit_recorder.apply_and_record(dst, src, len);
            }
        });
        assert_eq!(read_14(uninit_target.cast_const()), ORIG);

        uninit_hook.enable_with(|dst, src, len| {
            // SAFETY: `[uninit_target, uninit_target + 14)` lies inside `uninit_backing`.
            unsafe {
                uninit_recorder.apply_and_record(dst, src, len);
            }
        });
        assert_eq!(read_14(uninit_target.cast_const()), EXPECTED_STUB);
        assert_eq!(uninit_recorder.recorded().len(), 3);

        // 4. Two adjacent back-to-back hooks at `[1..15]` and `[15..29]` in one
        // `AlignedBacking<32>` toggle independently without disturbing each other.
        const ORIG_A: [u8; STUB_SIZE] = [
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        ];
        const ORIG_B: [u8; STUB_SIZE] = [
            0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E,
        ];
        const STUB_A: [u8; STUB_SIZE] = [
            0x68, 0x21, 0x43, 0x65, 0x87, 0xC7, 0x44, 0x24, 0x04, 0x78, 0x56, 0x34, 0x12, 0xC3,
        ];
        const STUB_B: [u8; STUB_SIZE] = [
            0x68, 0x78, 0x56, 0x34, 0x12, 0xC7, 0x44, 0x24, 0x04, 0x00, 0xF8, 0xFF, 0xFF, 0xC3,
        ];

        let mut pair_init = [0xCCu8; 32];
        pair_init[0] = 0xAA;
        pair_init[1..15].copy_from_slice(&ORIG_A);
        pair_init[15..29].copy_from_slice(&ORIG_B);
        pair_init[29] = 0xBB;
        let pair_backing = AlignedBacking::new(pair_init);
        let pair_recorder = MockWriteRecorder::new();

        // SAFETY: Offsets 1 and 15 lie inside the 32-byte `pair_backing`.
        let target_a = unsafe { pair_backing.as_mut_ptr().add(1) };
        // SAFETY: Offset 15 + 14 = 29 <= 32 lies inside `pair_backing`.
        let target_b = unsafe { pair_backing.as_mut_ptr().add(15) };
        let detour_a: *const u8 = ptr::without_provenance(0x1234_5678_8765_4321);
        let detour_b: *const u8 = ptr::without_provenance(0xFFFF_F800_1234_5678);

        let hook_a = {
            let write_fn = |dst, src, len| {
                // SAFETY: `[target_a, target_a + 14)` lies inside `pair_backing`.
                unsafe {
                    pair_recorder.apply_and_record(dst, src, len);
                }
            };
            // SAFETY: `[target_a, target_a + 14)` holds 14 initialized bytes.
            unsafe { Hook::create_with(target_a, detour_a, write_fn) }
        };
        let hook_b = {
            let write_fn = |dst, src, len| {
                // SAFETY: `[target_b, target_b + 14)` lies inside `pair_backing`.
                unsafe {
                    pair_recorder.apply_and_record(dst, src, len);
                }
            };
            // SAFETY: `[target_b, target_b + 14)` holds 14 initialized bytes.
            unsafe { Hook::create_with(target_b, detour_b, write_fn) }
        };

        let snap_both = pair_backing.snapshot();
        assert_eq!(snap_both[0], 0xAA);
        assert_eq!(&snap_both[1..15], &STUB_A);
        assert_eq!(&snap_both[15..29], &STUB_B);
        assert_eq!(snap_both[29], 0xBB);

        hook_a.disable_with(|dst, src, len| {
            // SAFETY: `[target_a, target_a + 14)` lies inside `pair_backing`.
            unsafe {
                pair_recorder.apply_and_record(dst, src, len);
            }
        });
        let snap_a_off = pair_backing.snapshot();
        assert_eq!(snap_a_off[0], 0xAA);
        assert_eq!(&snap_a_off[1..15], &ORIG_A);
        assert_eq!(&snap_a_off[15..29], &STUB_B);
        assert_eq!(snap_a_off[29], 0xBB);

        hook_b.disable_with(|dst, src, len| {
            // SAFETY: `[target_b, target_b + 14)` lies inside `pair_backing`.
            unsafe {
                pair_recorder.apply_and_record(dst, src, len);
            }
        });
        assert_eq!(pair_backing.snapshot(), pair_init);
        assert_eq!(pair_recorder.recorded().len(), 4);
    }
}
