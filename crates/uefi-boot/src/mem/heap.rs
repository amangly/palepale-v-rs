//! Physical bump-allocated runtime heap for `uefi-boot`.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/mem/heap.hpp`
//! - `reference-hyper-reV/uefi-boot/src/mem/heap.cpp`
//! - `docs/PORTING.md` §3.6, §5 #64
//! - `docs/LIFETIMES.tsv` row 66 (`uefi_boot::mem::heap::*`)

use core::ptr;

use shared::heap::HVA_HEAP_PAGE_COUNT;

use crate::arch::{PAGE_MASK, PAGE_SIZE, PhysAddr};
use crate::efi::status::EfiStatus;

use super::SyncCell;

/// Total number of 4-KiB pages reserved for the `hyperv-attachment` runtime
/// heap (`heap_page_count = hva_heap_page_count` = 8192).
pub const HEAP_PAGE_COUNT: usize = HVA_HEAP_PAGE_COUNT;

/// Total byte size of the runtime heap (`8192 * 4096 = 32 MiB`).
pub const HEAP_SIZE: usize = HEAP_PAGE_COUNT * PAGE_SIZE;

static HEAP_BASE: SyncCell<PhysAddr> = SyncCell::new(0);
static CURR_HEAP: SyncCell<PhysAddr> = SyncCell::new(0);

#[inline]
fn heap_end(base: PhysAddr) -> PhysAddr {
    base.checked_add(HEAP_SIZE as u64)
        .expect("uefi-boot mem::heap end overflow")
}

/// Initializes the physical bump heap using a caller-supplied physical-page
/// allocator (`mem::heap::init` in `uefi-boot/src/mem/heap.cpp:40-52`).
///
/// Calls `alloc_phys_pages(HEAP_PAGE_COUNT)` (which in UEFI Boot Services
/// allocates `EfiRuntimeServicesData` pages via `AllocateAnyPages`), validates
/// that the returned physical base is non-zero, 4-KiB aligned, and does not
/// overflow `base + HEAP_SIZE`, records `HEAP_BASE = CURR_HEAP = base`, and
/// returns [`EfiStatus::SUCCESS`].
///
/// On allocator error (or invalid base), leaves `HEAP_BASE` and `CURR_HEAP`
/// untouched and returns the error [`EfiStatus`] (or [`EfiStatus::ABORTED`] if
/// an error variant carried a non-error status or the returned base failed
/// alignment/range validation).
///
/// # Safety
/// - Must be called in single-core BSP UEFI boot context (or externally
///   serialized host tests) with no concurrent callers to `mem::heap::*`.
/// - When `alloc_phys_pages` returns `Ok(base)`, `[base, base + HEAP_SIZE)`
///   must back `HEAP_PAGE_COUNT` contiguous 4-KiB pages of persistent runtime
///   memory (`EfiRuntimeServicesData`) valid through post-`ExitBootServices`
///   execution and handoff to `hyperv-attachment`.
pub unsafe fn init_with(
    alloc_phys_pages: impl FnOnce(usize) -> Result<PhysAddr, EfiStatus>,
) -> EfiStatus {
    let base = match alloc_phys_pages(HEAP_PAGE_COUNT) {
        Ok(base) => base,
        Err(stat) => {
            return if stat.is_error() {
                stat
            } else {
                EfiStatus::ABORTED
            };
        }
    };

    if base == 0
        || (base & (PAGE_MASK as u64)) != 0
        || base.checked_add(HEAP_SIZE as u64).is_none()
    {
        return EfiStatus::ABORTED;
    }

    // SAFETY: Caller guarantees single-core BSP (or serialized) exclusive
    // initialization with no concurrent readers or writers of `HEAP_BASE` /
    // `CURR_HEAP`.
    unsafe {
        ptr::write(HEAP_BASE.get(), base);
        ptr::write(CURR_HEAP.get(), base);
    }

    EfiStatus::SUCCESS
}

/// Allocates a single 4-KiB physical page from the bump heap
/// (`mem::heap::alloc_page` in `uefi-boot/src/mem/heap.cpp:54-57`).
///
/// # Panics
/// Panics if the heap has not been initialized or does not have at least one
/// free page remaining.
#[must_use]
#[inline]
pub fn alloc_page() -> PhysAddr {
    alloc_pages(1)
}

/// Allocates `count` contiguous 4-KiB physical pages from the bump heap and
/// returns the starting physical address (`mem::heap::alloc_pages` in
/// `uefi-boot/src/mem/heap.cpp:59-68`).
///
/// Note on the upper cursor bound: reference `heap.cpp:24` checks strict
/// `heap_base <= curr_heap && curr_heap < heap_end()`, which traps when
/// consuming the final 8192nd page even though `[end - PAGE_SIZE, end)` lies
/// completely inside the heap. Here the one-past-the-end bump cursor is
/// validated against `base <= next && next <= end` before updating `CURR_HEAP`,
/// allowing all `HEAP_PAGE_COUNT` (8192) valid pages to be allocated while
/// rejecting any overflow or allocation past `base + HEAP_SIZE` without
/// corrupting the cursor.
///
/// # Panics
/// Panics if the heap is uninitialized, `count * PAGE_SIZE` overflows,
/// `curr + bytes` overflows, or the resulting cursor exceeds
/// `base + HEAP_SIZE`.
#[must_use]
pub fn alloc_pages(count: usize) -> PhysAddr {
    // SAFETY: Single-core BSP UEFI boot context (or serialized host tests).
    let (base, curr) = unsafe { (ptr::read(HEAP_BASE.get()), ptr::read(CURR_HEAP.get())) };
    assert!(base != 0, "uefi-boot mem::heap used before initialization");

    let end = heap_end(base);
    let bytes = count
        .checked_mul(PAGE_SIZE)
        .expect("uefi-boot mem::heap allocation byte size overflow") as u64;
    let next = curr
        .checked_add(bytes)
        .expect("uefi-boot mem::heap cursor overflow");

    assert!(
        base <= next && next <= end,
        "uefi-boot mem::heap exhausted"
    );

    // SAFETY: Single-core BSP UEFI boot context (or serialized host tests);
    // `next` has been validated within `[base, base + HEAP_SIZE]`.
    unsafe {
        ptr::write(CURR_HEAP.get(), next);
    }

    curr
}

/// Allocates enough contiguous 4-KiB physical pages to cover `size` bytes,
/// rounding up via overflow-safe [`usize::div_ceil`]
/// (`mem::heap::alloc_page_aligned` in `uefi-boot/src/mem/heap.cpp:70-75`).
///
/// # Panics
/// Panics under the same uninitialized/overflow/exhaustion conditions as
/// [`alloc_pages`].
#[must_use]
#[inline]
pub fn alloc_page_aligned(size: usize) -> PhysAddr {
    let page_count = size.div_ceil(PAGE_SIZE);
    alloc_pages(page_count)
}

/// Fallible counterpart to [`alloc_page_aligned`]: validates heap
/// initialization, byte-size overflow, and remaining capacity before bumping,
/// returning `Err(EfiStatus::OUT_OF_RESOURCES)` without panicking on failure.
pub fn try_alloc_page_aligned(size: usize) -> Result<PhysAddr, EfiStatus> {
    let base = base();
    if base == 0 {
        return Err(EfiStatus::OUT_OF_RESOURCES);
    }

    let page_count = size.div_ceil(PAGE_SIZE);
    let bytes = page_count
        .checked_mul(PAGE_SIZE)
        .ok_or(EfiStatus::OUT_OF_RESOURCES)? as u64;
    let end = base
        .checked_add(HEAP_SIZE as u64)
        .ok_or(EfiStatus::OUT_OF_RESOURCES)?;
    let curr = curr();
    let next = curr.checked_add(bytes).ok_or(EfiStatus::OUT_OF_RESOURCES)?;
    if curr < base || next > end {
        return Err(EfiStatus::OUT_OF_RESOURCES);
    }

    Ok(alloc_page_aligned(size))
}

/// Returns the physical base address of the runtime heap (`mem::heap::base`).
#[must_use]
#[inline]
pub fn base() -> PhysAddr {
    // SAFETY: Single-core BSP UEFI boot context (or serialized host tests).
    unsafe { ptr::read(HEAP_BASE.get()) }
}

/// Returns the fixed total byte capacity of the runtime heap
/// (`mem::heap::size`, always [`HEAP_SIZE`] = 32 MiB).
#[must_use]
#[inline]
pub const fn size() -> usize {
    HEAP_SIZE
}

/// Returns the current physical bump cursor of the runtime heap
/// (`mem::heap::curr`).
#[must_use]
#[inline]
pub fn curr() -> PhysAddr {
    // SAFETY: Single-core BSP UEFI boot context (or serialized host tests).
    unsafe { ptr::read(CURR_HEAP.get()) }
}

#[cfg(test)]
pub(super) unsafe fn reset_for_test() {
    // SAFETY: Caller holds `super::test_sync::MemTestGuard` exclusively.
    unsafe {
        ptr::write(HEAP_BASE.get(), 0);
        ptr::write(CURR_HEAP.get(), 0);
    }
}

const _: () = {
    assert!(HEAP_PAGE_COUNT == 8192);
    assert!(HEAP_SIZE == 32 * 1024 * 1024);
    assert!(HEAP_SIZE == 0x0200_0000);
    assert!(HEAP_SIZE % PAGE_SIZE == 0);
    assert!(size() == HEAP_SIZE);
};

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::cell::Cell;
    use self::std::panic::catch_unwind;
    use super::super::test_sync::MemTestGuard;
    use super::*;

    const TEST_HEAP_BASE: PhysAddr = 0x0000_0001_2000_0000;

    #[test]
    fn constants_and_uninitialized_state_and_panics() {
        let _guard = MemTestGuard::acquire();

        assert_eq!(HEAP_PAGE_COUNT, 8192);
        assert_eq!(HEAP_SIZE, 33_554_432);
        assert_eq!(size(), HEAP_SIZE);
        assert_eq!(base(), 0);
        assert_eq!(curr(), 0);

        assert!(catch_unwind(alloc_page).is_err());
        assert!(catch_unwind(|| alloc_pages(0)).is_err());
        assert!(catch_unwind(|| alloc_pages(1)).is_err());
        assert!(catch_unwind(|| alloc_page_aligned(0)).is_err());
        assert!(catch_unwind(|| alloc_page_aligned(1)).is_err());

        assert_eq!(base(), 0);
        assert_eq!(curr(), 0);
    }

    #[test]
    fn init_with_success_error_and_invalid_base_rejection() {
        let _guard = MemTestGuard::acquire();

        // Allocator errors propagate verbatim and leave heap state untouched.
        for err in [
            EfiStatus::OUT_OF_RESOURCES,
            EfiStatus::NOT_FOUND,
            EfiStatus::BUFFER_TOO_SMALL,
            EfiStatus::ABORTED,
        ] {
            let requested = Cell::new(0usize);
            // SAFETY: Serialized by `MemTestGuard`; callback returns `Err`.
            let stat = unsafe {
                init_with(|pages| {
                    requested.set(pages);
                    Err(err)
                })
            };
            assert_eq!(requested.get(), HEAP_PAGE_COUNT);
            assert_eq!(stat, err);
            assert!(stat.is_error());
            assert_eq!(base(), 0);
            assert_eq!(curr(), 0);
        }

        // An `Err` carrying a non-error status fails closed with `ABORTED`.
        for non_err in [EfiStatus::SUCCESS, EfiStatus::from_raw(1)] {
            // SAFETY: Serialized by `MemTestGuard`; callback returns `Err`.
            let stat = unsafe { init_with(|_| Err(non_err)) };
            assert_eq!(stat, EfiStatus::ABORTED);
            assert!(stat.is_error());
            assert_eq!(base(), 0);
            assert_eq!(curr(), 0);
        }

        // Zero, misaligned, and overflowing bases are rejected cleanly.
        let overflow_first_aligned: PhysAddr = 0xFFFF_FFFF_FE00_0000;
        assert_eq!(overflow_first_aligned & (PAGE_MASK as u64), 0);
        assert!(overflow_first_aligned.checked_add(HEAP_SIZE as u64).is_none());

        for bad_base in [
            0u64,
            1u64,
            0x0FFF,
            TEST_HEAP_BASE + 1,
            TEST_HEAP_BASE + 0x800,
            TEST_HEAP_BASE + 0xFFF,
            overflow_first_aligned,
            u64::MAX - (PAGE_MASK as u64),
            u64::MAX,
        ] {
            // SAFETY: Serialized by `MemTestGuard`; invalid base rejected before store.
            let stat = unsafe { init_with(|_| Ok(bad_base)) };
            assert_eq!(stat, EfiStatus::ABORTED);
            assert_eq!(base(), 0);
            assert_eq!(curr(), 0);
        }

        // Exact highest valid 4-KiB aligned base (`base + HEAP_SIZE == 0xFFFF_FFFF_FFFF_F000`)
        // succeeds and supports allocating all 8192 pages without overflow.
        let max_valid_base: PhysAddr = 0xFFFF_FFFF_FDFF_F000;
        assert_eq!(max_valid_base & (PAGE_MASK as u64), 0);
        assert_eq!(
            max_valid_base.checked_add(HEAP_SIZE as u64),
            Some(0xFFFF_FFFF_FFFF_F000)
        );
        // SAFETY: Serialized by `MemTestGuard`; addresses are never dereferenced.
        let max_stat = unsafe { init_with(|_| Ok(max_valid_base)) };
        assert_eq!(max_stat, EfiStatus::SUCCESS);
        assert_eq!(base(), max_valid_base);
        assert_eq!(curr(), max_valid_base);
        assert_eq!(alloc_pages(HEAP_PAGE_COUNT), max_valid_base);
        assert_eq!(curr(), 0xFFFF_FFFF_FFFF_F000);
        assert!(catch_unwind(alloc_page).is_err());
        assert_eq!(curr(), 0xFFFF_FFFF_FFFF_F000);

        // Re-init to an ordinary base succeeds and resets cursor to the new base.
        let requested_ok = Cell::new(0usize);
        // SAFETY: Serialized by `MemTestGuard`; addresses are never dereferenced.
        let ok_stat = unsafe {
            init_with(|pages| {
                requested_ok.set(pages);
                Ok(TEST_HEAP_BASE)
            })
        };
        assert_eq!(requested_ok.get(), HEAP_PAGE_COUNT);
        assert_eq!(ok_stat, EfiStatus::SUCCESS);
        assert_eq!(base(), TEST_HEAP_BASE);
        assert_eq!(curr(), TEST_HEAP_BASE);
    }

    #[test]
    fn bump_allocation_advances_cursor_linearly() {
        let _guard = MemTestGuard::acquire();

        // SAFETY: Serialized by `MemTestGuard`; synthetic addresses are not dereferenced.
        assert_eq!(unsafe { init_with(|_| Ok(TEST_HEAP_BASE)) }, EfiStatus::SUCCESS);

        let p0 = alloc_page();
        assert_eq!(p0, TEST_HEAP_BASE);
        assert_eq!(curr(), TEST_HEAP_BASE + 0x1000);
        assert_eq!(base(), TEST_HEAP_BASE);

        let p_zero = alloc_pages(0);
        assert_eq!(p_zero, TEST_HEAP_BASE + 0x1000);
        assert_eq!(curr(), TEST_HEAP_BASE + 0x1000);

        let p1 = alloc_pages(1);
        assert_eq!(p1, TEST_HEAP_BASE + 0x1000);
        assert_eq!(curr(), TEST_HEAP_BASE + 0x2000);

        let p17 = alloc_pages(17);
        assert_eq!(p17, TEST_HEAP_BASE + 0x2000);
        assert_eq!(curr(), TEST_HEAP_BASE + (19 * PAGE_SIZE) as u64);
        assert_eq!(base(), TEST_HEAP_BASE);
    }

    #[test]
    fn alloc_page_aligned_rounding_boundaries() {
        let _guard = MemTestGuard::acquire();

        // SAFETY: Serialized by `MemTestGuard`; synthetic addresses are not dereferenced.
        assert_eq!(unsafe { init_with(|_| Ok(TEST_HEAP_BASE)) }, EfiStatus::SUCCESS);

        let cases: [(usize, usize); 9] = [
            (0, 0),
            (1, 1),
            (PAGE_SIZE - 1, 1),
            (PAGE_SIZE, 1),
            (PAGE_SIZE + 1, 2),
            (2 * PAGE_SIZE - 1, 2),
            (2 * PAGE_SIZE, 2),
            (2 * PAGE_SIZE + 1, 3),
            (10 * PAGE_SIZE, 10),
        ];

        let mut expected_cursor = TEST_HEAP_BASE;
        for (req_bytes, expected_pages) in cases {
            let got = alloc_page_aligned(req_bytes);
            assert_eq!(got, expected_cursor);
            expected_cursor += (expected_pages * PAGE_SIZE) as u64;
            assert_eq!(curr(), expected_cursor);
        }
        assert_eq!(base(), TEST_HEAP_BASE);
    }

    #[test]
    fn full_capacity_allocation_and_exhaustion_preserves_cursor() {
        let _guard = MemTestGuard::acquire();

        // SAFETY: Serialized by `MemTestGuard`; synthetic addresses are not dereferenced.
        assert_eq!(unsafe { init_with(|_| Ok(TEST_HEAP_BASE)) }, EfiStatus::SUCCESS);

        let end = TEST_HEAP_BASE + HEAP_SIZE as u64;

        assert_eq!(alloc_page(), TEST_HEAP_BASE);
        assert_eq!(alloc_pages(HEAP_PAGE_COUNT - 2), TEST_HEAP_BASE + PAGE_SIZE as u64);
        assert_eq!(curr(), end - PAGE_SIZE as u64);

        // Allocating the exact final (8192nd) page succeeds.
        assert_eq!(alloc_page(), end - PAGE_SIZE as u64);
        assert_eq!(curr(), end);

        // Zero-page allocation at exact end is a no-op returning `end`.
        assert_eq!(alloc_pages(0), end);
        assert_eq!(alloc_page_aligned(0), end);
        assert_eq!(curr(), end);

        // Any positive allocation past `end` panics and preserves `curr() == end`.
        assert!(catch_unwind(alloc_page).is_err());
        assert_eq!(curr(), end);
        assert!(catch_unwind(|| alloc_pages(1)).is_err());
        assert_eq!(curr(), end);
        assert!(catch_unwind(|| alloc_page_aligned(1)).is_err());
        assert_eq!(curr(), end);
        assert_eq!(base(), TEST_HEAP_BASE);
    }

    #[test]
    fn overflow_counts_and_sizes_panic_without_mutating_cursor() {
        let _guard = MemTestGuard::acquire();

        // SAFETY: Serialized by `MemTestGuard`; synthetic addresses are not dereferenced.
        assert_eq!(unsafe { init_with(|_| Ok(TEST_HEAP_BASE)) }, EfiStatus::SUCCESS);

        let first = alloc_pages(3);
        assert_eq!(first, TEST_HEAP_BASE);
        let saved_cursor = TEST_HEAP_BASE + (3 * PAGE_SIZE) as u64;
        assert_eq!(curr(), saved_cursor);

        // Page-count overflows and over-capacity requests must panic cleanly.
        for bad_count in [
            HEAP_PAGE_COUNT - 2,
            HEAP_PAGE_COUNT,
            HEAP_PAGE_COUNT + 1,
            (usize::MAX / PAGE_SIZE) + 1,
            usize::MAX,
        ] {
            assert!(catch_unwind(|| alloc_pages(bad_count)).is_err());
            assert_eq!(curr(), saved_cursor);
        }

        // Byte-size overflows (including `size > usize::MAX - PAGE_MASK`, which
        // would wrap to 0 pages under naive `(size + PAGE_SIZE - 1) / PAGE_SIZE`)
        // and over-capacity byte sizes must panic cleanly.
        for bad_size in [
            (HEAP_PAGE_COUNT - 3) * PAGE_SIZE + 1,
            HEAP_SIZE,
            HEAP_SIZE + 1,
            usize::MAX - PAGE_MASK,
            usize::MAX - PAGE_MASK + 1,
            usize::MAX - 1,
            usize::MAX,
        ] {
            assert!(catch_unwind(|| alloc_page_aligned(bad_size)).is_err());
            assert_eq!(curr(), saved_cursor);
        }

        // A valid allocation immediately afterwards still uses `saved_cursor`.
        assert_eq!(alloc_page(), saved_cursor);
        assert_eq!(curr(), saved_cursor + PAGE_SIZE as u64);
    }
}
