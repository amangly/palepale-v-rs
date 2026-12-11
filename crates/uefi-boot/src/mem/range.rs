//! Contiguous executable virtual-address range discovery for `uefi-boot`.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/mem/range.hpp`
//! - `docs/PORTING.md` §3.6, §5 #42, #64
//! - `docs/LIFETIMES.tsv` row 68 (`uefi_boot::mem::range::CodeRange`)

use core::mem::{align_of, size_of};
use core::ptr;

use crate::arch::{PAGE_MASK, PAGE_SIZE};

/// Half-open raw-pointer range `[begin, end)` spanning contiguous executable
/// 4-KiB pages (`mem::code_range` in `uefi-boot/src/mem/range.hpp:7-11`).
///
/// Holding a `CodeRange` records only the discovered page-table bounds and
/// preserves the caller pointer's provenance; constructing a Rust slice from
/// `[begin, end)` requires separate proof of live single-allocation validity,
/// initialization, `len <= isize::MAX`, and absence of conflicting writes
/// (`docs/PORTING.md` §5 #42).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeRange {
    pub begin: *mut u8,
    pub end: *mut u8,
}

impl CodeRange {
    /// Constructs an empty null [`CodeRange`].
    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self {
            begin: ptr::null_mut(),
            end: ptr::null_mut(),
        }
    }

    /// Constructs a [`CodeRange`] from raw `[begin, end)` pointers.
    #[must_use]
    #[inline]
    pub const fn new(begin: *mut u8, end: *mut u8) -> Self {
        Self { begin, end }
    }

    /// Returns the numeric byte length of the half-open range `[begin, end)`,
    /// saturating at `0` if `end <= begin`.
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.end.addr().saturating_sub(self.begin.addr())
    }

    /// Returns `true` when the range spans zero bytes (`end <= begin`).
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for CodeRange {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

/// Pure numeric core for [`find_exec_range`].
///
/// Rounds `start_addr` down to its containing 4-KiB page `start_page`, then:
/// 1. Walks downward page-by-page while `page >= PAGE_SIZE && is_exec(page - PAGE_SIZE)`
///    to find `begin` (never underflowing past page `0`).
/// 2. Walks upward from `start_page` page-by-page while
///    `page.checked_add(PAGE_SIZE)` is `Some(next)` and `is_exec(next)`,
///    avoiding wraparound to page `0` at the top of the 64-bit address space.
/// 3. Computes `end = page.saturating_add(PAGE_SIZE)`, which equals exact
///    `page + PAGE_SIZE` for every non-top page and saturates at `usize::MAX`
///    when the contiguous executable region includes the highest architectural
///    page (`usize::MAX & !PAGE_MASK`), preventing `end < begin` wraparound.
///
/// Mirrors `mem::find_exec_range` (`uefi-boot/src/mem/range.hpp:13-34`):
/// `start_page` itself is assumed executable and is not queried via `is_exec`.
#[must_use]
pub fn find_exec_range_with(
    start_addr: usize,
    mut is_exec: impl FnMut(usize) -> bool,
) -> (usize, usize) {
    let start_page = start_addr & !PAGE_MASK;

    let mut page = start_page;
    while page >= PAGE_SIZE && is_exec(page - PAGE_SIZE) {
        page -= PAGE_SIZE;
    }
    let begin = page;

    page = start_page;
    while let Some(next) = page.checked_add(PAGE_SIZE) {
        if !is_exec(next) {
            break;
        }
        page = next;
    }
    let end = page.saturating_add(PAGE_SIZE);

    (begin, end)
}

/// Pointer-provenance-preserving helper shared between [`find_exec_range`] and
/// host/Miri unit tests.
#[must_use]
pub(crate) fn find_exec_range_ptr_with(
    start_addr: *const u8,
    is_exec: impl FnMut(usize) -> bool,
) -> CodeRange {
    let (begin, end) = find_exec_range_with(start_addr.addr(), is_exec);
    CodeRange {
        begin: start_addr.with_addr(begin).cast_mut(),
        end: start_addr.with_addr(end).cast_mut(),
    }
}

/// Scans downward and upward from the 4-KiB page containing `start_addr` using
/// the current processor's `CR3` page tables to find the contiguous executable
/// virtual range (`mem::find_exec_range` in `uefi-boot/src/mem/range.hpp:13-34`).
///
/// The returned `begin` and `end` pointers inherit `start_addr`'s provenance
/// via `pointer::with_addr`.
///
/// # Safety
/// - Must execute on an `x86_64` CPU at CPL 0 where [`crate::arch::cr3`] is
///   permitted.
/// - The current `CR3` and every reachable non-leaf paging structure probed
///   during the downward and upward scans must satisfy
///   [`super::page_tables::is_va_exec`]'s identity-mapping, alignment,
///   initialization, and structural-stability preconditions.
#[must_use]
pub unsafe fn find_exec_range(start_addr: *const u8) -> CodeRange {
    // SAFETY: Caller upholds `arch::cr3` CPL 0 contract.
    let cr3 = unsafe { crate::arch::cr3() };
    find_exec_range_ptr_with(start_addr, |va| {
        // SAFETY: Caller guarantees `cr3` and every reachable paging structure
        // probed from `start_addr` are live, identity-mapped, aligned,
        // initialized, and structurally stable during the scan.
        unsafe { super::page_tables::is_va_exec(cr3, va) }
    })
}

const _: () = {
    assert!(size_of::<CodeRange>() == 16);
    assert!(align_of::<CodeRange>() == 8);
    let empty = CodeRange::empty();
    assert!(empty.begin.is_null());
    assert!(empty.end.is_null());
};

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::vec::Vec;
    use core::cell::UnsafeCell;

    use super::*;

    #[repr(align(4096))]
    struct AlignedPages<const PAGES: usize>(UnsafeCell<[[u8; PAGE_SIZE]; PAGES]>);

    impl<const PAGES: usize> AlignedPages<PAGES> {
        const fn zeroed() -> Self {
            Self(UnsafeCell::new([[0u8; PAGE_SIZE]; PAGES]))
        }

        fn as_mut_ptr(&self) -> *mut u8 {
            self.0.get().cast::<u8>()
        }

        fn write_byte(&self, offset: usize, byte: u8) {
            assert!(offset < PAGES * PAGE_SIZE);
            // SAFETY: `offset` lies inside `self.0` accessed via `UnsafeCell::get`.
            unsafe {
                ptr::write(self.as_mut_ptr().add(offset), byte);
            }
        }
    }

    #[test]
    fn code_range_len_is_empty_and_default() {
        assert_eq!(size_of::<CodeRange>(), 16);
        assert_eq!(align_of::<CodeRange>(), 8);

        let empty = CodeRange::empty();
        let def = CodeRange::default();
        assert_eq!(empty, def);
        assert!(empty.begin.is_null());
        assert!(empty.end.is_null());
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());

        let normal = CodeRange::new(
            ptr::without_provenance_mut(0x1000_2000),
            ptr::without_provenance_mut(0x1000_5000),
        );
        assert_eq!(normal.len(), 3 * PAGE_SIZE);
        assert!(!normal.is_empty());

        let zero_span = CodeRange::new(
            ptr::without_provenance_mut(0x2000),
            ptr::without_provenance_mut(0x2000),
        );
        assert_eq!(zero_span.len(), 0);
        assert!(zero_span.is_empty());

        // Inverted bounds saturate cleanly to length 0.
        let inverted = CodeRange::new(
            ptr::without_provenance_mut(0x5000),
            ptr::without_provenance_mut(0x2000),
        );
        assert_eq!(inverted.len(), 0);
        assert!(inverted.is_empty());
    }

    #[test]
    fn find_exec_range_with_single_and_multi_page_from_middle_edges_and_unaligned() {
        // Single isolated page: no executable neighbors -> exact 1-page range.
        assert_eq!(
            find_exec_range_with(0x0040_2345, |_| false),
            (0x0040_2000, 0x0040_3000)
        );

        // Two executable islands separated by one non-exec gap page at `0x10_5000`:
        //   Island A: [0x10_2000, 0x10_5000) (3 pages: 0x10_2000, 0x10_3000, 0x10_4000)
        //   Gap:      0x10_5000 (non-exec)
        //   Island B: [0x10_6000, 0x10_8000) (2 pages: 0x10_6000, 0x10_7000)
        let is_exec = |va: usize| {
            (0x0010_2000..0x0010_5000).contains(&va) || (0x0010_6000..0x0010_8000).contains(&va)
        };

        // Starting from first page, middle page, last page, and unaligned offsets
        // inside Island A all discover the exact same `[0x10_2000, 0x10_5000)`
        // without bleeding across the gap into Island B.
        for start in [
            0x0010_2000usize,
            0x0010_2001,
            0x0010_2FFF,
            0x0010_3000,
            0x0010_37FF,
            0x0010_4000,
            0x0010_4FFF,
        ] {
            assert_eq!(
                find_exec_range_with(start, is_exec),
                (0x0010_2000, 0x0010_5000),
                "start={start:#x}"
            );
        }

        // Starting inside Island B discovers only Island B.
        for start in [0x0010_6000usize, 0x0010_6ABC, 0x0010_7FFF] {
            assert_eq!(
                find_exec_range_with(start, is_exec),
                (0x0010_6000, 0x0010_8000),
                "start={start:#x}"
            );
        }
    }

    #[test]
    fn find_exec_range_with_stops_at_page_zero_without_underflow() {
        // Starting at unaligned offset inside page 0: downward loop must not
        // probe below 0; upward loop probes page 0x1000 only.
        let mut probed_from_zero = Vec::new();
        let range_zero = find_exec_range_with(0x0345, |va| {
            probed_from_zero.push(va);
            false
        });
        assert_eq!(range_zero, (0x0000, 0x1000));
        assert_eq!(probed_from_zero, [0x1000]);

        // Starting at page 0x2000 with pages 0x0000, 0x1000, 0x2000, 0x3000 exec:
        // downward stops cleanly at page 0 without wrapping to `usize::MAX & !PAGE_MASK`.
        let mut probed = Vec::new();
        let range = find_exec_range_with(0x2789, |va| {
            probed.push(va);
            va <= 0x3000
        });
        assert_eq!(range, (0x0000, 0x4000));
        assert_eq!(probed, [0x1000, 0x0000, 0x3000, 0x4000]);
    }

    #[test]
    fn find_exec_range_with_stops_at_top_page_without_wraparound() {
        const TOP_PAGE: usize = usize::MAX & !PAGE_MASK;
        const PREV_PAGE: usize = TOP_PAGE - PAGE_SIZE;
        const PREV2_PAGE: usize = TOP_PAGE - 2 * PAGE_SIZE;

        // Case 1: `TOP_PAGE` is non-exec; range ending at `PREV_PAGE` gets exact
        // `end = TOP_PAGE` without saturation.
        let mut probed_non_top = Vec::new();
        let non_top = find_exec_range_with(PREV_PAGE + 0x123, |va| {
            probed_non_top.push(va);
            va == PREV2_PAGE
        });
        assert_eq!(non_top, (PREV2_PAGE, TOP_PAGE));
        assert_eq!(
            probed_non_top,
            [PREV2_PAGE, PREV2_PAGE - PAGE_SIZE, TOP_PAGE]
        );

        // Case 2: Contiguous executable range reaches `TOP_PAGE`; upward scan
        // stops at `TOP_PAGE` without probing wrapped address `0x0000` and
        // saturates `end` at `usize::MAX` (never wrapping to `0 < begin`).
        let mut probed_top = Vec::new();
        let top_range = find_exec_range_with(PREV2_PAGE + 0x456, |va| {
            probed_top.push(va);
            va >= PREV2_PAGE
        });
        assert_eq!(top_range, (PREV2_PAGE, usize::MAX));
        assert_eq!(
            probed_top,
            [PREV2_PAGE - PAGE_SIZE, PREV_PAGE, TOP_PAGE]
        );
        assert!(!probed_top.contains(&0));

        // Case 3: Starting directly inside `TOP_PAGE` never probes upward at all.
        let mut probed_at_top = Vec::new();
        let at_top = find_exec_range_with(TOP_PAGE + 0xABC, |va| {
            probed_at_top.push(va);
            false
        });
        assert_eq!(at_top, (TOP_PAGE, usize::MAX));
        assert_eq!(probed_at_top, [PREV_PAGE]);
    }

    #[test]
    fn find_exec_range_ptr_with_preserves_raw_pointer_provenance() {
        let pages = AlignedPages::<3>::zeroed();
        let base = pages.as_mut_ptr();
        let base_addr = base.addr();
        assert_eq!(base_addr % PAGE_SIZE, 0);

        pages.write_byte(0, 0xA1);
        pages.write_byte(PAGE_SIZE + 0x234, 0xB2);
        pages.write_byte(3 * PAGE_SIZE - 1, 0xC3);

        // SAFETY: `PAGE_SIZE + 0x234` lies inside `pages`.
        let start_ptr = unsafe { base.add(PAGE_SIZE + 0x234).cast_const() };
        let range = find_exec_range_ptr_with(start_ptr, |va| {
            va == base_addr || va == base_addr + PAGE_SIZE || va == base_addr + 2 * PAGE_SIZE
        });

        assert_eq!(range.begin.addr(), base_addr);
        assert_eq!(range.end.addr(), base_addr + 3 * PAGE_SIZE);
        assert_eq!(range.len(), 3 * PAGE_SIZE);
        assert!(!range.is_empty());

        // Provenance inherited from `start_ptr` permits reading across the full
        // 3-page `AlignedPages` backing via `range.begin`.
        // SAFETY: `range.begin` has the provenance of `pages` and offsets lie
        // inside `[0, 3 * PAGE_SIZE)`.
        unsafe {
            assert_eq!(ptr::read(range.begin), 0xA1);
            assert_eq!(ptr::read(range.begin.add(PAGE_SIZE + 0x234)), 0xB2);
            assert_eq!(ptr::read(range.begin.add(3 * PAGE_SIZE - 1)), 0xC3);
        }

        // Bounded native-only non-invoked function-pointer retention block for
        // `find_exec_range` -> `arch::cr3` + `page_tables::is_va_exec`.
        #[cfg(not(miri))]
        {
            let public_find: unsafe fn(*const u8) -> CodeRange = find_exec_range;
            let retained: *const () = core::hint::black_box(public_find as *const ());
            assert!(!retained.is_null());
        }
    }
}
