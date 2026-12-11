//! Identity page-table construction, PML4 slot insertion, `CR3` switching, and
//! 4-level x86-64 executable-page walking for `uefi-boot`.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/mem/page_tables.hpp`
//! - `reference-hyper-reV/uefi-boot/src/mem/page_tables.cpp`
//! - `docs/PORTING.md` §3.6, §5 #1, #11, #64
//! - `docs/LIFETIMES.tsv` row 67 (`uefi_boot::mem::page_tables::IDENTITY_CR3`)

use core::mem::align_of;
use core::ptr;

use ia32::{Cr3, Pde64, Pdpte1Gb64, Pdpte64, Pml4e64, Pte64};

use crate::arch::{PAGE_MASK, PAGE_SHIFT, PAGE_SIZE, PTE_COUNT, PhysAddr, VirtAddr};

use super::SyncCell;

/// Maximum 36-bit physical page frame number representable in 4-level paging
/// entries and `CR3::address_of_page_directory` (`bits [47:12]`).
const MAX_PFN_36: u64 = (1u64 << 36) - 1;

static IDENTITY_CR3: SyncCell<Cr3> = SyncCell::new(Cr3::new());

/// Converts a physical address into a raw identity-mapped pointer exposing its
/// numeric address (`mem::pt::map_phys<T>` in `page_tables.hpp:18-22`).
///
/// This performs an address-to-pointer provenance exposure only and does not
/// validate or dereference the resulting pointer.
#[must_use]
#[inline]
pub fn map_phys<T>(addr: PhysAddr) -> *mut T {
    ptr::with_exposed_provenance_mut(addr as usize)
}

#[inline]
unsafe fn read_table_entry<T: Copy, F: FnMut(PhysAddr) -> *const u8>(
    map_page: &mut F,
    table_phys: PhysAddr,
    idx: usize,
) -> T {
    debug_assert!(idx < PTE_COUNT);
    let table = map_page(table_phys).cast::<T>();
    assert!(!table.is_null(), "mapped paging table must be non-null");
    assert_eq!(
        table.addr() % align_of::<T>(),
        0,
        "mapped paging table must be properly aligned"
    );
    // SAFETY: `idx < PTE_COUNT` (512). Caller guarantees `map_page(table_phys)`
    // returns an initialized, aligned, readable 4-KiB paging table with valid
    // raw provenance and no conflicting software writes during the read.
    unsafe { ptr::read_volatile(table.add(idx)) }
}

/// Shared injectable core for [`init`].
///
/// Allocates 2 pages (`pml4_base`, `pdpt_base`), zeroes both 4-KiB pages via
/// `zero_page`, writes `pml4[0]` (`pfn = pdpt_base >> 12`, `present`, `write`)
/// and 512 1-GiB `pdpt[i]` entries (`pfn = i`, `present`, `write`,
/// `large_page`), and publishes `IDENTITY_CR3` with
/// `address_of_page_directory = pml4_base >> 12`.
///
/// # Safety
/// - Must execute in single-core BSP boot context (or externally serialized
///   host tests) with no concurrent readers or writers of `IDENTITY_CR3`.
/// - `alloc_page` must return two distinct, 4-KiB-aligned physical page
///   addresses below `2^48`.
/// - `map_page` must map each returned physical address to an exclusively
///   writable, 8-byte-aligned 4-KiB page with valid raw write provenance and
///   no active Rust references.
/// - `zero_page(ptr, PAGE_SIZE)` must initialize all `PAGE_SIZE` bytes at
///   `ptr` to `0` without violating aliasing or hardware preconditions.
pub(crate) unsafe fn init_with(
    mut alloc_page: impl FnMut() -> PhysAddr,
    mut map_page: impl FnMut(PhysAddr) -> *mut u8,
    mut zero_page: impl FnMut(*mut u8, usize),
) {
    let pml4_base = alloc_page();
    let pdpt_base = alloc_page();

    assert!(
        (pml4_base & (PAGE_MASK as u64)) == 0,
        "pml4_base must be 4-KiB aligned"
    );
    assert!(
        (pdpt_base & (PAGE_MASK as u64)) == 0,
        "pdpt_base must be 4-KiB aligned"
    );

    let pml4_pfn = pml4_base >> PAGE_SHIFT;
    let pdpt_pfn = pdpt_base >> PAGE_SHIFT;
    assert!(
        pml4_pfn <= MAX_PFN_36,
        "pml4_base exceeds 36-bit physical PFN"
    );
    assert!(
        pdpt_pfn <= MAX_PFN_36,
        "pdpt_base exceeds 36-bit physical PFN"
    );

    let pml4_bytes = map_page(pml4_base);
    let pdpt_bytes = map_page(pdpt_base);
    assert!(!pml4_bytes.is_null(), "mapped pml4 page must be non-null");
    assert!(!pdpt_bytes.is_null(), "mapped pdpt page must be non-null");
    assert_eq!(
        pml4_bytes.addr() % align_of::<Pml4e64>(),
        0,
        "mapped pml4 page must be 8-byte aligned"
    );
    assert_eq!(
        pdpt_bytes.addr() % align_of::<Pdpte1Gb64>(),
        0,
        "mapped pdpt page must be 8-byte aligned"
    );

    zero_page(pml4_bytes, PAGE_SIZE);
    zero_page(pdpt_bytes, PAGE_SIZE);

    let pml4 = pml4_bytes.cast::<Pml4e64>();
    let pdpt = pdpt_bytes.cast::<Pdpte1Gb64>();

    let mut pml4e = Pml4e64::new();
    pml4e.set_page_frame_number(pdpt_pfn);
    pml4e.set_present(true);
    pml4e.set_write(true);

    // SAFETY: Caller guarantees `pml4` points to a writable, 8-byte-aligned
    // 4-KiB page of 512 `Pml4e64` entries with valid raw provenance and no
    // conflicting Rust references or concurrent accesses.
    unsafe {
        ptr::write_volatile(pml4, pml4e);
    }

    let mut i = 0usize;
    while i < PTE_COUNT {
        let mut pdpte = Pdpte1Gb64::new();
        pdpte.set_page_frame_number(i as u64);
        pdpte.set_present(true);
        pdpte.set_write(true);
        pdpte.set_large_page(true);

        // SAFETY: `i < PTE_COUNT` (512), so `pdpt.add(i)` stays within the
        // caller's writable, 8-byte-aligned 4-KiB PDPT page with valid raw
        // provenance and no conflicting Rust references.
        unsafe {
            ptr::write_volatile(pdpt.add(i), pdpte);
        }
        i += 1;
    }

    let mut cr3 = Cr3::new();
    cr3.set_address_of_page_directory(pml4_pfn);

    // SAFETY: Caller guarantees single-core BSP (or serialized) exclusive
    // initialization with no concurrent readers or writers of `IDENTITY_CR3`.
    unsafe {
        ptr::write(IDENTITY_CR3.get(), cr3);
    }
}

/// Allocates and populates the 512-GiB 1-GiB-page identity PML4/PDPT pair from
/// [`super::heap`] and publishes [`IDENTITY_CR3`] (`mem::pt::init` in
/// `uefi-boot/src/mem/page_tables.cpp:10-39`).
///
/// Both allocated pages are zeroed via [`crate::arch::fill_protected`]
/// (matching reference `cstd::crt::memset` `CR0.WP` semantics, `PORTING.md`
/// §5 #1) before writing `pml4[0]` and `pdpt[0..512]` with raw volatile stores.
///
/// # Safety
/// - [`super::heap`] must already be initialized with at least 2 free 4-KiB
///   identity-mapped physical pages below `2^48`.
/// - Must execute on an `x86_64` CPU at CPL 0 on the single-core BSP where
///   [`crate::arch::fill_protected`] (`WpGuard`) preconditions hold.
/// - Both allocated heap pages must be identity-mapped, exclusively writable,
///   and free of conflicting Rust references or concurrent accesses.
pub unsafe fn init() {
    // SAFETY: Caller upholds `init` heap, identity-mapping, single-core BSP,
    // and CPL 0 `CR0.WP` preconditions.
    unsafe {
        init_with(
            || super::heap::alloc_pages(1),
            map_phys::<u8>,
            |dst, len| {
                // SAFETY: Caller upholds `arch::fill_protected` CPL 0 `CR0.WP`
                // preconditions and `dst` points to a newly allocated 4-KiB
                // identity-mapped heap page.
                crate::arch::fill_protected(dst, 0, len);
            },
        );
    }
}

/// Shared injectable core for [`identity_pml4e`].
///
/// # Safety
/// - `IDENTITY_CR3` must have been initialized by [`init`] / [`init_with`].
/// - `map_page` must map `identity_cr3().address_of_page_directory() << 12` to
///   a live, initialized, 8-byte-aligned 4-KiB PML4 page with valid raw read
///   provenance and no conflicting software writes.
pub(crate) unsafe fn identity_pml4e_with(
    mut map_page: impl FnMut(PhysAddr) -> *const u8,
) -> Pml4e64 {
    let pml4_phys = identity_cr3().address_of_page_directory() << PAGE_SHIFT;
    // SAFETY: Caller guarantees `identity_cr3()` references a readable 4-KiB
    // PML4 table via `map_page`. Slot 0 is always in bounds (`0 < 512`).
    unsafe { read_table_entry(&mut map_page, pml4_phys, 0) }
}

/// Reads and returns `pml4[0]` from the identity-map PML4 table
/// (`mem::pt::identity_pml4e` in `uefi-boot/src/mem/page_tables.cpp:41-46`).
///
/// # Safety
/// - [`init`] must have completed and the identity PML4 physical page must be
///   currently identity-mapped, initialized, and readable with no racing writes.
#[must_use]
pub unsafe fn identity_pml4e() -> Pml4e64 {
    // SAFETY: Caller guarantees `init()` has completed and the identity PML4 is
    // currently identity-mapped and readable.
    unsafe { identity_pml4e_with(|addr| map_phys::<u8>(addr).cast_const()) }
}

/// Shared injectable core for [`insert_pml4e`].
///
/// # Panics
/// Panics if `idx >= PTE_COUNT` (512).
///
/// # Safety
/// - `map_page(cr3.address_of_page_directory() << 12)` must point to a live,
///   initialized, writable, 8-byte-aligned 4-KiB PML4 page with valid raw
///   read/write provenance and no conflicting Rust references or concurrent
///   software writes.
pub(crate) unsafe fn insert_pml4e_with(
    cr3: Cr3,
    pml4e: Pml4e64,
    idx: usize,
    mut map_page: impl FnMut(PhysAddr) -> *mut u8,
) -> Pml4e64 {
    assert!(idx < PTE_COUNT, "PML4 index out of range");

    let pml4_phys = cr3.address_of_page_directory() << PAGE_SHIFT;
    let pml4 = map_page(pml4_phys).cast::<Pml4e64>();
    assert!(!pml4.is_null(), "mapped target pml4 must be non-null");
    assert_eq!(
        pml4.addr() % align_of::<Pml4e64>(),
        0,
        "mapped target pml4 must be 8-byte aligned"
    );

    // SAFETY: `idx < PTE_COUNT` (512). Caller guarantees `pml4` points to a
    // live, initialized, writable, 8-byte-aligned 4-KiB PML4 page with valid
    // raw provenance and no conflicting Rust references or concurrent writes.
    unsafe {
        let slot = pml4.add(idx);
        let orig_pml4e = ptr::read_volatile(slot);
        ptr::write_volatile(slot, pml4e);
        orig_pml4e
    }
}

/// Replaces `pml4[idx]` in the PML4 table addressed by `cr3` with `pml4e` via
/// volatile read/write and returns the overwritten entry
/// (`mem::pt::insert_pml4e` in `uefi-boot/src/mem/page_tables.cpp:48-57`).
///
/// # Panics
/// Panics if `idx >= PTE_COUNT` (512).
///
/// # Safety
/// - `cr3` must address a live, identity-mapped, initialized, writable 4-KiB
///   PML4 page with no conflicting Rust references or concurrent writes.
/// - Writing `pml4e` into slot `idx` must remain safe for any active or future
///   hardware page walker using `cr3` (caller handles any required TLB
///   invalidation).
#[must_use]
pub unsafe fn insert_pml4e(cr3: Cr3, pml4e: Pml4e64, idx: usize) -> Pml4e64 {
    // SAFETY: Caller guarantees `cr3` addresses a live, identity-mapped,
    // writable 4-KiB PML4 table and safe live-table modification.
    unsafe { insert_pml4e_with(cr3, pml4e, idx, map_phys::<u8>) }
}

/// Shared injectable core for [`insert_identity_pml4e`].
///
/// # Panics
/// Panics if `idx >= PTE_COUNT` (512).
///
/// # Safety
/// - `IDENTITY_CR3` must have been initialized by [`init`] / [`init_with`].
/// - `map_page` must map both `identity_cr3()`'s PML4 (readable) and `cr3`'s
///   PML4 (readable and writable) to live, initialized, 8-byte-aligned 4-KiB
///   pages with valid raw provenance and no conflicting Rust references.
pub(crate) unsafe fn insert_identity_pml4e_with(
    cr3: Cr3,
    idx: usize,
    mut map_page: impl FnMut(PhysAddr) -> *mut u8,
) -> Pml4e64 {
    // SAFETY: Caller guarantees `identity_cr3()` maps via `map_page` to a live,
    // initialized, aligned 4-KiB PML4 page.
    let id_pml4e = unsafe { identity_pml4e_with(|phys| map_page(phys).cast_const()) };
    // SAFETY: Caller guarantees `cr3` maps via `map_page` to a live, writable,
    // aligned 4-KiB PML4 page.
    unsafe { insert_pml4e_with(cr3, id_pml4e, idx, map_page) }
}

/// Inserts [`identity_pml4e`] into `cr3`'s PML4 slot `idx` and returns the
/// previous entry (`mem::pt::insert_identity_pml4e` in
/// `uefi-boot/src/mem/page_tables.cpp:59-62`).
///
/// # Panics
/// Panics if `idx >= PTE_COUNT` (512).
///
/// # Safety
/// - Combines the safety contracts of [`identity_pml4e`] and [`insert_pml4e`].
#[must_use]
pub unsafe fn insert_identity_pml4e(cr3: Cr3, idx: usize) -> Pml4e64 {
    // SAFETY: Caller upholds `identity_pml4e` and `insert_pml4e` preconditions.
    unsafe { insert_identity_pml4e_with(cr3, idx, map_phys::<u8>) }
}

/// Returns the cached identity-map [`Cr3`] value (`mem::pt::identity_cr3` in
/// `uefi-boot/src/mem/page_tables.cpp:64-67`).
#[must_use]
#[inline]
pub fn identity_cr3() -> Cr3 {
    // SAFETY: Single-core BSP boot context (or serialized host tests).
    unsafe { ptr::read(IDENTITY_CR3.get()) }
}

/// Shared injectable core for [`load_identity_cr3`].
///
/// # Safety
/// - `read_cr3` and `write_cr3` must satisfy the active execution environment's
///   `CR3` read/write preconditions, and `IDENTITY_CR3` must hold the intended
///   target root.
pub(crate) unsafe fn load_identity_cr3_with(
    read_cr3: impl FnOnce() -> Cr3,
    write_cr3: impl FnOnce(Cr3),
) -> Cr3 {
    let old_cr3 = read_cr3();
    write_cr3(identity_cr3());
    old_cr3
}

/// Switches the current logical processor's `CR3` register to [`identity_cr3`]
/// and returns the previous `CR3` (`mem::pt::load_identity_cr3` in
/// `uefi-boot/src/mem/page_tables.cpp:69-76`).
///
/// # Safety
/// - [`init`] must have populated [`IDENTITY_CR3`] with a valid, live PML4 root
///   that maps the currently executing code, stack, and accessed static/heap
///   data compatibly across the switch.
/// - All [`crate::arch::cr3`] and [`crate::arch::set_cr3`] CPL 0 and
///   same-CPU serialization preconditions must hold.
#[must_use]
pub unsafe fn load_identity_cr3() -> Cr3 {
    // SAFETY: Caller upholds `arch::cr3`, `arch::set_cr3`, and live
    // `IDENTITY_CR3` mapping preconditions.
    unsafe {
        load_identity_cr3_with(
            || {
                // SAFETY: Caller guarantees CPL 0 execution for `arch::cr3`.
                crate::arch::cr3()
            },
            |val| {
                // SAFETY: Caller guarantees CPL 0 execution and live compatible
                // identity mapping for `arch::set_cr3`.
                crate::arch::set_cr3(val)
            },
        )
    }
}

/// Shared injectable 4-level x86-64 executable-page walker core for
/// [`is_va_exec`].
///
/// Walks `PML4E -> PDPTE (1 GiB leaf) -> PDE (2 MiB leaf) -> PTE (4 KiB leaf)`
/// using single volatile reads per level, requiring `present && !execute_disable`
/// at every traversed level.
///
/// # Safety
/// - `cr3` and every reachable non-leaf paging table traversed along `va` must
///   map via `map_page` to a live, initialized, 8-byte-aligned 4-KiB paging
///   table with valid raw read provenance and no concurrent software mutations.
pub(crate) unsafe fn is_va_exec_with(
    cr3: Cr3,
    va: usize,
    mut map_page: impl FnMut(PhysAddr) -> *const u8,
) -> bool {
    let va_bits = VirtAddr::from_raw(va as u64);

    let pml4_phys = cr3.address_of_page_directory() << PAGE_SHIFT;
    // SAFETY: Caller guarantees `cr3` maps via `map_page` to a live readable
    // 4-KiB PML4 table; `va_bits.pml4e()` is masked to 9 bits (`0..512`).
    let pml4e: Pml4e64 =
        unsafe { read_table_entry(&mut map_page, pml4_phys, va_bits.pml4e() as usize) };
    if !pml4e.present() || pml4e.execute_disable() {
        return false;
    }

    let pdpt_phys = pml4e.page_frame_number() << PAGE_SHIFT;
    // SAFETY: Present executable `pml4e` references a live readable 4-KiB PDPT
    // table via `map_page`; `va_bits.pdpte()` is masked to 9 bits (`0..512`).
    let pdpte: Pdpte64 =
        unsafe { read_table_entry(&mut map_page, pdpt_phys, va_bits.pdpte() as usize) };
    if !pdpte.present() || pdpte.execute_disable() {
        return false;
    }
    if pdpte.large_page() {
        // 1 GiB leaf.
        return true;
    }

    let pd_phys = pdpte.page_frame_number() << PAGE_SHIFT;
    // SAFETY: Present non-large executable `pdpte` references a live readable
    // 4-KiB PD table via `map_page`; `va_bits.pde()` is masked to 9 bits.
    let pde: Pde64 = unsafe { read_table_entry(&mut map_page, pd_phys, va_bits.pde() as usize) };
    if !pde.present() || pde.execute_disable() {
        return false;
    }
    if pde.large_page() {
        // 2 MiB leaf.
        return true;
    }

    let pt_phys = pde.page_frame_number() << PAGE_SHIFT;
    // SAFETY: Present non-large executable `pde` references a live readable
    // 4-KiB PT table via `map_page`; `va_bits.pte()` is masked to 9 bits.
    let pte: Pte64 = unsafe { read_table_entry(&mut map_page, pt_phys, va_bits.pte() as usize) };
    pte.present() && !pte.execute_disable()
}

/// Walks the 4-level x86-64 page tables rooted at `cr3` and returns `true` iff
/// `va` resolves to a present, executable (1 GiB, 2 MiB, or 4 KiB) leaf page
/// (`mem::pt::is_va_exec` in `uefi-boot/src/mem/page_tables.cpp:78-104`).
///
/// # Safety
/// - `cr3` and every reachable non-leaf paging structure along `va`'s walk must
///   be live, identity-mapped, 4-KiB aligned, initialized, and structurally
///   stable for raw volatile reads during the call.
#[must_use]
pub unsafe fn is_va_exec(cr3: Cr3, va: usize) -> bool {
    // SAFETY: Caller guarantees `cr3` and all reachable tables along `va` are
    // live, identity-mapped, aligned, initialized, and structurally stable.
    unsafe { is_va_exec_with(cr3, va, |addr| map_phys::<u8>(addr).cast_const()) }
}

#[cfg(test)]
pub(super) unsafe fn reset_for_test() {
    // SAFETY: Caller holds `super::test_sync::MemTestGuard` exclusively.
    unsafe {
        ptr::write(IDENTITY_CR3.get(), Cr3::new());
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::cell::RefCell;
    use self::std::panic::{AssertUnwindSafe, catch_unwind};
    use self::std::vec::Vec;
    use core::cell::UnsafeCell;

    use ia32::Pde2Mb64;
    use shared::identity_map::HVA_IDENTITY_MAP_PML4E;

    use super::super::test_sync::MemTestGuard;
    use super::*;

    #[repr(align(4096))]
    struct AlignedPage(UnsafeCell<[u64; PTE_COUNT]>);

    impl AlignedPage {
        const fn zeroed() -> Self {
            Self(UnsafeCell::new([0u64; PTE_COUNT]))
        }

        const fn filled(word: u64) -> Self {
            Self(UnsafeCell::new([word; PTE_COUNT]))
        }

        fn as_mut_bytes(&self) -> *mut u8 {
            self.0.get().cast::<u8>()
        }

        fn as_const_bytes(&self) -> *const u8 {
            self.0.get().cast::<u8>().cast_const()
        }

        fn read_raw(&self, idx: usize) -> u64 {
            assert!(idx < PTE_COUNT);
            let base = self.0.get().cast::<u64>().cast_const();
            // SAFETY: `idx < PTE_COUNT` lies inside `self.0`, accessed solely
            // via raw pointers derived from `UnsafeCell::get`.
            unsafe { ptr::read(base.add(idx)) }
        }

        fn write_raw(&self, idx: usize, word: u64) {
            assert!(idx < PTE_COUNT);
            let base = self.0.get().cast::<u64>();
            // SAFETY: `idx < PTE_COUNT` lies inside `self.0`, accessed solely
            // via raw pointers derived from `UnsafeCell::get`.
            unsafe { ptr::write(base.add(idx), word) }
        }
    }

    const fn make_va(pml4e: u64, pdpte: u64, pde: u64, pte: u64, off: u64) -> usize {
        let mut va = VirtAddr::new();
        va.set_pml4e(pml4e);
        va.set_pdpte(pdpte);
        va.set_pde(pde);
        va.set_pte(pte);
        va.set_off(off);
        if (pml4e & 0x100) != 0 {
            va.set_reserved(0xFFFF);
        }
        va.raw() as usize
    }

    /// Safe raw volatile byte zeroer for synthetic `AlignedPage` host/Miri tests.
    ///
    /// # Safety
    /// `dst` must point to `len` writable contiguous bytes with valid raw write
    /// provenance and no conflicting Rust references.
    unsafe fn zero_raw_bytes(dst: *mut u8, len: usize) {
        let mut i = 0usize;
        while i < len {
            // SAFETY: Caller guarantees `[dst, dst + len)` is writable.
            unsafe {
                ptr::write_volatile(dst.add(i), 0u8);
            }
            i += 1;
        }
    }

    #[test]
    fn init_with_zeroes_tables_builds_512gb_identity_map_and_publishes_cr3() {
        let _guard = MemTestGuard::acquire();

        const PML4_PHYS: PhysAddr = 0x0000_0001_0001_0000;
        const PDPT_PHYS: PhysAddr = 0x0000_0001_0001_1000;
        const POISON: u64 = 0xDEAD_BEEF_CAFE_BABE;

        let pml4 = AlignedPage::filled(POISON);
        let pdpt = AlignedPage::filled(POISON);
        let events = RefCell::new(Vec::<(&'static str, u64)>::new());
        let alloc_idx = RefCell::new(0usize);

        // SAFETY: Serialized by `MemTestGuard`; `pml4` and `pdpt` are live,
        // 4-KiB-aligned `UnsafeCell` pages accessed solely via raw pointers.
        unsafe {
            init_with(
                || {
                    let mut idx = alloc_idx.borrow_mut();
                    let phys = match *idx {
                        0 => PML4_PHYS,
                        1 => PDPT_PHYS,
                        other => panic!("unexpected extra page allocation #{other}"),
                    };
                    *idx += 1;
                    events.borrow_mut().push(("alloc", phys));
                    phys
                },
                |phys| {
                    events.borrow_mut().push(("map", phys));
                    match phys {
                        PML4_PHYS => pml4.as_mut_bytes(),
                        PDPT_PHYS => pdpt.as_mut_bytes(),
                        other => panic!("unexpected map_page phys {other:#x}"),
                    }
                },
                |dst, len| {
                    assert_eq!(len, PAGE_SIZE);
                    let tag = if dst == pml4.as_mut_bytes() {
                        "zero_pml4"
                    } else if dst == pdpt.as_mut_bytes() {
                        "zero_pdpt"
                    } else {
                        panic!("unexpected zero_page destination");
                    };
                    events.borrow_mut().push((tag, len as u64));
                    // SAFETY: `dst` points to one of our 4-KiB `AlignedPage`s.
                    zero_raw_bytes(dst, len);
                },
            );
        }

        assert_eq!(*alloc_idx.borrow(), 2);
        assert_eq!(
            *events.borrow(),
            [
                ("alloc", PML4_PHYS),
                ("alloc", PDPT_PHYS),
                ("map", PML4_PHYS),
                ("map", PDPT_PHYS),
                ("zero_pml4", PAGE_SIZE as u64),
                ("zero_pdpt", PAGE_SIZE as u64),
            ]
        );

        // Verify `IDENTITY_CR3` encodes exact `PML4_PHYS >> 12` with zero flags.
        let cr3 = identity_cr3();
        assert_eq!(cr3.raw(), PML4_PHYS);
        assert_eq!(cr3.address_of_page_directory(), PML4_PHYS >> PAGE_SHIFT);
        assert!(!cr3.pwt());
        assert!(!cr3.pcd());

        // Verify `pml4[0]` points to `PDPT_PHYS` with `present | write` only,
        // and `pml4[1..512]` were completely zeroed from `POISON`.
        let expected_pml4_0 = (PDPT_PHYS & 0x0000_FFFF_FFFF_F000) | 0x0003;
        let got_pml4_0 = Pml4e64::from_raw(pml4.read_raw(0));
        assert_eq!(got_pml4_0.raw(), expected_pml4_0);
        assert!(got_pml4_0.present());
        assert!(got_pml4_0.write());
        assert!(!got_pml4_0.execute_disable());
        assert_eq!(got_pml4_0.page_frame_number(), PDPT_PHYS >> PAGE_SHIFT);

        for slot in 1..PTE_COUNT {
            assert_eq!(pml4.read_raw(slot), 0, "pml4[{slot}] must be zeroed");
        }

        // Verify `identity_pml4e_with` reads the exact `pml4[0]` entry.
        // SAFETY: `IDENTITY_CR3` is initialized and `pml4` is live.
        let via_helper = unsafe {
            identity_pml4e_with(|phys| {
                assert_eq!(phys, PML4_PHYS);
                pml4.as_const_bytes()
            })
        };
        assert_eq!(via_helper, got_pml4_0);

        // Verify all 512 1-GiB `pdpt[i]` entries (`pfn = i`, `present | write | large_page`).
        for i in 0..PTE_COUNT {
            let expected_raw = ((i as u64) << 30) | 0x0083;
            let entry = Pdpte1Gb64::from_raw(pdpt.read_raw(i));
            assert_eq!(entry.raw(), expected_raw, "pdpt[{i}] raw mismatch");
            assert!(entry.present());
            assert!(entry.write());
            assert!(entry.large_page());
            assert!(!entry.execute_disable());
            assert_eq!(entry.page_frame_number(), i as u64);
        }
    }

    #[test]
    fn init_with_identity_table_translates_executable_addresses() {
        let _guard = MemTestGuard::acquire();

        const PML4_PHYS: PhysAddr = 0x0000_0000_0050_0000;
        const PDPT_PHYS: PhysAddr = 0x0000_0000_0050_1000;

        let pml4 = AlignedPage::zeroed();
        let pdpt = AlignedPage::zeroed();
        let next = RefCell::new(0usize);

        // SAFETY: Serialized by `MemTestGuard`; `pml4` and `pdpt` are live
        // 4-KiB-aligned `UnsafeCell` pages.
        unsafe {
            init_with(
                || {
                    let mut n = next.borrow_mut();
                    let phys = if *n == 0 { PML4_PHYS } else { PDPT_PHYS };
                    *n += 1;
                    phys
                },
                |phys| match phys {
                    PML4_PHYS => pml4.as_mut_bytes(),
                    PDPT_PHYS => pdpt.as_mut_bytes(),
                    other => panic!("unexpected phys {other:#x}"),
                },
                |dst, len| {
                    // SAFETY: `dst` points to a 4-KiB `AlignedPage`.
                    zero_raw_bytes(dst, len);
                },
            );
        }

        let map_ro = |phys: PhysAddr| match phys {
            PML4_PHYS => pml4.as_const_bytes(),
            PDPT_PHYS => pdpt.as_const_bytes(),
            other => panic!("unexpected walk into lower table {other:#x}"),
        };
        let cr3 = identity_cr3();

        // Addresses across all 512 GiB under PML4[0] are executable 1-GiB leaves.
        for va in [
            0x0000_0000_0000_0000usize,
            0x0000_0000_0000_1000usize,
            0x0000_0000_3FFF_FFFFusize, // 1 GiB - 1
            0x0000_0000_4000_0000usize, // 1 GiB
            0x0000_003F_C000_0123usize, // 255 GiB + 0x123
            0x0000_007F_FFFF_FFFFusize, // 512 GiB - 1
        ] {
            // SAFETY: `cr3` walks only `pml4` and `pdpt`.
            assert!(unsafe { is_va_exec_with(cr3, va, map_ro) }, "va={va:#x}");
        }

        // PML4[1] (512 GiB) and canonical kernel VAs (PML4[511]) are non-present.
        for va in [
            0x0000_0080_0000_0000usize, // 512 GiB (PML4[1])
            0x0000_7F80_0000_0000usize, // PML4[255]
            0xFFFF_F800_0000_0000usize, // PML4[496]
            0xFFFF_FFFF_FFFF_F000usize, // PML4[511]
        ] {
            // SAFETY: `cr3` reads only `pml4` and stops on non-present PML4E.
            assert!(!unsafe { is_va_exec_with(cr3, va, map_ro) }, "va={va:#x}");
        }
    }

    #[test]
    fn insert_pml4e_and_insert_identity_pml4e_swap_exact_slot_and_preserve_neighbors() {
        let _guard = MemTestGuard::acquire();

        const ID_PML4_PHYS: PhysAddr = 0x0000_0000_0070_0000;
        const ID_PDPT_PHYS: PhysAddr = 0x0000_0000_0070_1000;
        const TARGET_PML4_PHYS: PhysAddr = 0x0000_0000_0080_0000;

        let id_pml4 = AlignedPage::zeroed();
        let id_pdpt = AlignedPage::zeroed();
        let target_pml4 = AlignedPage::zeroed();

        // Populate every slot of `target_pml4` with a unique marker word.
        for i in 0..PTE_COUNT {
            target_pml4.write_raw(i, 0xA000_0000_0000_0001u64 | ((i as u64) << 12));
        }

        let alloc_step = RefCell::new(0usize);
        // SAFETY: Serialized by `MemTestGuard`; synthetic pages are live.
        unsafe {
            init_with(
                || {
                    let mut step = alloc_step.borrow_mut();
                    let phys = if *step == 0 { ID_PML4_PHYS } else { ID_PDPT_PHYS };
                    *step += 1;
                    phys
                },
                |phys| match phys {
                    ID_PML4_PHYS => id_pml4.as_mut_bytes(),
                    ID_PDPT_PHYS => id_pdpt.as_mut_bytes(),
                    other => panic!("unexpected phys {other:#x}"),
                },
                |dst, len| {
                    // SAFETY: `dst` points to a 4-KiB `AlignedPage`.
                    zero_raw_bytes(dst, len);
                },
            );
        }

        let mut target_cr3 = Cr3::new();
        target_cr3.set_address_of_page_directory(TARGET_PML4_PHYS >> PAGE_SHIFT);

        let map_rw = |phys: PhysAddr| match phys {
            ID_PML4_PHYS => id_pml4.as_mut_bytes(),
            TARGET_PML4_PHYS => target_pml4.as_mut_bytes(),
            other => panic!("unexpected phys {other:#x}"),
        };

        // Direct swap at boundary indices 0 and 511 preserves all other slots.
        let mut custom_0 = Pml4e64::new();
        custom_0.set_present(true);
        custom_0.set_write(true);
        custom_0.set_page_frame_number(0x12345);

        // SAFETY: `target_pml4` is a live 4-KiB `AlignedPage`.
        let old_0 = unsafe { insert_pml4e_with(target_cr3, custom_0, 0, map_rw) };
        assert_eq!(old_0.raw(), 0xA000_0000_0000_0001);
        assert_eq!(target_pml4.read_raw(0), custom_0.raw());
        assert_eq!(target_pml4.read_raw(1), 0xA000_0000_0000_1001);

        let mut custom_511 = Pml4e64::new();
        custom_511.set_present(true);
        custom_511.set_execute_disable(true);
        custom_511.set_page_frame_number(0x54321);

        // SAFETY: `target_pml4` is a live 4-KiB `AlignedPage`.
        let old_511 = unsafe { insert_pml4e_with(target_cr3, custom_511, 511, map_rw) };
        assert_eq!(old_511.raw(), 0xA000_0000_001F_F001);
        assert_eq!(target_pml4.read_raw(511), custom_511.raw());
        assert_eq!(target_pml4.read_raw(510), 0xA000_0000_001F_E001);

        // `insert_identity_pml4e_with` installs `identity_pml4e()` at slot 255
        // (`HVA_IDENTITY_MAP_PML4E`) and returns the displaced entry.
        let expected_old_255 = target_pml4.read_raw(HVA_IDENTITY_MAP_PML4E);
        let expected_id_pml4e = id_pml4.read_raw(0);

        // SAFETY: Both `id_pml4` and `target_pml4` are live 4-KiB `AlignedPage`s.
        let displaced =
            unsafe { insert_identity_pml4e_with(target_cr3, HVA_IDENTITY_MAP_PML4E, map_rw) };
        assert_eq!(displaced.raw(), expected_old_255);
        assert_eq!(
            target_pml4.read_raw(HVA_IDENTITY_MAP_PML4E),
            expected_id_pml4e
        );

        // Restoring the displaced entry via `insert_pml4e_with` returns `expected_id_pml4e`.
        // SAFETY: `target_pml4` is live.
        let removed_id = unsafe {
            insert_pml4e_with(target_cr3, displaced, HVA_IDENTITY_MAP_PML4E, map_rw)
        };
        assert_eq!(removed_id.raw(), expected_id_pml4e);
        assert_eq!(
            target_pml4.read_raw(HVA_IDENTITY_MAP_PML4E),
            expected_old_255
        );

        // Verify all untouched slots 1..511 still hold their exact initial markers.
        for i in 1..511 {
            assert_eq!(
                target_pml4.read_raw(i),
                0xA000_0000_0000_0001u64 | ((i as u64) << 12),
                "neighbor slot {i} was modified"
            );
        }

        // Out-of-bounds index `512` panics without accessing `map_rw`.
        let oob = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Rejected by `assert!(idx < PTE_COUNT)` before dereference.
            unsafe { insert_pml4e_with(target_cr3, custom_0, PTE_COUNT, map_rw) }
        }));
        assert!(oob.is_err());
    }

    #[test]
    fn load_identity_cr3_with_reads_old_writes_identity_and_returns_old() {
        let _guard = MemTestGuard::acquire();

        const PML4_PHYS: PhysAddr = 0x0000_0000_0090_0000;
        const PDPT_PHYS: PhysAddr = 0x0000_0000_0090_1000;
        const OLD_CR3_RAW: u64 = 0x0000_0002_3456_7018;

        let pml4 = AlignedPage::zeroed();
        let pdpt = AlignedPage::zeroed();
        let step = RefCell::new(0usize);

        // SAFETY: Serialized by `MemTestGuard`; synthetic pages are live.
        unsafe {
            init_with(
                || {
                    let mut s = step.borrow_mut();
                    let phys = if *s == 0 { PML4_PHYS } else { PDPT_PHYS };
                    *s += 1;
                    phys
                },
                |phys| match phys {
                    PML4_PHYS => pml4.as_mut_bytes(),
                    PDPT_PHYS => pdpt.as_mut_bytes(),
                    other => panic!("unexpected phys {other:#x}"),
                },
                |dst, len| {
                    // SAFETY: `dst` points to a 4-KiB `AlignedPage`.
                    zero_raw_bytes(dst, len);
                },
            );
        }

        let current_cr3 = RefCell::new(Cr3::from_raw(OLD_CR3_RAW));
        let trace = RefCell::new(Vec::<(&'static str, u64)>::new());

        // SAFETY: Mock CR3 callbacks touch only local `RefCell` state.
        let returned_old = unsafe {
            load_identity_cr3_with(
                || {
                    let cur = *current_cr3.borrow();
                    trace.borrow_mut().push(("read_cr3", cur.raw()));
                    cur
                },
                |new_val| {
                    trace.borrow_mut().push(("write_cr3", new_val.raw()));
                    *current_cr3.borrow_mut() = new_val;
                },
            )
        };

        assert_eq!(returned_old.raw(), OLD_CR3_RAW);
        assert_eq!(current_cr3.borrow().raw(), PML4_PHYS);
        assert_eq!(
            *trace.borrow(),
            [("read_cr3", OLD_CR3_RAW), ("write_cr3", PML4_PHYS)]
        );
    }

    #[test]
    fn is_va_exec_with_supports_1gb_2mb_and_4kb_leaves_and_short_circuits() {
        const PML4_PHYS: PhysAddr = 0x0000_0000_0100_0000;
        const PDPT_PHYS: PhysAddr = 0x0000_0000_0100_1000;
        const PD_PHYS: PhysAddr = 0x0000_0000_0100_2000;
        const PT_PHYS: PhysAddr = 0x0000_0000_0100_3000;

        let pml4 = AlignedPage::zeroed();
        let pdpt = AlignedPage::zeroed();
        let pd = AlignedPage::zeroed();
        let pt = AlignedPage::zeroed();

        let mut cr3 = Cr3::new();
        cr3.set_address_of_page_directory(PML4_PHYS >> PAGE_SHIFT);

        // Use an upper-half canonical PML4 index (496 = 0x1F0 -> 0xFFFF_F800_...)
        // to exercise sign-extended kernel VAs as well as non-zero table slots.
        const PML4_IDX: usize = 496;
        const PDPTE_1GB_IDX: usize = 7;
        const PDPTE_NONLEAF_IDX: usize = 12;
        const PDE_2MB_IDX: usize = 33;
        const PDE_NONLEAF_IDX: usize = 44;
        const PTE_4KB_IDX: usize = 55;

        let mut pml4e = Pml4e64::new();
        pml4e.set_present(true);
        pml4e.set_write(true);
        pml4e.set_page_frame_number(PDPT_PHYS >> PAGE_SHIFT);
        pml4.write_raw(PML4_IDX, pml4e.raw());

        // 1 GiB leaf at `PDPTE_1GB_IDX` (points to an unmapped physical leaf
        // frame 0x2A to prove the walker does NOT try to read a PD page).
        let mut pdpte_1gb = Pdpte1Gb64::new();
        pdpte_1gb.set_present(true);
        pdpte_1gb.set_large_page(true);
        pdpte_1gb.set_page_frame_number(0x2A);
        pdpt.write_raw(PDPTE_1GB_IDX, pdpte_1gb.raw());

        // Non-leaf PDPTE -> PD.
        let mut pdpte = Pdpte64::new();
        pdpte.set_present(true);
        pdpte.set_page_frame_number(PD_PHYS >> PAGE_SHIFT);
        pdpt.write_raw(PDPTE_NONLEAF_IDX, pdpte.raw());

        // 2 MiB leaf at `PDE_2MB_IDX` (unmapped leaf frame 0x123 to prove no PT walk).
        let mut pde_2mb = Pde2Mb64::new();
        pde_2mb.set_present(true);
        pde_2mb.set_large_page(true);
        pde_2mb.set_page_frame_number(0x123);
        pd.write_raw(PDE_2MB_IDX, pde_2mb.raw());

        // Non-leaf PDE -> PT.
        let mut pde = Pde64::new();
        pde.set_present(true);
        pde.set_page_frame_number(PT_PHYS >> PAGE_SHIFT);
        pd.write_raw(PDE_NONLEAF_IDX, pde.raw());

        // 4 KiB leaf at `PTE_4KB_IDX`.
        let mut pte = Pte64::new();
        pte.set_present(true);
        pte.set_page_frame_number(0x98765);
        pt.write_raw(PTE_4KB_IDX, pte.raw());

        let visited = RefCell::new(Vec::<PhysAddr>::new());
        let map_tracked = |phys: PhysAddr| {
            visited.borrow_mut().push(phys);
            match phys {
                PML4_PHYS => pml4.as_const_bytes(),
                PDPT_PHYS => pdpt.as_const_bytes(),
                PD_PHYS => pd.as_const_bytes(),
                PT_PHYS => pt.as_const_bytes(),
                other => panic!("walker unexpectedly descended into {other:#x}"),
            }
        };

        // 1 GiB leaf: returns true and stops after PML4 + PDPT.
        let va_1gb = make_va(PML4_IDX as u64, PDPTE_1GB_IDX as u64, 511, 511, 0xFED);
        // SAFETY: Synthetic paging tables are live 4-KiB `AlignedPage`s.
        assert!(unsafe { is_va_exec_with(cr3, va_1gb, map_tracked) });
        assert_eq!(*visited.borrow(), [PML4_PHYS, PDPT_PHYS]);

        // 2 MiB leaf: returns true and stops after PML4 + PDPT + PD.
        visited.borrow_mut().clear();
        let va_2mb = make_va(
            PML4_IDX as u64,
            PDPTE_NONLEAF_IDX as u64,
            PDE_2MB_IDX as u64,
            511,
            0xABC,
        );
        // SAFETY: Synthetic paging tables are live 4-KiB `AlignedPage`s.
        assert!(unsafe { is_va_exec_with(cr3, va_2mb, map_tracked) });
        assert_eq!(*visited.borrow(), [PML4_PHYS, PDPT_PHYS, PD_PHYS]);

        // 4 KiB leaf: returns true after traversing all 4 levels.
        visited.borrow_mut().clear();
        let va_4kb = make_va(
            PML4_IDX as u64,
            PDPTE_NONLEAF_IDX as u64,
            PDE_NONLEAF_IDX as u64,
            PTE_4KB_IDX as u64,
            0x321,
        );
        // SAFETY: Synthetic paging tables are live 4-KiB `AlignedPage`s.
        assert!(unsafe { is_va_exec_with(cr3, va_4kb, map_tracked) });
        assert_eq!(*visited.borrow(), [PML4_PHYS, PDPT_PHYS, PD_PHYS, PT_PHYS]);
    }

    #[test]
    fn is_va_exec_with_discriminates_present_and_nx_at_every_level() {
        const PML4_PHYS: PhysAddr = 0x0000_0000_0200_0000;
        const PDPT_PHYS: PhysAddr = 0x0000_0000_0200_1000;
        const PD_PHYS: PhysAddr = 0x0000_0000_0200_2000;
        const PT_PHYS: PhysAddr = 0x0000_0000_0200_3000;

        const I_PML4: usize = 3;
        const I_PDPT: usize = 9;
        const I_PD: usize = 27;
        const I_PT: usize = 81;
        let va = make_va(I_PML4 as u64, I_PDPT as u64, I_PD as u64, I_PT as u64, 0x456);

        let pml4 = AlignedPage::zeroed();
        let pdpt = AlignedPage::zeroed();
        let pd = AlignedPage::zeroed();
        let pt = AlignedPage::zeroed();

        let mut cr3 = Cr3::new();
        cr3.set_address_of_page_directory(PML4_PHYS >> PAGE_SHIFT);

        let mut ok_pml4e = Pml4e64::new();
        ok_pml4e.set_present(true);
        ok_pml4e.set_page_frame_number(PDPT_PHYS >> PAGE_SHIFT);

        let mut ok_pdpte = Pdpte64::new();
        ok_pdpte.set_present(true);
        ok_pdpte.set_page_frame_number(PD_PHYS >> PAGE_SHIFT);

        let mut ok_pde = Pde64::new();
        ok_pde.set_present(true);
        ok_pde.set_page_frame_number(PT_PHYS >> PAGE_SHIFT);

        let mut ok_pte = Pte64::new();
        ok_pte.set_present(true);
        ok_pte.set_page_frame_number(0x42);

        let restore_all_valid = || {
            pml4.write_raw(I_PML4, ok_pml4e.raw());
            pdpt.write_raw(I_PDPT, ok_pdpte.raw());
            pd.write_raw(I_PD, ok_pde.raw());
            pt.write_raw(I_PT, ok_pte.raw());
        };

        let map_ro = |phys: PhysAddr| match phys {
            PML4_PHYS => pml4.as_const_bytes(),
            PDPT_PHYS => pdpt.as_const_bytes(),
            PD_PHYS => pd.as_const_bytes(),
            PT_PHYS => pt.as_const_bytes(),
            other => panic!("unexpected table phys {other:#x}"),
        };

        // Positive control: complete 4-level chain is executable.
        restore_all_valid();
        // SAFETY: Synthetic 4-level tables are live 4-KiB `AlignedPage`s.
        assert!(unsafe { is_va_exec_with(cr3, va, map_ro) });

        // 1. PML4E non-present (with viable PDPT->PD->PT underneath).
        restore_all_valid();
        let mut pml4e_np = ok_pml4e;
        pml4e_np.set_present(false);
        pml4.write_raw(I_PML4, pml4e_np.raw());
        // SAFETY: Synthetic 4-level tables are live.
        assert!(!unsafe { is_va_exec_with(cr3, va, map_ro) });

        // 2. PML4E NX (present=true, execute_disable=true, viable downstream).
        restore_all_valid();
        let mut pml4e_nx = ok_pml4e;
        pml4e_nx.set_execute_disable(true);
        pml4.write_raw(I_PML4, pml4e_nx.raw());
        // SAFETY: Synthetic 4-level tables are live.
        assert!(!unsafe { is_va_exec_with(cr3, va, map_ro) });

        // 3. PDPTE non-large non-present (viable PD->PT underneath).
        restore_all_valid();
        let mut pdpte_np = ok_pdpte;
        pdpte_np.set_present(false);
        pdpt.write_raw(I_PDPT, pdpte_np.raw());
        // SAFETY: Synthetic 4-level tables are live.
        assert!(!unsafe { is_va_exec_with(cr3, va, map_ro) });

        // 4. PDPTE non-large NX (present=true, execute_disable=true, viable PD->PT).
        restore_all_valid();
        let mut pdpte_nx = ok_pdpte;
        pdpte_nx.set_execute_disable(true);
        pdpt.write_raw(I_PDPT, pdpte_nx.raw());
        // SAFETY: Synthetic 4-level tables are live.
        assert!(!unsafe { is_va_exec_with(cr3, va, map_ro) });

        // 5. PDPTE 1-GiB leaf positive control, then non-present and NX.
        restore_all_valid();
        let mut pdpte_1gb = Pdpte1Gb64::new();
        pdpte_1gb.set_present(true);
        pdpte_1gb.set_large_page(true);
        pdpte_1gb.set_page_frame_number(5);
        pdpt.write_raw(I_PDPT, pdpte_1gb.raw());
        // SAFETY: Synthetic tables are live.
        assert!(unsafe { is_va_exec_with(cr3, va, map_ro) });

        let mut pdpte_1gb_np = pdpte_1gb;
        pdpte_1gb_np.set_present(false);
        pdpt.write_raw(I_PDPT, pdpte_1gb_np.raw());
        // SAFETY: Synthetic tables are live.
        assert!(!unsafe { is_va_exec_with(cr3, va, map_ro) });

        let mut pdpte_1gb_nx = pdpte_1gb;
        pdpte_1gb_nx.set_execute_disable(true);
        pdpt.write_raw(I_PDPT, pdpte_1gb_nx.raw());
        // SAFETY: Synthetic tables are live.
        assert!(!unsafe { is_va_exec_with(cr3, va, map_ro) });

        // 6. PDE non-large non-present (viable PT underneath).
        restore_all_valid();
        let mut pde_np = ok_pde;
        pde_np.set_present(false);
        pd.write_raw(I_PD, pde_np.raw());
        // SAFETY: Synthetic 4-level tables are live.
        assert!(!unsafe { is_va_exec_with(cr3, va, map_ro) });

        // 7. PDE non-large NX (present=true, execute_disable=true, viable PT).
        restore_all_valid();
        let mut pde_nx = ok_pde;
        pde_nx.set_execute_disable(true);
        pd.write_raw(I_PD, pde_nx.raw());
        // SAFETY: Synthetic 4-level tables are live.
        assert!(!unsafe { is_va_exec_with(cr3, va, map_ro) });

        // 8. PDE 2-MiB leaf positive control, then non-present and NX.
        restore_all_valid();
        let mut pde_2mb = Pde2Mb64::new();
        pde_2mb.set_present(true);
        pde_2mb.set_large_page(true);
        pde_2mb.set_page_frame_number(7);
        pd.write_raw(I_PD, pde_2mb.raw());
        // SAFETY: Synthetic tables are live.
        assert!(unsafe { is_va_exec_with(cr3, va, map_ro) });

        let mut pde_2mb_np = pde_2mb;
        pde_2mb_np.set_present(false);
        pd.write_raw(I_PD, pde_2mb_np.raw());
        // SAFETY: Synthetic tables are live.
        assert!(!unsafe { is_va_exec_with(cr3, va, map_ro) });

        let mut pde_2mb_nx = pde_2mb;
        pde_2mb_nx.set_execute_disable(true);
        pd.write_raw(I_PD, pde_2mb_nx.raw());
        // SAFETY: Synthetic tables are live.
        assert!(!unsafe { is_va_exec_with(cr3, va, map_ro) });

        // 9. PTE non-present and NX.
        restore_all_valid();
        let mut pte_np = ok_pte;
        pte_np.set_present(false);
        pt.write_raw(I_PT, pte_np.raw());
        // SAFETY: Synthetic 4-level tables are live.
        assert!(!unsafe { is_va_exec_with(cr3, va, map_ro) });

        restore_all_valid();
        let mut pte_nx = ok_pte;
        pte_nx.set_execute_disable(true);
        pt.write_raw(I_PT, pte_nx.raw());
        // SAFETY: Synthetic 4-level tables are live.
        assert!(!unsafe { is_va_exec_with(cr3, va, map_ro) });
    }

    #[test]
    fn map_phys_address_observation_and_native_entry_retention() {
        let p: *mut u64 = map_phys::<u64>(0x0000_0001_2345_6000);
        assert_eq!(p.addr(), 0x0000_0001_2345_6000);

        let p_zero: *mut u8 = map_phys::<u8>(0);
        assert!(p_zero.is_null());

        // Bounded native-only non-invoked function-pointer retention block:
        // retains the public hardware-facing entrypoints (`init`,
        // `identity_pml4e`, `insert_pml4e`, `insert_identity_pml4e`,
        // `load_identity_cr3`, `is_va_exec`) for native codegen without
        // invoking CPL 0 instructions or dereferencing raw physical addresses,
        // casting signature-pinned function values to `*const ()` before
        // `black_box` to avoid `useless_ptr_null_checks`. All semantic tests
        // above stay active under Miri.
        #[cfg(not(miri))]
        {
            let public_init: unsafe fn() = init;
            let public_identity_pml4e: unsafe fn() -> Pml4e64 = identity_pml4e;
            let public_insert_pml4e: unsafe fn(Cr3, Pml4e64, usize) -> Pml4e64 = insert_pml4e;
            let public_insert_identity_pml4e: unsafe fn(Cr3, usize) -> Pml4e64 =
                insert_identity_pml4e;
            let public_load_identity_cr3: unsafe fn() -> Cr3 = load_identity_cr3;
            let public_is_va_exec: unsafe fn(Cr3, usize) -> bool = is_va_exec;

            let retained_init: *const () = core::hint::black_box(public_init as *const ());
            let retained_id_pml4e: *const () =
                core::hint::black_box(public_identity_pml4e as *const ());
            let retained_insert: *const () =
                core::hint::black_box(public_insert_pml4e as *const ());
            let retained_insert_id: *const () =
                core::hint::black_box(public_insert_identity_pml4e as *const ());
            let retained_load_cr3: *const () =
                core::hint::black_box(public_load_identity_cr3 as *const ());
            let retained_is_va_exec: *const () =
                core::hint::black_box(public_is_va_exec as *const ());

            assert!(!retained_init.is_null());
            assert!(!retained_id_pml4e.is_null());
            assert!(!retained_insert.is_null());
            assert!(!retained_insert_id.is_null());
            assert!(!retained_load_cr3.is_null());
            assert!(!retained_is_va_exec.is_null());
        }
    }
}
