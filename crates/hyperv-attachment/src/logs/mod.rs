//! Fixed-capacity execution log ring (`logs.hpp` / `logs.cpp`).
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/logs/logs.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/logs/logs.cpp`
//!
//! # Concurrency, Lock Order, and NMI Contract
//!
//! - Global log state is owned by `STATE: SpinLock<LogRing>` (**Lock Level 3** in
//!   `docs/PORTING.md` §4, disjoint from SLAT locks and strictly above allocator locks 4–5).
//! - [`init`], [`add`], and [`flush`] all acquire `STATE` and MUST NEVER be called from NMI
//!   context (`intr::nmi::process` -> `slat::hook::cache::handle`).
//! - [`init`] pre-reserves [`RING_CAPACITY`] (`800`) [`LogEntry`] slots once from the slab/page
//!   allocator (`36` contiguous 4 KiB pages). Neither [`add`] nor [`flush`] ever allocates or
//!   frees memory after initialization.
//! - [`add`] captures `guest_cr3`, `rip`, and the guest stack window (`40` bytes at `regs.rsp`)
//!   strictly **before** acquiring `STATE`. Partial or total guest stack read failures are
//!   ignored, preserving the copied prefix and zero-initialized suffix (`LogEntry` zeroing).
//! - [`flush`] holds `STATE` across the guest copy, performs zero hardware/memory accesses when
//!   `min(count, len) == 0`, validates the entire `[guest_va, guest_va + n * size_of::<LogEntry>())`
//!   range through [`crate::mem::guest::write_virt_guarded`] (`is_valid_va_range`, `< 512 GiB`
//!   bounded walks, and `PhysMemGuard` rejecting `heap_range`, `boot_img`, and MMIO/outside RAM)
//!   strictly before writing any guest bytes (failing closed with `0`, zero partial write/leak,
//!   and retaining the entire ring on any invalid or unmapped page), and clears the **entire** ring
//!   on copy success even when `count < len`.

use crate::arch::defs::PAGE_SIZE;
use crate::mem::alloc::slab::MAX_RAW_PAGES;
use crate::mem::guest::{MAX_GUARDED_WRITE_CHUNKS, PhysMemGuard};
use crate::sync::{SlabVec, SpinLock};
use core::mem::{align_of, offset_of, size_of, size_of_val};
use ia32::cr::Cr3;
use shared::guest_regs::GuestRegs;
use shared::log::{LogEntry, RING_CAPACITY};

const RING_BYTES: usize = RING_CAPACITY * size_of::<LogEntry>();
const RING_PAGES: usize = RING_BYTES.div_ceil(PAGE_SIZE);
const MAX_FLUSH_PAGES: usize = (RING_BYTES + PAGE_SIZE - 1).div_ceil(PAGE_SIZE);

const _: () = {
    assert!(cfg!(target_endian = "little"));
    assert!(size_of::<usize>() == 8);
    assert!(RING_CAPACITY == 800);
    assert!(size_of::<GuestRegs>() == 128);
    assert!(size_of::<GuestRegs>() == 16 * size_of::<u64>());
    assert!(size_of::<LogEntry>() == 184);
    assert!(align_of::<LogEntry>() == 8);
    assert!(offset_of!(LogEntry, regs) == 0);
    assert!(offset_of!(LogEntry, rip) == 128);
    assert!(offset_of!(LogEntry, cr3) == 136);
    assert!(offset_of!(LogEntry, stack_data) == 144);
    assert!(size_of::<[u64; 5]>() == 40);
    // Zero padding bytes guarantee that copying `n * size_of::<LogEntry>()` raw bytes from
    // initialized `LogEntry` elements in `flush` never reads uninitialized padding.
    assert!(
        size_of::<LogEntry>()
            == size_of::<GuestRegs>() + size_of::<u64>() + size_of::<u64>() + size_of::<[u64; 5]>()
    );
    assert!(RING_BYTES == 147_200);
    assert!(RING_PAGES == 36);
    assert!(RING_PAGES <= MAX_RAW_PAGES);
    assert!(MAX_FLUSH_PAGES == 37);
    assert!(MAX_FLUSH_PAGES <= MAX_GUARDED_WRITE_CHUNKS);
};

struct LogRing {
    entries: SlabVec<LogEntry>,
}

impl LogRing {
    const fn new() -> Self {
        Self {
            entries: SlabVec::new(),
        }
    }

    fn init(&mut self) -> bool {
        if self.entries.capacity() < RING_CAPACITY {
            if let Some(entries) = SlabVec::with_capacity(RING_CAPACITY) {
                self.entries = entries;
            }
        }
        self.entries.capacity() == RING_CAPACITY
    }

    fn push(&mut self, entry: LogEntry) {
        if self.entries.len() >= RING_CAPACITY {
            return;
        }
        let _ = self.entries.try_push(entry);
    }
}

static STATE: SpinLock<LogRing> = SpinLock::new(LogRing::new());

/// Pre-reserve fixed storage for [`RING_CAPACITY`] (`800`) [`LogEntry`] records.
///
/// Mirrors `logs::init` in `logs.cpp:13-18`. Idempotent once reserved: repeated calls after
/// success perform no allocation, preserve existing entries, and return `true`. On allocation
/// failure, returns `false` leaving the ring unallocated so a later call can retry once pages
/// are available.
///
/// Acquires `STATE` (Lock Level 3) and the slab/page allocator locks (Levels 4–5).
/// **Not NMI-safe.**
#[inline(never)]
pub fn init() -> bool {
    let mut ring = STATE.lock();
    ring.init()
}

#[inline]
fn add_with<F>(regs: &GuestRegs, guest_cr3: Cr3, rip: u64, read_stack: F)
where
    F: FnOnce(Cr3, usize, *mut u8, usize) -> bool,
{
    let mut entry = LogEntry {
        regs: *regs,
        rip,
        cr3: guest_cr3.0,
        stack_data: [0; 5],
    };

    // Perform the guest stack read strictly before acquiring `STATE`, ignoring partial or total
    // translation failures so any copied prefix and the zero-initialized suffix are preserved.
    let _ = read_stack(
        guest_cr3,
        regs.rsp as usize,
        entry.stack_data.as_mut_ptr().cast::<u8>(),
        size_of_val(&entry.stack_data),
    );

    let mut ring = STATE.lock();
    ring.push(entry);
}

/// Capture the current guest execution state (`regs`, `rip`, `cr3`, and up to 40 bytes of guest
/// stack at `regs.rsp`) and append it to the log ring if fewer than [`RING_CAPACITY`] entries
/// are queued.
///
/// Mirrors `logs::add` in `logs.cpp:20-38`. Never allocates memory: entries arriving when the
/// ring is full (or before [`init`] has succeeded) are dropped without modifying queued entries.
///
/// # Safety
/// - **Not NMI-safe:** acquires `STATE` (`SpinLock`, Lock Level 3) after reading the guest stack.
/// - Caller must execute in Ring -1 VMX root / SVM host VMEXIT context after
///   [`crate::arch::init`] so [`crate::arch::guest_cr3`], [`crate::arch::rip`], and
///   [`crate::arch::slat_cr3`] (used by [`crate::mem::guest::read_virt`]) are valid.
/// - The active SLAT, guest page tables for `arch::guest_cr3()`, and every mapped guest stack
///   chunk within `regs.rsp..regs.rsp + 40` must satisfy [`crate::mem::guest::read_virt`]
///   (live readable aligned tables, initialized readable mapped bytes, valid provenance, stable
///   mappings, no data races, and non-wrapping cursor except after the final byte). Unmapped
///   stack pages fail cleanly inside `read_virt` and leave remaining `stack_data` bytes zeroed.
/// - Mapped guest memory must not violate provenance or ownership/metadata integrity of the
///   active host stack (including `entry.stack_data`), `logs::STATE` and its backing buffer,
///   live owned or borrowed host memory, hypervisor executable code, or page/slab allocator
///   metadata.
#[inline(never)]
pub unsafe fn add(regs: &GuestRegs) {
    // SAFETY: Caller guarantees Ring -1 VMEXIT context after `arch::init`.
    let guest_cr3 = unsafe { crate::arch::guest_cr3() };
    // SAFETY: Caller guarantees Ring -1 VMEXIT context after `arch::init`.
    let rip = unsafe { crate::arch::rip() };

    add_with(regs, guest_cr3, rip, |cr3, va, dst, len| {
        // SAFETY: Caller guarantees active SLAT, guest tables for `cr3`, and mapped stack
        // chunks satisfy `mem::guest::read_virt`; `dst` points to the exclusively owned,
        // zero-initialized 40-byte stack-local `entry.stack_data`.
        unsafe { crate::mem::guest::read_virt(cr3, va, dst, len) }
    });
}

#[inline]
fn flush_with<F>(guest_cr3: Cr3, guest_va: usize, count: u16, write_guest: F) -> usize
where
    F: FnOnce(Cr3, usize, *const u8, usize) -> bool,
{
    let mut ring = STATE.lock();

    let n = usize::from(count).min(ring.entries.len());
    if n == 0 {
        return 0;
    }

    let byte_len = n * size_of::<LogEntry>();
    if !write_guest(
        guest_cr3,
        guest_va,
        ring.entries.as_ptr().cast::<u8>(),
        byte_len,
    ) {
        return 0;
    }

    ring.entries.clear();
    n
}

/// Copy up to `count` queued [`LogEntry`] records to guest virtual address `guest_va` under
/// `guest_cr3` using an explicit `slat_cr3` and [`PhysMemGuard`], clearing the entire ring on
/// success and returning the number of copied entries.
///
/// Validates the entire `[guest_va, guest_va + n * size_of::<LogEntry>())` destination range via
/// [`crate::mem::guest::copy_to_guest_va_guarded`] strictly before writing any bytes, failing
/// closed (`0`, zero guest bytes written, ring retained intact) on any invalid, unmapped,
/// `>= 512 GiB`, protected (`heap_range`, `boot_img`), or non-RAM/MMIO page.
///
/// # Safety
/// - **Not NMI-safe:** acquires `STATE` (`SpinLock`, Lock Level 3) unconditionally.
/// - When `min(count, len) == 0`, no page tables or guest memory are accessed.
/// - When `min(count, len) > 0`, `guest_cr3`, `slat_cr3`, and every allowed `< 512 GiB` mapped
///   guest destination chunk must satisfy [`crate::mem::guest::copy_to_guest_va_guarded`].
#[inline]
pub unsafe fn flush_with_slat_and_guard(
    guest_cr3: Cr3,
    slat_cr3: Cr3,
    guest_va: usize,
    count: u16,
    guard: PhysMemGuard<'_>,
) -> usize {
    flush_with(guest_cr3, guest_va, count, |cr3, va, src, len| {
        // SAFETY: Caller guarantees `cr3`, `slat_cr3`, and allowed mapped guest destination
        // chunks satisfy `mem::guest::copy_to_guest_va_guarded`. `src` points to `n` initialized,
        // padding-free `LogEntry` elements exclusively held under `STATE`.
        unsafe {
            crate::mem::guest::copy_to_guest_va_guarded(cr3, slat_cr3, va as u64, src, len, guard)
        }
    })
}

/// Copy up to `count` queued [`LogEntry`] records to guest virtual address `guest_va` under
/// `guest_cr3`, clearing the entire ring on success and returning the number of copied entries.
///
/// Mirrors `logs::flush` in `logs.cpp:40-54`, hardened with `MemRead`/`MemWrite`-equivalent
/// validation ([`crate::mem::guest::write_virt_guarded`]):
/// - Acquires and holds `STATE` across the entire operation.
/// - If `min(count, len) == 0`, returns `0` immediately without accessing SLAT, guest tables,
///   or guest memory, and without clearing the ring.
/// - Validates the full `[guest_va, guest_va + n * size_of::<LogEntry>())` range upfront
///   (`is_valid_va_range`, `< 512 GiB` bounded page-table and SLAT walks, and
///   [`crate::mem::guest::active_phys_mem_guard`] rejecting `heap_range`, `boot_img`, and
///   MMIO/outside-RAM ranges) **before writing any guest bytes**.
/// - If validation or translation fails on any page, returns `0` with **zero bytes written**
///   (no partial leak) and retains all queued entries intact.
/// - If [`crate::mem::guest::write_virt_guarded`] succeeds, clears the **entire** ring (even
///   when `count < len`) while keeping the pre-reserved backing allocation, and returns `n`.
///
/// # Safety
/// - **Not NMI-safe:** acquires `STATE` (`SpinLock`, Lock Level 3) unconditionally.
/// - When `count == 0` or the ring is empty (`min(count, len) == 0`), or when `guest_va` fails
///   upfront validation (`0`, non-canonical, wrapping, hole-crossing, or empty configured RAM map),
///   no hardware registers, page tables, or guest memory are accessed.
/// - Otherwise:
///   - Caller must execute in Ring -1 VMX root / SVM host VMEXIT context after
///     [`crate::arch::init`] so [`crate::arch::slat_cr3`] (used by
///     [`crate::mem::guest::write_virt_guarded`]) is valid.
///   - `guest_cr3`, the active SLAT, and every allowed `< 512 GiB` mapped guest destination chunk
///     must satisfy [`crate::mem::guest::write_virt_guarded`].
#[inline(never)]
pub unsafe fn flush(guest_cr3: Cr3, guest_va: usize, count: u16) -> usize {
    flush_with(guest_cr3, guest_va, count, |cr3, va, src, len| {
        // SAFETY: Caller guarantees Ring -1 VMEXIT context after `arch::init` and that
        // `cr3`, the active SLAT, and allowed mapped guest destination chunks uphold
        // `mem::guest::write_virt_guarded`. `src` points to `n` initialized, padding-free
        // `LogEntry` elements exclusively held under `STATE`.
        unsafe { crate::mem::guest::write_virt_guarded(cr3, va as u64, src, len) }
    })
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::mem::alloc::page::test_support::with_reserved;

    /// Reset global `logs` state and release its `SlabVec` backing to the active slab allocator.
    ///
    /// Replaces and drops the ring storage strictly while holding `STATE` (Lock Level 3 ->
    /// allocator locks 4–5) so teardown completes before releasing the lock.
    ///
    /// # Safety
    /// - Caller must guarantee complete quiescence: no other thread may concurrently access,
    ///   initialize, add to, flush, or reset global `logs` state.
    /// - If `STATE` holds a backing allocation, the page/slab allocator arena backing it must
    ///   still be active so dropping the previous `SlabVec<LogEntry>` can legally call
    ///   `slab::free`.
    pub unsafe fn reset_for_test() {
        let mut ring = STATE.lock();
        let old = core::mem::replace(&mut ring.entries, SlabVec::new());
        drop(old);
    }

    struct ResetGuard;
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            // SAFETY: `with_logs_heap_reserved` enforces clean entry and caller
            // quiescence/no-escape/thread-join contracts, and this guard drops strictly before
            // `with_reserved`'s arena teardown (including on unwind).
            unsafe {
                reset_for_test();
            }
        }
    }

    /// Run `f` with a fresh serialized heap (`reserved` unavailable pages) and clean `logs`
    /// global state, resetting the log ring strictly before arena teardown (including on unwind).
    ///
    /// # Safety
    /// - All safety requirements of [`crate::mem::alloc::page::test_support::with_reserved`].
    /// - Global `logs` state must already be unlocked and empty (`len == 0 && capacity == 0`) on
    ///   entry.
    /// - No code outside `with_logs_heap` / `with_logs_heap_reserved` may concurrently access or
    ///   initialize global `logs` state during this test.
    /// - All worker threads spawned by `f` that access `logs` or the allocators must be joined
    ///   before `f` exits, even on unwind (for example, via `std::thread::scope`).
    pub unsafe fn with_logs_heap_reserved(reserved: usize, f: impl FnOnce()) {
        // SAFETY: Caller upholds allocator and `logs` clean-entry/quiescence/no-escape/thread-join
        // contracts; clean-entry assertions run under `with_reserved`'s serialized arena strictly
        // before arming `ResetGuard`, and `ResetGuard` drops strictly before arena teardown.
        unsafe {
            with_reserved(reserved, || {
                {
                    let ring = STATE
                        .try_lock()
                        .expect("logs STATE must be unlocked on fixture entry");
                    assert_eq!(
                        (ring.entries.len(), ring.entries.capacity()),
                        (0, 0),
                        "logs ring must be empty and unallocated on fixture entry"
                    );
                }
                let _reset = ResetGuard;
                f();
            });
        }
    }

    /// Run `f` with a fresh serialized 32 MiB heap (0 reserved pages) and clean `logs` state.
    ///
    /// # Safety
    /// Same clean-entry, quiescence, non-escape, and thread-join requirements as
    /// [`with_logs_heap_reserved`].
    pub unsafe fn with_logs_heap(f: impl FnOnce()) {
        // SAFETY: Caller upholds all `with_logs_heap_reserved` requirements.
        unsafe {
            with_logs_heap_reserved(0, f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::defs::VirtAddr;
    use crate::mem::alloc::page;
    use crate::mem::guest::{
        IDENTITY_MAP_LIMIT, PhysGuardRange, copy_to_guest_va_guarded, read_virt_with_slat,
    };
    use crate::mem::map::test_override::with_identity_map;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use shared::heap::HVA_HEAP_PAGE_COUNT;
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::vec;
    use std::vec::Vec;
    use test_support::{with_logs_heap, with_logs_heap_reserved};

    const MASK_4K_FRAME: u64 = 0x0000_ffff_ffff_f000;

    const fn make_va(pml4e: usize, pdpte: usize, pde: usize, pte: usize, off: usize) -> usize {
        let raw = ((pml4e & 0x1ff) << 39)
            | ((pdpte & 0x1ff) << 30)
            | ((pde & 0x1ff) << 21)
            | ((pte & 0x1ff) << 12)
            | (off & 0xfff);
        if pml4e & 0x100 != 0 {
            raw | 0xffff_0000_0000_0000
        } else {
            raw
        }
    }

    fn make_regs(id: u64, rsp: u64) -> GuestRegs {
        GuestRegs {
            rax: 0x1000_0000_0000_0000 | id,
            rcx: 0x2000_0000_0000_0000 | id.wrapping_mul(3),
            rdx: 0x3000_0000_0000_0000 | id.wrapping_mul(5),
            rbx: 0x4000_0000_0000_0000 | id.wrapping_mul(7),
            rsp,
            rbp: 0x5000_0000_0000_0000 | id.wrapping_mul(11),
            rsi: 0x6000_0000_0000_0000 | id.wrapping_mul(13),
            rdi: 0x7000_0000_0000_0000 | id.wrapping_mul(17),
            r8: 0x8000_0000_0000_0000 | id.wrapping_mul(19),
            r9: 0x9000_0000_0000_0000 | id.wrapping_mul(23),
            r10: 0xa000_0000_0000_0000 | id.wrapping_mul(29),
            r11: 0xb000_0000_0000_0000 | id.wrapping_mul(31),
            r12: 0xc000_0000_0000_0000 | id.wrapping_mul(37),
            r13: 0xd000_0000_0000_0000 | id.wrapping_mul(41),
            r14: 0xe000_0000_0000_0000 | id.wrapping_mul(43),
            r15: 0xf000_0000_0000_0000 | id.wrapping_mul(47),
        }
    }

    fn entry_to_bytes(entry: &LogEntry) -> [u8; size_of::<LogEntry>()] {
        let mut out = [0u8; size_of::<LogEntry>()];
        // SAFETY: `LogEntry` is `#[repr(C)]`, 184 bytes, and has zero padding bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(
                core::ptr::addr_of!(*entry).cast::<u8>(),
                out.as_mut_ptr(),
                size_of::<LogEntry>(),
            );
        }
        out
    }

    fn entry_from_bytes(bytes: &[u8]) -> LogEntry {
        assert_eq!(bytes.len(), size_of::<LogEntry>());
        let mut entry = LogEntry::default();
        // SAFETY: `bytes` has exact length `size_of::<LogEntry>()` and is disjoint from `entry`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                core::ptr::addr_of_mut!(entry).cast::<u8>(),
                size_of::<LogEntry>(),
            );
        }
        entry
    }

    struct HeldPages(Vec<core::ptr::NonNull<u8>>);

    impl HeldPages {
        fn take(count: usize) -> Self {
            let mut pages = Vec::with_capacity(count);
            for _ in 0..count {
                pages.push(page::alloc(1).expect("expected available page"));
            }
            Self(pages)
        }
    }

    impl Drop for HeldPages {
        fn drop(&mut self) {
            for p in self.0.drain(..) {
                // SAFETY: Every pointer in `self.0` is an exclusively owned 1-page allocation
                // obtained from `page::alloc(1)` in the active arena, freed before teardown.
                unsafe {
                    page::free(p.as_ptr(), 1);
                }
            }
        }
    }

    struct AlignedRam {
        ptr: *mut u8,
        layout: Layout,
        num_pages: usize,
    }

    impl AlignedRam {
        fn new(num_pages: usize) -> Self {
            assert!(num_pages >= 2);
            let layout = Layout::from_size_align(num_pages * PAGE_SIZE, PAGE_SIZE)
                .expect("valid RAM layout");
            // SAFETY: Non-zero size and 4 KiB power-of-two alignment.
            let ptr = unsafe { alloc_zeroed(layout) };
            assert!(!ptr.is_null(), "failed to allocate synthetic RAM");
            Self {
                ptr,
                layout,
                num_pages,
            }
        }

        fn base(&self) -> *mut u8 {
            self.ptr
        }

        fn byte_len(&self) -> usize {
            self.num_pages * PAGE_SIZE
        }

        fn entry_ptr(&self, page: usize, index: usize) -> *mut u64 {
            assert!(page < self.num_pages);
            assert!(index < 512);
            // SAFETY: `page * PAGE_SIZE + index * 8 < self.byte_len()` and 8-byte aligned.
            unsafe { self.ptr.add(page * PAGE_SIZE + index * 8).cast::<u64>() }
        }

        fn get_entry(&self, page: usize, index: usize) -> u64 {
            // SAFETY: In-bounds 8-byte-aligned initialized entry inside `self.ptr`.
            unsafe { self.entry_ptr(page, index).read() }
        }

        fn set_entry(&self, page: usize, index: usize, value: u64) {
            // SAFETY: In-bounds 8-byte-aligned entry inside `self.ptr`; no conflicting borrows.
            unsafe { self.entry_ptr(page, index).write(value) };
        }

        fn write_bytes(&self, hpa: usize, data: &[u8]) {
            assert!(hpa + data.len() <= self.byte_len());
            // SAFETY: `data` and `self.ptr` are disjoint live allocations; range is in bounds.
            unsafe {
                core::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr.add(hpa), data.len());
            }
        }

        fn fill_page(&self, page: usize, byte: u8) {
            assert!(page < self.num_pages);
            // SAFETY: Page lies strictly within `self.ptr` with no conflicting borrows.
            unsafe {
                core::ptr::write_bytes(self.ptr.add(page * PAGE_SIZE), byte, PAGE_SIZE);
            }
        }

        fn read_vec(&self, hpa: usize, len: usize) -> Vec<u8> {
            assert!(hpa + len <= self.byte_len());
            let mut out = vec![0u8; len];
            // SAFETY: `out` and `self.ptr` are disjoint live allocations; range is in bounds.
            unsafe {
                core::ptr::copy_nonoverlapping(self.ptr.add(hpa), out.as_mut_ptr(), len);
            }
            out
        }
    }

    impl Drop for AlignedRam {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` was allocated with `self.layout` via `alloc_zeroed`.
            unsafe { dealloc(self.ptr, self.layout) };
        }
    }

    /// Synthetic 4-level guest + non-identity SLAT memory world for exercising
    /// `mem::guest::{read_virt_with_slat, write_virt_with_slat}` through `with_identity_map`.
    struct TestWorld {
        ram: AlignedRam,
        next_hpa_page: usize,
        next_guest_table_gpa: usize,
        next_guest_data_gpa: usize,
        guest_table_map: Vec<(usize, usize)>,
    }

    impl TestWorld {
        fn new(num_pages: usize) -> Self {
            Self {
                ram: AlignedRam::new(num_pages),
                // Reserve page 0 so HPA 0 stays the physical-zero sentinel.
                next_hpa_page: 1,
                // Non-identity GPAs (>= 1 MiB / >= 16 MiB) guarantee GPA != HPA everywhere.
                next_guest_table_gpa: 0x0010_0000,
                next_guest_data_gpa: 0x0100_0000,
                guest_table_map: Vec::new(),
            }
        }

        fn alloc_page(&mut self) -> usize {
            let page = self.next_hpa_page;
            assert!(page < self.ram.num_pages, "synthetic RAM exhausted");
            self.next_hpa_page += 1;
            page
        }

        fn new_slat_root(&mut self) -> usize {
            self.alloc_page()
        }

        fn slat_cr3(pml4_page: usize, low_flags: u64) -> Cr3 {
            Cr3(((pml4_page * PAGE_SIZE) as u64) | (low_flags & 0xfff))
        }

        fn guest_cr3(pml4_gpa: usize, low_flags: u64) -> Cr3 {
            Cr3((pml4_gpa as u64) | (low_flags & 0xfff))
        }

        fn ensure_slat_child(&mut self, table_page: usize, index: usize) -> usize {
            let existing = self.ram.get_entry(table_page, index);
            if existing != 0 {
                let pa = (existing & MASK_4K_FRAME) as usize;
                assert!(pa.is_multiple_of(PAGE_SIZE));
                pa / PAGE_SIZE
            } else {
                let child_page = self.alloc_page();
                self.ram
                    .set_entry(table_page, index, ((child_page * PAGE_SIZE) as u64) | 0x7);
                child_page
            }
        }

        fn map_slat_4k(&mut self, slat_pml4_page: usize, gpa: usize, hpa: u64, leaf_flags: u64) {
            let va = VirtAddr(gpa as u64);
            let pdpt = self.ensure_slat_child(slat_pml4_page, va.pml4e());
            let pd = self.ensure_slat_child(pdpt, va.pdpte());
            let pt = self.ensure_slat_child(pd, va.pde());
            self.ram
                .set_entry(pt, va.pte(), (hpa & MASK_4K_FRAME) | leaf_flags);
        }

        fn alloc_guest_table(&mut self, slat_pml4_page: usize) -> (usize, usize) {
            let table_gpa = self.next_guest_table_gpa;
            self.next_guest_table_gpa += PAGE_SIZE;
            let table_hpa_page = self.alloc_page();
            self.map_slat_4k(
                slat_pml4_page,
                table_gpa,
                (table_hpa_page * PAGE_SIZE) as u64,
                0x7,
            );
            self.guest_table_map.push((table_gpa, table_hpa_page));
            (table_gpa, table_hpa_page)
        }

        fn guest_table_hpa_page(&self, table_gpa: usize) -> usize {
            self.guest_table_map
                .iter()
                .find_map(|&(gpa, hpa_page)| (gpa == table_gpa).then_some(hpa_page))
                .expect("guest table GPA must be registered")
        }

        fn new_guest_root(&mut self, slat_pml4_page: usize) -> (usize, usize) {
            self.alloc_guest_table(slat_pml4_page)
        }

        fn ensure_guest_child(
            &mut self,
            slat_pml4_page: usize,
            table_hpa_page: usize,
            index: usize,
        ) -> usize {
            let existing = self.ram.get_entry(table_hpa_page, index);
            if existing != 0 {
                let child_gpa = (existing & MASK_4K_FRAME) as usize;
                self.guest_table_hpa_page(child_gpa)
            } else {
                let (child_gpa, child_hpa_page) = self.alloc_guest_table(slat_pml4_page);
                self.ram
                    .set_entry(table_hpa_page, index, (child_gpa as u64) | 0x3);
                child_hpa_page
            }
        }

        fn map_guest_4k_page(
            &mut self,
            slat_pml4_page: usize,
            guest_pml4_gpa: usize,
            va_raw: usize,
        ) -> usize {
            assert!(va_raw.is_multiple_of(PAGE_SIZE));
            let leaf_gpa = self.next_guest_data_gpa;
            self.next_guest_data_gpa += PAGE_SIZE;
            let leaf_hpa_page = self.alloc_page();
            self.map_slat_4k(
                slat_pml4_page,
                leaf_gpa,
                (leaf_hpa_page * PAGE_SIZE) as u64,
                0x7,
            );

            let va = VirtAddr(va_raw as u64);
            let pml4_hpa = self.guest_table_hpa_page(guest_pml4_gpa);
            let pdpt_hpa = self.ensure_guest_child(slat_pml4_page, pml4_hpa, va.pml4e());
            let pd_hpa = self.ensure_guest_child(slat_pml4_page, pdpt_hpa, va.pdpte());
            let pt_hpa = self.ensure_guest_child(slat_pml4_page, pd_hpa, va.pde());
            self.ram
                .set_entry(pt_hpa, va.pte(), (leaf_gpa as u64) | 0x3);
            leaf_hpa_page
        }

        fn map_guest_region(
            &mut self,
            slat_pml4_page: usize,
            guest_pml4_gpa: usize,
            start_va_page: usize,
            page_count: usize,
            fill: u8,
        ) -> Vec<usize> {
            let mut hpa_pages = Vec::with_capacity(page_count);
            for i in 0..page_count {
                let hpa_page = self.map_guest_4k_page(
                    slat_pml4_page,
                    guest_pml4_gpa,
                    start_va_page + i * PAGE_SIZE,
                );
                self.ram.fill_page(hpa_page, fill);
                hpa_pages.push(hpa_page);
            }
            hpa_pages
        }

        fn read_region(&self, hpa_pages: &[usize], start_offset: usize, len: usize) -> Vec<u8> {
            let mut out = Vec::with_capacity(len);
            let mut remaining = len;
            let mut page_idx = start_offset / PAGE_SIZE;
            let mut off = start_offset % PAGE_SIZE;
            while remaining > 0 {
                let chunk = remaining.min(PAGE_SIZE - off);
                let hpa = hpa_pages[page_idx] * PAGE_SIZE + off;
                out.extend_from_slice(&self.ram.read_vec(hpa, chunk));
                remaining -= chunk;
                page_idx += 1;
                off = 0;
            }
            out
        }

        fn with_mapped<R>(&self, f: impl FnOnce() -> R) -> R {
            // SAFETY: `self.ram.base()` is 4 KiB-aligned, zero-initialized, and remains live
            // with consistent raw provenance for all offsets accessed in `f`.
            unsafe { with_identity_map(self.ram.base(), f) }
        }
    }

    struct AbortOnPanic<'a>(&'a AtomicBool);

    impl Drop for AbortOnPanic<'_> {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.store(true, Ordering::Relaxed);
            }
        }
    }

    fn wait_for_start(arrived: &AtomicUsize, aborted: &AtomicBool, total: usize) -> bool {
        arrived.fetch_add(1, Ordering::Relaxed);
        while arrived.load(Ordering::Relaxed) < total {
            if aborted.load(Ordering::Relaxed) {
                return false;
            }
            std::thread::yield_now();
        }
        !aborted.load(Ordering::Relaxed)
    }

    #[test]
    #[allow(
        clippy::assertions_on_constants,
        reason = "retain runtime witnesses alongside compile-time layout assertions"
    )]
    fn log_entry_abi_and_capacity_constants() {
        assert_eq!(RING_CAPACITY, 800);
        assert_eq!(size_of::<GuestRegs>(), 128);
        assert_eq!(size_of::<LogEntry>(), 184);
        assert_eq!(align_of::<LogEntry>(), 8);
        assert_eq!(offset_of!(LogEntry, regs), 0);
        assert_eq!(offset_of!(LogEntry, rip), 128);
        assert_eq!(offset_of!(LogEntry, cr3), 136);
        assert_eq!(offset_of!(LogEntry, stack_data), 144);
        assert_eq!(RING_BYTES, 147_200);
        assert_eq!(RING_PAGES, 36);
        assert!(RING_PAGES <= MAX_RAW_PAGES);
    }

    #[test]
    fn uninitialized_behavior_init_oom_idempotence_and_reset() {
        // 1. Uninitialized state: add drops without allocating, public flush returns 0 with no
        //    hardware or guest memory access, init succeeds and is idempotent, reset returns pages.
        let basic_run = || {
            assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);

            let regs = make_regs(1, 0x1000);
            let mut reader_called = false;
            add_with(&regs, Cr3(0x2000), 0x3000, |_, _, _, _| {
                reader_called = true;
                false
            });
            assert!(reader_called);
            assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);
            {
                let ring = STATE.lock();
                assert_eq!((ring.entries.len(), ring.entries.capacity()), (0, 0));
            }

            // Real public `flush` on empty/uninitialized ring must short-circuit at `n == 0`
            // without touching `arch::slat_cr3` or guest memory.
            // SAFETY: Ring is empty (`min(count, len) == 0`); not in NMI context.
            assert_eq!(unsafe { flush(Cr3(0xdead_beef), 0xbad0, 16) }, 0);
            // SAFETY: `count == 0` and ring is empty; not in NMI context.
            assert_eq!(unsafe { flush(Cr3(0), 0, 0) }, 0);

            assert!(init());
            assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT - RING_PAGES);
            let ptr_after_init = {
                let ring = STATE.lock();
                assert_eq!(ring.entries.len(), 0);
                assert_eq!(ring.entries.capacity(), RING_CAPACITY);
                ring.entries.as_ptr().addr()
            };

            // Add one entry, then call `init()` again: must not reallocate or clear entries.
            add_with(&regs, Cr3(0x2000), 0x3000, |_, _, _, _| false);
            assert!(init());
            assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT - RING_PAGES);
            {
                let ring = STATE.lock();
                assert_eq!(ring.entries.len(), 1);
                assert_eq!(ring.entries.capacity(), RING_CAPACITY);
                assert_eq!(ring.entries.as_ptr().addr(), ptr_after_init);
            }

            // Explicit test reset frees all 36 pages cleanly while the arena is live.
            // SAFETY: Single-threaded quiescent test with active backing arena.
            unsafe {
                test_support::reset_for_test();
            }
            assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);
            {
                let ring = STATE.lock();
                assert_eq!((ring.entries.len(), ring.entries.capacity()), (0, 0));
            }
        };
        // SAFETY: Serialized single-threaded test; fixture resets `STATE` before arena teardown.
        unsafe {
            with_logs_heap(basic_run);
        }

        // 2. Exact off-by-one OOM boundary: 35 free pages (< 36 required) must fail cleanly, and
        //    subsequent `add`/`flush` calls must perform no allocation and no guest/hardware access.
        let oom_35_run = || {
            assert_eq!(page::free_count(), RING_PAGES - 1);
            assert!(!init());
            assert_eq!(page::free_count(), RING_PAGES - 1);
            {
                let ring = STATE.lock();
                assert_eq!((ring.entries.len(), ring.entries.capacity()), (0, 0));
            }

            let regs = make_regs(2, 0x1000);
            let mut reader_called = false;
            add_with(&regs, Cr3(0x2000), 0x3000, |_, _, _, _| {
                reader_called = true;
                false
            });
            assert!(reader_called);
            assert_eq!(page::free_count(), RING_PAGES - 1);
            {
                let ring = STATE.lock();
                assert_eq!((ring.entries.len(), ring.entries.capacity()), (0, 0));
            }

            // SAFETY: Ring is empty after OOM (`min(count, len) == 0`); not in NMI context.
            assert_eq!(unsafe { flush(Cr3(0xdead_beef), 0xbad0, 16) }, 0);
            let mut write_called = false;
            assert_eq!(
                flush_with(Cr3(0xdead_beef), 0xbad0, 16, |_, _, _, _| {
                    write_called = true;
                    true
                }),
                0
            );
            assert!(!write_called);
            assert_eq!(page::free_count(), RING_PAGES - 1);
        };
        // SAFETY: Serialized single-threaded test with exact 35-page usable heap.
        unsafe {
            with_logs_heap_reserved(HVA_HEAP_PAGE_COUNT - (RING_PAGES - 1), oom_35_run);
        }

        // 3. Exact tight-fit boundary: 36 free pages must succeed with 0 pages remaining.
        let exact_36_run = || {
            assert_eq!(page::free_count(), RING_PAGES);
            assert!(init());
            assert_eq!(page::free_count(), 0);
            let ring = STATE.lock();
            assert_eq!(
                (ring.entries.len(), ring.entries.capacity()),
                (0, RING_CAPACITY)
            );
        };
        // SAFETY: Serialized single-threaded test with exact 36-page usable heap.
        unsafe {
            with_logs_heap_reserved(HVA_HEAP_PAGE_COUNT - RING_PAGES, exact_36_run);
        }

        // 4. Dynamic OOM recovery: fail while pages are held (post-OOM add/flush stay no-alloc
        //    and no-access), then succeed once freed with empty cap == 800 and working roundtrip.
        let oom_retry_run = || {
            assert_eq!(page::free_count(), RING_PAGES + 4);
            let held = HeldPages::take(5);
            assert_eq!(page::free_count(), RING_PAGES - 1);
            assert!(!init());
            {
                let ring = STATE.lock();
                assert_eq!((ring.entries.len(), ring.entries.capacity()), (0, 0));
            }

            let oom_regs = make_regs(3, 0x1800);
            add_with(&oom_regs, Cr3(0x2800), 0x3800, |_, _, _, _| false);
            assert_eq!(page::free_count(), RING_PAGES - 1);
            // SAFETY: Ring is empty after OOM (`min(count, len) == 0`); not in NMI context.
            assert_eq!(unsafe { flush(Cr3(0xdead_beef), 0xbad0, 8) }, 0);
            let mut write_called = false;
            assert_eq!(
                flush_with(Cr3(0xdead_beef), 0xbad0, 8, |_, _, _, _| {
                    write_called = true;
                    true
                }),
                0
            );
            assert!(!write_called);

            drop(held);
            assert_eq!(page::free_count(), RING_PAGES + 4);
            assert!(init());
            assert_eq!(page::free_count(), 4);
            {
                let ring = STATE.lock();
                assert_eq!(
                    (ring.entries.len(), ring.entries.capacity()),
                    (0, RING_CAPACITY)
                );
            }

            // Verify add + flush roundtrip immediately after OOM retry with zero extra allocations.
            let mut retry_expected = Vec::with_capacity(2);
            for i in 0u64..2u64 {
                let regs = make_regs(50 + i, 0x4000 + i * 8);
                let cr3 = Cr3(0x6000 + (i << 12));
                let rip = 0xffff_f809_0000_0000 | i;
                let stack_words = [0x11 + i, 0x22 + i, 0x33 + i, 0x44 + i, 0x55 + i];
                add_with(&regs, cr3, rip, |_, _, dst, len| {
                    assert_eq!(len, 40);
                    let mut raw = [0u8; 40];
                    for (idx, word) in stack_words.iter().enumerate() {
                        raw[idx * 8..(idx + 1) * 8].copy_from_slice(&word.to_le_bytes());
                    }
                    // SAFETY: `dst` points to `add_with`'s 40-byte stack-local array.
                    unsafe {
                        core::ptr::copy_nonoverlapping(raw.as_ptr(), dst, len);
                    }
                    true
                });
                retry_expected.push(LogEntry {
                    regs,
                    rip,
                    cr3: cr3.0,
                    stack_data: stack_words,
                });
            }
            assert_eq!(page::free_count(), 4);

            let mut roundtripped = Vec::with_capacity(2);
            let flushed = flush_with(Cr3(0), 0, 8, |_, _, src, byte_len| {
                assert_eq!(byte_len, 2 * size_of::<LogEntry>());
                // SAFETY: `flush_with` holds `STATE` and `src` points to 2 initialized entries.
                let bytes = unsafe { core::slice::from_raw_parts(src, byte_len) };
                for chunk in bytes.chunks_exact(size_of::<LogEntry>()) {
                    roundtripped.push(entry_from_bytes(chunk));
                }
                true
            });
            assert_eq!(flushed, 2);
            assert_eq!(roundtripped, retry_expected);
            assert_eq!(page::free_count(), 4);
            {
                let ring = STATE.lock();
                assert_eq!(
                    (ring.entries.len(), ring.entries.capacity()),
                    (0, RING_CAPACITY)
                );
            }
        };
        // SAFETY: Serialized single-threaded test; `HeldPages` drops before teardown.
        unsafe {
            with_logs_heap_reserved(HVA_HEAP_PAGE_COUNT - (RING_PAGES + 4), oom_retry_run);
        }

        // 5. Unwind-safe fixture teardown: panicking after `init()` + `add_with()` must reset
        //    `STATE` strictly before arena teardown so the next fixture sees a clean unlocked
        //    empty ring.
        let unwound = std::panic::catch_unwind(|| {
            // SAFETY: Serialized single-threaded test; `ResetGuard` resets `STATE` during unwind
            // strictly before `with_reserved` tears down the arena.
            unsafe {
                with_logs_heap(|| {
                    assert!(init());
                    let regs = make_regs(99, 0x1000);
                    add_with(&regs, Cr3(0x2000), 0x3000, |_, _, _, _| false);
                    assert_eq!(STATE.lock().entries.len(), 1);
                    panic!("intentional unwind to verify logs ResetGuard");
                });
            }
        });
        assert!(unwound.is_err());
        // SAFETY: Serialized single-threaded test; prior unwind reset `STATE` cleanly, and
        // `with_logs_heap` asserts unlocked empty `(0, 0)` entry before re-initializing.
        unsafe {
            with_logs_heap(|| {
                assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT);
                assert!(init());
                assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT - RING_PAGES);
            });
        }
    }

    #[test]
    fn add_captures_metadata_reads_stack_before_lock_and_handles_partial_failure() {
        let run = || {
            assert!(init());
            let free_after_init = page::free_count();

            let mut world = TestWorld::new(64);
            let slat_root = world.new_slat_root();
            let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
            let (guest_root_gpa, _) = world.new_guest_root(slat_root);
            // Include low control/PCID bits in `guest_cr3` to prove full raw `cr3.0` is logged.
            let guest_cr3 = TestWorld::guest_cr3(guest_root_gpa, 0x10b);

            // Map two consecutive guest stack pages (`va_page0`, `va_page1`) with `va_page2`
            // unmapped for full cross-page and 24-byte partial reads, plus an isolated page
            // (`va_page_c`) with its successor unmapped for the 4-byte mid-u64 partial read.
            let va_page0 = make_va(0x01, 0x02, 0x03, 0x10, 0);
            let va_page1 = va_page0 + PAGE_SIZE;
            let va_page_c = make_va(0x01, 0x02, 0x03, 0x20, 0);
            let hpa_page0 = world.map_guest_4k_page(slat_root, guest_root_gpa, va_page0);
            let hpa_page1 = world.map_guest_4k_page(slat_root, guest_root_gpa, va_page1);
            let hpa_page_c = world.map_guest_4k_page(slat_root, guest_root_gpa, va_page_c);

            // Case A: full 40-byte stack read crossing page0 -> page1 (`va_page0 + 0xFF0`).
            let full_stack: [u64; 5] = [
                0x0123_4567_89ab_cdef,
                0xfedc_ba98_7654_3210,
                0x1111_2222_3333_4444,
                0x5555_6666_7777_8888,
                0x9999_aaaa_bbbb_cccc,
            ];
            let mut full_bytes = [0u8; 40];
            for (i, word) in full_stack.iter().enumerate() {
                full_bytes[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
            }
            world
                .ram
                .write_bytes(hpa_page0 * PAGE_SIZE + 0xff0, &full_bytes[..16]);
            world
                .ram
                .write_bytes(hpa_page1 * PAGE_SIZE, &full_bytes[16..]);

            // Case B: partial 24-byte stack read crossing mapped page1 -> unmapped page2 (`+0xFE8`).
            let partial_words: [u64; 3] = [
                0xaaaa_1111_2222_3333,
                0xbbbb_4444_5555_6666,
                0xcccc_7777_8888_9999,
            ];
            let mut partial_bytes = [0u8; 24];
            for (i, word) in partial_words.iter().enumerate() {
                partial_bytes[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
            }
            world
                .ram
                .write_bytes(hpa_page1 * PAGE_SIZE + 0xfe8, &partial_bytes);

            // Case C: mid-u64 4-byte partial read at end of isolated mapped page_c (`+0xFFC`).
            world
                .ram
                .write_bytes(hpa_page_c * PAGE_SIZE + 0xffc, &[0x78, 0x56, 0x34, 0x12]);

            let regs_a = make_regs(10, (va_page0 + 0xff0) as u64);
            let regs_b = make_regs(20, (va_page1 + 0xfe8) as u64);
            let regs_c = make_regs(30, (va_page_c + 0xffc) as u64);
            let regs_d = make_regs(40, (va_page1 + PAGE_SIZE + 0x40) as u64);

            world.with_mapped(|| {
                let mut observed_unlocked = 0usize;
                let cases = [
                    (&regs_a, 0xffff_f800_0001_0001u64, true),
                    (&regs_b, 0xffff_f800_0002_0002u64, false),
                    (&regs_c, 0xffff_f800_0003_0003u64, false),
                    (&regs_d, 0xffff_f800_0004_0004u64, false),
                ];

                for (regs, rip, expected_ok) in cases {
                    add_with(regs, guest_cr3, rip, |cr3, va, dst, len| {
                        // Prove guest stack read happens strictly BEFORE acquiring `STATE`.
                        assert!(
                            STATE.try_lock().is_some(),
                            "logs STATE must not be locked during guest stack read"
                        );
                        observed_unlocked += 1;
                        assert_eq!(cr3, guest_cr3);
                        assert_eq!(va, regs.rsp as usize);
                        assert_eq!(len, 40);
                        // SAFETY: `world.with_mapped` exposes valid aligned synthetic RAM for
                        // `slat_cr3` and `cr3`, and `dst` is `add_with`'s 40-byte local array.
                        let ok = unsafe { read_virt_with_slat(cr3, slat_cr3, va, dst, len) };
                        assert_eq!(ok, expected_ok);
                        ok
                    });
                }
                assert_eq!(observed_unlocked, 4);
            });

            // Zero allocations during `add`.
            assert_eq!(page::free_count(), free_after_init);

            let ring = STATE.lock();
            assert_eq!(ring.entries.len(), 4);

            let slice = ring.entries.as_slice();
            assert_eq!(
                slice[0],
                LogEntry {
                    regs: regs_a,
                    rip: 0xffff_f800_0001_0001,
                    cr3: guest_cr3.0,
                    stack_data: full_stack,
                }
            );
            assert_eq!(
                slice[1],
                LogEntry {
                    regs: regs_b,
                    rip: 0xffff_f800_0002_0002,
                    cr3: guest_cr3.0,
                    stack_data: [partial_words[0], partial_words[1], partial_words[2], 0, 0],
                }
            );
            assert_eq!(
                slice[2],
                LogEntry {
                    regs: regs_c,
                    rip: 0xffff_f800_0003_0003,
                    cr3: guest_cr3.0,
                    stack_data: [0x0000_0000_1234_5678, 0, 0, 0, 0],
                }
            );
            assert_eq!(
                slice[3],
                LogEntry {
                    regs: regs_d,
                    rip: 0xffff_f800_0004_0004,
                    cr3: guest_cr3.0,
                    stack_data: [0; 5],
                }
            );
        };
        // SAFETY: Serialized single-threaded test; fixture resets `STATE` before arena teardown.
        unsafe {
            with_logs_heap(run);
        }
    }

    #[test]
    fn capacity_800_drops_overflow_preserves_fifo_order_flushes_all_and_reuses_backing() {
        let run = || {
            assert!(init());
            let free_after_init = page::free_count();
            assert_eq!(free_after_init, HVA_HEAP_PAGE_COUNT - RING_PAGES);
            let backing_addr = STATE.lock().entries.as_ptr().addr();

            let mut expected = Vec::with_capacity(RING_CAPACITY);
            for i in 0..(RING_CAPACITY + 5) {
                let id = i as u64;
                let regs = make_regs(id, 0x0000_7ff0_0000_0000 | (id << 4));
                let cr3 = Cr3(0x0000_0001_0000_0000 | ((id & 0xfff) << 12) | (id & 0x1f));
                let rip = 0xffff_f801_0000_0000 | id;
                let stack_words = [
                    id.wrapping_add(1),
                    id.wrapping_mul(17) ^ 0x5a5a_5a5a_5a5a_5a5a,
                    id.wrapping_mul(31) ^ 0xa5a5_a5a5_a5a5_a5a5,
                    id.wrapping_mul(61),
                    !id,
                ];

                add_with(&regs, cr3, rip, |_, _, dst, len| {
                    assert_eq!(len, 40);
                    let mut raw = [0u8; 40];
                    for (idx, word) in stack_words.iter().enumerate() {
                        raw[idx * 8..(idx + 1) * 8].copy_from_slice(&word.to_le_bytes());
                    }
                    // SAFETY: `dst` points to `add_with`'s 40-byte local `stack_data`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(raw.as_ptr(), dst, len);
                    }
                    true
                });

                if i < RING_CAPACITY {
                    expected.push(LogEntry {
                        regs,
                        rip,
                        cr3: cr3.0,
                        stack_data: stack_words,
                    });
                }
            }

            assert_eq!(page::free_count(), free_after_init);
            {
                let ring = STATE.lock();
                assert_eq!(ring.entries.len(), RING_CAPACITY);
                assert_eq!(ring.entries.capacity(), RING_CAPACITY);
                assert_eq!(ring.entries.as_ptr().addr(), backing_addr);
            }

            // Flush all 800 entries into an unaligned guest virtual buffer (offset +0x137 across
            // 37 non-identity-SLAT pages) using guarded `flush_with_slat_and_guard` with a
            // realistic `PhysMemGuard` covering the normal user RAM region.
            let mut world = TestWorld::new(128);
            let slat_root = world.new_slat_root();
            let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
            let (guest_root_gpa, _) = world.new_guest_root(slat_root);
            let guest_cr3 = TestWorld::guest_cr3(guest_root_gpa, 0);

            let dst_base_page = make_va(0x02, 0x04, 0x08, 0x00, 0);
            let start_off = 0x137usize;
            let total_pages = (start_off + RING_BYTES).div_ceil(PAGE_SIZE);
            assert_eq!(total_pages, 37);
            let dst_pages =
                world.map_guest_region(slat_root, guest_root_gpa, dst_base_page, total_pages, 0xa5);
            let guest_va = dst_base_page + start_off;

            let min_dst_page = *dst_pages.iter().min().unwrap();
            let max_dst_page = *dst_pages.iter().max().unwrap();
            let ram_allow = [PhysGuardRange::from_start_end(
                (min_dst_page * PAGE_SIZE) as u64,
                ((max_dst_page + 1) * PAGE_SIZE) as u64,
            )];
            let guard = PhysMemGuard {
                heap_range: PhysGuardRange::from_start_end(0x1000_0000, 0x1200_0000),
                boot_img: PhysGuardRange::from_start_end(0x2000_0000, 0x2010_0000),
                ram_ranges: Some(&ram_allow),
            };

            let flushed = world.with_mapped(|| {
                // SAFETY: `world.with_mapped` exposes valid synthetic RAM disjoint from
                // `logs::STATE` and its backing `SlabVec`; all 37 destination pages lie inside
                // `guard.ram_ranges`.
                unsafe {
                    flush_with_slat_and_guard(
                        guest_cr3,
                        slat_cr3,
                        guest_va,
                        RING_CAPACITY as u16,
                        guard,
                    )
                }
            });
            assert_eq!(flushed, RING_CAPACITY);
            assert_eq!(page::free_count(), free_after_init);
            {
                let ring = STATE.lock();
                assert_eq!(ring.entries.len(), 0);
                assert_eq!(ring.entries.capacity(), RING_CAPACITY);
                assert_eq!(ring.entries.as_ptr().addr(), backing_addr);
            }

            // Verify leading/trailing sentinel bytes were untouched and all 800 entries match.
            assert_eq!(
                world.read_region(&dst_pages, 0, start_off),
                vec![0xa5; start_off]
            );
            let tail_off = start_off + RING_BYTES;
            let tail_len = total_pages * PAGE_SIZE - tail_off;
            assert_eq!(
                world.read_region(&dst_pages, tail_off, tail_len),
                vec![0xa5; tail_len]
            );

            let raw_flushed = world.read_region(&dst_pages, start_off, RING_BYTES);
            for (idx, chunk) in raw_flushed.chunks_exact(size_of::<LogEntry>()).enumerate() {
                assert_eq!(
                    entry_from_bytes(chunk),
                    expected[idx],
                    "mismatch at entry {idx}"
                );
            }

            // Reuse the cleared ring without reallocation and verify no stale entries bleed through.
            let mut reuse_expected = Vec::with_capacity(3);
            for i in 1000u64..1003u64 {
                let regs = make_regs(i, 0x2000 + i * 8);
                let cr3 = Cr3(0x5000 + (i << 12));
                let rip = 0xffff_f802_0000_0000 | i;
                add_with(&regs, cr3, rip, |_, _, _, _| false);
                reuse_expected.push(LogEntry {
                    regs,
                    rip,
                    cr3: cr3.0,
                    stack_data: [0; 5],
                });
            }
            assert_eq!(page::free_count(), free_after_init);
            assert_eq!(STATE.lock().entries.as_ptr().addr(), backing_addr);

            // Re-poison destination pages before reuse flush so leading/trailing guard bytes prove
            // only the 3 fresh entries are written and no stale bytes from the 800-entry flush
            // bleed through.
            world.ram.fill_page(dst_pages[0], 0x5c);
            world.ram.fill_page(dst_pages[1], 0x5c);

            let reuse_flushed = world.with_mapped(|| {
                // SAFETY: Valid mapped synthetic RAM inside `guard.ram_ranges`.
                unsafe { flush_with_slat_and_guard(guest_cr3, slat_cr3, guest_va, 16, guard) }
            });
            assert_eq!(reuse_flushed, 3);
            assert_eq!(
                world.read_region(&dst_pages, 0, start_off),
                vec![0x5c; start_off]
            );
            let reuse_bytes = 3 * size_of::<LogEntry>();
            let raw_reuse = world.read_region(&dst_pages, start_off, reuse_bytes);
            for (idx, chunk) in raw_reuse.chunks_exact(size_of::<LogEntry>()).enumerate() {
                assert_eq!(entry_from_bytes(chunk), reuse_expected[idx]);
            }
            let reuse_tail_off = start_off + reuse_bytes;
            let reuse_tail_len = 2 * PAGE_SIZE - reuse_tail_off;
            assert_eq!(
                world.read_region(&dst_pages, reuse_tail_off, reuse_tail_len),
                vec![0x5c; reuse_tail_len]
            );
            assert_eq!(STATE.lock().entries.len(), 0);
        };
        // SAFETY: Serialized single-threaded test; fixture resets `STATE` before arena teardown.
        unsafe {
            with_logs_heap(run);
        }
    }

    #[test]
    fn flush_zero_partial_clear_all_failure_prefix_and_lock_semantics() {
        let run = || {
            assert!(init());

            let mut world = TestWorld::new(64);
            let slat_root = world.new_slat_root();
            let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
            let (guest_root_gpa, _) = world.new_guest_root(slat_root);
            let guest_cr3 = TestWorld::guest_cr3(guest_root_gpa, 0);

            // 1. Empty ring: both public `flush` and `flush_with` return 0 without accessing guest.
            // SAFETY: Ring is empty (`n == 0`); not in NMI context.
            assert_eq!(unsafe { flush(Cr3(0xdead_beef), 0x1000, u16::MAX) }, 0);
            let mut called = false;
            assert_eq!(
                flush_with(Cr3(0xdead_beef), 0x1000, 10, |_, _, _, _| {
                    called = true;
                    true
                }),
                0
            );
            assert!(!called);

            // Push 30 entries (`30 * 184 = 5,520` bytes > 1 page = `4,096` bytes).
            let mut entries_30 = Vec::with_capacity(30);
            for i in 0u64..30u64 {
                let regs = make_regs(100 + i, 0x8000 + i * 8);
                let cr3 = Cr3(0x9000 + (i << 12));
                let rip = 0xffff_f803_0000_0000 | i;
                add_with(&regs, cr3, rip, |_, _, _, _| false);
                entries_30.push(LogEntry {
                    regs,
                    rip,
                    cr3: cr3.0,
                    stack_data: [0; 5],
                });
            }

            // 2. `count == 0` on non-empty ring: returns 0, no guest/hardware access, retains ring.
            // SAFETY: `count == 0` (`n == 0`); not in NMI context.
            assert_eq!(unsafe { flush(Cr3(0xdead_beef), 0xbad0, 0) }, 0);
            assert_eq!(
                flush_with(Cr3(0xdead_beef), 0xbad0, 0, |_, _, _, _| {
                    called = true;
                    true
                }),
                0
            );
            assert!(!called);
            assert_eq!(STATE.lock().entries.len(), 30);

            // 3. Copy failure when page 1 is unmapped: map ONLY page 0 at `fail_va`, leaving
            //    page 1 unmapped so `copy_to_guest_va_guarded` rejects the range before writing
            //    any bytes (no partial leak). Flush must return 0, leave page 0 untouched, AND
            //    retain all 30 entries intact.
            let fail_va = make_va(0x03, 0x01, 0x02, 0x00, 0);
            let fail_page0 = world.map_guest_4k_page(slat_root, guest_root_gpa, fail_va);
            world.ram.fill_page(fail_page0, 0xcc);

            let failed_n = world.with_mapped(|| {
                flush_with(guest_cr3, fail_va, 30, |cr3, va, src, len| {
                    // Prove `STATE` lock is held across the guest copy.
                    assert!(
                        STATE.try_lock().is_none(),
                        "logs STATE must remain locked during guest write"
                    );
                    assert_eq!(len, 30 * size_of::<LogEntry>());
                    // SAFETY: Mapped page 0 is valid and disjoint from `logs::STATE`/backing;
                    // unmapped page 1 fails in Pass 1 before any bytes are written.
                    unsafe {
                        copy_to_guest_va_guarded(
                            cr3,
                            slat_cr3,
                            va as u64,
                            src,
                            len,
                            PhysMemGuard::UNRESTRICTED,
                        )
                    }
                })
            });
            assert_eq!(failed_n, 0);

            // Confirm guest page 0 retained its canary untouched (zero partial leak) while the
            // ring retained all 30 entries unchanged.
            let mut expected_30_bytes = Vec::with_capacity(30 * size_of::<LogEntry>());
            for e in &entries_30 {
                expected_30_bytes.extend_from_slice(&entry_to_bytes(e));
            }
            assert_eq!(
                world.ram.read_vec(fail_page0 * PAGE_SIZE, PAGE_SIZE),
                vec![0xcc; PAGE_SIZE]
            );
            assert_eq!(STATE.lock().entries.as_slice(), entries_30.as_slice());

            // 3b. Partial-count (`count = 25 < len = 30`, `25 * 184 = 4,600` bytes > 1 page)
            //     copy failure must also return 0 with zero bytes written to page 0 and
            //     retain ALL 30 queued entries intact (neither requested nor excess cleared).
            world.ram.fill_page(fail_page0, 0xb4);
            let partial_fail_n = world.with_mapped(|| {
                // SAFETY: Unmapped page 1 fails in Pass 1 before any guest write.
                unsafe {
                    flush_with_slat_and_guard(
                        guest_cr3,
                        slat_cr3,
                        fail_va,
                        25,
                        PhysMemGuard::UNRESTRICTED,
                    )
                }
            });
            assert_eq!(partial_fail_n, 0);
            assert_eq!(
                world.ram.read_vec(fail_page0 * PAGE_SIZE, PAGE_SIZE),
                vec![0xb4; PAGE_SIZE]
            );
            assert_eq!(STATE.lock().entries.as_slice(), entries_30.as_slice());

            // 3c. First-page-unmapped failure (with second page mapped): must return 0 without
            //     writing any bytes to the mapped second page or mutating the ring.
            let unmapped_va = make_va(0x03, 0x01, 0x02, 0x10, 0);
            let mapped_second_page =
                world.map_guest_4k_page(slat_root, guest_root_gpa, unmapped_va + PAGE_SIZE);
            world.ram.fill_page(mapped_second_page, 0x7a);
            let first_unmapped_n = world.with_mapped(|| {
                // SAFETY: First page is unmapped and fails before dereference; second page
                // is disjoint from `logs::STATE`/backing and must remain untouched.
                unsafe {
                    flush_with_slat_and_guard(
                        guest_cr3,
                        slat_cr3,
                        unmapped_va,
                        30,
                        PhysMemGuard::UNRESTRICTED,
                    )
                }
            });
            assert_eq!(first_unmapped_n, 0);
            assert_eq!(
                world
                    .ram
                    .read_vec(mapped_second_page * PAGE_SIZE, PAGE_SIZE),
                vec![0x7a; PAGE_SIZE]
            );
            assert_eq!(STATE.lock().entries.as_slice(), entries_30.as_slice());

            // Now map page 1 as well and retry: full flush succeeds and clears ring.
            world.ram.fill_page(fail_page0, 0xcc);
            let fail_page1 =
                world.map_guest_4k_page(slat_root, guest_root_gpa, fail_va + PAGE_SIZE);
            world.ram.fill_page(fail_page1, 0xcc);
            let retry_n = world.with_mapped(|| {
                // SAFETY: Both pages are mapped and disjoint from `logs::STATE`/backing.
                unsafe {
                    flush_with_slat_and_guard(
                        guest_cr3,
                        slat_cr3,
                        fail_va,
                        30,
                        PhysMemGuard::UNRESTRICTED,
                    )
                }
            });
            assert_eq!(retry_n, 30);
            assert_eq!(
                world.read_region(&[fail_page0, fail_page1], 0, expected_30_bytes.len()),
                expected_30_bytes
            );
            assert_eq!(STATE.lock().entries.len(), 0);

            // 4. Partial flush (`count = 3 < len = 10`): writes exact 3 entries, returns 3, AND
            //    clears the ENTIRE ring (reference `logs.cpp:45-53`).
            let mut entries_10 = Vec::with_capacity(10);
            for i in 0u64..10u64 {
                let regs = make_regs(200 + i, 0x4000 + i * 8);
                let cr3 = Cr3(0xa000 + (i << 12));
                let rip = 0xffff_f804_0000_0000 | i;
                add_with(&regs, cr3, rip, |_, _, _, _| false);
                entries_10.push(LogEntry {
                    regs,
                    rip,
                    cr3: cr3.0,
                    stack_data: [0; 5],
                });
            }

            let partial_va = make_va(0x04, 0x01, 0x02, 0x00, 0);
            let partial_page = world.map_guest_4k_page(slat_root, guest_root_gpa, partial_va);
            world.ram.fill_page(partial_page, 0xdd);

            let partial_n = world.with_mapped(|| {
                // SAFETY: Mapped guest page is valid and disjoint from `logs::STATE`/backing.
                unsafe {
                    flush_with_slat_and_guard(
                        guest_cr3,
                        slat_cr3,
                        partial_va,
                        3,
                        PhysMemGuard::UNRESTRICTED,
                    )
                }
            });
            assert_eq!(partial_n, 3);
            let copied_len = 3 * size_of::<LogEntry>();
            let page_dump = world.ram.read_vec(partial_page * PAGE_SIZE, PAGE_SIZE);
            for (idx, chunk) in page_dump[..copied_len]
                .chunks_exact(size_of::<LogEntry>())
                .enumerate()
            {
                assert_eq!(entry_from_bytes(chunk), entries_10[idx]);
            }
            assert_eq!(
                &page_dump[copied_len..],
                vec![0xdd; PAGE_SIZE - copied_len].as_slice()
            );

            // Entire ring must now be empty (entries 3..10 discarded by `ring.clear()`).
            assert_eq!(STATE.lock().entries.len(), 0);
            // SAFETY: Ring is now empty (`n == 0`); not in NMI context.
            assert_eq!(unsafe { flush(guest_cr3, partial_va, 10) }, 0);

            // 5. Oversized `count = u16::MAX` clamps to `len`, copies all entries, clears ring.
            let mut entries_4 = Vec::with_capacity(4);
            for i in 0u64..4u64 {
                let regs = make_regs(300 + i, 0x6000 + i * 8);
                let cr3 = Cr3(0xb000 + (i << 12));
                let rip = 0xffff_f805_0000_0000 | i;
                add_with(&regs, cr3, rip, |_, _, _, _| false);
                entries_4.push(LogEntry {
                    regs,
                    rip,
                    cr3: cr3.0,
                    stack_data: [0; 5],
                });
            }

            // First prove panic inside `write_guest` releases `STATE` lock and retains entries.
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = flush_with(guest_cr3, partial_va, 4, |_, _, _, _| {
                    assert!(STATE.try_lock().is_none());
                    panic!("intentional unwind during flush");
                });
            }));
            assert!(unwound.is_err());
            assert_eq!(STATE.lock().entries.as_slice(), entries_4.as_slice());

            world.ram.fill_page(partial_page, 0xee);
            let clamped_n = world.with_mapped(|| {
                // SAFETY: Mapped guest page is valid and disjoint from `logs::STATE`/backing.
                unsafe {
                    flush_with_slat_and_guard(
                        guest_cr3,
                        slat_cr3,
                        partial_va,
                        u16::MAX,
                        PhysMemGuard::UNRESTRICTED,
                    )
                }
            });
            assert_eq!(clamped_n, 4);
            let dump_4 = world
                .ram
                .read_vec(partial_page * PAGE_SIZE, 4 * size_of::<LogEntry>());
            for (idx, chunk) in dump_4.chunks_exact(size_of::<LogEntry>()).enumerate() {
                assert_eq!(entry_from_bytes(chunk), entries_4[idx]);
            }
            assert_eq!(STATE.lock().entries.len(), 0);
        };
        // SAFETY: Serialized single-threaded test; fixture resets `STATE` before arena teardown.
        unsafe {
            with_logs_heap(run);
        }
    }

    #[test]
    fn concurrent_init_add_and_flush_preserve_integrity_under_spinlock() {
        // 1. Concurrent `init()` calls must allocate the 36-page ring backing exactly once, and
        //    each worker immediately pushes a distinct tagged entry before joining to prove
        //    post-`init` visibility strictly through `STATE`.
        let init_race_run = || {
            let arrived = AtomicUsize::new(0);
            let aborted = AtomicBool::new(false);
            let workers = 4usize;

            fn expected_entry(tid: usize) -> LogEntry {
                let tag = 0x7000_0000u64 | (tid as u64);
                LogEntry {
                    regs: make_regs(tag, 0x2000_0000 | tag),
                    rip: 0xffff_f807_0000_0000 | tag,
                    cr3: 0x0000_0003_0000_0000 | ((tid as u64) << 12),
                    stack_data: [
                        tag,
                        tag ^ 0xaaaa_bbbb_cccc_dddd,
                        tag.wrapping_add(7),
                        tag.wrapping_mul(13),
                        !tag,
                    ],
                }
            }

            std::thread::scope(|scope| {
                for tid in 0..workers {
                    let arrived = &arrived;
                    let aborted = &aborted;
                    let entry = expected_entry(tid);
                    scope.spawn(move || {
                        let _abort = AbortOnPanic(aborted);
                        if !wait_for_start(arrived, aborted, workers) {
                            return;
                        }
                        assert!(init());
                        add_with(&entry.regs, Cr3(entry.cr3), entry.rip, |_, _, dst, len| {
                            assert_eq!(len, 40);
                            let mut raw = [0u8; 40];
                            for (idx, word) in entry.stack_data.iter().enumerate() {
                                raw[idx * 8..(idx + 1) * 8].copy_from_slice(&word.to_le_bytes());
                            }
                            // SAFETY: `dst` points to `add_with`'s 40-byte stack-local array.
                            unsafe {
                                core::ptr::copy_nonoverlapping(raw.as_ptr(), dst, len);
                            }
                            true
                        });
                    });
                }
            });

            assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT - RING_PAGES);
            {
                let ring = STATE.lock();
                assert_eq!(
                    (ring.entries.len(), ring.entries.capacity()),
                    (workers, RING_CAPACITY)
                );
            }

            let mut drained = Vec::with_capacity(workers);
            let n = flush_with(Cr3(0), 0, RING_CAPACITY as u16, |_, _, src, byte_len| {
                assert_eq!(byte_len, workers * size_of::<LogEntry>());
                // SAFETY: `flush_with` holds `STATE` and `src` points to initialized entries.
                let bytes = unsafe { core::slice::from_raw_parts(src, byte_len) };
                for chunk in bytes.chunks_exact(size_of::<LogEntry>()) {
                    drained.push(entry_from_bytes(chunk));
                }
                true
            });
            assert_eq!(n, workers);
            assert_eq!(drained.len(), workers);
            let mut seen = [false; 4];
            for entry in &drained {
                let tid = (entry.rip & 0xffff) as usize;
                assert!(tid < workers, "unexpected worker tid in init race: {tid}");
                assert!(!seen[tid], "duplicate entry for worker {tid}");
                seen[tid] = true;
                assert_eq!(*entry, expected_entry(tid));
            }
            assert_eq!(seen, [true; 4]);
            assert_eq!(STATE.lock().entries.len(), 0);
        };
        // SAFETY: Serialized test; `std::thread::scope` joins all workers before teardown
        // (including on unwind) and `with_logs_heap` resets `STATE` before freeing the arena.
        unsafe {
            with_logs_heap(init_race_run);
        }

        // 2. Concurrent producers (`add_with`) + consumer (`flush_with`) under `STATE` SpinLock.
        //    All control flags use `Ordering::Relaxed`, keeping `STATE` as the sole payload
        //    publication edge. Producers stay live in Phase 1 until the consumer drains nonzero
        //    entries while `producers_done == 0`, and the consumer itself drains and validates
        //    all `PRODUCERS * PER_PRODUCER` tagged entries before thread joins (no post-join
        //    fallback masking).
        let io_race_run = || {
            assert!(init());
            let free_after_init = page::free_count();

            const PRODUCERS: usize = 3;
            const PHASE1_PER_PRODUCER: usize = 8;
            const PER_PRODUCER: usize = 24;
            const TOTAL_ENTRIES: usize = PRODUCERS * PER_PRODUCER;
            const TOTAL_THREADS: usize = PRODUCERS + 1;

            fn make_tagged(tid: usize, seq: usize) -> LogEntry {
                let tag = ((tid as u64) << 16) | (seq as u64);
                LogEntry {
                    regs: make_regs(tag, 0x1000_0000 | tag),
                    rip: 0xffff_f806_0000_0000 | tag,
                    cr3: 0x0000_0002_0000_0000 | (tag << 12),
                    stack_data: [
                        tag,
                        tag ^ 0x1111_2222_3333_4444,
                        tag ^ 0x5555_6666_7777_8888,
                        tag.wrapping_add(0x9999),
                        !tag,
                    ],
                }
            }

            let arrived = AtomicUsize::new(0);
            let aborted = AtomicBool::new(false);
            let consumer_drained_live = AtomicBool::new(false);
            let producers_done = AtomicUsize::new(0);

            let (live_drained, consumer_validated) = std::thread::scope(|scope| {
                for tid in 0..PRODUCERS {
                    let arrived = &arrived;
                    let aborted = &aborted;
                    let consumer_drained_live = &consumer_drained_live;
                    let producers_done = &producers_done;
                    scope.spawn(move || {
                        let _abort = AbortOnPanic(aborted);
                        if !wait_for_start(arrived, aborted, TOTAL_THREADS) {
                            return;
                        }

                        let push_entry = |seq: usize| {
                            let entry = make_tagged(tid, seq);
                            add_with(&entry.regs, Cr3(entry.cr3), entry.rip, |_, _, dst, len| {
                                assert_eq!(len, 40);
                                let mut raw = [0u8; 40];
                                for (idx, word) in entry.stack_data.iter().enumerate() {
                                    raw[idx * 8..(idx + 1) * 8]
                                        .copy_from_slice(&word.to_le_bytes());
                                }
                                // SAFETY: `dst` points to `add_with`'s 40-byte stack-local array.
                                unsafe {
                                    core::ptr::copy_nonoverlapping(raw.as_ptr(), dst, len);
                                }
                                true
                            });
                        };

                        // Phase 1: push initial batch and stay alive until consumer drains > 0.
                        for seq in 0..PHASE1_PER_PRODUCER {
                            push_entry(seq);
                        }
                        while !consumer_drained_live.load(Ordering::Relaxed)
                            && !aborted.load(Ordering::Relaxed)
                        {
                            std::thread::yield_now();
                        }
                        if aborted.load(Ordering::Relaxed) {
                            return;
                        }

                        // Phase 2: push remaining entries concurrently with ongoing consumer drains.
                        for seq in PHASE1_PER_PRODUCER..PER_PRODUCER {
                            push_entry(seq);
                            if seq % 4 == 0 {
                                std::thread::yield_now();
                            }
                        }
                        producers_done.fetch_add(1, Ordering::Relaxed);
                    });
                }

                let arrived = &arrived;
                let aborted = &aborted;
                let consumer_drained_live = &consumer_drained_live;
                let producers_done = &producers_done;
                let consumer = scope.spawn(move || {
                    let _abort = AbortOnPanic(aborted);
                    let mut out = Vec::with_capacity(TOTAL_ENTRIES);
                    if !wait_for_start(arrived, aborted, TOTAL_THREADS) {
                        return (0usize, 0usize);
                    }

                    let drain_once = |out: &mut Vec<LogEntry>| -> usize {
                        flush_with(Cr3(0), 0, RING_CAPACITY as u16, |_, _, src, byte_len| {
                            assert_eq!(byte_len % size_of::<LogEntry>(), 0);
                            // SAFETY: `flush_with` holds `STATE` and `src` points to `byte_len`
                            // initialized padding-free `LogEntry` bytes.
                            let bytes = unsafe { core::slice::from_raw_parts(src, byte_len) };
                            for chunk in bytes.chunks_exact(size_of::<LogEntry>()) {
                                out.push(entry_from_bytes(chunk));
                            }
                            true
                        })
                    };

                    // Validate every drained batch incrementally inside the consumer loop so the
                    // first nonzero batch is both drained AND field-validated strictly while all
                    // producers remain live (`producers_done == 0`), before releasing Phase 2.
                    let mut live_count = 0usize;
                    let mut validated_count = 0usize;
                    let mut next_seq = [0usize; PRODUCERS];
                    while validated_count < TOTAL_ENTRIES && !aborted.load(Ordering::Relaxed) {
                        let start = out.len();
                        let drained = drain_once(&mut out);
                        assert_eq!(out.len() - start, drained);
                        if drained > 0 {
                            for entry in &out[start..] {
                                let tag = entry.rip & 0xffff_ffff;
                                let tid = (tag >> 16) as usize;
                                let seq = (tag & 0xffff) as usize;
                                assert!(tid < PRODUCERS, "corrupt producer id in entry: {tid}");
                                assert_eq!(
                                    seq, next_seq[tid],
                                    "out-of-order entry for producer {tid}"
                                );
                                next_seq[tid] += 1;
                                assert_eq!(
                                    *entry,
                                    make_tagged(tid, seq),
                                    "torn entry observed for tid={tid} seq={seq}"
                                );
                                validated_count += 1;
                            }
                            if live_count == 0 {
                                assert_eq!(
                                    producers_done.load(Ordering::Relaxed),
                                    0,
                                    "consumer must drain and validate entries before any producer exits"
                                );
                                live_count = drained;
                                consumer_drained_live.store(true, Ordering::Relaxed);
                            }
                        } else {
                            std::thread::yield_now();
                        }
                    }

                    assert!(!aborted.load(Ordering::Relaxed));
                    assert!(live_count > 0);
                    assert_eq!(validated_count, TOTAL_ENTRIES);
                    assert_eq!(out.len(), TOTAL_ENTRIES);
                    assert_eq!(next_seq, [PER_PRODUCER; PRODUCERS]);
                    (live_count, validated_count)
                });

                consumer.join().expect("consumer thread should not panic")
            });

            assert!(live_drained > 0);
            assert_eq!(consumer_validated, TOTAL_ENTRIES);
            assert_eq!(STATE.lock().entries.len(), 0);
            assert_eq!(page::free_count(), free_after_init);
        };
        // SAFETY: Serialized test; `std::thread::scope` joins all workers before teardown
        // (including on unwind) and `with_logs_heap` resets `STATE` before freeing the arena.
        unsafe {
            with_logs_heap(io_race_run);
        }

        // 3. Cross-thread lock-overlap check: `flush_with`'s `write_guest` callback holds `STATE`
        //    while another thread's `add_with` executes and completes `read_stack` (directly
        //    observing contention via `STATE.try_lock().is_none()`), and the adder's subsequent
        //    push after `flush_with` clears the ring leaves the new entry intact. All phase flags
        //    are `Relaxed`, leaving `STATE` as the sole payload-publication edge.
        //    Distinction of observed contention vs residual limits: this deterministically proves
        //    `read_stack` completes while `STATE` is held by `flush_with` and `add_with` cannot
        //    finish until `STATE` is released, without treating fixed yields as lock-arrival
        //    proof (since `SpinLock` does not expose a spin counter) and without claiming
        //    deterministic detection of an arbitrary unlock/relock gap between `write_guest` and
        //    `ring.entries.clear()` without an observable hook inside `flush_with`.
        let flush_lock_overlap_run = || {
            assert!(init());
            let free_after_init = page::free_count();

            for round in 0u64..4u64 {
                let init_tag = 0x8100_0000u64 | round;
                let initial_entry = LogEntry {
                    regs: make_regs(init_tag, 0x3000_0000 | init_tag),
                    rip: 0xffff_f808_0000_0000 | init_tag,
                    cr3: 0x0000_0004_0000_0000 | (round << 12),
                    stack_data: [
                        init_tag,
                        init_tag ^ 0x1234_5678_9abc_def0,
                        init_tag.wrapping_add(1),
                        init_tag.wrapping_add(2),
                        !init_tag,
                    ],
                };
                add_with(
                    &initial_entry.regs,
                    Cr3(initial_entry.cr3),
                    initial_entry.rip,
                    |_, _, dst, len| {
                        let mut raw = [0u8; 40];
                        for (idx, word) in initial_entry.stack_data.iter().enumerate() {
                            raw[idx * 8..(idx + 1) * 8].copy_from_slice(&word.to_le_bytes());
                        }
                        // SAFETY: `dst` points to `add_with`'s 40-byte stack-local array.
                        unsafe {
                            core::ptr::copy_nonoverlapping(raw.as_ptr(), dst, len);
                        }
                        true
                    },
                );
                assert_eq!(STATE.lock().entries.len(), 1);

                let new_tag = 0x8200_0000u64 | round;
                let new_entry = LogEntry {
                    regs: make_regs(new_tag, 0x4000_0000 | new_tag),
                    rip: 0xffff_f809_0000_0000 | new_tag,
                    cr3: 0x0000_0005_0000_0000 | (round << 12),
                    stack_data: [
                        new_tag,
                        new_tag ^ 0x0fed_cba9_8765_4321,
                        new_tag.wrapping_add(3),
                        new_tag.wrapping_add(4),
                        !new_tag,
                    ],
                };

                let aborted = AtomicBool::new(false);
                let flush_in_callback = AtomicBool::new(false);
                let add_read_done = AtomicBool::new(false);
                let add_done = AtomicBool::new(false);

                let (flushed_count, flushed_entry) = std::thread::scope(|scope| {
                    let aborted_ref = &aborted;
                    let flush_in_callback_ref = &flush_in_callback;
                    let add_read_done_ref = &add_read_done;
                    let add_done_ref = &add_done;

                    let flusher = scope.spawn(move || {
                        let _abort = AbortOnPanic(aborted_ref);
                        let mut observed = None;
                        let n = flush_with(Cr3(0), 0, 1, |_, _, src, byte_len| {
                            assert!(
                                STATE.try_lock().is_none(),
                                "flusher must hold STATE inside write_guest callback"
                            );
                            assert_eq!(byte_len, size_of::<LogEntry>());
                            // SAFETY: `flush_with` holds `STATE` and `src` points to 1 entry.
                            let bytes = unsafe { core::slice::from_raw_parts(src, byte_len) };
                            observed = Some(entry_from_bytes(bytes));

                            flush_in_callback_ref.store(true, Ordering::Relaxed);
                            while !add_read_done_ref.load(Ordering::Relaxed)
                                && !aborted_ref.load(Ordering::Relaxed)
                            {
                                std::thread::yield_now();
                            }
                            assert!(!aborted_ref.load(Ordering::Relaxed));
                            assert!(
                                STATE.try_lock().is_none(),
                                "STATE must remain held until write_guest returns"
                            );
                            assert!(
                                !add_done_ref.load(Ordering::Relaxed),
                                "adder must not complete add_with while flusher holds STATE"
                            );
                            true
                        });
                        (n, observed)
                    });

                    let adder = scope.spawn(move || {
                        let _abort = AbortOnPanic(aborted_ref);
                        while !flush_in_callback_ref.load(Ordering::Relaxed)
                            && !aborted_ref.load(Ordering::Relaxed)
                        {
                            std::thread::yield_now();
                        }
                        if aborted_ref.load(Ordering::Relaxed) {
                            return;
                        }
                        add_with(
                            &new_entry.regs,
                            Cr3(new_entry.cr3),
                            new_entry.rip,
                            |_, _, dst, len| {
                                // Flusher holds `STATE` continuously until `add_read_done` is set,
                                // proving `read_stack` completes without acquiring `STATE`.
                                assert!(
                                    STATE.try_lock().is_none(),
                                    "flusher should still hold STATE during adder read_stack"
                                );
                                assert_eq!(len, 40);
                                let mut raw = [0u8; 40];
                                for (idx, word) in new_entry.stack_data.iter().enumerate() {
                                    raw[idx * 8..(idx + 1) * 8]
                                        .copy_from_slice(&word.to_le_bytes());
                                }
                                // SAFETY: `dst` points to `add_with`'s 40-byte stack-local array.
                                unsafe {
                                    core::ptr::copy_nonoverlapping(raw.as_ptr(), dst, len);
                                }
                                add_read_done_ref.store(true, Ordering::Relaxed);
                                true
                            },
                        );
                        add_done_ref.store(true, Ordering::Relaxed);
                    });

                    adder.join().expect("adder thread should not panic");
                    flusher.join().expect("flusher thread should not panic")
                });

                assert_eq!(flushed_count, 1);
                assert_eq!(flushed_entry, Some(initial_entry));
                assert!(add_done.load(Ordering::Relaxed));
                assert_eq!(STATE.lock().entries.as_slice(), [new_entry].as_slice());

                // Verify the post-clear entry flushes cleanly and leaves the ring empty.
                let mut post_observed = None;
                let post_n = flush_with(Cr3(0), 0, 4, |_, _, src, byte_len| {
                    assert_eq!(byte_len, size_of::<LogEntry>());
                    // SAFETY: `flush_with` holds `STATE` and `src` points to 1 initialized entry.
                    let bytes = unsafe { core::slice::from_raw_parts(src, byte_len) };
                    post_observed = Some(entry_from_bytes(bytes));
                    true
                });
                assert_eq!(post_n, 1);
                assert_eq!(post_observed, Some(new_entry));
                assert_eq!(STATE.lock().entries.len(), 0);
                assert_eq!(page::free_count(), free_after_init);
            }
        };
        // SAFETY: Serialized test; `std::thread::scope` joins all workers before teardown
        // (including on unwind) and `with_logs_heap` resets `STATE` before freeing the arena.
        unsafe {
            with_logs_heap(flush_lock_overlap_run);
        }
    }

    #[test]
    fn flush_rejects_invalid_va_heap_boot_img_and_mmio_without_partial_leak() {
        let run = || {
            assert!(init());

            let mut expected = Vec::with_capacity(30);
            for i in 0u64..30u64 {
                let regs = make_regs(400 + i, 0x9000 + i * 8);
                let cr3 = Cr3(0xc000 + (i << 12));
                let rip = 0xffff_f80a_0000_0000 | i;
                add_with(&regs, cr3, rip, |_, _, _, _| false);
                expected.push(LogEntry {
                    regs,
                    rip,
                    cr3: cr3.0,
                    stack_data: [0; 5],
                });
            }
            assert_eq!(STATE.lock().entries.len(), 30);

            let mut world = TestWorld::new(96);
            let slat_root = world.new_slat_root();
            let slat_cr3 = TestWorld::slat_cr3(slat_root, 0x01e);
            let (guest_root_gpa, _) = world.new_guest_root(slat_root);
            let guest_cr3 = TestWorld::guest_cr3(guest_root_gpa, 0);

            // Allocate 2 valid user-RAM pages plus dedicated `heap_range`, `boot_img`, and MMIO
            // physical pages.
            let ram_page0 = world.alloc_page();
            let ram_page1 = world.alloc_page();
            let heap_page = world.alloc_page();
            let boot_page = world.alloc_page();
            let mmio_page = world.alloc_page();

            world.ram.fill_page(ram_page0, 0xA1);
            world.ram.fill_page(ram_page1, 0xA2);
            world.ram.fill_page(heap_page, 0xCC);
            world.ram.fill_page(boot_page, 0xB7);
            world.ram.fill_page(mmio_page, 0xDF);

            let gpa_ram0 = 0x0200_0000usize;
            let gpa_ram1 = 0x0200_1000usize;
            let gpa_heap = 0x0200_2000usize;
            let gpa_boot = 0x0200_3000usize;
            let gpa_mmio = 0x0200_4000usize;
            let gpa_high = 0x0200_5000usize;

            world.map_slat_4k(slat_root, gpa_ram0, (ram_page0 * PAGE_SIZE) as u64, 0x7);
            world.map_slat_4k(slat_root, gpa_ram1, (ram_page1 * PAGE_SIZE) as u64, 0x7);
            world.map_slat_4k(slat_root, gpa_heap, (heap_page * PAGE_SIZE) as u64, 0x7);
            world.map_slat_4k(slat_root, gpa_boot, (boot_page * PAGE_SIZE) as u64, 0x7);
            world.map_slat_4k(slat_root, gpa_mmio, (mmio_page * PAGE_SIZE) as u64, 0x7);
            world.map_slat_4k(slat_root, gpa_high, IDENTITY_MAP_LIMIT, 0x7);

            // Helper to map `[page0_gpa, page1_gpa]` at a two-page VA slot.
            let mut map_two_page_slot = |base_va: usize, g0: usize, g1: Option<usize>| {
                let va0 = VirtAddr(base_va as u64);
                let pml4_hpa = world.guest_table_hpa_page(guest_root_gpa);
                let pdpt_hpa = world.ensure_guest_child(slat_root, pml4_hpa, va0.pml4e());
                let pd_hpa = world.ensure_guest_child(slat_root, pdpt_hpa, va0.pdpte());
                let pt_hpa = world.ensure_guest_child(slat_root, pd_hpa, va0.pde());
                world
                    .ram
                    .set_entry(pt_hpa, va0.pte(), (g0 as u64) | 0x3);
                if let Some(g1_gpa) = g1 {
                    let va1 = VirtAddr((base_va + PAGE_SIZE) as u64);
                    let pdpt1 = world.ensure_guest_child(slat_root, pml4_hpa, va1.pml4e());
                    let pd1 = world.ensure_guest_child(slat_root, pdpt1, va1.pdpte());
                    let pt1 = world.ensure_guest_child(slat_root, pd1, va1.pde());
                    world
                        .ram
                        .set_entry(pt1, va1.pte(), (g1_gpa as u64) | 0x3);
                }
            };

            let valid_va = make_va(0x05, 0x01, 0x01, 0x00, 0);
            let heap_straddle_va = make_va(0x05, 0x01, 0x01, 0x10, 0);
            let boot_straddle_va = make_va(0x05, 0x01, 0x01, 0x20, 0);
            let mmio_straddle_va = make_va(0x05, 0x01, 0x01, 0x30, 0);
            let unmapped_straddle_va = make_va(0x05, 0x01, 0x01, 0x40, 0);
            let high_hpa_straddle_va = make_va(0x05, 0x01, 0x01, 0x50, 0);

            map_two_page_slot(valid_va, gpa_ram0, Some(gpa_ram1));
            map_two_page_slot(heap_straddle_va, gpa_ram0, Some(gpa_heap));
            map_two_page_slot(boot_straddle_va, gpa_ram0, Some(gpa_boot));
            map_two_page_slot(mmio_straddle_va, gpa_ram0, Some(gpa_mmio));
            map_two_page_slot(unmapped_straddle_va, gpa_ram0, None);
            map_two_page_slot(high_hpa_straddle_va, gpa_ram0, Some(gpa_high));

            let ram_allow = [
                PhysGuardRange::from_start_end(
                    (ram_page0 * PAGE_SIZE) as u64,
                    ((ram_page1 + 1) * PAGE_SIZE) as u64,
                ),
                // Include `boot_page` in usable RAM to prove `boot_img` still overrides `ram_ranges`.
                PhysGuardRange::from_start_end(
                    (boot_page * PAGE_SIZE) as u64,
                    ((boot_page + 1) * PAGE_SIZE) as u64,
                ),
            ];
            let guard = PhysMemGuard {
                heap_range: PhysGuardRange::from_start_end(
                    (heap_page * PAGE_SIZE) as u64,
                    ((heap_page + 1) * PAGE_SIZE) as u64,
                ),
                boot_img: PhysGuardRange::from_start_end(
                    (boot_page * PAGE_SIZE) as u64,
                    ((boot_page + 1) * PAGE_SIZE) as u64,
                ),
                ram_ranges: Some(&ram_allow),
            };

            // Every disallowed or invalid range (30 entries = 5,520 bytes > 4 KiB) must return 0,
            // leave `ram_page0` and all protected/MMIO pages untouched (no partial leak), and
            // preserve all 30 entries in the ring.
            for (label, bad_va) in [
                ("heap_straddle", heap_straddle_va),
                ("boot_straddle", boot_straddle_va),
                ("mmio_straddle", mmio_straddle_va),
                ("unmapped_straddle", unmapped_straddle_va),
                ("high_hpa_straddle", high_hpa_straddle_va),
                ("null_va", 0usize),
                ("non_canonical", 0x0000_8000_0000_0000usize),
                ("canonical_hole_crossing", 0x0000_7FFF_FFFF_F800usize),
                ("u64_wrap", usize::MAX - 0x40),
            ] {
                let n = world.with_mapped(|| {
                    // SAFETY: `flush_with_slat_and_guard` rejects invalid/disallowed ranges
                    // before writing any bytes.
                    unsafe { flush_with_slat_and_guard(guest_cr3, slat_cr3, bad_va, 30, guard) }
                });
                assert_eq!(n, 0, "{label} must fail closed with 0");
                assert_eq!(
                    world.ram.read_vec(ram_page0 * PAGE_SIZE, PAGE_SIZE),
                    vec![0xA1; PAGE_SIZE],
                    "prefix page must not be partially overwritten on {label}"
                );
                assert_eq!(STATE.lock().entries.as_slice(), expected.as_slice());
            }

            // Empty configured RAM map fails closed even on otherwise valid RAM.
            let empty_guard = PhysMemGuard {
                ram_ranges: Some(&[]),
                ..guard
            };
            let empty_n = world.with_mapped(|| {
                // SAFETY: Empty RAM map fails upfront before writing.
                unsafe { flush_with_slat_and_guard(guest_cr3, slat_cr3, valid_va, 30, empty_guard) }
            });
            assert_eq!(empty_n, 0);
            assert_eq!(
                world.ram.read_vec(ram_page0 * PAGE_SIZE, PAGE_SIZE),
                vec![0xA1; PAGE_SIZE]
            );
            assert_eq!(STATE.lock().entries.as_slice(), expected.as_slice());

            // Real public `logs::flush` rejects null/non-canonical/hole-crossing VAs upfront
            // before reading `arch::slat_cr3` while retaining the ring intact.
            for bad_public_va in [
                0usize,
                0x0000_8000_0000_0000usize,
                0x0000_7FFF_FFFF_F800usize,
                usize::MAX - 0x40,
            ] {
                // SAFETY: Upfront VA validation fails before calling `arch::slat_cr3`.
                assert_eq!(unsafe { flush(guest_cr3, bad_public_va, 30) }, 0);
                assert_eq!(STATE.lock().entries.as_slice(), expected.as_slice());
            }

            // Protected and MMIO canaries stayed completely untouched across all failed flushes.
            assert_eq!(
                world.ram.read_vec(heap_page * PAGE_SIZE, PAGE_SIZE),
                vec![0xCC; PAGE_SIZE]
            );
            assert_eq!(
                world.ram.read_vec(boot_page * PAGE_SIZE, PAGE_SIZE),
                vec![0xB7; PAGE_SIZE]
            );
            assert_eq!(
                world.ram.read_vec(mmio_page * PAGE_SIZE, PAGE_SIZE),
                vec![0xDF; PAGE_SIZE]
            );

            // Finally, a valid flush to normal user RAM succeeds and drains the ring cleanly.
            let ok_n = world.with_mapped(|| {
                // SAFETY: Both pages of `valid_va` lie inside `guard.ram_ranges`.
                unsafe { flush_with_slat_and_guard(guest_cr3, slat_cr3, valid_va, 30, guard) }
            });
            assert_eq!(ok_n, 30);
            assert_eq!(STATE.lock().entries.len(), 0);
            let mut expected_bytes = Vec::with_capacity(30 * size_of::<LogEntry>());
            for e in &expected {
                expected_bytes.extend_from_slice(&entry_to_bytes(e));
            }
            assert_eq!(
                world.read_region(&[ram_page0, ram_page1], 0, expected_bytes.len()),
                expected_bytes
            );
        };
        // SAFETY: Serialized single-threaded test; fixture resets `STATE` before arena teardown.
        unsafe {
            with_logs_heap(run);
        }
    }
}
