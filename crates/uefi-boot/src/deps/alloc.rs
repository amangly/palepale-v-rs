//! UEFI Boot Services pool global allocator (`AllocatePool` / `FreePool`).
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/deps/cstd_crt.cpp` (`malloc`, `free`,
//!   `operator new`, `operator delete`)
//! - `docs/PORTING.md` §3.6, §5 #70
//!
//! # Alignment & Provenance Design
//!
//! UEFI `BootServices::AllocatePool` only guarantees 8-byte alignment, whereas
//! Rust [`core::alloc::GlobalAlloc`] callers may request arbitrary power-of-two
//! alignments (including `align > 8`, such as 16, 64, 256, or 4096).
//!
//! [`UefiPoolAllocator`] uses a uniform alignment-preserving header layout:
//! - Computes `effective_align = layout.align().max(align_of::<*mut u8>())`.
//! - Allocates `raw_size = layout.size() + size_of::<*mut u8>() + (effective_align - 1)`
//!   bytes via `AllocatePool(MEMORY_TYPE_LOADER_DATA, raw_size, &mut raw)`.
//! - Advances `raw` via provenance-preserving pointer arithmetic (`raw.add(delta)`)
//!   to the first `effective_align`-aligned address at offset `delta >= size_of::<*mut u8>()`.
//! - Stores the exact original `raw: *mut u8` (with full provenance) in the
//!   aligned header slot immediately before the returned `user_ptr`
//!   (`user_ptr.sub(size_of::<*mut u8>())`).
//! - On deallocation, reads the saved `raw` pointer from `ptr.sub(size_of::<*mut u8>())`
//!   and passes it verbatim to `FreePool`.
//!
//! # Boot-Stage Separation (`docs/PORTING.md` §3.6)
//!
//! Heap allocation via UEFI Boot Services is valid ONLY before
//! `ExitBootServices`. Before `crate::efi::init_tables` or after
//! `crate::efi::mark_boot_services_exited`, `crate::efi::boot_services()` is
//! null: [`UefiPoolAllocator::alloc`] returns null cleanly and
//! [`UefiPoolAllocator::dealloc`] returns without dereferencing null.

use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;
use core::mem::{align_of, size_of};
use core::ptr;

use crate::efi::raw::{BootServices, MEMORY_TYPE_LOADER_DATA};
use crate::efi::status::EfiStatus;

const PTR_SIZE: usize = size_of::<*mut u8>();
const PTR_ALIGN: usize = align_of::<*mut u8>();

const _: () = {
    assert!(PTR_SIZE > 0);
    assert!(PTR_ALIGN.is_power_of_two());
    assert!(PTR_SIZE % PTR_ALIGN == 0);
};

/// Computes `(raw_size, effective_align)` for an allocation of `(size, align)`.
///
/// Returns `None` if `size == 0`, `align` is not a power of two, overhead/size
/// addition overflows `usize`, or `raw_size` would exceed `isize::MAX as usize`
/// (Rust's maximum single-object allocation extent).
#[must_use]
#[inline]
const fn compute_raw_alloc_size(size: usize, align: usize) -> Option<(usize, usize)> {
    if size == 0 || !align.is_power_of_two() {
        return None;
    }

    let effective_align = if align > PTR_ALIGN { align } else { PTR_ALIGN };
    let align_mask = effective_align - 1;

    let Some(overhead) = PTR_SIZE.checked_add(align_mask) else {
        return None;
    };
    let Some(raw_size) = size.checked_add(overhead) else {
        return None;
    };
    if raw_size > isize::MAX as usize {
        return None;
    }

    Some((raw_size, effective_align))
}

/// Injectable alignment-preserving pool allocation core shared by
/// [`UefiPoolAllocator`] and host/Miri unit tests.
///
/// Requests `MEMORY_TYPE_LOADER_DATA` from `allocate_pool` with enough slack
/// for an aligned raw-pointer header slot immediately preceding the returned
/// user pointer. Returns null cleanly without calling `allocate_pool` if
/// `layout.size() == 0` or size arithmetic overflows; returns null if
/// `allocate_pool` reports an error status or null pointer. If `allocate_pool`
/// returns a non-null address whose `[raw, raw + raw_size)` range wraps
/// `usize::MAX`, frees `raw` via `free_pool` and returns null.
///
/// # Safety
/// - When `allocate_pool(pool_type, raw_size, out_buf)` returns a non-error
///   [`EfiStatus`] and writes a non-null pointer `raw` to `*out_buf` whose
///   `[raw, raw + raw_size)` range does not wrap `usize::MAX`, `raw` must point
///   to a valid, uniquely owned, writable allocation of at least `raw_size`
///   contiguous bytes carrying valid write provenance.
/// - `free_pool(buf)` must safely release a raw pointer previously returned by
///   `allocate_pool`.
pub unsafe fn alloc_with<A, F>(
    layout: Layout,
    mut allocate_pool: A,
    mut free_pool: F,
) -> *mut u8
where
    A: FnMut(u32, usize, *mut *mut c_void) -> EfiStatus,
    F: FnMut(*mut c_void) -> EfiStatus,
{
    let Some((raw_size, effective_align)) =
        compute_raw_alloc_size(layout.size(), layout.align())
    else {
        return ptr::null_mut();
    };

    let mut raw_void: *mut c_void = ptr::null_mut();
    let status = allocate_pool(MEMORY_TYPE_LOADER_DATA, raw_size, &mut raw_void);
    if !status.is_ok() || raw_void.is_null() {
        return ptr::null_mut();
    }

    let raw = raw_void.cast::<u8>();
    let raw_addr = raw.addr();
    if raw_addr.checked_add(raw_size).is_none() {
        let _ = free_pool(raw_void);
        return ptr::null_mut();
    }

    let align_mask = effective_align - 1;
    let min_user_addr = raw_addr + PTR_SIZE;
    let rem = min_user_addr & align_mask;
    let pad = if rem == 0 { 0 } else { effective_align - rem };
    let delta = PTR_SIZE + pad;

    // SAFETY:
    // - `raw` is a valid non-null allocation of at least `raw_size` bytes
    //   (`raw_size <= isize::MAX as usize`) that does not wrap `usize::MAX`.
    // - `PTR_SIZE <= delta <= PTR_SIZE + (effective_align - 1) <= raw_size - layout.size()`,
    //   so `user_ptr = raw.add(delta)` lies inside `[raw, raw + raw_size)` with
    //   room for `layout.size()` bytes and retains `raw`'s provenance.
    // - `header_ptr = user_ptr.sub(PTR_SIZE)` equals `raw.add(delta - PTR_SIZE)`,
    //   lies strictly inside `[raw, user_ptr)`, and is aligned to `PTR_ALIGN`
    //   because `user_ptr` is aligned to `effective_align >= PTR_ALIGN` (both
    //   powers of two) and `PTR_SIZE % PTR_ALIGN == 0`.
    unsafe {
        let user_ptr = raw.add(delta);
        let header_ptr = user_ptr.sub(PTR_SIZE).cast::<*mut u8>();
        header_ptr.write(raw);
        user_ptr
    }
}

/// Injectable alignment-preserving pool deallocation core shared by
/// [`UefiPoolAllocator`] and host/Miri unit tests.
///
/// No-ops cleanly if `ptr` is null. Otherwise reads the original raw pool
/// pointer from the header slot immediately before `ptr` and forwards it to
/// `free_pool`.
///
/// # Safety
/// - If `ptr` is non-null, it must have been returned by [`alloc_with`] (with a
///   compatible `free_pool`), must not have been freed already, and must carry
///   provenance valid for reading the header slot at `ptr.sub(size_of::<*mut u8>())`.
pub unsafe fn dealloc_with<F>(ptr: *mut u8, mut free_pool: F)
where
    F: FnMut(*mut c_void) -> EfiStatus,
{
    if ptr.is_null() {
        return;
    }

    // SAFETY: Caller guarantees non-null `ptr` came from `alloc_with`, so
    // `ptr.sub(PTR_SIZE)` is aligned to `PTR_ALIGN`, lies inside the same pool
    // allocation, and holds the initialized original `raw` pointer.
    let raw = unsafe { ptr.sub(PTR_SIZE).cast::<*mut u8>().read() };
    let _ = free_pool(raw.cast::<c_void>());
}

/// Allocates memory using an explicit nullable UEFI `BootServices` pointer.
///
/// Returns null safely if `bs` is null, `layout.size() == 0`, size arithmetic
/// overflows, or `AllocatePool` fails.
///
/// # Safety
/// - If `bs` is non-null, it must point to a valid, live UEFI `BootServices`
///   table (pre-`ExitBootServices`, single-core BSP or serialized context) with
///   valid `allocate_pool` and `free_pool` function pointers.
pub unsafe fn alloc_from_boot_services(bs: *mut BootServices, layout: Layout) -> *mut u8 {
    if bs.is_null() {
        return ptr::null_mut();
    }

    // SAFETY: Caller guarantees `bs` is a valid, live UEFI `BootServices` table.
    let (alloc_fn, free_fn) = unsafe { ((*bs).allocate_pool, (*bs).free_pool) };
    // SAFETY: `alloc_fn` and `free_fn` belong to a live UEFI `BootServices` table.
    unsafe {
        alloc_with(
            layout,
            |pool_type, size, buf| {
                // SAFETY: Forwarded from the caller's live `BootServices` contract.
                alloc_fn(pool_type, size, buf)
            },
            |buf| {
                // SAFETY: Forwarded from the caller's live `BootServices` contract.
                free_fn(buf)
            },
        )
    }
}

/// Deallocates a pointer previously returned by [`UefiPoolAllocator`] /
/// [`alloc_from_boot_services`] using an explicit nullable UEFI `BootServices`
/// pointer.
///
/// No-ops cleanly if either `ptr` or `bs` is null (never dereferencing `ptr`
/// when `bs` is null).
///
/// # Safety
/// - If both `ptr` and `bs` are non-null, `ptr` must have been returned by this
///   allocator and not yet freed, and `bs` must point to a valid, live UEFI
///   `BootServices` table (pre-`ExitBootServices`) with a valid `free_pool`
///   function pointer.
pub unsafe fn dealloc_from_boot_services(bs: *mut BootServices, ptr: *mut u8) {
    if ptr.is_null() || bs.is_null() {
        return;
    }

    // SAFETY: Caller guarantees `bs` is a valid, live UEFI `BootServices` table.
    let free_fn = unsafe { (*bs).free_pool };
    // SAFETY: Caller guarantees `ptr` came from this allocator and `free_fn` is valid.
    unsafe {
        dealloc_with(ptr, |buf| {
            // SAFETY: Forwarded from the caller's live `BootServices` contract.
            free_fn(buf)
        });
    }
}

/// UEFI Boot Services pool allocator implementing [`core::alloc::GlobalAlloc`].
///
/// Mechanical Rust counterpart to `cstd::crt::{malloc, free}` and global
/// `operator new` / `operator delete` (`uefi-boot/src/deps/cstd_crt.cpp`).
#[derive(Debug, Default, Clone, Copy)]
pub struct UefiPoolAllocator;

// SAFETY: Delegates to `alloc_from_boot_services` / `dealloc_from_boot_services`
// backed by UEFI `BootServices::{AllocatePool, FreePool}` with a uniform
// alignment-preserving header valid for arbitrary power-of-two `Layout::align()`.
unsafe impl GlobalAlloc for UefiPoolAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `crate::efi::boot_services()` is either null or a valid live
        // UEFI `BootServices` table established by `crate::efi::init_tables`
        // (and cleared by `crate::efi::mark_boot_services_exited`).
        unsafe { alloc_from_boot_services(crate::efi::boot_services(), layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        // SAFETY: Caller upholds the `GlobalAlloc::dealloc` contract, and
        // `crate::efi::boot_services()` is either null or a valid live UEFI
        // `BootServices` table.
        unsafe { dealloc_from_boot_services(crate::efi::boot_services(), ptr) }
    }
}

#[cfg(all(not(test), target_os = "uefi"))]
#[global_allocator]
static ALLOCATOR: UefiPoolAllocator = UefiPoolAllocator;

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::alloc::{alloc as std_alloc, dealloc as std_dealloc};
    use self::std::cell::RefCell;
    use self::std::vec::Vec;
    use super::*;
    use core::hint::black_box;
    use core::slice;

    struct PoolEntry {
        backing_ptr: *mut u8,
        backing_layout: Layout,
        returned_raw: *mut u8,
        requested_size: usize,
        pool_type: u32,
        freed: bool,
    }

    struct MockPoolInner {
        misalign: usize,
        entries: Vec<PoolEntry>,
        alloc_calls: usize,
        free_calls: usize,
        unexpected_frees: usize,
        double_frees: usize,
    }

    struct MockPool {
        inner: RefCell<MockPoolInner>,
    }

    impl MockPool {
        fn new(misalign: usize) -> Self {
            assert!(misalign < 16);
            Self {
                inner: RefCell::new(MockPoolInner {
                    misalign,
                    entries: Vec::new(),
                    alloc_calls: 0,
                    free_calls: 0,
                    unexpected_frees: 0,
                    double_frees: 0,
                }),
            }
        }

        fn set_misalign(&self, misalign: usize) {
            assert!(misalign < 16);
            self.inner.borrow_mut().misalign = misalign;
        }

        fn allocate_pool(
            &self,
            pool_type: u32,
            size: usize,
            out_buf: *mut *mut c_void,
        ) -> EfiStatus {
            let mut inner = self.inner.borrow_mut();
            inner.alloc_calls += 1;

            let backing_size = size
                .checked_add(inner.misalign)
                .expect("test backing size overflow");
            let backing_layout = Layout::from_size_align(backing_size.max(1), 16).unwrap();
            // SAFETY: `backing_layout.size() >= 1` and alignment is 16.
            let backing_ptr = unsafe { std_alloc(backing_layout) };
            assert!(!backing_ptr.is_null(), "host allocator returned null");
            assert_eq!(backing_ptr.addr() % 16, 0);

            // Poison the entire backing allocation so uninitialized reads or
            // stale header bytes are immediately caught.
            // SAFETY: `backing_ptr` is valid for writes of `backing_size` bytes.
            unsafe {
                ptr::write_bytes(backing_ptr, 0xCC, backing_size);
            }

            // SAFETY: `inner.misalign <= backing_size`, within the same allocation.
            let returned_raw = unsafe { backing_ptr.add(inner.misalign) };
            assert_eq!(returned_raw.addr() % 16, inner.misalign);
            assert_eq!(returned_raw.addr() % 8, inner.misalign % 8);

            // SAFETY: Caller supplies a valid writable out-parameter.
            unsafe {
                out_buf.write(returned_raw.cast::<c_void>());
            }

            inner.entries.push(PoolEntry {
                backing_ptr,
                backing_layout,
                returned_raw,
                requested_size: size,
                pool_type,
                freed: false,
            });
            EfiStatus::SUCCESS
        }

        fn free_pool(&self, buf: *mut c_void) -> EfiStatus {
            let mut inner = self.inner.borrow_mut();
            inner.free_calls += 1;
            let raw = buf.cast::<u8>();

            if let Some(entry) = inner
                .entries
                .iter_mut()
                .find(|e| !e.freed && ptr::eq(e.returned_raw, raw))
            {
                entry.freed = true;
                let backing_ptr = entry.backing_ptr;
                let backing_layout = entry.backing_layout;
                // SAFETY: `backing_ptr` was allocated via `std_alloc(backing_layout)`
                // and is freed exactly once.
                unsafe {
                    std_dealloc(backing_ptr, backing_layout);
                }
                return EfiStatus::SUCCESS;
            }

            if inner.entries.iter().any(|e| ptr::eq(e.returned_raw, raw)) {
                inner.double_frees += 1;
            } else {
                inner.unexpected_frees += 1;
            }
            EfiStatus::ABORTED
        }

        fn last_raw_and_size(&self) -> (*mut u8, usize) {
            let inner = self.inner.borrow();
            let entry = inner.entries.last().expect("expected pool entry");
            (entry.returned_raw, entry.requested_size)
        }

        fn alloc_calls(&self) -> usize {
            self.inner.borrow().alloc_calls
        }

        fn free_calls(&self) -> usize {
            self.inner.borrow().free_calls
        }

        fn assert_clean(&self) {
            let inner = self.inner.borrow();
            assert_eq!(inner.unexpected_frees, 0, "unexpected raw pointer freed");
            assert_eq!(inner.double_frees, 0, "double free detected");
            assert_eq!(inner.alloc_calls, inner.free_calls, "leaked pool allocation");
            for entry in &inner.entries {
                assert!(entry.freed, "unfreed pool entry");
                assert_eq!(entry.pool_type, MEMORY_TYPE_LOADER_DATA);
            }
        }
    }

    impl Drop for MockPool {
        fn drop(&mut self) {
            // Reclaim any unfreed backing blocks on test failure without panicking.
            let inner = self.inner.get_mut();
            for entry in &mut inner.entries {
                if !entry.freed {
                    entry.freed = true;
                    // SAFETY: `backing_ptr` came from `std_alloc(backing_layout)`.
                    unsafe {
                        std_dealloc(entry.backing_ptr, entry.backing_layout);
                    }
                }
            }
        }
    }

    #[test]
    fn alignments_1_through_4096_across_all_misaligned_bases() {
        let aligns = [1usize, 2, 4, 8, 16, 32, 64, 256, 4096];
        let sizes = [1usize, 3, 7, 8, 13, 64, 257];
        // Covers every mod-8 residue (+0..+7) plus worst-case mod-16 offsets (+8, +9, +15).
        let misaligns = [0usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15];

        let pool = MockPool::new(0);
        for &misalign in &misaligns {
            pool.set_misalign(misalign);
            for &align in &aligns {
                for &size in &sizes {
                    let layout = Layout::from_size_align(size, align).unwrap();
                    // SAFETY: `MockPool` returns valid owned allocations of the requested size.
                    let user_ptr = unsafe {
                        alloc_with(
                            layout,
                            |ty, sz, out| pool.allocate_pool(ty, sz, out),
                            |buf| pool.free_pool(buf),
                        )
                    };
                    assert!(!user_ptr.is_null());
                    assert_eq!(user_ptr.addr() % align, 0);
                    assert_eq!(user_ptr.addr() % PTR_ALIGN, 0);

                    let (raw, raw_size) = pool.last_raw_and_size();
                    assert!(user_ptr.addr() >= raw.addr() + PTR_SIZE);
                    assert!(user_ptr.addr() + size <= raw.addr() + raw_size);

                    // Write a deterministic non-constant byte pattern across the full payload.
                    // SAFETY: `[user_ptr, user_ptr + size)` is uniquely owned and writable.
                    unsafe {
                        let buf = slice::from_raw_parts_mut(user_ptr, size);
                        for (i, byte) in buf.iter_mut().enumerate() {
                            *byte = ((i.wrapping_mul(31) ^ align ^ misalign) & 0xFF) as u8;
                        }
                    }

                    // Verify the full payload reads back identically.
                    // SAFETY: All `size` bytes at `user_ptr` were just initialized above.
                    unsafe {
                        let buf = slice::from_raw_parts(user_ptr, size);
                        for (i, &byte) in buf.iter().enumerate() {
                            let expected = ((i.wrapping_mul(31) ^ align ^ misalign) & 0xFF) as u8;
                            assert_eq!(byte, expected);
                        }
                    }

                    // Verify header immediately before `user_ptr` remained intact and exact.
                    // SAFETY: `user_ptr.sub(PTR_SIZE)` is the aligned header slot inside `raw`.
                    let saved_raw = unsafe { user_ptr.sub(PTR_SIZE).cast::<*mut u8>().read() };
                    assert!(ptr::eq(saved_raw, raw));

                    // SAFETY: `user_ptr` was returned by `alloc_with` on `pool`.
                    unsafe {
                        dealloc_with(user_ptr, |buf| pool.free_pool(buf));
                    }
                }
            }
        }
        pool.assert_clean();
    }

    #[test]
    fn concurrent_live_allocations_preserve_distinct_payloads_and_headers() {
        let pool = MockPool::new(3);
        let specs: &[(usize, usize, usize, u8)] = &[
            (1, 17, 1, 0x11),
            (8, 32, 5, 0x22),
            (16, 48, 9, 0x33),
            (64, 129, 7, 0x44),
            (256, 300, 2, 0x55),
            (4096, 512, 6, 0x66),
        ];

        let mut live: Vec<(*mut u8, Layout, u8)> = Vec::new();
        for &(align, size, misalign, fill) in specs {
            pool.set_misalign(misalign);
            let layout = Layout::from_size_align(size, align).unwrap();
            // SAFETY: `MockPool` returns valid uniquely owned allocations.
            let p = unsafe {
                alloc_with(
                    layout,
                    |ty, sz, out| pool.allocate_pool(ty, sz, out),
                    |buf| pool.free_pool(buf),
                )
            };
            assert!(!p.is_null());
            assert_eq!(p.addr() % align, 0);
            // SAFETY: `[p, p + size)` is uniquely owned and writable.
            unsafe {
                ptr::write_bytes(p, fill, size);
            }
            live.push((p, layout, fill));
        }

        // Verify all payloads remain uncorrupted while every block is simultaneously live.
        for &(p, layout, fill) in &live {
            // SAFETY: Each live block is disjoint and initialized with `fill`.
            let bytes = unsafe { slice::from_raw_parts(p, layout.size()) };
            assert!(bytes.iter().all(|&b| b == fill));
        }

        // Free in reverse order and assert every original raw pointer matched.
        while let Some((p, _layout, _fill)) = live.pop() {
            // SAFETY: `p` was allocated from `pool` and has not been freed yet.
            unsafe {
                dealloc_with(p, |buf| pool.free_pool(buf));
            }
        }
        pool.assert_clean();
    }

    #[test]
    fn zero_size_and_overflow_layouts_return_null_without_calling_pool() {
        // Direct arithmetic boundary checks, including `usize::MAX` and non-power-of-two aligns.
        assert_eq!(compute_raw_alloc_size(0, 1), None);
        assert_eq!(compute_raw_alloc_size(0, 8), None);
        assert_eq!(compute_raw_alloc_size(0, 4096), None);
        assert_eq!(compute_raw_alloc_size(usize::MAX, 1), None);
        assert_eq!(compute_raw_alloc_size(usize::MAX, 8), None);
        assert_eq!(compute_raw_alloc_size(usize::MAX, 4096), None);
        assert_eq!(compute_raw_alloc_size(usize::MAX - PTR_SIZE + 1, 1), None);
        assert_eq!(compute_raw_alloc_size(isize::MAX as usize, 1), None);
        assert_eq!(compute_raw_alloc_size(isize::MAX as usize, 8), None);
        assert_eq!(
            compute_raw_alloc_size((isize::MAX as usize) - 4095, 4096),
            None
        );
        assert_eq!(compute_raw_alloc_size(16, 0), None);
        assert_eq!(compute_raw_alloc_size(16, 3), None);
        assert_eq!(compute_raw_alloc_size(16, 6), None);

        // Positive boundary controls: exact maximum representable `raw_size == isize::MAX`.
        let min_overhead = PTR_SIZE + (PTR_ALIGN - 1);
        assert_eq!(
            compute_raw_alloc_size((isize::MAX as usize) - min_overhead, 1),
            Some((isize::MAX as usize, PTR_ALIGN))
        );
        assert_eq!(
            compute_raw_alloc_size((isize::MAX as usize) - min_overhead + 1, 1),
            None
        );
        assert_eq!(
            compute_raw_alloc_size(1, 1),
            Some((1 + min_overhead, PTR_ALIGN))
        );

        let pool = MockPool::new(0);
        let rejected_layouts = [
            Layout::from_size_align(0, 1).unwrap(),
            Layout::from_size_align(0, 8).unwrap(),
            Layout::from_size_align(0, 4096).unwrap(),
            Layout::from_size_align(isize::MAX as usize, 1).unwrap(),
            Layout::from_size_align((isize::MAX as usize) - 4095, 4096).unwrap(),
        ];

        for layout in rejected_layouts {
            // SAFETY: Closures are never expected to be called for rejected layouts.
            let p = unsafe {
                alloc_with(
                    layout,
                    |ty, sz, out| pool.allocate_pool(ty, sz, out),
                    |buf| pool.free_pool(buf),
                )
            };
            assert!(p.is_null());
        }

        assert_eq!(pool.alloc_calls(), 0);
        assert_eq!(pool.free_calls(), 0);
        pool.assert_clean();
    }

    #[test]
    fn allocate_pool_error_null_buffer_warning_and_wrap_handling() {
        let layout = Layout::from_size_align(32, 16).unwrap();

        // 1. Error status must reject even if `allocate_pool` writes a non-null sentinel.
        let mut sentinel_buf = [0xAAu8; 128];
        let sentinel_ptr = sentinel_buf.as_mut_ptr().cast::<c_void>();
        let mut free_calls = 0usize;
        // SAFETY: `alloc_with` must ignore `out_buf` on error status.
        let err_res = unsafe {
            alloc_with(
                layout,
                |pool_type, _size, out| {
                    assert_eq!(pool_type, MEMORY_TYPE_LOADER_DATA);
                    // SAFETY: `out` is a valid writable out-parameter.
                    out.write(sentinel_ptr);
                    EfiStatus::OUT_OF_RESOURCES
                },
                |_buf| {
                    free_calls += 1;
                    EfiStatus::SUCCESS
                },
            )
        };
        assert!(err_res.is_null());
        assert_eq!(free_calls, 0);
        assert!(sentinel_buf.iter().all(|&b| b == 0xAA));

        // 2. Success status with null buffer must return null without calling `free_pool`.
        // SAFETY: Null buffer is rejected before any pointer arithmetic or dereference.
        let null_res = unsafe {
            alloc_with(
                layout,
                |_pool_type, _size, out| {
                    // SAFETY: `out` is a valid writable out-parameter.
                    out.write(ptr::null_mut());
                    EfiStatus::SUCCESS
                },
                |_buf| {
                    free_calls += 1;
                    EfiStatus::SUCCESS
                },
            )
        };
        assert!(null_res.is_null());
        assert_eq!(free_calls, 0);

        // 3. Non-error UEFI warning status (`is_ok() == true`) succeeds normally.
        let pool = MockPool::new(5);
        // SAFETY: `MockPool` supplies a valid allocation; warning status is non-error.
        let warn_ptr = unsafe {
            alloc_with(
                layout,
                |ty, sz, out| {
                    let st = pool.allocate_pool(ty, sz, out);
                    assert!(st.is_ok());
                    EfiStatus::from_raw(1)
                },
                |buf| pool.free_pool(buf),
            )
        };
        assert!(!warn_ptr.is_null());
        assert_eq!(warn_ptr.addr() % 16, 0);
        // SAFETY: `warn_ptr` came from `alloc_with` on `pool`.
        unsafe {
            dealloc_with(warn_ptr, |buf| pool.free_pool(buf));
        }
        pool.assert_clean();

        // 4. Wrapping non-null raw pointer must roll back via `free_pool` without dereferencing.
        let wrap_raw = ptr::without_provenance_mut::<c_void>(usize::MAX - 4);
        let mut freed_wrap: *mut c_void = ptr::null_mut();
        // SAFETY: Wrapping address is detected before any dereference and passed to `free_pool`.
        let wrap_res = unsafe {
            alloc_with(
                layout,
                |_pool_type, _size, out| {
                    // SAFETY: `out` is a valid writable out-parameter.
                    out.write(wrap_raw);
                    EfiStatus::SUCCESS
                },
                |buf| {
                    freed_wrap = buf;
                    EfiStatus::SUCCESS
                },
            )
        };
        assert!(wrap_res.is_null());
        assert!(ptr::eq(freed_wrap, wrap_raw));
    }

    #[test]
    fn dealloc_with_null_pointer_is_noop() {
        let mut free_calls = 0usize;
        // SAFETY: Null pointer deallocation is explicitly a safe no-op.
        unsafe {
            dealloc_with(ptr::null_mut(), |_buf| {
                free_calls += 1;
                EfiStatus::SUCCESS
            });
        }
        assert_eq!(free_calls, 0);
    }

    #[test]
    fn null_boot_services_rejected_safely_and_global_alloc_retained() {
        let layout = Layout::from_size_align(64, 16).unwrap();

        // SAFETY: Null `BootServices` table pointer is safely rejected without dereference.
        let p = unsafe { alloc_from_boot_services(ptr::null_mut(), layout) };
        assert!(p.is_null());

        // SAFETY: Null `BootServices` returns before reading `ptr` or its header slot,
        // so passing a non-dereferenceable address proves the null-table guard runs first.
        unsafe {
            dealloc_from_boot_services(ptr::null_mut(), ptr::null_mut());
            dealloc_from_boot_services(ptr::null_mut(), ptr::without_provenance_mut::<u8>(0x1000));
        }

        // Retain the production `GlobalAlloc` methods without reading global `efi`
        // `SyncCell` statics during parallel host tests.
        let alloc_fn: unsafe fn(&UefiPoolAllocator, Layout) -> *mut u8 =
            <UefiPoolAllocator as GlobalAlloc>::alloc;
        let dealloc_fn: unsafe fn(&UefiPoolAllocator, *mut u8, Layout) =
            <UefiPoolAllocator as GlobalAlloc>::dealloc;
        let alloc_opaque: *const () = black_box(alloc_fn as *const ());
        let dealloc_opaque: *const () = black_box(dealloc_fn as *const ());
        assert!(!alloc_opaque.is_null());
        assert!(!dealloc_opaque.is_null());
    }
}
