//! Eight size-class free lists and bounded raw-page allocations.

use super::page;
use crate::{
    arch::defs::{PAGE_MASK, PAGE_SIZE},
    sync::SpinLock,
};
use core::{
    ptr::{self, NonNull},
    sync::atomic::{AtomicU8, Ordering},
};
use shared::heap::HVA_HEAP_PAGE_COUNT;

pub const SIZE_CLASSES: [usize; 8] = [16, 32, 64, 128, 256, 512, 1024, 2048];
pub const MAX_RAW_PAGES: usize = 63;
const SLAB: u8 = 1;
const RAW_PAGES: u8 = 2;

#[repr(C)]
struct Slot {
    next: *mut Slot,
}

struct Head(*mut Slot);
// SAFETY: access to each linked list is serialized by its bucket lock.
unsafe impl Send for Head {}

static BUCKETS: [SpinLock<Head>; 8] = [const { SpinLock::new(Head(ptr::null_mut())) }; 8];
static PAGE_TABLE: [AtomicU8; HVA_HEAP_PAGE_COUNT] =
    [const { AtomicU8::new(0) }; HVA_HEAP_PAGE_COUNT];

pub fn bucket_for(size: usize) -> Option<usize> {
    if size == 0 {
        return None;
    }
    SIZE_CLASSES.iter().position(|class| size <= *class)
}

fn partition_page(bucket: usize) -> Option<NonNull<Slot>> {
    let p = page::alloc(1)?;
    let mut head = ptr::null_mut();
    for offset in (0..PAGE_SIZE).step_by(SIZE_CLASSES[bucket]) {
        // SAFETY: a fresh exclusively owned page is partitioned into aligned non-overlapping slots.
        unsafe {
            let slot = p.as_ptr().add(offset).cast::<Slot>();
            slot.write(Slot { next: head });
            head = slot;
        }
    }
    let index = page::index_of(p.as_ptr()).expect("allocated page outside arena");
    PAGE_TABLE[index].store(SLAB | ((bucket as u8) << 2), Ordering::Release);
    NonNull::new(head)
}

/// Allocate one size-class slot (`1..=2048` bytes) or up to 63 whole pages. Not NMI-safe.
///
/// Slab slots are never guaranteed zeroed: fresh slots carry the intrusive free-list `Slot`
/// header written during page partitioning, and reused slots also retain prior caller bytes.
/// Only raw-page allocations (`> 2048` bytes) are zero-filled by `page::alloc`.
pub fn alloc(size: usize) -> Option<NonNull<u8>> {
    if size == 0 {
        return None;
    }
    if let Some(index) = bucket_for(size) {
        let mut head = BUCKETS[index].lock();
        if head.0.is_null() {
            head.0 = partition_page(index)?.as_ptr();
        }
        let slot = head.0;
        // SAFETY: the list head is a valid free slot owned under its bucket lock.
        unsafe {
            head.0 = (*slot).next;
            Some(NonNull::new_unchecked(slot.cast()))
        }
    } else {
        let count = size.checked_add(PAGE_MASK)? / PAGE_SIZE;
        if count == 0 || count > MAX_RAW_PAGES {
            return None;
        }
        let p = page::alloc(count)?;
        let index = page::index_of(p.as_ptr()).expect("allocated raw pages outside arena");
        PAGE_TABLE[index].store(RAW_PAGES | ((count as u8) << 2), Ordering::Release);
        Some(p)
    }
}

/// Return a live slab allocation; a null pointer is a no-op.
///
/// # Safety
/// `p` must be exactly the pointer returned by this allocator, exclusively owned
/// and freed once. All references and hardware accesses must have ended. Not NMI-safe.
pub unsafe fn free(p: *mut u8) {
    if p.is_null() {
        return;
    }
    let index = page::index_of(p).expect("slab free outside arena");
    let info = PAGE_TABLE[index].load(Ordering::Acquire);
    match info & 3 {
        SLAB => {
            let bucket = (info >> 2) as usize;
            assert!(bucket < SIZE_CLASSES.len());
            assert_eq!(p.addr() % SIZE_CLASSES[bucket], 0, "unaligned slab slot");
            let mut head = BUCKETS[bucket].lock();
            let slot = p.cast::<Slot>();
            // SAFETY: the caller exclusively owns this slot; its size/alignment hold Slot.
            unsafe {
                slot.write(Slot { next: head.0 });
            }
            head.0 = slot;
        }
        RAW_PAGES => {
            let count = (info >> 2) as usize;
            assert!(count != 0 && count <= MAX_RAW_PAGES);
            assert_eq!(p.addr() % PAGE_SIZE, 0, "interior raw allocation free");
            PAGE_TABLE[index].store(0, Ordering::Release);
            // SAFETY: the raw allocation header preserves the original run length; caller owns it.
            unsafe {
                page::free(p, count);
            }
        }
        _ => panic!("slab free of unmanaged page"),
    }
}

#[cfg(test)]
/// # Safety
/// No live slab allocations or concurrent allocator calls may remain, and `page::PAGE_MTX`
/// must not be held by the caller (lock order: `BUCKETS` -> `PAGE_MTX`).
pub(super) unsafe fn reset_for_test() {
    for bucket in &BUCKETS {
        bucket.lock().0 = ptr::null_mut();
    }
    for info in &PAGE_TABLE {
        info.store(0, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use page::test_support::{with_heap, with_reserved};

    #[test]
    fn all_size_classes_interior_page_lookup_and_reuse() {
        let run = || {
            for (bucket, size) in SIZE_CLASSES.into_iter().enumerate() {
                let slots = PAGE_SIZE / size + 1;
                let mut allocations = std::vec::Vec::new();
                for i in 0..slots {
                    let p = alloc(size).unwrap();
                    if i == 0 {
                        // Fresh slab slots are unzeroed: the first popped slot carries
                        // its non-null intrusive `Slot::next` link from `partition_page`.
                        // SAFETY: `p` is exclusively owned, aligned to `size >= 16 >= align_of::<Slot>()`,
                        // and holds the initialized `Slot` header written by `partition_page`.
                        let next = unsafe { (*p.as_ptr().cast::<Slot>()).next };
                        assert!(!next.is_null());
                    }
                    assert_eq!(p.as_ptr().addr() % size, 0);
                    let index = page::index_of(p.as_ptr()).unwrap();
                    assert_eq!(
                        PAGE_TABLE[index].load(Ordering::Acquire),
                        SLAB | ((bucket as u8) << 2)
                    );
                    // SAFETY: the entire slot belongs exclusively to this allocation.
                    unsafe {
                        assert_eq!(page::index_of(p.as_ptr().add(size - 1)), Some(index));
                        p.as_ptr().write_bytes(0xA0 + bucket as u8, size);
                    }
                    assert!(!allocations.contains(&p));
                    allocations.push(p);
                }
                for p in &allocations {
                    // SAFETY: all these slots are distinct, owned and no references remain.
                    unsafe {
                        free(p.as_ptr());
                    }
                }
                let p = alloc(size).unwrap();
                assert_eq!(Some(&p), allocations.last());
                // SAFETY: the freed-list linkage occupies bytes0..8; the rest remains the owner's pattern.
                unsafe {
                    assert_eq!(*p.as_ptr().add(size - 1), 0xA0 + bucket as u8);
                    free(p.as_ptr());
                }
            }
            assert_eq!(page::free_count(), 8192 - 16);
            assert!(alloc(0).is_none());
            assert_eq!(bucket_for(0), None);
            assert_eq!(
                [
                    bucket_for(1),
                    bucket_for(16),
                    bucket_for(17),
                    bucket_for(2048),
                    bucket_for(2049)
                ],
                [Some(0), Some(0), Some(1), Some(7), None]
            );
        };
        // SAFETY: serialized single-threaded test; no allocations or pointers escape the closure
        // on normal return or unwind, and no allocator access occurs outside it.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn raw_pages_all_sizes_ring_and_overflow() {
        let run = || {
            let min_raw = alloc(2049).unwrap();
            assert_eq!(min_raw.as_ptr().addr() % PAGE_SIZE, 0);
            assert_eq!(page::free_count(), 8192 - 1);
            let min_raw_index = page::index_of(min_raw.as_ptr()).unwrap();
            assert_eq!(
                PAGE_TABLE[min_raw_index].load(Ordering::Acquire),
                RAW_PAGES | (1u8 << 2)
            );
            let one_page_zeros = [0u8; PAGE_SIZE];
            // SAFETY: `min_raw` is an exclusively owned 1-page raw allocation.
            unsafe {
                assert_eq!(
                    core::slice::from_raw_parts(min_raw.as_ptr(), PAGE_SIZE),
                    &one_page_zeros
                );
                min_raw.as_ptr().write_bytes(0x55, PAGE_SIZE);
                free(min_raw.as_ptr());
            }
            assert_eq!(page::free_count(), 8192);
            assert_eq!(PAGE_TABLE[min_raw_index].load(Ordering::Acquire), 0);

            for count in 1..=63 {
                let p = alloc(count * PAGE_SIZE).unwrap();
                assert_eq!(page::free_count(), 8192 - count);
                let index = page::index_of(p.as_ptr()).unwrap();
                assert_eq!(
                    PAGE_TABLE[index].load(Ordering::Acquire),
                    RAW_PAGES | ((count as u8) << 2)
                );
                let zeros = std::vec![0u8; count * PAGE_SIZE];
                // SAFETY: the full raw-page extent is exclusively owned by this test.
                unsafe {
                    assert_eq!(
                        core::slice::from_raw_parts(p.as_ptr(), count * PAGE_SIZE),
                        &zeros
                    );
                    p.as_ptr().write_bytes(0xAA, count * PAGE_SIZE);
                    free(p.as_ptr());
                }
                assert_eq!(page::free_count(), 8192);
                assert_eq!(PAGE_TABLE[index].load(Ordering::Acquire), 0);
            }
            let ring = alloc(800 * 184).unwrap();
            assert_eq!(page::free_count(), 8192 - 36);
            // SAFETY: ring is the original, solely owned raw allocation.
            unsafe {
                free(ring.as_ptr());
            }
            assert!(alloc(MAX_RAW_PAGES * PAGE_SIZE + 1).is_none());
            assert!(alloc(64 * PAGE_SIZE).is_none());
            assert!(alloc(usize::MAX).is_none());
            assert!(alloc(usize::MAX - PAGE_MASK + 1).is_none());
            assert_eq!(page::free_count(), 8192);
        };
        // SAFETY: serialized single-threaded test; no allocations or pointers escape the closure
        // on normal return or unwind, and no allocator access occurs outside it.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn concurrent_buckets_and_raw_runs_keep_contents_intact() {
        let run = || {
            std::thread::scope(|scope| {
                for thread in 0..8u8 {
                    scope.spawn(move || {
                        for cycle in 0..32usize {
                            for size in SIZE_CLASSES.into_iter().chain([4096, 8193, 147200]) {
                                let p = alloc(size).unwrap();
                                let value = thread.wrapping_mul(31).wrapping_add(cycle as u8);
                                // SAFETY: each thread accesses only its own live allocation.
                                unsafe {
                                    p.as_ptr().write_bytes(value, size);
                                    std::thread::yield_now();
                                    assert_eq!(*p.as_ptr(), value);
                                    assert_eq!(*p.as_ptr().add(size / 2), value);
                                    assert_eq!(*p.as_ptr().add(size - 1), value);
                                    free(p.as_ptr());
                                }
                            }
                        }
                    });
                }
            });

            let assert_exact_post_join = |min_slab_pages: usize| {
                let mut slab_pages = 0usize;
                for entry in &PAGE_TABLE {
                    let info = entry.load(Ordering::Acquire);
                    match info & 3 {
                        0 => assert_eq!(info, 0),
                        SLAB => {
                            assert!(((info >> 2) as usize) < SIZE_CLASSES.len());
                            slab_pages += 1;
                        }
                        RAW_PAGES => {
                            panic!("unexpected live raw-page metadata after join: {info:#x}")
                        }
                        other => panic!("unexpected PAGE_TABLE kind after join: {other}"),
                    }
                }
                assert!(slab_pages >= min_slab_pages);
                assert_eq!(page::free_count(), HVA_HEAP_PAGE_COUNT - slab_pages);
            };

            assert_exact_post_join(SIZE_CLASSES.len());

            for size in SIZE_CLASSES {
                let mut slots = std::vec::Vec::new();
                for _ in 0..PAGE_SIZE / size * 2 {
                    let p = alloc(size).unwrap();
                    assert!(!slots.contains(&p));
                    slots.push(p);
                }
                for p in slots {
                    // SAFETY: distinct owned slots are each returned once.
                    unsafe {
                        free(p.as_ptr());
                    }
                }
            }
            assert_exact_post_join(SIZE_CLASSES.len() * 2);
            assert!(page::free_count() > 8100);
        };
        // SAFETY: serialized test; `std::thread::scope` joins all spawned workers before the
        // closure returns or unwinds, no allocations or pointers escape, and no allocator
        // access occurs outside the closure.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn slab_refill_and_raw_oom_after_exhaustion_and_cleanup() {
        let run = || {
            assert_eq!(page::free_count(), 3);

            let raw2 = alloc(2 * PAGE_SIZE).unwrap();
            let raw2_index = page::index_of(raw2.as_ptr()).unwrap();
            assert_eq!(page::free_count(), 1);
            assert!(alloc(2 * PAGE_SIZE).is_none());

            // Exhaust the last free page with bucket 7 (2048 bytes -> 2 slots per page).
            let s1 = alloc(2048).unwrap();
            let s2 = alloc(2048).unwrap();
            assert_eq!(page::free_count(), 0);

            // Slab refill OOM (both exhausted populated bucket and unpopulated bucket) and raw OOM.
            assert!(alloc(2048).is_none());
            assert!(alloc(16).is_none());
            assert!(alloc(2049).is_none());
            assert!(alloc(PAGE_SIZE).is_none());
            assert_eq!(page::free_count(), 0);

            // Freeing slab slots restores reuse even with 0 free pages remaining.
            // SAFETY: `s1` and `s2` are distinct owned 2048-byte slab slots.
            unsafe {
                free(s1.as_ptr());
                free(s2.as_ptr());
            }
            let s3 = alloc(2048).unwrap();
            // SAFETY: `s3` is an exclusively owned 2048-byte slab slot.
            unsafe {
                free(s3.as_ptr());
            }
            assert_eq!(page::free_count(), 0);

            // Freeing the raw run restores page capacity for both raw allocations and slab refills.
            // SAFETY: `raw2` is the original solely owned 2-page raw allocation.
            unsafe {
                free(raw2.as_ptr());
            }
            assert_eq!(page::free_count(), 2);
            assert_eq!(PAGE_TABLE[raw2_index].load(Ordering::Acquire), 0);

            let raw2_again = alloc(2 * PAGE_SIZE).unwrap();
            assert_eq!(page::free_count(), 0);
            // SAFETY: `raw2_again` is the original solely owned 2-page raw allocation.
            unsafe {
                free(raw2_again.as_ptr());
            }
            assert_eq!(page::free_count(), 2);

            let s0 = alloc(16).unwrap();
            assert_eq!(page::free_count(), 1);
            // SAFETY: `s0` is an exclusively owned 16-byte slab slot.
            unsafe {
                free(s0.as_ptr());
            }
            assert_eq!(page::free_count(), 1);

            let mut slab_pages = 0usize;
            for entry in &PAGE_TABLE {
                let info = entry.load(Ordering::Acquire);
                match info & 3 {
                    0 => assert_eq!(info, 0),
                    SLAB => slab_pages += 1,
                    RAW_PAGES => panic!("unexpected live raw-page metadata after cleanup"),
                    other => panic!("unexpected PAGE_TABLE kind after cleanup: {other}"),
                }
            }
            assert_eq!(slab_pages, 2);
        };
        // SAFETY: serialized single-threaded test; no allocations or pointers escape the closure
        // on normal return or unwind, and no allocator access occurs outside it.
        unsafe {
            with_reserved(HVA_HEAP_PAGE_COUNT - 3, run);
        }
    }
}
