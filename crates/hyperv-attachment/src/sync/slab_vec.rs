//! Fixed-capacity owned storage replacing the attachment's `cstd::vector`.

use crate::{arch::defs::PAGE_SIZE, mem::alloc::slab};
use core::{
    marker::PhantomData,
    mem::{align_of, size_of},
    ops::{Index, IndexMut},
    ptr::{self, NonNull},
    slice,
};

pub struct SlabVec<T> {
    pointer: NonNull<T>,
    len: usize,
    capacity: usize,
    owns: PhantomData<T>,
}
// SAFETY: ownership of initialized T values crosses threads only when T is Send.
unsafe impl<T: Send> Send for SlabVec<T> {}
// SAFETY: shared vector access exposes only shared T references; mutation requires &mut self.
unsafe impl<T: Sync> Sync for SlabVec<T> {}
impl<T> Default for SlabVec<T> {
    fn default() -> Self {
        Self::new()
    }
}
impl<T> SlabVec<T> {
    pub const fn new() -> Self {
        Self {
            pointer: NonNull::dangling(),
            len: 0,
            capacity: 0,
            owns: PhantomData,
        }
    }
    pub fn with_capacity(capacity: usize) -> Option<Self> {
        if capacity == 0 {
            return Some(Self::new());
        }
        let pointer = if size_of::<T>() == 0 {
            NonNull::dangling()
        } else {
            if align_of::<T>() > PAGE_SIZE {
                return None;
            }
            let bytes = capacity.checked_mul(size_of::<T>())?;
            if bytes > isize::MAX as usize {
                return None;
            }
            slab::alloc(bytes.max(align_of::<T>()))?.cast()
        };
        Some(Self {
            pointer,
            len: 0,
            capacity,
            owns: PhantomData,
        })
    }
    pub const fn len(&self) -> usize {
        self.len
    }
    pub const fn capacity(&self) -> usize {
        self.capacity
    }
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub const fn as_ptr(&self) -> *const T {
        self.pointer.as_ptr()
    }
    pub const fn as_mut_ptr(&mut self) -> *mut T {
        self.pointer.as_ptr()
    }
    pub fn as_slice(&self) -> &[T] {
        // SAFETY: the initialized prefix is valid/aligned; shared self excludes mutable access.
        unsafe { slice::from_raw_parts(self.pointer.as_ptr(), self.len) }
    }
    pub fn as_mut_slice(&mut self) -> &mut [T] {
        // SAFETY: exclusive self owns every initialized element; dangling empty/ZST pointers align.
        unsafe { slice::from_raw_parts_mut(self.pointer.as_ptr(), self.len) }
    }
    /// Refuse growth and return ownership of the rejected value.
    pub fn try_push(&mut self, value: T) -> Result<(), T> {
        if self.len == self.capacity {
            return Err(value);
        }
        // SAFETY: capacity reserves this uninitialized element; checked sizing bounds pointer offsets.
        unsafe {
            self.pointer.as_ptr().add(self.len).write(value);
        }
        self.len += 1;
        Ok(())
    }
    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        // SAFETY: the former last initialized element is removed from ownership before reading it.
        Some(unsafe { self.pointer.as_ptr().add(self.len).read() })
    }
    pub fn remove(&mut self, index: usize) -> T {
        assert!(index < self.len);
        // SAFETY: index is initialized; overlapping copy shifts ownership without dropping duplicates.
        unsafe {
            let p = self.pointer.as_ptr().add(index);
            let value = p.read();
            ptr::copy(p.add(1), p, self.len - index - 1);
            self.len -= 1;
            value
        }
    }
    pub fn clear(&mut self) {
        let count = self.len;
        self.len = 0;
        // SAFETY: the old initialized prefix is owned and detached before slice drop, including unwind.
        unsafe {
            ptr::drop_in_place(ptr::slice_from_raw_parts_mut(self.pointer.as_ptr(), count));
        }
    }
}
impl<T> Index<usize> for SlabVec<T> {
    type Output = T;
    fn index(&self, index: usize) -> &T {
        &self.as_slice()[index]
    }
}
impl<T> IndexMut<usize> for SlabVec<T> {
    fn index_mut(&mut self, index: usize) -> &mut T {
        &mut self.as_mut_slice()[index]
    }
}
struct Release(*mut u8);
impl Drop for Release {
    fn drop(&mut self) {
        // SAFETY: this drop guard owns the original allocation and runs after all element accesses end.
        unsafe {
            slab::free(self.0);
        }
    }
}
impl<T> Drop for SlabVec<T> {
    fn drop(&mut self) {
        let _release = Release(if self.capacity != 0 && size_of::<T>() != 0 {
            self.pointer.as_ptr().cast()
        } else {
            ptr::null_mut()
        });
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::alloc::page::{self, test_support::with_heap};
    use core::sync::atomic::{AtomicUsize, Ordering};

    fn load_counts<const N: usize>(drops: &[AtomicUsize; N]) -> [usize; N] {
        core::array::from_fn(|i| drops[i].load(Ordering::Relaxed))
    }

    #[test]
    fn fixed_capacity_order_remove_pop_and_reset() {
        let run = || {
            let mut v = SlabVec::with_capacity(3).unwrap();
            assert_eq!(v.capacity(), 3);
            assert!(v.is_empty());
            for n in [7, 11, 19] {
                v.try_push(n).unwrap();
            }
            assert_eq!(v.try_push(23), Err(23));
            assert_eq!(v.as_slice(), [7, 11, 19]);
            assert_eq!(v.remove(1), 11);
            assert_eq!(v.as_slice(), [7, 19]);
            v[0] = 31;
            assert_eq!(v.pop(), Some(19));
            assert_eq!(v.pop(), Some(31));
            assert_eq!(v.pop(), None);
            v.try_push(41).unwrap();
            v.clear();
            assert_eq!(v.len(), 0);
            assert_eq!(v.capacity(), 3);
        };
        // SAFETY: every SlabVec stays inside this callback and drops before teardown;
        // no worker threads are spawned and no heap pointer is accessed after return or unwind.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn drops_initialized_elements_exactly_once() {
        let run = || {
            #[derive(Debug)]
            struct Count<'a>(&'a AtomicUsize);
            impl Drop for Count<'_> {
                fn drop(&mut self) {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
            }
            let drops = AtomicUsize::new(0);
            {
                let mut v = SlabVec::with_capacity(3).unwrap();
                for _ in 0..3 {
                    v.try_push(Count(&drops)).unwrap();
                }
                drop(v.try_push(Count(&drops)).unwrap_err());
                assert_eq!(drops.load(Ordering::Relaxed), 1);
                drop(v.remove(0));
                assert_eq!(drops.load(Ordering::Relaxed), 2);
                v.clear();
                assert_eq!(drops.load(Ordering::Relaxed), 4);
                v.try_push(Count(&drops)).unwrap();
            }
            assert_eq!(drops.load(Ordering::Relaxed), 5);
        };
        // SAFETY: every SlabVec stays inside this callback and drops before teardown;
        // no worker threads are spawned and no heap pointer is accessed after return or unwind.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn zero_size_values_and_zero_capacity() {
        let run = || {
            #[derive(Debug)]
            struct Z;
            static DROPS: AtomicUsize = AtomicUsize::new(0);
            impl Drop for Z {
                fn drop(&mut self) {
                    DROPS.fetch_add(1, Ordering::Relaxed);
                }
            }
            DROPS.store(0, Ordering::Relaxed);
            {
                let mut v = SlabVec::<Z>::with_capacity(3).unwrap();
                for _ in 0..3 {
                    v.try_push(Z).unwrap();
                }
                assert_eq!(v.as_slice().len(), 3);
                drop(v.pop());
                assert_eq!(DROPS.load(Ordering::Relaxed), 1);
            }
            assert_eq!(DROPS.load(Ordering::Relaxed), 3);
            assert_eq!(page::free_count(), 8192);
            let mut empty = SlabVec::<u64>::new();
            assert_eq!(empty.try_push(1), Err(1));
            assert_eq!(empty.as_slice(), []);
            let big = SlabVec::<()>::with_capacity(usize::MAX).unwrap();
            assert_eq!(big.capacity(), usize::MAX);
        };
        // SAFETY: every SlabVec stays inside this callback and drops before teardown;
        // no worker threads are spawned and no heap pointer is accessed after return or unwind.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn byte_overflow_alignment_raw_limit_and_log_ring() {
        let run = || {
            #[repr(align(4096))]
            struct Aligned([u8; 4096]);
            #[repr(align(8192))]
            struct TooAligned;
            assert!(SlabVec::<u64>::with_capacity(usize::MAX).is_none());
            assert!(SlabVec::<u8>::with_capacity(usize::MAX).is_none());
            assert!(SlabVec::<[u8; 8192]>::with_capacity(32).is_none());
            assert!(SlabVec::<TooAligned>::with_capacity(1).is_some()); // aligned ZST uses dangling storage.
            #[repr(align(8192))]
            struct TooAlignedData {
                _byte: u8,
            }
            assert!(SlabVec::<TooAlignedData>::with_capacity(1).is_none());
            let mut aligned = SlabVec::<Aligned>::with_capacity(1).unwrap();
            assert_eq!(aligned.as_ptr().addr() % 4096, 0);
            aligned.try_push(Aligned([7; 4096])).ok().unwrap();
            assert_eq!(aligned[0].0[4095], 7);
            drop(aligned);
            {
                let ring = SlabVec::<shared::log::LogEntry>::with_capacity(800).unwrap();
                assert_eq!(ring.capacity(), 800);
                assert_eq!(page::free_count(), 8192 - 36);
            }
            assert_eq!(page::free_count(), 8192);
        };
        // SAFETY: every SlabVec stays inside this callback and drops before teardown;
        // no worker threads are spawned and no heap pointer is accessed after return or unwind.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn unwind_drops_rest_and_releases_raw_allocation() {
        let run = || {
            struct Panics<'a> {
                drops: &'a AtomicUsize,
                id: usize,
                _padding: [u8; 1024],
            }
            impl Drop for Panics<'_> {
                fn drop(&mut self) {
                    self.drops.fetch_add(1, Ordering::Relaxed);
                    if self.id == 1 {
                        panic!("one element panics");
                    }
                }
            }
            let drops = AtomicUsize::new(0);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut v = SlabVec::with_capacity(4).unwrap();
                for id in 0..4 {
                    assert!(
                        v.try_push(Panics {
                            drops: &drops,
                            id,
                            _padding: [0; 1024],
                        })
                        .is_ok()
                    );
                }
                drop(v);
            }));
            assert!(result.is_err());
            assert_eq!(drops.load(Ordering::Relaxed), 4);
            assert_eq!(page::free_count(), 8192);
        };
        // SAFETY: every SlabVec is owned inside this callback and drops during caught unwind
        // before teardown; no worker threads are spawned and no heap pointer escapes.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn checked_mul_wrap_witnesses_and_isize_max_boundary() {
        let run = || {
            assert_eq!(size_of::<u64>(), 8);
            let before = page::free_count();
            assert_eq!(before, 8192);
            // Small wrapped byte-size witnesses: without checked_mul these wrap to 0 and 8.
            assert!(SlabVec::<u64>::with_capacity(usize::MAX / 8 + 1).is_none());
            assert!(SlabVec::<u64>::with_capacity(usize::MAX / 8 + 2).is_none());
            assert!(SlabVec::<u8>::with_capacity(isize::MAX as usize + 1).is_none());
            assert_eq!(page::free_count(), before);
        };
        // SAFETY: no allocations escape this callback; all rejected capacities allocate nothing
        // and no worker threads are spawned.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn direct_clear_panic_owned_and_retained_reuse() {
        struct PanicOnId<'a, const N: usize> {
            drops: &'a [AtomicUsize; N],
            id: usize,
            panic_id: usize,
        }
        impl<const N: usize> Drop for PanicOnId<'_, N> {
            fn drop(&mut self) {
                self.drops[self.id].fetch_add(1, Ordering::Relaxed);
                if self.id == self.panic_id {
                    panic!("element {} panics during clear", self.id);
                }
            }
        }
        assert!(size_of::<PanicOnId<'_, 6>>() * 6 <= 2048);

        let run = || {
            // Case 1: vector owned inside catch_unwind; direct clear() panics and outer
            // SlabVec::drop runs during unwind without double-dropping or leaking its slot.
            let drops = [const { AtomicUsize::new(0) }; 6];
            let owned_addr = AtomicUsize::new(0);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut v = SlabVec::<PanicOnId<'_, 6>>::with_capacity(6).unwrap();
                owned_addr.store(v.as_ptr().addr(), Ordering::Relaxed);
                for id in 0..4 {
                    assert!(
                        v.try_push(PanicOnId {
                            drops: &drops,
                            id,
                            panic_id: 1,
                        })
                        .is_ok()
                    );
                }
                v.clear();
            }));
            assert!(result.is_err());
            assert_eq!(load_counts(&drops), [1, 1, 1, 1, 0, 0]);
            let reused = SlabVec::<PanicOnId<'_, 6>>::with_capacity(6).unwrap();
            assert_eq!(reused.as_ptr().addr(), owned_addr.load(Ordering::Relaxed));
            drop(reused);

            // Case 2: vector retained outside catch_unwind; direct clear() panics, leaving
            // len == 0 and capacity unchanged so subsequent pushes and final drop only touch
            // the newly pushed elements.
            let retained_drops = [const { AtomicUsize::new(0) }; 6];
            let mut v = SlabVec::<PanicOnId<'_, 6>>::with_capacity(6).unwrap();
            let addr_before = v.as_ptr().addr();
            for id in 0..4 {
                assert!(
                    v.try_push(PanicOnId {
                        drops: &retained_drops,
                        id,
                        panic_id: 1,
                    })
                    .is_ok()
                );
            }
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                v.clear();
            }));
            assert!(result.is_err());
            assert_eq!(load_counts(&retained_drops), [1, 1, 1, 1, 0, 0]);
            assert_eq!(v.len(), 0);
            assert!(v.is_empty());
            assert_eq!(v.capacity(), 6);
            assert!(v.as_slice().is_empty());
            assert_eq!(v.as_ptr().addr(), addr_before);

            for id in 4..6 {
                assert!(
                    v.try_push(PanicOnId {
                        drops: &retained_drops,
                        id,
                        panic_id: usize::MAX,
                    })
                    .is_ok()
                );
            }
            assert_eq!(v.len(), 2);
            assert_eq!([v[0].id, v[1].id], [4, 5]);
            assert_eq!(load_counts(&retained_drops), [1, 1, 1, 1, 0, 0]);
            drop(v);
            assert_eq!(load_counts(&retained_drops), [1, 1, 1, 1, 1, 1]);

            let reused_retained = SlabVec::<PanicOnId<'_, 6>>::with_capacity(6).unwrap();
            assert_eq!(reused_retained.as_ptr().addr(), addr_before);
            drop(reused_retained);
        };
        // SAFETY: every SlabVec stays inside this callback and drops before teardown (including
        // across caught unwinds); no worker threads are spawned and no heap pointer escapes.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn poisoned_reused_slot_remove_variants_and_uninitialized_tail() {
        struct Tracked<'a, const N: usize> {
            drops: &'a [AtomicUsize; N],
            id: usize,
        }
        impl<const N: usize> Drop for Tracked<'_, N> {
            fn drop(&mut self) {
                self.drops[self.id].fetch_add(1, Ordering::Relaxed);
            }
        }

        struct ZstDrop;
        static ZST_DROPS: AtomicUsize = AtomicUsize::new(0);
        impl Drop for ZstDrop {
            fn drop(&mut self) {
                ZST_DROPS.fetch_add(1, Ordering::Relaxed);
            }
        }

        let run = || {
            let slot_bytes = 6 * size_of::<Tracked<'_, 6>>();
            assert!(slot_bytes <= 2048);
            let poison = slab::alloc(slot_bytes).unwrap();
            // SAFETY: `poison` is exclusively owned for `slot_bytes` and immediately freed
            // back to its slab bucket with no active references.
            unsafe {
                poison.as_ptr().write_bytes(0xA5, slot_bytes);
                slab::free(poison.as_ptr());
            }

            let drops = [const { AtomicUsize::new(0) }; 6];
            let mut v = SlabVec::<Tracked<'_, 6>>::with_capacity(6).unwrap();
            assert_eq!(v.as_ptr().addr(), poison.as_ptr().addr());
            for id in 0..4 {
                assert!(v.try_push(Tracked { drops: &drops, id }).is_ok());
            }
            assert_eq!(v.len(), 4);
            assert_eq!(v.capacity(), 6);

            // remove(0) shifts 3 initialized elements and preserves exact remaining order.
            let first = v.remove(0);
            assert_eq!(first.id, 0);
            assert_eq!(v.len(), 3);
            assert_eq!([v[0].id, v[1].id, v[2].id], [1, 2, 3]);
            assert_eq!(load_counts(&drops), [0, 0, 0, 0, 0, 0]);
            drop(first);
            assert_eq!(load_counts(&drops), [1, 0, 0, 0, 0, 0]);

            // Out-of-bounds remove at index == len and beyond len must panic without mutating.
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = v.remove(3);
                }))
                .is_err()
            );
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = v.remove(4);
                }))
                .is_err()
            );
            assert_eq!(v.len(), 3);
            assert_eq!([v[0].id, v[1].id, v[2].id], [1, 2, 3]);
            assert_eq!(load_counts(&drops), [1, 0, 0, 0, 0, 0]);

            // Remove last element, then middle-to-single, then sole remaining element.
            let last = v.remove(2);
            assert_eq!(last.id, 3);
            assert_eq!(v.len(), 2);
            assert_eq!([v[0].id, v[1].id], [1, 2]);
            drop(last);
            assert_eq!(load_counts(&drops), [1, 0, 0, 1, 0, 0]);

            let second = v.remove(1);
            assert_eq!(second.id, 2);
            assert_eq!(v.len(), 1);
            assert_eq!(v[0].id, 1);
            drop(second);
            assert_eq!(load_counts(&drops), [1, 0, 1, 1, 0, 0]);

            let single = v.remove(0);
            assert_eq!(single.id, 1);
            assert!(v.is_empty());
            drop(single);
            assert_eq!(load_counts(&drops), [1, 1, 1, 1, 0, 0]);

            // Out-of-bounds remove on empty vectors (both allocated-capacity and zero-capacity).
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = v.remove(0);
                }))
                .is_err()
            );
            assert!(v.is_empty());
            let mut zero_cap = SlabVec::<u64>::new();
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = zero_cap.remove(0);
                }))
                .is_err()
            );

            // Push two more elements so vacated slots and never-written 0xA5 tail slots remain
            // uninitialized; dropping `v` must drop only the two initialized elements.
            for id in 4..6 {
                assert!(v.try_push(Tracked { drops: &drops, id }).is_ok());
            }
            drop(v);
            assert_eq!(load_counts(&drops), [1, 1, 1, 1, 1, 1]);

            // ZST remove variants (shift, OOB at len, last, single, OOB empty) and tail drop.
            ZST_DROPS.store(0, Ordering::Relaxed);
            let mut zv = SlabVec::<ZstDrop>::with_capacity(6).unwrap();
            for _ in 0..4 {
                assert!(zv.try_push(ZstDrop).is_ok());
            }
            let z0 = zv.remove(0);
            assert_eq!(zv.len(), 3);
            assert_eq!(ZST_DROPS.load(Ordering::Relaxed), 0);
            drop(z0);
            assert_eq!(ZST_DROPS.load(Ordering::Relaxed), 1);
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = zv.remove(3);
                }))
                .is_err()
            );
            assert_eq!(zv.len(), 3);
            drop(zv.remove(2));
            assert_eq!(zv.len(), 2);
            drop(zv.remove(1));
            assert_eq!(zv.len(), 1);
            drop(zv.remove(0));
            assert!(zv.is_empty());
            assert_eq!(ZST_DROPS.load(Ordering::Relaxed), 4);
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = zv.remove(0);
                }))
                .is_err()
            );
            assert!(zv.try_push(ZstDrop).is_ok());
            drop(zv);
            assert_eq!(ZST_DROPS.load(Ordering::Relaxed), 5);
        };
        // SAFETY: every raw slab allocation and SlabVec stays inside this callback and is freed
        // or dropped before teardown (including across caught OOB unwinds); no threads spawn.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn zero_capacity_and_default_no_alloc_alignment_and_rejected_push() {
        #[repr(align(8192))]
        #[derive(Debug, PartialEq, Eq)]
        struct OverAlignedData(u8);
        #[derive(Debug, PartialEq, Eq)]
        struct EmptyZst;
        #[repr(align(8192))]
        #[derive(Debug, PartialEq, Eq)]
        struct OverAlignedZst;

        assert_eq!(align_of::<OverAlignedData>(), 8192);
        assert_eq!(size_of::<EmptyZst>(), 0);
        assert_eq!(size_of::<OverAlignedZst>(), 0);
        assert_eq!(align_of::<OverAlignedZst>(), 8192);

        fn assert_empty_zero_cap<T: core::fmt::Debug + PartialEq>(
            mut v: SlabVec<T>,
            sample: T,
            expected: T,
            free_before: usize,
        ) {
            assert_eq!(v.len(), 0);
            assert_eq!(v.capacity(), 0);
            assert!(v.is_empty());
            assert_eq!(v.as_ptr().addr() % align_of::<T>(), 0);
            assert_eq!(v.as_mut_ptr().addr() % align_of::<T>(), 0);
            assert!(v.as_slice().is_empty());
            assert!(v.as_mut_slice().is_empty());
            assert_eq!(v.try_push(sample), Err(expected));
            // Keep the over-aligned None on the host stack rather than promoting it
            // to a COFF constant whose alignment exceeds the default PE section alignment.
            let expected_empty: Option<T> = None;
            assert_eq!(v.pop(), expected_empty);
            assert_eq!(page::free_count(), free_before);
            drop(v);
            assert_eq!(page::free_count(), free_before);
        }

        let run = || {
            let free_before = page::free_count();
            assert_eq!(free_before, 8192);

            assert_empty_zero_cap(
                SlabVec::<u64>::with_capacity(0).unwrap(),
                42,
                42,
                free_before,
            );
            assert_empty_zero_cap(SlabVec::<u64>::default(), 99, 99, free_before);

            assert_empty_zero_cap(
                SlabVec::<OverAlignedData>::with_capacity(0).unwrap(),
                OverAlignedData(7),
                OverAlignedData(7),
                free_before,
            );
            assert_empty_zero_cap(
                SlabVec::<OverAlignedData>::default(),
                OverAlignedData(13),
                OverAlignedData(13),
                free_before,
            );

            assert_empty_zero_cap(
                SlabVec::<EmptyZst>::with_capacity(0).unwrap(),
                EmptyZst,
                EmptyZst,
                free_before,
            );
            assert_empty_zero_cap(
                SlabVec::<EmptyZst>::default(),
                EmptyZst,
                EmptyZst,
                free_before,
            );

            assert_empty_zero_cap(
                SlabVec::<OverAlignedZst>::with_capacity(0).unwrap(),
                OverAlignedZst,
                OverAlignedZst,
                free_before,
            );
            assert_empty_zero_cap(
                SlabVec::<OverAlignedZst>::default(),
                OverAlignedZst,
                OverAlignedZst,
                free_before,
            );
        };
        // SAFETY: every SlabVec stays inside this callback and drops before teardown;
        // zero-capacity vectors perform no allocation and no worker threads are spawned.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn max_raw_63_page_u8_and_800_log_entry_ring_lifecycle() {
        fn byte_at(index: usize) -> u8 {
            ((index / PAGE_SIZE) as u8)
                .wrapping_mul(37)
                .wrapping_add((index % PAGE_SIZE) as u8)
        }

        fn make_log_entry(seq: u64) -> shared::log::LogEntry {
            let regs = shared::guest_regs::GuestRegs {
                rax: seq,
                rcx: seq.wrapping_mul(3).wrapping_add(1),
                rsp: 0xFFFF_8000_0000_0000u64.wrapping_add(seq * 8),
                r15: !seq,
                ..shared::guest_regs::GuestRegs::default()
            };
            shared::log::LogEntry {
                regs,
                rip: 0xFFFF_F800_0000_0000u64.wrapping_add(seq * 16),
                cr3: 0x0010_0000u64.wrapping_add(seq * 0x1000),
                stack_data: [seq, seq + 1, seq + 2, seq + 3, seq + 4],
            }
        }

        let run = || {
            const MAX_BYTES: usize = slab::MAX_RAW_PAGES * PAGE_SIZE;
            assert!(SlabVec::<u8>::with_capacity(MAX_BYTES + 1).is_none());
            assert_eq!(page::free_count(), 8192);

            let mut buf = SlabVec::<u8>::with_capacity(MAX_BYTES).unwrap();
            assert_eq!(buf.capacity(), MAX_BYTES);
            assert_eq!(buf.as_ptr().addr() % PAGE_SIZE, 0);
            assert_eq!(page::free_count(), 8192 - slab::MAX_RAW_PAGES);
            assert!(SlabVec::<u8>::with_capacity(MAX_BYTES + 1).is_none());
            assert_eq!(page::free_count(), 8192 - slab::MAX_RAW_PAGES);

            for idx in 0..MAX_BYTES {
                buf.try_push(byte_at(idx)).unwrap();
            }
            assert_eq!(buf.len(), MAX_BYTES);
            assert_eq!(buf.try_push(0xFF), Err(0xFF));
            let slice = buf.as_slice();
            for pg in 0..slab::MAX_RAW_PAGES {
                for off in [0, 1, PAGE_SIZE / 2, PAGE_SIZE - 1] {
                    let idx = pg * PAGE_SIZE + off;
                    assert_eq!(slice[idx], byte_at(idx));
                }
            }
            drop(buf);
            assert_eq!(page::free_count(), 8192);

            let mut ring =
                SlabVec::<shared::log::LogEntry>::with_capacity(shared::log::RING_CAPACITY)
                    .unwrap();
            assert_eq!(ring.capacity(), 800);
            assert_eq!(page::free_count(), 8192 - 36);
            for seq in 0..800u64 {
                ring.try_push(make_log_entry(seq)).unwrap();
            }
            assert_eq!(ring.len(), 800);
            let extra = make_log_entry(800);
            assert_eq!(ring.try_push(extra), Err(extra));
            assert_eq!(ring.len(), 800);
            assert_eq!(ring[0], make_log_entry(0));
            assert_eq!(ring[399], make_log_entry(399));
            assert_eq!(ring[799], make_log_entry(799));
            assert_eq!(ring.as_slice()[0], make_log_entry(0));
            assert_eq!(ring.as_slice()[799], make_log_entry(799));

            ring.clear();
            assert_eq!(ring.len(), 0);
            assert!(ring.is_empty());
            assert_eq!(ring.capacity(), 800);
            assert_eq!(page::free_count(), 8192 - 36);

            let rep0 = make_log_entry(1000);
            let rep1 = make_log_entry(1001);
            ring.try_push(rep0).unwrap();
            ring.try_push(rep1).unwrap();
            assert_eq!(ring.len(), 2);
            assert_eq!(ring[0], rep0);
            assert_eq!(ring[1], rep1);

            drop(ring);
            assert_eq!(page::free_count(), 8192);
        };
        // SAFETY: every SlabVec stays inside this callback and drops before teardown;
        // no worker threads are spawned and no heap pointer is accessed after return or unwind.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn small_bucket_drop_panic_reuses_slot_lifo() {
        struct SmallPanics<'a, const N: usize> {
            drops: &'a [AtomicUsize; N],
            id: usize,
        }
        impl<const N: usize> Drop for SmallPanics<'_, N> {
            fn drop(&mut self) {
                self.drops[self.id].fetch_add(1, Ordering::Relaxed);
                if self.id == 1 {
                    panic!("small bucket element panics on drop");
                }
            }
        }
        assert!(size_of::<SmallPanics<'_, 6>>() * 6 <= 2048);

        let run = || {
            let drops = [const { AtomicUsize::new(0) }; 6];
            let slot_addr = AtomicUsize::new(0);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut v = SlabVec::<SmallPanics<'_, 6>>::with_capacity(6).unwrap();
                slot_addr.store(v.as_ptr().addr(), Ordering::Relaxed);
                for id in 0..4 {
                    assert!(v.try_push(SmallPanics { drops: &drops, id }).is_ok());
                }
                drop(v);
            }));
            assert!(result.is_err());
            assert_eq!(load_counts(&drops), [1, 1, 1, 1, 0, 0]);
            // Small slab pages stay partitioned; prove free via immediate LIFO slot reuse.
            assert_eq!(page::free_count(), 8192 - 1);
            let reused = SlabVec::<SmallPanics<'_, 6>>::with_capacity(6).unwrap();
            assert_eq!(reused.as_ptr().addr(), slot_addr.load(Ordering::Relaxed));
            drop(reused);
        };
        // SAFETY: every SlabVec stays inside this callback and drops during caught unwind or
        // before callback exit; no worker threads are spawned and no heap pointer escapes.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn send_sync_bounds_and_scoped_thread_usage() {
        struct SyncOnly {
            _not_send: PhantomData<*const u8>,
        }
        // SAFETY: marker type intentionally Sync and !Send for trait-bound checks.
        unsafe impl Sync for SyncOnly {}

        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}

        trait AmbiguousIfSend<A> {
            fn check() {}
        }
        impl<T: ?Sized> AmbiguousIfSend<()> for T {}
        impl<T: ?Sized + Send> AmbiguousIfSend<u8> for T {}

        trait AmbiguousIfSync<A> {
            fn check() {}
        }
        impl<T: ?Sized> AmbiguousIfSync<()> for T {}
        impl<T: ?Sized + Sync> AmbiguousIfSync<u8> for T {}

        assert_send::<SlabVec<u64>>();
        assert_sync::<SlabVec<u64>>();
        assert_send::<SlabVec<core::cell::Cell<u8>>>();
        assert_sync::<SlabVec<SyncOnly>>();

        <SlabVec<*const u8> as AmbiguousIfSend<_>>::check();
        <SlabVec<*const u8> as AmbiguousIfSync<_>>::check();
        <SlabVec<SyncOnly> as AmbiguousIfSend<_>>::check();
        <SlabVec<core::cell::Cell<u8>> as AmbiguousIfSync<_>>::check();

        struct SendTracked<'a, const N: usize> {
            drops: &'a [AtomicUsize; N],
            id: usize,
        }
        impl<const N: usize> Drop for SendTracked<'_, N> {
            fn drop(&mut self) {
                self.drops[self.id].fetch_add(1, Ordering::Relaxed);
            }
        }

        let run = || {
            let drops = [const { AtomicUsize::new(0) }; 4];
            let mut owned = SlabVec::<SendTracked<'_, 4>>::with_capacity(4).unwrap();
            let owned_addr = owned.as_ptr().addr();
            for id in 0..4 {
                assert!(owned.try_push(SendTracked { drops: &drops, id }).is_ok());
            }
            std::thread::scope(|scope| {
                scope
                    .spawn(move || {
                        assert_eq!(owned.len(), 4);
                        assert_eq!(
                            [owned[0].id, owned[1].id, owned[2].id, owned[3].id],
                            [0, 1, 2, 3]
                        );
                        let removed = owned.remove(1);
                        assert_eq!(removed.id, 1);
                        drop(removed);
                        assert_eq!(owned.len(), 3);
                        assert_eq!([owned[0].id, owned[1].id, owned[2].id], [0, 2, 3]);
                        drop(owned);
                    })
                    .join()
                    .unwrap();
            });
            assert_eq!(load_counts(&drops), [1, 1, 1, 1]);
            let reused = SlabVec::<SendTracked<'_, 4>>::with_capacity(4).unwrap();
            assert_eq!(reused.as_ptr().addr(), owned_addr);
            drop(reused);

            let mut shared = SlabVec::<u64>::with_capacity(16).unwrap();
            for i in 0..16u64 {
                shared.try_push(i * 17 + 3).unwrap();
            }
            let shared_ref = &shared;
            std::thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(move || {
                        for _ in 0..16 {
                            assert_eq!(shared_ref.len(), 16);
                            let slice = shared_ref.as_slice();
                            for i in 0..16usize {
                                let expected = (i as u64) * 17 + 3;
                                assert_eq!(slice[i], expected);
                                assert_eq!(shared_ref[i], expected);
                            }
                        }
                    });
                }
            });
            drop(shared);
        };
        // SAFETY: every SlabVec stays inside this callback and drops before teardown;
        // `std::thread::scope` joins every spawned thread before returning or unwinding,
        // establishing full quiescence with no escaped owners or post-unwind heap access.
        unsafe {
            with_heap(run);
        }
    }

    #[test]
    fn overaligned_types_and_mut_ptr_mut_slice_rounds() {
        #[repr(align(64))]
        struct Align64(u8);
        #[repr(align(2048))]
        struct Align2048(u8);
        #[repr(align(8192))]
        struct Align8192Zst;
        static ZST8192_DROPS: AtomicUsize = AtomicUsize::new(0);
        impl Drop for Align8192Zst {
            fn drop(&mut self) {
                ZST8192_DROPS.fetch_add(1, Ordering::Relaxed);
            }
        }

        assert_eq!(align_of::<Align64>(), 64);
        assert_eq!(align_of::<Align2048>(), 2048);
        assert_eq!(size_of::<Align8192Zst>(), 0);
        assert_eq!(align_of::<Align8192Zst>(), 8192);

        let run = || {
            // align(8192) ZST: no allocation, full push/reject/slice/index/remove/pop/clear/drop.
            ZST8192_DROPS.store(0, Ordering::Relaxed);
            let free_before = page::free_count();
            let mut z = SlabVec::<Align8192Zst>::with_capacity(3).unwrap();
            assert_eq!(page::free_count(), free_before);
            assert_eq!(z.as_ptr().addr() % 8192, 0);
            assert_eq!(z.as_mut_ptr().addr() % 8192, 0);
            for _ in 0..3 {
                assert!(z.try_push(Align8192Zst).is_ok());
            }
            assert!(z.try_push(Align8192Zst).is_err());
            assert_eq!(ZST8192_DROPS.load(Ordering::Relaxed), 1);
            assert_eq!(z.as_slice().len(), 3);
            assert_eq!(z.as_mut_slice().len(), 3);
            let _ = &z[2];
            let _ = &mut z[0];
            drop(z.remove(1));
            assert_eq!(z.len(), 2);
            assert_eq!(ZST8192_DROPS.load(Ordering::Relaxed), 2);
            drop(z.pop().unwrap());
            assert_eq!(z.len(), 1);
            assert_eq!(ZST8192_DROPS.load(Ordering::Relaxed), 3);
            z.clear();
            assert_eq!(z.len(), 0);
            assert_eq!(z.capacity(), 3);
            assert_eq!(ZST8192_DROPS.load(Ordering::Relaxed), 4);
            assert!(z.try_push(Align8192Zst).is_ok());
            drop(z);
            assert_eq!(ZST8192_DROPS.load(Ordering::Relaxed), 5);
            assert_eq!(page::free_count(), free_before);

            // align(64), cap = 3.
            let mut a64 = SlabVec::<Align64>::with_capacity(3).unwrap();
            assert_eq!(a64.as_ptr().addr() % 64, 0);
            assert_eq!(a64.as_mut_ptr().addr() % 64, 0);
            for b in [10u8, 20, 30] {
                assert!(a64.try_push(Align64(b)).is_ok());
            }
            assert!(a64.try_push(Align64(40)).is_err());
            for item in a64.as_mut_slice() {
                item.0 += 1;
            }
            assert_eq!([a64[0].0, a64[1].0, a64[2].0], [11, 21, 31]);
            assert_eq!(a64.remove(1).0, 21);
            assert_eq!(a64.pop().unwrap().0, 31);
            assert_eq!(a64.pop().unwrap().0, 11);
            assert!(a64.pop().is_none());
            drop(a64);

            // align(2048), cap = 1.
            let mut a2048 = SlabVec::<Align2048>::with_capacity(1).unwrap();
            assert_eq!(a2048.as_ptr().addr() % 2048, 0);
            assert_eq!(a2048.as_mut_ptr().addr() % 2048, 0);
            assert!(a2048.try_push(Align2048(0x5A)).is_ok());
            assert!(a2048.try_push(Align2048(0xA5)).is_err());
            assert_eq!(a2048.as_slice()[0].0, 0x5A);
            a2048.as_mut_slice()[0].0 = 0x7E;
            assert_eq!(a2048[0].0, 0x7E);
            assert_eq!(a2048.pop().unwrap().0, 0x7E);
            assert!(a2048.pop().is_none());
            drop(a2048);

            // Direct as_mut_slice and as_mut_ptr alternating rounds with clean provenance.
            let mut empty = SlabVec::<u64>::new();
            assert_eq!(empty.as_mut_ptr().addr() % align_of::<u64>(), 0);
            assert_eq!(empty.as_mut_slice(), &mut []);

            let mut v = SlabVec::<u64>::with_capacity(4).unwrap();
            for n in [10u64, 20, 30, 40] {
                v.try_push(n).unwrap();
            }

            // Round 1: mutate via as_mut_slice.
            {
                let slice = v.as_mut_slice();
                assert_eq!(slice, [10, 20, 30, 40]);
                slice[0] = 100;
                slice[3] = 400;
                slice.reverse();
            }
            assert_eq!(v.as_slice(), [400, 30, 20, 100]);

            // Round 2: read and write directly via as_mut_ptr (all raw accesses complete
            // before any subsequent slice borrow).
            {
                let base = v.as_mut_ptr();
                assert_eq!(base.addr() % align_of::<u64>(), 0);
                // SAFETY: `base` owns 4 initialized contiguous `u64` slots and no other
                // references to `v` exist during these raw-pointer accesses.
                unsafe {
                    assert_eq!(
                        [
                            base.add(0).read(),
                            base.add(1).read(),
                            base.add(2).read(),
                            base.add(3).read(),
                        ],
                        [400, 30, 20, 100]
                    );
                    base.add(0).write(1);
                    base.add(1).write(2);
                    base.add(2).write(3);
                    base.add(3).write(4);
                    ptr::swap(base, base.add(3));
                }
            }
            assert_eq!(v.as_slice(), [4, 2, 3, 1]);

            // Round 3: interleave fresh as_mut_slice and fresh as_mut_ptr sequentially.
            v.as_mut_slice()[1] = 22;
            {
                let base = v.as_mut_ptr();
                // SAFETY: `base` is freshly derived for exclusive access to 4 live `u64`s.
                unsafe {
                    assert_eq!(base.add(1).read(), 22);
                    base.add(2).write(33);
                }
            }
            assert_eq!(v.as_slice(), [4, 22, 33, 1]);
            drop(v);
        };
        // SAFETY: every SlabVec stays inside this callback and drops before teardown;
        // no worker threads are spawned and all raw-pointer rounds end before reborrowing.
        unsafe {
            with_heap(run);
        }
    }
}
