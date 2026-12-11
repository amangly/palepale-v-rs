//! Identity-map arithmetic from `hyperv-attachment/src/mem/map.hpp`.

use crate::arch::defs::PAGE_SHIFT;
use shared::identity_map::hva_identity_map_base;

#[cfg(test)]
pub(crate) mod test_override {
    use crate::arch::defs::PAGE_SIZE;
    use core::cell::Cell;

    std::thread_local! {
        static IDENTITY_MAP_BASE: Cell<Option<*mut u8>> = const { Cell::new(None) };
    }

    #[inline]
    pub(crate) fn base() -> Option<*mut u8> {
        IDENTITY_MAP_BASE.with(Cell::get)
    }

    struct ResetGuard(Option<*mut u8>);

    impl Drop for ResetGuard {
        fn drop(&mut self) {
            IDENTITY_MAP_BASE.with(|slot| slot.set(self.0));
        }
    }

    /// Temporarily remap this thread's identity-map base to a synthetic RAM arena.
    /// Restores the previous mapping on return or panic unwind without affecting other threads.
    ///
    /// # Safety
    /// Checked-invalid-base exemption: a null or non-4 KiB-aligned `arena_base` panics
    /// before installing the override or invoking `f`, preserving any active outer
    /// override and never dereferencing `arena_base`.
    /// For every valid (non-null, 4 KiB-aligned) `arena_base`, it must remain live with
    /// consistent raw provenance for every offset dereferenced through [`super::map_phys`]
    /// during `f`. No pointer derived from `arena_base` may outlive the backing
    /// allocation or escape across threads.
    pub(crate) unsafe fn with_identity_map<R>(arena_base: *mut u8, f: impl FnOnce() -> R) -> R {
        assert!(
            !arena_base.is_null(),
            "synthetic identity-map base must be non-null"
        );
        assert!(
            arena_base.addr().is_multiple_of(PAGE_SIZE),
            "synthetic identity-map base must be 4 KiB-aligned"
        );
        let prev = IDENTITY_MAP_BASE.with(|slot| slot.replace(Some(arena_base)));
        let _guard = ResetGuard(prev);
        f()
    }
}

/// Form an identity-map pointer; this does not establish that memory is mapped.
/// Dereferencing it requires a live accessible mapping and valid provenance.
#[must_use]
#[inline]
pub fn map_phys<T>(addr: usize) -> *mut T {
    #[cfg(test)]
    if let Some(base) = test_override::base() {
        return base.wrapping_byte_add(addr).cast::<T>();
    }
    core::ptr::with_exposed_provenance_mut(hva_identity_map_base().wrapping_add(addr))
}

/// Recover the physical address represented by an identity-map pointer.
/// Expose provenance so a later `map_phys` round trip can recover it.
#[must_use]
#[inline]
pub fn phys_for_map<T>(ptr: *const T) -> usize {
    #[cfg(test)]
    if let Some(base) = test_override::base() {
        return ptr.expose_provenance().wrapping_sub(base.addr());
    }
    ptr.expose_provenance()
        .wrapping_sub(hva_identity_map_base())
}

/// Recover the physical frame number, dropping the byte offset.
#[must_use]
#[inline]
pub fn pfn_for_map<T>(ptr: *const T) -> u64 {
    (phys_for_map(ptr) >> PAGE_SHIFT) as u64
}

const _: () = {
    assert!(core::mem::size_of::<usize>() == 8);
    assert!(PAGE_SHIFT == 12);
    assert!(hva_identity_map_base() == 0x0000_7f80_0000_0000);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_offsets_and_page_numbers() {
        for pa in [
            0,
            1,
            0xfff,
            0x1000,
            0x1234_5678,
            0x7fff_ffff_ff,
            0x0000_8000_0000_0000,
            0x0000_abcd_ef01_2fff,
            0x0000_ffff_ffff_ffff,
        ] {
            let pointer = map_phys::<u8>(pa);
            assert_eq!(pointer.addr(), 0x0000_7f80_0000_0000usize + pa);
            assert_eq!(phys_for_map(pointer), pa);
            assert_eq!(pfn_for_map(pointer), (pa >> 12) as u64);

            let typed = map_phys::<u64>(pa);
            assert_eq!(typed.addr(), pointer.addr());
            assert_eq!(phys_for_map(typed.cast_const()), pa);
            assert_eq!(pfn_for_map(typed), (pa >> 12) as u64);
        }

        let wrap_to_null = 0usize.wrapping_sub(hva_identity_map_base());
        assert!(map_phys::<u8>(wrap_to_null).is_null());
        assert_eq!(phys_for_map(core::ptr::null::<u8>()), wrap_to_null);
        assert_eq!(
            pfn_for_map(core::ptr::null::<u8>()),
            (wrap_to_null >> PAGE_SHIFT) as u64
        );
    }

    #[test]
    fn pointer_round_trip_preserves_allocation_provenance() {
        let mut value = 0x1234_5678u64;
        let pointer = &mut value as *mut u64;
        let reconstructed = map_phys::<u64>(phys_for_map(pointer));
        assert_eq!(reconstructed, pointer);
        // SAFETY: The inverse arithmetic restores this live exclusively borrowed
        // allocation's exact pointer; phys_for_map exposed its provenance.
        unsafe { reconstructed.write(0xa5a5_1234) };
        assert_eq!(value, 0xa5a5_1234);

        let mut array = [0x1111u64, 0x2222, 0x3333, 0x4444];
        // SAFETY: Index 2 is strictly within the 4-element `array`.
        let elem_ptr = unsafe { array.as_mut_ptr().add(2) };
        let reconstructed_elem = map_phys::<u64>(phys_for_map(elem_ptr));
        assert_eq!(reconstructed_elem, elem_ptr);
        // SAFETY: `phys_for_map` exposed `elem_ptr`'s provenance into `array[2]`,
        // and no conflicting reference to `array` exists before this write.
        unsafe { reconstructed_elem.write(0xdead_beef_cafe_babe) };
        assert_eq!(array, [0x1111, 0x2222, 0xdead_beef_cafe_babe, 0x4444]);
    }

    #[test]
    fn with_identity_map_is_thread_local_provenance_valid_and_unwind_restored() {
        use crate::arch::defs::PAGE_SIZE;

        struct AlignedBuf {
            ptr: *mut u8,
            layout: std::alloc::Layout,
        }
        impl Drop for AlignedBuf {
            fn drop(&mut self) {
                // SAFETY: `self.ptr` was allocated with `self.layout` via `alloc_zeroed`.
                unsafe { std::alloc::dealloc(self.ptr, self.layout) };
            }
        }

        assert!(test_override::base().is_none());
        let layout = std::alloc::Layout::from_size_align(2 * PAGE_SIZE, PAGE_SIZE)
            .expect("valid 2-page layout");
        // SAFETY: Non-zero size and power-of-two alignment.
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!ptr.is_null());
        let arena = AlignedBuf { ptr, layout };

        // SAFETY: `arena.ptr` is 4 KiB-aligned, covers `2 * PAGE_SIZE` initialized bytes,
        // and all accesses stay within `arena` on this thread during the closure.
        let check_remapped = || {
            let mapped = map_phys::<u64>(0x1008);
            assert_eq!(mapped.addr(), arena.ptr.addr() + 0x1008);
            assert_eq!(phys_for_map(mapped), 0x1008);
            assert_eq!(pfn_for_map(mapped), 1);

            // SAFETY: `0x1008` is 8-byte aligned inside the 2-page arena with matching provenance.
            unsafe {
                mapped.write(0xfeed_face_cafe_babe);
                assert_eq!(
                    arena.ptr.add(0x1008).cast::<u64>().read(),
                    0xfeed_face_cafe_babe
                );
            }

            let wrap_to_null = 0usize.wrapping_sub(arena.ptr.addr());
            assert!(map_phys::<u8>(wrap_to_null).is_null());
            assert_eq!(phys_for_map(core::ptr::null::<u8>()), wrap_to_null);

            // Other threads must not observe this thread's override.
            let other_addr = std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        assert!(test_override::base().is_none());
                        map_phys::<u8>(0x1000).addr()
                    })
                    .join()
                    .expect("peer thread should not panic")
            });
            assert_eq!(other_addr, hva_identity_map_base() + 0x1000);
        };
        unsafe { test_override::with_identity_map(arena.ptr, check_remapped) };

        assert!(test_override::base().is_none());
        assert_eq!(
            map_phys::<u8>(0x1000).addr(),
            hva_identity_map_base() + 0x1000
        );

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let trigger_panic = || {
                assert_eq!(test_override::base(), Some(arena.ptr));
                assert_eq!(map_phys::<u8>(0x1000).addr(), arena.ptr.addr() + 0x1000);
                panic!("intentional unwind to verify ResetGuard");
            };
            // SAFETY: `arena.ptr` is 4 KiB-aligned and live for the entire closure.
            unsafe { test_override::with_identity_map(arena.ptr, trigger_panic) };
        }));
        assert!(unwound.is_err());
        assert!(test_override::base().is_none());
        assert_eq!(
            map_phys::<u8>(0x1000).addr(),
            hva_identity_map_base() + 0x1000
        );
    }

    #[test]
    fn with_identity_map_nested_invalid_base_and_concurrent_threads() {
        use crate::arch::defs::PAGE_SIZE;
        use std::sync::{Condvar, Mutex};

        struct AlignedBuf {
            ptr: *mut u8,
            layout: std::alloc::Layout,
        }
        impl AlignedBuf {
            fn zeroed(pages: usize) -> Self {
                let layout = std::alloc::Layout::from_size_align(pages * PAGE_SIZE, PAGE_SIZE)
                    .expect("valid page-aligned layout");
                // SAFETY: Non-zero size and power-of-two alignment.
                let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
                assert!(!ptr.is_null());
                Self { ptr, layout }
            }
        }
        impl Drop for AlignedBuf {
            fn drop(&mut self) {
                // SAFETY: `self.ptr` was allocated with `self.layout` via `alloc_zeroed`.
                unsafe { std::alloc::dealloc(self.ptr, self.layout) };
            }
        }

        struct Rendezvous {
            state: Mutex<(usize, bool)>,
            cv: Condvar,
        }
        impl Rendezvous {
            fn new() -> Self {
                Self {
                    state: Mutex::new((0, false)),
                    cv: Condvar::new(),
                }
            }
            fn abort(&self) {
                let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                g.1 = true;
                self.cv.notify_all();
            }
            fn arrive_and_wait(&self, target: usize) -> bool {
                let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                g.0 += 1;
                if g.0 >= target {
                    self.cv.notify_all();
                }
                while g.0 < target && !g.1 {
                    g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
                }
                !g.1
            }
        }
        struct AbortOnDrop<'a> {
            rendezvous: &'a Rendezvous,
            armed: bool,
        }
        impl<'a> AbortOnDrop<'a> {
            fn new(rendezvous: &'a Rendezvous) -> Self {
                Self {
                    rendezvous,
                    armed: true,
                }
            }
            fn disarm(&mut self) {
                self.armed = false;
            }
        }
        impl Drop for AbortOnDrop<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.rendezvous.abort();
                }
            }
        }

        assert!(test_override::base().is_none());
        let outer = AlignedBuf::zeroed(2);
        let inner = AlignedBuf::zeroed(2);
        assert_ne!(outer.ptr, inner.ptr);

        // Invalid null and misaligned bases must panic before installing override or calling `f`
        // when no outer override is active.
        let invalid_offsets = [1usize, 8, PAGE_SIZE - 1];
        {
            let mut called = false;
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                // SAFETY: Checked-invalid-base exemption; null panics before override or callback.
                unsafe {
                    test_override::with_identity_map(core::ptr::null_mut(), || {
                        called = true;
                    });
                }
            }));
            assert!(res.is_err());
            assert!(!called);
            assert!(test_override::base().is_none());
        }
        for offset in invalid_offsets {
            // SAFETY: `offset < PAGE_SIZE < 2 * PAGE_SIZE` stays inside `outer`.
            let misaligned = unsafe { outer.ptr.add(offset) };
            let mut called = false;
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                // SAFETY: Checked-invalid-base exemption; misaligned base panics before override.
                unsafe {
                    test_override::with_identity_map(misaligned, || {
                        called = true;
                    });
                }
            }));
            assert!(res.is_err());
            assert!(!called);
            assert!(test_override::base().is_none());
        }

        // Nested normal return, nested panic unwind, and invalid bases while `Some(outer)` is active.
        let run_outer = || {
            assert_eq!(test_override::base(), Some(outer.ptr));
            // SAFETY: `0x1008` is 8-byte aligned inside `outer` with matching provenance.
            unsafe { map_phys::<u64>(0x1008).write(0x1111_2222_3333_4444) };

            // Nested normal return must restore `Some(outer.ptr)`.
            let run_inner = || {
                assert_eq!(test_override::base(), Some(inner.ptr));
                assert_eq!(map_phys::<u64>(0x1008).addr(), inner.ptr.addr() + 0x1008);
                // SAFETY: `0x1008` is 8-byte aligned inside `inner` with matching provenance.
                unsafe {
                    map_phys::<u64>(0x1008).write(0x5555_6666_7777_8888);
                    assert_eq!(
                        inner.ptr.add(0x1008).cast::<u64>().read(),
                        0x5555_6666_7777_8888
                    );
                    assert_eq!(
                        outer.ptr.add(0x1008).cast::<u64>().read(),
                        0x1111_2222_3333_4444
                    );
                }
            };
            // SAFETY: `inner.ptr` is 4 KiB-aligned, covers 2 pages, and outlives `run_inner`.
            unsafe { test_override::with_identity_map(inner.ptr, run_inner) };
            assert_eq!(test_override::base(), Some(outer.ptr));
            assert_eq!(map_phys::<u64>(0x1008).addr(), outer.ptr.addr() + 0x1008);
            // SAFETY: Outer mapping is restored; `0x1008` is initialized in `outer`.
            assert_eq!(
                unsafe { map_phys::<u64>(0x1008).read() },
                0x1111_2222_3333_4444
            );

            // Nested panic unwind must also restore `Some(outer.ptr)`.
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let panic_inner = || {
                    assert_eq!(test_override::base(), Some(inner.ptr));
                    panic!("intentional nested unwind");
                };
                // SAFETY: `inner.ptr` is 4 KiB-aligned and live for the closure.
                unsafe { test_override::with_identity_map(inner.ptr, panic_inner) };
            }));
            assert!(unwound.is_err());
            assert_eq!(test_override::base(), Some(outer.ptr));
            assert_eq!(map_phys::<u64>(0x1008).addr(), outer.ptr.addr() + 0x1008);
            // SAFETY: Outer mapping is restored after nested panic.
            assert_eq!(
                unsafe { map_phys::<u64>(0x1008).read() },
                0x1111_2222_3333_4444
            );

            // Invalid null and misaligned bases must panic before modifying override or invoking `f`,
            // preserving `Some(outer.ptr)`.
            let invalid_cases = [
                core::ptr::null_mut(),
                // SAFETY: All offsets stay strictly within `outer`.
                unsafe { outer.ptr.add(1) },
                unsafe { outer.ptr.add(8) },
                unsafe { outer.ptr.add(PAGE_SIZE - 1) },
            ];
            for invalid_base in invalid_cases {
                let mut called = false;
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    // SAFETY: Checked-invalid-base exemption; panics before override or callback.
                    unsafe {
                        test_override::with_identity_map(invalid_base, || {
                            called = true;
                        });
                    }
                }));
                assert!(res.is_err());
                assert!(!called);
                assert_eq!(test_override::base(), Some(outer.ptr));
                assert_eq!(map_phys::<u64>(0x1008).addr(), outer.ptr.addr() + 0x1008);
                // SAFETY: Outer override remains active and intact.
                assert_eq!(
                    unsafe { map_phys::<u64>(0x1008).read() },
                    0x1111_2222_3333_4444
                );
            }
        };
        // SAFETY: `outer.ptr` is 4 KiB-aligned, covers 2 pages, and outlives `run_outer`.
        unsafe { test_override::with_identity_map(outer.ptr, run_outer) };
        assert!(test_override::base().is_none());
        assert_eq!(
            map_phys::<u8>(0x1000).addr(),
            hva_identity_map_base() + 0x1000
        );

        // Distinct threads concurrently holding different active identity-map bases,
        // coordinated with unwind-safe abortable rendezvous (no abort-stranding barriers).
        let both_active = Rendezvous::new();
        let both_verified = Rendezvous::new();
        let both_active_ref = &both_active;
        let both_verified_ref = &both_verified;
        let (addr_a, addr_b) = std::thread::scope(|scope| {
            let mut spawn_guard = AbortOnDrop::new(both_active_ref);
            let spawn_worker = |tag: u64| {
                scope.spawn(move || {
                    let mut guard_active = AbortOnDrop::new(both_active_ref);
                    let mut guard_verified = AbortOnDrop::new(both_verified_ref);
                    assert!(test_override::base().is_none());
                    let arena = AlignedBuf::zeroed(2);
                    let run_worker = || {
                        assert_eq!(test_override::base(), Some(arena.ptr));
                        let entered_ok = both_active_ref.arrive_and_wait(2);
                        guard_active.disarm();
                        assert!(entered_ok, "peer aborted before both overrides were active");

                        // Both threads now hold active distinct bases simultaneously.
                        assert_eq!(test_override::base(), Some(arena.ptr));
                        let mapped = map_phys::<u64>(0x1008);
                        assert_eq!(mapped.addr(), arena.ptr.addr() + 0x1008);
                        assert_eq!(phys_for_map(mapped), 0x1008);
                        assert_eq!(pfn_for_map(mapped), 1);
                        // SAFETY: `0x1008` is 8-byte aligned within this thread's own `arena`.
                        unsafe {
                            mapped.write(tag);
                            assert_eq!(arena.ptr.add(0x1008).cast::<u64>().read(), tag);
                        }

                        let verified_ok = both_verified_ref.arrive_and_wait(2);
                        guard_verified.disarm();
                        assert!(
                            verified_ok,
                            "peer aborted during concurrent override verification"
                        );
                        assert_eq!(test_override::base(), Some(arena.ptr));
                    };
                    // SAFETY: `arena.ptr` is 4 KiB-aligned, thread-confined, and outlives `run_worker`.
                    unsafe { test_override::with_identity_map(arena.ptr, run_worker) };
                    assert!(test_override::base().is_none());
                    assert_eq!(
                        map_phys::<u8>(0x1000).addr(),
                        hva_identity_map_base() + 0x1000
                    );
                    arena.ptr.addr()
                })
            };

            let handle_a = spawn_worker(0xaaaa_1111_2222_3333);
            let handle_b = spawn_worker(0xbbbb_4444_5555_6666);
            spawn_guard.disarm();
            (
                handle_a.join().expect("worker A should not panic"),
                handle_b.join().expect("worker B should not panic"),
            )
        });
        assert_ne!(addr_a, addr_b);
        assert!(test_override::base().is_none());
    }
}
