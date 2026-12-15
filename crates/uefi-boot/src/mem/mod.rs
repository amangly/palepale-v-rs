//! UEFI runtime heap, identity page tables, and executable-range scanner for
//! `uefi-boot`.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/mem/mem.hpp`
//! - `reference-hyper-reV/uefi-boot/src/mem/heap.{hpp,cpp}`
//! - `reference-hyper-reV/uefi-boot/src/mem/page_tables.{hpp,cpp}`
//! - `reference-hyper-reV/uefi-boot/src/mem/range.hpp`
//! - `docs/PORTING.md` §3.6, §5 #1, #64
//! - `docs/LIFETIMES.tsv` rows 66–68

#[cfg(not(target_arch = "x86_64"))]
compile_error!("uefi-boot::mem is x86_64-only");

use core::cell::UnsafeCell;

use crate::arch::PhysAddr;
use crate::efi::status::EfiStatus;

pub mod heap;
pub mod page_tables;
pub mod ram_map;
pub mod range;

/// Single-core / externally synchronized interior-mutable static wrapper
/// (`docs/PORTING.md` §1).
///
/// Replaces Rust 2024's forbidden `&mut static mut` references without using
/// unstable `core::cell::SyncUnsafeCell`. Access exclusively via `.get()`.
#[repr(transparent)]
struct SyncCell<T>(UnsafeCell<T>);

// SAFETY: `uefi-boot` executes single-core on the BSP, and host tests
// serialize access to `mem` globals via `test_sync::MemTestGuard`.
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }

    const fn get(&self) -> *mut T {
        self.0.get()
    }
}

/// Shared orchestration core for [`init_with`] and host/Miri unit tests.
///
/// # Safety
/// - Caller upholds [`heap::init_with`] preconditions for `alloc_phys_pages`.
/// - When [`heap::init_with`] returns a non-error status, `init_pt` must
///   satisfy all identity page-table initialization preconditions.
unsafe fn init_core(
    alloc_phys_pages: impl FnOnce(usize) -> Result<PhysAddr, EfiStatus>,
    init_pt: impl FnOnce(),
) -> EfiStatus {
    // SAFETY: Caller upholds `heap::init_with` single-core BSP and backing
    // invariants.
    let stat = unsafe { heap::init_with(alloc_phys_pages) };
    if !stat.is_ok() {
        return stat;
    }

    init_pt();

    EfiStatus::SUCCESS
}

/// Initializes the runtime physical heap via `alloc_phys_pages` and, on
/// success, constructs the 512-GiB identity page tables (`mem::init` in
/// `uefi-boot/src/mem/mem.hpp:8-18`).
///
/// Returns the error [`EfiStatus`] immediately without initializing page tables
/// if [`heap::init_with`] fails.
///
/// # Safety
/// - Combines the safety contracts of [`heap::init_with`] and
///   [`page_tables::init`] (single-core BSP execution, contiguous persistent
///   identity-mapped `EfiRuntimeServicesData` heap pages below `2^48`, and
///   CPL 0 `CR0.WP` preconditions for [`crate::arch::fill_protected`]).
pub unsafe fn init_with(
    alloc_phys_pages: impl FnOnce(usize) -> Result<PhysAddr, EfiStatus>,
) -> EfiStatus {
    // SAFETY: Caller upholds both `heap::init_with` and `page_tables::init`
    // preconditions.
    unsafe {
        init_core(alloc_phys_pages, || {
            // SAFETY: `heap::init_with` succeeded with `HEAP_PAGE_COUNT` pages;
            // caller guarantees `page_tables::init` identity-mapping and CPL 0
            // `CR0.WP` preconditions.
            page_tables::init();
        })
    }
}

#[cfg(test)]
mod test_sync {
    extern crate std;

    use self::std::sync::{Mutex, MutexGuard};

    static MEM_TEST_LOCK: Mutex<()> = Mutex::new(());

    pub(super) struct MemTestGuard {
        _lock: MutexGuard<'static, ()>,
    }

    impl MemTestGuard {
        pub(super) fn acquire() -> Self {
            let lock = MEM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            // SAFETY: `lock` exclusively serializes all host tests touching
            // `mem::heap` and `mem::page_tables` statics.
            unsafe {
                super::heap::reset_for_test();
                super::page_tables::reset_for_test();
                super::ram_map::reset_for_test();
            }
            Self { _lock: lock }
        }
    }

    impl Drop for MemTestGuard {
        fn drop(&mut self) {
            // SAFETY: `self._lock` remains held until after `Drop::drop`
            // finishes and fields are subsequently dropped.
            unsafe {
                super::ram_map::reset_for_test();
                super::page_tables::reset_for_test();
                super::heap::reset_for_test();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::cell::RefCell;
    use self::std::vec::Vec;
    use core::ptr;

    use crate::arch::{PAGE_SHIFT, PAGE_SIZE, PTE_COUNT};

    use super::test_sync::MemTestGuard;
    use super::*;

    #[repr(align(4096))]
    struct AlignedPage(UnsafeCell<[u64; PTE_COUNT]>);

    impl AlignedPage {
        const fn filled(word: u64) -> Self {
            Self(UnsafeCell::new([word; PTE_COUNT]))
        }

        fn as_mut_bytes(&self) -> *mut u8 {
            self.0.get().cast::<u8>()
        }

        fn as_const_bytes(&self) -> *const u8 {
            self.0.get().cast::<u8>().cast_const()
        }
    }

    #[test]
    fn init_core_propagates_heap_error_and_skips_page_tables() {
        let _guard = MemTestGuard::acquire();

        let pt_called = RefCell::new(false);
        // SAFETY: Serialized by `MemTestGuard`; allocator returns error.
        let err_stat = unsafe {
            init_core(
                |pages| {
                    assert_eq!(pages, heap::HEAP_PAGE_COUNT);
                    Err(EfiStatus::OUT_OF_RESOURCES)
                },
                || {
                    *pt_called.borrow_mut() = true;
                },
            )
        };
        assert_eq!(err_stat, EfiStatus::OUT_OF_RESOURCES);
        assert!(!*pt_called.borrow());
        assert_eq!(heap::base(), 0);
        assert_eq!(heap::curr(), 0);
        assert_eq!(page_tables::identity_cr3().raw(), 0);

        // Misaligned base also stops before page-table init.
        // SAFETY: Serialized by `MemTestGuard`; misaligned base is rejected.
        let bad_stat = unsafe {
            init_core(
                |_| Ok(0x0010_0001),
                || {
                    *pt_called.borrow_mut() = true;
                },
            )
        };
        assert_eq!(bad_stat, EfiStatus::ABORTED);
        assert!(!*pt_called.borrow());
        assert_eq!(heap::base(), 0);
        assert_eq!(page_tables::identity_cr3().raw(), 0);
    }

    #[test]
    fn init_core_initializes_heap_then_page_tables_end_to_end() {
        let _guard = MemTestGuard::acquire();

        const SYNTH_HEAP_BASE: PhysAddr = 0x0000_0000_2000_0000;
        const PML4_PHYS: PhysAddr = SYNTH_HEAP_BASE;
        const PDPT_PHYS: PhysAddr = SYNTH_HEAP_BASE + PAGE_SIZE as u64;

        let pml4 = AlignedPage::filled(0x5555_5555_5555_5555);
        let pdpt = AlignedPage::filled(0xAAAA_AAAA_AAAA_AAAA);
        let events = RefCell::new(Vec::<&'static str>::new());

        // SAFETY: Serialized by `MemTestGuard`; synthetic `pml4`/`pdpt` pages
        // are live 4-KiB-aligned `UnsafeCell` backing pages.
        let stat = unsafe {
            init_core(
                |pages| {
                    assert_eq!(pages, heap::HEAP_PAGE_COUNT);
                    events.borrow_mut().push("heap_alloc");
                    Ok(SYNTH_HEAP_BASE)
                },
                || {
                    events.borrow_mut().push("pt_init");
                    // SAFETY: `heap::init_with` succeeded; `pml4`/`pdpt` are
                    // live 4-KiB `AlignedPage`s.
                    page_tables::init_with(
                        || heap::alloc_pages(1),
                        |phys| match phys {
                            PML4_PHYS => pml4.as_mut_bytes(),
                            PDPT_PHYS => pdpt.as_mut_bytes(),
                            other => panic!("unexpected phys {other:#x}"),
                        },
                        |dst, len| {
                            let mut i = 0usize;
                            while i < len {
                                // SAFETY: `dst` points to a 4-KiB `AlignedPage`.
                                ptr::write_volatile(dst.add(i), 0u8);
                                i += 1;
                            }
                        },
                    );
                },
            )
        };

        assert_eq!(stat, EfiStatus::SUCCESS);
        assert_eq!(*events.borrow(), ["heap_alloc", "pt_init"]);
        assert_eq!(heap::base(), SYNTH_HEAP_BASE);
        assert_eq!(heap::curr(), SYNTH_HEAP_BASE + (2 * PAGE_SIZE) as u64);

        let cr3 = page_tables::identity_cr3();
        assert_eq!(cr3.raw(), PML4_PHYS);
        assert_eq!(cr3.address_of_page_directory(), PML4_PHYS >> PAGE_SHIFT);

        let map_ro = |phys: PhysAddr| match phys {
            PML4_PHYS => pml4.as_const_bytes(),
            PDPT_PHYS => pdpt.as_const_bytes(),
            other => panic!("unexpected phys {other:#x}"),
        };
        // SAFETY: `cr3` walks our live synthetic `pml4` and `pdpt`.
        assert!(unsafe { page_tables::is_va_exec_with(cr3, 0x0000_0000_0000_0000, map_ro) });
        // SAFETY: `cr3` walks our live synthetic `pml4` and `pdpt`.
        assert!(unsafe { page_tables::is_va_exec_with(cr3, 0x0000_007F_FFFF_F000, map_ro) });
        // SAFETY: `cr3` stops on non-present PML4[1].
        assert!(!unsafe { page_tables::is_va_exec_with(cr3, 0x0000_0080_0000_0000, map_ro) });

        // Bounded native-only non-invoked function-pointer retention block for
        // public `mem::init_with`.
        #[cfg(not(miri))]
        {
            type AllocFn = fn(usize) -> Result<PhysAddr, EfiStatus>;
            let public_init_with: unsafe fn(AllocFn) -> EfiStatus = init_with;
            let retained: *const () = core::hint::black_box(public_init_with as *const ());
            assert!(!retained.is_null());
        }
    }
}
