#![cfg_attr(not(test), no_std)]

//! Bare-metal Hyper-V VMEXIT attachment (`no_std`, `x86_64`, Intel VT-x / AMD-V).
//!
//! Reference source: `reference-hyper-reV/hyperv-attachment/src/`.
//! Exposes all attachment subsystems and the `/ENTRY:entry_point` bootstrap (`main.cpp`).

pub mod arch;
pub mod deps;
pub mod intr;
pub mod logs;
pub mod mem;
pub mod slat;
pub mod sync;
pub mod vcpu;
pub mod vmexit;

#[cfg(all(feature = "intel", feature = "amd"))]
compile_error!("Features `intel` and `amd` are mutually exclusive.");

#[cfg(not(any(feature = "intel", feature = "amd")))]
compile_error!("Exactly one of features `intel` or `amd` must be enabled.");

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Win64 ABI signature of [`entry_point`] invoked by `uefi-boot` after loading and relocating
/// `hyperv-attachment.dll` into the PML4\[255\] identity map (`main.cpp:10`).
pub type EntryPointFn =
    unsafe extern "win64" fn(*const shared::boot_info::BootInfo) -> *mut core::ffi::c_void;

const _: () = {
    assert!(core::mem::size_of::<usize>() == 8);
    assert!(core::mem::size_of::<*const shared::boot_info::BootInfo>() == 8);
    assert!(core::mem::size_of::<*mut core::ffi::c_void>() == 8);
    assert!(core::mem::size_of::<EntryPointFn>() == 8);
    assert!(core::mem::size_of::<vmexit::HandlerFn>() == 8);
    assert!(core::mem::size_of::<shared::boot_info::BootInfo>() == 96);
    assert!(core::mem::align_of::<shared::boot_info::BootInfo>() == 8);
};

/// Injectable core of [`entry_point`] (`main.cpp:10-20`, `docs/PORTING.md` §5 #65).
///
/// Returns `core::ptr::null_mut()` without dereferencing `bi` or running any subsystem
/// initializer if `bi.is_null()`. Otherwise executes the exact startup sequence and
/// returns `detour_ptr`.
///
/// # Safety
/// - **Null exemption:** When `bi.is_null()`, `bi` is never dereferenced and no callback runs.
/// - When `!bi.is_null()`, `bi` must be properly aligned, live, initialized, and readable for
///   `&shared::boot_info::BootInfo` with no concurrent writers for the duration of this call.
#[allow(clippy::too_many_arguments)]
#[inline]
unsafe fn entry_point_with<FGuard, FPage, FVcpu, FArch, FVmexit, FHook, FLogs>(
    bi: *const shared::boot_info::BootInfo,
    init_guard: FGuard,
    init_page: FPage,
    init_vcpu: FVcpu,
    init_arch: FArch,
    init_vmexit: FVmexit,
    init_hook: FHook,
    init_logs: FLogs,
    detour_ptr: *mut core::ffi::c_void,
) -> *mut core::ffi::c_void
where
    FGuard: FnOnce(&shared::boot_info::BootInfo),
    FPage: FnOnce(&shared::boot_info::BootInfo),
    FVcpu: FnOnce(&shared::boot_info::BootInfo),
    FArch: FnOnce(&shared::boot_info::BootInfo),
    FVmexit: FnOnce(&shared::boot_info::BootInfo),
    FHook: FnOnce(&shared::boot_info::BootInfo),
    FLogs: FnOnce(),
{
    if bi.is_null() {
        return core::ptr::null_mut();
    }

    // SAFETY: `bi` is checked non-null above; caller guarantees `bi` points to a live, properly
    // aligned, initialized `BootInfo` with no concurrent writers for the duration of this call.
    let bi_ref = unsafe { &*bi };

    init_guard(bi_ref);
    init_page(bi_ref);
    init_vcpu(bi_ref);
    init_arch(bi_ref);
    init_vmexit(bi_ref);
    init_hook(bi_ref);
    init_logs();

    detour_ptr
}

/// Bare-metal DLL entry point (`/ENTRY:entry_point`) invoked once by `uefi-boot` before launching
/// Hyper-V (`reference-hyper-reV/hyperv-attachment/src/main.cpp:10-20`).
///
/// Returns `core::ptr::null_mut()` fail-closed when `bi.is_null()`. Otherwise initializes all six
/// attachment subsystems in exact dependency order:
/// 1. [`mem::guest::init_phys_mem_guard`] & [`mem::alloc::page::init`]
/// 2. [`vcpu::init`]
/// 3. [`arch::init`]
/// 4. [`vmexit::init`] (also initializing `vmexit::first::BOOT_IMG`)
/// 5. [`slat::hook::init`]
/// 6. [`logs::init`]
///
/// and returns the address of [`vmexit::detour`] for `uefi-boot` to hook into Hyper-V's VMEXIT
/// path.
///
/// # Safety
/// - **Null exemption:** When `bi.is_null()`, returns `core::ptr::null_mut()` without
///   dereferencing `bi` or mutating any global state.
/// - When `!bi.is_null()`:
///   - Must execute once during single-threaded post-`ExitBootServices` boot handoff strictly
///     before any VMEXIT occurs or any secondary logical processor enters attachment code, with no
///     attachment locks held and outside NMI context.
///   - `bi` must be properly aligned, live, initialized, and readable as
///     `&shared::boot_info::BootInfo` for the duration of this call.
///   - Caller must uphold every startup precondition of [`mem::alloc::page::init`],
///     [`vcpu::init`], [`arch::init`] (including readable `bi.vmcb_gadget` on AMD),
///     [`vmexit::init`] (including live Win64 `bi.orig_vmexit_handler` and `bi.boot_img`),
///     [`slat::hook::init`], and [`logs::init`].
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn entry_point(
    bi: *const shared::boot_info::BootInfo,
) -> *mut core::ffi::c_void {
    let detour_fn: vmexit::HandlerFn = vmexit::detour;
    let detour_ptr = (detour_fn as *const ())
        .cast_mut()
        .cast::<core::ffi::c_void>();

    // SAFETY: `bi` is either null (handled fail-closed without dereference) or guaranteed by the
    // caller to point to a live, aligned, initialized `BootInfo` during single-threaded startup;
    // caller upholds all subsystem initialization preconditions.
    unsafe {
        entry_point_with(
            bi,
            |info| {
                // SAFETY: Caller guarantees single-threaded `entry_point` context and valid
                // identity-mapped `info.ram_map_phys` when non-zero.
                mem::guest::init_phys_mem_guard(info);
            },
            |info| {
                // SAFETY: Caller guarantees valid single-threaded `entry_point` heap handoff.
                let _ = mem::alloc::page::init(info);
            },
            |info| {
                let _ = vcpu::init(info);
            },
            |info| {
                // SAFETY: Caller guarantees valid single-threaded `entry_point` backend init
                // (including readable `info.vmcb_gadget` on AMD).
                arch::init(info);
            },
            |info| {
                // SAFETY: Caller guarantees write-once single-threaded `vmexit::init` /
                // `vmexit::first::init` strictly before any VMEXIT.
                vmexit::init(info);
            },
            |info| {
                slat::hook::init(info);
            },
            || {
                let _ = logs::init();
            },
            detour_ptr,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::RefCell;
    use shared::boot_info::{BootInfo, PhysRange};
    use std::vec::Vec;

    #[test]
    fn entry_point_null_boot_info_returns_null_without_running_inits() {
        // Real exported `entry_point` must fail closed on null `BootInfo` without touching any
        // globals or dereferencing memory.
        // SAFETY: Null pointer is explicitly admitted by `entry_point`'s null exemption.
        let real_ret = unsafe { entry_point(core::ptr::null()) };
        assert!(real_ret.is_null());

        // Injectable core must return null without calling any of the 6 initializers even when a
        // non-null detour pointer is supplied.
        let detour_fn: vmexit::HandlerFn = vmexit::detour;
        let detour_ptr = (detour_fn as *const ())
            .cast_mut()
            .cast::<core::ffi::c_void>();

        // SAFETY: Null pointer is explicitly admitted by `entry_point_with`'s null exemption.
        let mock_ret = unsafe {
            entry_point_with(
                core::ptr::null(),
                |_| panic!("phys_mem_guard::init must not run on null BootInfo"),
                |_| panic!("page::init must not run on null BootInfo"),
                |_| panic!("vcpu::init must not run on null BootInfo"),
                |_| panic!("arch::init must not run on null BootInfo"),
                |_| panic!("vmexit::init must not run on null BootInfo"),
                |_| panic!("slat::hook::init must not run on null BootInfo"),
                || panic!("logs::init must not run on null BootInfo"),
                detour_ptr,
            )
        };
        assert!(mock_ret.is_null());
    }

    #[test]
    fn entry_point_runs_six_init_steps_in_exact_order_and_returns_detour_ptr() {
        let bi = BootInfo {
            orig_vmexit_handler: core::ptr::without_provenance_mut(0xFFFF_F800_1122_3344),
            vmcb_gadget: core::ptr::without_provenance_mut(0xFFFF_F800_5566_7788),
            boot_img: PhysRange {
                base: 0x0010_0000,
                size: 0x0002_0000,
            },
            heap_range: PhysRange {
                base: 0x0400_0000,
                size: 0x0200_0000,
            },
            usable_heap_base: 0x0401_0000,
            curr_cpu_id_gs_off: 0x184,
            cpu_count: 16,
            ram_map_phys: 0x0400_2000,
            ram_map_count: 3,
            hypercall_key: 0x0000_1234_5678_9ABC,
        };

        let events: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        let detour_fn: vmexit::HandlerFn = vmexit::detour;
        let expected_detour = (detour_fn as *const ())
            .cast_mut()
            .cast::<core::ffi::c_void>();

        // SAFETY: `&bi` is a live, aligned, initialized stack-local `BootInfo`.
        let ret = unsafe {
            entry_point_with(
                &bi,
                |info| {
                    assert!(core::ptr::eq(info, &bi));
                    assert_eq!(*info, bi);
                    events.borrow_mut().push("mem::guest::init_phys_mem_guard");
                },
                |info| {
                    assert!(core::ptr::eq(info, &bi));
                    assert_eq!(*info, bi);
                    events.borrow_mut().push("mem::alloc::page::init");
                },
                |info| {
                    assert!(core::ptr::eq(info, &bi));
                    assert_eq!(info.cpu_count, 16);
                    assert_eq!(info.curr_cpu_id_gs_off, 0x184);
                    events.borrow_mut().push("vcpu::init");
                },
                |info| {
                    assert!(core::ptr::eq(info, &bi));
                    assert_eq!(info.vmcb_gadget, bi.vmcb_gadget);
                    events.borrow_mut().push("arch::init");
                },
                |info| {
                    assert!(core::ptr::eq(info, &bi));
                    assert_eq!(info.orig_vmexit_handler, bi.orig_vmexit_handler);
                    assert_eq!(info.boot_img, bi.boot_img);
                    events.borrow_mut().push("vmexit::init");
                },
                |info| {
                    assert!(core::ptr::eq(info, &bi));
                    assert_eq!(info.heap_range, bi.heap_range);
                    events.borrow_mut().push("slat::hook::init");
                },
                || {
                    events.borrow_mut().push("logs::init");
                },
                expected_detour,
            )
        };

        assert_eq!(
            events.borrow().as_slice(),
            &[
                "mem::guest::init_phys_mem_guard",
                "mem::alloc::page::init",
                "vcpu::init",
                "arch::init",
                "vmexit::init",
                "slat::hook::init",
                "logs::init",
            ]
        );
        assert_eq!(ret, expected_detour);
        assert!(!ret.is_null());
    }

    #[test]
    fn entry_point_startup_initializes_phys_mem_guard_with_boot_info_ram_ranges() {
        use crate::arch::defs::PAGE_SIZE;
        use crate::mem::guest::{PhysGuardRange, active_phys_mem_guard, init_phys_mem_guard};
        use crate::mem::map::test_override::with_identity_map;

        #[repr(align(4096))]
        struct AlignedRamTable([u8; 4 * PAGE_SIZE]);

        mem::guest::test_guard_sync::with_exclusive_phys_mem_guard(|| {
            let mut arena = AlignedRamTable([0u8; 4 * PAGE_SIZE]);
            let table_phys = 2 * PAGE_SIZE;
            let expected_ram = [
                PhysRange {
                    base: 0x0010_0000,
                    size: 0x0FF0_0000,
                },
                PhysRange {
                    base: 0x1_0000_0000,
                    size: 0x4000_0000,
                },
            ];

            // SAFETY: `table_phys` is 4 KiB-aligned inside `arena.0` with room for 2 `PhysRange`s.
            unsafe {
                let dst = arena.0.as_mut_ptr().add(table_phys).cast::<PhysRange>();
                dst.add(0).write(expected_ram[0]);
                dst.add(1).write(expected_ram[1]);
            }

            let bi = BootInfo {
                orig_vmexit_handler: core::ptr::without_provenance_mut(0xFFFF_F800_1122_3344),
                vmcb_gadget: core::ptr::without_provenance_mut(0xFFFF_F800_5566_7788),
                boot_img: PhysRange {
                    base: 0x0020_0000,
                    size: 0x0002_0000,
                },
                heap_range: PhysRange {
                    base: 0x0400_0000,
                    size: 0x0200_0000,
                },
                usable_heap_base: 0x0401_0000,
                curr_cpu_id_gs_off: 0x184,
                cpu_count: 8,
                ram_map_phys: table_phys,
                ram_map_count: expected_ram.len(),
                hypercall_key: 0x0000_CAFE_BABE_0001,
            };

            let detour_fn: vmexit::HandlerFn = vmexit::detour;
            let expected_detour = (detour_fn as *const ())
                .cast_mut()
                .cast::<core::ffi::c_void>();

            // SAFETY: `arena.0` is 4 KiB-aligned and live for the closure; serialized exclusively.
            let ret = unsafe {
                with_identity_map(arena.0.as_mut_ptr(), || {
                    entry_point_with(
                        &bi,
                        |info| {
                            // Exact startup wiring from `entry_point`.
                            init_phys_mem_guard(info);
                        },
                        |_| {},
                        |_| {},
                        |_| {},
                        |_| {},
                        |_| {},
                        || {},
                        expected_detour,
                    )
                })
            };

            assert_eq!(ret, expected_detour);

            let guard = active_phys_mem_guard();
            assert_eq!(
                guard.heap_range,
                PhysGuardRange::from_start_end(0x0400_0000, 0x0600_0000)
            );
            assert_eq!(
                guard.boot_img,
                PhysGuardRange::from_start_end(0x0020_0000, 0x0022_0000)
            );
            assert_eq!(
                guard.ram_ranges,
                Some(
                    &[
                        PhysGuardRange::from_start_end(0x0010_0000, 0x1000_0000),
                        PhysGuardRange::from_start_end(0x1_0000_0000, 0x1_4000_0000),
                    ][..]
                )
            );

            // Guard allows ordinary usable RAM and rejects MMIO hole, boot_img, and heap_range.
            assert!(guard.is_phys_range_allowed(0x0010_0000, 0x1000));
            assert!(guard.is_phys_range_allowed(0x1_1000_0000, 0x2000));
            assert!(!guard.is_phys_range_allowed(0xFEE0_0000, 0x1000)); // LAPIC MMIO
            assert!(!guard.is_phys_range_allowed(0x0020_0000, 0x1000)); // boot_img inside RAM
            assert!(!guard.is_phys_range_allowed(0x0400_0000, 0x1000)); // heap_range inside RAM
        });
    }

    #[test]
    fn entry_point_and_detour_abi_signatures_and_native_retention() {
        let ep_fn: EntryPointFn = entry_point;
        let detour_fn: vmexit::HandlerFn = vmexit::detour;

        let ep_raw: *const () = core::hint::black_box(ep_fn as *const ());
        let detour_raw: *const () = core::hint::black_box(detour_fn as *const ());

        assert!(!ep_raw.is_null());
        assert!(!detour_raw.is_null());
        assert_ne!(ep_raw, detour_raw);
    }
}
