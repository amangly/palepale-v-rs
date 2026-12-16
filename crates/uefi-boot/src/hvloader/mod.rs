//! `hvloader.dll` launch-hypervisor inline hook and post-`ExitBootServices`
//! `CR3` / identity-PML4 trampoline for `uefi-boot`.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/hvloader/hvloader.hpp` (9 lines)
//! - `reference-hyper-reV/uefi-boot/src/hvloader/hvloader.cpp` (65 lines)
//! - `docs/PORTING.md` §3.6, §5 #1, #11, #73
//! - `docs/LIFETIMES.tsv` row 63 (`uefi_boot::hvloader::*`)
//!
//! # Post-`ExitBootServices` & Borrow Discipline
//!
//! [`place_hooks`] executes during Boot Services when `winload.efi` loads
//! `hvloader.dll`. It safely probes `OptionalHeader64::size_of_image` via
//! unaligned raw reads, scans the validated [`pe::ImageRef`] for
//! [`crate::sig::HVLOADER_LAUNCH_HV`], drops all `&[u8]` / `ImageRef` borrows
//! strictly before [`Hook::create`], and installs `launch_hv_detour`.
//!
//! `launch_hv_detour` executes **after** `ExitBootServices`: it performs
//! **zero** Boot Services calls, **zero** `ConOut` logging, and **zero** heap
//! allocations. It disables its hook, loads the UEFI identity `CR3`, installs
//! the identity PML4E into Hyper-V's PML4 slot `0` (temporary) and persistent
//! slot `255` (`HVA_IDENTITY_MAP_PML4E`), switches to `hyperv_cr3`, runs
//! [`crate::hyperv::place_hooks`], reloads the identity `CR3`, restores slot
//! `0` to `orig_pml4e` (keeping slot `255` mapped), restores `orig_cr3`, and
//! transfers control to the original `hvloader` launch routine.

#[cfg(not(target_arch = "x86_64"))]
compile_error!("uefi-boot::hvloader is x86_64-only");

#[cfg(not(target_endian = "little"))]
compile_error!("uefi-boot::hvloader requires a little-endian target for native PE header reads");

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::{align_of, offset_of, size_of};
use core::ptr;
use core::slice;

use ia32::{Cr3, Pml4e64};
use pe::{DosHeader, FileHeader, ImageRef, NtHeaders, OptionalHeader64};
use shared::identity_map::HVA_IDENTITY_MAP_PML4E;

use crate::arch;
use crate::efi::status::EfiStatus;
use crate::hook::{Hook, STUB_SIZE};
use crate::mem::page_tables;
use crate::sig;

/// Signature of `hvloader.dll`'s hypervisor launch routine (`launch_hv_fn` in
/// `hvloader.cpp:7`, `PORTING.md` §5 #73).
pub type LaunchHvFn = unsafe extern "efiapi" fn(Cr3, *mut c_void, *mut c_void, Cr3);

/// Single-core / externally synchronized interior-mutable static wrapper
/// (`docs/PORTING.md` §1).
///
/// Replaces Rust 2024's forbidden `&mut static mut` references without using
/// unstable `core::cell::SyncUnsafeCell`. Access exclusively via `.get()`.
#[repr(transparent)]
struct SyncCell<T>(UnsafeCell<T>);

// SAFETY: `uefi-boot` executes single-core on the BSP, and host/Miri unit tests
// serialize access via `test_sync::HvloaderTestGuard`.
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }

    const fn get(&self) -> *mut T {
        self.0.get()
    }
}

/// Active inline hook on `hvloader`'s launch-hypervisor routine
/// (`launch_hv_hk` in `hvloader.cpp:11`).
static LAUNCH_HV_HK: SyncCell<Hook> = SyncCell::new(Hook::empty());

/// Single retained function-pointer identity for `launch_hv_detour` address
/// publication (`AGENTS.md` §4.11).
const LAUNCH_HV_DETOUR_FN: LaunchHvFn = launch_hv_detour;

/// Safely probes `OptionalHeader64::size_of_image` from a raw mapped PE32+
/// image base pointer via unaligned reads without forming Rust references.
///
/// Rejects null pointers, invalid DOS/NT/PE32+ signatures, negative or
/// overlapping `lfanew` (`< 0x40`), undersized optional headers (`< 0x70`),
/// `size_of_image` smaller than the declared headers, sizes exceeding
/// `isize::MAX`, and address-space wraparound.
///
/// # Safety
/// - If `img` is non-null, `[img, img + size_of::<DosHeader>())` must be valid
///   for unaligned reads of initialized bytes.
/// - If the DOS header is valid (`DOS_MAGIC` and `lfanew >= 0x40`),
///   `[img + lfanew, img + lfanew + NtHeaders::FIXED_SIZE)` must be valid for
///   unaligned reads of initialized bytes.
#[must_use]
unsafe fn probe_mapped_pe_size(img: *const u8) -> Option<usize> {
    if img.is_null() {
        return None;
    }

    // SAFETY: Caller guarantees `[img, img + size_of::<DosHeader>())` is
    // initialized readable memory; `read_unaligned` requires alignment 1.
    let dos = unsafe { ptr::read_unaligned(img.cast::<DosHeader>()) };
    if !dos.ok() || dos.lfanew < 0 {
        return None;
    }

    let lfanew = usize::try_from(dos.lfanew).ok()?;
    if lfanew < size_of::<DosHeader>() {
        return None;
    }

    let fixed_end = lfanew.checked_add(NtHeaders::FIXED_SIZE)?;
    if fixed_end > isize::MAX as usize || img.addr().checked_add(fixed_end).is_none() {
        return None;
    }

    // SAFETY: `fixed_end <= isize::MAX`, non-wrapping, and caller guarantees
    // the NT fixed prefix at `[img + lfanew, img + fixed_end)` is readable when
    // the DOS header is valid.
    let nt_ptr = unsafe { img.add(lfanew) };
    // SAFETY: `nt_ptr` has at least `NtHeaders::FIXED_SIZE` (0x88) readable bytes.
    let signature = unsafe { ptr::read_unaligned(nt_ptr.cast::<u32>()) };
    if signature != NtHeaders::NT_SIGNATURE {
        return None;
    }

    // SAFETY: `FILE_HEADER_OFFSET + size_of::<FileHeader>() == 0x18 <= 0x88`.
    let file_hdr = unsafe {
        ptr::read_unaligned(
            nt_ptr
                .add(NtHeaders::FILE_HEADER_OFFSET)
                .cast::<FileHeader>(),
        )
    };
    let opt_size = usize::from(file_hdr.size_of_optional_header);
    if opt_size < OptionalHeader64::FIXED_SIZE {
        return None;
    }

    // SAFETY: `OPTIONAL_HEADER_OFFSET == 0x18`; both `magic` (`+0x00`) and
    // `size_of_image` (`+0x38`) lie strictly inside `OptionalHeader64::FIXED_SIZE` (0x70).
    let opt_ptr = unsafe { nt_ptr.add(NtHeaders::OPTIONAL_HEADER_OFFSET) };
    let opt_magic = unsafe { ptr::read_unaligned(opt_ptr.cast::<u16>()) };
    if opt_magic != OptionalHeader64::HDR64_MAGIC {
        return None;
    }

    let size_of_image_u32 = unsafe {
        ptr::read_unaligned(
            opt_ptr
                .add(offset_of!(OptionalHeader64, size_of_image))
                .cast::<u32>(),
        )
    };
    let image_size = usize::try_from(size_of_image_u32).ok()?;
    let opt_end = lfanew
        .checked_add(NtHeaders::OPTIONAL_HEADER_OFFSET)?
        .checked_add(opt_size)?;
    if image_size < opt_end
        || image_size > isize::MAX as usize
        || img.addr().checked_add(image_size).is_none()
    {
        return None;
    }

    Some(image_size)
}

/// Internal seam over hardware `CR3`, PML4, hook, and Hyper-V operations used
/// by [`launch_hv_detour`] and host/Miri tests.
trait LaunchHvOps {
    unsafe fn disable_hook(&mut self);
    unsafe fn load_identity_cr3(&mut self) -> Cr3;
    unsafe fn insert_identity_pml4e(&mut self, cr3: Cr3, idx: usize) -> Pml4e64;
    unsafe fn insert_pml4e(&mut self, cr3: Cr3, pml4e: Pml4e64, idx: usize) -> Pml4e64;
    unsafe fn set_cr3(&mut self, cr3: Cr3);
    unsafe fn place_hyperv_hooks(&mut self, entry_point: *mut c_void) -> EfiStatus;
    unsafe fn call_orig(
        &mut self,
        hyperv_cr3: Cr3,
        hyperv_entry_point: *mut c_void,
        jmp_gadget: *mut c_void,
        kernel_cr3: Cr3,
    );
}

/// Inserts the identity-map PML4E into Hyper-V's PML4 at temporary slot `0`
/// (returning the overwritten original slot-0 entry) and persistent slot
/// [`HVA_IDENTITY_MAP_PML4E`] (`255`) (`populate_page_tables` in
/// `hvloader.cpp:14-24`).
#[must_use]
unsafe fn populate_page_tables_with<O: LaunchHvOps>(ops: &mut O, hyperv_cr3: Cr3) -> Pml4e64 {
    // Slot 0 keeps the UEFI driver mapped while running `hyperv::place_hooks`
    // under `hyperv_cr3`; it is restored before transferring to `launch_hv`.
    // SAFETY: Caller guarantees identity `CR3` is active and `hyperv_cr3`'s
    // PML4 is identity-mapped and writable.
    let orig_pml4e = unsafe { ops.insert_identity_pml4e(hyperv_cr3, 0) };

    // Slot 255 (`HVA_IDENTITY_MAP_PML4E`) persists permanently for `hyperv-attachment`.
    // SAFETY: Same live PML4 invariant for `hyperv_cr3`.
    let _ = unsafe { ops.insert_identity_pml4e(hyperv_cr3, HVA_IDENTITY_MAP_PML4E) };

    orig_pml4e
}

/// Restores Hyper-V's PML4 slot `0` to `orig_pml4e` while leaving slot `255`
/// (`HVA_IDENTITY_MAP_PML4E`) intact (`partially_restore_page_tables` in
/// `hvloader.cpp:26-29`).
unsafe fn partially_restore_page_tables_with<O: LaunchHvOps>(
    ops: &mut O,
    hyperv_cr3: Cr3,
    orig_pml4e: Pml4e64,
) {
    // SAFETY: Caller guarantees identity `CR3` is active and `hyperv_cr3`'s
    // PML4 is identity-mapped and writable.
    let _ = unsafe { ops.insert_pml4e(hyperv_cr3, orig_pml4e, 0) };
}

/// Shared injectable detour orchestration core for [`launch_hv_detour`] and
/// host/Miri unit tests (`launch_hv_detour` in `hvloader.cpp:31-52`,
/// `PORTING.md` §5 #73).
///
/// Executes the exact 10-step post-`ExitBootServices` sequence:
/// 1. Disable `launch_hv_hk` (restoring the original 14-byte prologue).
/// 2. Switch to identity `CR3`, saving `orig_cr3`.
/// 3. Insert identity PML4E into `hyperv_cr3` slot `0` (saving `orig_pml4e`).
/// 4. Insert identity PML4E into `hyperv_cr3` slot `255` (persistent).
/// 5. Switch to `hyperv_cr3`.
/// 6. Call `hyperv::place_hooks(hyperv_entry_point)`.
/// 7. Reload identity `CR3`.
/// 8. Restore `hyperv_cr3` slot `0` to `orig_pml4e` (slot `255` persists).
/// 9. Restore `orig_cr3`.
/// 10. Invoke the original `hvloader` launch routine with all 4 arguments.
unsafe fn launch_hv_detour_with<O: LaunchHvOps>(
    ops: &mut O,
    hyperv_cr3: Cr3,
    hyperv_entry_point: *mut c_void,
    jmp_gadget: *mut c_void,
    kernel_cr3: Cr3,
) {
    // SAFETY: Caller guarantees all step preconditions on `ops`.
    unsafe {
        ops.disable_hook();

        let orig_cr3 = ops.load_identity_cr3();

        let orig_pml4e = populate_page_tables_with(ops, hyperv_cr3);

        // `hyperv_cr3` now contains the temporary slot-0 identity map.
        ops.set_cr3(hyperv_cr3);

        let _ = ops.place_hyperv_hooks(hyperv_entry_point);

        let _ = ops.load_identity_cr3();

        partially_restore_page_tables_with(ops, hyperv_cr3, orig_pml4e);

        ops.set_cr3(orig_cr3);

        ops.call_orig(hyperv_cr3, hyperv_entry_point, jmp_gadget, kernel_cr3);
    }
}

#[cfg(target_os = "uefi")]
#[inline]
pub(crate) unsafe fn com1_write_bytes(bytes: &[u8]) {
    for &b in bytes {
        let mut spins = 0u32;
        while spins < 10_000 {
            let lsr: u8;
            // SAFETY: CPL 0 post-ExitBootServices hardware COM1 LSR poll.
            unsafe {
                core::arch::asm!(
                    "in al, dx",
                    in("dx") 0x3FDu16,
                    out("al") lsr,
                    options(nomem, nostack, preserves_flags),
                );
            }
            if (lsr & 0x20) != 0 {
                break;
            }
            spins += 1;
        }
        // SAFETY: CPL 0 post-ExitBootServices hardware COM1 THR write.
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") 0x3F8u16,
                in("al") b,
                options(nomem, nostack, preserves_flags),
            );
        }
    }
}

#[cfg(target_os = "uefi")]
#[inline]
pub(crate) unsafe fn com1_write_hex_line(prefix: &[u8], val: usize) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 20];
    buf[0] = b'0';
    buf[1] = b'x';
    let mut started = false;
    let mut pos = 2usize;
    let mut shift = (usize::BITS - 4) as i32;
    while shift >= 0 {
        let nibble = ((val >> (shift as u32)) & 0xf) as usize;
        if nibble != 0 || started || shift == 0 {
            started = true;
            buf[pos] = HEX[nibble];
            pos += 1;
        }
        shift -= 4;
    }
    buf[pos] = b'\r';
    buf[pos + 1] = b'\n';
    pos += 2;
    // SAFETY: Caller upholds CPL 0 COM1 port I/O preconditions.
    unsafe {
        com1_write_bytes(prefix);
        com1_write_bytes(&buf[..pos]);
    }
}

struct HardwareLaunchHvOps;

impl LaunchHvOps for HardwareLaunchHvOps {
    #[inline]
    unsafe fn disable_hook(&mut self) {
        // SAFETY: Single-core post-ExitBootServices BSP; `LAUNCH_HV_HK` holds
        // the active hook installed by `place_hooks`.
        let hk = unsafe { ptr::read(LAUNCH_HV_HK.get()) };
        // SAFETY: Caller upholds CPL 0 `CR0.WP` and quiescence contracts.
        unsafe {
            hk.disable();
        }
    }

    #[inline]
    unsafe fn load_identity_cr3(&mut self) -> Cr3 {
        #[cfg(target_os = "uefi")]
        // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
        unsafe {
            com1_write_bytes(b"ib-payload: launch_hv load_identity_cr3\r\n");
        }
        // SAFETY: Identity page tables were built during Boot Services and map
        // the active UEFI driver code/stack compatibly across the switch.
        unsafe { page_tables::load_identity_cr3() }
    }

    #[inline]
    unsafe fn insert_identity_pml4e(&mut self, cr3: Cr3, idx: usize) -> Pml4e64 {
        // SAFETY: Identity `CR3` is currently loaded, making both the identity
        // PML4 and `cr3`'s PML4 identity-mapped and accessible.
        unsafe { page_tables::insert_identity_pml4e(cr3, idx) }
    }

    #[inline]
    unsafe fn insert_pml4e(&mut self, cr3: Cr3, pml4e: Pml4e64, idx: usize) -> Pml4e64 {
        // SAFETY: Identity `CR3` is currently loaded, making `cr3`'s PML4
        // identity-mapped and writable.
        unsafe { page_tables::insert_pml4e(cr3, pml4e, idx) }
    }

    #[inline]
    unsafe fn set_cr3(&mut self, cr3: Cr3) {
        // SAFETY: Target `cr3` maps the active execution context compatibly.
        unsafe { arch::set_cr3(cr3) }
    }

    #[inline]
    unsafe fn place_hyperv_hooks(&mut self, entry_point: *mut c_void) -> EfiStatus {
        #[cfg(feature = "no-hyperv-hooks")]
        let status = {
            let _ = entry_point;
            let bi = shared::boot_info::BootInfo {
                orig_vmexit_handler: ptr::null_mut(),
                vmcb_gadget: ptr::null_mut(),
                boot_img: shared::boot_info::PhysRange {
                    base: crate::efi::boot::curr_phys_base() as usize,
                    size: crate::efi::boot::curr_img_size() as usize,
                },
                heap_range: shared::boot_info::PhysRange {
                    base: crate::mem::heap::base() as usize,
                    size: crate::mem::heap::size(),
                },
                usable_heap_base: crate::mem::heap::curr() as usize,
                curr_cpu_id_gs_off: 0,
                cpu_count: crate::efi::boot::cpu_count(),
                ram_map_phys: crate::mem::ram_map::phys_addr() as usize,
                ram_map_count: crate::mem::ram_map::count(),
                hypercall_key: crate::efi::boot_key::key(),
            };
            // SAFETY: `hyperv_cr3` is active with identity maps in PML4[0] and
            // PML4[255], and `bi` is a live, initialized `BootInfo` populated
            // from the Boot Services environment snapshot.
            let detour = unsafe { crate::hva::call_entry_point(&bi) };
            if detour.is_null() {
                EfiStatus::NOT_FOUND
            } else {
                EfiStatus::SUCCESS
            }
        };
        #[cfg(not(feature = "no-hyperv-hooks"))]
        // SAFETY: `hyperv_cr3` is active with identity maps in PML4[0] and
        // PML4[255], and `entry_point` is Hyper-V's entry point.
        let status = unsafe { crate::hyperv::place_hooks(entry_point) };
        #[cfg(target_os = "uefi")]
        // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
        unsafe {
            com1_write_hex_line(b"ib-payload: launch_hv hyper-v hooks -> ", status.value());
        }
        status
    }

    #[inline]
    unsafe fn call_orig(
        &mut self,
        hyperv_cr3: Cr3,
        hyperv_entry_point: *mut c_void,
        jmp_gadget: *mut c_void,
        kernel_cr3: Cr3,
    ) {
        #[cfg(feature = "debug-markers")]
        {
            // SAFETY: Single-core post-ExitBootServices BSP with `orig_cr3`
            // restored (the same CR3 context in which `record_stage(0x40)` ran).
            if let Some(info) = unsafe { crate::hyperv::last_info() } {
                crate::efi::record_info(info);
            }
            crate::efi::flush_queued_stages();
        }
        #[cfg(target_os = "uefi")]
        // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
        unsafe {
            com1_write_bytes(b"ib-payload: launch_hv calling orig\r\n");
        }
        // SAFETY: Single-core post-ExitBootServices BSP; `LAUNCH_HV_HK` was
        // initialized by `place_hooks` and restored by `disable_hook`.
        let target = unsafe { ptr::read(LAUNCH_HV_HK.get()).target() };
        // SAFETY: `target` is the live restored `hvloader` launch routine
        // matching the x86-64 `LaunchHvFn` (`extern "efiapi"`) ABI.
        let orig: LaunchHvFn = unsafe { core::mem::transmute::<*mut u8, LaunchHvFn>(target) };
        // SAFETY: `orig_cr3`, `hyperv_cr3` PML4[0], and the target prologue
        // have all been restored.
        unsafe {
            orig(hyperv_cr3, hyperv_entry_point, jmp_gadget, kernel_cr3);
        }
        #[cfg(target_os = "uefi")]
        // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
        unsafe {
            com1_write_bytes(b"ib-payload: launch_hv orig returned\r\n");
        }
    }
}

/// Post-`ExitBootServices` detour installed on `hvloader`'s launch-hypervisor
/// routine (`launch_hv_detour` in `hvloader.cpp:31-52`, `PORTING.md` §5 #73).
unsafe extern "efiapi" fn launch_hv_detour(
    hyperv_cr3: Cr3,
    hyperv_entry_point: *mut c_void,
    jmp_gadget: *mut c_void,
    kernel_cr3: Cr3,
) {
    #[cfg(target_os = "uefi")]
    // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
    unsafe {
        com1_write_bytes(b"ib-payload: launch_hv_detour entered\r\n");
    }
    #[cfg(feature = "debug-markers")]
    crate::efi::record_stage(0x40);
    let mut ops = HardwareLaunchHvOps;
    // SAFETY: Invoked by `hvloader.dll` post-ExitBootServices on the single-core
    // BSP at CPL 0 after `place_hooks`, `mem::init_with`, and `hva::load_from_disk`.
    unsafe {
        launch_hv_detour_with(
            &mut ops,
            hyperv_cr3,
            hyperv_entry_point,
            jmp_gadget,
            kernel_cr3,
        );
    }
}

/// Shared injectable core for [`place_hooks`] and host/Miri unit tests
/// (`hvloader::place_hooks` in `hvloader.cpp:55-65`, `PORTING.md` §5 #73).
///
/// # Safety
/// - Must execute in single-core BSP context (or serialized host tests) with no
///   concurrent readers or writers of [`LAUNCH_HV_HK`].
/// - If `img` is non-null, it must satisfy [`probe_mapped_pe_size`]'s header
///   readability preconditions, and when a valid `size_of_image` is reported,
///   `[img, img + size_of_image)` must be a single live, initialized mapped PE
///   image with valid mutable provenance on `img` and no conflicting writes.
/// - `create_hook` must safely install a 14-byte jump thunk at the matched
///   target address inside `img`.
pub(crate) unsafe fn place_hooks_with(
    img: *mut u8,
    detour: *const u8,
    create_hook: impl FnOnce(*mut u8, *const u8) -> Hook,
) -> EfiStatus {
    // SAFETY: Caller upholds mapped PE header readability for `img`.
    let Some(image_size) = (unsafe { probe_mapped_pe_size(img.cast_const()) }) else {
        #[cfg(target_os = "uefi")]
        // SAFETY: Called from `winload::load_pe_image_detour` at CPL 0 where
        // winload's page tables are active and UEFI `ConOut` is unmapped;
        // write directly to COM1 without invoking Boot Services.
        unsafe {
            com1_write_bytes(b"ib-payload: hvloader probe_mapped_pe_size failed\r\n");
        }
        return EfiStatus::NOT_FOUND;
    };

    // Scope `&[u8]` and `ImageRef` strictly before `create_hook` mutates target
    // bytes (`PORTING.md` §5 #73).
    let (target_off, sig_bytes, sig_len) = {
        // SAFETY: `probe_mapped_pe_size` validated non-null `img`,
        // `image_size <= isize::MAX`, and non-wrapping bounds; caller
        // guarantees `[img, img + image_size)` is live initialized PE bytes
        // with no conflicting writes during this read-only scan scope.
        let bytes = unsafe { slice::from_raw_parts(img.cast_const(), image_size) };
        let Some(pe_img) = ImageRef::from_bytes(bytes) else {
            #[cfg(target_os = "uefi")]
            // SAFETY: CPL 0 COM1 diagnostic log under winload page tables.
            unsafe {
                com1_write_bytes(b"ib-payload: hvloader ImageRef::from_bytes failed\r\n");
            }
            return EfiStatus::NOT_FOUND;
        };
        let Some(off) = sig::HVLOADER_LAUNCH_HV.find(&pe_img) else {
            #[cfg(target_os = "uefi")]
            // SAFETY: CPL 0 COM1 diagnostic log under winload page tables.
            unsafe {
                com1_write_bytes(b"ib-payload: hvloader sig not found\r\n");
            }
            return EfiStatus::NOT_FOUND;
        };
        if off.checked_add(STUB_SIZE).is_none_or(|end| end > image_size) {
            #[cfg(target_os = "uefi")]
            // SAFETY: CPL 0 COM1 diagnostic log under winload page tables.
            unsafe {
                com1_write_bytes(b"ib-payload: hvloader sig out of bounds\r\n");
            }
            return EfiStatus::NOT_FOUND;
        }
        let avail = (bytes.len() - off).min(16);
        let mut preview = [0u8; 16];
        preview[..avail].copy_from_slice(&bytes[off..off + avail]);
        (off, preview, avail)
    };

    #[cfg(target_os = "uefi")]
    {
        // SAFETY: CPL 0 COM1 diagnostic log under winload page tables.
        unsafe {
            com1_write_hex_line(b"ib-payload: hvloader sig offset = ", target_off);
        }
        let mut hex_buf = [0u8; 48];
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut pos = 0usize;
        let mut idx = 0usize;
        while idx < sig_len {
            if idx > 0 {
                hex_buf[pos] = b' ';
                pos += 1;
            }
            let b = sig_bytes[idx];
            hex_buf[pos] = HEX[(b >> 4) as usize];
            hex_buf[pos + 1] = HEX[(b & 0x0f) as usize];
            pos += 2;
            idx += 1;
        }
        if let Ok(hex_str) = core::str::from_utf8(&hex_buf[..pos]) {
            // SAFETY: CPL 0 COM1 diagnostic log under winload page tables.
            unsafe {
                com1_write_bytes(b"ib-payload: hvloader sig bytes = ");
                com1_write_bytes(hex_str.as_bytes());
                com1_write_bytes(b"\r\n");
            }
        }
    }
    #[cfg(not(target_os = "uefi"))]
    {
        let _ = (sig_bytes, sig_len);
    }

    // All shared `&[u8]` and `ImageRef` borrows have been dropped.
    // SAFETY: `target_off + STUB_SIZE <= image_size` inside `img`; derived
    // directly from `img` (`*mut u8`) to retain mutable raw provenance.
    let target = unsafe { img.add(target_off) };
    let hk = create_hook(target, detour);

    // SAFETY: Caller guarantees single-core BSP (or serialized test) exclusive
    // access to `LAUNCH_HV_HK`.
    unsafe {
        ptr::write(LAUNCH_HV_HK.get(), hk);
    }

    EfiStatus::SUCCESS
}

/// Locates `sig::HVLOADER_LAUNCH_HV` in the mapped `hvloader.dll` PE32+ image
/// at `img` and installs `launch_hv_detour` via [`Hook::create`]
/// (`hvloader::place_hooks` in `hvloader.cpp:55-65`, `PORTING.md` §5 #73).
///
/// # Safety
/// - Must execute on the single-core BSP at CPL 0 (called from
///   `winload`'s `ImgpLoadPeImage` hook while `hvloader.dll` is mapped).
/// - `img` must be null or point to a live, initialized mapped PE32+ image
///   whose code section is writable once `CR0.WP` is cleared.
/// - All [`Hook::create`] and [`crate::arch::write_protected`] CPL 0 `CR0.WP`
///   and execution-quiescence preconditions must hold.
pub unsafe fn place_hooks(img: *mut u8) -> EfiStatus {
    // SAFETY: Caller upholds mapped PE readability/writability, single-core
    // BSP, and CPL 0 `CR0.WP` preconditions.
    unsafe {
        place_hooks_with(
            img,
            LAUNCH_HV_DETOUR_FN as *const () as *const u8,
            |target, detour| {
                #[cfg(feature = "no-launch-detour")]
                {
                    let _ = (target, detour);
                    Hook::empty()
                }
                #[cfg(not(feature = "no-launch-detour"))]
                // SAFETY: `target` lies inside `hvloader.dll`'s code section
                // with at least `STUB_SIZE` bytes available; caller upholds
                // CPL 0 `CR0.WP` and quiescence contracts.
                {
                    Hook::create(target, detour)
                }
            },
        )
    }
}

#[cfg(test)]
mod test_sync {
    extern crate std;

    use self::std::sync::{Mutex, MutexGuard};
    use core::ptr;

    use crate::hook::Hook;

    static HVLOADER_TEST_LOCK: Mutex<()> = Mutex::new(());

    pub(super) struct HvloaderTestGuard {
        _lock: MutexGuard<'static, ()>,
    }

    impl HvloaderTestGuard {
        pub(super) fn acquire() -> Self {
            let lock = HVLOADER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            // SAFETY: `lock` exclusively serializes all host tests touching
            // `hvloader` statics.
            unsafe {
                ptr::write(super::LAUNCH_HV_HK.get(), Hook::empty());
            }
            Self { _lock: lock }
        }
    }

    impl Drop for HvloaderTestGuard {
        fn drop(&mut self) {
            // SAFETY: `self._lock` remains held until after `drop` finishes.
            unsafe {
                ptr::write(super::LAUNCH_HV_HK.get(), Hook::empty());
            }
        }
    }
}

// Compile-time ABI, pointer-width, and signature pins.
const _: () = {
    assert!(size_of::<LaunchHvFn>() == 8);
    assert!(align_of::<LaunchHvFn>() == 8);
    assert!(size_of::<LaunchHvFn>() == size_of::<*mut u8>());
    assert!(HVA_IDENTITY_MAP_PML4E == 255);
    assert!(sig::HVLOADER_LAUNCH_HV.pattern.len() == 20);
    assert!(sig::HVLOADER_LAUNCH_HV.pattern.len() >= STUB_SIZE);

    // Pin exact production public entrypoint signature without invoking CPL 0 code.
    let _: unsafe fn(*mut u8) -> EfiStatus = place_hooks;
};

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::vec;
    use self::std::vec::Vec;
    use core::cell::UnsafeCell;
    use core::ptr;

    use pe::{
        DataDirectories, DataDirectory, DosHeader, FileHeader, NtHeaders, OptionalHeader64,
        SectionCharacteristics, SectionHeader,
    };

    use crate::arch::{PAGE_SHIFT, PTE_COUNT, PhysAddr};
    use crate::hook::{Hook, STUB_SIZE, encode_stub};
    use crate::mem::page_tables;

    use super::test_sync::HvloaderTestGuard;
    use super::*;

    /// Concrete 20-byte pattern matching `sig::HVLOADER_LAUNCH_HV`.
    const LAUNCH_HV_BYTES: [u8; 20] = [
        0x48, 0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83,
        0xEC, 0x28, 0x48, 0x89, 0x25,
    ];

    #[repr(align(8))]
    struct AlignedImageBuf<const N: usize>(UnsafeCell<[u8; N]>);

    impl<const N: usize> AlignedImageBuf<N> {
        const fn zeroed() -> Self {
            Self(UnsafeCell::new([0u8; N]))
        }

        fn as_mut_ptr(&self) -> *mut u8 {
            self.0.get().cast::<u8>()
        }

        fn copy_from_slice_at(&self, offset: usize, src: &[u8]) {
            assert!(offset + src.len() <= N);
            let dst = self.as_mut_ptr();
            let mut i = 0usize;
            while i < src.len() {
                // SAFETY: `offset + i < N`, accessed solely through `UnsafeCell::get`.
                unsafe {
                    ptr::write(dst.add(offset + i), src[i]);
                }
                i += 1;
            }
        }

        fn read_slice(&self, offset: usize, len: usize) -> Vec<u8> {
            assert!(offset + len <= N);
            let src = self.as_mut_ptr().cast_const();
            let mut out = Vec::with_capacity(len);
            let mut i = 0usize;
            while i < len {
                // SAFETY: `offset + i < N`, initialized byte.
                out.push(unsafe { ptr::read(src.add(offset + i)) });
                i += 1;
            }
            out
        }
    }

    #[repr(align(4096))]
    struct AlignedPml4Page(UnsafeCell<[u64; PTE_COUNT]>);

    impl AlignedPml4Page {
        fn seeded() -> Self {
            let mut words = [0u64; PTE_COUNT];
            let mut i = 0usize;
            while i < PTE_COUNT {
                // Distinct deterministic non-zero sentinel per slot.
                words[i] = 0xA000_0000_0000_0001u64 | ((i as u64) << 12);
                i += 1;
            }
            Self(UnsafeCell::new(words))
        }

        fn as_mut_bytes(&self) -> *mut u8 {
            self.0.get().cast::<u8>()
        }

        fn read_slot(&self, idx: usize) -> Pml4e64 {
            assert!(idx < PTE_COUNT);
            let ptr = self.0.get().cast::<Pml4e64>();
            // SAFETY: `idx < PTE_COUNT`, 4-KiB aligned live `UnsafeCell`.
            unsafe { ptr::read_volatile(ptr.add(idx)) }
        }
    }

    struct SyntheticPeBuilder {
        buf: Vec<u8>,
        lfanew: usize,
        opt_size: u16,
        num_dirs: u32,
        sections: Vec<SectionHeader>,
    }

    impl SyntheticPeBuilder {
        fn new(image_size: usize, lfanew: usize) -> Self {
            Self {
                buf: vec![0u8; image_size],
                lfanew,
                opt_size: size_of::<OptionalHeader64>() as u16,
                num_dirs: DataDirectory::COUNT as u32,
                sections: Vec::new(),
            }
        }

        fn compact_optional_header(mut self) -> Self {
            self.opt_size = OptionalHeader64::FIXED_SIZE as u16;
            self.num_dirs = 0;
            self
        }

        fn write_struct<T: Copy>(&mut self, offset: usize, val: &T) {
            let len = size_of::<T>();
            let dst = &mut self.buf[offset..offset + len];
            // SAFETY: `dst` has exact length `size_of::<T>()`; `write_unaligned`
            // requires alignment 1.
            unsafe {
                ptr::write_unaligned(dst.as_mut_ptr().cast::<T>(), *val);
            }
        }

        fn add_section(
            &mut self,
            name: &[u8],
            rva: u32,
            virtual_size: u32,
            characteristics: u32,
            data: &[u8],
        ) {
            let mut short_name = [0u8; 8];
            let copy_len = name.len().min(8);
            short_name[..copy_len].copy_from_slice(&name[..copy_len]);

            self.sections.push(SectionHeader {
                short_name,
                virtual_size,
                virtual_address: rva,
                size_of_raw_data: virtual_size,
                pointer_to_raw_data: rva,
                pointer_to_relocations: 0,
                pointer_to_linenumbers: 0,
                number_of_relocations: 0,
                number_of_linenumbers: 0,
                characteristics: SectionCharacteristics(characteristics),
            });

            if !data.is_empty() {
                let start = rva as usize;
                self.buf[start..start + data.len()].copy_from_slice(data);
            }
        }

        fn build(mut self) -> Vec<u8> {
            let dos = DosHeader {
                magic: DosHeader::DOS_MAGIC,
                cblp: 0,
                cp: 0,
                crlc: 0,
                cparhdr: 0,
                minalloc: 0,
                maxalloc: 0,
                ss: 0,
                sp: 0,
                csum: 0,
                ip: 0,
                cs: 0,
                lfarlc: 0,
                ovno: 0,
                res: [0; 4],
                oemid: 0,
                oeminfo: 0,
                res2: [0; 10],
                lfanew: self.lfanew as i32,
            };
            self.write_struct(0, &dos);

            let nt = NtHeaders {
                signature: NtHeaders::NT_SIGNATURE,
                file_hdr: FileHeader {
                    machine: FileHeader::MACHINE_X64,
                    number_of_sections: self.sections.len() as u16,
                    time_date_stamp: 0,
                    pointer_to_symbol_table: 0,
                    number_of_symbols: 0,
                    size_of_optional_header: self.opt_size,
                    characteristics: 0x0022,
                },
                optional_hdr: OptionalHeader64 {
                    magic: OptionalHeader64::HDR64_MAGIC,
                    major_linker_version: 14,
                    minor_linker_version: 0,
                    size_of_code: 0x200,
                    size_of_initialized_data: 0x200,
                    size_of_uninitialized_data: 0,
                    address_of_entry_point: 0x400,
                    base_of_code: 0x400,
                    image_base: 0x0000_0001_4000_0000,
                    section_alignment: 0x1000,
                    file_alignment: 0x200,
                    major_operating_system_version: 10,
                    minor_operating_system_version: 0,
                    major_image_version: 0,
                    minor_image_version: 0,
                    major_subsystem_version: 10,
                    minor_subsystem_version: 0,
                    win32_version_value: 0,
                    size_of_image: self.buf.len() as u32,
                    size_of_headers: 0x200,
                    check_sum: 0,
                    subsystem: 10,
                    dll_characteristics: 0,
                    size_of_stack_reserve: 0x10_0000,
                    size_of_stack_commit: 0x1000,
                    size_of_heap_reserve: 0x10_0000,
                    size_of_heap_commit: 0x1000,
                    loader_flags: 0,
                    number_of_rva_and_sizes: self.num_dirs,
                    data_dirs: DataDirectories::default(),
                },
            };

            let nt_write_len = NtHeaders::OPTIONAL_HEADER_OFFSET + usize::from(self.opt_size);
            let mut nt_raw = [0u8; size_of::<NtHeaders>()];
            // SAFETY: `nt_raw` has exact length `size_of::<NtHeaders>()`.
            unsafe {
                ptr::write_unaligned(nt_raw.as_mut_ptr().cast::<NtHeaders>(), nt);
            }
            self.buf[self.lfanew..self.lfanew + nt_write_len]
                .copy_from_slice(&nt_raw[..nt_write_len]);

            let sec_base = self.lfanew + nt_write_len;
            for (idx, sec) in self.sections.clone().iter().enumerate() {
                self.write_struct(sec_base + idx * SectionHeader::SIZE, sec);
            }

            self.buf
        }
    }

    unsafe fn mock_write_hook_stub(target: *mut u8, detour: *const u8) -> Hook {
        let stub = encode_stub(detour.addr());
        let mut i = 0usize;
        while i < STUB_SIZE {
            // SAFETY: Caller guarantees `[target, target + STUB_SIZE)` is
            // writable inside `AlignedImageBuf` with no active Rust references.
            unsafe {
                ptr::write_volatile(target.add(i), stub[i]);
            }
            i += 1;
        }
        Hook::empty()
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum DetourEvent {
        DisableHook,
        LoadIdentityCr3 {
            prev: u64,
            loaded: u64,
        },
        InsertIdentityPml4e {
            cr3: u64,
            idx: usize,
            replaced: u64,
        },
        InsertPml4e {
            cr3: u64,
            idx: usize,
            written: u64,
        },
        SetCr3(u64),
        PlaceHypervHooks {
            entry_point: *mut c_void,
            active_cr3: u64,
            slot0: u64,
            slot255: u64,
        },
        CallOrig {
            hyperv_cr3: u64,
            hyperv_entry_point: *mut c_void,
            jmp_gadget: *mut c_void,
            kernel_cr3: u64,
            active_cr3: u64,
            slot0: u64,
            slot255: u64,
        },
    }

    struct MockLaunchHvOps<'a> {
        identity_cr3: Cr3,
        identity_pml4e: Pml4e64,
        current_cr3: Cr3,
        hyperv_pml4_phys: PhysAddr,
        hyperv_pml4: &'a AlignedPml4Page,
        hyperv_status: EfiStatus,
        events: Vec<DetourEvent>,
    }

    impl LaunchHvOps for MockLaunchHvOps<'_> {
        unsafe fn disable_hook(&mut self) {
            self.events.push(DetourEvent::DisableHook);
        }

        unsafe fn load_identity_cr3(&mut self) -> Cr3 {
            let prev = self.current_cr3;
            self.current_cr3 = self.identity_cr3;
            self.events.push(DetourEvent::LoadIdentityCr3 {
                prev: prev.raw(),
                loaded: self.identity_cr3.raw(),
            });
            prev
        }

        unsafe fn insert_identity_pml4e(&mut self, cr3: Cr3, idx: usize) -> Pml4e64 {
            assert_eq!(
                self.current_cr3, self.identity_cr3,
                "PML4 mutations must run with identity CR3 loaded"
            );
            let expected_phys = self.hyperv_pml4_phys;
            let page_ptr = self.hyperv_pml4.as_mut_bytes();
            // SAFETY: `hyperv_pml4` is a live 4-KiB aligned `UnsafeCell` backing page.
            let prev = unsafe {
                page_tables::insert_pml4e_with(cr3, self.identity_pml4e, idx, |phys| {
                    assert_eq!(phys, expected_phys);
                    page_ptr
                })
            };
            self.events.push(DetourEvent::InsertIdentityPml4e {
                cr3: cr3.raw(),
                idx,
                replaced: prev.raw(),
            });
            prev
        }

        unsafe fn insert_pml4e(&mut self, cr3: Cr3, pml4e: Pml4e64, idx: usize) -> Pml4e64 {
            assert_eq!(
                self.current_cr3, self.identity_cr3,
                "PML4 restore must run with identity CR3 loaded"
            );
            let expected_phys = self.hyperv_pml4_phys;
            let page_ptr = self.hyperv_pml4.as_mut_bytes();
            // SAFETY: `hyperv_pml4` is a live 4-KiB aligned `UnsafeCell` backing page.
            let prev = unsafe {
                page_tables::insert_pml4e_with(cr3, pml4e, idx, |phys| {
                    assert_eq!(phys, expected_phys);
                    page_ptr
                })
            };
            self.events.push(DetourEvent::InsertPml4e {
                cr3: cr3.raw(),
                idx,
                written: pml4e.raw(),
            });
            prev
        }

        unsafe fn set_cr3(&mut self, cr3: Cr3) {
            self.current_cr3 = cr3;
            self.events.push(DetourEvent::SetCr3(cr3.raw()));
        }

        unsafe fn place_hyperv_hooks(&mut self, entry_point: *mut c_void) -> EfiStatus {
            self.events.push(DetourEvent::PlaceHypervHooks {
                entry_point,
                active_cr3: self.current_cr3.raw(),
                slot0: self.hyperv_pml4.read_slot(0).raw(),
                slot255: self.hyperv_pml4.read_slot(HVA_IDENTITY_MAP_PML4E).raw(),
            });
            self.hyperv_status
        }

        unsafe fn call_orig(
            &mut self,
            hyperv_cr3: Cr3,
            hyperv_entry_point: *mut c_void,
            jmp_gadget: *mut c_void,
            kernel_cr3: Cr3,
        ) {
            self.events.push(DetourEvent::CallOrig {
                hyperv_cr3: hyperv_cr3.raw(),
                hyperv_entry_point,
                jmp_gadget,
                kernel_cr3: kernel_cr3.raw(),
                active_cr3: self.current_cr3.raw(),
                slot0: self.hyperv_pml4.read_slot(0).raw(),
                slot255: self.hyperv_pml4.read_slot(HVA_IDENTITY_MAP_PML4E).raw(),
            });
        }
    }

    #[test]
    fn place_hooks_finds_launch_hv_signature_drops_borrow_and_installs_hook() {
        let _guard = HvloaderTestGuard::acquire();

        // Build a valid PE32+ image with 4-byte-aligned `lfanew = 0x44` (matching
        // real MSVC images) and a decoy signature inside non-code `.rdata` before
        // the real signature inside `.text` (`CNT_CODE`).
        let mut rdata = vec![0x90u8; 0x100];
        rdata[0x20..0x20 + LAUNCH_HV_BYTES.len()].copy_from_slice(&LAUNCH_HV_BYTES);

        let mut text = vec![0x90u8; 0x200];
        let text_match_in_sec = 0x48usize;
        text[text_match_in_sec..text_match_in_sec + LAUNCH_HV_BYTES.len()]
            .copy_from_slice(&LAUNCH_HV_BYTES);

        let mut builder = SyntheticPeBuilder::new(0x800, 0x44);
        builder.add_section(
            b".rdata",
            0x300,
            0x100,
            SectionCharacteristics::CNT_INIT_DATA | SectionCharacteristics::MEM_READ,
            &rdata,
        );
        builder.add_section(
            b".text",
            0x400,
            0x200,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ,
            &text,
        );
        let raw_img = builder.build();

        // Place the PE image at deliberate 1-byte misalignment inside an
        // 8-byte-aligned `UnsafeCell` backing to exercise unaligned reads and
        // borrow-before-write under Miri.
        let backing = AlignedImageBuf::<0x801>::zeroed();
        backing.copy_from_slice_at(1, &raw_img);
        // SAFETY: `1 < 0x801`; `[img_ptr, img_ptr + 0x800)` lies inside `backing`.
        let img_ptr = unsafe { backing.as_mut_ptr().add(1) };

        let fake_detour: *const u8 = ptr::without_provenance(0x0000_0000_3344_5566);
        let mut hooked: Option<(*mut u8, *const u8)> = None;

        // SAFETY: Serialized by `HvloaderTestGuard`; `img_ptr` points to a live
        // 0x800-byte mapped PE image in `backing`.
        let stat = unsafe {
            place_hooks_with(img_ptr, fake_detour, |target, detour| {
                hooked = Some((target, detour));
                // SAFETY: `target` lies inside `backing` and all `&[u8]`
                // borrows from `place_hooks_with` have already ended.
                mock_write_hook_stub(target, detour)
            })
        };

        assert_eq!(stat, EfiStatus::SUCCESS);
        let expected_off = 0x400 + text_match_in_sec;
        // SAFETY: `expected_off < 0x800`.
        assert_eq!(hooked, Some((unsafe { img_ptr.add(expected_off) }, fake_detour)));

        // Verify the 14-byte jump thunk overwrote `.text` at `expected_off`,
        // trailing 6 bytes of the 20-byte signature survived intact, and the
        // `.rdata` decoy was NOT modified.
        assert_eq!(
            backing.read_slice(1 + expected_off, STUB_SIZE),
            encode_stub(fake_detour.addr())
        );
        assert_eq!(
            backing.read_slice(1 + expected_off + STUB_SIZE, 6),
            LAUNCH_HV_BYTES[STUB_SIZE..]
        );
        assert_eq!(
            backing.read_slice(1 + 0x320, LAUNCH_HV_BYTES.len()),
            LAUNCH_HV_BYTES
        );
    }

    #[test]
    fn place_hooks_rejects_null_corrupt_pe_headers_and_missing_or_truncated_signature() {
        let _guard = HvloaderTestGuard::acquire();

        let fake_detour: *const u8 = ptr::without_provenance(0x0000_0000_1122_3344);

        // 1. Null image pointer.
        // SAFETY: Null pointer never dereferenced.
        assert_eq!(
            unsafe {
                place_hooks_with(ptr::null_mut(), fake_detour, |_, _| {
                    panic!("create_hook must not run for null img")
                })
            },
            EfiStatus::NOT_FOUND
        );

        // Build a working positive-control PE image first.
        let mut text = vec![0x90u8; 0x200];
        text[0x10..0x10 + LAUNCH_HV_BYTES.len()].copy_from_slice(&LAUNCH_HV_BYTES);
        let mut base_builder = SyntheticPeBuilder::new(0x600, 0x40);
        base_builder.add_section(
            b".text",
            0x300,
            0x200,
            SectionCharacteristics::CNT_CODE | SectionCharacteristics::MEM_EXECUTE,
            &text,
        );
        let valid_pe = base_builder.build();

        let run_expect_not_found = |mutated: &[u8]| {
            let backing = AlignedImageBuf::<0x600>::zeroed();
            backing.copy_from_slice_at(0, mutated);
            // SAFETY: `backing` is live for `mutated.len()` bytes.
            let stat = unsafe {
                place_hooks_with(backing.as_mut_ptr(), fake_detour, |_, _| {
                    panic!("create_hook must not run on rejected PE")
                })
            };
            assert_eq!(stat, EfiStatus::NOT_FOUND);
        };

        // 2. Corrupt DOS magic.
        let mut bad_dos = valid_pe.clone();
        bad_dos[0] = 0x00;
        run_expect_not_found(&bad_dos);

        // 3. Negative `lfanew`.
        let mut neg_lfanew = valid_pe.clone();
        neg_lfanew[0x3C..0x40].copy_from_slice(&(-16i32).to_le_bytes());
        run_expect_not_found(&neg_lfanew);

        // 4. Overlapping `lfanew < size_of::<DosHeader>()` (0x38 < 0x40).
        let mut overlap_lfanew = valid_pe.clone();
        overlap_lfanew[0x3C..0x40].copy_from_slice(&(0x38i32).to_le_bytes());
        run_expect_not_found(&overlap_lfanew);

        // 5. Corrupt NT signature.
        let mut bad_nt = valid_pe.clone();
        bad_nt[0x40..0x44].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        run_expect_not_found(&bad_nt);

        // 6. PE32 optional header magic (`0x010B`) instead of PE32+ (`0x020B`).
        let mut bad_opt_magic = valid_pe.clone();
        let opt_magic_off = 0x40 + NtHeaders::OPTIONAL_HEADER_OFFSET;
        bad_opt_magic[opt_magic_off..opt_magic_off + 2].copy_from_slice(&0x010Bu16.to_le_bytes());
        run_expect_not_found(&bad_opt_magic);

        // 7. Undersized `size_of_optional_header` (`0x6F < 0x70`).
        let mut small_opt = valid_pe.clone();
        let opt_sz_off =
            0x40 + NtHeaders::FILE_HEADER_OFFSET + offset_of!(FileHeader, size_of_optional_header);
        small_opt[opt_sz_off..opt_sz_off + 2].copy_from_slice(&0x006Fu16.to_le_bytes());
        run_expect_not_found(&small_opt);

        // 8. `size_of_image` smaller than declared headers (`0x100 < 0x148`).
        let mut small_img = valid_pe.clone();
        let img_sz_off =
            0x40 + NtHeaders::OPTIONAL_HEADER_OFFSET + offset_of!(OptionalHeader64, size_of_image);
        small_img[img_sz_off..img_sz_off + 4].copy_from_slice(&0x0100u32.to_le_bytes());
        run_expect_not_found(&small_img);

        // 9. Valid PE with signature missing from `.text` (present only in `.rdata`).
        let mut no_sig_builder = SyntheticPeBuilder::new(0x600, 0x40);
        no_sig_builder.add_section(
            b".rdata",
            0x300,
            0x100,
            SectionCharacteristics::CNT_INIT_DATA,
            &text[..0x100],
        );
        no_sig_builder.add_section(
            b".text",
            0x400,
            0x100,
            SectionCharacteristics::CNT_CODE,
            &[0x90u8; 0x100],
        );
        run_expect_not_found(&no_sig_builder.build());

        // 10. Positive control: compact optional header (`size_of_optional_header == 0x70`,
        // 0 data directories) with valid signature succeeds!
        let mut compact_builder = SyntheticPeBuilder::new(0x600, 0x40).compact_optional_header();
        compact_builder.add_section(
            b".text",
            0x300,
            0x200,
            SectionCharacteristics::CNT_CODE | SectionCharacteristics::MEM_EXECUTE,
            &text,
        );
        let compact_pe = compact_builder.build();
        let compact_backing = AlignedImageBuf::<0x600>::zeroed();
        compact_backing.copy_from_slice_at(0, &compact_pe);
        let mut compact_called = false;
        // SAFETY: `compact_backing` holds a valid compact PE32+ image.
        let compact_stat = unsafe {
            place_hooks_with(compact_backing.as_mut_ptr(), fake_detour, |target, detour| {
                compact_called = true;
                // SAFETY: `target` is inside `compact_backing`.
                mock_write_hook_stub(target, detour)
            })
        };
        assert_eq!(compact_stat, EfiStatus::SUCCESS);
        assert!(compact_called);
    }

    #[test]
    fn launch_hv_detour_executes_exact_cr3_pml4_and_hook_sequence() {
        let _guard = HvloaderTestGuard::acquire();

        let hyperv_pml4 = AlignedPml4Page::seeded();
        let orig_slot0 = hyperv_pml4.read_slot(0);
        let orig_slot255 = hyperv_pml4.read_slot(HVA_IDENTITY_MAP_PML4E);

        let hyperv_pml4_phys: PhysAddr = 0x0000_0000_3456_0000;
        let mut hyperv_cr3 = Cr3::new();
        hyperv_cr3.set_address_of_page_directory(hyperv_pml4_phys >> PAGE_SHIFT);

        let orig_cr3 = Cr3::from_raw(0x0000_0000_1111_0000);
        let identity_cr3 = Cr3::from_raw(0x0000_0000_2000_0000);
        let kernel_cr3 = Cr3::from_raw(0x0000_0000_9999_0000);

        let mut identity_pml4e = Pml4e64::new();
        identity_pml4e.set_page_frame_number(0x0002_0001);
        identity_pml4e.set_present(true);
        identity_pml4e.set_write(true);

        let hyperv_entry: *mut c_void = ptr::without_provenance_mut(0xFFFF_F800_0100_1000);
        let jmp_gadget: *mut c_void = ptr::without_provenance_mut(0xFFFF_F800_0100_2000);

        let mut ops = MockLaunchHvOps {
            identity_cr3,
            identity_pml4e,
            current_cr3: orig_cr3,
            hyperv_pml4_phys,
            hyperv_pml4: &hyperv_pml4,
            hyperv_status: EfiStatus::SUCCESS,
            events: Vec::new(),
        };

        // SAFETY: `ops` operates on live synthetic `AlignedPml4Page`.
        unsafe {
            launch_hv_detour_with(&mut ops, hyperv_cr3, hyperv_entry, jmp_gadget, kernel_cr3);
        }

        assert_eq!(
            ops.events,
            [
                DetourEvent::DisableHook,
                DetourEvent::LoadIdentityCr3 {
                    prev: orig_cr3.raw(),
                    loaded: identity_cr3.raw(),
                },
                DetourEvent::InsertIdentityPml4e {
                    cr3: hyperv_cr3.raw(),
                    idx: 0,
                    replaced: orig_slot0.raw(),
                },
                DetourEvent::InsertIdentityPml4e {
                    cr3: hyperv_cr3.raw(),
                    idx: HVA_IDENTITY_MAP_PML4E,
                    replaced: orig_slot255.raw(),
                },
                DetourEvent::SetCr3(hyperv_cr3.raw()),
                DetourEvent::PlaceHypervHooks {
                    entry_point: hyperv_entry,
                    active_cr3: hyperv_cr3.raw(),
                    slot0: identity_pml4e.raw(),
                    slot255: identity_pml4e.raw(),
                },
                DetourEvent::LoadIdentityCr3 {
                    prev: hyperv_cr3.raw(),
                    loaded: identity_cr3.raw(),
                },
                DetourEvent::InsertPml4e {
                    cr3: hyperv_cr3.raw(),
                    idx: 0,
                    written: orig_slot0.raw(),
                },
                DetourEvent::SetCr3(orig_cr3.raw()),
                DetourEvent::CallOrig {
                    hyperv_cr3: hyperv_cr3.raw(),
                    hyperv_entry_point: hyperv_entry,
                    jmp_gadget,
                    kernel_cr3: kernel_cr3.raw(),
                    active_cr3: orig_cr3.raw(),
                    slot0: orig_slot0.raw(),
                    slot255: identity_pml4e.raw(),
                },
            ]
        );

        // Verify final PML4 state: slot 0 restored, slot 255 persisted, all
        // other 510 slots completely untouched.
        assert_eq!(hyperv_pml4.read_slot(0), orig_slot0);
        assert_eq!(hyperv_pml4.read_slot(HVA_IDENTITY_MAP_PML4E), identity_pml4e);
        for idx in 1..PTE_COUNT {
            if idx == HVA_IDENTITY_MAP_PML4E {
                continue;
            }
            let expected = Pml4e64::from_raw(0xA000_0000_0000_0001u64 | ((idx as u64) << 12));
            assert_eq!(hyperv_pml4.read_slot(idx), expected, "slot {idx} changed");
        }
        assert_eq!(ops.current_cr3, orig_cr3);
    }

    #[test]
    fn launch_hv_detour_restores_tables_and_invokes_orig_when_hyperv_place_hooks_fails() {
        let _guard = HvloaderTestGuard::acquire();

        let hyperv_pml4 = AlignedPml4Page::seeded();
        let orig_slot0 = hyperv_pml4.read_slot(0);

        let hyperv_pml4_phys: PhysAddr = 0x0000_0000_789A_0000;
        let mut hyperv_cr3 = Cr3::new();
        hyperv_cr3.set_address_of_page_directory(hyperv_pml4_phys >> PAGE_SHIFT);

        let orig_cr3 = Cr3::from_raw(0x0000_0000_0ABC_0000);
        let identity_cr3 = Cr3::from_raw(0x0000_0000_0DEF_0000);
        let kernel_cr3 = Cr3::from_raw(0x0000_0000_0555_0000);

        let mut identity_pml4e = Pml4e64::new();
        identity_pml4e.set_page_frame_number(0x0000_0DF0);
        identity_pml4e.set_present(true);
        identity_pml4e.set_write(true);

        let hyperv_entry: *mut c_void = ptr::without_provenance_mut(0xFFFF_F800_0200_0000);
        let jmp_gadget: *mut c_void = ptr::without_provenance_mut(0xFFFF_F800_0200_0080);

        let mut ops = MockLaunchHvOps {
            identity_cr3,
            identity_pml4e,
            current_cr3: orig_cr3,
            hyperv_pml4_phys,
            hyperv_pml4: &hyperv_pml4,
            hyperv_status: EfiStatus::NOT_FOUND,
            events: Vec::new(),
        };

        // SAFETY: `ops` operates on live synthetic `AlignedPml4Page`.
        unsafe {
            launch_hv_detour_with(&mut ops, hyperv_cr3, hyperv_entry, jmp_gadget, kernel_cr3);
        }

        // Even when `hyperv::place_hooks` returns `NOT_FOUND`, slot 0 and
        // `orig_cr3` are restored, slot 255 remains installed, and `orig` is
        // still called so boot proceeds cleanly (`hvloader.cpp:43-51`).
        assert_eq!(ops.events.len(), 10);
        assert_eq!(hyperv_pml4.read_slot(0), orig_slot0);
        assert_eq!(hyperv_pml4.read_slot(HVA_IDENTITY_MAP_PML4E), identity_pml4e);
        assert_eq!(ops.current_cr3, orig_cr3);
        assert_eq!(
            ops.events.last(),
            Some(&DetourEvent::CallOrig {
                hyperv_cr3: hyperv_cr3.raw(),
                hyperv_entry_point: hyperv_entry,
                jmp_gadget,
                kernel_cr3: kernel_cr3.raw(),
                active_cr3: orig_cr3.raw(),
                slot0: orig_slot0.raw(),
                slot255: identity_pml4e.raw(),
            })
        );
    }

    #[test]
    fn launch_hv_abi_and_native_entrypoint_retention() {
        assert_eq!(size_of::<LaunchHvFn>(), 8);
        assert_eq!(align_of::<LaunchHvFn>(), 8);
        assert_eq!(HVA_IDENTITY_MAP_PML4E, 255);

        let public_place_hooks: unsafe fn(*mut u8) -> EfiStatus = place_hooks;
        let detour_fn: LaunchHvFn = LAUNCH_HV_DETOUR_FN;

        // Bounded native-only non-invoked function-pointer retention block so
        // native test compilation emits and validates the full production
        // `place_hooks` and `launch_hv_detour` paths without executing CPL 0
        // instructions or excluding any semantic assertions from Miri.
        #[cfg(not(miri))]
        {
            let retained_place: *const () = core::hint::black_box(public_place_hooks as *const ());
            let retained_detour: *const () = core::hint::black_box(detour_fn as *const ());
            assert!(!retained_place.is_null());
            assert!(!retained_detour.is_null());
        }

        let _ = core::hint::black_box((public_place_hooks, detour_fn));
    }
}
