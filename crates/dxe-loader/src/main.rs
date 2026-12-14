#![no_std]
#![no_main]

//! Pure-Rust UEFI DXE boot-service driver entry point (`jonas_dxe_rust`).
//!
//! Uses `uefi_boot::deps::UefiPoolAllocator` (already registered as the
//! `#[global_allocator]` on `target_os = "uefi"` by the `uefi-boot` crate).

use core::ffi::c_void;
use core::ptr;

type EfiMainFn = unsafe extern "efiapi" fn(*mut c_void, *mut c_void) -> usize;

/// Static pointer referencing `efi_main`, read via `read_volatile` at entry so
/// fat LTO preserves it and `lld-link` always emits a real `IMAGE_REL_BASED_DIR64`
/// entry in the PE Base Relocation Directory (`.reloc`).
#[used]
static SELF_RELOC_ANCHOR: EfiMainFn = efi_main;

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image_handle: *mut c_void, system_table: *mut c_void) -> usize {
    // SAFETY: `SELF_RELOC_ANCHOR` is an initialized static function pointer.
    let anchor = unsafe { ptr::read_volatile(&raw const SELF_RELOC_ANCHOR) };
    if (anchor as usize) == 0 {
        return dxe_loader::efi_ext::EFI_NOT_READY.value();
    }

    // SAFETY: UEFI DXE Core invokes `efi_main` once on the single-core BSP
    // during Boot Services with valid `image_handle` and `system_table` pointers.
    unsafe { dxe_loader::loader::run_driver_entry(image_handle, system_table.cast()).value() }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
