#![no_std]
#![no_main]

//! Pure-Rust UEFI boot driver entry point for `hyper-v-rs` (`x86_64-unknown-uefi`).
//!
//! Reference source: `reference-hyper-reV/uefi-boot/src/main.cpp`.

use core::ffi::c_void;

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image_handle: *mut c_void, system_table: *mut c_void) -> usize {
    // SAFETY: UEFI firmware invokes `efi_main` once on the single-core BSP
    // during Boot Services at CPL 0 with valid `image_handle` and
    // `system_table` pointers (or null, which `init_tables` handles without
    // dereferencing).
    unsafe {
        uefi_boot::efi::init_tables(image_handle, system_table.cast());
        uefi_boot::run_uefi_main().value()
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
