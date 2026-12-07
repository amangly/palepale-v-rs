#![no_std]
#![no_main]

//! Pure-Rust UEFI boot driver for `hyper-v-rs` (`x86_64-unknown-uefi`).
//!
//! Reference source: `reference-hyper-reV/uefi-boot/src/`.
//! Implementation begins after Phase 0 spec review (see `docs/PLAN.md`).

use core::ffi::c_void;

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(_image_handle: *mut c_void, _system_table: *mut c_void) -> usize {
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
