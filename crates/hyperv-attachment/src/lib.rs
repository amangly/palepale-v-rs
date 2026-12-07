#![cfg_attr(not(test), no_std)]

//! Bare-metal Hyper-V VMEXIT attachment (`no_std`, `x86_64`, Intel VT-x / AMD-V).
//!
//! Reference source: `reference-hyper-reV/hyperv-attachment/src/`.
//! Implementation begins after Phase 0 spec review (see `docs/PLAN.md`).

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
