//! Second Level Address Translation (SLAT) subsystem.
//!
//! Reference source: `reference-hyper-reV/hyperv-attachment/src/slat/slat.hpp`.
//! Exposes [`init`], [`cr3`], [`hook`], and [`violation`]; remaining SLAT operations
//! are ported in separate slices.

pub mod cr3;
pub mod hook;
pub mod violation;

/// Initializes the SLAT subsystem by capturing and publishing the active Hyper-V SLAT root
/// pointer via [`cr3::init`].
///
/// Mirrors `slat::init` in `reference-hyper-reV/hyperv-attachment/src/slat/slat.hpp`.
///
/// # Safety
/// Forwards all [`cr3::init`] preconditions:
/// - Caller must execute in Ring -1 VMX root / SVM host VMEXIT context strictly after
///   [`crate::arch::init`] has completed (forwarding all [`crate::arch::slat_cr3`] hardware
///   preconditions).
/// - Write-once initialization: must execute once during BSP first-VMEXIT setup
///   ([`crate::vmexit::first::handle`]) strictly before any [`cr3::init_shadow`] call or reader
///   relying on [`cr3::hyperv`], with no concurrent writers to `HYPERV`.
#[inline]
pub unsafe fn init() {
    // SAFETY: Caller upholds all `cr3::init` Ring -1, post-`arch::init`, and write-once
    // initialization ordering preconditions.
    unsafe {
        cr3::init();
    }
}
