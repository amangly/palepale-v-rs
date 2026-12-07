#![no_std]

//! Shared ABI definitions between `uefi-boot`, `hyperv-attachment`, and `usermode`.
//!
//! Reference source: `reference-hyper-reV/shared/`.

pub mod boot_info;
pub mod guest_regs;
pub mod heap;
pub mod hypercall;
pub mod identity_map;
pub mod log;
