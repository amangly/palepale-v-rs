//! x86-64 CPU primitives and `CR0.WP`-guarded memory write helpers for `uefi-boot`.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/arch/cpu.hpp`
//! - `reference-hyper-reV/uefi-boot/src/deps/cstd_crt.cpp` (`memcpy` / `memset` `wp_guard` semantics)

pub mod cpu;

pub use cpu::{
    PAGE_MASK, PAGE_SHIFT, PAGE_SIZE, PTE_COUNT, PhysAddr, VirtAddr, WpGuard, cr0, cr3, disable_wp,
    fill_protected, set_cr0, set_cr3, write_protected,
};
