//! Runtime support dependencies for `uefi-boot`.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/deps/cstd_crt.cpp`
//! - `reference-hyper-reV/uefi-boot/src/deps/pe_deps.hpp`
//! - `docs/PORTING.md` §3.6, §5 #1, §5 #70
//!
//! # Reference File Disposition
//!
//! - `pe_deps.hpp` is completely eliminated by the pure-Rust workspace crate
//!   `crates/pe` (zero C++ `cstd` / `<ranges>` / `<views>` glue needed).
//! - `cstd::crt::memcpy` and `cstd::crt::memset` `CR0.WP` write-protection
//!   semantics (`cstd_crt.cpp:28-38`) are implemented explicitly in
//!   [`crate::arch::write_protected`] and [`crate::arch::fill_protected`]
//!   (`docs/PORTING.md` §5 #1).
//! - `cstd::crt::malloc`, `cstd::crt::free`, `atexit`, and C++ `operator new` /
//!   `operator delete` (`cstd_crt.cpp:15-26, 41-86`) are replaced by Rust's
//!   `extern crate alloc` backed by [`UefiPoolAllocator`] in [`alloc`].

pub mod alloc;

pub use alloc::UefiPoolAllocator;
