#![cfg_attr(not(test), no_std)]

//! Minimal verified x86-64, paging, VMX/EPT, and IDT register/structure definitions.
//!
//! Reference source: `reference-hyper-reV/vendor/ia32-doc/out/ia32.hpp`
//! (exact 35 referenced symbols; see `docs/PORTING.md`).
