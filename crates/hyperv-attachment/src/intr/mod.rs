//! Host interrupt, IDT NMI hooking, and local APIC NMI broadcast subsystem.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/intr/apic_glue.cpp`
//! - `reference-hyper-reV/hyperv-attachment/src/intr/idt.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/intr/idt.cpp`
//! - `reference-hyper-reV/hyperv-attachment/src/intr/nmi.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/intr/nmi.cpp`
//! - `reference-hyper-reV/hyperv-attachment/src/intr/nmi_entry.asm`

pub mod idt;
pub mod nmi;
pub mod nmi_entry;
