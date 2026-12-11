#![cfg_attr(not(test), no_std)]

//! Pure-Rust xAPIC / x2APIC controller (`no_std`, zero heap allocation, zero vtables).
//!
//! Reference source: `reference-hyper-reV/vendor/apic/src/`.

pub mod controller;
pub mod intrin;
pub mod regs;

pub use controller::{Controller, X2Apic, XApic};
pub use regs::{
    APIC_ID_REG, BASE_MSR, Base, CURRENT_COUNT_REG, Cpuid01, DEFAULT_APIC_PFN,
    DEFAULT_SPURIOUS_VECTOR, DIVIDE_CONFIG_REG, DivideConfig, EOI_REG, Field, ICR_REG,
    INITIAL_COUNT_REG, Icr, IcrDeliveryMode, IcrDeliveryStatus, IcrDestinationMode,
    IcrDestinationShorthand, IcrHigh, IcrLevel, IcrLow, IcrTriggerMode, LVT_LINT0_REG,
    LVT_LINT1_REG, LVT_TIMER_REG, LvtDeliveryMode, LvtLint, LvtPinPolarity, LvtTimer,
    LvtTriggerMode, SVR_ENABLE_BIT, SVR_REG, TimerDivide, TimerMode,
};

#[cfg(test)]
mod tests;
