//! General-purpose GPUI 0.2.2 design system, embedded assets, startup
//! diagnostics, and read-only UI components.
//!
//! This library target is intentionally decoupled from `loader-core`, process
//! execution, and privileged operations so all visual components can be
//! composed and validated independently in a neutral UI-only fixture.

pub mod assets;
pub mod catalogue;
pub mod diagnostics;
pub mod startup_report;
pub mod theme;
pub mod ui;
