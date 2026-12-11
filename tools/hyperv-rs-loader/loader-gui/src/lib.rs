//! General-purpose GPUI 0.2.2 design system and read-only UI components.
//!
//! This library target is intentionally decoupled from `loader-core`, process
//! execution, and privileged operations so all visual components can be
//! composed and validated independently in a neutral UI-only fixture.

pub mod theme;
pub mod ui;
