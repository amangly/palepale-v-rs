//! Native Windows / `ntdll` wrappers.
//!
//! Reference source: `reference-hyper-reV/usermode/src/nt/`.

pub mod alloc;
pub mod kernel_module;
pub mod launch;
pub mod priv_guard;
pub mod process;
pub mod query;
pub mod remote_alloc;
pub mod sync;
pub mod thread;
