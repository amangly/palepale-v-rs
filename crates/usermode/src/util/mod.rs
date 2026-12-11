//! Utility modules (stdout logging and file I/O).
//!
//! Reference source: `reference-hyper-reV/usermode/src/util/`.

pub mod file;
pub mod log;

pub use log::{log_err, log_info, log_warn};
