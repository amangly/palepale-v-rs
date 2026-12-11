//! Persistent ESP boot-trace log (`\ib-boot.log`).
//!
//! Appends one short, tagged line per boot milestone and flushes both the file
//! and the boot volume root directory after every line so diagnostics survive
//! an immediate cold reset or fail-safe recovery on hardware without serial or
//! console capture.
//!
//! Every operation here is strictly best-effort: filesystem or formatting
//! errors are silently ignored so logging can never panic, abort the boot, or
//! alter control flow.

use alloc::string::String;
use core::fmt;

use crate::error::{Error, Result};
pub use crate::failsafe::BOOT_LOG;
use crate::fs::Volume;

/// Short prefix placed at the start of every boot-trace line.
const TAG: &str = "[ib] ";

/// Line terminator written after each boot-trace entry.
const CRLF: &str = "\r\n";

/// Appends one tagged line (`"[ib] {line}\r\n"`) to [`BOOT_LOG`] on `volume`
/// and flushes both the file and the boot volume root directory.
///
/// Best-effort: never panics and silently swallows any filesystem error so
/// diagnostics never change boot control flow.
pub fn append_line(volume: &mut Volume, line: &str) {
    let mut buf = String::with_capacity(TAG.len() + line.len() + CRLF.len());
    buf.push_str(TAG);
    buf.push_str(line);
    buf.push_str(CRLF);
    let _ = volume.append_flushed(BOOT_LOG, buf.as_bytes());
}

/// Formats `args` into a single line and appends it to [`BOOT_LOG`] via
/// [`append_line`].
///
/// Best-effort: formatting or filesystem errors are silently ignored.
pub fn append_fmt(volume: &mut Volume, args: fmt::Arguments<'_>) {
    let mut line = String::new();
    if fmt::write(&mut line, args).is_ok() {
        append_line(volume, &line);
    }
}

/// Logs `"{step} FAILED: {error}"` (with exact hexadecimal UEFI status when
/// present) if `result` is `Err`, then returns the `Result` unchanged.
///
/// # Errors
///
/// Propagates the error from `result` converted into [`Error`] without
/// altering or swallowing it.
pub fn trace_err<T, E: Into<Error>>(
    volume: &mut Volume,
    step: &str,
    result: core::result::Result<T, E>,
) -> Result<T> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            let error = error.into();
            append_fmt(volume, format_args!("{step} FAILED: {}", ErrorDetail(&error)));
            Err(error)
        }
    }
}

/// Formats an [`Error`] with its `Display` text and, when the error carries a
/// UEFI [`uefi::Status`], appends the exact hexadecimal status code.
pub struct ErrorDetail<'a>(pub &'a Error);

impl fmt::Display for ErrorDetail<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Error::ProtectedVariables(status) => {
                write!(f, "{} [status=0x{:X} ({status:?})]", self.0, status.0)
            }
            Error::Uefi(uefi_err) | Error::Tcg2(ib_tcg2::Error::Uefi(uefi_err)) => {
                let status = uefi_err.status();
                write!(f, "{} [status=0x{:X} ({status:?})]", self.0, status.0)
            }
            other => write!(f, "{other}"),
        }
    }
}
