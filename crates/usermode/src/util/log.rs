//! Stdout logging macros matching `reference-hyper-reV/usermode/src/util/log.hpp`.
//!
//! All three macros write strictly to `stdout` (never `stderr`) with no prefix,
//! truncating at the first embedded NUL byte and ignoring stdio write errors to
//! match `std::printf("%s\n", std::format(__VA_ARGS__).c_str())`.
//!
//! Explicit Rust-only adaptations relative to the C++ reference:
//! - Each macro retains an additive zero-argument `()` arm that emits a single `'\n'`.
//! - Formatting completes before acquiring `stdout`'s lock (matching `std::format`
//!   evaluating before `std::printf`).
//! - If a custom Rust `Display`/`Debug` implementation returns `fmt::Error` (even
//!   after writing a partial prefix), no output is emitted and `stdout` is not locked;
//!   this suppression is a Rust-only fallback, not equivalence to C++ `std::format`
//!   exceptions.

use std::fmt;
use std::io::{self, Write};

fn format_log_line(args: fmt::Arguments<'_>) -> Option<String> {
    let mut formatted = String::new();
    fmt::write(&mut formatted, args).ok()?;
    if let Some(nul_pos) = formatted.find('\0') {
        formatted.truncate(nul_pos);
    }
    formatted.push('\n');
    Some(formatted)
}

fn write_log_line_with<W: Write>(acquire_writer: impl FnOnce() -> W, args: fmt::Arguments<'_>) {
    if let Some(line) = format_log_line(args) {
        let mut writer = acquire_writer();
        let _ = writer.write_all(line.as_bytes());
    }
}

#[doc(hidden)]
pub fn __log_stdout(args: fmt::Arguments<'_>) {
    write_log_line_with(|| io::stdout().lock(), args);
}

#[macro_export]
macro_rules! log_info {
    () => {{
        $crate::util::log::__log_stdout(::std::format_args!(""));
    }};
    ($($arg:tt)+) => {{
        $crate::util::log::__log_stdout(::std::format_args!($($arg)+));
    }};
}

#[macro_export]
macro_rules! log_warn {
    () => {{
        $crate::util::log::__log_stdout(::std::format_args!(""));
    }};
    ($($arg:tt)+) => {{
        $crate::util::log::__log_stdout(::std::format_args!($($arg)+));
    }};
}

#[macro_export]
macro_rules! log_err {
    () => {{
        $crate::util::log::__log_stdout(::std::format_args!(""));
    }};
    ($($arg:tt)+) => {{
        $crate::util::log::__log_stdout(::std::format_args!($($arg)+));
    }};
}

pub use crate::{log_err, log_info, log_warn};

#[cfg(test)]
mod tests {
    use super::{format_log_line, write_log_line_with};
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::fmt;
    use std::io::{self, ErrorKind, Write};

    fn write_log_line(writer: &mut impl Write, args: fmt::Arguments<'_>) {
        write_log_line_with(|| writer, args);
    }

    struct FailingDisplay;

    impl fmt::Display for FailingDisplay {
        fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
            Err(fmt::Error)
        }
    }

    struct PartialFailingDisplay;

    impl fmt::Display for PartialFailingDisplay {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("partial prefix before failure")?;
            Err(fmt::Error)
        }
    }

    enum WriteStep {
        Accept(usize),
        Err(ErrorKind),
    }

    struct ScriptedWriter {
        steps: VecDeque<WriteStep>,
        written: Vec<u8>,
    }

    impl ScriptedWriter {
        fn new(steps: impl IntoIterator<Item = WriteStep>) -> Self {
            Self {
                steps: steps.into_iter().collect(),
                written: Vec::new(),
            }
        }
    }

    impl Write for ScriptedWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            match self.steps.pop_front() {
                Some(WriteStep::Accept(limit)) => {
                    let n = limit.min(buf.len());
                    self.written.extend_from_slice(&buf[..n]);
                    Ok(n)
                }
                Some(WriteStep::Err(kind)) => Err(io::Error::new(kind, "scripted stdio error")),
                None => {
                    self.written.extend_from_slice(buf);
                    Ok(buf.len())
                }
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn format_and_write_log_line_plain_empty_newlines_utf8_and_no_prefix() {
        let mut out = Vec::new();
        write_log_line(&mut out, format_args!(""));
        assert_eq!(out, b"\n");

        out.clear();
        write_log_line(&mut out, format_args!("hello"));
        assert_eq!(out, b"hello\n");

        out.clear();
        write_log_line(
            &mut out,
            format_args!(
                "0x{:x} 0x{:X} 0x{:016X}",
                0xabu64, 0xab_cdu64, 0x0123_4567_89ab_cdefu64
            ),
        );
        assert_eq!(out, b"0xab 0xABCD 0x0123456789ABCDEF\n");

        out.clear();
        write_log_line(&mut out, format_args!("a\nb\r\nc"));
        assert_eq!(out, b"a\nb\r\nc\n");

        out.clear();
        write_log_line(&mut out, format_args!("100% %s %n %p"));
        assert_eq!(out, b"100% %s %n %p\n");

        out.clear();
        write_log_line(&mut out, format_args!("café 日本語"));
        assert_eq!(out, "café 日本語\n".as_bytes());
    }

    #[test]
    fn write_log_line_truncates_at_first_embedded_nul_matching_printf() {
        let mut out = Vec::new();
        write_log_line(&mut out, format_args!("before\0after"));
        assert_eq!(out, b"before\n");

        out.clear();
        write_log_line(&mut out, format_args!("head{}tail", '\0'));
        assert_eq!(out, b"head\n");

        out.clear();
        write_log_line(&mut out, format_args!("\0secret"));
        assert_eq!(out, b"\n");

        out.clear();
        write_log_line(&mut out, format_args!("exact\0"));
        assert_eq!(out, b"exact\n");

        out.clear();
        write_log_line(&mut out, format_args!("first\0second\0third"));
        assert_eq!(out, b"first\n");

        out.clear();
        write_log_line(&mut out, format_args!("café\0tail"));
        assert_eq!(out, "café\n".as_bytes());
    }

    #[test]
    fn write_log_line_ignores_stdio_write_and_fmt_errors_without_panicking() {
        let mut immediate_err = ScriptedWriter::new([WriteStep::Err(ErrorKind::BrokenPipe)]);
        write_log_line(&mut immediate_err, format_args!("dropped"));
        assert!(immediate_err.written.is_empty());

        let mut partial_err =
            ScriptedWriter::new([WriteStep::Accept(3), WriteStep::Err(ErrorKind::BrokenPipe)]);
        write_log_line(&mut partial_err, format_args!("abcdef"));
        assert_eq!(partial_err.written, b"abc");

        let mut write_zero = ScriptedWriter::new([WriteStep::Accept(0)]);
        write_log_line(&mut write_zero, format_args!("zero"));
        assert!(write_zero.written.is_empty());

        let mut short_interrupted = ScriptedWriter::new([
            WriteStep::Accept(2),
            WriteStep::Err(ErrorKind::Interrupted),
            WriteStep::Accept(2),
            WriteStep::Accept(16),
        ]);
        write_log_line(&mut short_interrupted, format_args!("hello"));
        assert_eq!(short_interrupted.written, b"hello\n");

        assert_eq!(format_log_line(format_args!("{}", FailingDisplay)), None);
        let mut fmt_err_out = Vec::new();
        write_log_line(&mut fmt_err_out, format_args!("{}", FailingDisplay));
        assert!(fmt_err_out.is_empty());

        assert_eq!(
            format_log_line(format_args!("head {} tail", PartialFailingDisplay)),
            None
        );
        let mut partial_fmt_err_out = Vec::new();
        write_log_line(
            &mut partial_fmt_err_out,
            format_args!("head {} tail", PartialFailingDisplay),
        );
        assert!(partial_fmt_err_out.is_empty());
    }

    #[test]
    fn write_log_line_with_formats_before_acquiring_writer_and_skips_acquire_on_fmt_error() {
        struct RecordingDisplay<'a> {
            events: &'a RefCell<Vec<&'static str>>,
            fail_after_partial: bool,
        }

        impl fmt::Display for RecordingDisplay<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                if self.fail_after_partial {
                    f.write_str("partial")?;
                    self.events.borrow_mut().push("format_err");
                    Err(fmt::Error)
                } else {
                    self.events.borrow_mut().push("format");
                    f.write_str("payload")
                }
            }
        }

        struct RecordingWriter<'a> {
            events: &'a RefCell<Vec<&'static str>>,
            written: &'a RefCell<Vec<u8>>,
        }

        impl Write for RecordingWriter<'_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.events.borrow_mut().push("write");
                self.written.borrow_mut().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let events = RefCell::new(Vec::new());
        let written = RefCell::new(Vec::new());

        write_log_line_with(
            || {
                events.borrow_mut().push("acquire");
                RecordingWriter {
                    events: &events,
                    written: &written,
                }
            },
            format_args!(
                "msg={}",
                RecordingDisplay {
                    events: &events,
                    fail_after_partial: false,
                }
            ),
        );
        assert_eq!(*events.borrow(), vec!["format", "acquire", "write"]);
        assert_eq!(*written.borrow(), b"msg=payload\n");

        events.borrow_mut().clear();
        written.borrow_mut().clear();

        write_log_line_with(
            || {
                events.borrow_mut().push("acquire");
                RecordingWriter {
                    events: &events,
                    written: &written,
                }
            },
            format_args!(
                "msg={}",
                RecordingDisplay {
                    events: &events,
                    fail_after_partial: true,
                }
            ),
        );
        assert_eq!(*events.borrow(), vec!["format_err"]);
        assert!(written.borrow().is_empty());
    }

    #[test]
    fn macros_compile_and_resolve_across_crate_paths() {
        let value: u32 = 42;

        let (): () = super::log_info!();
        let (): () = super::log_info!("plain");
        let (): () = super::log_warn!("value={value}");
        let (): () = super::log_err!("num={}", value,);

        let (): () = crate::util::log_info!();
        let (): () = crate::util::log_warn!("nul\0ignored");
        let (): () = crate::util::log_err!("fmt 0x{:X}", value);

        let (): () = crate::log_info!();
        let (): () = crate::log_warn!("root warn");
        let (): () = crate::log_err!("root err");
    }
}
