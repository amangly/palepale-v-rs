//! Zero-allocation UTF-8 to UTF-16LE `ConOut` console logging for `uefi-boot`.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/util/log.hpp`
//! - `docs/PORTING.md` §3.6, §5 #70
//!
//! # Design
//!
//! Encodes UTF-8 strings into NUL-terminated UTF-16LE chunks inside a fixed
//! stack buffer (`[u16; CHUNK_BUF_LEN]`, zero heap allocation) and writes each
//! chunk to UEFI `SimpleTextOutputProtocol::output_string`:
//! - Normalizes lone `'\n'` to `"\r\n"` while avoiding doubling an existing
//!   `"\r\n"` to `"\r\r\n"` (even when `'\r'` and `'\n'` arrive across separate
//!   [`core::fmt::Write::write_str`] calls).
//! - Never splits a 2-unit UTF-16 surrogate pair or a `"\r\n"` sequence across
//!   buffer flushes.
//! - Always terminates every emitted chunk with `0u16` (`chunk.last() == Some(&0)`).
//! - Cleanly no-ops if `crate::efi::con_out()` is null (before `init_tables` or
//!   after `ExitBootServices`).

use core::fmt;

use crate::efi::raw::SimpleTextOutputProtocol;

/// Stack buffer capacity in UTF-16 code units, including the trailing NUL.
pub const CHUNK_BUF_LEN: usize = 128;

/// Maximum non-NUL UTF-16 code units buffered before flushing.
const MAX_PAYLOAD_UNITS: usize = CHUNK_BUF_LEN - 1;

const _: () = {
    // Must fit at least one 2-unit surrogate pair or `\r\n` plus the trailing NUL.
    assert!(CHUNK_BUF_LEN >= 3);
};

/// Stack-buffered UTF-8 -> UTF-16LE formatter implementing [`core::fmt::Write`]
/// with zero heap allocation.
///
/// Buffers normalized UTF-16LE code units in a fixed `[u16; CHUNK_BUF_LEN]`
/// stack array and emits NUL-terminated chunks through `emit` whenever the
/// buffer fills, on [`ConOutWriter::flush`], and on [`Drop`].
pub struct ConOutWriter<F: FnMut(&[u16])> {
    buf: [u16; CHUNK_BUF_LEN],
    len: usize,
    pending_cr: bool,
    emit: F,
}

impl<F: FnMut(&[u16])> ConOutWriter<F> {
    /// Creates a new stack-buffered writer forwarding NUL-terminated UTF-16LE
    /// chunks to `emit`.
    #[must_use]
    #[inline]
    pub fn new(emit: F) -> Self {
        Self {
            buf: [0u16; CHUNK_BUF_LEN],
            len: 0,
            pending_cr: false,
            emit,
        }
    }

    #[inline]
    fn flush_buf(&mut self) {
        let count = self.len;
        if count == 0 {
            return;
        }
        self.buf[count] = 0;
        self.len = 0;
        (self.emit)(&self.buf[..=count]);
    }

    #[inline]
    fn push_u16(&mut self, unit: u16) {
        if self.len + 1 > MAX_PAYLOAD_UNITS {
            self.flush_buf();
        }
        self.buf[self.len] = unit;
        self.len += 1;
    }

    #[inline]
    fn push_pair(&mut self, first: u16, second: u16) {
        if self.len + 2 > MAX_PAYLOAD_UNITS {
            self.flush_buf();
        }
        self.buf[self.len] = first;
        self.buf[self.len + 1] = second;
        self.len += 2;
    }

    #[inline]
    fn push_char(&mut self, ch: char) {
        match ch {
            '\r' => {
                if self.pending_cr {
                    // Previous `\r` was not followed by `\n`; clear before
                    // pushing so a panic inside `emit` cannot re-emit on drop.
                    self.pending_cr = false;
                    self.push_u16(b'\r' as u16);
                }
                self.pending_cr = true;
            }
            '\n' => {
                self.pending_cr = false;
                self.push_pair(b'\r' as u16, b'\n' as u16);
            }
            other => {
                if self.pending_cr {
                    self.pending_cr = false;
                    self.push_u16(b'\r' as u16);
                }
                let mut encoded = [0u16; 2];
                let units = other.encode_utf16(&mut encoded);
                if units.len() == 1 {
                    self.push_u16(units[0]);
                } else {
                    self.push_pair(units[0], units[1]);
                }
            }
        }
    }

    /// Flushes any pending trailing `'\r'` and buffered UTF-16LE code units as a
    /// NUL-terminated chunk.
    pub fn flush(&mut self) {
        if self.pending_cr {
            self.pending_cr = false;
            self.push_u16(b'\r' as u16);
        }
        self.flush_buf();
    }
}

impl<F: FnMut(&[u16])> fmt::Write for ConOutWriter<F> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for ch in s.chars() {
            self.push_char(ch);
        }
        Ok(())
    }

    #[inline]
    fn write_char(&mut self, c: char) -> fmt::Result {
        self.push_char(c);
        Ok(())
    }
}

impl<F: FnMut(&[u16])> Drop for ConOutWriter<F> {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Encodes `s` into NUL-terminated UTF-16LE stack chunks and passes each chunk
/// to `emit`.
///
/// - Normalizes lone `'\n'` to `"\r\n"` without doubling existing `"\r\n"`.
/// - Never splits a 2-unit UTF-16 surrogate pair or `"\r\n"` across chunks.
/// - Every emitted slice satisfies `chunk.last() == Some(&0)` and
///   `chunk.len() <= CHUNK_BUF_LEN`.
/// - Emits nothing if `s` is empty.
pub fn encode_utf16_chunks<F: FnMut(&[u16])>(s: &str, emit: F) {
    let mut writer = ConOutWriter::new(emit);
    let _ = fmt::Write::write_str(&mut writer, s);
    writer.flush();
}

/// Writes `s` to an explicit nullable UEFI `SimpleTextOutputProtocol` pointer.
///
/// No-ops cleanly if `con_out` is null.
///
/// # Safety
/// - If `con_out` is non-null, it must point to a valid, live UEFI
///   `SimpleTextOutputProtocol` (pre-`ExitBootServices`, single-core BSP or
///   serialized context) with a valid `output_string` function pointer.
pub unsafe fn log_str_to(con_out: *mut SimpleTextOutputProtocol, s: &str) {
    if con_out.is_null() {
        return;
    }

    // SAFETY: Caller guarantees `con_out` is a valid `SimpleTextOutputProtocol`.
    let output_string = unsafe { (*con_out).output_string };
    encode_utf16_chunks(s, |chunk: &[u16]| {
        // SAFETY: `con_out` and `output_string` are valid per caller contract,
        // and `encode_utf16_chunks` guarantees `chunk` is NUL-terminated UTF-16.
        let _ = unsafe { output_string(con_out, chunk.as_ptr()) };
    });
}

/// Formats `args` with zero heap allocation to an explicit nullable UEFI
/// `SimpleTextOutputProtocol` pointer.
///
/// No-ops cleanly without evaluating `args` if `con_out` is null.
///
/// # Safety
/// - If `con_out` is non-null, it must point to a valid, live UEFI
///   `SimpleTextOutputProtocol` (pre-`ExitBootServices`, single-core BSP or
///   serialized context) with a valid `output_string` function pointer.
pub unsafe fn log_fmt_to(con_out: *mut SimpleTextOutputProtocol, args: fmt::Arguments<'_>) {
    if con_out.is_null() {
        return;
    }

    // SAFETY: Caller guarantees `con_out` is a valid `SimpleTextOutputProtocol`.
    let output_string = unsafe { (*con_out).output_string };
    let mut writer = ConOutWriter::new(|chunk: &[u16]| {
        // SAFETY: `con_out` and `output_string` are valid per caller contract,
        // and `ConOutWriter` guarantees `chunk` is NUL-terminated UTF-16.
        let _ = unsafe { output_string(con_out, chunk.as_ptr()) };
    });
    let _ = fmt::write(&mut writer, args);
    writer.flush();
}

/// Formats `args` followed by a trailing newline (`"\n"`, normalized to
/// `"\r\n"`) with zero heap allocation to an explicit nullable UEFI
/// `SimpleTextOutputProtocol` pointer.
///
/// No-ops cleanly without evaluating `args` if `con_out` is null.
///
/// # Safety
/// - If `con_out` is non-null, it must point to a valid, live UEFI
///   `SimpleTextOutputProtocol` (pre-`ExitBootServices`, single-core BSP or
///   serialized context) with a valid `output_string` function pointer.
pub unsafe fn log_fmt_nl_to(con_out: *mut SimpleTextOutputProtocol, args: fmt::Arguments<'_>) {
    if con_out.is_null() {
        return;
    }

    // SAFETY: Caller guarantees `con_out` is a valid `SimpleTextOutputProtocol`.
    let output_string = unsafe { (*con_out).output_string };
    let mut writer = ConOutWriter::new(|chunk: &[u16]| {
        // SAFETY: `con_out` and `output_string` are valid per caller contract,
        // and `ConOutWriter` guarantees `chunk` is NUL-terminated UTF-16.
        let _ = unsafe { output_string(con_out, chunk.as_ptr()) };
    });
    let _ = fmt::write(&mut writer, args);
    let _ = fmt::Write::write_str(&mut writer, "\n");
    writer.flush();
}

/// Writes `s` to the global UEFI `ConOut` console (`crate::efi::con_out()`),
/// no-oping cleanly if `con_out()` is null.
pub fn log_str(s: &str) {
    // SAFETY: `crate::efi::con_out()` is either null or a valid live UEFI
    // `SimpleTextOutputProtocol` established by `crate::efi::init_tables`
    // (and cleared by `crate::efi::mark_boot_services_exited`).
    unsafe { log_str_to(crate::efi::con_out(), s) }
}

/// Formats `args` to the global UEFI `ConOut` console (`crate::efi::con_out()`)
/// with zero heap allocation, no-oping cleanly if `con_out()` is null.
pub fn log_fmt(args: fmt::Arguments<'_>) {
    // SAFETY: `crate::efi::con_out()` is either null or a valid live UEFI
    // `SimpleTextOutputProtocol` established by `crate::efi::init_tables`
    // (and cleared by `crate::efi::mark_boot_services_exited`).
    unsafe { log_fmt_to(crate::efi::con_out(), args) }
}

/// Formats `args` plus a trailing newline (`"\n"`, normalized to `"\r\n"`) to
/// the global UEFI `ConOut` console (`crate::efi::con_out()`) with zero heap
/// allocation, no-oping cleanly if `con_out()` is null.
pub fn log_fmt_nl(args: fmt::Arguments<'_>) {
    // SAFETY: `crate::efi::con_out()` is either null or a valid live UEFI
    // `SimpleTextOutputProtocol` established by `crate::efi::init_tables`
    // (and cleared by `crate::efi::mark_boot_services_exited`).
    unsafe { log_fmt_nl_to(crate::efi::con_out(), args) }
}

/// Formats a line to UEFI `ConOut` with a trailing `"\r\n"` and zero heap
/// allocation.
///
/// Mechanical Rust counterpart to `LOG(fmt, ...)`
/// (`reference-hyper-reV/uefi-boot/src/util/log.hpp`).
#[macro_export]
macro_rules! uefi_log {
    () => {{
        $crate::util::log::log_str("\n");
    }};
    ($($arg:tt)+) => {{
        $crate::util::log::log_fmt_nl(::core::format_args!($($arg)+));
    }};
}

pub use crate::uefi_log;

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::cell::Cell;
    use self::std::string::String;
    use self::std::vec::Vec;
    use super::*;
    use core::fmt::Write as _;
    use core::hint::black_box;
    use core::ptr;

    fn repeat_char(ch: char, count: usize) -> String {
        let mut s = String::with_capacity(count * ch.len_utf8());
        for _ in 0..count {
            s.push(ch);
        }
        s
    }

    fn utf16_nul(s: &str) -> Vec<u16> {
        let mut out: Vec<u16> = s.encode_utf16().collect();
        out.push(0);
        out
    }

    fn collect_and_validate_chunks(s: &str) -> Vec<Vec<u16>> {
        let mut chunks: Vec<Vec<u16>> = Vec::new();
        encode_utf16_chunks(s, |chunk: &[u16]| {
            assert!(
                chunk.len() >= 2 && chunk.len() <= CHUNK_BUF_LEN,
                "invalid chunk length {}",
                chunk.len()
            );
            assert_eq!(chunk.last(), Some(&0), "chunk missing trailing NUL");
            let payload = &chunk[..chunk.len() - 1];
            // Every individual chunk must decode cleanly as valid UTF-16
            // (proving no surrogate pair was split across a flush boundary).
            assert!(
                String::from_utf16(payload).is_ok(),
                "chunk contains unpaired surrogate: {:?}",
                payload
            );
            chunks.push(Vec::from(chunk));
        });

        // Verify no `\r\n` sequence was split across adjacent chunks.
        for pair in chunks.windows(2) {
            let prev_payload = &pair[0][..pair[0].len() - 1];
            let next_payload = &pair[1][..pair[1].len() - 1];
            assert!(
                !(prev_payload.last() == Some(&(b'\r' as u16))
                    && next_payload.first() == Some(&(b'\n' as u16))),
                "CRLF split across chunk boundary"
            );
        }

        chunks
    }

    fn decode_chunks(chunks: &[Vec<u16>]) -> String {
        let mut all_units = Vec::new();
        for chunk in chunks {
            assert_eq!(chunk.last(), Some(&0));
            all_units.extend_from_slice(&chunk[..chunk.len() - 1]);
        }
        String::from_utf16(&all_units).expect("combined chunks must be valid UTF-16")
    }

    #[test]
    fn ascii_empty_and_simple_strings() {
        let empty = collect_and_validate_chunks("");
        assert!(empty.is_empty());

        let msg = "hyper-reV: locating boot volume";
        let chunks = collect_and_validate_chunks(msg);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0], utf16_nul(msg));
        assert_eq!(decode_chunks(&chunks), msg);
    }

    #[test]
    fn newline_normalization_preserves_crlf_and_expands_lone_lf() {
        let cases: &[(&str, &str)] = &[
            ("\n", "\r\n"),
            ("\r\n", "\r\n"),
            ("\r", "\r"),
            ("\r\r\n", "\r\r\n"),
            ("\r\n\n", "\r\n\r\n"),
            ("\n\r\n\n", "\r\n\r\n\r\n"),
            ("line1\nline2\r\nline3\n", "line1\r\nline2\r\nline3\r\n"),
            ("a\rb\nc\r\nd\r", "a\rb\r\nc\r\nd\r"),
        ];

        for &(input, expected) in cases {
            let chunks = collect_and_validate_chunks(input);
            assert_eq!(chunks.len(), 1);
            assert_eq!(chunks[0], utf16_nul(expected));
            assert_eq!(decode_chunks(&chunks), expected);
        }
    }

    #[test]
    fn bmp_and_supplementary_unicode_never_splits_surrogate_pairs() {
        let mixed = "BMP: é Ω 中 \u{FFFF} | Sup: 🦀 😀 𐍈";
        let chunks = collect_and_validate_chunks(mixed);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0], utf16_nul(mixed));
        assert_eq!(decode_chunks(&chunks), mixed);

        // Place a 2-unit surrogate pair (`🦀` = [0xD83E, 0xDD80]) directly at
        // the buffer boundary (`MAX_PAYLOAD_UNITS - 1` = 126 preceding units).
        let mut boundary = repeat_char('A', MAX_PAYLOAD_UNITS - 1);
        boundary.push('🦀');
        boundary.push('Z');
        let boundary_chunks = collect_and_validate_chunks(&boundary);
        assert_eq!(boundary_chunks.len(), 2);
        // Chunk 0 must flush BEFORE writing the high surrogate (126 'A's + NUL = 127 units).
        assert_eq!(boundary_chunks[0].len(), MAX_PAYLOAD_UNITS);
        assert_eq!(
            boundary_chunks[0],
            utf16_nul(&repeat_char('A', MAX_PAYLOAD_UNITS - 1))
        );
        // Chunk 1 receives the complete surrogate pair + 'Z' + NUL.
        assert_eq!(boundary_chunks[1], [0xD83Eu16, 0xDD80, b'Z' as u16, 0]);
        assert_eq!(decode_chunks(&boundary_chunks), boundary);

        // Also test prefix lengths `MAX_PAYLOAD_UNITS - 2` and `MAX_PAYLOAD_UNITS`.
        for prefix_len in [MAX_PAYLOAD_UNITS - 2, MAX_PAYLOAD_UNITS] {
            let mut s = repeat_char('B', prefix_len);
            s.push('😀');
            s.push('!');
            let c = collect_and_validate_chunks(&s);
            assert_eq!(decode_chunks(&c), s);
        }

        // 100 consecutive supplementary characters (200 UTF-16 units) span multiple chunks.
        let many_crabs = repeat_char('🦀', 100);
        let crab_chunks = collect_and_validate_chunks(&many_crabs);
        assert!(crab_chunks.len() >= 2);
        for chunk in &crab_chunks {
            let payload_len = chunk.len() - 1;
            assert_eq!(payload_len % 2, 0, "surrogate pair split in chunk");
        }
        assert_eq!(decode_chunks(&crab_chunks), many_crabs);
    }

    #[test]
    fn crlf_and_lone_lf_never_split_across_chunk_boundary() {
        // Existing `\r\n` starting at `MAX_PAYLOAD_UNITS - 1` (only 1 slot left).
        let mut crlf_at_edge = repeat_char('A', MAX_PAYLOAD_UNITS - 1);
        crlf_at_edge.push_str("\r\nB");
        let crlf_chunks = collect_and_validate_chunks(&crlf_at_edge);
        assert_eq!(crlf_chunks.len(), 2);
        assert_eq!(crlf_chunks[0].len(), MAX_PAYLOAD_UNITS);
        assert_eq!(crlf_chunks[1], [b'\r' as u16, b'\n' as u16, b'B' as u16, 0]);
        assert_eq!(decode_chunks(&crlf_chunks), crlf_at_edge);

        // Lone `\n` expanded to `\r\n` at `MAX_PAYLOAD_UNITS - 1`.
        let mut lf_at_edge = repeat_char('A', MAX_PAYLOAD_UNITS - 1);
        lf_at_edge.push_str("\nB");
        let lf_chunks = collect_and_validate_chunks(&lf_at_edge);
        assert_eq!(lf_chunks.len(), 2);
        assert_eq!(lf_chunks[0].len(), MAX_PAYLOAD_UNITS);
        assert_eq!(lf_chunks[1], [b'\r' as u16, b'\n' as u16, b'B' as u16, 0]);
        assert_eq!(decode_chunks(&lf_chunks), crlf_at_edge);

        // Standalone `\r` at exact `MAX_PAYLOAD_UNITS` flushes full 128-unit chunk first.
        let mut trailing_cr = repeat_char('C', MAX_PAYLOAD_UNITS);
        trailing_cr.push('\r');
        let cr_chunks = collect_and_validate_chunks(&trailing_cr);
        assert_eq!(cr_chunks.len(), 2);
        assert_eq!(cr_chunks[0].len(), CHUNK_BUF_LEN);
        assert_eq!(cr_chunks[1], [b'\r' as u16, 0]);
        assert_eq!(decode_chunks(&cr_chunks), trailing_cr);

        // Standalone `\r` at `MAX_PAYLOAD_UNITS - 1` followed by a surrogate pair.
        let mut cr_then_crab = repeat_char('D', MAX_PAYLOAD_UNITS - 1);
        cr_then_crab.push('\r');
        cr_then_crab.push('🦀');
        let cr_crab_chunks = collect_and_validate_chunks(&cr_then_crab);
        assert_eq!(cr_crab_chunks.len(), 2);
        assert_eq!(cr_crab_chunks[0].len(), CHUNK_BUF_LEN);
        assert_eq!(cr_crab_chunks[0][MAX_PAYLOAD_UNITS - 1], b'\r' as u16);
        assert_eq!(cr_crab_chunks[1], [0xD83Eu16, 0xDD80, 0]);
        assert_eq!(decode_chunks(&cr_crab_chunks), cr_then_crab);
    }

    #[test]
    fn long_multi_chunk_strings_nul_terminated_every_chunk() {
        let mut input = String::new();
        let mut expected = String::new();
        for i in 0..25usize {
            let line_ascii = "hyper-reV chunk boundary check 🦀 Ω";
            input.push_str(line_ascii);
            expected.push_str(line_ascii);
            if i % 2 == 0 {
                input.push('\n');
            } else {
                input.push_str("\r\n");
            }
            expected.push_str("\r\n");
        }

        let chunks = collect_and_validate_chunks(&input);
        assert!(chunks.len() >= 5, "expected multi-chunk output");
        for chunk in &chunks {
            assert_eq!(chunk.last(), Some(&0));
            assert!(!chunk[..chunk.len() - 1].contains(&0));
        }
        assert_eq!(decode_chunks(&chunks), expected);
    }

    #[test]
    fn con_out_writer_fmt_write_cross_call_crlf_and_drop_flush() {
        // 1. Standard `core::fmt::Write` formatting + cross-call `\r` / `\n` deduplication.
        let mut chunks: Vec<Vec<u16>> = Vec::new();
        {
            let mut writer = ConOutWriter::new(|chunk: &[u16]| {
                assert_eq!(chunk.last(), Some(&0));
                chunks.push(Vec::from(chunk));
            });
            write!(writer, "status={:#x} ok={}\r", 0x8000_0000_0000_000Eu64, false).unwrap();
            writer.write_str("\n").unwrap();
            writer.write_char('!').unwrap();
            writer.write_char('\n').unwrap();
            writer.flush();
            // Dropping `writer` after `flush()` must NOT double-emit.
        }
        assert_eq!(chunks.len(), 1);
        assert_eq!(
            decode_chunks(&chunks),
            "status=0x800000000000000e ok=false\r\n!\r\n"
        );

        // 2. Dropping `ConOutWriter` without explicit `flush()` still flushes buffered
        //    text and any pending trailing `\r` once.
        let mut drop_chunks: Vec<Vec<u16>> = Vec::new();
        {
            let mut writer = ConOutWriter::new(|chunk: &[u16]| {
                assert_eq!(chunk.last(), Some(&0));
                drop_chunks.push(Vec::from(chunk));
            });
            write!(writer, "flushed-on-drop\r").unwrap();
        }
        assert_eq!(drop_chunks.len(), 1);
        assert_eq!(drop_chunks[0], utf16_nul("flushed-on-drop\r"));
    }

    #[test]
    fn null_con_out_is_noop_and_public_api_retained() {
        struct CountedDisplay<'a>(&'a Cell<usize>);
        impl fmt::Display for CountedDisplay<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.set(self.0.get() + 1);
                f.write_str("evaluated")
            }
        }

        let eval_count = Cell::new(0usize);
        let counted = CountedDisplay(&eval_count);

        // SAFETY: Null `SimpleTextOutputProtocol` pointer is explicitly a safe no-op.
        unsafe {
            log_str_to(ptr::null_mut(), "ignored\n");
            log_fmt_to(ptr::null_mut(), format_args!("ignored {}", counted));
            log_fmt_nl_to(ptr::null_mut(), format_args!("ignored {}", counted));
        }
        assert_eq!(eval_count.get(), 0, "null con_out must skip formatting");

        // Exercise every `uefi_log!` macro arm (both crate-root and module re-export)
        // in a non-invoked function so compilation/expansion is verified without
        // racing on `efi`'s global `SyncCell` statics during parallel tests.
        fn exercise_uefi_log_macro_arms() {
            let x = 0x1337u32;
            crate::uefi_log!();
            crate::uefi_log!("plain message");
            crate::uefi_log!("plain with trailing comma",);
            crate::uefi_log!("inline capture {x:#x}");
            crate::uefi_log!("positional {}", x);
            crate::util::log::uefi_log!("re-exported {} {}", x, "ok",);
        }

        let log_str_fn: fn(&str) = log_str;
        let log_fmt_fn: fn(fmt::Arguments<'_>) = log_fmt;
        let log_fmt_nl_fn: fn(fmt::Arguments<'_>) = log_fmt_nl;
        let macro_witness_fn: fn() = exercise_uefi_log_macro_arms;
        assert!(!black_box(log_str_fn as *const ()).is_null());
        assert!(!black_box(log_fmt_fn as *const ()).is_null());
        assert!(!black_box(log_fmt_nl_fn as *const ()).is_null());
        assert!(!black_box(macro_witness_fn as *const ()).is_null());
    }
}
