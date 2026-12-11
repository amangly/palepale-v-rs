//! Transport-only supplied-stream byte protocol for the usermode bridge.
//!
//! Reference source: `reference-hyper-reV/usermode/src/cmd/bridge_protocol.hpp`.
//! Implements the signed bounded interface in `docs/PORT_INTERFACE_A4_BRIDGE_PROTOCOL.md`
//! (`docs/PORTING.md` §5 #50): byte framing, validation, and request parsing only,
//! with no CLI/stdio/native integration, command execution, or global state.

pub const MAX_ID_LENGTH: usize = 64;
pub const MAX_COMMAND_LENGTH: usize = 16384;
pub const MAX_REQUEST_LENGTH: usize = MAX_ID_LENGTH + 1 + MAX_COMMAND_LENGTH;
pub const INVALID_REQUEST_STATUS: i32 = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Line {
    pub text: Vec<u8>,
    pub size: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadStatus {
    Line,
    Eof,
    Error,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    pub id: Vec<u8>,
    pub command: Vec<u8>,
    pub size: usize,
    pub command_size: usize,
    pub has_separator: bool,
    pub error: Option<&'static str>,
}

/// Drains a single LF-delimited line from `input`, retaining at most
/// `MAX_REQUEST_LENGTH + 1` bytes (16450) while counting all non-LF bytes with
/// saturation at `usize::MAX`.
///
/// Clears `output` before reading. Every `Read::read` call uses initialized
/// one-byte storage. Any `Err` (including `Interrupted` and `UnexpectedEof`) or
/// overreported `Ok(n > 1)` returns `ReadStatus::Error` immediately without
/// retrying or stripping a trailing CR.
pub fn read_line<R: std::io::Read + ?Sized>(input: &mut R, output: &mut Line) -> ReadStatus {
    output.text.clear();
    output.size = 0;
    read_line_body(input, output)
}

fn read_line_body<R: std::io::Read + ?Sized>(input: &mut R, output: &mut Line) -> ReadStatus {
    let mut received = false;
    let mut last = 0u8;

    loop {
        let mut byte = [0u8; 1];
        match std::io::Read::read(input, &mut byte) {
            Ok(1) => {
                received = true;
                let ch = byte[0];
                if ch == b'\n' {
                    break;
                }

                last = ch;
                output.size = output.size.saturating_add(1);
                // One extra byte permits a maximum-sized request terminated by CRLF.
                if output.text.len() < MAX_REQUEST_LENGTH + 1 {
                    output.text.push(ch);
                }
            }
            Ok(0) => break,
            Ok(_) | Err(_) => return ReadStatus::Error,
        }
    }

    if !received {
        return ReadStatus::Eof;
    }

    if last == b'\r' && output.size != usize::MAX {
        output.size -= 1;
        if output.text.len() > output.size {
            output.text.truncate(output.size);
        }
    }

    ReadStatus::Line
}

pub fn valid_id(id: &[u8]) -> bool {
    if id.is_empty() || id.len() > MAX_ID_LENGTH {
        return false;
    }
    for &ch in id {
        if !matches!(ch, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-') {
            return false;
        }
    }
    true
}

pub fn valid_utf8(text: &[u8]) -> bool {
    let mut i = 0usize;
    while i < text.len() {
        let first = text[i];
        i += 1;
        if first <= 0x7f {
            continue;
        }

        let (remaining, mut value, minimum): (usize, u32, u32) = if (first & 0xe0) == 0xc0 {
            (1, u32::from(first & 0x1f), 0x80)
        } else if (first & 0xf0) == 0xe0 {
            (2, u32::from(first & 0x0f), 0x800)
        } else if (first & 0xf8) == 0xf0 {
            (3, u32::from(first & 0x07), 0x10000)
        } else {
            return false;
        };

        if text.len() - i < remaining {
            return false;
        }
        for _ in 0..remaining {
            let next = text[i];
            i += 1;
            if (next & 0xc0) != 0x80 {
                return false;
            }
            value = (value << 6) | u32::from(next & 0x3f);
        }
        if value < minimum || value > 0x10ffff || (0xd800..=0xdfff).contains(&value) {
            return false;
        }
    }
    true
}

pub fn parse_request(input: &Line) -> Request {
    let mut output = Request {
        size: input.size,
        ..Request::default()
    };

    let Some(separator) = input.text.iter().position(|&b| b == b'\t') else {
        output.error = Some("expected <id> TAB <commandline>");
        return output;
    };
    output.has_separator = true;
    output.command_size = input.size.wrapping_sub(separator).wrapping_sub(1);

    let id = &input.text[..separator];
    if !valid_id(id) {
        output.error = Some("id must match [A-Za-z0-9_-]{1,64}");
        return output;
    }
    output.id.extend_from_slice(id);

    if output.command_size > MAX_COMMAND_LENGTH {
        output.error = Some("command exceeds byte limit");
    } else if output.command_size == 0 {
        output.error = Some("command is empty");
    } else {
        let command = &input.text[separator + 1..];
        if !valid_utf8(command) {
            output.error = Some("command is invalid UTF-8");
        } else if command.contains(&0) || command.contains(&b'\r') {
            output.error = Some("command contains NUL or embedded CR");
        } else {
            output.command.extend_from_slice(command);
        }
    }

    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Error, ErrorKind, Read};
    use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ReadStep {
        Byte(u8),
        Eof,
        Error(ErrorKind),
        Overreport { scratch: u8, reported: usize },
        PanicOnce(&'static str),
    }

    struct ScriptedReader {
        steps: Vec<ReadStep>,
        cursor: usize,
        observed_buf_lens: Vec<usize>,
        observed_incoming_bytes: Vec<u8>,
        executed_steps: Vec<usize>,
        panicked: bool,
    }

    impl ScriptedReader {
        fn from_steps(steps: Vec<ReadStep>) -> Self {
            Self {
                steps,
                cursor: 0,
                observed_buf_lens: Vec::new(),
                observed_incoming_bytes: Vec::new(),
                executed_steps: Vec::new(),
                panicked: false,
            }
        }

        fn steps_consumed(&self) -> usize {
            self.cursor
        }

        fn remaining_steps(&self) -> usize {
            self.steps.len() - self.cursor
        }

        fn buf_lens(&self) -> &[usize] {
            &self.observed_buf_lens
        }

        fn incoming_bytes(&self) -> &[u8] {
            &self.observed_incoming_bytes
        }

        fn step_trace(&self) -> &[usize] {
            &self.executed_steps
        }
    }

    impl Read for ScriptedReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let step_index = self.cursor;
            self.observed_buf_lens.push(buf.len());
            if let Some(&initial) = buf.first() {
                self.observed_incoming_bytes.push(initial);
            }
            self.executed_steps.push(step_index);

            if step_index >= self.steps.len() {
                return Ok(0);
            }
            self.cursor += 1;

            match self.steps[step_index] {
                ReadStep::Byte(b) => {
                    if !buf.is_empty() {
                        buf[0] = b;
                        Ok(1)
                    } else {
                        Ok(0)
                    }
                }
                ReadStep::Eof => Ok(0),
                ReadStep::Error(kind) => Err(Error::new(kind, "scripted read error")),
                ReadStep::Overreport { scratch, reported } => {
                    if !buf.is_empty() {
                        buf[0] = scratch;
                    }
                    Ok(reported)
                }
                ReadStep::PanicOnce(msg) => {
                    if !self.panicked && !std::thread::panicking() {
                        self.panicked = true;
                        panic_any(msg);
                    }
                    Ok(0)
                }
            }
        }
    }

    #[test]
    fn limits_and_default_output_are_exact() {
        assert_eq!(MAX_ID_LENGTH, 64);
        assert_eq!(MAX_COMMAND_LENGTH, 16384);
        assert_eq!(MAX_REQUEST_LENGTH, 16449);
        assert_eq!(INVALID_REQUEST_STATUS, 64);

        let default_line = Line::default();
        assert!(default_line.text.is_empty());
        assert_eq!(default_line.size, 0);

        let default_request = Request::default();
        assert!(default_request.id.is_empty());
        assert!(default_request.command.is_empty());
        assert_eq!(default_request.size, 0);
        assert_eq!(default_request.command_size, 0);
        assert!(!default_request.has_separator);
        assert_eq!(default_request.error, None);

        assert_eq!(ReadStatus::Line, ReadStatus::Line);
        assert_eq!(ReadStatus::Eof, ReadStatus::Eof);
        assert_eq!(ReadStatus::Error, ReadStatus::Error);
        assert_ne!(ReadStatus::Line, ReadStatus::Eof);
        assert_ne!(ReadStatus::Line, ReadStatus::Error);
        assert_ne!(ReadStatus::Eof, ReadStatus::Error);

        // Independent retained-prefix cap witness through public reading (16450 bytes).
        let mut raw = vec![b'a'; 16452];
        raw.push(b'\n');
        let mut reader = Cursor::new(raw);
        let mut line = Line::default();
        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Line);
        assert_eq!(line.size, 16452);
        assert_eq!(line.text.len(), 16450);
        assert_eq!(line.text, vec![b'a'; 16450]);
    }

    #[test]
    fn reader_empty_lf_and_clean_eof_are_distinct() {
        let mut empty_reader = Cursor::new(&b""[..]);
        let mut line = Line::default();
        assert_eq!(read_line(&mut empty_reader, &mut line), ReadStatus::Eof);
        assert!(line.text.is_empty());
        assert_eq!(line.size, 0);

        let mut lf_reader = Cursor::new(&b"\n"[..]);
        assert_eq!(read_line(&mut lf_reader, &mut line), ReadStatus::Line);
        assert!(line.text.is_empty());
        assert_eq!(line.size, 0);
        assert_eq!(read_line(&mut lf_reader, &mut line), ReadStatus::Eof);
        assert!(line.text.is_empty());
        assert_eq!(line.size, 0);

        let mut unterminated = Cursor::new(&b"id1\tcmd"[..]);
        assert_eq!(read_line(&mut unterminated, &mut line), ReadStatus::Line);
        assert_eq!(line.text, b"id1\tcmd");
        assert_eq!(line.size, 7);
        assert_eq!(read_line(&mut unterminated, &mut line), ReadStatus::Eof);
        assert!(line.text.is_empty());
        assert_eq!(line.size, 0);

        // Exercise the `?Sized` bound through `&mut dyn Read`.
        let mut backing = Cursor::new(&b"dyn1\tping\n"[..]);
        let dyn_reader: &mut dyn Read = &mut backing;
        assert_eq!(read_line(dyn_reader, &mut line), ReadStatus::Line);
        assert_eq!(line.text, b"dyn1\tping");
        assert_eq!(line.size, 9);
        assert_eq!(read_line(dyn_reader, &mut line), ReadStatus::Eof);
        assert!(line.text.is_empty());
        assert_eq!(line.size, 0);
    }

    #[test]
    fn reader_strips_one_terminal_cr_only() {
        let mut lf_line = Line::default();
        let mut lf_reader = Cursor::new(&b"id\tcmd\n"[..]);
        assert_eq!(read_line(&mut lf_reader, &mut lf_line), ReadStatus::Line);
        assert_eq!(lf_line.text, b"id\tcmd");
        assert_eq!(lf_line.size, 6);

        let mut crlf_line = Line::default();
        let mut crlf_reader = Cursor::new(&b"id\tcmd\r\n"[..]);
        assert_eq!(
            read_line(&mut crlf_reader, &mut crlf_line),
            ReadStatus::Line
        );
        assert_eq!(crlf_line, lf_line);

        let mut empty_crlf = Line::default();
        let mut empty_crlf_reader = Cursor::new(&b"\r\n"[..]);
        assert_eq!(
            read_line(&mut empty_crlf_reader, &mut empty_crlf),
            ReadStatus::Line
        );
        assert!(empty_crlf.text.is_empty());
        assert_eq!(empty_crlf.size, 0);

        let mut eof_cr_only = Line::default();
        let mut eof_cr_only_reader = Cursor::new(&b"\r"[..]);
        assert_eq!(
            read_line(&mut eof_cr_only_reader, &mut eof_cr_only),
            ReadStatus::Line
        );
        assert!(eof_cr_only.text.is_empty());
        assert_eq!(eof_cr_only.size, 0);

        let mut trailing_cr_eof = Line::default();
        let mut trailing_cr_reader = Cursor::new(&b"id\tcmd\r"[..]);
        assert_eq!(
            read_line(&mut trailing_cr_reader, &mut trailing_cr_eof),
            ReadStatus::Line
        );
        assert_eq!(trailing_cr_eof.text, b"id\tcmd");
        assert_eq!(trailing_cr_eof.size, 6);
        assert_eq!(
            read_line(&mut trailing_cr_reader, &mut trailing_cr_eof),
            ReadStatus::Eof
        );

        let mut crcrlf = Line::default();
        let mut crcrlf_reader = Cursor::new(&b"id\tcmd\r\r\n"[..]);
        assert_eq!(read_line(&mut crcrlf_reader, &mut crcrlf), ReadStatus::Line);
        assert_eq!(crcrlf.text, b"id\tcmd\r");
        assert_eq!(crcrlf.size, 7);

        let mut crcr_eof = Line::default();
        let mut crcr_eof_reader = Cursor::new(&b"id\tcmd\r\r"[..]);
        assert_eq!(
            read_line(&mut crcr_eof_reader, &mut crcr_eof),
            ReadStatus::Line
        );
        assert_eq!(crcr_eof.text, b"id\tcmd\r");
        assert_eq!(crcr_eof.size, 7);

        let mut embedded_cr = Line::default();
        let mut embedded_reader = Cursor::new(&b"id\tab\rcd\r\n"[..]);
        assert_eq!(
            read_line(&mut embedded_reader, &mut embedded_cr),
            ReadStatus::Line
        );
        assert_eq!(embedded_cr.text, b"id\tab\rcd");
        assert_eq!(embedded_cr.size, 8);

        let mut spaced = Line::default();
        let mut spaced_reader = Cursor::new(&b"  id\t cmd  \r\n"[..]);
        assert_eq!(read_line(&mut spaced_reader, &mut spaced), ReadStatus::Line);
        assert_eq!(spaced.text, b"  id\t cmd  ");
        assert_eq!(spaced.size, 11);
    }

    #[test]
    fn reader_bounds_prefix_and_drains_oversize() {
        // 16449 bytes: exact maximum request length (LF and CRLF).
        let mut payload_16449 = vec![b'a'; 16448];
        payload_16449.push(b'Z');

        let mut stream_16449_lf = payload_16449.clone();
        stream_16449_lf.push(b'\n');
        let mut line = Line::default();
        let mut reader = Cursor::new(stream_16449_lf);
        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Line);
        assert_eq!(line.size, 16449);
        assert_eq!(line.text.len(), 16449);
        assert_eq!(line.text, payload_16449);

        let mut stream_16449_crlf = payload_16449.clone();
        stream_16449_crlf.extend_from_slice(b"\r\n");
        let mut reader = Cursor::new(stream_16449_crlf);
        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Line);
        assert_eq!(line.size, 16449);
        assert_eq!(line.text.len(), 16449);
        assert_eq!(line.text, payload_16449);

        // 16450 bytes: retained prefix cap (LF and CRLF with terminal CR beyond retained prefix).
        let mut payload_16450 = vec![b'b'; 16449];
        payload_16450.push(b'Y');

        let mut stream_16450_lf = payload_16450.clone();
        stream_16450_lf.push(b'\n');
        let mut reader = Cursor::new(stream_16450_lf);
        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Line);
        assert_eq!(line.size, 16450);
        assert_eq!(line.text.len(), 16450);
        assert_eq!(line.text, payload_16450);

        let mut stream_16450_crlf = payload_16450.clone();
        stream_16450_crlf.extend_from_slice(b"\r\n");
        let mut reader = Cursor::new(stream_16450_crlf);
        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Line);
        assert_eq!(line.size, 16450);
        assert_eq!(line.text.len(), 16450);
        assert_eq!(line.text, payload_16450);

        // 16451 bytes: one byte beyond retained prefix (LF and CRLF).
        let mut payload_16451 = vec![b'c'; 16450];
        payload_16451.push(b'X');

        let mut stream_16451_lf = payload_16451.clone();
        stream_16451_lf.push(b'\n');
        let mut reader = Cursor::new(stream_16451_lf);
        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Line);
        assert_eq!(line.size, 16451);
        assert_eq!(line.text.len(), 16450);
        assert_eq!(line.text, vec![b'c'; 16450]);

        let mut stream_16451_crlf = payload_16451.clone();
        stream_16451_crlf.extend_from_slice(b"\r\n");
        let mut reader = Cursor::new(stream_16451_crlf);
        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Line);
        assert_eq!(line.size, 16451);
        assert_eq!(line.text.len(), 16450);
        assert_eq!(line.text, vec![b'c'; 16450]);

        // Retained prefix ending with CR at byte 16450, followed by non-CR byte beyond prefix:
        // `last` tracks the actual final non-LF byte, so CR normalization does not run.
        let mut cr_inside_prefix = vec![b'd'; 16449];
        cr_inside_prefix.push(b'\r');
        cr_inside_prefix.push(b'Q');
        cr_inside_prefix.push(b'\n');
        let mut reader = Cursor::new(cr_inside_prefix);
        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Line);
        assert_eq!(line.size, 16451);
        assert_eq!(line.text.len(), 16450);
        assert_eq!(line.text[16449], b'\r');

        // Longer line drained completely, keeping the next valid line aligned.
        let mut combined = Vec::with_capacity(17020);
        combined.extend_from_slice(b"big_id\t");
        combined.resize(17000, b'm');
        combined.extend_from_slice(b"\r\nnext_id\tok\r\n");
        let mut expected_prefix = Vec::with_capacity(16450);
        expected_prefix.extend_from_slice(b"big_id\t");
        expected_prefix.resize(16450, b'm');

        let mut reader = Cursor::new(combined);
        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Line);
        assert_eq!(line.size, 17000);
        assert_eq!(line.text.len(), 16450);
        assert_eq!(line.text, expected_prefix);

        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Line);
        assert_eq!(line.text, b"next_id\tok");
        assert_eq!(line.size, 10);

        let parsed = parse_request(&line);
        assert_eq!(
            parsed,
            Request {
                id: b"next_id".to_vec(),
                command: b"ok".to_vec(),
                size: 10,
                command_size: 2,
                has_separator: true,
                error: None,
            }
        );

        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Eof);
        assert!(line.text.is_empty());
        assert_eq!(line.size, 0);
    }

    #[test]
    fn reader_maximum_request_with_crlf_is_preserved() {
        let id = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-".to_vec();
        assert_eq!(id.len(), 64);

        let mut command = vec![b'k'; 16383];
        command.push(b'!');
        assert_eq!(command.len(), 16384);

        let mut expected_line = Vec::with_capacity(16449);
        expected_line.extend_from_slice(&id);
        expected_line.push(b'\t');
        expected_line.extend_from_slice(&command);
        assert_eq!(expected_line.len(), 16449);

        for terminator in [&b"\n"[..], &b"\r\n"[..]] {
            let mut stream = expected_line.clone();
            stream.extend_from_slice(terminator);
            let mut reader = Cursor::new(stream);
            let mut line = Line::default();

            assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Line);
            assert_eq!(line.size, 16449);
            assert_eq!(line.text.len(), 16449);
            assert_eq!(line.text, expected_line);

            let req = parse_request(&line);
            assert_eq!(
                req,
                Request {
                    id: id.clone(),
                    command: command.clone(),
                    size: 16449,
                    command_size: 16384,
                    has_separator: true,
                    error: None,
                }
            );
            assert_eq!(req.id.len(), 64);
            assert_eq!(req.command.len(), 16384);

            assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Eof);
        }
    }

    #[test]
    fn reader_partial_error_is_not_eof_or_line() {
        // Error before any input leaves output empty and does not read further steps.
        let mut reader = ScriptedReader::from_steps(vec![
            ReadStep::Error(ErrorKind::Other),
            ReadStep::Byte(b'Z'),
        ]);
        let mut line = Line {
            text: b"stale".to_vec(),
            size: 5,
        };
        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Error);
        assert!(line.text.is_empty());
        assert_eq!(line.size, 0);
        assert_eq!(reader.steps_consumed(), 1);
        assert_eq!(reader.remaining_steps(), 1);
        assert_eq!(reader.buf_lens(), &[1]);
        assert_eq!(reader.incoming_bytes(), &[0]);
        assert_eq!(reader.step_trace(), &[0]);

        // Ordinary error after partial bytes ending in CR preserves bytes and skips CR removal.
        let mut reader = ScriptedReader::from_steps(vec![
            ReadStep::Byte(b'a'),
            ReadStep::Byte(b'\t'),
            ReadStep::Byte(b'x'),
            ReadStep::Byte(b'\r'),
            ReadStep::Error(ErrorKind::BrokenPipe),
            ReadStep::Byte(b'Q'),
        ]);
        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Error);
        assert_eq!(line.text, b"a\tx\r");
        assert_eq!(line.size, 4);
        assert_eq!(reader.steps_consumed(), 5);
        assert_eq!(reader.remaining_steps(), 1);
        assert_eq!(reader.buf_lens(), &[1, 1, 1, 1, 1]);
        assert_eq!(reader.incoming_bytes(), &[0, 0, 0, 0, 0]);
        assert_eq!(reader.step_trace(), &[0, 1, 2, 3, 4]);

        // Interrupted returns Error immediately without retrying.
        let mut reader = ScriptedReader::from_steps(vec![
            ReadStep::Byte(b'i'),
            ReadStep::Byte(b'\r'),
            ReadStep::Error(ErrorKind::Interrupted),
            ReadStep::Byte(b'n'),
            ReadStep::Byte(b'\n'),
        ]);
        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Error);
        assert_eq!(line.text, b"i\r");
        assert_eq!(line.size, 2);
        assert_eq!(reader.steps_consumed(), 3);
        assert_eq!(reader.remaining_steps(), 2);
        assert_eq!(reader.buf_lens(), &[1, 1, 1]);
        assert_eq!(reader.step_trace(), &[0, 1, 2]);

        // UnexpectedEof returns Error (not Eof or Line) without retrying.
        let mut reader = ScriptedReader::from_steps(vec![
            ReadStep::Byte(b'u'),
            ReadStep::Byte(b'\r'),
            ReadStep::Error(ErrorKind::UnexpectedEof),
            ReadStep::Byte(b'e'),
            ReadStep::Byte(b'\n'),
        ]);
        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Error);
        assert_eq!(line.text, b"u\r");
        assert_eq!(line.size, 2);
        assert_eq!(reader.steps_consumed(), 3);
        assert_eq!(reader.remaining_steps(), 2);
        assert_eq!(reader.buf_lens(), &[1, 1, 1]);
        assert_eq!(reader.step_trace(), &[0, 1, 2]);

        // Overreporting reader (`Ok(n > 1)`) returns Error without counting/copying scratch byte.
        let mut reader = ScriptedReader::from_steps(vec![
            ReadStep::Byte(b'o'),
            ReadStep::Byte(b'\r'),
            ReadStep::Overreport {
                scratch: b'!',
                reported: 2,
            },
            ReadStep::Byte(b'k'),
        ]);
        assert_eq!(read_line(&mut reader, &mut line), ReadStatus::Error);
        assert_eq!(line.text, b"o\r");
        assert_eq!(line.size, 2);
        assert_eq!(reader.steps_consumed(), 3);
        assert_eq!(reader.remaining_steps(), 1);
        assert_eq!(reader.buf_lens(), &[1, 1, 1]);
        assert_eq!(reader.step_trace(), &[0, 1, 2]);

        let mut leading_overreport = ScriptedReader::from_steps(vec![
            ReadStep::Overreport {
                scratch: b'!',
                reported: 3,
            },
            ReadStep::Byte(b'z'),
        ]);
        assert_eq!(
            read_line(&mut leading_overreport, &mut line),
            ReadStatus::Error
        );
        assert!(line.text.is_empty());
        assert_eq!(line.size, 0);
        assert_eq!(leading_overreport.steps_consumed(), 1);
        assert_eq!(leading_overreport.remaining_steps(), 1);

        // One-shot deliberate reader panic propagates with partial bytes intact; next read continues.
        let mut panic_reader = ScriptedReader::from_steps(vec![
            ReadStep::Byte(b'p'),
            ReadStep::Byte(b'\t'),
            ReadStep::Byte(b'1'),
            ReadStep::Byte(b'\r'),
            ReadStep::PanicOnce("bridge reader test panic"),
            ReadStep::Byte(b'r'),
            ReadStep::Byte(b'\t'),
            ReadStep::Byte(b'2'),
            ReadStep::Byte(b'\n'),
        ]);
        let caught = catch_unwind(AssertUnwindSafe(|| {
            let _ = read_line(&mut panic_reader, &mut line);
        }));
        let Err(payload) = caught else {
            panic!("expected reader panic to propagate");
        };
        assert_eq!(
            payload.downcast_ref::<&'static str>(),
            Some(&"bridge reader test panic")
        );
        assert_eq!(line.text, b"p\t1\r");
        assert_eq!(line.size, 4);
        assert_eq!(panic_reader.steps_consumed(), 5);
        assert_eq!(panic_reader.remaining_steps(), 4);
        assert_eq!(panic_reader.buf_lens(), &[1, 1, 1, 1, 1]);
        assert_eq!(panic_reader.step_trace(), &[0, 1, 2, 3, 4]);

        assert_eq!(read_line(&mut panic_reader, &mut line), ReadStatus::Line);
        assert_eq!(line.text, b"r\t2");
        assert_eq!(line.size, 3);
        assert_eq!(panic_reader.steps_consumed(), 9);
        assert_eq!(panic_reader.remaining_steps(), 0);
        assert_eq!(panic_reader.buf_lens(), &[1, 1, 1, 1, 1, 1, 1, 1, 1]);
        assert_eq!(panic_reader.step_trace(), &[0, 1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn reader_reuse_clears_prior_result() {
        let mut line = Line {
            text: b"stale\tpayload".to_vec(),
            size: 999,
        };

        let mut reader_ok = Cursor::new(&b"a\tb\n"[..]);
        assert_eq!(read_line(&mut reader_ok, &mut line), ReadStatus::Line);
        assert_eq!(line.text, b"a\tb");
        assert_eq!(line.size, 3);

        let mut reader_empty_lf = Cursor::new(&b"\n"[..]);
        assert_eq!(read_line(&mut reader_empty_lf, &mut line), ReadStatus::Line);
        assert!(line.text.is_empty());
        assert_eq!(line.size, 0);

        let mut reader_reseed = Cursor::new(&b"keep\tme\n"[..]);
        assert_eq!(read_line(&mut reader_reseed, &mut line), ReadStatus::Line);
        assert_eq!(line.text, b"keep\tme");
        assert_eq!(line.size, 7);

        let mut reader_err = ScriptedReader::from_steps(vec![ReadStep::Error(ErrorKind::Other)]);
        assert_eq!(read_line(&mut reader_err, &mut line), ReadStatus::Error);
        assert!(line.text.is_empty());
        assert_eq!(line.size, 0);

        let mut reader_reseed_eof = Cursor::new(&b"before\teof\n"[..]);
        assert_eq!(
            read_line(&mut reader_reseed_eof, &mut line),
            ReadStatus::Line
        );
        assert_eq!(line.text, b"before\teof");
        assert_eq!(line.size, 10);

        let mut reader_eof = ScriptedReader::from_steps(vec![ReadStep::Eof]);
        assert_eq!(read_line(&mut reader_eof, &mut line), ReadStatus::Eof);
        assert!(line.text.is_empty());
        assert_eq!(line.size, 0);
    }

    #[test]
    fn counter_saturation_preserves_terminal_rule() {
        // Bounded synthetic-count coverage via private shared `read_line_body`:
        // exercises near-`usize::MAX` saturation and terminal-CR normalization without
        // streaming `usize::MAX` real bytes.

        // Seed `MAX - 1` + `A\r\n`: saturates at `MAX`, skipping terminal-CR removal.
        let mut saturated = Line {
            text: Vec::new(),
            size: usize::MAX - 1,
        };
        let mut input_sat = Cursor::new(&b"A\r\n"[..]);
        assert_eq!(
            read_line_body(&mut input_sat, &mut saturated),
            ReadStatus::Line
        );
        assert_eq!(saturated.size, usize::MAX);
        assert_eq!(saturated.text, b"A\r");

        // Nonsaturating control seeded `MAX - 3` + `A\r\n`: reaches `MAX - 1` before CR check,
        // then decrements to `MAX - 2`; retained prefix length (2) stays below adjusted count.
        let mut nonsaturated = Line {
            text: Vec::new(),
            size: usize::MAX - 3,
        };
        let mut input_ctrl = Cursor::new(&b"A\r\n"[..]);
        assert_eq!(
            read_line_body(&mut input_ctrl, &mut nonsaturated),
            ReadStatus::Line
        );
        assert_eq!(nonsaturated.size, usize::MAX - 2);
        assert_eq!(nonsaturated.text, b"A\r");

        // Seed `MAX` + non-CR byte `A\n`: stays saturated at `MAX`.
        let mut already_max = Line {
            text: Vec::new(),
            size: usize::MAX,
        };
        let mut input_max = Cursor::new(&b"A\n"[..]);
        assert_eq!(
            read_line_body(&mut input_max, &mut already_max),
            ReadStatus::Line
        );
        assert_eq!(already_max.size, usize::MAX);
        assert_eq!(already_max.text, b"A");

        // Independent public `read_line` zero-reset witness: pre-seeded near-MAX state is cleared.
        let mut public_reset = Line {
            text: b"stale".to_vec(),
            size: usize::MAX - 1,
        };
        let mut input_public = Cursor::new(&b"A\r\n"[..]);
        assert_eq!(
            read_line(&mut input_public, &mut public_reset),
            ReadStatus::Line
        );
        assert_eq!(public_reset.size, 1);
        assert_eq!(public_reset.text, b"A");
    }

    #[test]
    fn id_ascii_alphabet_and_boundaries_are_exact() {
        let all_allowed = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
        assert_eq!(all_allowed.len(), 64);
        assert!(valid_id(all_allowed));

        for b in 0u8..=u8::MAX {
            let expected = (b >= b'A' && b <= b'Z')
                || (b >= b'a' && b <= b'z')
                || (b >= b'0' && b <= b'9')
                || b == b'_'
                || b == b'-';
            assert_eq!(valid_id(&[b]), expected);
        }

        assert!(!valid_id(b""));
        assert!(valid_id(b"A"));
        assert!(valid_id(b"z"));
        assert!(valid_id(b"0"));
        assert!(valid_id(b"_"));
        assert!(valid_id(b"-"));

        let len_64 = vec![b'a'; 64];
        let len_65 = vec![b'a'; 65];
        assert!(valid_id(&len_64));
        assert!(!valid_id(&len_65));

        assert!(!valid_id(b"a b"));
        assert!(!valid_id(b"a\tb"));
        assert!(!valid_id(b"a.b"));
        assert!(!valid_id(b"a/b"));
        assert!(!valid_id(b"a:b"));
        assert!(!valid_id(b"a\0b"));
        assert!(!valid_id(&[b'a', 0x80, b'b']));
        assert!(!valid_id(&[b'a', 0xC3, 0xA9]));
    }

    #[test]
    fn utf8_scalar_boundary_controls() {
        assert!(valid_utf8(b""));
        assert!(valid_utf8(b"\0"));
        assert!(valid_utf8(b"\x7f"));
        assert!(valid_utf8(b"ASCII 0123\0\r\n"));

        assert!(valid_utf8(&[0xC2, 0x80]));
        assert!(valid_utf8(&[0xDF, 0xBF]));
        assert!(valid_utf8(&[0xE0, 0xA0, 0x80]));
        assert!(valid_utf8(&[0xED, 0x9F, 0xBF]));
        assert!(valid_utf8(&[0xEE, 0x80, 0x80]));
        assert!(valid_utf8(&[0xEF, 0xBB, 0xBF]));
        assert!(valid_utf8(&[0xEF, 0xBF, 0xBF]));
        assert!(valid_utf8(&[0xF0, 0x90, 0x80, 0x80]));
        assert!(valid_utf8(&[0xF4, 0x8F, 0xBF, 0xBF]));

        let mut mixed = Vec::new();
        mixed.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        mixed.extend_from_slice(b"hi\0");
        mixed.extend_from_slice(&[0xC2, 0x80]);
        mixed.extend_from_slice(&[0xDF, 0xBF]);
        mixed.extend_from_slice(&[0xE0, 0xA0, 0x80]);
        mixed.extend_from_slice(&[0xED, 0x9F, 0xBF]);
        mixed.extend_from_slice(&[0xEE, 0x80, 0x80]);
        mixed.extend_from_slice(&[0xEF, 0xBF, 0xBF]);
        mixed.extend_from_slice(&[0xF0, 0x90, 0x80, 0x80]);
        mixed.extend_from_slice(&[0xF4, 0x8F, 0xBF, 0xBF]);
        mixed.push(b'!');
        assert!(valid_utf8(&mixed));
    }

    #[test]
    fn utf8_invalid_sequences_are_rejected() {
        // Isolated continuations.
        assert!(!valid_utf8(&[0x80]));
        assert!(!valid_utf8(&[0xBF]));
        assert!(!valid_utf8(&[b'a', 0x80, b'b']));

        // Wrong continuations with valid neighboring controls.
        assert!(valid_utf8(&[0xC2, 0x80]));
        assert!(!valid_utf8(&[0xC2, b'a']));
        assert!(!valid_utf8(&[0xC2, 0xC2]));

        assert!(valid_utf8(&[0xE0, 0xA0, 0x80]));
        assert!(!valid_utf8(&[0xE0, b'a', 0x80]));
        assert!(!valid_utf8(&[0xE0, 0xA0, b'a']));

        assert!(valid_utf8(&[0xF0, 0x90, 0x80, 0x80]));
        assert!(!valid_utf8(&[0xF0, b'a', 0x80, 0x80]));
        assert!(!valid_utf8(&[0xF0, 0x90, b'a', 0x80]));
        assert!(!valid_utf8(&[0xF0, 0x90, 0x80, b'a']));

        // Every truncated width.
        assert!(!valid_utf8(&[0xC2]));
        assert!(!valid_utf8(&[0xE0]));
        assert!(!valid_utf8(&[0xE0, 0xA0]));
        assert!(!valid_utf8(&[0xF0]));
        assert!(!valid_utf8(&[0xF0, 0x90]));
        assert!(!valid_utf8(&[0xF0, 0x90, 0x80]));

        // Overlong sequences with neighboring valid minima.
        assert!(!valid_utf8(&[0xC0, 0xAF]));
        assert!(!valid_utf8(&[0xC1, 0xBF]));
        assert!(valid_utf8(&[0xC2, 0x80]));

        assert!(!valid_utf8(&[0xE0, 0x80, 0xAF]));
        assert!(!valid_utf8(&[0xE0, 0x9F, 0xBF]));
        assert!(valid_utf8(&[0xE0, 0xA0, 0x80]));

        assert!(!valid_utf8(&[0xF0, 0x8F, 0xBF, 0xBF]));
        assert!(valid_utf8(&[0xF0, 0x90, 0x80, 0x80]));

        // Surrogates with neighboring valid boundaries.
        assert!(valid_utf8(&[0xED, 0x9F, 0xBF]));
        assert!(!valid_utf8(&[0xED, 0xA0, 0x80]));
        assert!(!valid_utf8(&[0xED, 0xBF, 0xBF]));
        assert!(valid_utf8(&[0xEE, 0x80, 0x80]));

        // Above U+10FFFF and disallowed 0xF5/0xF8 leads with complete continuations.
        assert!(valid_utf8(&[0xF4, 0x8F, 0xBF, 0xBF]));
        assert!(!valid_utf8(&[0xF4, 0x90, 0x80, 0x80]));
        assert!(!valid_utf8(&[0xF5, 0x80, 0x80, 0x80]));
        assert!(!valid_utf8(&[0xF8, 0x88, 0x80, 0x80, 0x80]));
        assert!(!valid_utf8(&[0xFF]));
    }

    #[test]
    fn separator_and_id_failures_precede_command_checks() {
        // Missing TAB precedes all ID and command checks.
        let missing_tab = Line {
            text: b"bad id \xff\0\r".to_vec(),
            size: 20000,
        };
        assert_eq!(
            parse_request(&missing_tab),
            Request {
                id: Vec::new(),
                command: Vec::new(),
                size: 20000,
                command_size: 0,
                has_separator: false,
                error: Some("expected <id> TAB <commandline>"),
            }
        );

        // Leading TAB (empty ID) paired with oversized count + invalid UTF-8 + NUL + CR.
        let leading_tab = Line {
            text: b"\t\xff\0\r".to_vec(),
            size: 16386,
        };
        assert_eq!(
            parse_request(&leading_tab),
            Request {
                id: Vec::new(),
                command: Vec::new(),
                size: 16386,
                command_size: 16385,
                has_separator: true,
                error: Some("id must match [A-Za-z0-9_-]{1,64}"),
            }
        );

        // 65-byte ID paired with empty command.
        let mut long_id_text = vec![b'a'; 65];
        long_id_text.push(b'\t');
        let long_id = Line {
            text: long_id_text,
            size: 66,
        };
        assert_eq!(
            parse_request(&long_id),
            Request {
                id: Vec::new(),
                command: Vec::new(),
                size: 66,
                command_size: 0,
                has_separator: true,
                error: Some("id must match [A-Za-z0-9_-]{1,64}"),
            }
        );

        // Invalid ID byte paired with invalid UTF-8 + NUL + CR command.
        let bad_id_char = Line {
            text: b"bad id\t\xff\0\r".to_vec(),
            size: 10,
        };
        assert_eq!(
            parse_request(&bad_id_char),
            Request {
                id: Vec::new(),
                command: Vec::new(),
                size: 10,
                command_size: 3,
                has_separator: true,
                error: Some("id must match [A-Za-z0-9_-]{1,64}"),
            }
        );

        // Positive control with valid ID and valid command.
        let valid_line = Line {
            text: b"good_id\tok".to_vec(),
            size: 10,
        };
        assert_eq!(
            parse_request(&valid_line),
            Request {
                id: b"good_id".to_vec(),
                command: b"ok".to_vec(),
                size: 10,
                command_size: 2,
                has_separator: true,
                error: None,
            }
        );
    }

    #[test]
    fn command_byte_limit_and_empty_order_are_exact() {
        let mut line = Line::default();

        // 0-byte command through ordinary reader.
        let mut reader_zero = Cursor::new(&b"req0\t\n"[..]);
        assert_eq!(read_line(&mut reader_zero, &mut line), ReadStatus::Line);
        assert_eq!(
            parse_request(&line),
            Request {
                id: b"req0".to_vec(),
                command: Vec::new(),
                size: 5,
                command_size: 0,
                has_separator: true,
                error: Some("command is empty"),
            }
        );

        // 1-byte command through ordinary reader.
        let mut reader_one = Cursor::new(&b"req1\tx\n"[..]);
        assert_eq!(read_line(&mut reader_one, &mut line), ReadStatus::Line);
        assert_eq!(
            parse_request(&line),
            Request {
                id: b"req1".to_vec(),
                command: b"x".to_vec(),
                size: 6,
                command_size: 1,
                has_separator: true,
                error: None,
            }
        );

        // 16384-byte multibyte UTF-8 command (4096 scalars * 4 bytes = 16384 bytes) accepted.
        let mut utf8_16384 = Vec::with_capacity(16384);
        for _ in 0..4096 {
            utf8_16384.extend_from_slice(&[0xF0, 0x9F, 0x98, 0x80]);
        }
        assert_eq!(utf8_16384.len(), 16384);
        let mut raw_16384 = Vec::with_capacity(4 + 1 + 16384 + 1);
        raw_16384.extend_from_slice(b"utf8\t");
        raw_16384.extend_from_slice(&utf8_16384);
        raw_16384.push(b'\n');
        let mut reader_16384 = Cursor::new(raw_16384);
        assert_eq!(read_line(&mut reader_16384, &mut line), ReadStatus::Line);
        assert_eq!(line.size, 16389);
        assert_eq!(
            parse_request(&line),
            Request {
                id: b"utf8".to_vec(),
                command: utf8_16384.clone(),
                size: 16389,
                command_size: 16384,
                has_separator: true,
                error: None,
            }
        );

        // 16385-byte multibyte UTF-8 command rejected with ID retained and empty command.
        let mut raw_16385 = Vec::with_capacity(4 + 1 + 16385 + 1);
        raw_16385.extend_from_slice(b"utf8\t");
        raw_16385.extend_from_slice(&utf8_16384);
        raw_16385.push(b'a');
        raw_16385.push(b'\n');
        let mut reader_16385 = Cursor::new(raw_16385);
        assert_eq!(read_line(&mut reader_16385, &mut line), ReadStatus::Line);
        assert_eq!(line.size, 16390);
        assert_eq!(
            parse_request(&line),
            Request {
                id: b"utf8".to_vec(),
                command: Vec::new(),
                size: 16390,
                command_size: 16385,
                has_separator: true,
                error: Some("command exceeds byte limit"),
            }
        );

        // Oversized line beyond retained prefix cap (16450) still reports full command_size
        // and rejects by byte limit before UTF-8/NUL/CR checks.
        let mut raw_oversize = Vec::with_capacity(16510);
        raw_oversize.extend_from_slice(b"id\t\xff\0\r");
        raw_oversize.resize(16503, b'z');
        raw_oversize.push(b'\n');
        let mut reader_oversize = Cursor::new(raw_oversize);
        assert_eq!(read_line(&mut reader_oversize, &mut line), ReadStatus::Line);
        assert_eq!(line.size, 16503);
        assert_eq!(line.text.len(), 16450);
        assert_eq!(
            parse_request(&line),
            Request {
                id: b"id".to_vec(),
                command: Vec::new(),
                size: 16503,
                command_size: 16500,
                has_separator: true,
                error: Some("command exceeds byte limit"),
            }
        );

        // Fabricated carrier whose computed command_size is 0 chooses empty before suffix checks.
        let fabricated_zero = Line {
            text: b"A\t\xff\0\r".to_vec(),
            size: 2,
        };
        assert_eq!(
            parse_request(&fabricated_zero),
            Request {
                id: b"A".to_vec(),
                command: Vec::new(),
                size: 2,
                command_size: 0,
                has_separator: true,
                error: Some("command is empty"),
            }
        );
    }

    #[test]
    fn invalid_utf8_precedes_nul_and_cr_rejection() {
        // Invalid UTF-8 combined with NUL and CR reports invalid UTF-8 first.
        let invalid_and_bad_ctrl = Line {
            text: b"id1\t\xff\0\r".to_vec(),
            size: 7,
        };
        assert_eq!(
            parse_request(&invalid_and_bad_ctrl),
            Request {
                id: b"id1".to_vec(),
                command: Vec::new(),
                size: 7,
                command_size: 3,
                has_separator: true,
                error: Some("command is invalid UTF-8"),
            }
        );

        // Invalid UTF-8 alone.
        let invalid_only = Line {
            text: b"id1\t\xc0\xaf".to_vec(),
            size: 6,
        };
        assert_eq!(
            parse_request(&invalid_only),
            Request {
                id: b"id1".to_vec(),
                command: Vec::new(),
                size: 6,
                command_size: 2,
                has_separator: true,
                error: Some("command is invalid UTF-8"),
            }
        );

        // Repaired UTF-8 with NUL only: valid_utf8 accepts NUL, parser rejects it.
        assert!(valid_utf8(b"ok\0tail"));
        let nul_only = Line {
            text: b"id1\tok\0tail".to_vec(),
            size: 11,
        };
        assert_eq!(
            parse_request(&nul_only),
            Request {
                id: b"id1".to_vec(),
                command: Vec::new(),
                size: 11,
                command_size: 7,
                has_separator: true,
                error: Some("command contains NUL or embedded CR"),
            }
        );

        // Repaired UTF-8 with CR only: valid_utf8 accepts CR, parser rejects it.
        assert!(valid_utf8(b"ok\rtail"));
        let cr_only = Line {
            text: b"id1\tok\rtail".to_vec(),
            size: 11,
        };
        assert_eq!(
            parse_request(&cr_only),
            Request {
                id: b"id1".to_vec(),
                command: Vec::new(),
                size: 11,
                command_size: 7,
                has_separator: true,
                error: Some("command contains NUL or embedded CR"),
            }
        );

        // Positive control: valid UTF-8 with neither NUL nor CR succeeds.
        let clean = Line {
            text: b"id1\tok tail".to_vec(),
            size: 11,
        };
        assert_eq!(
            parse_request(&clean),
            Request {
                id: b"id1".to_vec(),
                command: b"ok tail".to_vec(),
                size: 11,
                command_size: 7,
                has_separator: true,
                error: None,
            }
        );
    }

    #[test]
    fn accepted_requests_preserve_owned_bytes() {
        // Splits on first TAB only; preserves extra TABs, spaces, and exact case.
        let raw_line = Line {
            text: b"Req_01-Ab\t  Cmd\tArg1\t Arg2  ".to_vec(),
            size: 28,
        };
        assert_eq!(
            parse_request(&raw_line),
            Request {
                id: b"Req_01-Ab".to_vec(),
                command: b"  Cmd\tArg1\t Arg2  ".to_vec(),
                size: 28,
                command_size: 18,
                has_separator: true,
                error: None,
            }
        );

        // `exit`, `EXIT`, and ` exit ` are copied as ordinary data without interpretation.
        for (id, cmd) in [
            (&b"e1"[..], &b"exit"[..]),
            (&b"e2"[..], &b"EXIT"[..]),
            (&b"e3"[..], &b" exit "[..]),
        ] {
            let mut text = Vec::new();
            text.extend_from_slice(id);
            text.push(b'\t');
            text.extend_from_slice(cmd);
            let total_size = text.len();
            let line = Line {
                text,
                size: total_size,
            };
            assert_eq!(
                parse_request(&line),
                Request {
                    id: id.to_vec(),
                    command: cmd.to_vec(),
                    size: total_size,
                    command_size: cmd.len(),
                    has_separator: true,
                    error: None,
                }
            );
        }

        // Mutating and dropping the input `Line` does not affect the owned `Request`.
        let parsed = {
            let mut source = Line {
                text: b"Own-1\t  Keep\tCase  ".to_vec(),
                size: 19,
            };
            let req = parse_request(&source);
            source.text.fill(b'!');
            source.size = 0;
            drop(source);
            req
        };
        assert_eq!(
            parsed,
            Request {
                id: b"Own-1".to_vec(),
                command: b"  Keep\tCase  ".to_vec(),
                size: 19,
                command_size: 13,
                has_separator: true,
                error: None,
            }
        );
    }

    #[test]
    fn carrier_invariant_or_wrap_contract_is_explicit() {
        // `text = A TAB X`, `size = 0` -> `0.wrapping_sub(1).wrapping_sub(1) == usize::MAX - 1`.
        let wrap_zero = Line {
            text: b"A\tX".to_vec(),
            size: 0,
        };
        assert_eq!(
            parse_request(&wrap_zero),
            Request {
                id: b"A".to_vec(),
                command: Vec::new(),
                size: 0,
                command_size: usize::MAX - 1,
                has_separator: true,
                error: Some("command exceeds byte limit"),
            }
        );

        // `text = A TAB X`, `size = 1` -> `1.wrapping_sub(1).wrapping_sub(1) == usize::MAX`.
        let wrap_one = Line {
            text: b"A\tX".to_vec(),
            size: 1,
        };
        assert_eq!(
            parse_request(&wrap_one),
            Request {
                id: b"A".to_vec(),
                command: Vec::new(),
                size: 1,
                command_size: usize::MAX,
                has_separator: true,
                error: Some("command exceeds byte limit"),
            }
        );

        // `text = A TAB XY`, `size = 3` -> reported command_size 1, full suffix `XY` copied.
        let short_count = Line {
            text: b"A\tXY".to_vec(),
            size: 3,
        };
        assert_eq!(
            parse_request(&short_count),
            Request {
                id: b"A".to_vec(),
                command: b"XY".to_vec(),
                size: 3,
                command_size: 1,
                has_separator: true,
                error: None,
            }
        );

        // `text = A TAB XY`, `size = 2` -> reported command_size 0 chooses empty.
        let zero_count = Line {
            text: b"A\tXY".to_vec(),
            size: 2,
        };
        assert_eq!(
            parse_request(&zero_count),
            Request {
                id: b"A".to_vec(),
                command: Vec::new(),
                size: 2,
                command_size: 0,
                has_separator: true,
                error: Some("command is empty"),
            }
        );

        // Suffix LF is accepted in a fabricated carrier (no LF prohibition in parser).
        let suffix_lf = Line {
            text: b"A\tline1\nline2".to_vec(),
            size: 13,
        };
        assert_eq!(
            parse_request(&suffix_lf),
            Request {
                id: b"A".to_vec(),
                command: b"line1\nline2".to_vec(),
                size: 13,
                command_size: 11,
                has_separator: true,
                error: None,
            }
        );

        // Reported in-limit count (command_size = 1) with actual suffix 16385 bytes is accepted,
        // pinning the absence of an added text-length check.
        let mut long_suffix = Vec::with_capacity(2 + 16385);
        long_suffix.extend_from_slice(b"A\t");
        long_suffix.resize(2 + 16385, b'k');
        let oversized_suffix = Line {
            text: long_suffix,
            size: 3,
        };
        assert_eq!(
            parse_request(&oversized_suffix),
            Request {
                id: b"A".to_vec(),
                command: vec![b'k'; 16385],
                size: 3,
                command_size: 1,
                has_separator: true,
                error: None,
            }
        );
    }
}
