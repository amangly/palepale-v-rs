//! Simple file read/write helpers.
//!
//! Reference source: `reference-hyper-reV/usermode/src/util/file.{hpp,cpp}`.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

fn write_bytes_to(writer: &mut impl Write, data: &[u8]) -> bool {
    writer.write_all(data).is_ok()
}

fn read_bytes_from(reader: &mut impl Read) -> Vec<u8> {
    let mut bytes = Vec::new();
    let _ = reader.read_to_end(&mut bytes);
    bytes
}

fn read_text_from(reader: &mut impl Read) -> Option<String> {
    let mut text = String::new();
    reader.read_to_string(&mut text).ok()?;
    Some(text)
}

/// Writes `data` to `path` in binary mode (creating or truncating the file),
/// returning `true` on success.
pub fn write_bytes(path: impl AsRef<Path>, data: &[u8]) -> bool {
    let Ok(mut file) = File::create(path.as_ref()) else {
        return false;
    };
    write_bytes_to(&mut file, data)
}

/// Reads the contents of `path` in binary mode as raw bytes.
///
/// Returns an empty `Vec` if opening `path` fails. If a read error occurs after
/// reading a prefix, returns the already-read prefix (matching C++
/// `std::istreambuf_iterator<char>` stopping at EOF on underflow error).
pub fn read_bytes(path: impl AsRef<Path>) -> Vec<u8> {
    let Ok(mut file) = File::open(path.as_ref()) else {
        return Vec::new();
    };
    read_bytes_from(&mut file)
}

/// Reads the full contents of `path` as UTF-8 text, returning `None` on failure.
pub fn read_text(path: impl AsRef<Path>) -> Option<String> {
    let mut file = File::open(path.as_ref()).ok()?;
    read_text_from(&mut file)
}

#[cfg(test)]
mod tests {
    use super::{read_bytes_from, read_text_from, write_bytes_to};
    use std::collections::VecDeque;
    use std::io::{self, ErrorKind, Read, Write};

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
                Some(WriteStep::Err(kind)) => Err(io::Error::new(kind, "scripted write error")),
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

    enum ReadStep {
        Bytes(Vec<u8>),
        Err(ErrorKind),
    }

    struct ScriptedReader {
        steps: VecDeque<ReadStep>,
        calls: usize,
        chunks_completed: usize,
        eof_calls: usize,
        bytes_delivered: usize,
    }

    impl ScriptedReader {
        fn new(steps: impl IntoIterator<Item = ReadStep>) -> Self {
            Self {
                steps: steps.into_iter().collect(),
                calls: 0,
                chunks_completed: 0,
                eof_calls: 0,
                bytes_delivered: 0,
            }
        }

        fn remaining_steps(&self) -> usize {
            self.steps.len()
        }
    }

    impl Read for ScriptedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            match self.steps.pop_front() {
                Some(ReadStep::Bytes(mut chunk)) => {
                    if chunk.len() <= buf.len() {
                        let n = chunk.len();
                        buf[..n].copy_from_slice(&chunk);
                        self.chunks_completed += 1;
                        self.bytes_delivered += n;
                        Ok(n)
                    } else {
                        let n = buf.len();
                        let rem = chunk.split_off(n);
                        buf.copy_from_slice(&chunk);
                        self.bytes_delivered += n;
                        self.steps.push_front(ReadStep::Bytes(rem));
                        Ok(n)
                    }
                }
                Some(ReadStep::Err(kind)) => Err(io::Error::new(kind, "scripted read error")),
                None => {
                    self.eof_calls += 1;
                    Ok(0)
                }
            }
        }
    }

    #[test]
    fn write_bytes_to_empty_all_256_bytes_and_binary_sentinels() {
        let mut empty_out = Vec::new();
        assert!(write_bytes_to(&mut empty_out, &[]));
        assert!(empty_out.is_empty());

        let all_bytes: Vec<u8> = (0u8..=255u8).collect();
        let mut all_out = Vec::new();
        assert!(write_bytes_to(&mut all_out, &all_bytes));
        assert_eq!(all_out.len(), 256);
        assert_eq!(all_out, all_bytes);

        let sentinels: [u8; 12] = [
            0x00, 0x0A, 0x0D, 0x0D, 0x0A, 0x1A, 0x41, 0x00, 0x80, 0xC0, 0xFE, 0xFF,
        ];
        let mut sentinel_out = Vec::new();
        assert!(write_bytes_to(&mut sentinel_out, &sentinels));
        assert_eq!(
            sentinel_out,
            vec![
                0x00, 0x0A, 0x0D, 0x0D, 0x0A, 0x1A, 0x41, 0x00, 0x80, 0xC0, 0xFE, 0xFF
            ]
        );
    }

    #[test]
    fn write_bytes_to_handles_short_writes_and_interrupted() {
        let payload: [u8; 9] = [0x00, 0x01, 0x0A, 0x0D, 0x1A, 0x7F, 0x80, 0xFE, 0xFF];
        let mut writer = ScriptedWriter::new([
            WriteStep::Accept(2),
            WriteStep::Err(ErrorKind::Interrupted),
            WriteStep::Accept(3),
            WriteStep::Err(ErrorKind::Interrupted),
            WriteStep::Accept(1),
            WriteStep::Accept(16),
        ]);

        assert!(write_bytes_to(&mut writer, &payload));
        assert_eq!(
            writer.written,
            vec![0x00, 0x01, 0x0A, 0x0D, 0x1A, 0x7F, 0x80, 0xFE, 0xFF]
        );
    }

    #[test]
    fn write_bytes_to_returns_false_on_immediate_partial_and_write_zero_errors() {
        let mut immediate_err = ScriptedWriter::new([WriteStep::Err(ErrorKind::BrokenPipe)]);
        assert!(!write_bytes_to(&mut immediate_err, &[0x41, 0x42]));
        assert!(immediate_err.written.is_empty());

        let mut partial_err = ScriptedWriter::new([
            WriteStep::Accept(3),
            WriteStep::Err(ErrorKind::PermissionDenied),
        ]);
        assert!(!write_bytes_to(&mut partial_err, &[0x10, 0x20, 0x30, 0x40]));
        assert_eq!(partial_err.written, vec![0x10, 0x20, 0x30]);

        let mut write_zero = ScriptedWriter::new([WriteStep::Accept(0)]);
        assert!(!write_bytes_to(&mut write_zero, &[0x55]));
        assert!(write_zero.written.is_empty());

        let mut empty_on_failing = ScriptedWriter::new([WriteStep::Err(ErrorKind::BrokenPipe)]);
        assert!(write_bytes_to(&mut empty_on_failing, &[]));
        assert!(empty_on_failing.written.is_empty());
    }

    #[test]
    fn read_bytes_from_empty_all_256_bytes_and_binary_sentinels() {
        let mut empty_reader = ScriptedReader::new([]);
        assert_eq!(read_bytes_from(&mut empty_reader), Vec::<u8>::new());
        assert_eq!(empty_reader.calls, 1);
        assert_eq!(empty_reader.chunks_completed, 0);
        assert_eq!(empty_reader.eof_calls, 1);
        assert_eq!(empty_reader.bytes_delivered, 0);
        assert_eq!(empty_reader.remaining_steps(), 0);

        let first_half: Vec<u8> = (0u8..=127u8).collect();
        let second_half: Vec<u8> = (128u8..=255u8).collect();
        let mut all_reader =
            ScriptedReader::new([ReadStep::Bytes(first_half), ReadStep::Bytes(second_half)]);
        let expected_all: Vec<u8> = (0u8..=255u8).collect();
        assert_eq!(read_bytes_from(&mut all_reader), expected_all);
        assert_eq!(all_reader.chunks_completed, 2);
        assert_eq!(all_reader.eof_calls, 1);
        assert_eq!(all_reader.bytes_delivered, 256);
        assert_eq!(all_reader.remaining_steps(), 0);

        // Literal 3-call control on a tiny two-chunk fixture (1B + 1B), which fits in
        // any non-empty read_to_end buffer without splitting either chunk.
        let mut tiny_two_chunk =
            ScriptedReader::new([ReadStep::Bytes(vec![0xA1]), ReadStep::Bytes(vec![0xB2])]);
        assert_eq!(read_bytes_from(&mut tiny_two_chunk), vec![0xA1, 0xB2]);
        assert_eq!(tiny_two_chunk.calls, 3);
        assert_eq!(tiny_two_chunk.chunks_completed, 2);
        assert_eq!(tiny_two_chunk.eof_calls, 1);
        assert_eq!(tiny_two_chunk.bytes_delivered, 2);
        assert_eq!(tiny_two_chunk.remaining_steps(), 0);

        let mut sentinel_reader = ScriptedReader::new([
            ReadStep::Bytes(vec![0x00, 0x0A, 0x0D, 0x0D, 0x0A]),
            ReadStep::Bytes(vec![0x1A, 0x41, 0x00, 0x80, 0xFF]),
        ]);
        assert_eq!(
            read_bytes_from(&mut sentinel_reader),
            vec![0x00, 0x0A, 0x0D, 0x0D, 0x0A, 0x1A, 0x41, 0x00, 0x80, 0xFF]
        );
        assert_eq!(sentinel_reader.chunks_completed, 2);
        assert_eq!(sentinel_reader.eof_calls, 1);
        assert_eq!(sentinel_reader.bytes_delivered, 10);
        assert_eq!(sentinel_reader.remaining_steps(), 0);
    }

    #[test]
    fn read_bytes_from_preserves_partial_prefix_on_mid_read_error_and_retries_interrupted() {
        let mut immediate_err = ScriptedReader::new([
            ReadStep::Err(ErrorKind::PermissionDenied),
            ReadStep::Bytes(vec![0x99]),
        ]);
        assert_eq!(read_bytes_from(&mut immediate_err), Vec::<u8>::new());
        assert_eq!(immediate_err.calls, 1);
        assert_eq!(immediate_err.chunks_completed, 0);
        assert_eq!(immediate_err.eof_calls, 0);
        assert_eq!(immediate_err.remaining_steps(), 1);

        let mut interrupted_ok = ScriptedReader::new([
            ReadStep::Bytes(vec![0xDE, 0xAD]),
            ReadStep::Err(ErrorKind::Interrupted),
            ReadStep::Bytes(vec![0xBE, 0xEF]),
        ]);
        assert_eq!(
            read_bytes_from(&mut interrupted_ok),
            vec![0xDE, 0xAD, 0xBE, 0xEF]
        );
        assert_eq!(interrupted_ok.calls, 4);
        assert_eq!(interrupted_ok.chunks_completed, 2);
        assert_eq!(interrupted_ok.eof_calls, 1);
        assert_eq!(interrupted_ok.remaining_steps(), 0);

        let mut partial_err = ScriptedReader::new([
            ReadStep::Bytes(vec![0x01, 0x00, 0x0A]),
            ReadStep::Err(ErrorKind::Interrupted),
            ReadStep::Bytes(vec![0x1A, 0xFF]),
            ReadStep::Err(ErrorKind::Other),
            ReadStep::Bytes(vec![0x99, 0x88]),
        ]);
        assert_eq!(
            read_bytes_from(&mut partial_err),
            vec![0x01, 0x00, 0x0A, 0x1A, 0xFF]
        );
        assert_eq!(partial_err.calls, 4);
        assert_eq!(partial_err.chunks_completed, 2);
        assert_eq!(partial_err.eof_calls, 0);
        assert_eq!(partial_err.remaining_steps(), 1);
    }

    #[test]
    fn read_text_from_valid_utf8_chunked_multibyte_newlines_nul_and_rejections() {
        let mut empty_reader = ScriptedReader::new([]);
        assert_eq!(read_text_from(&mut empty_reader), Some(String::new()));

        let expected = "line1\nline2\r\nmid\0café 日本語";
        let mut single_byte_steps = Vec::new();
        for (idx, &byte) in expected.as_bytes().iter().enumerate() {
            if idx == 7 {
                single_byte_steps.push(ReadStep::Err(ErrorKind::Interrupted));
            }
            single_byte_steps.push(ReadStep::Bytes(vec![byte]));
        }
        let mut utf8_reader = ScriptedReader::new(single_byte_steps);
        assert_eq!(read_text_from(&mut utf8_reader), Some(expected.to_string()));

        for invalid in [
            vec![0xFF],
            vec![0x80],
            vec![0xC0, 0xAF],
            vec![b'o', b'k', 0xFF],
            vec![0xC3],
            vec![0xE6, 0x97],
            vec![0xED, 0xA0, 0x80],
        ] {
            let mut bad_utf8 = ScriptedReader::new([ReadStep::Bytes(invalid)]);
            assert_eq!(read_text_from(&mut bad_utf8), None);
        }

        let mut partial_io_err = ScriptedReader::new([
            ReadStep::Bytes(b"valid prefix".to_vec()),
            ReadStep::Err(ErrorKind::Other),
            ReadStep::Bytes(b"unused".to_vec()),
        ]);
        assert_eq!(read_text_from(&mut partial_io_err), None);
        assert_eq!(partial_io_err.calls, 2);
        assert_eq!(partial_io_err.remaining_steps(), 1);
    }
}
