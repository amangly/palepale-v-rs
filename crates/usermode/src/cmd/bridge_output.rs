//! Pure owned response-byte formatting for the usermode bridge.
//!
//! Reference source: `reference-hyper-reV/usermode/src/cmd/cmd.cpp`
//! (`print_bridge_error` lines 526-531, begin marker line 561, end marker line 590).
//! Implements the signed bounded interface in `docs/PORT_INTERFACE_A4_BRIDGE_OUTPUT.md`
//! (`docs/PORTING.md` §5 #53): deterministic owned output bytes only, with no stdio,
//! stream flush, command execution, native transport, or global state.

use super::bridge_protocol::MAX_COMMAND_LENGTH;

fn cstr_prefix(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&b| b == 0) {
        Some(nul) => &bytes[..nul],
        None => bytes,
    }
}

fn push_usize_decimal(out: &mut Vec<u8>, mut value: usize) {
    if value == 0 {
        out.push(b'0');
        return;
    }
    let mut digits = [0u8; 39];
    let mut count = 0usize;
    while value != 0 {
        digits[count] = b'0' + (value % 10) as u8;
        value /= 10;
        count += 1;
    }
    while count > 0 {
        count -= 1;
        out.push(digits[count]);
    }
}

fn push_i32_decimal(out: &mut Vec<u8>, value: i32) {
    if value < 0 {
        out.push(b'-');
    }
    let mut magnitude = value.unsigned_abs();
    if magnitude == 0 {
        out.push(b'0');
        return;
    }
    let mut digits = [0u8; 10];
    let mut count = 0usize;
    while magnitude != 0 {
        digits[count] = b'0' + (magnitude % 10) as u8;
        magnitude /= 10;
        count += 1;
    }
    while count > 0 {
        count -= 1;
        out.push(digits[count]);
    }
}

/// Formats `@hyperrev:begin:<id>\n`, truncating `id` at its first NUL byte.
pub fn format_begin(id: &[u8]) -> Vec<u8> {
    const PREFIX: &[u8] = b"@hyperrev:begin:";
    let id_prefix = cstr_prefix(id);
    let mut out = Vec::with_capacity(
        PREFIX
            .len()
            .saturating_add(id_prefix.len())
            .saturating_add(1),
    );
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(id_prefix);
    out.push(b'\n');
    out
}

/// Formats `@hyperrev:end:<id>:<status>\n`, truncating `id` at its first NUL byte.
pub fn format_end(id: &[u8], status: i32) -> Vec<u8> {
    const PREFIX: &[u8] = b"@hyperrev:end:";
    let id_prefix = cstr_prefix(id);
    // Up to 11 bytes for signed i32 decimal (`-2147483648`), plus `:` and `\n`.
    let mut out = Vec::with_capacity(
        PREFIX
            .len()
            .saturating_add(id_prefix.len())
            .saturating_add(13),
    );
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(id_prefix);
    out.push(b':');
    push_i32_decimal(&mut out, status);
    out.push(b'\n');
    out
}

/// Formats `@hyperrev:error:<error> size=<size>[ command_size=<command_size>] max_command=<max>\n`.
///
/// Returns `None` when `request.error` is `None`. Stored metadata fields are authoritative.
pub fn format_error(request: &super::bridge_protocol::Request) -> Option<Vec<u8>> {
    let error = request.error?;
    const PREFIX: &[u8] = b"@hyperrev:error:";
    const SIZE_LABEL: &[u8] = b" size=";
    const COMMAND_SIZE_LABEL: &[u8] = b" command_size=";
    const MAX_COMMAND_LABEL: &[u8] = b" max_command=";

    let error_prefix = cstr_prefix(error.as_bytes());
    let extra = if request.has_separator {
        SIZE_LABEL.len() + 20 + COMMAND_SIZE_LABEL.len() + 20 + MAX_COMMAND_LABEL.len() + 20 + 1
    } else {
        SIZE_LABEL.len() + 20 + MAX_COMMAND_LABEL.len() + 20 + 1
    };
    let mut out = Vec::with_capacity(
        PREFIX
            .len()
            .saturating_add(error_prefix.len())
            .saturating_add(extra),
    );
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(error_prefix);
    out.extend_from_slice(SIZE_LABEL);
    push_usize_decimal(&mut out, request.size);
    if request.has_separator {
        out.extend_from_slice(COMMAND_SIZE_LABEL);
        push_usize_decimal(&mut out, request.command_size);
    }
    out.extend_from_slice(MAX_COMMAND_LABEL);
    push_usize_decimal(&mut out, MAX_COMMAND_LENGTH);
    out.push(b'\n');
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::super::bridge_protocol::{Line, Request, parse_request};
    use super::{format_begin, format_end, format_error};

    #[test]
    fn begin_marker_exact_ascii_and_empty() {
        let normal = format_begin(b"Req_01-Ab");
        assert_eq!(normal, b"@hyperrev:begin:Req_01-Ab\n");

        let empty = format_begin(b"");
        assert_eq!(empty, b"@hyperrev:begin:\n");

        let id_64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
        assert_eq!(id_64.len(), 64);
        let full = format_begin(id_64);
        assert_eq!(
            full,
            b"@hyperrev:begin:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-\n"
        );
        assert_eq!(full.len(), 81);
    }

    #[test]
    fn id_cstring_prefix_preserves_raw_bytes() {
        // NUL at start.
        assert_eq!(format_begin(b"\0"), b"@hyperrev:begin:\n");
        assert_eq!(format_end(b"\0", 7), b"@hyperrev:end::7\n");
        assert_eq!(format_begin(b"\0after"), b"@hyperrev:begin:\n");
        assert_eq!(format_end(b"\0after", -3), b"@hyperrev:end::-3\n");

        // NUL in middle.
        assert_eq!(format_begin(b"ab\0cd"), b"@hyperrev:begin:ab\n");
        assert_eq!(format_end(b"ab\0cd", 0), b"@hyperrev:end:ab:0\n");

        // NUL at end.
        assert_eq!(format_begin(b"tail\0"), b"@hyperrev:begin:tail\n");
        assert_eq!(format_end(b"tail\0", 42), b"@hyperrev:end:tail:42\n");

        // Invalid UTF-8, CR/LF, colon, and spaces before NUL preserved verbatim; tail omitted.
        let raw_with_nul = b"\xff\xfe a:b\r\nc \x80\0\xaa:after\r\n";
        assert_eq!(
            format_begin(raw_with_nul),
            b"@hyperrev:begin:\xff\xfe a:b\r\nc \x80\n"
        );
        assert_eq!(
            format_end(raw_with_nul, 12),
            b"@hyperrev:end:\xff\xfe a:b\r\nc \x80:12\n"
        );

        // Same raw non-UTF-8 and delimiter bytes without any NUL remain verbatim.
        let raw_no_nul = b"\xc0\xaf :x\r\n\xff";
        assert_eq!(
            format_begin(raw_no_nul),
            b"@hyperrev:begin:\xc0\xaf :x\r\n\xff\n"
        );
        assert_eq!(
            format_end(raw_no_nul, -9),
            b"@hyperrev:end:\xc0\xaf :x\r\n\xff:-9\n"
        );
    }

    #[test]
    fn end_marker_signed_decimal_boundaries() {
        assert_eq!(format_end(b"id0", 0), b"@hyperrev:end:id0:0\n");
        assert_eq!(format_end(b"id1", 1), b"@hyperrev:end:id1:1\n");
        assert_eq!(format_end(b"id64", 64), b"@hyperrev:end:id64:64\n");
        assert_eq!(format_end(b"idm1", -1), b"@hyperrev:end:idm1:-1\n");
        assert_eq!(
            format_end(b"idmin", i32::MIN),
            b"@hyperrev:end:idmin:-2147483648\n"
        );
        assert_eq!(
            format_end(b"idmax", i32::MAX),
            b"@hyperrev:end:idmax:2147483647\n"
        );
        assert_eq!(format_end(b"t10", 10), b"@hyperrev:end:t10:10\n");
        assert_eq!(format_end(b"tm10", -10), b"@hyperrev:end:tm10:-10\n");
        assert_eq!(
            format_end(b"", i32::MIN),
            b"@hyperrev:end::-2147483648\n"
        );
    }

    #[test]
    fn error_without_separator_omits_command_size() {
        let zero_size_nonzero_cmd = Request {
            id: Vec::new(),
            command: Vec::new(),
            size: 0,
            command_size: 99,
            has_separator: false,
            error: Some("expected <id> TAB <commandline>"),
        };
        assert_eq!(
            format_error(&zero_size_nonzero_cmd),
            Some(
                b"@hyperrev:error:expected <id> TAB <commandline> size=0 max_command=16384\n"
                    .to_vec()
            )
        );

        let nonzero_size_max_cmd = Request {
            id: Vec::new(),
            command: Vec::new(),
            size: 42,
            command_size: usize::MAX,
            has_separator: false,
            error: Some("no separator"),
        };
        assert_eq!(
            format_error(&nonzero_size_max_cmd),
            Some(b"@hyperrev:error:no separator size=42 max_command=16384\n".to_vec())
        );

        let max_size_no_sep = Request {
            id: Vec::new(),
            command: Vec::new(),
            size: usize::MAX,
            command_size: 12345,
            has_separator: false,
            error: Some("max size"),
        };
        assert_eq!(
            format_error(&max_size_no_sep),
            Some(
                b"@hyperrev:error:max size size=18446744073709551615 max_command=16384\n"
                    .to_vec()
            )
        );
    }

    #[test]
    fn error_with_separator_formats_zero_and_max_sizes() {
        let zero_cmd = Request {
            id: b"req0".to_vec(),
            command: Vec::new(),
            size: 5,
            command_size: 0,
            has_separator: true,
            error: Some("command is empty"),
        };
        assert_eq!(
            format_error(&zero_cmd),
            Some(
                b"@hyperrev:error:command is empty size=5 command_size=0 max_command=16384\n"
                    .to_vec()
            )
        );

        let zero_both = Request {
            id: Vec::new(),
            command: Vec::new(),
            size: 0,
            command_size: 0,
            has_separator: true,
            error: Some("zero both"),
        };
        assert_eq!(
            format_error(&zero_both),
            Some(
                b"@hyperrev:error:zero both size=0 command_size=0 max_command=16384\n".to_vec()
            )
        );

        let wrapped_max_cmd = Request {
            id: b"A".to_vec(),
            command: Vec::new(),
            size: 1,
            command_size: usize::MAX,
            has_separator: true,
            error: Some("command exceeds byte limit"),
        };
        assert_eq!(
            format_error(&wrapped_max_cmd),
            Some(
                b"@hyperrev:error:command exceeds byte limit size=1 command_size=18446744073709551615 max_command=16384\n"
                    .to_vec()
            )
        );

        let both_max = Request {
            id: Vec::new(),
            command: Vec::new(),
            size: usize::MAX,
            command_size: usize::MAX,
            has_separator: true,
            error: Some("both max"),
        };
        let both_max_frame = format_error(&both_max).expect("Some error must emit frame");
        assert_eq!(
            both_max_frame,
            b"@hyperrev:error:both max size=18446744073709551615 command_size=18446744073709551615 max_command=16384\n"
        );
        assert_eq!(both_max_frame.len(), 103);
        assert!(both_max_frame.capacity() <= 1024);

        let near_max = Request {
            id: Vec::new(),
            command: Vec::new(),
            size: usize::MAX - 1,
            command_size: 16385,
            has_separator: true,
            error: Some("near max"),
        };
        assert_eq!(
            format_error(&near_max),
            Some(
                b"@hyperrev:error:near max size=18446744073709551614 command_size=16385 max_command=16384\n"
                    .to_vec()
            )
        );
    }

    #[test]
    fn error_none_and_empty_text_are_distinct() {
        assert_eq!(format_error(&Request::default()), None);

        let non_default_none = Request {
            id: b"req_1".to_vec(),
            command: b"rgpm 0x1000".to_vec(),
            size: 17,
            command_size: 11,
            has_separator: true,
            error: None,
        };
        assert_eq!(format_error(&non_default_none), None);

        let empty_no_sep = Request {
            id: Vec::new(),
            command: Vec::new(),
            size: 0,
            command_size: 9,
            has_separator: false,
            error: Some(""),
        };
        assert_eq!(
            format_error(&empty_no_sep),
            Some(b"@hyperrev:error: size=0 max_command=16384\n".to_vec())
        );

        let empty_with_sep = Request {
            id: b"id".to_vec(),
            command: b"cmd".to_vec(),
            size: 12,
            command_size: 4,
            has_separator: true,
            error: Some(""),
        };
        assert_eq!(
            format_error(&empty_with_sep),
            Some(b"@hyperrev:error: size=12 command_size=4 max_command=16384\n".to_vec())
        );
    }

    #[test]
    fn error_text_cstring_prefix_and_unused_fields() {
        let unicode_req = Request {
            id: b"SECRET_ID_SHOULD_NOT_APPEAR\xff\0tail".to_vec(),
            command: b"SECRET_COMMAND_SHOULD_NOT_APPEAR_1234567890".to_vec(),
            size: 3,
            command_size: 1,
            has_separator: true,
            error: Some("bad \u{00E9}\u{1F600} msg"),
        };
        let unicode_snapshot = unicode_req.clone();
        assert_eq!(
            format_error(&unicode_req),
            Some(
                b"@hyperrev:error:bad \xc3\xa9\xf0\x9f\x98\x80 msg size=3 command_size=1 max_command=16384\n"
                    .to_vec()
            )
        );
        assert_eq!(unicode_req, unicode_snapshot);

        let mid_nul_req = Request {
            id: b"FABRICATED_ID".to_vec(),
            command: b"FABRICATED_CMD".to_vec(),
            size: 77,
            command_size: 2,
            has_separator: true,
            error: Some("prefix\u{00E9}\0hidden_suffix"),
        };
        let mid_nul_snapshot = mid_nul_req.clone();
        assert_eq!(
            format_error(&mid_nul_req),
            Some(
                b"@hyperrev:error:prefix\xc3\xa9 size=77 command_size=2 max_command=16384\n"
                    .to_vec()
            )
        );
        assert_eq!(mid_nul_req, mid_nul_snapshot);

        let lead_nul_req = Request {
            id: b"UNUSED_ID".to_vec(),
            command: b"UNUSED_CMD".to_vec(),
            size: 9,
            command_size: 55,
            has_separator: false,
            error: Some("\0ignored"),
        };
        let lead_nul_snapshot = lead_nul_req.clone();
        assert_eq!(
            format_error(&lead_nul_req),
            Some(b"@hyperrev:error: size=9 max_command=16384\n".to_vec())
        );
        assert_eq!(lead_nul_req, lead_nul_snapshot);
    }

    #[test]
    fn all_parser_error_literals_keep_exact_frames() {
        // 1. Missing TAB separator.
        let missing_tab = parse_request(&Line {
            text: b"no_tab".to_vec(),
            size: 6,
        });
        assert_eq!(
            format_error(&missing_tab),
            Some(
                b"@hyperrev:error:expected <id> TAB <commandline> size=6 max_command=16384\n"
                    .to_vec()
            )
        );

        // 2. Invalid ID.
        let invalid_id = parse_request(&Line {
            text: b"bad id\tok".to_vec(),
            size: 9,
        });
        assert_eq!(
            format_error(&invalid_id),
            Some(
                b"@hyperrev:error:id must match [A-Za-z0-9_-]{1,64} size=9 command_size=2 max_command=16384\n"
                    .to_vec()
            )
        );

        // 3. Command exceeds byte limit (tiny text with numeric metadata selecting limit branch).
        let oversize = parse_request(&Line {
            text: b"id1\tx".to_vec(),
            size: 16389,
        });
        assert_eq!(
            format_error(&oversize),
            Some(
                b"@hyperrev:error:command exceeds byte limit size=16389 command_size=16385 max_command=16384\n"
                    .to_vec()
            )
        );

        // 4. Empty command.
        let empty_cmd = parse_request(&Line {
            text: b"id2\t".to_vec(),
            size: 4,
        });
        assert_eq!(
            format_error(&empty_cmd),
            Some(
                b"@hyperrev:error:command is empty size=4 command_size=0 max_command=16384\n"
                    .to_vec()
            )
        );

        // 5. Invalid UTF-8 command.
        let invalid_utf8 = parse_request(&Line {
            text: b"id3\t\xff".to_vec(),
            size: 5,
        });
        assert_eq!(
            format_error(&invalid_utf8),
            Some(
                b"@hyperrev:error:command is invalid UTF-8 size=5 command_size=1 max_command=16384\n"
                    .to_vec()
            )
        );

        // 6. NUL or embedded CR in command (both witnesses).
        let nul_cmd = parse_request(&Line {
            text: b"id4\ta\0b".to_vec(),
            size: 7,
        });
        assert_eq!(
            format_error(&nul_cmd),
            Some(
                b"@hyperrev:error:command contains NUL or embedded CR size=7 command_size=3 max_command=16384\n"
                    .to_vec()
            )
        );

        let cr_cmd = parse_request(&Line {
            text: b"id5\ta\rb".to_vec(),
            size: 7,
        });
        assert_eq!(
            format_error(&cr_cmd),
            Some(
                b"@hyperrev:error:command contains NUL or embedded CR size=7 command_size=3 max_command=16384\n"
                    .to_vec()
            )
        );

        // Positive control: valid parsed request emits no error and formats begin/end cleanly.
        let ok_req = parse_request(&Line {
            text: b"ok_1\tping".to_vec(),
            size: 9,
        });
        assert_eq!(format_error(&ok_req), None);
        assert_eq!(format_begin(&ok_req.id), b"@hyperrev:begin:ok_1\n");
        assert_eq!(format_end(&ok_req.id, 0), b"@hyperrev:end:ok_1:0\n");
    }

    #[test]
    fn frames_own_bytes_and_leave_inputs_unchanged() {
        let (mut begin_a, begin_b, mut end_a, end_b, mut err_a, err_b) = {
            let mut source_id = b"own_id".to_vec();
            let expected_id = source_id.clone();
            let mut source_req = Request {
                id: b"own_id".to_vec(),
                command: b"cmd".to_vec(),
                size: 10,
                command_size: 3,
                has_separator: true,
                error: Some("err_text"),
            };
            let expected_req = source_req.clone();

            let b1 = format_begin(&source_id);
            let b2 = format_begin(&source_id);
            let e1 = format_end(&source_id, -7);
            let e2 = format_end(&source_id, -7);
            let r1 = format_error(&source_req).expect("Some error must emit frame");
            let r2 = format_error(&source_req).expect("Some error must emit frame");

            assert_eq!(source_id, expected_id);
            assert_eq!(source_req, expected_req);

            source_id.fill(b'X');
            source_id.push(b'!');
            source_req.id.fill(b'Y');
            source_req.command.fill(b'Z');
            source_req.size = 0;
            source_req.command_size = 0;
            source_req.has_separator = false;
            source_req.error = None;
            drop(source_id);
            drop(source_req);

            (b1, b2, e1, e2, r1, r2)
        };

        assert_eq!(begin_a, b"@hyperrev:begin:own_id\n");
        assert_eq!(begin_b, b"@hyperrev:begin:own_id\n");
        assert_eq!(end_a, b"@hyperrev:end:own_id:-7\n");
        assert_eq!(end_b, b"@hyperrev:end:own_id:-7\n");
        assert_eq!(
            err_a,
            b"@hyperrev:error:err_text size=10 command_size=3 max_command=16384\n"
        );
        assert_eq!(
            err_b,
            b"@hyperrev:error:err_text size=10 command_size=3 max_command=16384\n"
        );

        begin_a.fill(b'!');
        end_a.fill(b'!');
        err_a.fill(b'!');

        assert_eq!(begin_b, b"@hyperrev:begin:own_id\n");
        assert_eq!(end_b, b"@hyperrev:end:own_id:-7\n");
        assert_eq!(
            err_b,
            b"@hyperrev:error:err_text size=10 command_size=3 max_command=16384\n"
        );
    }
}
