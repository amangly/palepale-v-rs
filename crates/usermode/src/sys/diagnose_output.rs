//! Offline diagnostic output-byte formatting for usermode attachment diagnostics.
//!
//! Reference source: `reference-hyper-reV/usermode/src/sys/diagnose.hpp` (`sys::diagnose`
//! `LOG_INFO` messages on lines 15, 20, 30, 31, 34, 37, 48-49, and 60-61) and
//! `reference-hyper-reV/usermode/src/util/log.hpp`.
//!
//! Implements the bounded offline diagnostic output slice (`docs/PORTING.md` §5 #56): owned byte
//! formatting over supplied scalar and byte values only, with no OS calls, stdio, hypercalls,
//! native queries, callbacks, address dereferences, status reduction, or module iteration limits.

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

fn push_u64_hex_lower(out: &mut Vec<u8>, mut value: u64) {
    if value == 0 {
        out.push(b'0');
        return;
    }
    let mut digits = [0u8; 16];
    let mut count = 0usize;
    while value != 0 {
        digits[count] = HEX_LOWER[(value & 0xF) as usize];
        value >>= 4;
        count += 1;
    }
    while count > 0 {
        count -= 1;
        out.push(digits[count]);
    }
}

fn push_u8_hex_lower_2(out: &mut Vec<u8>, byte: u8) {
    out.push(HEX_LOWER[(byte >> 4) as usize]);
    out.push(HEX_LOWER[(byte & 0xF) as usize]);
}

fn push_bool(out: &mut Vec<u8>, value: bool) {
    out.extend_from_slice(if value { b"true" } else { b"false" });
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

fn finish_cstr_line(mut line: Vec<u8>) -> Vec<u8> {
    if let Some(nul) = line.iter().position(|&b| b == 0) {
        line.truncate(nul);
    }
    line.push(b'\n');
    line
}

/// Formats `presence probe: 0x{:x} (expected 0x1337)\n` with lowercase unpadded hex.
pub fn format_presence_probe(probe: u64) -> Vec<u8> {
    let mut line = Vec::new();
    line.extend_from_slice(b"presence probe: 0x");
    push_u64_hex_lower(&mut line, probe);
    line.extend_from_slice(b" (expected 0x1337)");
    finish_cstr_line(line)
}

/// Formats `current CR3: 0x{:x}\n` with lowercase unpadded hex.
pub fn format_current_cr3(cr3: u64) -> Vec<u8> {
    let mut line = Vec::new();
    line.extend_from_slice(b"current CR3: 0x");
    push_u64_hex_lower(&mut line, cr3);
    finish_cstr_line(line)
}

/// Formats `user CR3: 0x{:x}\n` with lowercase unpadded hex.
pub fn format_user_cr3(cr3: u64) -> Vec<u8> {
    let mut line = Vec::new();
    line.extend_from_slice(b"user CR3: 0x");
    push_u64_hex_lower(&mut line, cr3);
    finish_cstr_line(line)
}

/// Formats `kernel CR3: 0x{:x}\n` with lowercase unpadded hex.
pub fn format_kernel_cr3(cr3: u64) -> Vec<u8> {
    let mut line = Vec::new();
    line.extend_from_slice(b"kernel CR3: 0x");
    push_u64_hex_lower(&mut line, cr3);
    finish_cstr_line(line)
}

/// Formats `KvaShadowEnabled: {true|false|unknown}\n`.
pub fn format_kva_shadow(enabled: Option<bool>) -> Vec<u8> {
    let mut line = Vec::new();
    line.extend_from_slice(b"KvaShadowEnabled: ");
    match enabled {
        Some(v) => push_bool(&mut line, v),
        None => line.extend_from_slice(b"unknown"),
    }
    finish_cstr_line(line)
}

/// Formats `self source: VA=0x{:x} GPA=0x{:x}\n` with lowercase unpadded hex.
pub fn format_self_source(va: u64, gpa: u64) -> Vec<u8> {
    let mut line = Vec::new();
    line.extend_from_slice(b"self source: VA=0x");
    push_u64_hex_lower(&mut line, va);
    line.extend_from_slice(b" GPA=0x");
    push_u64_hex_lower(&mut line, gpa);
    finish_cstr_line(line)
}

/// Formats `self destination: VA=0x{:x} GPA=0x{:x}\n` with lowercase unpadded hex.
pub fn format_self_destination(va: u64, gpa: u64) -> Vec<u8> {
    let mut line = Vec::new();
    line.extend_from_slice(b"self destination: VA=0x");
    push_u64_hex_lower(&mut line, va);
    line.extend_from_slice(b" GPA=0x");
    push_u64_hex_lower(&mut line, gpa);
    finish_cstr_line(line)
}

/// Formats `self virtual-copy: returned={} bytes_match={}\n`.
///
/// Prints `bytes_match` as `returned && bytes_equal` to match the reference diagnostic calculation.
pub fn format_self_copy(returned: bool, bytes_equal: bool) -> Vec<u8> {
    let bytes_match = returned && bytes_equal;
    let mut line = Vec::new();
    line.extend_from_slice(b"self virtual-copy: returned=");
    push_bool(&mut line, returned);
    line.extend_from_slice(b" bytes_match=");
    push_bool(&mut line, bytes_match);
    finish_cstr_line(line)
}

/// Formats `native kernel-module query: usable={} count={}\n` with lowercase boolean and decimal
/// count.
pub fn format_module_query(usable: bool, count: usize) -> Vec<u8> {
    let mut line = Vec::new();
    line.extend_from_slice(b"native kernel-module query: usable=");
    push_bool(&mut line, usable);
    line.extend_from_slice(b" count=");
    push_usize_decimal(&mut line, count);
    finish_cstr_line(line)
}

/// Formats a single kernel-module diagnostic line:
/// `module '{}': VA=0x{:x} size=0x{:x} GPA=0x{:x} header_read={} bytes={:02x} {:02x} MZ={}`.
///
/// `MZ` depends only on `header == [b'M', b'Z']`, independently of `read`. Arbitrary name bytes
/// are preserved before truncating the complete logical formatted line at its first NUL byte to
/// match `LOG_INFO`'s `printf("%s\n", ...)` boundary, then appending LF.
pub fn format_module(
    name: &[u8],
    base: u64,
    size: u32,
    gpa: u64,
    read: bool,
    header: [u8; 2],
) -> Vec<u8> {
    let mz = header[0] == b'M' && header[1] == b'Z';
    let mut line = Vec::new();
    line.extend_from_slice(b"module '");
    line.extend_from_slice(name);
    line.extend_from_slice(b"': VA=0x");
    push_u64_hex_lower(&mut line, base);
    line.extend_from_slice(b" size=0x");
    push_u64_hex_lower(&mut line, u64::from(size));
    line.extend_from_slice(b" GPA=0x");
    push_u64_hex_lower(&mut line, gpa);
    line.extend_from_slice(b" header_read=");
    push_bool(&mut line, read);
    line.extend_from_slice(b" bytes=");
    push_u8_hex_lower_2(&mut line, header[0]);
    line.push(b' ');
    push_u8_hex_lower_2(&mut line, header[1]);
    line.extend_from_slice(b" MZ=");
    push_bool(&mut line, mz);
    finish_cstr_line(line)
}

/// Formats `debugger module cache: {} modules; ntoskrnl.exe exports={}\n` with decimal counts.
pub fn format_module_cache(module_count: usize, ntoskrnl_export_count: usize) -> Vec<u8> {
    let mut line = Vec::new();
    line.extend_from_slice(b"debugger module cache: ");
    push_usize_decimal(&mut line, module_count);
    line.extend_from_slice(b" modules; ntoskrnl.exe exports=");
    push_usize_decimal(&mut line, ntoskrnl_export_count);
    finish_cstr_line(line)
}

#[cfg(test)]
mod tests {
    use super::{
        format_current_cr3, format_module, format_module_cache, format_module_query,
        format_presence_probe, format_self_copy, format_self_destination, format_self_source,
    };

    #[test]
    fn presence_and_cr3_lowercase_hex() {
        let probe_cases: [(u64, &[u8]); 11] = [
            (0, b"presence probe: 0x0 (expected 0x1337)\n".as_slice()),
            (1, b"presence probe: 0x1 (expected 0x1337)\n".as_slice()),
            (0x9, b"presence probe: 0x9 (expected 0x1337)\n".as_slice()),
            (0xa, b"presence probe: 0xa (expected 0x1337)\n".as_slice()),
            (0xf, b"presence probe: 0xf (expected 0x1337)\n".as_slice()),
            (0x10, b"presence probe: 0x10 (expected 0x1337)\n".as_slice()),
            (
                0x1337,
                b"presence probe: 0x1337 (expected 0x1337)\n".as_slice(),
            ),
            (
                0x0123_4567_89ab_cdef,
                b"presence probe: 0x123456789abcdef (expected 0x1337)\n".as_slice(),
            ),
            (
                0x0000_0001_0000_0000,
                b"presence probe: 0x100000000 (expected 0x1337)\n".as_slice(),
            ),
            (
                0x8000_0000_0000_0000,
                b"presence probe: 0x8000000000000000 (expected 0x1337)\n".as_slice(),
            ),
            (
                u64::MAX,
                b"presence probe: 0xffffffffffffffff (expected 0x1337)\n".as_slice(),
            ),
        ];

        for &(probe, expected) in &probe_cases {
            assert_eq!(format_presence_probe(probe), expected);
        }

        let cr3_cases: [(u64, &[u8]); 10] = [
            (0, b"current CR3: 0x0\n".as_slice()),
            (1, b"current CR3: 0x1\n".as_slice()),
            (0x9, b"current CR3: 0x9\n".as_slice()),
            (0xa, b"current CR3: 0xa\n".as_slice()),
            (0xf, b"current CR3: 0xf\n".as_slice()),
            (0x10, b"current CR3: 0x10\n".as_slice()),
            (
                0x0000_0001_2345_ab00,
                b"current CR3: 0x12345ab00\n".as_slice(),
            ),
            (
                0x0123_4567_89ab_cdef,
                b"current CR3: 0x123456789abcdef\n".as_slice(),
            ),
            (
                0x8000_0000_0000_0000,
                b"current CR3: 0x8000000000000000\n".as_slice(),
            ),
            (u64::MAX, b"current CR3: 0xffffffffffffffff\n".as_slice()),
        ];

        for &(cr3, expected) in &cr3_cases {
            assert_eq!(format_current_cr3(cr3), expected);
        }
    }

    #[test]
    fn self_addresses_labels_and_extremes() {
        let source_cases: [(u64, u64, &[u8]); 10] = [
            (0, 0, b"self source: VA=0x0 GPA=0x0\n".as_slice()),
            (1, 0, b"self source: VA=0x1 GPA=0x0\n".as_slice()),
            (0, 1, b"self source: VA=0x0 GPA=0x1\n".as_slice()),
            (0x9, 0xa, b"self source: VA=0x9 GPA=0xa\n".as_slice()),
            (0xf, 0x10, b"self source: VA=0xf GPA=0x10\n".as_slice()),
            (
                0x0000_7ff7_1234_a000,
                0x0000_0001_abcd_f000,
                b"self source: VA=0x7ff71234a000 GPA=0x1abcdf000\n".as_slice(),
            ),
            (
                0x0123_4567_89ab_cdef,
                0xfedc_ba98_7654_3210,
                b"self source: VA=0x123456789abcdef GPA=0xfedcba9876543210\n".as_slice(),
            ),
            (
                0x8000_0000_0000_0000,
                0x0000_0001_0000_0000,
                b"self source: VA=0x8000000000000000 GPA=0x100000000\n".as_slice(),
            ),
            (
                u64::MAX,
                0,
                b"self source: VA=0xffffffffffffffff GPA=0x0\n".as_slice(),
            ),
            (
                u64::MAX,
                u64::MAX,
                b"self source: VA=0xffffffffffffffff GPA=0xffffffffffffffff\n".as_slice(),
            ),
        ];

        for &(va, gpa, expected) in &source_cases {
            assert_eq!(format_self_source(va, gpa), expected);
        }

        let destination_cases: [(u64, u64, &[u8]); 10] = [
            (0, 0, b"self destination: VA=0x0 GPA=0x0\n".as_slice()),
            (1, 0, b"self destination: VA=0x1 GPA=0x0\n".as_slice()),
            (0, 1, b"self destination: VA=0x0 GPA=0x1\n".as_slice()),
            (0x9, 0xa, b"self destination: VA=0x9 GPA=0xa\n".as_slice()),
            (0xf, 0x10, b"self destination: VA=0xf GPA=0x10\n".as_slice()),
            (
                0x0000_7ff7_1234_b000,
                0x0000_0001_abcd_e000,
                b"self destination: VA=0x7ff71234b000 GPA=0x1abcde000\n".as_slice(),
            ),
            (
                0x0123_4567_89ab_cdef,
                0xfedc_ba98_7654_3210,
                b"self destination: VA=0x123456789abcdef GPA=0xfedcba9876543210\n".as_slice(),
            ),
            (
                0x0000_0001_0000_0000,
                0x8000_0000_0000_0000,
                b"self destination: VA=0x100000000 GPA=0x8000000000000000\n".as_slice(),
            ),
            (
                0,
                u64::MAX,
                b"self destination: VA=0x0 GPA=0xffffffffffffffff\n".as_slice(),
            ),
            (
                u64::MAX,
                u64::MAX,
                b"self destination: VA=0xffffffffffffffff GPA=0xffffffffffffffff\n".as_slice(),
            ),
        ];

        for &(va, gpa, expected) in &destination_cases {
            assert_eq!(format_self_destination(va, gpa), expected);
        }

        assert_ne!(
            format_self_source(0x1000, 0x2000),
            format_self_destination(0x1000, 0x2000)
        );
    }

    #[test]
    fn self_copy_truth_table() {
        assert_eq!(
            format_self_copy(false, false),
            b"self virtual-copy: returned=false bytes_match=false\n"
        );
        assert_eq!(
            format_self_copy(false, true),
            b"self virtual-copy: returned=false bytes_match=false\n"
        );
        assert_eq!(
            format_self_copy(true, false),
            b"self virtual-copy: returned=true bytes_match=false\n"
        );
        assert_eq!(
            format_self_copy(true, true),
            b"self virtual-copy: returned=true bytes_match=true\n"
        );
    }

    #[test]
    fn module_query_boolean_and_decimal_counts() {
        let cases: [(bool, usize, &[u8]); 12] = [
            (
                false,
                0,
                b"native kernel-module query: usable=false count=0\n".as_slice(),
            ),
            (
                true,
                0,
                b"native kernel-module query: usable=true count=0\n".as_slice(),
            ),
            (
                false,
                1,
                b"native kernel-module query: usable=false count=1\n".as_slice(),
            ),
            (
                true,
                1,
                b"native kernel-module query: usable=true count=1\n".as_slice(),
            ),
            (
                true,
                9,
                b"native kernel-module query: usable=true count=9\n".as_slice(),
            ),
            (
                true,
                10,
                b"native kernel-module query: usable=true count=10\n".as_slice(),
            ),
            (
                false,
                99,
                b"native kernel-module query: usable=false count=99\n".as_slice(),
            ),
            (
                true,
                100,
                b"native kernel-module query: usable=true count=100\n".as_slice(),
            ),
            (
                true,
                123_456_789,
                b"native kernel-module query: usable=true count=123456789\n".as_slice(),
            ),
            (
                false,
                usize::MAX - 1,
                b"native kernel-module query: usable=false count=18446744073709551614\n".as_slice(),
            ),
            (
                false,
                usize::MAX,
                b"native kernel-module query: usable=false count=18446744073709551615\n".as_slice(),
            ),
            (
                true,
                usize::MAX,
                b"native kernel-module query: usable=true count=18446744073709551615\n".as_slice(),
            ),
        ];

        for &(usable, count, expected) in &cases {
            assert_eq!(format_module_query(usable, count), expected);
        }
    }

    #[test]
    fn module_header_bytes_and_mz_truth_table() {
        let cases: [(&[u8], u64, u32, u64, bool, [u8; 2], &[u8]); 18] = [
            (
                b"ntoskrnl.exe".as_slice(),
                0xffff_f800_0100_0000,
                0x00a0_0000,
                0x0000_0001_0020_0000,
                true,
                [b'M', b'Z'],
                b"module 'ntoskrnl.exe': VA=0xfffff80001000000 size=0xa00000 GPA=0x100200000 header_read=true bytes=4d 5a MZ=true\n".as_slice(),
            ),
            (
                b"ntoskrnl.exe".as_slice(),
                0xffff_f800_0100_0000,
                0x00a0_0000,
                0x0000_0001_0020_0000,
                false,
                [b'M', b'Z'],
                b"module 'ntoskrnl.exe': VA=0xfffff80001000000 size=0xa00000 GPA=0x100200000 header_read=false bytes=4d 5a MZ=true\n".as_slice(),
            ),
            (
                b"m_only.sys".as_slice(),
                0x1000,
                0x2000,
                0x3000,
                true,
                [b'M', 0x00],
                b"module 'm_only.sys': VA=0x1000 size=0x2000 GPA=0x3000 header_read=true bytes=4d 00 MZ=false\n".as_slice(),
            ),
            (
                b"m_only.sys".as_slice(),
                0x1000,
                0x2000,
                0x3000,
                false,
                [b'M', 0x00],
                b"module 'm_only.sys': VA=0x1000 size=0x2000 GPA=0x3000 header_read=false bytes=4d 00 MZ=false\n".as_slice(),
            ),
            (
                b"z_only.sys".as_slice(),
                0x1000,
                0x2000,
                0x3000,
                true,
                [0x00, b'Z'],
                b"module 'z_only.sys': VA=0x1000 size=0x2000 GPA=0x3000 header_read=true bytes=00 5a MZ=false\n".as_slice(),
            ),
            (
                b"z_only.sys".as_slice(),
                0x1000,
                0x2000,
                0x3000,
                false,
                [0x00, b'Z'],
                b"module 'z_only.sys': VA=0x1000 size=0x2000 GPA=0x3000 header_read=false bytes=00 5a MZ=false\n".as_slice(),
            ),
            (
                b"swapped.sys".as_slice(),
                0x10,
                0x20,
                0x30,
                true,
                [b'Z', b'M'],
                b"module 'swapped.sys': VA=0x10 size=0x20 GPA=0x30 header_read=true bytes=5a 4d MZ=false\n".as_slice(),
            ),
            (
                b"lower.sys".as_slice(),
                0x10,
                0x20,
                0x30,
                true,
                [b'm', b'z'],
                b"module 'lower.sys': VA=0x10 size=0x20 GPA=0x30 header_read=true bytes=6d 7a MZ=false\n".as_slice(),
            ),
            (
                b"mixed1.sys".as_slice(),
                0x10,
                0x20,
                0x30,
                true,
                [b'M', b'z'],
                b"module 'mixed1.sys': VA=0x10 size=0x20 GPA=0x30 header_read=true bytes=4d 7a MZ=false\n".as_slice(),
            ),
            (
                b"mixed2.sys".as_slice(),
                0x10,
                0x20,
                0x30,
                true,
                [b'm', b'Z'],
                b"module 'mixed2.sys': VA=0x10 size=0x20 GPA=0x30 header_read=true bytes=6d 5a MZ=false\n".as_slice(),
            ),
            (
                b"zero.sys".as_slice(),
                0,
                0,
                0,
                false,
                [0x00, 0x00],
                b"module 'zero.sys': VA=0x0 size=0x0 GPA=0x0 header_read=false bytes=00 00 MZ=false\n".as_slice(),
            ),
            (
                b"pad_lo.sys".as_slice(),
                1,
                0xa,
                0x10,
                true,
                [0x00, 0x09],
                b"module 'pad_lo.sys': VA=0x1 size=0xa GPA=0x10 header_read=true bytes=00 09 MZ=false\n".as_slice(),
            ),
            (
                b"pad_hex.sys".as_slice(),
                0x9,
                0xf,
                0x11,
                true,
                [0x0a, 0x0f],
                b"module 'pad_hex.sys': VA=0x9 size=0xf GPA=0x11 header_read=true bytes=0a 0f MZ=false\n".as_slice(),
            ),
            (
                b"mid_hex.sys".as_slice(),
                0x12,
                0x34,
                0x56,
                false,
                [0x10, 0x9f],
                b"module 'mid_hex.sys': VA=0x12 size=0x34 GPA=0x56 header_read=false bytes=10 9f MZ=false\n".as_slice(),
            ),
            (
                b"hi_hex.sys".as_slice(),
                0x78,
                0x9a,
                0xbc,
                true,
                [0xa0, 0xff],
                b"module 'hi_hex.sys': VA=0x78 size=0x9a GPA=0xbc header_read=true bytes=a0 ff MZ=false\n".as_slice(),
            ),
            (
                b"all_digits.sys".as_slice(),
                0x0123_4567_89ab_cdef,
                0x8000_0000,
                0xfedc_ba98_7654_3210,
                true,
                [0xff, 0x01],
                b"module 'all_digits.sys': VA=0x123456789abcdef size=0x80000000 GPA=0xfedcba9876543210 header_read=true bytes=ff 01 MZ=false\n".as_slice(),
            ),
            (
                b"max.sys".as_slice(),
                u64::MAX,
                u32::MAX,
                u64::MAX,
                false,
                [0x4d, 0x5a],
                b"module 'max.sys': VA=0xffffffffffffffff size=0xffffffff GPA=0xffffffffffffffff header_read=false bytes=4d 5a MZ=true\n".as_slice(),
            ),
            (
                b"pos_order.sys".as_slice(),
                u64::MAX,
                0,
                1,
                true,
                [0x01, 0xfe],
                b"module 'pos_order.sys': VA=0xffffffffffffffff size=0x0 GPA=0x1 header_read=true bytes=01 fe MZ=false\n".as_slice(),
            ),
        ];

        for &(name, base, size, gpa, read, header, expected) in &cases {
            assert_eq!(format_module(name, base, size, gpa, read, header), expected);
        }

        assert_eq!(
            format_module(
                b"size_max_only.sys",
                0,
                u32::MAX,
                0x8000_0000_0000_0000,
                false,
                [0x00, 0x01],
            ),
            b"module 'size_max_only.sys': VA=0x0 size=0xffffffff GPA=0x8000000000000000 header_read=false bytes=00 01 MZ=false\n"
        );
    }

    #[test]
    fn module_names_preserve_bytes_and_c_string_truncation() {
        let cases: [(&[u8], u64, u32, u64, bool, [u8; 2], &[u8]); 10] = [
            (
                b"".as_slice(),
                0x10,
                0x20,
                0x30,
                true,
                [b'M', b'Z'],
                b"module '': VA=0x10 size=0x20 GPA=0x30 header_read=true bytes=4d 5a MZ=true\n".as_slice(),
            ),
            (
                "caf\u{00e9}_\u{03bb}.sys".as_bytes(),
                0x10,
                0x20,
                0x30,
                true,
                [b'M', b'Z'],
                b"module 'caf\xc3\xa9_\xce\xbb.sys': VA=0x10 size=0x20 GPA=0x30 header_read=true bytes=4d 5a MZ=true\n".as_slice(),
            ),
            (
                b"\xff\xfe\x80\xc0\xaf".as_slice(),
                0xab,
                0xcd,
                0xef,
                false,
                [0x0a, 0x0f],
                b"module '\xff\xfe\x80\xc0\xaf': VA=0xab size=0xcd GPA=0xef header_read=false bytes=0a 0f MZ=false\n".as_slice(),
            ),
            (
                b"a'b c\t%s\r\n{}".as_slice(),
                0x1,
                0x2,
                0x3,
                true,
                [0x00, 0xff],
                b"module 'a'b c\t%s\r\n{}': VA=0x1 size=0x2 GPA=0x3 header_read=true bytes=00 ff MZ=false\n".as_slice(),
            ),
            (
                b"\0".as_slice(),
                0x10,
                0x20,
                0x30,
                true,
                [b'M', b'Z'],
                b"module '\n".as_slice(),
            ),
            (
                b"\0tail".as_slice(),
                0x10,
                0x20,
                0x30,
                false,
                [0x00, 0x00],
                b"module '\n".as_slice(),
            ),
            (
                b"mod\0hidden".as_slice(),
                0x10,
                0x20,
                0x30,
                true,
                [b'M', b'Z'],
                b"module 'mod\n".as_slice(),
            ),
            (
                b"ntoskrnl.exe\0".as_slice(),
                0x10,
                0x20,
                0x30,
                true,
                [b'M', b'Z'],
                b"module 'ntoskrnl.exe\n".as_slice(),
            ),
            (
                b"\xff\xfe\0\x80\x81".as_slice(),
                0x10,
                0x20,
                0x30,
                false,
                [b'M', b'Z'],
                b"module '\xff\xfe\n".as_slice(),
            ),
            (
                b"ab\0cd\0ef".as_slice(),
                0x10,
                0x20,
                0x30,
                true,
                [0xaa, 0xbb],
                b"module 'ab\n".as_slice(),
            ),
        ];

        for &(name, base, size, gpa, read, header, expected) in &cases {
            assert_eq!(format_module(name, base, size, gpa, read, header), expected);
        }
    }

    #[test]
    fn cache_counts_zero_and_max() {
        let cases: [(usize, usize, &[u8]); 10] = [
            (
                0,
                0,
                b"debugger module cache: 0 modules; ntoskrnl.exe exports=0\n".as_slice(),
            ),
            (
                1,
                0,
                b"debugger module cache: 1 modules; ntoskrnl.exe exports=0\n".as_slice(),
            ),
            (
                0,
                1,
                b"debugger module cache: 0 modules; ntoskrnl.exe exports=1\n".as_slice(),
            ),
            (
                9,
                10,
                b"debugger module cache: 9 modules; ntoskrnl.exe exports=10\n".as_slice(),
            ),
            (
                10,
                99,
                b"debugger module cache: 10 modules; ntoskrnl.exe exports=99\n".as_slice(),
            ),
            (
                150,
                3042,
                b"debugger module cache: 150 modules; ntoskrnl.exe exports=3042\n".as_slice(),
            ),
            (
                usize::MAX,
                0,
                b"debugger module cache: 18446744073709551615 modules; ntoskrnl.exe exports=0\n"
                    .as_slice(),
            ),
            (
                0,
                usize::MAX,
                b"debugger module cache: 0 modules; ntoskrnl.exe exports=18446744073709551615\n"
                    .as_slice(),
            ),
            (
                usize::MAX - 1,
                usize::MAX,
                b"debugger module cache: 18446744073709551614 modules; ntoskrnl.exe exports=18446744073709551615\n"
                    .as_slice(),
            ),
            (
                usize::MAX,
                usize::MAX,
                b"debugger module cache: 18446744073709551615 modules; ntoskrnl.exe exports=18446744073709551615\n"
                    .as_slice(),
            ),
        ];

        for &(module_count, export_count, expected) in &cases {
            assert_eq!(format_module_cache(module_count, export_count), expected);
        }
    }

    #[test]
    fn outputs_are_owned_and_inputs_unchanged() {
        let (
            (mut probe_a, probe_b),
            (mut cr3_a, cr3_b),
            (mut src_a, src_b),
            (mut dst_a, dst_b),
            (mut copy_a, copy_b),
            (mut query_a, query_b),
            (mut mod_a, mod_b),
            (mut cache_a, cache_b),
        ) = {
            let mut raw_name = b"drv_\xff\xfe.sys".to_vec();
            let expected_name = raw_name.clone();
            let mut header = [b'M', b'Z'];
            let expected_header = header;

            let p1 = format_presence_probe(0x1337);
            let p2 = format_presence_probe(0x1337);
            let c1 = format_current_cr3(0x1_abcd_0000);
            let c2 = format_current_cr3(0x1_abcd_0000);
            let s1 = format_self_source(0x7ff7_0001_0000, 0x1_0002_0000);
            let s2 = format_self_source(0x7ff7_0001_0000, 0x1_0002_0000);
            let d1 = format_self_destination(0x7ff7_0003_0000, 0x1_0004_0000);
            let d2 = format_self_destination(0x7ff7_0003_0000, 0x1_0004_0000);
            let k1 = format_self_copy(true, true);
            let k2 = format_self_copy(true, true);
            let q1 = format_module_query(true, 42);
            let q2 = format_module_query(true, 42);
            let m1 = format_module(&raw_name, 0xffff_f800_0100_0000, 0x34000, 0x2000, false, header);
            let m2 = format_module(&raw_name, 0xffff_f800_0100_0000, 0x34000, 0x2000, false, header);
            let h1 = format_module_cache(12, 3456);
            let h2 = format_module_cache(12, 3456);

            assert_eq!(raw_name, expected_name);
            assert_eq!(header, expected_header);

            raw_name.fill(b'X');
            raw_name.push(b'!');
            header = [0x00, 0x00];
            assert_eq!(header, [0x00, 0x00]);
            drop(raw_name);

            (
                (p1, p2),
                (c1, c2),
                (s1, s2),
                (d1, d2),
                (k1, k2),
                (q1, q2),
                (m1, m2),
                (h1, h2),
            )
        };

        const EXP_PROBE: &[u8] = b"presence probe: 0x1337 (expected 0x1337)\n";
        const EXP_CR3: &[u8] = b"current CR3: 0x1abcd0000\n";
        const EXP_SRC: &[u8] = b"self source: VA=0x7ff700010000 GPA=0x100020000\n";
        const EXP_DST: &[u8] = b"self destination: VA=0x7ff700030000 GPA=0x100040000\n";
        const EXP_COPY: &[u8] = b"self virtual-copy: returned=true bytes_match=true\n";
        const EXP_QUERY: &[u8] = b"native kernel-module query: usable=true count=42\n";
        const EXP_MOD: &[u8] = b"module 'drv_\xff\xfe.sys': VA=0xfffff80001000000 size=0x34000 GPA=0x2000 header_read=false bytes=4d 5a MZ=true\n";
        const EXP_CACHE: &[u8] = b"debugger module cache: 12 modules; ntoskrnl.exe exports=3456\n";

        assert_eq!(probe_a, EXP_PROBE);
        assert_eq!(probe_b, EXP_PROBE);
        assert_eq!(cr3_a, EXP_CR3);
        assert_eq!(cr3_b, EXP_CR3);
        assert_eq!(src_a, EXP_SRC);
        assert_eq!(src_b, EXP_SRC);
        assert_eq!(dst_a, EXP_DST);
        assert_eq!(dst_b, EXP_DST);
        assert_eq!(copy_a, EXP_COPY);
        assert_eq!(copy_b, EXP_COPY);
        assert_eq!(query_a, EXP_QUERY);
        assert_eq!(query_b, EXP_QUERY);
        assert_eq!(mod_a, EXP_MOD);
        assert_eq!(mod_b, EXP_MOD);
        assert_eq!(cache_a, EXP_CACHE);
        assert_eq!(cache_b, EXP_CACHE);

        probe_a.fill(b'!');
        cr3_a.fill(b'!');
        src_a.fill(b'!');
        dst_a.fill(b'!');
        copy_a.fill(b'!');
        query_a.fill(b'!');
        mod_a.fill(b'!');
        cache_a.fill(b'!');

        assert_eq!(probe_b, EXP_PROBE);
        assert_eq!(cr3_b, EXP_CR3);
        assert_eq!(src_b, EXP_SRC);
        assert_eq!(dst_b, EXP_DST);
        assert_eq!(copy_b, EXP_COPY);
        assert_eq!(query_b, EXP_QUERY);
        assert_eq!(mod_b, EXP_MOD);
        assert_eq!(cache_b, EXP_CACHE);
    }

    #[test]
    fn user_kernel_cr3_and_kva_shadow_lines() {
        assert_eq!(super::format_user_cr3(0), b"user CR3: 0x0\n");
        assert_eq!(
            super::format_user_cr3(0x0000_0001_1111_0001),
            b"user CR3: 0x111110001\n"
        );
        assert_eq!(super::format_kernel_cr3(0), b"kernel CR3: 0x0\n");
        assert_eq!(
            super::format_kernel_cr3(0x0000_0001_4455_6000),
            b"kernel CR3: 0x144556000\n"
        );
        assert_eq!(
            super::format_kva_shadow(Some(true)),
            b"KvaShadowEnabled: true\n"
        );
        assert_eq!(
            super::format_kva_shadow(Some(false)),
            b"KvaShadowEnabled: false\n"
        );
        assert_eq!(
            super::format_kva_shadow(None),
            b"KvaShadowEnabled: unknown\n"
        );
    }
}
