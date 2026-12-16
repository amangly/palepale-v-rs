//! Offline kernel module and export display-byte formatting for usermode commands.
//!
//! Reference source: `reference-hyper-reV/usermode/src/cmd/cmd.cpp`
//! (`process_lkm` lines 378-382, `process_kme` lines 391-405) and
//! `reference-hyper-reV/usermode/src/util/log.hpp`.
//!
//! Implements the bounded offline display slice (`docs/PORTING.md` §5 #55): owned byte output
//! over a borrowed [`KernelState`] only, with no stdio, CLI dispatch, native transport, global
//! state, address dereference, or sorting.

use crate::sys::kernel::KernelState;

fn push_u64_hex_upper(out: &mut Vec<u8>, mut value: u64) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    if value == 0 {
        out.push(b'0');
        return;
    }
    let mut digits = [0u8; 16];
    let mut count = 0usize;
    while value != 0 {
        digits[count] = HEX[(value & 0xF) as usize];
        value >>= 4;
        count += 1;
    }
    while count > 0 {
        count -= 1;
        out.push(digits[count]);
    }
}

fn push_cstr_line(out: &mut Vec<u8>, line: &[u8]) {
    let prefix = match line.iter().position(|&b| b == 0) {
        Some(nul) => &line[..nul],
        None => line,
    };
    out.extend_from_slice(prefix);
    out.push(b'\n');
}

/// Formats loaded kernel modules from `state.modules_list` in its observed iteration order.
///
/// Each entry formats `'{}' base=0x{:X} size=0x{:X}` with uppercase unpadded hex, truncates the
/// complete formatted line at its first NUL byte to match `LOG_INFO`'s `printf("%s\n", ...)`
/// boundary, and appends LF. An empty module map emits no bytes.
pub fn format_modules(state: &KernelState) -> Vec<u8> {
    let mut out = Vec::new();
    let mut line = Vec::new();

    for (name, info) in &state.modules_list {
        line.clear();
        line.push(b'\'');
        line.extend_from_slice(name);
        line.extend_from_slice(b"' base=0x");
        push_u64_hex_upper(&mut line, info.base);
        line.extend_from_slice(b" size=0x");
        push_u64_hex_upper(&mut line, u64::from(info.size));
        push_cstr_line(&mut out, &line);
    }

    out
}

/// Formats exports of the module matching exact `module_name` bytes in `state.modules_list`.
///
/// Missing modules emit `b"module not found\n"`. Present modules with no exports emit no bytes.
/// Otherwise each export formats `{} = 0x{:X}` in the map's observed iteration order, truncates
/// the complete formatted line at its first NUL byte, and appends LF.
pub fn format_exports(state: &KernelState, module_name: &[u8]) -> Vec<u8> {
    let Some(module) = state.modules_list.get(module_name) else {
        return b"module not found\n".to_vec();
    };

    let mut out = Vec::new();
    let mut line = Vec::new();

    for (export_name, &address) in &module.exports {
        line.clear();
        line.extend_from_slice(export_name);
        line.extend_from_slice(b" = 0x");
        push_u64_hex_upper(&mut line, address);
        push_cstr_line(&mut out, &line);
    }

    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use crate::sys::kernel::{KernelModule, KernelState};

    use super::{format_exports, format_modules};

    fn single_module_state(
        name: &[u8],
        base: u64,
        size: u32,
        exports: HashMap<Vec<u8>, u64>,
    ) -> KernelState {
        KernelState {
            user_cr3: 0x0000_0001_2345_6000,
            kernel_cr3: 0x0000_0001_2345_6000,
            modules_list: HashMap::from([(
                name.to_vec(),
                KernelModule {
                    base,
                    size,
                    exports,
                },
            )]),
        }
    }

    fn single_export_state(module_name: &[u8], export_name: &[u8], address: u64) -> KernelState {
        single_module_state(
            module_name,
            0xFFFF_F800_9999_0000,
            0x0005_5555,
            HashMap::from([(export_name.to_vec(), address)]),
        )
    }

    fn lookup_literal_row<'a>(rows: &[(&[u8], &'a [u8])], key: &[u8]) -> &'a [u8] {
        rows.iter()
            .find_map(|&(entry_key, literal_row)| (entry_key == key).then_some(literal_row))
            .expect("supplied map key must exist in literal row table")
    }

    #[test]
    fn empty_modules_produce_no_bytes() {
        let default_state = KernelState::new();
        assert_eq!(format_modules(&default_state), b"");

        let nonzero_cr3 = KernelState {
            user_cr3: 0x0000_0001_ABCD_E000,
            kernel_cr3: 0x0000_0001_ABCD_E000,
            modules_list: HashMap::new(),
        };
        assert_eq!(format_modules(&nonzero_cr3), b"");

        let max_cr3 = KernelState {
            user_cr3: u64::MAX,
            kernel_cr3: u64::MAX,
            modules_list: HashMap::new(),
        };
        assert_eq!(format_modules(&max_cr3), b"");
    }

    #[test]
    fn module_rows_preserve_values_and_uppercase_hex() {
        let cases: [(&[u8], u64, u32, &[u8]); 10] = [
            (b"zero.sys".as_slice(), 0, 0, b"'zero.sys' base=0x0 size=0x0\n".as_slice()),
            (b"one.sys".as_slice(), 1, 1, b"'one.sys' base=0x1 size=0x1\n".as_slice()),
            (
                b"nibble_lo.sys".as_slice(),
                0x9,
                0xA,
                b"'nibble_lo.sys' base=0x9 size=0xA\n".as_slice(),
            ),
            (
                b"nibble_hi.sys".as_slice(),
                0xF,
                0x10,
                b"'nibble_hi.sys' base=0xF size=0x10\n".as_slice(),
            ),
            (
                b"hex_digits.sys".as_slice(),
                0x0123_4567_89AB_CDEF,
                0x00FE_DCBA,
                b"'hex_digits.sys' base=0x123456789ABCDEF size=0xFEDCBA\n".as_slice(),
            ),
            (
                b"ntoskrnl.exe".as_slice(),
                0xFFFF_F800_0100_0000,
                0x00A0_0000,
                b"'ntoskrnl.exe' base=0xFFFFF80001000000 size=0xA00000\n".as_slice(),
            ),
            (
                b"msb.sys".as_slice(),
                0x8000_0000_0000_0000,
                0x8000_0000,
                b"'msb.sys' base=0x8000000000000000 size=0x80000000\n".as_slice(),
            ),
            (
                b"max.sys".as_slice(),
                u64::MAX,
                u32::MAX,
                b"'max.sys' base=0xFFFFFFFFFFFFFFFF size=0xFFFFFFFF\n".as_slice(),
            ),
            (
                b"hi32.sys".as_slice(),
                0x0000_0001_0000_0000,
                0xFFFF_FFFE,
                b"'hi32.sys' base=0x100000000 size=0xFFFFFFFE\n".as_slice(),
            ),
            (b"".as_slice(), 0x20, 0x30, b"'' base=0x20 size=0x30\n".as_slice()),
        ];

        for &(name, base, size, expected) in &cases {
            let state = single_module_state(
                name,
                base,
                size,
                HashMap::from([(b"IgnoredExport".to_vec(), 0xDEAD_BEEF_CAFE_BABE)]),
            );
            assert_eq!(format_modules(&state), expected);
        }
    }

    #[test]
    fn export_lookup_is_exact_and_missing_message() {
        let empty = KernelState::new();
        assert_eq!(format_exports(&empty, b"ntoskrnl.exe"), b"module not found\n");
        assert_eq!(format_exports(&empty, b""), b"module not found\n");

        let state = KernelState {
            user_cr3: 0x0000_0001_0000_4000,
            kernel_cr3: 0x0000_0001_0000_4000,
            modules_list: HashMap::from([
                (
                    b"ntoskrnl.exe".to_vec(),
                    KernelModule {
                        base: 0xFFFF_F800_0100_0000,
                        size: 0x0020_0000,
                        exports: HashMap::from([(b"NtClose".to_vec(), 0xFFFF_F800_0100_1234)]),
                    },
                ),
                (
                    b"nul\0mod".to_vec(),
                    KernelModule {
                        base: 0xFFFF_F800_0200_0000,
                        size: 0x0001_0000,
                        exports: HashMap::from([(b"NulModExp".to_vec(), 0x100)]),
                    },
                ),
                (
                    b"\xff\xfe.sys".to_vec(),
                    KernelModule {
                        base: 0xFFFF_F800_0300_0000,
                        size: 0x0002_0000,
                        exports: HashMap::from([(b"RawModExp".to_vec(), 0x200)]),
                    },
                ),
            ]),
        };

        assert_eq!(
            format_exports(&state, b"ntoskrnl.exe"),
            b"NtClose = 0xFFFFF80001001234\n"
        );
        assert_eq!(format_exports(&state, b"nul\0mod"), b"NulModExp = 0x100\n");
        assert_eq!(
            format_exports(&state, b"\xff\xfe.sys"),
            b"RawModExp = 0x200\n"
        );

        let misses: [&[u8]; 12] = [
            b"NTOSKRNL.EXE".as_slice(),
            b"Ntoskrnl.exe".as_slice(),
            b" ntoskrnl.exe".as_slice(),
            b"ntoskrnl.exe ".as_slice(),
            b"ntoskrnl".as_slice(),
            b"ntoskrnl.exe\0".as_slice(),
            b"nul".as_slice(),
            b"nul\0".as_slice(),
            b"nul\0other".as_slice(),
            "\u{FFFD}\u{FFFD}.sys".as_bytes(),
            b"\xff\xfd.sys".as_slice(),
            b"".as_slice(),
        ];
        for &query in &misses {
            assert_eq!(format_exports(&state, query), b"module not found\n");
        }

        let empty_key_state = single_export_state(b"", b"EmptyKeySym", 0x42);
        assert_eq!(format_exports(&empty_key_state, b""), b"EmptyKeySym = 0x42\n");
        assert_eq!(
            format_exports(&empty_key_state, b"\0"),
            b"module not found\n"
        );
    }

    #[test]
    fn present_empty_exports_produce_no_bytes() {
        let state = KernelState {
            user_cr3: 0x0000_0001_5555_0000,
            kernel_cr3: 0x0000_0001_5555_0000,
            modules_list: HashMap::from([
                (
                    b"hal.dll".to_vec(),
                    KernelModule {
                        base: 0xFFFF_F800_0200_0000,
                        size: 0x0008_0000,
                        exports: HashMap::new(),
                    },
                ),
                (
                    b"".to_vec(),
                    KernelModule {
                        base: 0,
                        size: 0,
                        exports: HashMap::new(),
                    },
                ),
                (
                    b"empty\0drv".to_vec(),
                    KernelModule {
                        base: 0x1000,
                        size: 0x2000,
                        exports: HashMap::new(),
                    },
                ),
                (
                    b"\x80\xff.sys".to_vec(),
                    KernelModule {
                        base: 0x3000,
                        size: 0x4000,
                        exports: HashMap::new(),
                    },
                ),
                (
                    b"with_exp.sys".to_vec(),
                    KernelModule {
                        base: 0x5000,
                        size: 0x6000,
                        exports: HashMap::from([(b"LiveSym".to_vec(), 0xAB)]),
                    },
                ),
            ]),
        };

        assert_eq!(format_exports(&state, b"hal.dll"), b"");
        assert_eq!(format_exports(&state, b""), b"");
        assert_eq!(format_exports(&state, b"empty\0drv"), b"");
        assert_eq!(format_exports(&state, b"\x80\xff.sys"), b"");

        assert_eq!(format_exports(&state, b"with_exp.sys"), b"LiveSym = 0xAB\n");
        assert_eq!(
            format_exports(&state, b"missing.sys"),
            b"module not found\n"
        );
    }

    #[test]
    fn export_rows_preserve_values_and_uppercase_hex() {
        let cases: [(&[u8], u64, &[u8]); 14] = [
            (b"ZeroSym".as_slice(), 0, b"ZeroSym = 0x0\n".as_slice()),
            (b"OneSym".as_slice(), 1, b"OneSym = 0x1\n".as_slice()),
            (b"NineSym".as_slice(), 9, b"NineSym = 0x9\n".as_slice()),
            (b"TenSym".as_slice(), 0xA, b"TenSym = 0xA\n".as_slice()),
            (
                b"FifteenSym".as_slice(),
                0xF,
                b"FifteenSym = 0xF\n".as_slice(),
            ),
            (
                b"SixteenSym".as_slice(),
                0x10,
                b"SixteenSym = 0x10\n".as_slice(),
            ),
            (
                b"AllDigits".as_slice(),
                0x0123_4567_89AB_CDEF,
                b"AllDigits = 0x123456789ABCDEF\n".as_slice(),
            ),
            (
                b"HighBit".as_slice(),
                0x8000_0000_0000_0000,
                b"HighBit = 0x8000000000000000\n".as_slice(),
            ),
            (
                b"U32MaxPlusOne".as_slice(),
                0x0000_0001_0000_0000,
                b"U32MaxPlusOne = 0x100000000\n".as_slice(),
            ),
            (
                b"MaxAddr".as_slice(),
                u64::MAX,
                b"MaxAddr = 0xFFFFFFFFFFFFFFFF\n".as_slice(),
            ),
            (
                b"NtClose".as_slice(),
                0xFFFF_F800_0100_1234,
                b"NtClose = 0xFFFFF80001001234\n".as_slice(),
            ),
            (
                b"".as_slice(),
                0xDEAD_BEEF,
                b" = 0xDEADBEEF\n".as_slice(),
            ),
            (b"".as_slice(), 0, b" = 0x0\n".as_slice()),
            (b"ExactAddr".as_slice(), 0x42, b"ExactAddr = 0x42\n".as_slice()),
        ];

        for &(export_name, address, expected) in &cases {
            let state = single_export_state(b"target.sys", export_name, address);
            assert_eq!(format_exports(&state, b"target.sys"), expected);
        }
    }

    #[test]
    fn names_preserve_bytes_and_c_string_line_truncation() {
        let module_cases: [(&[u8], u64, u32, &[u8]); 8] = [
            (
                "caf\u{00E9}_\u{03BB}.sys".as_bytes(),
                0x10,
                0x20,
                b"'caf\xc3\xa9_\xce\xbb.sys' base=0x10 size=0x20\n".as_slice(),
            ),
            (
                b"\xff\xfe\x80\xc0\xaf".as_slice(),
                0xAB,
                0xCD,
                b"'\xff\xfe\x80\xc0\xaf' base=0xAB size=0xCD\n".as_slice(),
            ),
            (
                b"a'b c\t%s\r\n{}".as_slice(),
                0x1,
                0x2,
                b"'a'b c\t%s\r\n{}' base=0x1 size=0x2\n".as_slice(),
            ),
            (b"\0tail".as_slice(), 0x10, 0x20, b"'\n".as_slice()),
            (b"mod\0hidden".as_slice(), 0x10, 0x20, b"'mod\n".as_slice()),
            (b"mod\0".as_slice(), 0x10, 0x20, b"'mod\n".as_slice()),
            (
                b"\xff\xfe\0\x80\x81".as_slice(),
                0x10,
                0x20,
                b"'\xff\xfe\n".as_slice(),
            ),
            (b"ab\0cd\0ef".as_slice(), 0x10, 0x20, b"'ab\n".as_slice()),
        ];

        for &(name, base, size, expected) in &module_cases {
            let state = single_module_state(name, base, size, HashMap::new());
            assert_eq!(format_modules(&state), expected);
        }

        let export_cases: [(&[u8], u64, &[u8]); 8] = [
            (
                "exp_\u{00E9}_\u{1F600}".as_bytes(),
                0x1234,
                b"exp_\xc3\xa9_\xf0\x9f\x98\x80 = 0x1234\n".as_slice(),
            ),
            (
                b"\xff\xfe\x80\xc3\x28".as_slice(),
                0x5678,
                b"\xff\xfe\x80\xc3\x28 = 0x5678\n".as_slice(),
            ),
            (
                b"a = b %s\r\n\t{}".as_slice(),
                0x9A,
                b"a = b %s\r\n\t{} = 0x9A\n".as_slice(),
            ),
            (b"\0hidden".as_slice(), 0x1234, b"\n".as_slice()),
            (b"Nt\0Close".as_slice(), 0x1234, b"Nt\n".as_slice()),
            (b"NtClose\0".as_slice(), 0x1234, b"NtClose\n".as_slice()),
            (b"\xfe\xff\0\x80".as_slice(), 0x1234, b"\xfe\xff\n".as_slice()),
            (b"x\0y\0z".as_slice(), 0x1234, b"x\n".as_slice()),
        ];

        for &(export_name, address, expected) in &export_cases {
            let state = single_export_state(b"mod.sys", export_name, address);
            assert_eq!(format_exports(&state, b"mod.sys"), expected);
        }

        let raw_mod_key_state = single_export_state(b"\xffmod\0key", b"OkSym", 0x7F);
        assert_eq!(
            format_exports(&raw_mod_key_state, b"\xffmod\0key"),
            b"OkSym = 0x7F\n"
        );
    }

    #[test]
    fn iteration_order_matches_supplied_maps() {
        let module_rows: [(&[u8], &[u8]); 8] = [
            (b"zeta.sys".as_slice(), b"'zeta.sys' base=0x1000 size=0x10\n".as_slice()),
            (b"alpha.sys".as_slice(), b"'alpha.sys' base=0x2000 size=0x20\n".as_slice()),
            (b"Mid.sys".as_slice(), b"'Mid.sys' base=0x3000 size=0x30\n".as_slice()),
            (b"nul\0drv".as_slice(), b"'nul\n".as_slice()),
            (b"\0lead".as_slice(), b"'\n".as_slice()),
            (
                b"\xffraw.sys".as_slice(),
                b"'\xffraw.sys' base=0x5000 size=0x50\n".as_slice(),
            ),
            (
                b"".as_slice(),
                b"'' base=0x6000 size=0x60\n".as_slice(),
            ),
            (
                b"ntoskrnl.exe".as_slice(),
                b"'ntoskrnl.exe' base=0xFFFFF80001000000 size=0xA00000\n".as_slice(),
            ),
        ];

        let export_rows: [(&[u8], &[u8]); 8] = [
            (b"ZetaSym".as_slice(), b"ZetaSym = 0x111\n".as_slice()),
            (b"AlphaSym".as_slice(), b"AlphaSym = 0x222\n".as_slice()),
            (b"mid_sym".as_slice(), b"mid_sym = 0x333\n".as_slice()),
            (b"cut\0tail".as_slice(), b"cut\n".as_slice()),
            (b"\0empty".as_slice(), b"\n".as_slice()),
            (b"\xfe\xffSym".as_slice(), b"\xfe\xffSym = 0x555\n".as_slice()),
            (b"".as_slice(), b" = 0x666\n".as_slice()),
            (
                b"MaxSym".as_slice(),
                b"MaxSym = 0xFFFFFFFFFFFFFFFF\n".as_slice(),
            ),
        ];

        let exports = HashMap::from([
            (b"ZetaSym".to_vec(), 0x111),
            (b"AlphaSym".to_vec(), 0x222),
            (b"mid_sym".to_vec(), 0x333),
            (b"cut\0tail".to_vec(), 0x444),
            (b"\0empty".to_vec(), 0x445),
            (b"\xfe\xffSym".to_vec(), 0x555),
            (b"".to_vec(), 0x666),
            (b"MaxSym".to_vec(), u64::MAX),
        ]);

        let state = KernelState {
            user_cr3: 0x0000_0001_0000_0000,
            kernel_cr3: 0x0000_0001_0000_0000,
            modules_list: HashMap::from([
                (
                    b"zeta.sys".to_vec(),
                    KernelModule {
                        base: 0x1000,
                        size: 0x10,
                        exports: HashMap::new(),
                    },
                ),
                (
                    b"alpha.sys".to_vec(),
                    KernelModule {
                        base: 0x2000,
                        size: 0x20,
                        exports: HashMap::new(),
                    },
                ),
                (
                    b"Mid.sys".to_vec(),
                    KernelModule {
                        base: 0x3000,
                        size: 0x30,
                        exports: HashMap::new(),
                    },
                ),
                (
                    b"nul\0drv".to_vec(),
                    KernelModule {
                        base: 0x4000,
                        size: 0x40,
                        exports: HashMap::new(),
                    },
                ),
                (
                    b"\0lead".to_vec(),
                    KernelModule {
                        base: 0x4001,
                        size: 0x41,
                        exports: HashMap::new(),
                    },
                ),
                (
                    b"\xffraw.sys".to_vec(),
                    KernelModule {
                        base: 0x5000,
                        size: 0x50,
                        exports: HashMap::new(),
                    },
                ),
                (
                    b"".to_vec(),
                    KernelModule {
                        base: 0x6000,
                        size: 0x60,
                        exports: HashMap::new(),
                    },
                ),
                (
                    b"ntoskrnl.exe".to_vec(),
                    KernelModule {
                        base: 0xFFFF_F800_0100_0000,
                        size: 0x00A0_0000,
                        exports,
                    },
                ),
            ]),
        };

        let mut expected_modules = Vec::new();
        let mut seen_modules = 0usize;
        for name in state.modules_list.keys() {
            expected_modules.extend_from_slice(lookup_literal_row(&module_rows, name.as_slice()));
            seen_modules += 1;
        }
        assert_eq!(seen_modules, module_rows.len());
        assert_eq!(format_modules(&state), expected_modules);

        let nt_mod = state
            .modules_list
            .get(b"ntoskrnl.exe".as_slice())
            .expect("ntoskrnl.exe must exist in test state");
        let mut expected_exports = Vec::new();
        let mut seen_exports = 0usize;
        for export_name in nt_mod.exports.keys() {
            expected_exports
                .extend_from_slice(lookup_literal_row(&export_rows, export_name.as_slice()));
            seen_exports += 1;
        }
        assert_eq!(seen_exports, export_rows.len());
        assert_eq!(format_exports(&state, b"ntoskrnl.exe"), expected_exports);
    }

    #[test]
    fn outputs_own_bytes_without_mutating_state() {
        let (mut mod_a, mod_b, mut exp_a, exp_b, mut miss_a, miss_b) = {
            let mut state = KernelState {
                user_cr3: 0x0000_0002_3456_7000,
                kernel_cr3: 0x0000_0002_3456_7000,
                modules_list: HashMap::from([(
                    b"drv_\xff.sys".to_vec(),
                    KernelModule {
                        base: 0xFFFF_F801_0000_0000,
                        size: 0x0003_4000,
                        exports: HashMap::from([(
                            b"DrvRun_\xfe".to_vec(),
                            0xFFFF_F801_0000_12AB,
                        )]),
                    },
                )]),
            };
            let expected_state = state.clone();
            let mut present_query = b"drv_\xff.sys".to_vec();
            let expected_present_query = present_query.clone();
            let mut missing_query = b"absent.sys".to_vec();
            let expected_missing_query = missing_query.clone();

            let m1 = format_modules(&state);
            let m2 = format_modules(&state);
            let e1 = format_exports(&state, &present_query);
            let e2 = format_exports(&state, &present_query);
            let u1 = format_exports(&state, &missing_query);
            let u2 = format_exports(&state, &missing_query);

            assert_eq!(state, expected_state);
            assert_eq!(present_query, expected_present_query);
            assert_eq!(missing_query, expected_missing_query);

            state.user_cr3 = 0;
            state.kernel_cr3 = 0;
            if let Some(entry) = state.modules_list.get_mut(b"drv_\xff.sys".as_slice()) {
                entry.base = 0;
                entry.size = 0;
                entry.exports.clear();
            }
            state.modules_list.clear();
            present_query.fill(b'X');
            present_query.push(b'!');
            missing_query.fill(b'Y');
            missing_query.push(b'?');
            drop(state);
            drop(present_query);
            drop(missing_query);

            (m1, m2, e1, e2, u1, u2)
        };

        assert_eq!(mod_a, b"'drv_\xff.sys' base=0xFFFFF80100000000 size=0x34000\n");
        assert_eq!(mod_b, b"'drv_\xff.sys' base=0xFFFFF80100000000 size=0x34000\n");
        assert_eq!(exp_a, b"DrvRun_\xfe = 0xFFFFF801000012AB\n");
        assert_eq!(exp_b, b"DrvRun_\xfe = 0xFFFFF801000012AB\n");
        assert_eq!(miss_a, b"module not found\n");
        assert_eq!(miss_b, b"module not found\n");

        mod_a.fill(b'!');
        exp_a.fill(b'!');
        miss_a.fill(b'!');

        assert_eq!(mod_b, b"'drv_\xff.sys' base=0xFFFFF80100000000 size=0x34000\n");
        assert_eq!(exp_b, b"DrvRun_\xfe = 0xFFFFF801000012AB\n");
        assert_eq!(miss_b, b"module not found\n");
    }
}
