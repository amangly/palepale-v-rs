//! Alias map construction for usermode commands and script symbol resolution.
//!
//! Reference source: `reference-hyper-reV/usermode/src/cmd/alias.{hpp,cpp}`
//! (signed interface in `docs/PORT_INTERFACE_A4_ALIAS.md` and `docs/PORTING.md` §5 #46).

/// Owned raw-byte alias table mapping exact alias names to 64-bit values.
pub type AliasMap = std::collections::HashMap<Vec<u8>, u64>;

/// Compiles an [`AliasMap`] from `curr_cr3` and borrowed `(module_name, module_base, exports)`
/// entries.
///
/// Inserts `b"current_cr3" -> curr_cr3` first, then consumes `modules` once in supplied order.
/// For each module it inserts `module_name -> module_base` and then consumes all of that module's
/// `(export_name, address)` pairs in supplied order, inserting `<module_name>!<export_name> ->
/// address`.
///
/// Every insertion uses first-seen (`emplace`) precedence without skipping a module's exports
/// when the module name is already occupied. Keys and values are preserved verbatim without case
/// folding, UTF-8 decoding, NUL stripping, escaping, filtering, or address arithmetic.
pub fn compile<'m, 'e, M, E>(curr_cr3: u64, modules: M) -> AliasMap
where
    M: IntoIterator<Item = (&'m [u8], u64, E)>,
    E: IntoIterator<Item = (&'e [u8], u64)>,
{
    let mut out = AliasMap::new();
    out.entry(b"current_cr3".to_vec()).or_insert(curr_cr3);

    for (module_name, module_base, exports) in modules {
        out.entry(module_name.to_vec()).or_insert(module_base);

        for (export_name, address) in exports {
            let mut key = Vec::with_capacity(
                module_name
                    .len()
                    .saturating_add(1)
                    .saturating_add(export_name.len()),
            );
            key.extend_from_slice(module_name);
            key.push(b'!');
            key.extend_from_slice(export_name);
            out.entry(key).or_insert(address);
        }
    }

    out
}

/// Compiles an [`AliasMap`] exposing `b"current_cr3" -> kernel_cr3`, `b"user_cr3" -> user_cr3`,
/// and all borrowed `(module_name, module_base, exports)` entries in supplied order with
/// first-seen (`emplace`) precedence.
pub fn compile_with_user_cr3<'m, 'e, M, E>(
    kernel_cr3: u64,
    user_cr3: u64,
    modules: M,
) -> AliasMap
where
    M: IntoIterator<Item = (&'m [u8], u64, E)>,
    E: IntoIterator<Item = (&'e [u8], u64)>,
{
    let mut out = AliasMap::new();
    out.entry(b"current_cr3".to_vec()).or_insert(kernel_cr3);
    out.entry(b"user_cr3".to_vec()).or_insert(user_cr3);

    for (module_name, module_base, exports) in modules {
        out.entry(module_name.to_vec()).or_insert(module_base);

        for (export_name, address) in exports {
            let mut key = Vec::with_capacity(
                module_name
                    .len()
                    .saturating_add(1)
                    .saturating_add(export_name.len()),
            );
            key.extend_from_slice(module_name);
            key.push(b'!');
            key.extend_from_slice(export_name);
            out.entry(key).or_insert(address);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::{AliasMap, compile};

    #[test]
    fn empty_modules_emits_only_current_cr3() {
        let empty_zero: [(&[u8], u64, [(&[u8], u64); 0]); 0] = [];
        let got_zero = compile(0, empty_zero);
        let expected_zero = AliasMap::from([(b"current_cr3".to_vec(), 0_u64)]);
        assert_eq!(got_zero.len(), 1);
        assert_eq!(got_zero, expected_zero);

        let empty_nonzero: [(&[u8], u64, [(&[u8], u64); 0]); 0] = [];
        let got_nonzero = compile(0x0000_0001_2345_6000, empty_nonzero);
        let expected_nonzero =
            AliasMap::from([(b"current_cr3".to_vec(), 0x0000_0001_2345_6000_u64)]);
        assert_eq!(got_nonzero.len(), 1);
        assert_eq!(got_nonzero, expected_nonzero);
    }

    #[test]
    fn multiple_modules_and_exports_exact_entries() {
        let modules: [(&[u8], u64, Vec<(&[u8], u64)>); 2] = [
            (b"hal.dll".as_slice(), 0xFFFF_F800_0200_0000, Vec::new()),
            (
                b"ntoskrnl.exe".as_slice(),
                0xFFFF_F800_0100_0000,
                vec![
                    (b"NtClose".as_slice(), 0xFFFF_F800_0100_1110),
                    (b"PsGetCurrentProcess".as_slice(), 0xFFFF_F800_0100_2220),
                    (b"ExAllocatePool2".as_slice(), 0xFFFF_F800_0100_3330),
                ],
            ),
        ];

        let got = compile(0x0000_0001_AA00_0000, modules);
        let expected = AliasMap::from([
            (b"current_cr3".to_vec(), 0x0000_0001_AA00_0000),
            (b"hal.dll".to_vec(), 0xFFFF_F800_0200_0000),
            (b"ntoskrnl.exe".to_vec(), 0xFFFF_F800_0100_0000),
            (b"ntoskrnl.exe!NtClose".to_vec(), 0xFFFF_F800_0100_1110),
            (
                b"ntoskrnl.exe!PsGetCurrentProcess".to_vec(),
                0xFFFF_F800_0100_2220,
            ),
            (
                b"ntoskrnl.exe!ExAllocatePool2".to_vec(),
                0xFFFF_F800_0100_3330,
            ),
        ]);

        assert_eq!(got, expected);
        assert!(!got.contains_key(b"NtClose".as_slice()));
        assert!(!got.contains_key(b"PsGetCurrentProcess".as_slice()));
        assert!(!got.contains_key(b"hal.dll!NtClose".as_slice()));
        assert!(!got.contains_key(b"ntoskrnl.exe!MissingExport".as_slice()));
    }

    #[test]
    fn zero_and_u64_max_addresses_preserved_verbatim() {
        let got_zero_cr3 = compile(
            0,
            [
                (
                    b"zero_base.sys".as_slice(),
                    0,
                    vec![
                        (b"zero_exp".as_slice(), 0),
                        (b"max_exp".as_slice(), u64::MAX),
                    ],
                ),
                (
                    b"max_base.sys".as_slice(),
                    u64::MAX,
                    vec![
                        (b"zero_exp".as_slice(), 0),
                        (b"max_exp".as_slice(), u64::MAX),
                        (b"mid_exp".as_slice(), 0x0000_0000_0000_1234),
                    ],
                ),
            ],
        );
        let expected_zero_cr3 = AliasMap::from([
            (b"current_cr3".to_vec(), 0),
            (b"zero_base.sys".to_vec(), 0),
            (b"zero_base.sys!zero_exp".to_vec(), 0),
            (b"zero_base.sys!max_exp".to_vec(), u64::MAX),
            (b"max_base.sys".to_vec(), u64::MAX),
            (b"max_base.sys!zero_exp".to_vec(), 0),
            (b"max_base.sys!max_exp".to_vec(), u64::MAX),
            (b"max_base.sys!mid_exp".to_vec(), 0x0000_0000_0000_1234),
        ]);
        assert_eq!(got_zero_cr3, expected_zero_cr3);

        let got_max_cr3 = compile(
            u64::MAX,
            [
                (
                    b"nonzero.sys".as_slice(),
                    0xFFFF_F800_0000_1000,
                    vec![
                        (b"zero_addr".as_slice(), 0),
                        (b"max_addr".as_slice(), u64::MAX),
                    ],
                ),
                (b"zero_only.sys".as_slice(), 0, Vec::new()),
            ],
        );
        let expected_max_cr3 = AliasMap::from([
            (b"current_cr3".to_vec(), u64::MAX),
            (b"nonzero.sys".to_vec(), 0xFFFF_F800_0000_1000),
            (b"nonzero.sys!zero_addr".to_vec(), 0),
            (b"nonzero.sys!max_addr".to_vec(), u64::MAX),
            (b"zero_only.sys".to_vec(), 0),
        ]);
        assert_eq!(got_max_cr3, expected_max_cr3);
    }

    #[test]
    fn first_wins_duplicates_across_reserved_module_and_export_keys() {
        let got = compile(
            0x0000_0000_0000_1111,
            [
                (
                    b"current_cr3".as_slice(),
                    0x0000_0000_0000_2222,
                    vec![
                        (b"ExpOnReserved".as_slice(), 0x0000_0000_0000_3333),
                        (b"ExpOnReserved".as_slice(), 0x0000_0000_0000_4444),
                    ],
                ),
                (
                    b"dup.sys".as_slice(),
                    0x0000_0000_0000_5555,
                    vec![
                        (b"Same".as_slice(), 0x0000_0000_0000_6666),
                        (b"Same".as_slice(), 0x0000_0000_0000_7777),
                        (b"FirstOnly".as_slice(), 0x0000_0000_0000_8888),
                    ],
                ),
                (
                    b"dup.sys".as_slice(),
                    0x0000_0000_0000_9999,
                    vec![
                        (b"Same".as_slice(), 0x0000_0000_0000_AAAA),
                        (b"SecondOnly".as_slice(), 0x0000_0000_0000_BBBB),
                    ],
                ),
                (
                    b"current_cr3".as_slice(),
                    0x0000_0000_0000_CCCC,
                    vec![(b"SecondReservedExp".as_slice(), 0x0000_0000_0000_DDDD)],
                ),
            ],
        );

        let expected = AliasMap::from([
            (b"current_cr3".to_vec(), 0x0000_0000_0000_1111),
            (b"current_cr3!ExpOnReserved".to_vec(), 0x0000_0000_0000_3333),
            (
                b"current_cr3!SecondReservedExp".to_vec(),
                0x0000_0000_0000_DDDD,
            ),
            (b"dup.sys".to_vec(), 0x0000_0000_0000_5555),
            (b"dup.sys!Same".to_vec(), 0x0000_0000_0000_6666),
            (b"dup.sys!FirstOnly".to_vec(), 0x0000_0000_0000_8888),
            (b"dup.sys!SecondOnly".to_vec(), 0x0000_0000_0000_BBBB),
        ]);

        assert_eq!(got, expected);
    }

    #[test]
    fn cross_entry_delimiter_collision_is_order_sensitive() {
        let got_export_before_module = compile(
            0x0000_0000_0000_0AAA,
            [
                (
                    b"a".as_slice(),
                    0x0000_0000_0000_1000,
                    vec![(b"b".as_slice(), 0x0000_0000_0000_1001)],
                ),
                (
                    b"a!b".as_slice(),
                    0x0000_0000_0000_2000,
                    vec![(b"c".as_slice(), 0x0000_0000_0000_2002)],
                ),
            ],
        );
        let expected_export_before_module = AliasMap::from([
            (b"current_cr3".to_vec(), 0x0000_0000_0000_0AAA),
            (b"a".to_vec(), 0x0000_0000_0000_1000),
            (b"a!b".to_vec(), 0x0000_0000_0000_1001),
            (b"a!b!c".to_vec(), 0x0000_0000_0000_2002),
        ]);
        assert_eq!(got_export_before_module, expected_export_before_module);

        let got_module_before_export = compile(
            0x0000_0000_0000_0AAA,
            [
                (
                    b"a!b".as_slice(),
                    0x0000_0000_0000_2000,
                    vec![(b"c".as_slice(), 0x0000_0000_0000_2002)],
                ),
                (
                    b"a".as_slice(),
                    0x0000_0000_0000_1000,
                    vec![(b"b".as_slice(), 0x0000_0000_0000_1001)],
                ),
            ],
        );
        let expected_module_before_export = AliasMap::from([
            (b"current_cr3".to_vec(), 0x0000_0000_0000_0AAA),
            (b"a!b".to_vec(), 0x0000_0000_0000_2000),
            (b"a!b!c".to_vec(), 0x0000_0000_0000_2002),
            (b"a".to_vec(), 0x0000_0000_0000_1000),
        ]);
        assert_eq!(got_module_before_export, expected_module_before_export);

        let got_split_left_first = compile(
            0x0000_0000_0000_0BBB,
            [
                (
                    b"x".as_slice(),
                    0x0000_0000_0000_3000,
                    vec![(b"y!z".as_slice(), 0x0000_0000_0000_3001)],
                ),
                (
                    b"x!y".as_slice(),
                    0x0000_0000_0000_4000,
                    vec![(b"z".as_slice(), 0x0000_0000_0000_4001)],
                ),
            ],
        );
        let expected_split_left_first = AliasMap::from([
            (b"current_cr3".to_vec(), 0x0000_0000_0000_0BBB),
            (b"x".to_vec(), 0x0000_0000_0000_3000),
            (b"x!y".to_vec(), 0x0000_0000_0000_4000),
            (b"x!y!z".to_vec(), 0x0000_0000_0000_3001),
        ]);
        assert_eq!(got_split_left_first, expected_split_left_first);

        let got_split_right_first = compile(
            0x0000_0000_0000_0BBB,
            [
                (
                    b"x!y".as_slice(),
                    0x0000_0000_0000_4000,
                    vec![(b"z".as_slice(), 0x0000_0000_0000_4001)],
                ),
                (
                    b"x".as_slice(),
                    0x0000_0000_0000_3000,
                    vec![(b"y!z".as_slice(), 0x0000_0000_0000_3001)],
                ),
            ],
        );
        let expected_split_right_first = AliasMap::from([
            (b"current_cr3".to_vec(), 0x0000_0000_0000_0BBB),
            (b"x!y".to_vec(), 0x0000_0000_0000_4000),
            (b"x".to_vec(), 0x0000_0000_0000_3000),
            (b"x!y!z".to_vec(), 0x0000_0000_0000_4001),
        ]);
        assert_eq!(got_split_right_first, expected_split_right_first);
    }

    #[test]
    fn case_sensitivity_non_ascii_embedded_nul_and_empty_names() {
        let invalid_mod: &[u8] = &[0x80, 0xFF];
        let invalid_exp: &[u8] = &[0xC3, 0x28];
        let invalid_exp_valid_mod: &[u8] = &[0xFF, 0xFE];

        let got = compile(
            0x0001,
            [
                (b"Current_CR3".as_slice(), 0x0002, Vec::new()),
                (b"CURRENT_CR3".as_slice(), 0x0003, Vec::new()),
                (
                    b"NtOsKrNl.exe".as_slice(),
                    0x0010,
                    vec![
                        (b"NtClose".as_slice(), 0x0011),
                        (b"ntclose".as_slice(), 0x0012),
                    ],
                ),
                (
                    b"ntoskrnl.exe".as_slice(),
                    0x0013,
                    vec![(b"NtClose".as_slice(), 0x0014)],
                ),
                (
                    "模块.sys".as_bytes(),
                    0x0020,
                    vec![("导出_λ".as_bytes(), 0x0021)],
                ),
                (
                    b"nul\0mod".as_slice(),
                    0x0030,
                    vec![
                        (b"exp\0tail".as_slice(), 0x0031),
                        (b"exp".as_slice(), 0x0032),
                    ],
                ),
                (b"nul".as_slice(), 0x0033, Vec::new()),
                (
                    b"".as_slice(),
                    0x0040,
                    vec![
                        (b"".as_slice(), 0x0041),
                        (b"only_export".as_slice(), 0x0042),
                    ],
                ),
                (
                    b"only_mod".as_slice(),
                    0x0043,
                    vec![(b"".as_slice(), 0x0044)],
                ),
                (
                    invalid_mod,
                    0x0050,
                    vec![(invalid_exp, 0x0051), (b"ok".as_slice(), 0x0052)],
                ),
                (
                    b"valid_mod".as_slice(),
                    0x0053,
                    vec![
                        (invalid_exp_valid_mod, 0x0054),
                        ("\u{FFFD}\u{FFFD}".as_bytes(), 0x0063),
                    ],
                ),
                (
                    "\u{FFFD}\u{FFFD}".as_bytes(),
                    0x0060,
                    vec![("\u{FFFD}(".as_bytes(), 0x0061), (b"ok".as_slice(), 0x0062)],
                ),
            ],
        );

        let expected = AliasMap::from([
            (b"current_cr3".to_vec(), 0x0001),
            (b"Current_CR3".to_vec(), 0x0002),
            (b"CURRENT_CR3".to_vec(), 0x0003),
            (b"NtOsKrNl.exe".to_vec(), 0x0010),
            (b"NtOsKrNl.exe!NtClose".to_vec(), 0x0011),
            (b"NtOsKrNl.exe!ntclose".to_vec(), 0x0012),
            (b"ntoskrnl.exe".to_vec(), 0x0013),
            (b"ntoskrnl.exe!NtClose".to_vec(), 0x0014),
            ("模块.sys".as_bytes().to_vec(), 0x0020),
            ("模块.sys!导出_λ".as_bytes().to_vec(), 0x0021),
            (b"nul\0mod".to_vec(), 0x0030),
            (b"nul\0mod!exp\0tail".to_vec(), 0x0031),
            (b"nul\0mod!exp".to_vec(), 0x0032),
            (b"nul".to_vec(), 0x0033),
            (b"".to_vec(), 0x0040),
            (b"!".to_vec(), 0x0041),
            (b"!only_export".to_vec(), 0x0042),
            (b"only_mod".to_vec(), 0x0043),
            (b"only_mod!".to_vec(), 0x0044),
            (vec![0x80, 0xFF], 0x0050),
            (vec![0x80, 0xFF, b'!', 0xC3, 0x28], 0x0051),
            (vec![0x80, 0xFF, b'!', b'o', b'k'], 0x0052),
            (b"valid_mod".to_vec(), 0x0053),
            (
                vec![
                    b'v', b'a', b'l', b'i', b'd', b'_', b'm', b'o', b'd', b'!', 0xFF, 0xFE,
                ],
                0x0054,
            ),
            (
                vec![
                    b'v', b'a', b'l', b'i', b'd', b'_', b'm', b'o', b'd', b'!', 0xEF, 0xBF, 0xBD,
                    0xEF, 0xBF, 0xBD,
                ],
                0x0063,
            ),
            (vec![0xEF, 0xBF, 0xBD, 0xEF, 0xBF, 0xBD], 0x0060),
            (
                vec![
                    0xEF, 0xBF, 0xBD, 0xEF, 0xBF, 0xBD, b'!', 0xEF, 0xBF, 0xBD, b'(',
                ],
                0x0061,
            ),
            (
                vec![0xEF, 0xBF, 0xBD, 0xEF, 0xBF, 0xBD, b'!', b'o', b'k'],
                0x0062,
            ),
        ]);

        assert_eq!(got.len(), 28);
        assert_eq!(got, expected);
        assert!(!got.contains_key("\u{FFFD}".as_bytes()));
        assert!(!got.contains_key(b"valid_mod!".as_slice()));
        assert!(!got.contains_key(b"valid_mod!\xEF\xBF\xBD".as_slice()));
        assert!(!got.contains_key(b"nul!exp".as_slice()));
    }

    #[test]
    fn independent_owned_keys_and_hashmap_caller_shape() {
        let mut mod_buf_a = b"drv_alpha.sys".to_vec();
        let mut mod_buf_b = b"drv_beta.sys".to_vec();
        let got_from_mut_bufs = {
            let mut exp_buf_1 = b"AlphaInit".to_vec();
            let mut exp_buf_2 = b"AlphaRun".to_vec();
            let map = compile(
                0x0000_0001_0000_2000,
                [
                    (
                        mod_buf_a.as_slice(),
                        0xFFFF_F801_0000_0000,
                        vec![
                            (exp_buf_1.as_slice(), 0xFFFF_F801_0000_0100),
                            (exp_buf_2.as_slice(), 0xFFFF_F801_0000_0200),
                        ],
                    ),
                    (mod_buf_b.as_slice(), 0xFFFF_F802_0000_0000, Vec::new()),
                ],
            );
            exp_buf_1.fill(b'X');
            exp_buf_1.push(b'!');
            exp_buf_2.clear();
            drop(exp_buf_1);
            drop(exp_buf_2);
            map
        };
        mod_buf_a.fill(b'Z');
        mod_buf_a.push(b'?');
        mod_buf_b.clear();
        drop(mod_buf_a);
        drop(mod_buf_b);

        let expected_from_mut_bufs = AliasMap::from([
            (b"current_cr3".to_vec(), 0x0000_0001_0000_2000),
            (b"drv_alpha.sys".to_vec(), 0xFFFF_F801_0000_0000),
            (b"drv_alpha.sys!AlphaInit".to_vec(), 0xFFFF_F801_0000_0100),
            (b"drv_alpha.sys!AlphaRun".to_vec(), 0xFFFF_F801_0000_0200),
            (b"drv_beta.sys".to_vec(), 0xFFFF_F802_0000_0000),
        ]);
        assert_eq!(got_from_mut_bufs, expected_from_mut_bufs);

        let mut kernel_modules: HashMap<Vec<u8>, (u64, HashMap<Vec<u8>, u64>)> = HashMap::new();
        kernel_modules.insert(
            b"ntoskrnl.exe".to_vec(),
            (
                0xFFFF_F800_0100_0000,
                HashMap::from([
                    (b"NtClose".to_vec(), 0xFFFF_F800_0100_1234),
                    (b"PsInitialSystemProcess".to_vec(), 0xFFFF_F800_0100_5678),
                ]),
            ),
        );
        kernel_modules.insert(
            b"hal.dll".to_vec(),
            (
                0xFFFF_F800_0200_0000,
                HashMap::from([(b"HalQueryRealTimeClock".to_vec(), 0xFFFF_F800_0200_0040)]),
            ),
        );
        kernel_modules.insert(
            b"empty_exports.sys".to_vec(),
            (0xFFFF_F800_0300_0000, HashMap::new()),
        );

        let got_from_hashmaps = compile(
            0x0000_0002_0000_3000,
            kernel_modules.iter().map(|(mod_name, (base, exports))| {
                (
                    mod_name.as_slice(),
                    *base,
                    exports
                        .iter()
                        .map(|(exp_name, addr)| (exp_name.as_slice(), *addr)),
                )
            }),
        );
        kernel_modules.clear();
        drop(kernel_modules);

        let expected_from_hashmaps = AliasMap::from([
            (b"current_cr3".to_vec(), 0x0000_0002_0000_3000),
            (b"ntoskrnl.exe".to_vec(), 0xFFFF_F800_0100_0000),
            (b"ntoskrnl.exe!NtClose".to_vec(), 0xFFFF_F800_0100_1234),
            (
                b"ntoskrnl.exe!PsInitialSystemProcess".to_vec(),
                0xFFFF_F800_0100_5678,
            ),
            (b"hal.dll".to_vec(), 0xFFFF_F800_0200_0000),
            (
                b"hal.dll!HalQueryRealTimeClock".to_vec(),
                0xFFFF_F800_0200_0040,
            ),
            (b"empty_exports.sys".to_vec(), 0xFFFF_F800_0300_0000),
        ]);
        assert_eq!(got_from_hashmaps, expected_from_hashmaps);
    }

    #[test]
    fn compile_with_user_cr3_exposes_kernel_as_current_cr3_and_user_cr3_with_first_wins() {
        let kernel_cr3 = 0x0000_0001_4455_6000u64;
        let user_cr3 = 0x0000_0001_1111_0001u64;
        let got = super::compile_with_user_cr3(
            kernel_cr3,
            user_cr3,
            [
                (b"current_cr3".as_slice(), 0xDEAD, Vec::new()),
                (b"user_cr3".as_slice(), 0xBEEF, Vec::new()),
                (
                    b"ntoskrnl.exe".as_slice(),
                    0xFFFF_F800_0100_0000,
                    vec![(b"NtClose".as_slice(), 0xFFFF_F800_0100_1234)],
                ),
            ],
        );
        assert_eq!(got.get(b"current_cr3".as_slice()), Some(&kernel_cr3));
        assert_eq!(got.get(b"user_cr3".as_slice()), Some(&user_cr3));
        assert_eq!(
            got.get(b"ntoskrnl.exe".as_slice()),
            Some(&0xFFFF_F800_0100_0000)
        );
        assert_eq!(
            got.get(b"ntoskrnl.exe!NtClose".as_slice()),
            Some(&0xFFFF_F800_0100_1234)
        );
    }
}
