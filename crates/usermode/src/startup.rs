//! Byte-oriented CLI startup mode selection for `usermode`.
//!
//! Reference source: `reference-hyper-reV/usermode/src/main.cpp`
//! (argument mode selection and usage message, lines 12-95).
//!
//! Implements the bounded startup selection slice (`docs/PORTING.md` §5 #56): pure byte-slice
//! mode selection over arguments excluding `argv[0]` and static usage bytes only, with no stdio,
//! OS calls, native acquisition, hooks, command dispatch, or executable startup behavior.

/// Startup mode selected from CLI arguments excluding `argv[0]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StartupMode {
    Interactive,
    Bridge,
    Diagnose,
    Check,
    Modules,
    Usage,
}

/// Exact usage message bytes emitted on unrecognized or extra CLI arguments, including LF.
pub static USAGE: &[u8] = b"Usage: usermode.exe [--check|--diagnose|--modules|--bridge]\n";

fn cstr_prefix(arg: &[u8]) -> &[u8] {
    match arg.iter().position(|&b| b == 0) {
        Some(nul) => &arg[..nul],
        None => arg,
    }
}

/// Selects the usermode startup mode from supplied arguments excluding `argv[0]`.
///
/// Zero arguments select [`StartupMode::Interactive`]. A single argument is viewed through its
/// first NUL byte (matching `std::string_view{ argv[1] }` in C++) and compared byte-for-byte
/// against the four supported flags without trimming, case folding, Unicode decoding, or prefix
/// matching. Any unrecognized single argument or two-or-more arguments select
/// [`StartupMode::Usage`].
pub fn select_mode(args: &[&[u8]]) -> StartupMode {
    match args {
        [] => StartupMode::Interactive,
        [arg] => match cstr_prefix(arg) {
            b"--bridge" => StartupMode::Bridge,
            b"--diagnose" => StartupMode::Diagnose,
            b"--check" => StartupMode::Check,
            b"--modules" => StartupMode::Modules,
            _ => StartupMode::Usage,
        },
        _ => StartupMode::Usage,
    }
}

#[cfg(test)]
mod tests {
    use super::{StartupMode, USAGE, select_mode};

    #[test]
    fn no_arguments_select_interactive() {
        let empty: [&[u8]; 0] = [];
        assert_eq!(select_mode(&empty), StartupMode::Interactive);
        assert_eq!(select_mode(&[]), StartupMode::Interactive);

        // Control: a single empty argument is distinct from zero arguments.
        assert_eq!(select_mode(&[b"".as_slice()]), StartupMode::Usage);
    }

    #[test]
    fn single_known_flags_select_exact_modes() {
        let cases: &[(&[u8], StartupMode)] = &[
            (b"--bridge".as_slice(), StartupMode::Bridge),
            (b"--diagnose".as_slice(), StartupMode::Diagnose),
            (b"--check".as_slice(), StartupMode::Check),
            (b"--modules".as_slice(), StartupMode::Modules),
        ];

        for &(flag, expected) in cases {
            assert_eq!(select_mode(&[flag]), expected);

            let owned = flag.to_vec();
            let snapshot = owned.clone();
            assert_eq!(select_mode(&[owned.as_slice()]), expected);
            assert_eq!(owned, snapshot);
        }

        let all_modes = [
            StartupMode::Interactive,
            StartupMode::Bridge,
            StartupMode::Diagnose,
            StartupMode::Check,
            StartupMode::Modules,
            StartupMode::Usage,
        ];
        for (i, &left) in all_modes.iter().enumerate() {
            for (j, &right) in all_modes.iter().enumerate() {
                if i == j {
                    assert_eq!(left, right);
                } else {
                    assert_ne!(left, right);
                }
            }
        }
    }

    #[test]
    fn unknown_case_whitespace_and_bytes_select_usage() {
        let invalid: &[&[u8]] = &[
            b"".as_slice(),
            b" ".as_slice(),
            b"\t".as_slice(),
            b"\n".as_slice(),
            b"--".as_slice(),
            b"-h".as_slice(),
            b"--help".as_slice(),
            b"--version".as_slice(),
            b"--interactive".as_slice(),
            b"--usage".as_slice(),
            b"usermode.exe".as_slice(),
            b"--BRIDGE".as_slice(),
            b"--Bridge".as_slice(),
            b"--DIAGNOSE".as_slice(),
            b"--Diagnose".as_slice(),
            b"--CHECK".as_slice(),
            b"--Check".as_slice(),
            b"--MODULES".as_slice(),
            b"--Modules".as_slice(),
            b" --bridge".as_slice(),
            b"--bridge ".as_slice(),
            b"\t--diagnose".as_slice(),
            b"--diagnose\r".as_slice(),
            b"--check\n".as_slice(),
            b"--modules\r\n".as_slice(),
            b"-bridge".as_slice(),
            b"bridge".as_slice(),
            b"---bridge".as_slice(),
            b"--bridg".as_slice(),
            b"--bridges".as_slice(),
            b"--bridge=1".as_slice(),
            b"--diagnos".as_slice(),
            b"--check-all".as_slice(),
            b"--module".as_slice(),
            b"--modules2".as_slice(),
            b"\xff".as_slice(),
            b"\xff--bridge".as_slice(),
            b"--bridge\xff".as_slice(),
            b"\x80\xfe\xff".as_slice(),
            "\u{2014}bridge".as_bytes(),
            "--bridg\u{00E9}".as_bytes(),
        ];

        for &arg in invalid {
            assert_eq!(select_mode(&[arg]), StartupMode::Usage);
        }
    }

    #[test]
    fn multiple_arguments_select_usage() {
        let two_arg_cases: &[(&[u8], &[u8])] = &[
            (b"--bridge".as_slice(), b"--check".as_slice()),
            (b"--bridge".as_slice(), b"--bridge".as_slice()),
            (b"--diagnose".as_slice(), b"".as_slice()),
            (b"--check".as_slice(), b"\0".as_slice()),
            (b"--modules".as_slice(), b"extra".as_slice()),
            (b"".as_slice(), b"--bridge".as_slice()),
            (b"\0".as_slice(), b"--diagnose".as_slice()),
            (b"usermode.exe".as_slice(), b"--bridge".as_slice()),
            (b"usermode.exe".as_slice(), b"--check".as_slice()),
            (b"--bridge\0ignored".as_slice(), b"second".as_slice()),
            (b"".as_slice(), b"".as_slice()),
            (b"\xff".as_slice(), b"\xfe".as_slice()),
        ];

        for &(first, second) in two_arg_cases {
            assert_eq!(select_mode(&[first, second]), StartupMode::Usage);
        }

        assert_eq!(
            select_mode(&[
                b"--check".as_slice(),
                b"--diagnose".as_slice(),
                b"--modules".as_slice(),
            ]),
            StartupMode::Usage
        );
        assert_eq!(
            select_mode(&[
                b"--bridge".as_slice(),
                b"--diagnose".as_slice(),
                b"--check".as_slice(),
                b"--modules".as_slice(),
            ]),
            StartupMode::Usage
        );
    }

    #[test]
    fn argument_views_stop_at_first_nul() {
        let valid_with_nul: &[(&[u8], StartupMode)] = &[
            (b"--bridge\0".as_slice(), StartupMode::Bridge),
            (b"--bridge\0extra".as_slice(), StartupMode::Bridge),
            (b"--bridge\0--check".as_slice(), StartupMode::Bridge),
            (b"--bridge\0\0\xff".as_slice(), StartupMode::Bridge),
            (b"--diagnose\0".as_slice(), StartupMode::Diagnose),
            (b"--diagnose\0 --bridge".as_slice(), StartupMode::Diagnose),
            (b"--check\0".as_slice(), StartupMode::Check),
            (b"--check\0\xff\xfe".as_slice(), StartupMode::Check),
            (b"--modules\0".as_slice(), StartupMode::Modules),
            (b"--modules\0tail\0more".as_slice(), StartupMode::Modules),
        ];

        for &(arg, expected) in valid_with_nul {
            assert_eq!(select_mode(&[arg]), expected);
        }

        let truncated_or_invalid_with_nul: &[&[u8]] = &[
            b"\0".as_slice(),
            b"\0--bridge".as_slice(),
            b"\0--diagnose".as_slice(),
            b"\0--check".as_slice(),
            b"\0--modules".as_slice(),
            b"--brid\0ge".as_slice(),
            b"--diag\0nose".as_slice(),
            b"--che\0ck".as_slice(),
            b"--mod\0ules".as_slice(),
            b"-\0-bridge".as_slice(),
            b"--bridge \0".as_slice(),
            b" --check\0".as_slice(),
            b"--CHECK\0".as_slice(),
            b"--modules\xff\0".as_slice(),
            b"\xff\0--bridge".as_slice(),
        ];

        for &arg in truncated_or_invalid_with_nul {
            assert_eq!(select_mode(&[arg]), StartupMode::Usage);
        }

        // Multiple arguments still select Usage even with NUL-terminated flag and empty-NUL tail.
        assert_eq!(
            select_mode(&[b"--bridge\0tail".as_slice(), b"\0".as_slice()]),
            StartupMode::Usage
        );
    }

    #[test]
    fn usage_bytes_are_exact() {
        let expected: &[u8] = b"Usage: usermode.exe [--check|--diagnose|--modules|--bridge]\n";
        let first: &'static [u8] = USAGE;
        let second: &'static [u8] = USAGE;

        assert_eq!(USAGE, expected);
        assert_eq!(first, expected);
        assert_eq!(first.as_ptr(), second.as_ptr());
        assert_eq!(USAGE.len(), 60);
        assert_eq!(USAGE.last().copied(), Some(b'\n'));
        assert!(!USAGE.contains(&b'\r'));
        assert!(!USAGE.contains(&0));
    }
}
