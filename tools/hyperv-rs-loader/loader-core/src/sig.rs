use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// Result of scanning a single IDA byte pattern against a System32 boot/hypervisor binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigResult {
    pub name: String,
    pub binary: String,
    pub pattern: String,
    pub matches: usize,
    pub first_offset: Option<usize>,
    pub ok: bool,
}

struct SigSpec {
    name: &'static str,
    binary: &'static str,
    pattern: &'static str,
}

/// Exact mirror of the 7 signature patterns in `crates/uefi-boot/src/sig/mod.rs`.
const SIGNATURES: &[SigSpec] = &[
    SigSpec {
        name: "LOAD_PE_IMG",
        binary: "winload.efi",
        pattern: "48 89 44 24 ? E8 ? ? ? ? 8B D8 EB ? BB ? ? ? ? 48 8B",
    },
    SigSpec {
        name: "HVLOADER_LAUNCH_HV",
        binary: "hvloader.dll",
        pattern: "48 53 55 56 57 41 54 41 55 41 56 41 57 48 83 EC ? 48 89 25",
    },
    SigSpec {
        name: "INTEL_VMEXIT_HANDLER",
        binary: "hvix64.exe",
        pattern: "E8 ? ? ? ? E9 ? ? ? ? 74 0D",
    },
    SigSpec {
        name: "CODE_CAVE_16",
        binary: "hvix64.exe",
        pattern: "CC CC CC CC CC CC CC CC CC CC CC CC CC CC CC CC",
    },
    SigSpec {
        name: "AMD_VMEXIT_HANDLER",
        binary: "hvax64.exe",
        pattern: "E8 ? ? ? ? 48 89 04 24 E9",
    },
    SigSpec {
        name: "AMD_VMCB_GADGET",
        binary: "hvax64.exe",
        pattern: "65 48 8B 04 25 ? ? ? ? 48 8B 88 ? ? ? ? 48 8B 81 ? ? ? ? 48 8B",
    },
    SigSpec {
        name: "CURR_CPU_ID_GS_OFF",
        binary: "hvix64.exe",
        pattern: "65 8B 14 25 ? ? ? ? 48 8D 0D ? ? ? ? 44 8B 05",
    },
];

/// Parses an IDA-style whitespace-delimited hex signature string (`?` or `??` = wildcard).
pub fn parse_ida_pattern(pattern: &str) -> Result<Vec<Option<u8>>, String> {
    let mut parsed = Vec::new();
    for tok in pattern.split_whitespace() {
        if tok == "?" || tok == "??" {
            parsed.push(None);
        } else if tok.len() == 2 {
            let byte = u8::from_str_radix(tok, 16)
                .map_err(|_| format!("invalid hex token '{tok}' in pattern"))?;
            parsed.push(Some(byte));
        } else {
            return Err(format!("invalid IDA token '{tok}' in pattern"));
        }
    }
    if parsed.is_empty() {
        return Err("IDA pattern must not be empty".to_string());
    }
    Ok(parsed)
}

/// Scans `haystack` for all occurrences of an IDA-style pattern.
/// Returns `(match_count, first_match_offset)`.
pub fn scan_ida_pattern(haystack: &[u8], pattern: &str) -> Result<(usize, Option<usize>), String> {
    let pat = parse_ida_pattern(pattern)?;
    Ok(scan_parsed(haystack, &pat))
}

fn scan_parsed(haystack: &[u8], pat: &[Option<u8>]) -> (usize, Option<usize>) {
    let pat_len = pat.len();
    if pat_len == 0 || haystack.len() < pat_len {
        return (0, None);
    }

    // Anchor on the first concrete byte for fast rejection.
    let anchor = pat
        .iter()
        .enumerate()
        .find_map(|(idx, b)| b.map(|v| (idx, v)));

    let limit = haystack.len() - pat_len;
    let mut matches = 0usize;
    let mut first_offset = None;

    for offset in 0..=limit {
        if let Some((a_idx, a_val)) = anchor
            && haystack[offset + a_idx] != a_val
        {
            continue;
        }
        let window = &haystack[offset..offset + pat_len];
        let mut matched = true;
        for (idx, expected) in pat.iter().enumerate() {
            if let Some(byte) = expected
                && window[idx] != *byte
            {
                matched = false;
                break;
            }
        }
        if matched {
            if first_offset.is_none() {
                first_offset = Some(offset);
            }
            matches += 1;
        }
    }

    (matches, first_offset)
}

/// Verifies all 7 `uefi-boot` signatures against `C:\Windows\System32`.
pub fn verify_signatures() -> Vec<SigResult> {
    verify_signatures_in_dir(Path::new(r"C:\Windows\System32"))
}

/// Verifies all 7 `uefi-boot` signatures against binaries in `system32_dir`.
pub fn verify_signatures_in_dir(system32_dir: &Path) -> Vec<SigResult> {
    let mut file_cache: HashMap<&'static str, Option<Vec<u8>>> = HashMap::new();
    let mut results = Vec::with_capacity(SIGNATURES.len());

    for spec in SIGNATURES {
        let bytes_opt = file_cache
            .entry(spec.binary)
            .or_insert_with(|| fs::read(system32_dir.join(spec.binary)).ok());

        let (matches, first_offset) = match bytes_opt.as_deref() {
            Some(bytes) => scan_ida_pattern(bytes, spec.pattern).unwrap_or((0, None)),
            None => (0, None),
        };

        results.push(SigResult {
            name: spec.name.to_string(),
            binary: spec.binary.to_string(),
            pattern: spec.pattern.to_string(),
            matches,
            first_offset,
            ok: matches >= 1,
        });
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_supports_single_and_double_wildcards() {
        let parsed = parse_ida_pattern("48 ? ?? 0d E8").expect("valid pattern");
        assert_eq!(
            parsed,
            vec![Some(0x48), None, None, Some(0x0D), Some(0xE8)]
        );
    }

    #[test]
    fn scan_finds_multiple_matches_and_first_offset() {
        let data = [
            0x00, 0xE8, 0x11, 0x22, 0x33, 0x44, 0xE9, 0x55, 0x66, 0x77, 0x88, 0x74, 0x0D, 0x90,
            0xE8, 0xAA, 0xBB, 0xCC, 0xDD, 0xE9, 0x01, 0x02, 0x03, 0x04, 0x74, 0x0D,
        ];
        let (count, first) =
            scan_ida_pattern(&data, "E8 ? ? ? ? E9 ? ? ? ? 74 0D").expect("scan succeeds");
        assert_eq!(count, 2);
        assert_eq!(first, Some(1));
    }

    #[test]
    fn all_seven_builtin_patterns_parse() {
        assert_eq!(SIGNATURES.len(), 7);
        for spec in SIGNATURES {
            let parsed = parse_ida_pattern(spec.pattern).expect("builtin pattern valid");
            assert!(!parsed.is_empty());
        }
    }
}
