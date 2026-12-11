use core::ops::Deref;

/// Compile-time parsed IDA-style byte pattern (`None` = wildcard, `Some(b)` = exact byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigPattern<const N: usize>(pub [Option<u8>; N]);

impl<const N: usize> SigPattern<N> {
    /// Returns the pattern elements as a slice.
    #[inline]
    pub const fn as_slice(&self) -> &[Option<u8>] {
        &self.0
    }

    /// Returns the number of byte tokens in the pattern.
    #[inline]
    pub const fn len(&self) -> usize {
        N
    }

    /// Returns `true` if the pattern has zero tokens.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }
}

impl<const N: usize> Deref for SigPattern<N> {
    type Target = [Option<u8>];

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<const N: usize> AsRef<[Option<u8>]> for SigPattern<N> {
    #[inline]
    fn as_ref(&self) -> &[Option<u8>] {
        &self.0
    }
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Counts tokens in an IDA-style signature string at compile time.
///
/// Exact `vendor/pe/include/pe/sig.hpp` syntax:
/// - Skips ASCII spaces (`' '`, `0x20`).
/// - `'?'` or `"??"` represents a single wildcard byte (`None`).
/// - Two consecutive ASCII hex digits represent a single literal byte (`Some((hi << 4) | lo)`).
///
/// Panics (failing compilation in `const` contexts) if the pattern is empty, contains a malformed
/// hex character, or ends with a single trailing hex nibble.
pub const fn count_tokens(pattern: &str) -> usize {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    let mut count = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b' ' {
            i += 1;
            continue;
        }
        if b == b'?' {
            count += 1;
            i += if i + 1 < bytes.len() && bytes[i + 1] == b'?' {
                2
            } else {
                1
            };
            continue;
        }

        if hex_nibble(b).is_none() {
            panic!("malformed hex character in IDA signature pattern");
        }
        if i + 1 >= bytes.len() {
            panic!("trailing hex nibble in IDA signature pattern");
        }
        if hex_nibble(bytes[i + 1]).is_none() {
            panic!("malformed second hex nibble in IDA signature pattern");
        }

        count += 1;
        i += 2;
    }

    if count == 0 {
        panic!("IDA signature pattern must not be empty");
    }

    count
}

/// Parses an IDA-style signature string into a fixed-size [`SigPattern<N>`] at compile time.
///
/// Panics (failing compilation in `const` contexts) on empty patterns, malformed hex characters,
/// trailing nibbles, or when `N != count_tokens(pattern)`.
pub const fn parse_sig<const N: usize>(pattern: &str) -> SigPattern<N> {
    if N == 0 {
        panic!("IDA signature pattern must not be empty");
    }

    let bytes = pattern.as_bytes();
    let mut out = [None; N];
    let mut i = 0;
    let mut idx = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b' ' {
            i += 1;
            continue;
        }
        if idx >= N {
            panic!("IDA signature pattern has more tokens than N");
        }
        if b == b'?' {
            out[idx] = None;
            idx += 1;
            i += if i + 1 < bytes.len() && bytes[i + 1] == b'?' {
                2
            } else {
                1
            };
            continue;
        }

        let Some(hi) = hex_nibble(b) else {
            panic!("malformed hex character in IDA signature pattern");
        };
        if i + 1 >= bytes.len() {
            panic!("trailing hex nibble in IDA signature pattern");
        }
        let Some(lo) = hex_nibble(bytes[i + 1]) else {
            panic!("malformed second hex nibble in IDA signature pattern");
        };

        out[idx] = Some((hi << 4) | lo);
        idx += 1;
        i += 2;
    }

    if idx != N {
        panic!("IDA signature pattern token count does not match N");
    }

    SigPattern(out)
}

/// Parses an IDA-style signature string at runtime into a caller-provided slice without allocating.
///
/// Returns `Some(len)` with the number of written tokens on success, or `None` if the pattern is
/// empty, malformed, or longer than `out`.
pub fn parse_sig_into(pattern: &str, out: &mut [Option<u8>]) -> Option<usize> {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    let mut idx = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b' ' {
            i += 1;
            continue;
        }
        if idx >= out.len() {
            return None;
        }
        if b == b'?' {
            out[idx] = None;
            idx += 1;
            i += if i + 1 < bytes.len() && bytes[i + 1] == b'?' {
                2
            } else {
                1
            };
            continue;
        }

        let hi = hex_nibble(b)?;
        let lo = hex_nibble(*bytes.get(i + 1)?)?;
        out[idx] = Some((hi << 4) | lo);
        idx += 1;
        i += 2;
    }

    if idx == 0 { None } else { Some(idx) }
}

/// Parses an IDA-style signature string at runtime into an owned `Vec<Option<u8>>`.
///
/// Returns `None` if the pattern is empty or malformed.
#[cfg(feature = "alloc")]
pub fn parse_sig_alloc(pattern: &str) -> Option<alloc::vec::Vec<Option<u8>>> {
    let bytes = pattern.as_bytes();
    let mut out = alloc::vec::Vec::with_capacity(bytes.len() / 3 + 1);
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b' ' {
            i += 1;
            continue;
        }
        if b == b'?' {
            out.push(None);
            i += if i + 1 < bytes.len() && bytes[i + 1] == b'?' {
                2
            } else {
                1
            };
            continue;
        }

        let hi = hex_nibble(b)?;
        let lo = hex_nibble(*bytes.get(i + 1)?)?;
        out.push(Some((hi << 4) | lo));
        i += 2;
    }

    if out.is_empty() { None } else { Some(out) }
}

/// Scans `haystack` for the first occurrence of `pattern`, returning its starting byte offset.
///
/// Returns `None` if `pattern` is empty, if `haystack.len() < pattern.len()` (no underflow), or if
/// no match exists. Searches through the final valid offset `haystack.len() - pattern.len()`
/// inclusive (fixing the C++ `< end - size` off-by-one).
pub fn scan_range(haystack: &[u8], pattern: &[Option<u8>]) -> Option<usize> {
    let pat_len = pattern.len();
    if pat_len == 0 || haystack.len() < pat_len {
        return None;
    }

    let last_start = haystack.len() - pat_len;
    let mut offset = 0;

    while offset <= last_start {
        let mut matched = true;
        let mut i = 0;
        while i < pat_len {
            if let Some(expected) = pattern[i]
                && haystack[offset + i] != expected
            {
                matched = false;
                break;
            }
            i += 1;
        }
        if matched {
            return Some(offset);
        }
        offset += 1;
    }

    None
}

/// Compile-time IDA signature literal macro returning a [`SigPattern<N>`] with automatically
/// inferred length `N`.
///
/// Invalid or empty signatures fail to compile.
#[macro_export]
macro_rules! sig {
    ($pattern:expr) => {{
        const __PE_SIG_LEN: usize = $crate::sig::count_tokens($pattern);
        const __PE_SIG_PAT: $crate::sig::SigPattern<__PE_SIG_LEN> =
            $crate::sig::parse_sig::<__PE_SIG_LEN>($pattern);
        __PE_SIG_PAT
    }};
}
