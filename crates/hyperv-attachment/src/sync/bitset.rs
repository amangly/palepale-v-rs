//! Fixed native-word bitmap, matching the `cstd::bitset` operations used by the port.

use core::{
    iter::FusedIterator,
    ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign, Index, Not},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bitset<const WORDS: usize>([u64; WORDS]);
impl<const WORDS: usize> Default for Bitset<WORDS> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const WORDS: usize> Bitset<WORDS> {
    const BITS: usize = match WORDS.checked_mul(64) {
        Some(bits) => bits,
        None => panic!("bitmap size overflow"),
    };
    pub const fn new() -> Self {
        const {
            let _ = Self::BITS;
        }
        Self([0; WORDS])
    }
    pub const fn size(&self) -> usize {
        Self::BITS
    }
    pub const fn test(&self, pos: usize) -> bool {
        assert!(pos < Self::BITS);
        self.0[pos / 64] & (1u64 << (pos % 64)) != 0
    }
    pub const fn set(&mut self, pos: usize) {
        assert!(pos < Self::BITS);
        self.0[pos / 64] |= 1u64 << (pos % 64);
    }
    pub const fn reset(&mut self, pos: usize) {
        assert!(pos < Self::BITS);
        self.0[pos / 64] &= !(1u64 << (pos % 64));
    }
    pub const fn flip(&mut self, pos: usize) {
        assert!(pos < Self::BITS);
        self.0[pos / 64] ^= 1u64 << (pos % 64);
    }
    pub const fn set_all(&mut self) {
        let mut i = 0;
        while i < WORDS {
            self.0[i] = u64::MAX;
            i += 1;
        }
    }
    pub const fn reset_all(&mut self) {
        let mut i = 0;
        while i < WORDS {
            self.0[i] = 0;
            i += 1;
        }
    }
    pub const fn flip_all(&mut self) {
        let mut i = 0;
        while i < WORDS {
            self.0[i] = !self.0[i];
            i += 1;
        }
    }
    pub const fn count(&self) -> usize {
        const {
            let _ = Self::BITS;
        }
        let mut n = 0;
        let mut i = 0;
        while i < WORDS {
            n += self.0[i].count_ones() as usize;
            i += 1;
        }
        n
    }
    pub const fn any(&self) -> bool {
        self.next_set(0) != Self::BITS
    }
    pub const fn none(&self) -> bool {
        !self.any()
    }
    pub const fn all(&self) -> bool {
        self.count() == Self::BITS
    }
    /// Return the capacity as the not-found sentinel.
    pub const fn next_set(&self, from: usize) -> usize {
        if from >= Self::BITS {
            return Self::BITS;
        }
        let mut word = from / 64;
        let mut bits = self.0[word] & (u64::MAX << (from % 64));
        loop {
            if bits != 0 {
                return word * 64 + bits.trailing_zeros() as usize;
            }
            word += 1;
            if word == WORDS {
                return Self::BITS;
            }
            bits = self.0[word];
        }
    }
    pub const fn find_first_run(&self, count: usize) -> usize {
        self.find_first_run_from(count, 0)
    }
    pub const fn find_first_run_from(&self, count: usize, from: usize) -> usize {
        if count == 0 {
            return if from < Self::BITS { from } else { Self::BITS };
        }
        if from >= Self::BITS || count > Self::BITS - from {
            return Self::BITS;
        }
        let mut start = self.next_set(from);
        while start <= Self::BITS - count {
            let mut length = 1;
            while length < count && self.test(start + length) {
                length += 1;
            }
            if length == count {
                return start;
            }
            start = self.next_set(start + length + 1);
        }
        Self::BITS
    }
    pub const fn iter(&self) -> SetBits<'_, WORDS> {
        SetBits {
            bitmap: self,
            next: 0,
        }
    }
}

impl<const WORDS: usize> Index<usize> for Bitset<WORDS> {
    type Output = bool;
    fn index(&self, pos: usize) -> &bool {
        if self.test(pos) { &true } else { &false }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SetBits<'a, const WORDS: usize> {
    bitmap: &'a Bitset<WORDS>,
    next: usize,
}
impl<const WORDS: usize> Iterator for SetBits<'_, WORDS> {
    type Item = usize;
    fn next(&mut self) -> Option<usize> {
        let next = self.bitmap.next_set(self.next);
        if next == self.bitmap.size() {
            self.next = next;
            None
        } else {
            self.next = next + 1;
            Some(next)
        }
    }
}
impl<const WORDS: usize> FusedIterator for SetBits<'_, WORDS> {}
impl<'a, const WORDS: usize> IntoIterator for &'a Bitset<WORDS> {
    type Item = usize;
    type IntoIter = SetBits<'a, WORDS>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
macro_rules! bit_op {
    ($trait:ident, $method:ident, $assign_trait:ident, $assign_method:ident, $op:tt) => {
        impl<const WORDS: usize> $assign_trait<&Self> for Bitset<WORDS> {
            fn $assign_method(&mut self, rhs: &Self) {
                let mut i = 0;
                while i < WORDS {
                    self.0[i] $op rhs.0[i];
                    i += 1;
                }
            }
        }
        impl<const WORDS: usize> $assign_trait for Bitset<WORDS> {
            fn $assign_method(&mut self, rhs: Self) {
                *self $op &rhs;
            }
        }
        impl<const WORDS: usize> $trait<&Self> for Bitset<WORDS> {
            type Output = Self;
            fn $method(mut self, rhs: &Self) -> Self {
                self $op rhs;
                self
            }
        }
        impl<const WORDS: usize> $trait for Bitset<WORDS> {
            type Output = Self;
            fn $method(mut self, rhs: Self) -> Self {
                self $op &rhs;
                self
            }
        }
        impl<const WORDS: usize> $trait<Bitset<WORDS>> for &Bitset<WORDS> {
            type Output = Bitset<WORDS>;
            fn $method(self, mut rhs: Bitset<WORDS>) -> Bitset<WORDS> {
                rhs $op self;
                rhs
            }
        }
        impl<const WORDS: usize> $trait<&Bitset<WORDS>> for &Bitset<WORDS> {
            type Output = Bitset<WORDS>;
            fn $method(self, rhs: &Bitset<WORDS>) -> Bitset<WORDS> {
                let mut out = *self;
                out $op rhs;
                out
            }
        }
    };
}
bit_op!(BitAnd, bitand, BitAndAssign, bitand_assign, &=);
bit_op!(BitOr, bitor, BitOrAssign, bitor_assign, |=);
bit_op!(BitXor, bitxor, BitXorAssign, bitxor_assign, ^=);
impl<const WORDS: usize> Not for Bitset<WORDS> {
    type Output = Self;
    fn not(mut self) -> Self {
        self.flip_all();
        self
    }
}
impl<const WORDS: usize> Not for &Bitset<WORDS> {
    type Output = Bitset<WORDS>;
    fn not(self) -> Bitset<WORDS> {
        let mut out = *self;
        out.flip_all();
        out
    }
}
const _: () = assert!(core::mem::size_of::<Bitset<128>>() == 1024);

#[cfg(test)]
mod tests {
    use super::*;
    const CONST_SET: Bitset<2> = {
        let mut b = Bitset::new();
        b.set(63);
        b.set(64);
        b
    };
    #[test]
    fn zero_words_and_const_boundaries() {
        let mut empty = Bitset::<0>::new();
        empty.set_all();
        empty.flip_all();
        empty.reset_all();
        assert!(empty.none());
        assert!(empty.all());
        assert_eq!(empty.count(), 0);
        assert_eq!(empty.find_first_run(usize::MAX), 0);
        let mut iter = empty.iter();
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next(), None);
        assert_eq!(CONST_SET.count(), 2);
        assert_eq!(CONST_SET.find_first_run(2), 63);
        let mut set = Bitset::<128>::new();
        set.set_all();
        assert_eq!(set.count(), 8192);
        assert!(set.all());
        set.reset(0);
        set.reset(8191);
        assert_eq!(set.count(), 8190);
        assert_eq!(set.find_first_run(8190), 1);
        set.flip(0);
        assert!(set.test(0));
        assert!(!set.test(8191));
        assert_eq!(set.find_first_run(usize::MAX), 8192);
    }
    #[test]
    fn exhaustive_small_runs_and_iteration() {
        for pattern in 0u16..256 {
            let mut b = Bitset::<1>::new();
            for bit in 0..8 {
                if pattern & (1 << bit) != 0 {
                    b.set(bit);
                }
            }
            let expected: std::vec::Vec<usize> =
                (0..8).filter(|bit| pattern & (1 << bit) != 0).collect();
            assert_eq!(b.count(), expected.len());
            assert_eq!(b.iter().collect::<std::vec::Vec<_>>(), expected);
            for from in 0..=9 {
                for count in 0..=9 {
                    let expected = if count == 0 {
                        from
                    } else {
                        (from..=64 - count)
                            .find(|start| {
                                (*start..*start + count)
                                    .all(|bit| bit < 8 && pattern & (1 << bit) != 0)
                            })
                            .unwrap_or(64)
                    };
                    assert_eq!(
                        b.find_first_run_from(count, from),
                        expected,
                        "{pattern:x} {count} {from}"
                    );
                }
            }
        }
        assert_eq!(CONST_SET.find_first_run_from(0, usize::MAX), 128);
        let mut it = CONST_SET.iter();
        assert_eq!(it.next(), Some(63));
        assert_eq!(it.next(), Some(64));
        assert_eq!(it.next(), None);
        assert_eq!(it.next(), None);
    }
    #[test]
    fn boolean_algebra_and_full_word_runs() {
        let mut a = Bitset::<2>::new();
        a.set_all();
        a.reset(62);
        a.reset(127);
        assert_eq!(a.find_first_run(63), 63);
        assert_eq!(a.find_first_run(65), 128);
        assert_eq!((!a).iter().collect::<std::vec::Vec<_>>(), [62, 127]);
        assert!((a & !a).none());
        assert!((a | !a).all());
        assert!((a ^ a).none());
        a.reset_all();
        assert!(a.none());
        assert_eq!(a.next_set(128), 128);
    }
    #[test]
    #[should_panic]
    fn out_of_bounds_is_checked() {
        Bitset::<1>::new().set(64);
    }

    #[test]
    #[allow(
        clippy::op_ref,
        reason = "each owned/borrowed operator implementation is a distinct test target"
    )]
    fn asymmetric_multiword_ops_owned_and_borrowed() {
        let a = Bitset([0xF0F0_AA55_0123_4567u64, 0x8000_1357_9BDF_2468u64]);
        let b = Bitset([0xCC33_0F0F_89AB_CDEFu64, 0x0001_CAFE_BABE_F00Du64]);
        let expected_and = Bitset([0xC030_0A05_0123_4567u64, 0x0000_0256_9A9E_2008u64]);
        let expected_or = Bitset([0xFCF3_AF5F_89AB_CDEFu64, 0x8001_DBFF_BBFF_F46Du64]);
        let expected_xor = Bitset([0x3CC3_A55A_8888_8888u64, 0x8001_D9A9_2161_D465u64]);
        let expected_not_a = Bitset([0x0F0F_55AA_FEDC_BA98u64, 0x7FFF_ECA8_6420_DB97u64]);

        assert_ne!(a, b);
        assert_ne!(a, Bitset([a.0[0], b.0[1]]));
        assert_ne!(a, Bitset([b.0[0], a.0[1]]));

        assert_eq!(a & b, expected_and);
        assert_eq!(a & &b, expected_and);
        assert_eq!(&a & b, expected_and);
        assert_eq!(&a & &b, expected_and);
        assert_eq!(b & a, expected_and);
        assert_eq!(&b & &a, expected_and);
        let mut x = a;
        x &= b;
        assert_eq!(x, expected_and);
        let mut x = a;
        x &= &b;
        assert_eq!(x, expected_and);

        assert_eq!(a | b, expected_or);
        assert_eq!(a | &b, expected_or);
        assert_eq!(&a | b, expected_or);
        assert_eq!(&a | &b, expected_or);
        assert_eq!(b | a, expected_or);
        assert_eq!(&b | &a, expected_or);
        let mut x = a;
        x |= b;
        assert_eq!(x, expected_or);
        let mut x = a;
        x |= &b;
        assert_eq!(x, expected_or);

        assert_eq!(a ^ b, expected_xor);
        assert_eq!(a ^ &b, expected_xor);
        assert_eq!(&a ^ b, expected_xor);
        assert_eq!(&a ^ &b, expected_xor);
        assert_eq!(b ^ a, expected_xor);
        assert_eq!(&b ^ &a, expected_xor);
        let mut x = a;
        x ^= b;
        assert_eq!(x, expected_xor);
        let mut x = a;
        x ^= &b;
        assert_eq!(x, expected_xor);

        assert_eq!(!a, expected_not_a);
        assert_eq!(!&a, expected_not_a);
        assert_eq!(!(&a), expected_not_a);

        // Zero-word bitset supports every owned/borrowed operator cleanly.
        let z0 = Bitset::<0>::default();
        let z1 = Bitset::<0>::new();
        assert_eq!(z0 & z1, z0);
        assert_eq!(z0 & &z1, z0);
        assert_eq!(&z0 & z1, z0);
        assert_eq!(&z0 & &z1, z0);
        assert_eq!(z0 | z1, z0);
        assert_eq!(z0 | &z1, z0);
        assert_eq!(&z0 | z1, z0);
        assert_eq!(&z0 | &z1, z0);
        assert_eq!(z0 ^ z1, z0);
        assert_eq!(z0 ^ &z1, z0);
        assert_eq!(&z0 ^ z1, z0);
        assert_eq!(&z0 ^ &z1, z0);
        assert_eq!(!z0, z0);
        assert_eq!(!&z0, z0);
        let mut zm = z0;
        zm &= z1;
        zm &= &z1;
        zm |= z1;
        zm |= &z1;
        zm ^= z1;
        zm ^= &z1;
        assert_eq!(zm, z0);
    }

    #[test]
    #[allow(
        clippy::clone_on_copy,
        reason = "exercise the Clone implementation independently of Copy"
    )]
    fn predicates_flip_default_index_and_iterable_traits() {
        let mut b = Bitset::<2>::default();
        assert_eq!(b, Bitset::new());
        assert_eq!(b.size(), 128);
        assert!(!b.any());
        assert!(b.none());
        assert!(!b.all());
        assert_eq!(b.count(), 0);
        assert!(!b[0]);
        assert!(!b[63]);
        assert!(!b[64]);
        assert!(!b[127]);

        for pos in [0usize, 63, 64, 127] {
            b.flip(pos); // 0 -> 1
            assert!(b.test(pos));
            assert!(b[pos]);
        }
        assert!(b.any());
        assert!(!b.none());
        assert!(!b.all());
        assert_eq!(b.count(), 4);
        assert!(!b[1]);
        assert!(!b[62]);
        assert!(!b[65]);
        assert!(!b[126]);

        let mut it = b.iter();
        assert_eq!(it.next(), Some(0));
        let cloned = Clone::clone(&it);
        let mut copied = it;
        assert!(!std::format!("{it:?}").is_empty());
        assert_eq!(it.collect::<std::vec::Vec<_>>(), [63, 64, 127]);
        assert_eq!(cloned.collect::<std::vec::Vec<_>>(), [63, 64, 127]);
        assert_eq!(copied.next(), Some(63));
        assert_eq!(copied.next(), Some(64));
        assert_eq!(copied.next(), Some(127));
        assert_eq!(copied.next(), None);
        assert_eq!(copied.next(), None);

        let mut via_for = std::vec::Vec::new();
        for bit in &b {
            via_for.push(bit);
        }
        assert_eq!(via_for, [0, 63, 64, 127]);

        for pos in [0usize, 63, 64, 127] {
            b.flip(pos); // 1 -> 0
            assert!(!b.test(pos));
            assert!(!b[pos]);
        }
        assert!(!b.any());
        assert!(b.none());
        assert!(!b.all());
        assert_eq!(b.count(), 0);

        // Direct flip_all on empty, asymmetric, and full states.
        b.flip_all();
        assert!(b.any());
        assert!(!b.none());
        assert!(b.all());
        assert_eq!(b.count(), 128);
        assert!(b[0] && b[63] && b[64] && b[127]);

        b.reset(63);
        assert!(b.any());
        assert!(!b.none());
        assert!(!b.all());
        assert_eq!(b.count(), 127);
        assert!(!b[63]);

        b.flip_all();
        assert!(b.any());
        assert!(!b.none());
        assert!(!b.all());
        assert_eq!(b.count(), 1);
        assert!(b[63]);
        assert!(!b[0] && !b[64] && !b[127]);

        b.flip(63);
        assert!(b.none());
        assert!(!b.any());
        assert!(!b.all());

        let z = Bitset::<0>::default();
        assert_eq!(z, Bitset::new());
        assert_eq!(z.size(), 0);
        assert!(!z.any());
        assert!(z.none());
        assert!(z.all());
    }

    #[test]
    #[allow(
        clippy::while_let_on_iterator,
        reason = "observe direct next calls and repeated exhaustion without an adapter"
    )]
    fn exhaustive_8bit_oracle_leading_cross_and_tail_windows() {
        fn oracle_next_set(cap: usize, base: usize, pattern: u16, from: usize) -> usize {
            if from >= cap {
                return cap;
            }
            let end = (base + 8).min(cap);
            let mut i = if from > base { from } else { base };
            while i < end {
                if (pattern >> (i - base)) & 1 != 0 {
                    return i;
                }
                i += 1;
            }
            cap
        }

        fn oracle_find_first_run(
            cap: usize,
            base: usize,
            pattern: u16,
            count: usize,
            from: usize,
        ) -> usize {
            if count == 0 {
                return from.min(cap);
            }
            if from >= cap || count > cap - from {
                return cap;
            }
            let end = (base + 8).min(cap);
            let mut run = 0usize;
            let mut start = from;
            let mut i = if from > base { from } else { base };
            while i < end {
                if (pattern >> (i - base)) & 1 != 0 {
                    if run == 0 {
                        start = i;
                    }
                    run += 1;
                    if run == count {
                        return start;
                    }
                } else {
                    run = 0;
                }
                i += 1;
            }
            cap
        }

        const CAP: usize = 128;
        for base in [0usize, 60, 120] {
            let from_start = base.saturating_sub(1);
            let from_end = base + 9; // reaches 129 (> CAP) on tail window 120..128
            for pattern in 0u16..256 {
                let mut b = Bitset::<2>::new();
                for bit in 0..8 {
                    if (pattern >> bit) & 1 != 0 {
                        b.set(base + bit);
                    }
                }
                let expected_bits: std::vec::Vec<usize> = (0..8)
                    .filter(|bit| (pattern >> bit) & 1 != 0)
                    .map(|bit| base + bit)
                    .collect();
                assert_eq!(b.count(), expected_bits.len());
                assert_eq!(b.any(), !expected_bits.is_empty());
                assert_eq!(b.none(), expected_bits.is_empty());
                assert!(!b.all());

                let mut it = (&b).into_iter();
                let mut seen = std::vec::Vec::new();
                while let Some(bit) = it.next() {
                    seen.push(bit);
                }
                assert_eq!(seen, expected_bits);
                assert_eq!(it.next(), None);
                assert_eq!(it.next(), None);

                for from in from_start..=from_end {
                    assert_eq!(
                        b.next_set(from),
                        oracle_next_set(CAP, base, pattern, from),
                        "next_set base={base} pat={pattern:#04x} from={from}"
                    );
                    for count in 0..=9 {
                        assert_eq!(
                            b.find_first_run_from(count, from),
                            oracle_find_first_run(CAP, base, pattern, count, from),
                            "run base={base} pat={pattern:#04x} count={count} from={from}"
                        );
                    }
                }
                for extra_from in [0usize, 127, 128, usize::MAX] {
                    assert_eq!(
                        b.next_set(extra_from),
                        oracle_next_set(CAP, base, pattern, extra_from)
                    );
                    for count in [0usize, 1, 8, 128, usize::MAX] {
                        assert_eq!(
                            b.find_first_run_from(count, extra_from),
                            oracle_find_first_run(CAP, base, pattern, count, extra_from)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn tail_runs_whole_8192_sparse_8191_and_fusion() {
        // Exact final-bit run and iterator fusion on Bitset<1> (bit 63).
        let mut single_final = Bitset::<1>::new();
        single_final.set(63);
        assert_eq!(single_final.next_set(0), 63);
        assert_eq!(single_final.next_set(63), 63);
        assert_eq!(single_final.next_set(64), 64);
        assert_eq!(single_final.next_set(usize::MAX), 64);
        assert_eq!(single_final.find_first_run(1), 63);
        assert_eq!(single_final.find_first_run_from(1, 63), 63);
        assert_eq!(single_final.find_first_run_from(1, 64), 64);
        let mut it1 = single_final.iter();
        assert_eq!(it1.next(), Some(63));
        assert_eq!(it1.next(), None);
        assert_eq!(it1.next(), None);

        // Exact final-bit run on Bitset<2> (bit 127).
        let mut final_only = Bitset::<2>::new();
        final_only.set(127);
        assert_eq!(final_only.next_set(0), 127);
        assert_eq!(final_only.next_set(127), 127);
        assert_eq!(final_only.next_set(128), 128);
        assert_eq!(final_only.next_set(usize::MAX), 128);
        assert_eq!(final_only.find_first_run(1), 127);
        assert_eq!(final_only.find_first_run_from(1, 127), 127);
        assert_eq!(final_only.find_first_run_from(1, 128), 128);
        assert_eq!(final_only.find_first_run(2), 128);
        assert_eq!(final_only.find_first_run_from(2, 127), 128);
        let mut it = final_only.iter();
        assert_eq!(it.next(), Some(127));
        assert_eq!(it.next(), None);
        assert_eq!(it.next(), None);

        // Multiword full tail runs on Bitset<3> (cap 192).
        let mut tail = Bitset::<3>::new();
        tail.set_all();
        for bit in 0..62 {
            tail.reset(bit);
        }
        assert_eq!(tail.find_first_run(130), 62);
        assert_eq!(tail.find_first_run_from(130, 62), 62);
        assert_eq!(tail.find_first_run_from(130, 63), 192);
        assert_eq!(tail.find_first_run(131), 192);
        assert_eq!(tail.find_first_run_from(128, 64), 64);
        assert_eq!(tail.find_first_run_from(128, 65), 192);
        assert_eq!(tail.find_first_run_from(64, 128), 128);
        assert_eq!(tail.find_first_run_from(65, 128), 192);

        // Whole 8192-bit run on Bitset<128>.
        let mut full = Bitset::<128>::new();
        full.set_all();
        assert_eq!(full.find_first_run(8192), 0);
        assert_eq!(full.find_first_run_from(8192, 0), 0);
        assert_eq!(full.find_first_run_from(8192, 1), 8192);
        assert_eq!(full.find_first_run(8193), 8192);
        assert_eq!(full.find_first_run_from(1, 8191), 8191);
        assert_eq!(full.find_first_run_from(2, 8191), 8192);
        assert_eq!(full.next_set(8191), 8191);
        assert_eq!(full.next_set(8192), 8192);

        // Bit 8191 sparse with all 127 preceding words zero.
        let mut sparse = Bitset::<128>::new();
        sparse.set(8191);
        assert!(sparse.any());
        assert!(!sparse.none());
        assert!(!sparse.all());
        assert_eq!(sparse.count(), 1);
        assert!(sparse[8191]);
        assert!(!sparse[0]);
        assert_eq!(sparse.next_set(0), 8191);
        assert_eq!(sparse.next_set(64), 8191);
        assert_eq!(sparse.next_set(8190), 8191);
        assert_eq!(sparse.next_set(8191), 8191);
        assert_eq!(sparse.next_set(8192), 8192);
        assert_eq!(sparse.next_set(usize::MAX), 8192);
        assert_eq!(sparse.find_first_run(1), 8191);
        assert_eq!(sparse.find_first_run_from(1, 8191), 8191);
        assert_eq!(sparse.find_first_run(2), 8192);
        let mut sparse_it = (&sparse).into_iter();
        assert_eq!(sparse_it.next(), Some(8191));
        assert_eq!(sparse_it.next(), None);
        assert_eq!(sparse_it.next(), None);

        // Two sparse endpoints separated by 126 zero intermediate words.
        sparse.set(0);
        let mut endpoints_it = sparse.iter();
        assert_eq!(endpoints_it.next(), Some(0));
        assert_eq!(endpoints_it.next(), Some(8191));
        assert_eq!(endpoints_it.next(), None);
        assert_eq!(endpoints_it.next(), None);
    }

    #[test]
    fn usize_max_cap_from_count_zero_matrix() {
        fn check_matrix<const WORDS: usize>() {
            let cap = WORDS * 64;
            let empty = Bitset::<WORDS>::new();
            let mut full = Bitset::<WORDS>::new();
            full.set_all();

            let positions = [0usize, cap.saturating_sub(1), cap, cap + 1, usize::MAX];
            let counts = [0usize, 1, cap, cap + 1, usize::MAX];

            for from in positions {
                assert_eq!(empty.next_set(from), cap);
                let expected_full_next = if from < cap { from } else { cap };
                assert_eq!(full.next_set(from), expected_full_next);

                for count in counts {
                    let expected_empty = if count == 0 { from.min(cap) } else { cap };
                    assert_eq!(
                        empty.find_first_run_from(count, from),
                        expected_empty,
                        "empty WORDS={WORDS} count={count} from={from}"
                    );
                    let expected_full = if count == 0 {
                        from.min(cap)
                    } else if from < cap && count <= cap - from {
                        from
                    } else {
                        cap
                    };
                    assert_eq!(
                        full.find_first_run_from(count, from),
                        expected_full,
                        "full WORDS={WORDS} count={count} from={from}"
                    );
                }
            }
            for count in counts {
                assert_eq!(
                    empty.find_first_run(count),
                    if count == 0 { 0 } else { cap }
                );
                assert_eq!(
                    full.find_first_run(count),
                    if count <= cap { 0 } else { cap }
                );
            }
        }

        check_matrix::<0>();
        check_matrix::<1>();
        check_matrix::<2>();
        check_matrix::<128>();
    }

    #[test]
    fn const_api_covers_all_methods() {
        const ZERO_AUDIT: (usize, usize, bool, bool, bool, usize, usize, usize) = {
            let mut z = Bitset::<0>::new();
            z.set_all();
            z.flip_all();
            z.reset_all();
            let _ = z.iter();
            (
                z.size(),
                z.count(),
                z.any(),
                z.none(),
                z.all(),
                z.next_set(0),
                z.find_first_run(1),
                z.find_first_run_from(0, usize::MAX),
            )
        };
        assert_eq!(ZERO_AUDIT, (0, 0, false, true, true, 0, 0, 0));

        const MULTI_AUDIT: (
            usize,
            usize,
            bool,
            bool,
            bool,
            usize,
            usize,
            usize,
            bool,
            bool,
            usize,
            bool,
        ) = {
            let mut b = Bitset::<2>::new();
            assert!(b.size() == 128);
            assert!(b.none() && !b.any() && !b.all());
            assert!(b.count() == 0);
            b.set(63);
            b.set(64);
            b.set(127);
            assert!(b.test(63) && b.test(64) && b.test(127) && !b.test(0));
            let count_three = b.count();
            let any_mid = b.any();
            let none_mid = b.none();
            let all_mid = b.all();
            let next_after_64 = b.next_set(65);
            let run2 = b.find_first_run(2);
            let run_tail = b.find_first_run_from(1, 65);
            b.flip(64);
            b.flip(0);
            let flipped_ok = b.test(0) && !b.test(64);
            b.reset(0);
            let reset_ok = !b.test(0);
            b.set_all();
            let full_count = b.count();
            assert!(b.all());
            b.flip_all();
            assert!(b.none());
            b.set(10);
            b.reset_all();
            let empty_after_reset = b.none();
            let _ = b.iter();
            (
                b.size(),
                count_three,
                any_mid,
                none_mid,
                all_mid,
                next_after_64,
                run2,
                run_tail,
                flipped_ok,
                reset_ok,
                full_count,
                empty_after_reset,
            )
        };
        assert_eq!(
            MULTI_AUDIT,
            (
                128, 3, true, false, false, 127, 63, 127, true, true, 128, true
            )
        );
    }

    #[test]
    fn out_of_bounds_matrix_including_zero_words() {
        fn assert_oob_panics<const WORDS: usize>(pos: usize) {
            assert!(std::panic::catch_unwind(|| Bitset::<WORDS>::new().test(pos)).is_err());
            assert!(
                std::panic::catch_unwind(|| {
                    let _ = Bitset::<WORDS>::new()[pos];
                })
                .is_err()
            );
            assert!(
                std::panic::catch_unwind(|| {
                    let mut b = Bitset::<WORDS>::new();
                    b.set(pos);
                })
                .is_err()
            );
            assert!(
                std::panic::catch_unwind(|| {
                    let mut b = Bitset::<WORDS>::new();
                    b.reset(pos);
                })
                .is_err()
            );
            assert!(
                std::panic::catch_unwind(|| {
                    let mut b = Bitset::<WORDS>::new();
                    b.flip(pos);
                })
                .is_err()
            );
        }

        // Zero-word bitset: every index (0, 1, usize::MAX) is OOB.
        for pos in [0usize, 1, usize::MAX] {
            assert_oob_panics::<0>(pos);
        }

        // Positive controls at cap - 1 paired with OOB at cap and usize::MAX.
        let mut b1 = Bitset::<1>::new();
        b1.set(63);
        assert!(b1.test(63) && b1[63]);
        b1.flip(63);
        assert!(!b1.test(63));
        b1.set(63);
        b1.reset(63);
        assert!(!b1.test(63));
        assert_oob_panics::<1>(64);
        assert_oob_panics::<1>(usize::MAX);

        let mut b2 = Bitset::<2>::new();
        b2.set(127);
        assert!(b2.test(127) && b2[127]);
        b2.flip(127);
        b2.reset(127);
        assert_oob_panics::<2>(128);
        assert_oob_panics::<2>(usize::MAX);

        let mut b128 = Bitset::<128>::new();
        b128.set(8191);
        assert!(b128.test(8191) && b128[8191]);
        b128.flip(8191);
        b128.reset(8191);
        assert_oob_panics::<128>(8192);
        assert_oob_panics::<128>(usize::MAX);
    }
}
