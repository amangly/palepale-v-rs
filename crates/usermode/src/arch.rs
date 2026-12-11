//! Architecture constants and page-alignment helpers.
//!
//! Reference source: `reference-hyper-reV/usermode/src/arch/arch.hpp`.

pub const PAGE_SIZE: u64 = 0x1000;
pub const MAX_INSN_SIZE: usize = 15;

#[inline]
pub const fn page_base(va: usize) -> usize {
    va & !((PAGE_SIZE as usize) - 1)
}

#[cfg(test)]
mod tests {
    use super::{MAX_INSN_SIZE, PAGE_SIZE, page_base};

    const _: () = assert!(core::mem::size_of::<usize>() == 8);
    const _: () = assert!(PAGE_SIZE == 0x1000);
    const _: () = assert!(PAGE_SIZE == 4096);
    const _: () = assert!(MAX_INSN_SIZE == 15);

    const CONST_BASE_ZERO: usize = page_base(0);
    const CONST_BASE_4095: usize = page_base(4095);
    const CONST_BASE_4096: usize = page_base(4096);
    const CONST_BASE_4097: usize = page_base(4097);
    const CONST_BASE_MAX: usize = page_base(usize::MAX);
    const CONST_BASE_KERNEL: usize = page_base(0xFFFF_F801_2345_6789);
    const CONST_BASE_UPPER_BITS: usize = page_base(0x55AA_0000_0000_0FFF);

    const _: () = assert!(CONST_BASE_ZERO == 0);
    const _: () = assert!(CONST_BASE_4095 == 0);
    const _: () = assert!(CONST_BASE_4096 == 4096);
    const _: () = assert!(CONST_BASE_4097 == 4096);
    const _: () = assert!(CONST_BASE_MAX == 0xFFFF_FFFF_FFFF_F000);
    const _: () = assert!(CONST_BASE_KERNEL == 0xFFFF_F801_2345_6000);
    const _: () = assert!(CONST_BASE_UPPER_BITS == 0x55AA_0000_0000_0000);

    #[test]
    fn constants_match_reference_literals_and_types() {
        let page_size: u64 = PAGE_SIZE;
        let max_insn_size: usize = MAX_INSN_SIZE;

        assert_eq!(page_size, 0x1000_u64);
        assert_eq!(page_size, 4096_u64);
        assert!(page_size.is_power_of_two());
        assert_eq!(page_size.trailing_zeros(), 12);

        assert_eq!(max_insn_size, 15_usize);
        assert_eq!(max_insn_size, 0x0F_usize);
    }

    #[test]
    fn page_base_const_witnesses_match_independent_literals() {
        assert_eq!(CONST_BASE_ZERO, 0x0000_0000_0000_0000);
        assert_eq!(CONST_BASE_4095, 0x0000_0000_0000_0000);
        assert_eq!(CONST_BASE_4096, 0x0000_0000_0000_1000);
        assert_eq!(CONST_BASE_4097, 0x0000_0000_0000_1000);
        assert_eq!(CONST_BASE_MAX, 0xFFFF_FFFF_FFFF_F000);
        assert_eq!(CONST_BASE_KERNEL, 0xFFFF_F801_2345_6000);
        assert_eq!(CONST_BASE_UPPER_BITS, 0x55AA_0000_0000_0000);
    }

    #[test]
    fn page_base_low_page_boundaries() {
        let cases: [(usize, usize); 12] = [
            (0, 0),
            (1, 0),
            (15, 0),
            (2048, 0),
            (4095, 0),
            (4096, 4096),
            (4097, 4096),
            (8191, 4096),
            (8192, 8192),
            (8193, 8192),
            (0x0000_0000_FFFF_FFFF, 0x0000_0000_FFFF_F000),
            (0x0000_0001_0000_0FFF, 0x0000_0001_0000_0000),
        ];

        for (va, expected) in cases {
            assert_eq!(page_base(va), expected, "va={va:#x}");
        }
    }

    #[test]
    fn page_base_max_high_bits_and_reserved_upper_bits() {
        let cases: [(usize, usize); 12] = [
            (usize::MAX, 0xFFFF_FFFF_FFFF_F000),
            (0xFFFF_FFFF_FFFF_F000, 0xFFFF_FFFF_FFFF_F000),
            (0xFFFF_FFFF_FFFF_EFFF, 0xFFFF_FFFF_FFFF_E000),
            (0x8000_0000_0000_0000, 0x8000_0000_0000_0000),
            (0x8000_0000_0000_0FFF, 0x8000_0000_0000_0000),
            (0x0000_7FFF_FFFF_FFFF, 0x0000_7FFF_FFFF_F000),
            (0xFFFF_8000_0000_0000, 0xFFFF_8000_0000_0000),
            (0xFFFF_8000_0000_0001, 0xFFFF_8000_0000_0000),
            (0xFFFF_F801_2345_6789, 0xFFFF_F801_2345_6000),
            (0x0001_0000_0000_0ABC, 0x0001_0000_0000_0000),
            (0x55AA_55AA_DEAD_BEEF, 0x55AA_55AA_DEAD_B000),
            (0xFFFF_0000_0000_0001, 0xFFFF_0000_0000_0000),
        ];

        for (va, expected) in cases {
            assert_eq!(page_base(va), expected, "va={va:#x}");
        }
    }

    #[test]
    fn page_base_bit_walk_all_64_bits() {
        for bit in 0u32..64 {
            let single = 1usize << bit;
            let inverted = !single;

            if bit < 12 {
                assert_eq!(page_base(single), 0, "bit={bit}");
                assert_eq!(
                    page_base(inverted),
                    0xFFFF_FFFF_FFFF_F000,
                    "inverted bit={bit}"
                );
            } else {
                assert_eq!(page_base(single), single, "bit={bit}");
                assert_eq!(
                    page_base(inverted),
                    0xFFFF_FFFF_FFFF_F000 & inverted,
                    "inverted bit={bit}"
                );
            }
        }
    }

    #[test]
    fn page_base_alignment_idempotence_and_multiple_pages() {
        let pages: [usize; 8] = [
            0x0000_0000_0000_0000,
            0x0000_0000_0000_1000,
            0x0000_0000_0000_2000,
            0x0000_0000_0020_0000,
            0x0000_0001_0000_0000,
            0x0000_7FFF_FFFF_F000,
            0xFFFF_F800_0000_0000,
            0xFFFF_FFFF_FFFF_F000,
        ];
        let offsets: [usize; 9] = [0, 1, 2, 15, 16, 0x07FF, 0x0800, 0x0FFE, 0x0FFF];

        for base in pages {
            assert_eq!(page_base(base), base, "aligned base={base:#x}");
            assert_eq!(base % 4096, 0, "base alignment={base:#x}");

            for offset in offsets {
                let va = base + offset;
                let got = page_base(va);
                assert_eq!(got, base, "base={base:#x} offset={offset:#x}");
                assert_eq!(got % 4096, 0, "aligned output for va={va:#x}");
                assert_eq!(got & 0x0FFF, 0, "low 12 bits clear for va={va:#x}");
                assert_eq!(page_base(got), got, "idempotent for va={va:#x}");
                assert_eq!(va - got, offset, "offset recovery for va={va:#x}");
            }
        }

        // Exhaustively verify all 4096 in-page offsets across low and top-of-space pages.
        let full_sweep_pages: [usize; 4] = [
            0x0000_0000_0000_0000,
            0x0000_0000_0000_1000,
            0x0000_0000_0000_2000,
            0xFFFF_FFFF_FFFF_F000,
        ];
        for offset in 0usize..4096 {
            for base in full_sweep_pages {
                let va = base + offset;
                let got = page_base(va);
                assert_eq!(got, base, "base={base:#x} offset={offset:#x}");
                assert_eq!(page_base(got), got, "idempotent base={base:#x}");
            }
        }
    }
}
