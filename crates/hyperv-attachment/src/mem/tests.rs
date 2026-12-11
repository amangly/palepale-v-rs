use super::*;
use core::cell::UnsafeCell;
use shared::identity_map::hva_identity_map_base;
use std::{boxed::Box, vec, vec::Vec};

// Independent indices, deliberately distinct at every level with bit 47 set.
const VA: usize = 0xffff_0000_0000_0000
    | (0x123usize << 39)
    | (0x45usize << 30)
    | (0x67usize << 21)
    | (0x89usize << 12)
    | 0xabc;
const PATH: [(usize, usize); 4] = [(1, 0x123), (2, 0x45), (3, 0x67), (4, 0x89)];

struct PageAlignedArena {
    ptr: *mut u8,
    layout: std::alloc::Layout,
}

impl PageAlignedArena {
    fn zeroed(bytes: usize) -> Self {
        assert!(bytes > 0 && bytes.is_multiple_of(PAGE_SIZE));
        let layout = std::alloc::Layout::from_size_align(bytes, PAGE_SIZE)
            .expect("valid page-aligned layout");
        // SAFETY: `bytes > 0` and `PAGE_SIZE` is a power of two.
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!ptr.is_null(), "synthetic RAM arena allocation failed");
        assert!(ptr.addr().is_multiple_of(PAGE_SIZE));
        Self { ptr, layout }
    }

    fn as_mut_ptr(&self) -> *mut u8 {
        self.ptr
    }

    fn write_u64(&self, byte_offset: usize, value: u64) {
        assert!(byte_offset.is_multiple_of(8));
        assert!(byte_offset + 8 <= self.layout.size());
        // SAFETY: `byte_offset` is 8-byte aligned and strictly within the
        // owned allocation; raw writes preserve `self.ptr`'s root provenance.
        unsafe { self.ptr.add(byte_offset).cast::<u64>().write(value) };
    }

    fn write_bytes(&self, byte_offset: usize, data: &[u8]) {
        assert!(byte_offset + data.len() <= self.layout.size());
        // SAFETY: `[byte_offset..byte_offset + data.len()]` is strictly within
        // the owned allocation and disjoint from `data`.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr.add(byte_offset), data.len());
        }
    }

    fn read_bytes(&self, byte_offset: usize, len: usize) -> Vec<u8> {
        assert!(byte_offset + len <= self.layout.size());
        let mut out = vec![0u8; len];
        // SAFETY: `[byte_offset..byte_offset + len]` is initialized (zeroed on
        // allocation) and strictly within the owned allocation.
        unsafe {
            core::ptr::copy_nonoverlapping(self.ptr.add(byte_offset), out.as_mut_ptr(), len);
        }
        out
    }
}

impl Drop for PageAlignedArena {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `self.layout` via `alloc_zeroed`.
        unsafe { std::alloc::dealloc(self.ptr, self.layout) };
    }
}

struct Ram {
    words: Box<[u64]>,
}

impl Ram {
    fn four_levels() -> Self {
        let mut ram = Self {
            words: vec![0u64; 8 * 512].into_boxed_slice(),
        };
        for (level, &(page, index)) in PATH.iter().enumerate() {
            let address = if level == 3 {
                0x5678_9000
            } else {
                ((page + 1) * 4096) as u64
            };
            ram.set(page, index, address | 1 | (1u64 << 63));
        }
        ram
    }

    fn set(&mut self, page: usize, index: usize, bits: u64) {
        self.words[page * 512 + index] = bits;
    }

    fn map(&self, pa: usize) -> *const u64 {
        if !pa.is_multiple_of(4096) || pa / 8 + 512 > self.words.len() {
            core::ptr::null()
        } else {
            self.words.as_ptr().wrapping_add(pa / 8)
        }
    }

    fn walk(&self, va: usize) -> (u64, Vec<usize>) {
        let mut visited = Vec::new();
        // SAFETY: Every returned pointer is aligned and covers 512 initialized
        // words owned by self; no writes occur during this walk.
        let result = unsafe {
            translate_va_with(Cr3(0x1018), va, |pa| {
                visited.push(pa);
                self.map(pa)
            })
        };
        (result, visited)
    }
}

#[test]
fn translate_4k_uses_every_index_and_ignores_root_flags() {
    let ram = Ram::four_levels();
    for offset in [0, 1, 0xabc, 0xfff] {
        let (address, visited) = ram.walk((VA & !0xfff) | offset);
        assert_eq!(address, 0x5678_9000 | offset as u64);
        assert_eq!(visited, [0x1000, 0x2000, 0x3000, 0x4000]);
    }
    // Selecting a different entry at any level must not reuse the valid path.
    for bit in [39, 30, 21, 12] {
        assert_eq!(ram.walk(VA ^ (1 << bit)).0, 0);
    }

    // Exercise bit 8 (0x100) of every 9-bit table index (bits 47, 38, 29, 20).
    const HIGH_VA: usize = 0xffff_0000_0000_0000
        | (0x123usize << 39)
        | (0x145usize << 30)
        | (0x167usize << 21)
        | (0x189usize << 12)
        | 0xabc;
    const HIGH_PATH: [(usize, usize); 4] = [(1, 0x123), (2, 0x145), (3, 0x167), (4, 0x189)];
    let mut high_ram = Ram {
        words: vec![0u64; 8 * 512].into_boxed_slice(),
    };
    for (level, &(page, index)) in HIGH_PATH.iter().enumerate() {
        let address = if level == 3 {
            0x5678_9000
        } else {
            ((page + 1) * 4096) as u64
        };
        high_ram.set(page, index, address | 1 | (1u64 << 63));
    }
    let (high_pa, high_visited) = high_ram.walk(HIGH_VA);
    assert_eq!(high_pa, 0x5678_9abc);
    assert_eq!(high_visited, [0x1000, 0x2000, 0x3000, 0x4000]);
    for bit in [47, 38, 29, 20] {
        assert_eq!(high_ram.walk(HIGH_VA ^ (1 << bit)).0, 0);
    }
}

#[test]
fn translate_large_pages_preserves_offsets_and_stops_early() {
    for (leaf_level, frame, offset_mask) in [
        (1, 0x0000_1200_0000_0000u64, 0x3fff_ffffusize),
        (2, 0x0000_3456_7800_0000u64, 0x1f_ffffusize),
    ] {
        let mut ram = Ram::four_levels();
        let (page, index) = PATH[leaf_level];
        // PAT, NX and large-page flags must not contaminate the frame address.
        ram.set(page, index, frame | 0x1081 | (1u64 << 63));
        let (address, visited) = ram.walk(VA);
        assert_eq!(address, frame | (VA & offset_mask) as u64);
        assert_eq!(visited.len(), leaf_level + 1);
    }
}

#[test]
fn each_missing_entry_or_mapping_stops_without_deeper_reads() {
    for level in 0..4 {
        let mut ram = Ram::four_levels();
        let (page, index) = PATH[level];
        ram.words[page * 512 + index] &= !1;
        let (address, visited) = ram.walk(VA);
        assert_eq!(address, 0);
        assert_eq!(visited.len(), level + 1);

        let intact = Ram::four_levels();
        let mut visited = Vec::new();
        // SAFETY: Non-null returned mappings are intact aligned RAM tables;
        // the selected missing mapping is null and must never be dereferenced.
        let address = unsafe {
            translate_va_with(Cr3(0x1000), VA, |pa| {
                visited.push(pa);
                if pa == page * 4096 {
                    core::ptr::null()
                } else {
                    intact.map(pa)
                }
            })
        };
        assert_eq!(address, 0);
        assert_eq!(visited.len(), level + 1);
    }
}

#[test]
fn ordinary_tables_require_present_not_write_or_user_bits() {
    for level in 0..4 {
        for flags in [0, 2, 4, 6] {
            let mut ram = Ram::four_levels();
            let (page, index) = PATH[level];
            ram.words[page * 512 + index] = (ram.words[page * 512 + index] & !7) | flags;
            assert_eq!(ram.walk(VA).0, 0);
        }
    }
}

#[test]
fn slat_presence_uses_feature_correct_permissions_at_all_levels() {
    for flags in 0..8u64 {
        let mut ram = Ram::four_levels();
        for &(page, index) in &PATH {
            ram.words[page * 512 + index] = (ram.words[page * 512 + index] & !7) | flags;
        }
        // SAFETY: RAM mappings are live aligned initialized tables without writers.
        let address = unsafe { translate_slat_with(Cr3(0x101e), VA, |pa| ram.map(pa)) };
        let present = if cfg!(feature = "intel") {
            flags != 0
        } else {
            flags & 1 != 0
        };
        assert_eq!(address, if present { 0x5678_9abc } else { 0 });
    }
}

#[test]
fn slat_execute_only_large_leaves_and_physical_zero_sentinel() {
    for (level, frame, mask) in [
        (1, 0x0000_1200_0000_0000u64, 0x3fff_ffffusize),
        (2, 0x0000_3456_7800_0000u64, 0x1f_ffffusize),
    ] {
        let mut ram = Ram::four_levels();
        let (page, index) = PATH[level];
        ram.set(page, index, frame | 0x84);
        // SAFETY: Mappings cover live initialized tables throughout the walk.
        let result = unsafe { translate_slat_with(Cr3(0x1000), VA, |pa| ram.map(pa)) };
        assert_eq!(
            result,
            if cfg!(feature = "intel") {
                frame | (VA & mask) as u64
            } else {
                0
            }
        );
    }
    let mut ram = Ram::four_levels();
    ram.set(4, 0x89, 1);
    assert_eq!(ram.walk(VA & !0xfff).0, 0);
    assert_eq!(ram.walk((VA & !0xfff) | 1).0, 1);
}

#[test]
fn guest_walk_maps_table_pages_through_nonidentity_slat() {
    let mut slat = Ram::four_levels();
    // Separate 2 MiB SLAT leaf: GPA 0..2 MiB -> HPA 2..4 MiB.
    slat.words.fill(0);
    slat.set(1, 0, 0x2001);
    slat.set(2, 0, 0x3001);
    slat.set(3, 0, 0x20_0081);
    let guest = Ram::four_levels();
    let mut mapped = Vec::new();
    // SAFETY: Guest and SLAT arenas are separate live initialized allocations;
    // the nested mapper returns only the corresponding guest table storage.
    let gpa = unsafe {
        translate_va_with(Cr3(0x1000), VA, |table_gpa| {
            let hpa = translate_slat_with(Cr3(0x1000), table_gpa, |pa| slat.map(pa));
            mapped.push((table_gpa, hpa));
            match hpa.checked_sub(0x20_0000) {
                Some(pa) => guest.map(pa as usize),
                None => core::ptr::null(),
            }
        })
    };
    assert_eq!(gpa, 0x5678_9abc);
    assert_eq!(
        mapped,
        [
            (0x1000, 0x20_1000),
            (0x2000, 0x20_2000),
            (0x3000, 0x20_3000),
            (0x4000, 0x20_4000)
        ]
    );
}

#[test]
fn virtual_copy_chunks_at_both_page_boundaries() {
    let source: Vec<u8> = (0..0x4000).map(|i| (i % 251) as u8).collect();
    let mut destination = vec![0xccu8; 0x4000];
    let src_ptr = source.as_ptr();
    let dest_ptr = destination.as_mut_ptr();
    let mut visits = Vec::new();
    // SAFETY: Both complete disjoint allocations cover their requested ranges;
    // raw pointers remain live without intervening conflicting accesses.
    let success = unsafe {
        copy_virt_with(
            Cr3(0x1000),
            0xff0,
            Cr3(0x2000),
            0x1ff8,
            0x1020,
            |root, address| {
                visits.push((root.0, address));
                match root.0 {
                    0x1000 => src_ptr.add(address).cast_mut(),
                    0x2000 => dest_ptr.add(address),
                    _ => panic!("unexpected root"),
                }
            },
        )
    };
    assert!(success);
    assert_eq!(&destination[0x1ff8..0x3018], &source[0xff0..0x2010]);
    assert!(destination[..0x1ff8].iter().all(|&b| b == 0xcc));
    assert!(destination[0x3018..].iter().all(|&b| b == 0xcc));
    assert_eq!(
        visits,
        [
            (0x1000, 0xff0),
            (0x2000, 0x1ff8),
            (0x1000, 0xff8),
            (0x2000, 0x2000),
            (0x1000, 0x1000),
            (0x2000, 0x2008),
            (0x1000, 0x1ff8),
            (0x2000, 0x3000),
            (0x1000, 0x2000),
            (0x2000, 0x3008),
        ]
    );
}

#[test]
fn virtual_copy_missing_mapping_keeps_only_completed_prefix() {
    for failed_call in 0..4 {
        let source = [0xadu8; 32];
        let mut dest = [0xccu8; 32];
        let source_ptr = source.as_ptr();
        let dest_ptr = dest.as_mut_ptr();
        let mut calls = 0;
        // SAFETY: Non-null pointers cover each requested chunk within separate
        // live arrays. The missing mapping is handled before copying that chunk.
        let success = unsafe {
            copy_virt_with(Cr3(1), 0xff0, Cr3(2), 0xff0, 32, |root, address| {
                let call = calls;
                calls += 1;
                if call == failed_call {
                    return core::ptr::null_mut();
                }
                let offset = address - 0xff0;
                if root.0 == 1 {
                    source_ptr.add(offset).cast_mut()
                } else {
                    dest_ptr.add(offset)
                }
            })
        };
        assert!(!success);
        assert_eq!(calls, failed_call + 1);
        assert_eq!(
            &dest[..16],
            &[if failed_call >= 2 { 0xad } else { 0xcc }; 16]
        );
        assert_eq!(&dest[16..], &[0xcc; 16]);
    }
}

#[test]
fn zero_length_copies_never_resolve_or_touch_null() {
    // SAFETY: Empty copies access no storage; the mappers must not be called.
    unsafe {
        assert!(copy_virt_with(
            Cr3(0),
            usize::MAX,
            Cr3(0),
            0,
            0,
            |_, _| panic!("resolved empty copy")
        ));
        assert!(copy_phys_with(0, usize::MAX, 0, |_| panic!(
            "mapped empty copy"
        )));
        assert!(copy_virt(Cr3(0), usize::MAX, Cr3(0), 0, 0));
        assert!(copy_phys(usize::MAX, 0, 0));
    }
}

#[test]
fn physical_copy_uses_exact_chunk_order_and_unsigned_final_cursor() {
    let mut ram = vec![0xccu8; 0x5000];
    for (i, byte) in ram[0xffc..0x100c].iter_mut().enumerate() {
        *byte = i as u8;
    }
    let base = ram.as_mut_ptr();
    let mut visits = Vec::new();
    // SAFETY: All mapped ranges lie in this live allocation, with initialized
    // source and disjoint exclusive destination bytes; no reborrows during copy.
    let success = unsafe {
        copy_phys_with(0xffc, 0x2ffa, 16, |pa| {
            visits.push(pa);
            base.add(pa)
        })
    };
    assert!(success);
    assert_eq!(&ram[0x2ffa..0x300a], &(0u8..16).collect::<Vec<_>>());
    assert_eq!(visits, [0xffc, 0x2ffa, 0x1000, 0x2ffe, 0x1002, 0x3000]);
    assert_eq!(ram[0x2ff9], 0xcc);
    assert_eq!(ram[0x300a], 0xcc);

    let source = [0x5au8; 8];
    let mut dest = [0u8; 8];
    let sp = source.as_ptr();
    let dp = dest.as_mut_ptr();
    // SAFETY: The abstract final virtual byte can be usize::MAX; both returned
    // pointers are valid separate eight-byte allocations, with no next access.
    assert!(unsafe {
        copy_virt_with(Cr3(1), usize::MAX - 7, Cr3(2), 0, 8, |root, _| {
            if root.0 == 1 { sp.cast_mut() } else { dp }
        })
    });
    assert_eq!(dest, source);

    // Symmetric final virtual byte wrap at usize::MAX on the destination cursor.
    let mut dest_wrap = [0u8; 8];
    let sp2 = source.as_ptr();
    let dwp = dest_wrap.as_mut_ptr();
    let mut dest_wrap_visits = Vec::new();
    // SAFETY: The abstract final destination virtual byte can be usize::MAX; both
    // returned pointers cover disjoint 8-byte allocations, with no post-wrap access.
    assert!(unsafe {
        copy_virt_with(Cr3(1), 0, Cr3(2), usize::MAX - 7, 8, |root, addr| {
            dest_wrap_visits.push((root.0, addr));
            if root.0 == 1 { sp2.cast_mut() } else { dwp }
        })
    });
    assert_eq!(dest_wrap, source);
    assert_eq!(dest_wrap_visits, [(1, 0), (2, usize::MAX - 7)]);
}

#[test]
fn slat_presence_is_enforced_per_level_and_for_large_leaves_without_deeper_reads() {
    for level in 0..4 {
        for flags in 0..8u64 {
            let mut ram = Ram::four_levels();
            for &(page, index) in &PATH {
                ram.words[page * 512 + index] = (ram.words[page * 512 + index] & !7) | 7;
            }
            let (page, index) = PATH[level];
            ram.words[page * 512 + index] = (ram.words[page * 512 + index] & !7) | flags;
            let mut visited = Vec::new();
            // SAFETY: RAM mappings are live aligned initialized tables without writers.
            let address = unsafe {
                translate_slat_with(Cr3(0x101e), VA, |pa| {
                    visited.push(pa);
                    ram.map(pa)
                })
            };
            let present = if cfg!(feature = "intel") {
                flags != 0
            } else {
                flags & 1 != 0
            };
            assert_eq!(address, if present { 0x5678_9abc } else { 0 });
            assert_eq!(visited.len(), if present { 4 } else { level + 1 });
        }

        // Non-R/W/X flags (bit 10 user_mode_execute, bit 7 large_page, bit 63) must never
        // satisfy SLAT presence when bits [2:0] are all zero.
        let mut ram = Ram::four_levels();
        for &(page, index) in &PATH {
            ram.words[page * 512 + index] = (ram.words[page * 512 + index] & !7) | 7;
        }
        let (page, index) = PATH[level];
        ram.words[page * 512 + index] = (ram.words[page * 512 + index] & !7) | 0x480 | (1u64 << 63);
        let mut visited = Vec::new();
        // SAFETY: RAM mappings are live aligned initialized tables without writers.
        let address = unsafe {
            translate_slat_with(Cr3(0x1000), VA, |pa| {
                visited.push(pa);
                ram.map(pa)
            })
        };
        assert_eq!(address, 0);
        assert_eq!(visited.len(), level + 1);
    }

    // Check every R/W/X combination on 1 GiB and 2 MiB SLAT leaves with valid RWX upper levels.
    for (leaf_level, frame, mask) in [
        (1, 0x0000_1200_0000_0000u64, 0x3fff_ffffusize),
        (2, 0x0000_3456_7800_0000u64, 0x1f_ffffusize),
    ] {
        for flags in 0..8u64 {
            let mut ram = Ram::four_levels();
            for &(page, index) in &PATH {
                ram.words[page * 512 + index] = (ram.words[page * 512 + index] & !7) | 7;
            }
            let (page, index) = PATH[leaf_level];
            ram.set(page, index, frame | 0x80 | flags);
            let mut visited = Vec::new();
            // SAFETY: RAM mappings are live aligned initialized tables without writers.
            let result = unsafe {
                translate_slat_with(Cr3(0x1000), VA, |pa| {
                    visited.push(pa);
                    ram.map(pa)
                })
            };
            let present = if cfg!(feature = "intel") {
                flags != 0
            } else {
                flags & 1 != 0
            };
            assert_eq!(
                result,
                if present {
                    frame | (VA & mask) as u64
                } else {
                    0
                }
            );
            assert_eq!(visited.len(), leaf_level + 1);
        }
    }
}

#[test]
fn ordinary_large_leaves_require_present_and_pml4e_pte_bit7_are_not_large_pages() {
    for (leaf_level, frame) in [(1, 0x0000_1200_0000_0000u64), (2, 0x0000_3456_7800_0000u64)] {
        for flags in [0u64, 2, 4, 6] {
            let mut ram = Ram::four_levels();
            let (page, index) = PATH[leaf_level];
            ram.set(page, index, frame | 0x80 | flags);
            let (address, visited) = ram.walk(VA);
            assert_eq!(address, 0);
            assert_eq!(visited.len(), leaf_level + 1);
        }
    }

    // Bit 7 on PML4E (MBZ) and PTE (PAT) must not terminate the walk early or corrupt PA.
    let mut ram = Ram::four_levels();
    ram.words[PATH[0].0 * 512 + PATH[0].1] |= 0x80;
    ram.words[PATH[3].0 * 512 + PATH[3].1] |= 0x80;
    let (ordinary_pa, ordinary_visited) = ram.walk(VA);
    assert_eq!(ordinary_pa, 0x5678_9abc);
    assert_eq!(ordinary_visited, [0x1000, 0x2000, 0x3000, 0x4000]);

    let mut slat_visited = Vec::new();
    // SAFETY: RAM mappings are live aligned initialized tables without writers.
    let slat_pa = unsafe {
        translate_slat_with(Cr3(0x1000), VA, |pa| {
            slat_visited.push(pa);
            ram.map(pa)
        })
    };
    assert_eq!(slat_pa, 0x5678_9abc);
    assert_eq!(slat_visited, [0x1000, 0x2000, 0x3000, 0x4000]);
}

#[test]
fn address_widths_preserve_48bit_frames_and_mask_non_pfn_bits() {
    const TABLE_PAS: [usize; 4] = [
        0x0000_ffff_ffff_f000,
        0x0000_8000_0000_1000,
        0x0000_abcd_ef01_2000,
        0x0000_fedc_ba98_7000,
    ];
    let mut tables: [Box<[u64]>; 4] = [
        vec![0u64; 512].into_boxed_slice(),
        vec![0u64; 512].into_boxed_slice(),
        vec![0u64; 512].into_boxed_slice(),
        vec![0u64; 512].into_boxed_slice(),
    ];
    // Contaminate every table entry and CR3 with all bits outside [47:12] (including [63:48]).
    let cr3 = Cr3(0xffff_0000_0000_0fff | TABLE_PAS[0] as u64);
    tables[0][PATH[0].1] = 0xffff_0000_0000_0f7f | TABLE_PAS[1] as u64;
    tables[1][PATH[1].1] = 0xffff_0000_0000_0f7f | TABLE_PAS[2] as u64;
    tables[2][PATH[2].1] = 0xffff_0000_0000_0f7f | TABLE_PAS[3] as u64;
    tables[3][PATH[3].1] = u64::MAX;

    let map_48 = |tables: &[Box<[u64]>; 4], pa: usize| -> *const u64 {
        for (i, &table_pa) in TABLE_PAS.iter().enumerate() {
            if pa == table_pa {
                return tables[i].as_ptr();
            }
        }
        core::ptr::null()
    };

    for va in [
        VA & 0x0000_ffff_ffff_ffff,
        VA | 0xffff_0000_0000_0000,
        (VA & 0x0000_ffff_ffff_ffff) | 0xa55a_0000_0000_0000,
    ] {
        let mut visited = Vec::new();
        // SAFETY: Each matched 48-bit table PA maps to a live 512-entry aligned slice.
        let pa = unsafe {
            translate_va_with(cr3, va, |table_pa| {
                visited.push(table_pa);
                map_48(&tables, table_pa)
            })
        };
        assert_eq!(pa, 0x0000_ffff_ffff_f000 | (va & 0xfff) as u64);
        assert_eq!(visited, TABLE_PAS);

        // SAFETY: Same live 512-entry slices; SLAT walk must mask identically.
        let slat_pa = unsafe { translate_slat_with(cr3, va, |table_pa| map_48(&tables, table_pa)) };
        assert_eq!(slat_pa, pa);
    }

    // 2 MiB leaf with all reserved bits [20:12] and high bits [63:48] set.
    tables[2][PATH[2].1] = u64::MAX;
    let mut visited_2m = Vec::new();
    // SAFETY: Each matched 48-bit table PA maps to a live 512-entry aligned slice.
    let pa_2m = unsafe {
        translate_va_with(cr3, VA, |table_pa| {
            visited_2m.push(table_pa);
            map_48(&tables, table_pa)
        })
    };
    assert_eq!(pa_2m, 0x0000_ffff_ffe0_0000 | (VA & 0x1f_ffff) as u64);
    assert_eq!(visited_2m, &TABLE_PAS[..3]);

    let mut slat_visited_2m = Vec::new();
    // SAFETY: Same live 512-entry slices; SLAT 2 MiB leaf must mask identically.
    let slat_pa_2m = unsafe {
        translate_slat_with(cr3, VA, |table_pa| {
            slat_visited_2m.push(table_pa);
            map_48(&tables, table_pa)
        })
    };
    assert_eq!(slat_pa_2m, pa_2m);
    assert_eq!(slat_visited_2m, &TABLE_PAS[..3]);

    // 1 GiB leaf with all reserved bits [29:12] and high bits [63:48] set.
    tables[1][PATH[1].1] = u64::MAX;
    let mut visited_1g = Vec::new();
    // SAFETY: Each matched 48-bit table PA maps to a live 512-entry aligned slice.
    let pa_1g = unsafe {
        translate_va_with(cr3, VA, |table_pa| {
            visited_1g.push(table_pa);
            map_48(&tables, table_pa)
        })
    };
    assert_eq!(pa_1g, 0x0000_ffff_c000_0000 | (VA & 0x3fff_ffff) as u64);
    assert_eq!(visited_1g, &TABLE_PAS[..2]);

    let mut slat_visited_1g = Vec::new();
    // SAFETY: Same live 512-entry slices; SLAT 1 GiB leaf must mask identically.
    let slat_pa_1g = unsafe {
        translate_slat_with(cr3, VA, |table_pa| {
            slat_visited_1g.push(table_pa);
            map_48(&tables, table_pa)
        })
    };
    assert_eq!(slat_pa_1g, pa_1g);
    assert_eq!(slat_visited_1g, &TABLE_PAS[..2]);
}

#[test]
fn volatile_table_reads_fetch_once_and_observe_raw_mutations() {
    let ram = Box::new(UnsafeCell::new([0u64; 8 * 512]));
    let base = ram.get().cast::<u64>();
    let entries: [u64; 4] = [
        0x2001 | (1u64 << 63),
        0x3001 | (1u64 << 63),
        0x4001 | (1u64 << 63),
        0x5678_9001 | (1u64 << 63),
    ];
    for (level, &(page, index)) in PATH.iter().enumerate() {
        // SAFETY: `page * 512 + index < 8 * 512`; `base` owns mutable UnsafeCell provenance.
        unsafe { base.add(page * 512 + index).write(entries[level]) };
    }

    // Mutate each parent entry immediately after it has been read, when mapping the child.
    // This verifies no live Rust reference aliases across `map_pa` under Miri, no
    // post-callback re-read of the parent entry occurs, and subsequent walks observe raw
    // writes. (`read_volatile` instruction selection and pre-callback single-fetch remain
    // source/codegen invariants.)
    // SAFETY: All mapped tables and raw entry updates share `base`'s single UnsafeCell provenance.
    let first = unsafe {
        translate_va_with(Cr3(0x1000), VA, |pa| {
            if pa == 0x2000 {
                base.add(PATH[0].0 * 512 + PATH[0].1).write(0);
            } else if pa == 0x3000 {
                base.add(PATH[1].0 * 512 + PATH[1].1).write(0);
            } else if pa == 0x4000 {
                base.add(PATH[2].0 * 512 + PATH[2].1).write(0);
            }
            base.add(pa / 8).cast_const()
        })
    };
    assert_eq!(first, 0x5678_9abc);

    // Subsequent walks must observe each wiped entry and restore progressively.
    for restore_level in 0..3 {
        let mut visited = Vec::new();
        // SAFETY: `base` covers 8 aligned 512-entry tables with no conflicting references.
        let address = unsafe {
            translate_va_with(Cr3(0x1000), VA, |pa| {
                visited.push(pa);
                base.add(pa / 8).cast_const()
            })
        };
        assert_eq!(address, 0);
        assert_eq!(visited.len(), restore_level + 1);

        let (page, index) = PATH[restore_level];
        // SAFETY: Entry offset is in bounds of `ram` and no walk is active.
        unsafe { base.add(page * 512 + index).write(entries[restore_level]) };
    }

    // SAFETY: All four entries are restored; `base` remains valid for all 8 tables.
    let restored =
        unsafe { translate_va_with(Cr3(0x1000), VA, |pa| base.add(pa / 8).cast_const()) };
    assert_eq!(restored, 0x5678_9abc);
}

#[test]
fn physical_copy_missing_mapping_keeps_only_completed_prefix() {
    for failed_call in 0..4 {
        let source = [0x5bu8; 32];
        let mut dest = [0xccu8; 32];
        let source_ptr = source.as_ptr();
        let dest_ptr = dest.as_mut_ptr();
        let mut calls = 0;
        // SAFETY: Non-null pointers cover each requested chunk within separate
        // live arrays. The missing mapping is handled before copying that chunk.
        let success = unsafe {
            copy_phys_with(0xff0, 0x1ff0, 32, |pa| {
                let call = calls;
                calls += 1;
                if call == failed_call {
                    return core::ptr::null_mut();
                }
                if pa < 0x1ff0 {
                    source_ptr.add(pa - 0xff0).cast_mut()
                } else {
                    dest_ptr.add(pa - 0x1ff0)
                }
            })
        };
        assert!(!success);
        assert_eq!(calls, failed_call + 1);
        assert_eq!(
            &dest[..16],
            &[if failed_call >= 2 { 0x5b } else { 0xcc }; 16]
        );
        assert_eq!(&dest[16..], &[0xcc; 16]);
    }

    // Wrapped physical addresses resolving to identity-map null must fail cleanly without deref.
    let wrap_to_null = 0usize.wrapping_sub(hva_identity_map_base());
    let mut live = [0x42u8; 16];
    let live_pa = phys_for_map(live.as_mut_ptr());
    // SAFETY: `map_phys(wrap_to_null)` is null while `live_pa` resolves to the live
    // initialized `live` buffer with exposed provenance; `copy_phys` returns false
    // before dereferencing either pointer.
    assert!(!unsafe { copy_phys(wrap_to_null, live_pa, 1) });
    assert!(!unsafe { copy_phys(live_pa, wrap_to_null, 1) });
    assert_eq!(live, [0x42u8; 16]);
}

#[test]
fn physical_copy_identity_map_round_trip_and_boundary_cases() {
    let source_arena = PageAlignedArena::zeroed(0x3000);
    let dest_arena = PageAlignedArena::zeroed(0x3000);
    let source_pattern: Vec<u8> = (0..0x3000).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
    let dest_fill = vec![0xaau8; 0x3000];
    source_arena.write_bytes(0, &source_pattern);
    dest_arena.write_bytes(0, &dest_fill);
    // SAFETY: Both arenas are 4 KiB-aligned (`addr % PAGE_SIZE == 0`), so offsets `0xfe8`
    // and `0xff4` deterministically exercise page boundaries inside `0x3000` bytes.
    let src_pa = phys_for_map(unsafe { source_arena.as_mut_ptr().add(0xfe8) });
    let dest_pa = phys_for_map(unsafe { dest_arena.as_mut_ptr().add(0xff4) });
    assert_eq!(src_pa & PAGE_MASK, 0xfe8);
    assert_eq!(dest_pa & PAGE_MASK, 0xff4);
    let copy_size = 0x2008usize;
    assert!(
        src_pa.checked_add(copy_size - 1).is_some(),
        "derived source PA must not wrap mid-span"
    );
    assert!(
        dest_pa.checked_add(copy_size - 1).is_some(),
        "derived destination PA must not wrap mid-span"
    );
    // SAFETY: `phys_for_map` exposed provenance for the live disjoint `source_arena` and
    // `dest_arena` allocations, neither derived PA wraps mid-span, and neither arena is
    // accessed until `copy_phys` finishes.
    assert!(unsafe { copy_phys(src_pa, dest_pa, copy_size as u64) });
    let dest_after = dest_arena.read_bytes(0, 0x3000);
    assert_eq!(&dest_after[0xff4..0x2ffc], &source_pattern[0xfe8..0x2ff0]);
    assert!(dest_after[..0xff4].iter().all(|&b| b == 0xaa));
    assert!(dest_after[0x2ffc..].iter().all(|&b| b == 0xaa));

    // Exact whole-page aligned physical copy across two full 4 KiB pages.
    let mut ram = vec![0xeeu8; 0x5000];
    for (i, byte) in ram[0x1000..0x3000].iter_mut().enumerate() {
        *byte = ((i * 17 + 3) & 0xff) as u8;
    }
    let base = ram.as_mut_ptr();
    let mut visits = Vec::new();
    // SAFETY: Source `[0x1000..0x3000]` and dest `[0x3000..0x5000]` are disjoint inside `ram`.
    let aligned_ok = unsafe {
        copy_phys_with(0x1000, 0x3000, 0x2000, |pa| {
            visits.push(pa);
            base.add(pa)
        })
    };
    assert!(aligned_ok);
    assert_eq!(visits, [0x1000, 0x3000, 0x2000, 0x4000]);
    assert_eq!(&ram[0x3000..0x5000], &ram[0x1000..0x3000]);
    assert!(ram[..0x1000].iter().all(|&b| b == 0xee));

    // Unsigned final cursor wrap at `usize::MAX` for both source and destination.
    for (src_addr, dest_addr) in [(usize::MAX - 7, 0usize), (0usize, usize::MAX - 7)] {
        let src_bytes = [0x3cu8; 8];
        let mut dst_bytes = [0u8; 8];
        let sp = src_bytes.as_ptr();
        let dp = dst_bytes.as_mut_ptr();
        // SAFETY: Both returned pointers cover disjoint 8-byte allocations; the wrapped
        // post-final cursor is never mapped or dereferenced.
        assert!(unsafe {
            copy_phys_with(src_addr, dest_addr, 8, |pa| {
                if pa == src_addr { sp.cast_mut() } else { dp }
            })
        });
        assert_eq!(dst_bytes, src_bytes);
    }
}

#[test]
fn identity_map_translate_va_and_translate_slat_wrappers() {
    assert!(map::test_override::base().is_none());
    let arena = PageAlignedArena::zeroed(8 * PAGE_SIZE);
    let write_four_levels = |flags: u64| {
        for (level, &(page, index)) in PATH.iter().enumerate() {
            let address = if level == 3 {
                0x5678_9000u64
            } else {
                ((page + 1) * PAGE_SIZE) as u64
            };
            arena.write_u64(page * PAGE_SIZE + index * 8, address | flags | (1u64 << 63));
        }
    };

    let run = || {
        // Real `translate_va` across 4 KiB leaves with root flags set.
        write_four_levels(1);
        for offset in [0usize, 1, 0xabc, 0xfff] {
            // SAFETY: Synthetic arena maps pages 1..=4 with aligned initialized tables.
            let pa = unsafe { translate_va(Cr3(0x1018), (VA & !0xfff) | offset) };
            assert_eq!(pa, 0x5678_9000 | offset as u64);
        }
        for bit in [47, 39, 30, 21, 12] {
            // SAFETY: All zeroed table entries stop cleanly at non-present.
            assert_eq!(unsafe { translate_va(Cr3(0x1018), VA ^ (1 << bit)) }, 0);
        }

        // Non-present entry at every level stops cleanly via real `translate_va`.
        for level in 0..4 {
            write_four_levels(1);
            let (page, index) = PATH[level];
            arena.write_u64(page * PAGE_SIZE + index * 8, 0);
            // SAFETY: Synthetic arena maps all reached tables.
            assert_eq!(unsafe { translate_va(Cr3(0x1018), VA) }, 0);
        }

        // Real `translate_va` 2 MiB leaf (present vs non-present W|X).
        write_four_levels(1);
        let frame_2m = 0x0000_3456_7800_0000u64;
        arena.write_u64(
            PATH[2].0 * PAGE_SIZE + PATH[2].1 * 8,
            frame_2m | 0x1081 | (1u64 << 63),
        );
        // SAFETY: Synthetic arena maps PML4/PDPT/PD; walk terminates at 2 MiB leaf.
        assert_eq!(
            unsafe { translate_va(Cr3(0x1018), VA) },
            frame_2m | (VA & 0x1f_ffff) as u64
        );
        arena.write_u64(PATH[2].0 * PAGE_SIZE + PATH[2].1 * 8, frame_2m | 0x86);
        // SAFETY: Ordinary tables require bit 0 Present even under `--features intel`.
        assert_eq!(unsafe { translate_va(Cr3(0x1018), VA) }, 0);

        // Real `translate_va` 1 GiB leaf (present vs non-present execute-only).
        write_four_levels(1);
        let frame_1g = 0x0000_1200_0000_0000u64;
        arena.write_u64(
            PATH[1].0 * PAGE_SIZE + PATH[1].1 * 8,
            frame_1g | 0x1081 | (1u64 << 63),
        );
        // SAFETY: Synthetic arena maps PML4/PDPT; walk terminates at 1 GiB leaf.
        assert_eq!(
            unsafe { translate_va(Cr3(0x1018), VA) },
            frame_1g | (VA & 0x3fff_ffff) as u64
        );
        arena.write_u64(PATH[1].0 * PAGE_SIZE + PATH[1].1 * 8, frame_1g | 0x84);
        // SAFETY: Ordinary tables require bit 0 Present even under `--features intel`.
        assert_eq!(unsafe { translate_va(Cr3(0x1018), VA) }, 0);

        // Real `translate_slat` 4 KiB leaf permission sweep + all-level execute-only + non-RWX.
        for flags in 0..8u64 {
            write_four_levels(7);
            arena.write_u64(
                PATH[3].0 * PAGE_SIZE + PATH[3].1 * 8,
                0x5678_9000 | flags | (1u64 << 63),
            );
            let expected_present = if cfg!(feature = "intel") {
                flags != 0
            } else {
                flags & 1 != 0
            };
            // SAFETY: Synthetic arena maps all four SLAT levels.
            let pa = unsafe { translate_slat(Cr3(0x101e), VA) };
            assert_eq!(pa, if expected_present { 0x5678_9abc } else { 0 });
        }

        write_four_levels(4);
        // SAFETY: Execute-only SLAT entries across all four levels.
        assert_eq!(
            unsafe { translate_slat(Cr3(0x1000), VA) },
            if cfg!(feature = "intel") {
                0x5678_9abc
            } else {
                0
            }
        );

        write_four_levels(7);
        arena.write_u64(
            PATH[3].0 * PAGE_SIZE + PATH[3].1 * 8,
            0x5678_9000 | 0x480 | (1u64 << 63),
        );
        // SAFETY: Non-RWX bits alone must not satisfy SLAT presence.
        assert_eq!(unsafe { translate_slat(Cr3(0x1000), VA) }, 0);

        // Real `translate_slat` 1 GiB and 2 MiB leaves (execute-only 0x84, present 0x81, absent 0x80).
        for (level, frame, mask) in [
            (1, frame_1g, 0x3fff_ffffusize),
            (2, frame_2m, 0x1f_ffffusize),
        ] {
            write_four_levels(7);
            arena.write_u64(PATH[level].0 * PAGE_SIZE + PATH[level].1 * 8, frame | 0x84);
            // SAFETY: Synthetic arena maps upper SLAT tables through `level`.
            assert_eq!(
                unsafe { translate_slat(Cr3(0x1000), VA) },
                if cfg!(feature = "intel") {
                    frame | (VA & mask) as u64
                } else {
                    0
                }
            );

            arena.write_u64(PATH[level].0 * PAGE_SIZE + PATH[level].1 * 8, frame | 0x81);
            // SAFETY: Bit 0 is present in both Intel EPT and AMD NPT.
            assert_eq!(
                unsafe { translate_slat(Cr3(0x1000), VA) },
                frame | (VA & mask) as u64
            );

            arena.write_u64(PATH[level].0 * PAGE_SIZE + PATH[level].1 * 8, frame | 0x80);
            // SAFETY: Large leaf with no R/W/X bits is non-present on both platforms.
            assert_eq!(unsafe { translate_slat(Cr3(0x1000), VA) }, 0);
        }
    };

    // SAFETY: `arena` is 4 KiB-aligned, covers 8 initialized pages, and outlives `run`.
    unsafe { map::test_override::with_identity_map(arena.as_mut_ptr(), run) };
    assert!(map::test_override::base().is_none());
}

#[test]
fn identity_map_copy_virt_wrapper_multipage_and_partial_failure() {
    assert!(map::test_override::base().is_none());
    let arena = PageAlignedArena::zeroed(16 * PAGE_SIZE);

    // Source CR3 tree: pages 1..=4; maps VA 0x0000 -> PA 0xb000, 0x1000 -> 0x9000, 0x2000 -> 0xa000.
    let src_cr3 = Cr3(0x1018);
    arena.write_u64(0x1000, 0x2001);
    arena.write_u64(0x2000, 0x3001);
    arena.write_u64(0x3000, 0x4001);
    arena.write_u64(0x4000, 0xb001);
    arena.write_u64(0x4000 + 8, 0x9001);
    arena.write_u64(0x4000 + 16, 0xa001);

    // Dest CR3 tree: pages 5..=8; maps VA 0x1000 -> PA 0xe000, 0x2000 -> 0xc000, 0x3000 -> 0xd000.
    let dest_cr3 = Cr3(0x5018);
    arena.write_u64(0x5000, 0x6001);
    arena.write_u64(0x6000, 0x7001);
    arena.write_u64(0x7000, 0x8001);
    arena.write_u64(0x8000 + 8, 0xe001);
    arena.write_u64(0x8000 + 16, 0xc001);
    arena.write_u64(0x8000 + 24, 0xd001);

    let src_p0: Vec<u8> = (0..PAGE_SIZE).map(|i| ((i * 7 + 1) & 0xff) as u8).collect();
    let src_p1: Vec<u8> = (0..PAGE_SIZE)
        .map(|i| ((i * 13 + 3) & 0xff) as u8)
        .collect();
    let src_p2: Vec<u8> = (0..PAGE_SIZE)
        .map(|i| ((i * 29 + 5) & 0xff) as u8)
        .collect();
    arena.write_bytes(0xb000, &src_p0);
    arena.write_bytes(0x9000, &src_p1);
    arena.write_bytes(0xa000, &src_p2);

    let fill_dest = |byte: u8| {
        let fill = vec![byte; PAGE_SIZE];
        arena.write_bytes(0xe000, &fill);
        arena.write_bytes(0xc000, &fill);
        arena.write_bytes(0xd000, &fill);
    };

    let run = || {
        // Full multi-page asymmetric-offset copy through real `copy_virt`.
        fill_dest(0xcc);
        // SAFETY: Both table trees and all six mapped data pages are live and disjoint in `arena`.
        assert!(unsafe { copy_virt(src_cr3, 0xff0, dest_cr3, 0x1ff8, 0x1020) });

        let mut expected = Vec::with_capacity(0x1020);
        expected.extend_from_slice(&src_p0[0xff0..PAGE_SIZE]);
        expected.extend_from_slice(&src_p1);
        expected.extend_from_slice(&src_p2[..0x10]);

        assert_eq!(arena.read_bytes(0xeff8, 0x08), &expected[..0x08]);
        assert_eq!(arena.read_bytes(0xc000, PAGE_SIZE), &expected[0x08..0x1008]);
        assert_eq!(arena.read_bytes(0xd000, 0x18), &expected[0x1008..0x1020]);
        assert!(arena.read_bytes(0xe000, 0xff8).iter().all(|&b| b == 0xcc));
        assert!(arena.read_bytes(0xd018, 0xfe8).iter().all(|&b| b == 0xcc));

        // Real `copy_phys` through the same remapped synthetic identity map.
        // SAFETY: `[0x9010..0x9090]` and `[0xf020..0xf0a0]` are disjoint inside `arena`.
        assert!(unsafe { copy_phys(0x9010, 0xf020, 0x80) });
        assert_eq!(arena.read_bytes(0xf020, 0x80), &src_p1[0x10..0x90]);

        // Unmapped initial source page aborts before writing destination.
        fill_dest(0xbb);
        // SAFETY: Source VA `0x4000` has a zero PTE, so `copy_virt` returns false before copying.
        assert!(!unsafe { copy_virt(src_cr3, 0x4000, dest_cr3, 0x1ff8, 8) });
        assert!(
            arena
                .read_bytes(0xe000, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xbb)
        );

        // Unmapped second destination page preserves only the completed 8-byte prefix.
        fill_dest(0xdd);
        arena.write_u64(0x8000 + 16, 0);
        // SAFETY: First chunk is valid and disjoint; second chunk aborts on null dest translation.
        assert!(!unsafe { copy_virt(src_cr3, 0xff0, dest_cr3, 0x1ff8, 0x20) });
        assert_eq!(arena.read_bytes(0xeff8, 0x08), &src_p0[0xff0..0xff8]);
        assert!(arena.read_bytes(0xe000, 0xff8).iter().all(|&b| b == 0xdd));
        assert!(
            arena
                .read_bytes(0xc000, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xdd)
        );

        // Restore dest PTE 2 and unmap second source page: preserves completed 16-byte prefix.
        arena.write_u64(0x8000 + 16, 0xc001);
        arena.write_u64(0x4000 + 8, 0);
        fill_dest(0xee);
        // SAFETY: First two 8-byte chunks are valid and disjoint; third chunk aborts on null src.
        assert!(!unsafe { copy_virt(src_cr3, 0xff0, dest_cr3, 0x1ff8, 0x20) });
        assert_eq!(arena.read_bytes(0xeff8, 0x08), &src_p0[0xff0..0xff8]);
        assert_eq!(arena.read_bytes(0xc000, 0x08), &src_p0[0xff8..PAGE_SIZE]);
        assert!(
            arena
                .read_bytes(0xc008, PAGE_SIZE - 8)
                .iter()
                .all(|&b| b == 0xee)
        );
    };

    // SAFETY: `arena` is 4 KiB-aligned, covers 16 initialized pages, and outlives `run`.
    unsafe { map::test_override::with_identity_map(arena.as_mut_ptr(), run) };
    assert!(map::test_override::base().is_none());
}

#[test]
fn physical_copy_overlap_per_chunk_and_cross_page_semantics() {
    assert!(map::test_override::base().is_none());
    let arena = PageAlignedArena::zeroed(4 * PAGE_SIZE);

    let a: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let b: [u8; 8] = [0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10];
    let c: [u8; 8] = [0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18];
    let d: [u8; 8] = [0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20];

    let p: [u8; 4] = [0x10, 0x11, 0x12, 0x13];
    let q: [u8; 4] = [0x20, 0x21, 0x22, 0x23];
    let r: [u8; 4] = [0x30, 0x31, 0x32, 0x33];
    let s: [u8; 4] = [0x40, 0x41, 0x42, 0x43];
    let t: [u8; 4] = [0x50, 0x51, 0x52, 0x53];
    let u: [u8; 4] = [0x60, 0x61, 0x62, 0x63];

    let run = || {
        // Same-address overlap (intra-page and cross-page).
        let pattern: Vec<u8> = (0..0x1080).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
        arena.write_bytes(0x1000, &pattern);
        // SAFETY: Both cursors address the same live initialized range inside `arena`.
        assert!(unsafe { copy_phys(0x1020, 0x1020, 0x20) });
        // SAFETY: Both cursors address the same cross-page range inside `arena`.
        assert!(unsafe { copy_phys(0x1fe0, 0x1fe0, 0x60) });
        assert_eq!(arena.read_bytes(0x1000, 0x1080), pattern);

        // Intra-chunk left overlap (`dest < src < dest + chunk`).
        let orig_left: Vec<u8> = (0x20u8..0x30).collect();
        arena.write_bytes(0x0100, &[0xee; 0x30]);
        arena.write_bytes(0x010c, &orig_left);
        // SAFETY: Intra-page left overlap within `arena`'s single raw allocation.
        assert!(unsafe { copy_phys(0x010c, 0x0108, 16) });
        assert_eq!(arena.read_bytes(0x0100, 8), [0xee; 8]);
        assert_eq!(arena.read_bytes(0x0108, 16), orig_left);
        assert_eq!(arena.read_bytes(0x0118, 4), &orig_left[12..16]);
        assert_eq!(arena.read_bytes(0x011c, 0x14), [0xee; 0x14]);

        // Intra-chunk right overlap (`src < dest < src + chunk`): per `PORTING.md`
        // §5 #33, each chunk uses temporary-snapshot `ptr::copy`, not forward byte smear.
        let orig_right: Vec<u8> = (0x40u8..0x50).collect();
        arena.write_bytes(0x0200, &[0xdd; 0x30]);
        arena.write_bytes(0x0208, &orig_right);
        // SAFETY: Intra-page right overlap within `arena`'s single raw allocation.
        assert!(unsafe { copy_phys(0x0208, 0x020b, 16) });
        assert_eq!(arena.read_bytes(0x0200, 8), [0xdd; 8]);
        assert_eq!(arena.read_bytes(0x0208, 3), &orig_right[..3]);
        let shifted_right = arena.read_bytes(0x020b, 16);
        assert_eq!(shifted_right, orig_right);
        let forward_smear: Vec<u8> = (0..16).map(|i| orig_right[i % 3]).collect();
        assert_ne!(shifted_right, forward_smear);
        assert_eq!(arena.read_bytes(0x021b, 0x15), [0xdd; 0x15]);

        // Cross-page right overlap distinguishing ascending per-chunk `ptr::copy`
        // from whole-range `memmove`: chunks are `[0x1ff0->0x1ff8]`, `[0x1ff8->0x2000]`,
        // `[0x2000->0x2008]`, so earlier chunk writes propagate into later chunks.
        arena.write_bytes(0x1fe0, &[0xaa; 0x40]);
        arena.write_bytes(0x1ff0, &[a.as_slice(), b.as_slice(), c.as_slice()].concat());
        // SAFETY: Cross-page overlapping range inside `arena`'s single raw allocation.
        assert!(unsafe { copy_phys(0x1ff0, 0x1ff8, 0x18) });
        let actual_cross = arena.read_bytes(0x1ff0, 0x20);
        let expected_per_chunk = [a.as_slice(), a.as_slice(), a.as_slice(), a.as_slice()].concat();
        let whole_range_memmove = [a.as_slice(), a.as_slice(), b.as_slice(), c.as_slice()].concat();
        assert_eq!(actual_cross, expected_per_chunk);
        assert_ne!(actual_cross, whole_range_memmove);
        assert_eq!(arena.read_bytes(0x1fe0, 0x10), [0xaa; 0x10]);
        assert_eq!(arena.read_bytes(0x2010, 0x10), [0xaa; 0x10]);

        // Mixed intra-chunk right overlap + cross-page overlap (`0x2ff0 -> 0x2ff4`, 0x18 bytes):
        // Chunk 1 (12B) snapshots `[p, q, r]` to `0x2ff4..0x3000`;
        // Chunk 2 (4B) copies overwritten `r` from `0x2ffc` to `0x3000`;
        // Chunk 3 (8B) snapshots `[r, u]` from `0x3000` to `0x3004..0x300c`.
        // This uniquely separates per-chunk `ptr::copy` from both whole-range `memmove`
        // (`[p, p, q, r, s, t, u]`) and byte-smearing `__movsb` (`[p; 7]`).
        arena.write_bytes(0x2fe0, &[0xbb; 0x40]);
        arena.write_bytes(
            0x2ff0,
            &[
                p.as_slice(),
                q.as_slice(),
                r.as_slice(),
                s.as_slice(),
                t.as_slice(),
                u.as_slice(),
            ]
            .concat(),
        );
        // SAFETY: Mixed intra-chunk and cross-page right overlap inside `arena`.
        assert!(unsafe { copy_phys(0x2ff0, 0x2ff4, 0x18) });
        let actual_mixed = arena.read_bytes(0x2ff0, 0x1c);
        let expected_mixed = [
            p.as_slice(),
            p.as_slice(),
            q.as_slice(),
            r.as_slice(),
            r.as_slice(),
            r.as_slice(),
            u.as_slice(),
        ]
        .concat();
        let whole_range_mixed = [
            p.as_slice(),
            p.as_slice(),
            q.as_slice(),
            r.as_slice(),
            s.as_slice(),
            t.as_slice(),
            u.as_slice(),
        ]
        .concat();
        let forward_smear_mixed = [
            p.as_slice(),
            p.as_slice(),
            p.as_slice(),
            p.as_slice(),
            p.as_slice(),
            p.as_slice(),
            p.as_slice(),
        ]
        .concat();
        assert_eq!(actual_mixed, expected_mixed);
        assert_ne!(actual_mixed, whole_range_mixed);
        assert_ne!(actual_mixed, forward_smear_mixed);
        assert_eq!(arena.read_bytes(0x2fe0, 0x10), [0xbb; 0x10]);
        assert_eq!(arena.read_bytes(0x300c, 0x14), [0xbb; 0x14]);

        // Cross-page left overlap (`dest < src` across page boundary).
        arena.write_bytes(0x1fe0, &[0xcc; 0x40]);
        arena.write_bytes(
            0x1ff0,
            &[a.as_slice(), b.as_slice(), c.as_slice(), d.as_slice()].concat(),
        );
        // SAFETY: Cross-page overlapping left shift inside `arena`.
        assert!(unsafe { copy_phys(0x1ff8, 0x1ff0, 0x18) });
        assert_eq!(
            arena.read_bytes(0x1ff0, 0x20),
            [b.as_slice(), c.as_slice(), d.as_slice(), d.as_slice()].concat()
        );
        assert_eq!(arena.read_bytes(0x1fe0, 0x10), [0xcc; 0x10]);
        assert_eq!(arena.read_bytes(0x2010, 0x10), [0xcc; 0x10]);
    };

    // SAFETY: `arena` is 4 KiB-aligned, covers 4 initialized pages, and outlives `run`.
    unsafe { map::test_override::with_identity_map(arena.as_mut_ptr(), run) };
    assert!(map::test_override::base().is_none());

    // Direct `copy_phys_with` check preserving ascending resolution order on overlap.
    arena.write_bytes(0x2fe0, &[0xbb; 0x40]);
    arena.write_bytes(
        0x2ff0,
        &[
            p.as_slice(),
            q.as_slice(),
            r.as_slice(),
            s.as_slice(),
            t.as_slice(),
            u.as_slice(),
        ]
        .concat(),
    );
    let base = arena.as_mut_ptr();
    let mut visits = Vec::new();
    let map_pa = |pa| {
        visits.push(pa);
        // SAFETY: Every visited offset lies strictly within `arena`.
        unsafe { base.add(pa) }
    };
    // SAFETY: Overlapping offsets stay strictly within `arena`'s single raw provenance root.
    assert!(unsafe { copy_phys_with(0x2ff0, 0x2ff4, 0x18, map_pa) });
    assert_eq!(visits, [0x2ff0, 0x2ff4, 0x2ffc, 0x3000, 0x3000, 0x3004]);
    assert_eq!(
        arena.read_bytes(0x2ff0, 0x1c),
        [
            p.as_slice(),
            p.as_slice(),
            q.as_slice(),
            r.as_slice(),
            r.as_slice(),
            r.as_slice(),
            u.as_slice(),
        ]
        .concat()
    );
}

#[test]
fn identity_map_copy_virt_distinct_va_same_hpa_alias_and_cross_page_overlap() {
    assert!(map::test_override::base().is_none());
    let arena = PageAlignedArena::zeroed(12 * PAGE_SIZE);

    // Source CR3 tree: pages 1..=4; maps VA 0x0000 -> HPA 0x9000, VA 0x1000 -> HPA 0xa000.
    let src_cr3 = Cr3(0x1018);
    arena.write_u64(0x1000, 0x2001);
    arena.write_u64(0x2000, 0x3001);
    arena.write_u64(0x3000, 0x4001);
    arena.write_u64(0x4000, 0x9001);
    arena.write_u64(0x4000 + 8, 0xa001);

    // Dest CR3 tree: pages 5..=8; maps distinct VAs 0x5000 -> same HPA 0x9000,
    // 0x6000 -> same HPA 0xa000.
    let dest_cr3 = Cr3(0x5018);
    arena.write_u64(0x5000, 0x6001);
    arena.write_u64(0x6000, 0x7001);
    arena.write_u64(0x7000, 0x8001);
    arena.write_u64(0x8000 + 5 * 8, 0x9001);
    arena.write_u64(0x8000 + 6 * 8, 0xa001);

    let p: [u8; 4] = [0x10, 0x11, 0x12, 0x13];
    let q: [u8; 4] = [0x20, 0x21, 0x22, 0x23];
    let r: [u8; 4] = [0x30, 0x31, 0x32, 0x33];
    let s: [u8; 4] = [0x40, 0x41, 0x42, 0x43];
    let t: [u8; 4] = [0x50, 0x51, 0x52, 0x53];
    let u: [u8; 4] = [0x60, 0x61, 0x62, 0x63];

    let expected_mixed = [
        p.as_slice(),
        p.as_slice(),
        q.as_slice(),
        r.as_slice(),
        r.as_slice(),
        r.as_slice(),
        u.as_slice(),
    ]
    .concat();
    let whole_range_mixed = [
        p.as_slice(),
        p.as_slice(),
        q.as_slice(),
        r.as_slice(),
        s.as_slice(),
        t.as_slice(),
        u.as_slice(),
    ]
    .concat();
    let forward_smear_mixed = [
        p.as_slice(),
        p.as_slice(),
        p.as_slice(),
        p.as_slice(),
        p.as_slice(),
        p.as_slice(),
        p.as_slice(),
    ]
    .concat();

    let run = || {
        // Confirm distinct CR3s and distinct VAs alias the exact same HPAs.
        // SAFETY: Both table trees are live and aligned inside `arena`.
        assert_eq!(unsafe { translate_va(src_cr3, 0x0123) }, 0x9123);
        // SAFETY: Both table trees are live and aligned inside `arena`.
        assert_eq!(unsafe { translate_va(dest_cr3, 0x5123) }, 0x9123);
        // SAFETY: Both table trees are live and aligned inside `arena`.
        assert_eq!(unsafe { translate_va(src_cr3, 0x1456) }, 0xa456);
        // SAFETY: Both table trees are live and aligned inside `arena`.
        assert_eq!(unsafe { translate_va(dest_cr3, 0x6456) }, 0xa456);

        // Distinct VAs aliasing the exact same HPA range (`0x0040` / `0x5040` -> `0x9040`).
        let self_pattern: Vec<u8> = (0..0x40).map(|i| ((i * 19 + 5) & 0xff) as u8).collect();
        arena.write_bytes(0x9030, &self_pattern);
        // SAFETY: Both VAs resolve to the same live initialized HPA in `arena`.
        assert!(unsafe { copy_virt(src_cr3, 0x0040, dest_cr3, 0x5040, 0x20) });
        assert_eq!(arena.read_bytes(0x9030, 0x40), self_pattern);

        // Distinct-VA intra-chunk left overlap (`0x010c -> 0x5108` == `0x910c -> 0x9108`).
        let orig_left: Vec<u8> = (0x20u8..0x30).collect();
        arena.write_bytes(0x9100, &[0xee; 0x30]);
        arena.write_bytes(0x910c, &orig_left);
        // SAFETY: Aliased VAs resolve into `arena`'s single raw provenance root.
        assert!(unsafe { copy_virt(src_cr3, 0x010c, dest_cr3, 0x5108, 16) });
        assert_eq!(arena.read_bytes(0x9100, 8), [0xee; 8]);
        assert_eq!(arena.read_bytes(0x9108, 16), orig_left);
        assert_eq!(arena.read_bytes(0x9118, 4), &orig_left[12..16]);
        assert_eq!(arena.read_bytes(0x911c, 0x14), [0xee; 0x14]);

        // Distinct-VA intra-chunk right overlap (`0x0208 -> 0x520b` == `0x9208 -> 0x920b`).
        let orig_right: Vec<u8> = (0x40u8..0x50).collect();
        arena.write_bytes(0x9200, &[0xdd; 0x30]);
        arena.write_bytes(0x9208, &orig_right);
        // SAFETY: Aliased VAs resolve into `arena`'s single raw provenance root.
        assert!(unsafe { copy_virt(src_cr3, 0x0208, dest_cr3, 0x520b, 16) });
        assert_eq!(arena.read_bytes(0x9200, 8), [0xdd; 8]);
        assert_eq!(arena.read_bytes(0x9208, 3), &orig_right[..3]);
        let shifted_right = arena.read_bytes(0x920b, 16);
        assert_eq!(shifted_right, orig_right);
        let forward_smear: Vec<u8> = (0..16).map(|i| orig_right[i % 3]).collect();
        assert_ne!(shifted_right, forward_smear);
        assert_eq!(arena.read_bytes(0x921b, 0x15), [0xdd; 0x15]);

        // Distinct-VA cross-page HPA overlap (`0x0ff0 -> 0x5ff4`, 0x18 bytes):
        // verifies ascending per-chunk `ptr::copy` distinct from whole-range `memmove`
        // and from forward byte smear.
        arena.write_bytes(0x9fe0, &[0xbb; 0x20]);
        arena.write_bytes(0xa000, &[0xbb; 0x20]);
        arena.write_bytes(
            0x9ff0,
            &[p.as_slice(), q.as_slice(), r.as_slice(), s.as_slice()].concat(),
        );
        arena.write_bytes(0xa000, &[t.as_slice(), u.as_slice()].concat());
        // SAFETY: Tables stay uncorrupted (pages 1..=8) while data pages 9..=10 overlap.
        assert!(unsafe { copy_virt(src_cr3, 0x0ff0, dest_cr3, 0x5ff4, 0x18) });
        let actual_virt = [
            arena.read_bytes(0x9ff0, 0x10).as_slice(),
            arena.read_bytes(0xa000, 0x0c).as_slice(),
        ]
        .concat();
        assert_eq!(actual_virt, expected_mixed);
        assert_ne!(actual_virt, whole_range_mixed);
        assert_ne!(actual_virt, forward_smear_mixed);
        assert_eq!(arena.read_bytes(0x9fe0, 0x10), [0xbb; 0x10]);
        assert_eq!(arena.read_bytes(0xa00c, 0x14), [0xbb; 0x14]);

        // Distinct-VA overlapping first chunk followed by unmapped destination page:
        // preserves completed overlapping prefix and returns false without touching page 0xa000.
        arena.write_bytes(
            0x9ff0,
            &[p.as_slice(), q.as_slice(), r.as_slice(), s.as_slice()].concat(),
        );
        arena.write_bytes(0xa000, &[0xee; 0x20]);
        arena.write_u64(0x8000 + 6 * 8, 0);
        // SAFETY: First chunk aliases page 0x9000 validly; second chunk aborts on null dest.
        assert!(!unsafe { copy_virt(src_cr3, 0x0ff0, dest_cr3, 0x5ff4, 0x18) });
        assert_eq!(
            arena.read_bytes(0x9ff0, 0x10),
            [p.as_slice(), p.as_slice(), q.as_slice(), r.as_slice()].concat()
        );
        assert_eq!(arena.read_bytes(0xa000, 0x20), [0xee; 0x20]);
    };

    // SAFETY: `arena` is 4 KiB-aligned, covers 12 initialized pages, and outlives `run`.
    unsafe { map::test_override::with_identity_map(arena.as_mut_ptr(), run) };
    assert!(map::test_override::base().is_none());

    // Direct `copy_virt_with` check preserving ascending `(cr3, va)` resolution order on overlap.
    arena.write_bytes(0x9fe0, &[0xbb; 0x20]);
    arena.write_bytes(0xa000, &[0xbb; 0x20]);
    arena.write_bytes(
        0x9ff0,
        &[p.as_slice(), q.as_slice(), r.as_slice(), s.as_slice()].concat(),
    );
    arena.write_bytes(0xa000, &[t.as_slice(), u.as_slice()].concat());
    let base = arena.as_mut_ptr();
    let mut visits = Vec::new();
    let resolve = |cr3: Cr3, va: usize| {
        visits.push((cr3.0, va));
        let pa = match (cr3.0, va & !PAGE_MASK) {
            (1, 0x0000) | (2, 0x5000) => 0x9000 | (va & PAGE_MASK),
            (1, 0x1000) | (2, 0x6000) => 0xa000 | (va & PAGE_MASK),
            _ => return core::ptr::null_mut(),
        };
        // SAFETY: Resolved offsets stay strictly within pages 9..=10 of `arena`.
        unsafe { base.add(pa) }
    };
    // SAFETY: Distinct virtual addresses resolve to overlapping initialized bytes
    // inside `arena`'s single raw provenance root.
    assert!(unsafe { copy_virt_with(Cr3(1), 0x0ff0, Cr3(2), 0x5ff4, 0x18, resolve) });
    assert_eq!(
        visits,
        [
            (1, 0x0ff0),
            (2, 0x5ff4),
            (1, 0x0ffc),
            (2, 0x6000),
            (1, 0x1000),
            (2, 0x6004),
        ]
    );
    assert_eq!(
        [
            arena.read_bytes(0x9ff0, 0x10).as_slice(),
            arena.read_bytes(0xa000, 0x0c).as_slice(),
        ]
        .concat(),
        expected_mixed
    );
}

#[test]
fn identity_map_copy_virt_wrapper_requires_ordinary_present_and_handles_pfn0_sentinel() {
    assert!(map::test_override::base().is_none());
    let arena = PageAlignedArena::zeroed(12 * PAGE_SIZE);

    // Source CR3 tree: pages 1..=4; maps VA 0x0000 -> PA 0x9000, VA 0x2000 -> PA 0x0000 (PFN 0).
    let src_cr3 = Cr3(0x1018);
    // Dest CR3 tree: pages 5..=8; maps VA 0x1000 -> PA 0xa000, VA 0x3000 -> PA 0x0000 (PFN 0).
    let dest_cr3 = Cr3(0x5018);

    let reset_trees = || {
        arena.write_u64(0x1000, 0x2001);
        arena.write_u64(0x2000, 0x3001);
        arena.write_u64(0x3000, 0x4001);
        arena.write_u64(0x4000, 0x9001);
        arena.write_u64(0x4000 + 2 * 8, 0x0001);

        arena.write_u64(0x5000, 0x6001);
        arena.write_u64(0x6000, 0x7001);
        arena.write_u64(0x7000, 0x8001);
        arena.write_u64(0x8000 + 8, 0xa001);
        arena.write_u64(0x8000 + 3 * 8, 0x0001);
    };

    let src_page: Vec<u8> = (0..PAGE_SIZE)
        .map(|i| ((i * 23 + 9) & 0xff) as u8)
        .collect();
    arena.write_bytes(0x9000, &src_page);

    let src_entries: [(usize, u64); 4] = [
        (0x1000, 0x2000),
        (0x2000, 0x3000),
        (0x3000, 0x4000),
        (0x4000, 0x9000),
    ];
    let dest_entries: [(usize, u64); 4] = [
        (0x5000, 0x6000),
        (0x6000, 0x7000),
        (0x7000, 0x8000),
        (0x8000 + 8, 0xa000),
    ];

    let run = || {
        // Positive control: ordinary bit-0 Present succeeds via actual `copy_virt`.
        reset_trees();
        arena.write_bytes(0xa000, &vec![0xaa; PAGE_SIZE]);
        // SAFETY: Both table trees and disjoint data pages 9..=10 are live in `arena`.
        assert!(unsafe { copy_virt(src_cr3, 0x0010, dest_cr3, 0x1010, 0x20) });
        assert_eq!(arena.read_bytes(0xa010, 0x20), &src_page[0x10..0x30]);
        assert!(arena.read_bytes(0xa000, 0x10).iter().all(|&b| b == 0xaa));
        assert!(
            arena
                .read_bytes(0xa030, PAGE_SIZE - 0x30)
                .iter()
                .all(|&b| b == 0xaa)
        );

        // Actual `copy_virt` must reject non-present ordinary W/U flags (`0x2`, `0x4`, `0x6`)
        // at every level on both source and destination (catching accidental EPT substitution
        // under `--features intel`), leaving destination guard bytes completely untouched.
        for level in 0..4 {
            for flags in [0x2u64, 0x4, 0x6] {
                reset_trees();
                arena.write_u64(src_entries[level].0, src_entries[level].1 | flags);
                arena.write_bytes(0xa000, &vec![0xcc; PAGE_SIZE]);
                // SAFETY: Source level lacks bit-0 Present; `copy_virt` aborts before deref.
                assert!(!unsafe { copy_virt(src_cr3, 0x0010, dest_cr3, 0x1010, 0x20) });
                assert!(
                    arena
                        .read_bytes(0xa000, PAGE_SIZE)
                        .iter()
                        .all(|&b| b == 0xcc)
                );

                reset_trees();
                arena.write_u64(dest_entries[level].0, dest_entries[level].1 | flags);
                arena.write_bytes(0xa000, &vec![0xdd; PAGE_SIZE]);
                // SAFETY: Dest level lacks bit-0 Present; `copy_virt` aborts before deref.
                assert!(!unsafe { copy_virt(src_cr3, 0x0010, dest_cr3, 0x1010, 0x20) });
                assert!(
                    arena
                        .read_bytes(0xa000, PAGE_SIZE)
                        .iter()
                        .all(|&b| b == 0xdd)
                );
            }
        }

        // Non-present large leaves (1 GiB PDPTE / 2 MiB PDE with W/U bits `0x82`/`0x84`/`0x86`)
        // must also be rejected on both source and destination.
        for (level, frame) in [(1usize, 0x0000_0000u64), (2usize, 0x0000_0000u64)] {
            for flags in [0x82u64, 0x84, 0x86] {
                reset_trees();
                arena.write_u64(src_entries[level].0, frame | flags);
                arena.write_bytes(0xa000, &vec![0xc1; PAGE_SIZE]);
                // SAFETY: Non-present large source leaf aborts before copying.
                assert!(!unsafe { copy_virt(src_cr3, 0x0010, dest_cr3, 0x1010, 0x20) });
                assert!(
                    arena
                        .read_bytes(0xa000, PAGE_SIZE)
                        .iter()
                        .all(|&b| b == 0xc1)
                );

                reset_trees();
                arena.write_u64(dest_entries[level].0, frame | flags);
                arena.write_bytes(0xa000, &vec![0xd1; PAGE_SIZE]);
                // SAFETY: Non-present large destination leaf aborts before copying.
                assert!(!unsafe { copy_virt(src_cr3, 0x0010, dest_cr3, 0x1010, 0x20) });
                assert!(
                    arena
                        .read_bytes(0xa000, PAGE_SIZE)
                        .iter()
                        .all(|&b| b == 0xd1)
                );
            }
        }

        // Present PFN 0 physical-zero sentinel: offset 0 rejects (`pa == 0`), while offset 1
        // (`pa == 1`) succeeds for both source and destination, preserving all guard bytes.
        reset_trees();
        let pfn0_payload: Vec<u8> = (0..0x20).map(|i| ((i * 11 + 0x31) & 0xff) as u8).collect();
        arena.write_bytes(0x0000, &[0x55; 0x40]);
        arena.write_bytes(0x0001, &pfn0_payload);
        arena.write_bytes(0xa000, &vec![0xee; PAGE_SIZE]);

        // SAFETY: Tables are live; VA `0x2000` resolves to PA 0 (rejected by sentinel).
        assert_eq!(unsafe { translate_va(src_cr3, 0x2000) }, 0);
        // SAFETY: Tables are live; VA `0x2001` resolves to PA 1 (valid inside page 0).
        assert_eq!(unsafe { translate_va(src_cr3, 0x2001) }, 1);
        // SAFETY: Source PA 0 triggers null resolution before touching destination.
        assert!(!unsafe { copy_virt(src_cr3, 0x2000, dest_cr3, 0x1010, 0x10) });
        assert!(
            arena
                .read_bytes(0xa000, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0xee)
        );
        assert_eq!(arena.read_bytes(0x0000, 1), [0x55]);
        assert_eq!(arena.read_bytes(0x0001, 0x20), pfn0_payload);

        // SAFETY: Source PA 1..0x21 and destination PA 0xa010..0xa030 are live and disjoint.
        assert!(unsafe { copy_virt(src_cr3, 0x2001, dest_cr3, 0x1010, 0x20) });
        assert_eq!(arena.read_bytes(0xa010, 0x20), pfn0_payload);
        assert!(arena.read_bytes(0xa000, 0x10).iter().all(|&b| b == 0xee));
        assert!(
            arena
                .read_bytes(0xa030, PAGE_SIZE - 0x30)
                .iter()
                .all(|&b| b == 0xee)
        );

        // Symmetric PFN 0 destination test: offset 0 rejects, offset 1 succeeds without touching byte 0.
        arena.write_bytes(0x0000, &[0x77; 0x40]);
        // SAFETY: Tables are live; VA `0x3000` resolves to PA 0 (rejected by sentinel).
        assert_eq!(unsafe { translate_va(dest_cr3, 0x3000) }, 0);
        // SAFETY: Tables are live; VA `0x3001` resolves to PA 1 (valid inside page 0).
        assert_eq!(unsafe { translate_va(dest_cr3, 0x3001) }, 1);
        // SAFETY: Dest PA 0 triggers null resolution before writing page 0.
        assert!(!unsafe { copy_virt(src_cr3, 0x0010, dest_cr3, 0x3000, 0x10) });
        assert_eq!(arena.read_bytes(0x0000, 0x40), [0x77; 0x40]);

        // SAFETY: Source PA 0x9010..0x9030 and destination PA 1..0x21 are live and disjoint.
        assert!(unsafe { copy_virt(src_cr3, 0x0010, dest_cr3, 0x3001, 0x20) });
        assert_eq!(arena.read_bytes(0x0000, 1), [0x77]);
        assert_eq!(arena.read_bytes(0x0001, 0x20), &src_page[0x10..0x30]);
        assert_eq!(arena.read_bytes(0x0021, 0x1f), [0x77; 0x1f]);
    };

    // SAFETY: `arena` is 4 KiB-aligned, covers 12 initialized pages, and outlives `run`.
    unsafe { map::test_override::with_identity_map(arena.as_mut_ptr(), run) };
    assert!(map::test_override::base().is_none());
}
