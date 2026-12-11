//! Compile-time x86-64 IDA signature descriptors and relative-displacement
//! metadata for `uefi-boot`.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/sig/sig.hpp` (95 lines)
//! - `reference-hyper-reV/uefi-boot/src/util/scan.hpp` (`util::resolve_rel`)
//! - `reference-hyper-reV/uefi-boot/src/deps/cstd_crt.cpp` (`cstd::crt::memcpy`
//!   `wp_guard` semantics)
//! - `reference-hyper-reV/uefi-boot/src/hyperv/hyperv.cpp` & `mem/range.hpp`
//!   (primary caller consumption and `mem::code_range` boundary)
//! - `reference-hyper-reV/vendor/pe/include/pe/{image,sig,util}.hpp`
//! - `docs/PORTING.md` §3.4, §3.6, and §5 #41, #42
//!
//! # Safe-View Offset & Caller Provenance Boundary (`PORTING.md` §5 #41, #42)
//!
//! In C++, `sig::info::find` and `sig::info::addr` accept raw `pe::image*` /
//! `const pe::image*` or `(const uint8_t* begin, const uint8_t* end)` and
//! return raw pointers (or `T{}` on miss), delegating relative decoding to
//! `util::resolve_rel`.
//!
//! In Rust, [`Info::find`], [`Info::find_mut`], [`Info::find_range`],
//! [`Info::addr`], and [`Info::addr_mut`] are approved only for validated PE
//! views ([`pe::ImageRef`], [`pe::ImageMut`]) and borrowed byte slices
//! (`&[u8]`):
//! - All five methods return `Option<usize>` offsets relative to that actual
//!   image or slice (never adding `OptionalHeader64::image_base` and never
//!   forging raw pointers), keeping no-match (`None`) strictly distinct from
//!   offset zero (`Some(0)`).
//! - Relative decoding delegates to [`crate::util::scan::resolve_rel_offset`],
//!   which checks the 4 displacement bytes within the scanned slice and
//!   deliberately omits the reference CRT's incidental `CR0.WP` toggle on
//!   read-only displacement decoding (`PORTING.md` §5 #41). This omits
//!   incidental `CR0` serialization (not hardware side-effect equivalence);
//!   callers needing serialization must establish it separately.
//! - No raw-pointer overload is provided in this bounded leaf; this is a
//!   deliberate API adaptation, not future caller-integration proof. Building a
//!   `&[u8]` slice from a future raw `CodeRange` requires non-null provenance
//!   for one live readable allocation, initialized stable bytes, valid ordered
//!   bounds, byte length `<= isize::MAX`, and exclusion of conflicting writes
//!   for the entire borrow. Executable page adjacency alone is insufficient;
//!   future callers must prove these preconditions or provide a separately
//!   reviewed raw adapter.
//! - Callers must end the shared scan borrow before writing/patching, retain
//!   the original mapping/provenance, and separately validate target bounds,
//!   lifetime, and access rights before translating numeric offsets back into
//!   pointers (a wrapped or out-of-range resolved offset is arithmetic only,
//!   not dereference permission). Eventual code writes still use
//!   [`crate::arch::write_protected`].
//! - Primary `hyperv.cpp:60-72` consumes [`CURR_CPU_ID_GS_OFF`] as a match site
//!   and reads a 4-byte GS immediate at `rva_off`, not a generic RIP-relative
//!   target. This leaf makes no claim that future callers are ported and grants
//!   no blanket exemption for other reference CRT copies (including that
//!   caller's immediate-copy path).
//! - [`Rel::rva_off`] and [`Rel::rip_off`] retain the reference's exact signed
//!   `i16` representation and convert to `u32` via exact C++ signed-to-unsigned
//!   two's-complement conversion (`(off as i32) as u32`, mapping negative values
//!   to large `u32` values rather than indexing backwards).

#[cfg(not(target_arch = "x86_64"))]
compile_error!("uefi-boot::sig is x86_64-only");

use pe::{ImageMut, ImageRef, SigPattern, count_tokens, parse_sig, scan_range};

use crate::util::scan;

/// Relative-displacement descriptor attached to a signature (`sig::rel` in
/// `uefi-boot/src/sig/sig.hpp:12-17`).
///
/// Note on [`Self::deref`]: in `reference-hyper-reV`, `deref` controls whether
/// `find*` follows the RIP-relative `i32` displacement (`true`) or returns the
/// match site itself (`false`); it does **not** dereference an indirect pointer
/// slot in memory. [`Info::addr`] / [`Info::addr_mut`] follow [`Rel`]
/// regardless of `deref`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Rel {
    /// Byte offset from the match start to the 4-byte little-endian `i32`
    /// displacement field.
    pub rva_off: i16,
    /// Byte offset from the match start to the instruction's next `RIP`.
    pub rip_off: i16,
    /// When `true`, [`Info::find`], [`Info::find_mut`], and
    /// [`Info::find_range`] follow the relative displacement; when `false`,
    /// they return the match offset itself.
    pub deref: bool,
}

impl Rel {
    /// Converts [`Self::rva_off`] (`i16`) to `u32` using exact C++ implicit
    /// signed-to-unsigned conversion (`static_cast<uint32_t>(int16_t)`):
    /// non-negative values zero-extend and negative values sign-extend modulo
    /// `2^32` (e.g., `-1i16 -> 0xFFFF_FFFFu32`, `i16::MIN -> 0xFFFF_8000u32`).
    #[must_use]
    #[inline]
    pub const fn rva_off_u32(self) -> u32 {
        (self.rva_off as i32) as u32
    }

    /// Converts [`Self::rip_off`] (`i16`) to `u32` using exact C++ implicit
    /// signed-to-unsigned conversion (`static_cast<uint32_t>(int16_t)`):
    /// non-negative values zero-extend and negative values sign-extend modulo
    /// `2^32` (e.g., `-1i16 -> 0xFFFF_FFFFu32`, `i16::MIN -> 0xFFFF_8000u32`).
    #[must_use]
    #[inline]
    pub const fn rip_off_u32(self) -> u32 {
        (self.rip_off as i32) as u32
    }
}

/// Compile-time signature descriptor pairing a fixed-length [`SigPattern<N>`]
/// with optional relative-displacement metadata (`sig::info<Pattern>` in
/// `uefi-boot/src/sig/sig.hpp:19-70`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Info<const N: usize> {
    /// Zero-allocation compile-time parsed IDA byte pattern.
    pub pattern: SigPattern<N>,
    /// Optional RIP-relative displacement descriptor.
    pub rel: Option<Rel>,
}

impl<const N: usize> Info<N> {
    /// Constructs a compile-time signature descriptor.
    #[must_use]
    #[inline]
    pub const fn new(pattern: SigPattern<N>, rel: Option<Rel>) -> Self {
        Self { pattern, rel }
    }

    /// Scans a read-only PE32+ image view using [`ImageRef::sig_scan`] default
    /// section filtering (`skip_data = true`, `skip_pageable = false`),
    /// returning an image-relative byte offset.
    ///
    /// Follows [`Self::rel`] only when `matches!(self.rel, Some(r) if r.deref)`.
    /// Mirrors `sig::info::find(const pe::image*)`
    /// (`uefi-boot/src/sig/sig.hpp:30-34`).
    #[must_use]
    #[inline]
    pub fn find(&self, img: &ImageRef<'_>) -> Option<usize> {
        let base_off = img.sig_scan(self.pattern.as_slice())?;
        self.resolve_offset(img.as_bytes(), base_off)
    }

    /// Scans a mutable PE32+ image view using [`ImageMut::sig_scan`] default
    /// section filtering (`skip_data = true`, `skip_pageable = false`),
    /// returning an image-relative byte offset.
    ///
    /// Follows [`Self::rel`] only when `matches!(self.rel, Some(r) if r.deref)`.
    /// Takes `&ImageMut<'_>` (matching [`ImageMut::sig_scan`] and
    /// [`scan::scan_rel_mut`], accepting `&mut ImageMut<'_>` by coercion).
    /// Mirrors `sig::info::find(pe::image*)`
    /// (`uefi-boot/src/sig/sig.hpp:24-28`).
    #[must_use]
    #[inline]
    pub fn find_mut(&self, img: &ImageMut<'_>) -> Option<usize> {
        self.find(&img.as_ref())
    }

    /// Scans a bounded byte slice (where PE headers are inaccessible; a future
    /// raw `CodeRange` requires proving slice preconditions per `PORTING.md`
    /// §5 #42), returning a range-relative byte offset.
    ///
    /// Follows [`Self::rel`] only when `matches!(self.rel, Some(r) if r.deref)`.
    /// Mirrors `sig::info::find(const uint8_t* begin, const uint8_t* end)`
    /// (`uefi-boot/src/sig/sig.hpp:38-42`).
    #[must_use]
    #[inline]
    pub fn find_range(&self, range: &[u8]) -> Option<usize> {
        let base_off = scan_range(range, self.pattern.as_slice())?;
        self.resolve_offset(range, base_off)
    }

    /// Scans a read-only PE32+ image view using [`ImageRef::sig_scan`] default
    /// section filtering and follows [`Self::rel`] whenever `self.rel` is
    /// `Some`, irrespective of [`Rel::deref`].
    ///
    /// Mirrors `sig::info::addr(const pe::image*)`
    /// (`uefi-boot/src/sig/sig.hpp:44-56`).
    #[must_use]
    #[inline]
    pub fn addr(&self, img: &ImageRef<'_>) -> Option<usize> {
        let base_off = img.sig_scan(self.pattern.as_slice())?;
        self.resolve_addr_offset(img.as_bytes(), base_off)
    }

    /// Mutable-view counterpart to [`Self::addr`], matching C++'s implicit
    /// `pe::image* -> const pe::image*` conversion at `sig::info::addr`.
    #[must_use]
    #[inline]
    pub fn addr_mut(&self, img: &ImageMut<'_>) -> Option<usize> {
        self.addr(&img.as_ref())
    }

    /// Implements `sig::info::resolve` (`uefi-boot/src/sig/sig.hpp:59-69`):
    /// follows the relative displacement if and only if `rel` is present and
    /// `rel.deref` is `true`.
    #[must_use]
    #[inline]
    fn resolve_offset(&self, bytes: &[u8], base_off: usize) -> Option<usize> {
        match self.rel {
            Some(rel) if rel.deref => {
                scan::resolve_rel_offset(bytes, base_off, rel.rva_off_u32(), rel.rip_off_u32())
            }
            _ => Some(base_off),
        }
    }

    /// Implements `sig::info::addr`'s resolution branch
    /// (`uefi-boot/src/sig/sig.hpp:52-55`): follows the relative displacement
    /// whenever `rel` is present, regardless of `rel.deref`.
    #[must_use]
    #[inline]
    fn resolve_addr_offset(&self, bytes: &[u8], base_off: usize) -> Option<usize> {
        match self.rel {
            Some(rel) => {
                scan::resolve_rel_offset(bytes, base_off, rel.rva_off_u32(), rel.rip_off_u32())
            }
            None => Some(base_off),
        }
    }
}

const LOAD_PE_IMG_PAT: &str = "48 89 44 24 ? E8 ? ? ? ? 8B D8 EB ? BB ? ? ? ? 48 8B";
const HVLOADER_LAUNCH_HV_PAT: &str = "48 53 55 56 57 41 54 41 55 41 56 41 57 48 83 EC ? 48 89 25";
const INTEL_VMEXIT_HANDLER_PAT: &str = "E8 ? ? ? ? E9 ? ? ? ? 74 0D";
const AMD_VMEXIT_HANDLER_PAT: &str = "E8 ? ? ? ? 48 89 04 24 E9";
const AMD_VMCB_GADGET_PAT: &str = "65 48 8B 04 25 ? ? ? ? 48 8B 88 ? ? ? ? 48 8B 81 ? ? ? ? 48 8B";
const CODE_CAVE_16_PAT: &str = "CC CC CC CC CC CC CC CC CC CC CC CC CC CC CC CC";
const CURR_CPU_ID_GS_OFF_PAT: &str = "65 8B 14 25 ? ? ? ? 48 8D 0D ? ? ? ? 44 8B 05";

/// `ImgpLoadPeImage` call-site signature (`sig::load_pe_img`, `sig.hpp:72-75`).
pub const LOAD_PE_IMG: Info<{ count_tokens(LOAD_PE_IMG_PAT) }> = Info::new(
    parse_sig(LOAD_PE_IMG_PAT),
    Some(Rel {
        rva_off: 6,
        rip_off: 10,
        deref: true,
    }),
);

/// `hvloader` launch-hypervisor routine signature (`sig::hvloader_launch_hv`,
/// `sig.hpp:77`).
pub const HVLOADER_LAUNCH_HV: Info<{ count_tokens(HVLOADER_LAUNCH_HV_PAT) }> =
    Info::new(parse_sig(HVLOADER_LAUNCH_HV_PAT), None);

/// Intel VT-x Hyper-V VMEXIT handler call-site signature
/// (`sig::intel_vmexit_handler`, `sig.hpp:79-81`).
pub const INTEL_VMEXIT_HANDLER: Info<{ count_tokens(INTEL_VMEXIT_HANDLER_PAT) }> = Info::new(
    parse_sig(INTEL_VMEXIT_HANDLER_PAT),
    Some(Rel {
        rva_off: 1,
        rip_off: 5,
        deref: false,
    }),
);

/// AMD-V Hyper-V VMEXIT handler call-site signature (`sig::amd_vmexit_handler`,
/// `sig.hpp:83-85`).
pub const AMD_VMEXIT_HANDLER: Info<{ count_tokens(AMD_VMEXIT_HANDLER_PAT) }> = Info::new(
    parse_sig(AMD_VMEXIT_HANDLER_PAT),
    Some(Rel {
        rva_off: 1,
        rip_off: 5,
        deref: false,
    }),
);

/// AMD-V VMCB retrieval gadget signature (`sig::amd_vmcb_gadget`, `sig.hpp:87`).
pub const AMD_VMCB_GADGET: Info<{ count_tokens(AMD_VMCB_GADGET_PAT) }> =
    Info::new(parse_sig(AMD_VMCB_GADGET_PAT), None);

/// 16-byte `int3` (`0xCC`) code-cave signature (`sig::code_cave_16`,
/// `sig.hpp:89`).
pub const CODE_CAVE_16: Info<{ count_tokens(CODE_CAVE_16_PAT) }> =
    Info::new(parse_sig(CODE_CAVE_16_PAT), None);

/// `mov edx, gs:[curr_cpu_id_gs_off]; lea rcx, [...]; mov r8d, [...]`
/// signature (`sig::curr_cpu_id_gs_off`, `sig.hpp:91-94`).
pub const CURR_CPU_ID_GS_OFF: Info<{ count_tokens(CURR_CPU_ID_GS_OFF_PAT) }> = Info::new(
    parse_sig(CURR_CPU_ID_GS_OFF_PAT),
    Some(Rel {
        rva_off: 4,
        rip_off: 0,
        deref: false,
    }),
);

// Compile-time pins for all 7 independent literal patterns, relative metadata,
// and exact C++ `i16 -> u32` sign-extending conversion semantics.
const _: () = {
    const fn opt_u8_eq(a: Option<u8>, b: Option<u8>) -> bool {
        match (a, b) {
            (Some(x), Some(y)) => x == y,
            (None, None) => true,
            _ => false,
        }
    }

    const fn pat_eq<const N: usize>(a: &[Option<u8>; N], b: &[Option<u8>; N]) -> bool {
        let mut i = 0;
        while i < N {
            if !opt_u8_eq(a[i], b[i]) {
                return false;
            }
            i += 1;
        }
        true
    }

    const fn rel_eq(a: Option<Rel>, b: Option<Rel>) -> bool {
        match (a, b) {
            (Some(x), Some(y)) => {
                x.rva_off == y.rva_off && x.rip_off == y.rip_off && x.deref == y.deref
            }
            (None, None) => true,
            _ => false,
        }
    }

    const EXPECTED_LOAD_PE_IMG: [Option<u8>; 21] = [
        Some(0x48),
        Some(0x89),
        Some(0x44),
        Some(0x24),
        None,
        Some(0xE8),
        None,
        None,
        None,
        None,
        Some(0x8B),
        Some(0xD8),
        Some(0xEB),
        None,
        Some(0xBB),
        None,
        None,
        None,
        None,
        Some(0x48),
        Some(0x8B),
    ];
    const EXPECTED_HVLOADER_LAUNCH_HV: [Option<u8>; 20] = [
        Some(0x48),
        Some(0x53),
        Some(0x55),
        Some(0x56),
        Some(0x57),
        Some(0x41),
        Some(0x54),
        Some(0x41),
        Some(0x55),
        Some(0x41),
        Some(0x56),
        Some(0x41),
        Some(0x57),
        Some(0x48),
        Some(0x83),
        Some(0xEC),
        None,
        Some(0x48),
        Some(0x89),
        Some(0x25),
    ];
    const EXPECTED_INTEL_VMEXIT_HANDLER: [Option<u8>; 12] = [
        Some(0xE8),
        None,
        None,
        None,
        None,
        Some(0xE9),
        None,
        None,
        None,
        None,
        Some(0x74),
        Some(0x0D),
    ];
    const EXPECTED_AMD_VMEXIT_HANDLER: [Option<u8>; 10] = [
        Some(0xE8),
        None,
        None,
        None,
        None,
        Some(0x48),
        Some(0x89),
        Some(0x04),
        Some(0x24),
        Some(0xE9),
    ];
    const EXPECTED_AMD_VMCB_GADGET: [Option<u8>; 25] = [
        Some(0x65),
        Some(0x48),
        Some(0x8B),
        Some(0x04),
        Some(0x25),
        None,
        None,
        None,
        None,
        Some(0x48),
        Some(0x8B),
        Some(0x88),
        None,
        None,
        None,
        None,
        Some(0x48),
        Some(0x8B),
        Some(0x81),
        None,
        None,
        None,
        None,
        Some(0x48),
        Some(0x8B),
    ];
    const EXPECTED_CODE_CAVE_16: [Option<u8>; 16] = [Some(0xCC); 16];
    const EXPECTED_CURR_CPU_ID_GS_OFF: [Option<u8>; 18] = [
        Some(0x65),
        Some(0x8B),
        Some(0x14),
        Some(0x25),
        None,
        None,
        None,
        None,
        Some(0x48),
        Some(0x8D),
        Some(0x0D),
        None,
        None,
        None,
        None,
        Some(0x44),
        Some(0x8B),
        Some(0x05),
    ];

    assert!(LOAD_PE_IMG.pattern.len() == 21);
    assert!(pat_eq(&LOAD_PE_IMG.pattern.0, &EXPECTED_LOAD_PE_IMG));
    assert!(rel_eq(
        LOAD_PE_IMG.rel,
        Some(Rel {
            rva_off: 6,
            rip_off: 10,
            deref: true,
        })
    ));

    assert!(HVLOADER_LAUNCH_HV.pattern.len() == 20);
    assert!(pat_eq(
        &HVLOADER_LAUNCH_HV.pattern.0,
        &EXPECTED_HVLOADER_LAUNCH_HV
    ));
    assert!(rel_eq(HVLOADER_LAUNCH_HV.rel, None));

    assert!(INTEL_VMEXIT_HANDLER.pattern.len() == 12);
    assert!(pat_eq(
        &INTEL_VMEXIT_HANDLER.pattern.0,
        &EXPECTED_INTEL_VMEXIT_HANDLER
    ));
    assert!(rel_eq(
        INTEL_VMEXIT_HANDLER.rel,
        Some(Rel {
            rva_off: 1,
            rip_off: 5,
            deref: false,
        })
    ));

    assert!(AMD_VMEXIT_HANDLER.pattern.len() == 10);
    assert!(pat_eq(
        &AMD_VMEXIT_HANDLER.pattern.0,
        &EXPECTED_AMD_VMEXIT_HANDLER
    ));
    assert!(rel_eq(
        AMD_VMEXIT_HANDLER.rel,
        Some(Rel {
            rva_off: 1,
            rip_off: 5,
            deref: false,
        })
    ));

    assert!(AMD_VMCB_GADGET.pattern.len() == 25);
    assert!(pat_eq(
        &AMD_VMCB_GADGET.pattern.0,
        &EXPECTED_AMD_VMCB_GADGET
    ));
    assert!(rel_eq(AMD_VMCB_GADGET.rel, None));

    assert!(CODE_CAVE_16.pattern.len() == 16);
    assert!(pat_eq(&CODE_CAVE_16.pattern.0, &EXPECTED_CODE_CAVE_16));
    assert!(rel_eq(CODE_CAVE_16.rel, None));

    assert!(CURR_CPU_ID_GS_OFF.pattern.len() == 18);
    assert!(pat_eq(
        &CURR_CPU_ID_GS_OFF.pattern.0,
        &EXPECTED_CURR_CPU_ID_GS_OFF
    ));
    assert!(rel_eq(
        CURR_CPU_ID_GS_OFF.rel,
        Some(Rel {
            rva_off: 4,
            rip_off: 0,
            deref: false,
        })
    ));

    // Pin exact C++ `int16_t -> uint32_t` conversion (sign-extended mod 2^32).
    let r_pos = Rel {
        rva_off: 6,
        rip_off: 10,
        deref: true,
    };
    assert!(r_pos.rva_off_u32() == 6);
    assert!(r_pos.rip_off_u32() == 10);

    let r_max = Rel {
        rva_off: i16::MAX,
        rip_off: 0,
        deref: false,
    };
    assert!(r_max.rva_off_u32() == 0x0000_7FFF);
    assert!(r_max.rip_off_u32() == 0);

    let r_neg1 = Rel {
        rva_off: -1,
        rip_off: -16,
        deref: false,
    };
    assert!(r_neg1.rva_off_u32() == 0xFFFF_FFFF);
    assert!(r_neg1.rip_off_u32() == 0xFFFF_FFF0);

    let r_min = Rel {
        rva_off: i16::MIN,
        rip_off: i16::MIN,
        deref: true,
    };
    assert!(r_min.rva_off_u32() == 0xFFFF_8000);
    assert!(r_min.rip_off_u32() == 0xFFFF_8000);
};

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::vec;
    use self::std::vec::Vec;
    use super::*;
    use core::mem::size_of;
    use core::ptr;
    use pe::{
        DataDirectories, DataDirectory, DosHeader, FileHeader, NtHeaders, OptionalHeader64,
        ScanOptions, SectionCharacteristics, SectionHeader,
    };

    #[repr(align(8))]
    struct AlignedBuf<const N: usize>([u8; N]);

    /// Minimal synthetic PE32+ image builder with configurable 4-byte-aligned
    /// `lfanew` and nonzero preferred `OptionalHeader64::image_base`.
    struct SyntheticPeBuilder {
        buf: Vec<u8>,
        lfanew: usize,
        image_base: u64,
        sections: Vec<SectionHeader>,
    }

    impl SyntheticPeBuilder {
        fn new(image_size: usize, lfanew: usize, image_base: u64) -> Self {
            Self {
                buf: vec![0u8; image_size],
                lfanew,
                image_base,
                sections: Vec::new(),
            }
        }

        fn write_struct<T: Copy>(&mut self, offset: usize, val: &T) {
            let len = size_of::<T>();
            let dst = &mut self.buf[offset..offset + len];
            // SAFETY: `dst` has exact length `size_of::<T>()` and
            // `write_unaligned` requires only alignment 1.
            unsafe {
                ptr::write_unaligned(dst.as_mut_ptr().cast::<T>(), *val);
            }
        }

        fn add_section(
            &mut self,
            name: &[u8],
            rva: u32,
            virtual_size: u32,
            characteristics: u32,
            data: &[u8],
        ) {
            let mut short_name = [0u8; 8];
            let copy_len = name.len().min(8);
            short_name[..copy_len].copy_from_slice(&name[..copy_len]);

            self.sections.push(SectionHeader {
                short_name,
                virtual_size,
                virtual_address: rva,
                size_of_raw_data: virtual_size,
                pointer_to_raw_data: rva,
                pointer_to_relocations: 0,
                pointer_to_linenumbers: 0,
                number_of_relocations: 0,
                number_of_linenumbers: 0,
                characteristics: SectionCharacteristics(characteristics),
            });

            if !data.is_empty() {
                let start = rva as usize;
                self.buf[start..start + data.len()].copy_from_slice(data);
            }
        }

        fn build(mut self) -> Vec<u8> {
            let dos = DosHeader {
                magic: DosHeader::DOS_MAGIC,
                cblp: 0,
                cp: 0,
                crlc: 0,
                cparhdr: 0,
                minalloc: 0,
                maxalloc: 0,
                ss: 0,
                sp: 0,
                csum: 0,
                ip: 0,
                cs: 0,
                lfarlc: 0,
                ovno: 0,
                res: [0; 4],
                oemid: 0,
                oeminfo: 0,
                res2: [0; 10],
                lfanew: self.lfanew as i32,
            };
            self.write_struct(0, &dos);

            let nt = NtHeaders {
                signature: NtHeaders::NT_SIGNATURE,
                file_hdr: FileHeader {
                    machine: FileHeader::MACHINE_X64,
                    number_of_sections: self.sections.len() as u16,
                    time_date_stamp: 0,
                    pointer_to_symbol_table: 0,
                    number_of_symbols: 0,
                    size_of_optional_header: size_of::<OptionalHeader64>() as u16,
                    characteristics: 0x0022,
                },
                optional_hdr: OptionalHeader64 {
                    magic: OptionalHeader64::HDR64_MAGIC,
                    major_linker_version: 14,
                    minor_linker_version: 0,
                    size_of_code: 0x100,
                    size_of_initialized_data: 0x100,
                    size_of_uninitialized_data: 0,
                    address_of_entry_point: 0x200,
                    base_of_code: 0x200,
                    image_base: self.image_base,
                    section_alignment: 0x1000,
                    file_alignment: 0x200,
                    major_operating_system_version: 10,
                    minor_operating_system_version: 0,
                    major_image_version: 0,
                    minor_image_version: 0,
                    major_subsystem_version: 10,
                    minor_subsystem_version: 0,
                    win32_version_value: 0,
                    size_of_image: self.buf.len() as u32,
                    size_of_headers: 0x200,
                    check_sum: 0,
                    subsystem: 10,
                    dll_characteristics: 0,
                    size_of_stack_reserve: 0x10_0000,
                    size_of_stack_commit: 0x1000,
                    size_of_heap_reserve: 0x10_0000,
                    size_of_heap_commit: 0x1000,
                    loader_flags: 0,
                    number_of_rva_and_sizes: DataDirectory::COUNT as u32,
                    data_dirs: DataDirectories::default(),
                },
            };
            self.write_struct(self.lfanew, &nt);

            let sec_base = self.lfanew + size_of::<NtHeaders>();
            for (idx, sec) in self.sections.clone().iter().enumerate() {
                self.write_struct(sec_base + idx * SectionHeader::SIZE, sec);
            }

            self.buf
        }
    }

    #[test]
    fn all_seven_descriptors_match_independent_literals_and_rel_metadata() {
        assert_eq!(LOAD_PE_IMG.pattern.len(), 21);
        assert!(!LOAD_PE_IMG.pattern.is_empty());
        assert_eq!(
            LOAD_PE_IMG.pattern.0,
            [
                Some(0x48),
                Some(0x89),
                Some(0x44),
                Some(0x24),
                None,
                Some(0xE8),
                None,
                None,
                None,
                None,
                Some(0x8B),
                Some(0xD8),
                Some(0xEB),
                None,
                Some(0xBB),
                None,
                None,
                None,
                None,
                Some(0x48),
                Some(0x8B),
            ]
        );
        assert_eq!(
            LOAD_PE_IMG.rel,
            Some(Rel {
                rva_off: 6,
                rip_off: 10,
                deref: true,
            })
        );

        assert_eq!(HVLOADER_LAUNCH_HV.pattern.len(), 20);
        assert_eq!(
            HVLOADER_LAUNCH_HV.pattern.0,
            [
                Some(0x48),
                Some(0x53),
                Some(0x55),
                Some(0x56),
                Some(0x57),
                Some(0x41),
                Some(0x54),
                Some(0x41),
                Some(0x55),
                Some(0x41),
                Some(0x56),
                Some(0x41),
                Some(0x57),
                Some(0x48),
                Some(0x83),
                Some(0xEC),
                None,
                Some(0x48),
                Some(0x89),
                Some(0x25),
            ]
        );
        assert_eq!(HVLOADER_LAUNCH_HV.rel, None);

        assert_eq!(INTEL_VMEXIT_HANDLER.pattern.len(), 12);
        assert_eq!(
            INTEL_VMEXIT_HANDLER.pattern.0,
            [
                Some(0xE8),
                None,
                None,
                None,
                None,
                Some(0xE9),
                None,
                None,
                None,
                None,
                Some(0x74),
                Some(0x0D),
            ]
        );
        assert_eq!(
            INTEL_VMEXIT_HANDLER.rel,
            Some(Rel {
                rva_off: 1,
                rip_off: 5,
                deref: false,
            })
        );

        assert_eq!(AMD_VMEXIT_HANDLER.pattern.len(), 10);
        assert_eq!(
            AMD_VMEXIT_HANDLER.pattern.0,
            [
                Some(0xE8),
                None,
                None,
                None,
                None,
                Some(0x48),
                Some(0x89),
                Some(0x04),
                Some(0x24),
                Some(0xE9),
            ]
        );
        assert_eq!(
            AMD_VMEXIT_HANDLER.rel,
            Some(Rel {
                rva_off: 1,
                rip_off: 5,
                deref: false,
            })
        );

        assert_eq!(AMD_VMCB_GADGET.pattern.len(), 25);
        assert_eq!(
            AMD_VMCB_GADGET.pattern.0,
            [
                Some(0x65),
                Some(0x48),
                Some(0x8B),
                Some(0x04),
                Some(0x25),
                None,
                None,
                None,
                None,
                Some(0x48),
                Some(0x8B),
                Some(0x88),
                None,
                None,
                None,
                None,
                Some(0x48),
                Some(0x8B),
                Some(0x81),
                None,
                None,
                None,
                None,
                Some(0x48),
                Some(0x8B),
            ]
        );
        assert_eq!(AMD_VMCB_GADGET.rel, None);

        assert_eq!(CODE_CAVE_16.pattern.len(), 16);
        assert_eq!(CODE_CAVE_16.pattern.0, [Some(0xCC); 16]);
        assert_eq!(CODE_CAVE_16.rel, None);

        assert_eq!(CURR_CPU_ID_GS_OFF.pattern.len(), 18);
        assert_eq!(
            CURR_CPU_ID_GS_OFF.pattern.0,
            [
                Some(0x65),
                Some(0x8B),
                Some(0x14),
                Some(0x25),
                None,
                None,
                None,
                None,
                Some(0x48),
                Some(0x8D),
                Some(0x0D),
                None,
                None,
                None,
                None,
                Some(0x44),
                Some(0x8B),
                Some(0x05),
            ]
        );
        assert_eq!(
            CURR_CPU_ID_GS_OFF.rel,
            Some(Rel {
                rva_off: 4,
                rip_off: 0,
                deref: false,
            })
        );
    }

    #[test]
    fn rel_i16_to_u32_preserves_exact_cpp_signed_to_unsigned_conversion() {
        let scalar_cases: [(i16, u32); 9] = [
            (0, 0x0000_0000),
            (1, 0x0000_0001),
            (6, 0x0000_0006),
            (i16::MAX, 0x0000_7FFF),
            (-1, 0xFFFF_FFFF),
            (-2, 0xFFFF_FFFE),
            (-4, 0xFFFF_FFFC),
            (-128, 0xFFFF_FF80),
            (i16::MIN, 0xFFFF_8000),
        ];

        for (signed_off, expected_u32) in scalar_cases {
            let rel = Rel {
                rva_off: signed_off,
                rip_off: signed_off,
                deref: true,
            };
            assert_eq!(rel.rva_off_u32(), expected_u32);
            assert_eq!(rel.rip_off_u32(), expected_u32);
        }
        // Negative `i16` must sign-extend to 32 bits, not zero-extend via `u16`.
        assert_ne!(
            Rel {
                rva_off: -1,
                rip_off: -1,
                deref: true,
            }
            .rva_off_u32(),
            0x0000_FFFF
        );
        // Asymmetric pairs prove `rva_off_u32` and `rip_off_u32` read distinct fields.
        let asym_a = Rel {
            rva_off: -3,
            rip_off: 7,
            deref: false,
        };
        assert_eq!(asym_a.rva_off_u32(), 0xFFFF_FFFD);
        assert_eq!(asym_a.rip_off_u32(), 7);
        let asym_b = Rel {
            rva_off: 7,
            rip_off: -3,
            deref: true,
        };
        assert_eq!(asym_b.rva_off_u32(), 7);
        assert_eq!(asym_b.rip_off_u32(), 0xFFFF_FFFD);

        const PREFERRED_BASE: u64 = 0x0000_0001_4000_0000;
        let mut builder = SyntheticPeBuilder::new(0x300, 0x44, PREFERRED_BASE);
        let mut code = [0x90u8; 0x80];

        // Plant valid displacement bytes (`+0x10`) 4 bytes *before* the match at 0x20
        // (image RVA 0x220) to prove negative `rva_off = -4` does NOT index backwards.
        code[0x1C..0x20].copy_from_slice(&[0x10, 0x00, 0x00, 0x00]);
        // Match 1 at section offset 0x20 (image RVA 0x220): `E8 +0x20 C3`.
        code[0x20..0x26].copy_from_slice(&[0xE8, 0x20, 0x00, 0x00, 0x00, 0xC3]);

        // Match 2 at section offset 0x40 (image RVA 0x240): `E9 +0 90` (for `rip_off = -1`).
        code[0x40..0x46].copy_from_slice(&[0xE9, 0x00, 0x00, 0x00, 0x00, 0x90]);

        // Match 3 at section offset 0x50 (image RVA 0x250): `E9 -4 C3` (for `rip_off = i16::MIN`).
        code[0x50..0x56].copy_from_slice(&[0xE9, 0xFC, 0xFF, 0xFF, 0xFF, 0xC3]);

        builder.add_section(
            b".text",
            0x200,
            0x80,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_NOT_PAGED,
            &code,
        );

        let mut pe_bytes = builder.build();
        let pat_call: SigPattern<6> = parse_sig("E8 ? ? ? ? C3");
        let pat_jmp_nop: SigPattern<6> = parse_sig("E9 ? ? ? ? 90");
        let pat_jmp_ret: SigPattern<6> = parse_sig("E9 ? ? ? ? C3");

        let pos_ctrl = Info::new(
            pat_call,
            Some(Rel {
                rva_off: 1,
                rip_off: 5,
                deref: true,
            }),
        );
        let neg_rva_deref = Info::new(
            pat_call,
            Some(Rel {
                rva_off: -4,
                rip_off: 5,
                deref: true,
            }),
        );
        let neg_rva_noderef = Info::new(
            pat_call,
            Some(Rel {
                rva_off: -4,
                rip_off: 5,
                deref: false,
            }),
        );
        let neg_rip_m1 = Info::new(
            pat_jmp_nop,
            Some(Rel {
                rva_off: 1,
                rip_off: -1,
                deref: true,
            }),
        );
        let neg_rip_min_deref = Info::new(
            pat_jmp_ret,
            Some(Rel {
                rva_off: 1,
                rip_off: i16::MIN,
                deref: true,
            }),
        );
        let neg_rip_min_noderef = Info::new(
            pat_jmp_ret,
            Some(Rel {
                rva_off: 1,
                rip_off: i16::MIN,
                deref: false,
            }),
        );

        let img_ref = ImageRef::from_bytes(&pe_bytes).expect("valid synthetic PE32+");

        // Positive control succeeds: `0x220 + 5 + 0x20 = 0x245` (range `0x45`).
        assert_eq!(pos_ctrl.find(&img_ref), Some(0x245));
        assert_eq!(pos_ctrl.addr(&img_ref), Some(0x245));
        assert_eq!(pos_ctrl.find_range(&code), Some(0x45));

        // Negative `rva_off = -4` -> `0xFFFF_FFFCu32` exceeds buffer: returns `None`,
        // never reads `code[0x1C..0x20]`.
        assert_eq!(neg_rva_deref.find(&img_ref), None);
        assert_eq!(neg_rva_deref.addr(&img_ref), None);
        assert_eq!(neg_rva_deref.find_range(&code), None);

        // With `deref = false`, `find*` ignores `rva_off` and returns the match site,
        // while `addr` attempts relative decoding and rejects `0xFFFF_FFFCu32`.
        assert_eq!(neg_rva_noderef.find(&img_ref), Some(0x220));
        assert_eq!(neg_rva_noderef.find_range(&code), Some(0x20));
        assert_eq!(neg_rva_noderef.addr(&img_ref), None);

        // Negative `rip_off = -1` -> `+0xFFFF_FFFF` (NOT `-1`).
        assert_eq!(neg_rip_m1.find(&img_ref), Some(0x0000_0001_0000_023F));
        assert_eq!(neg_rip_m1.addr(&img_ref), Some(0x0000_0001_0000_023F));
        assert_ne!(neg_rip_m1.find(&img_ref), Some(0x23F));
        assert_eq!(neg_rip_m1.find_range(&code), Some(0x0000_0001_0000_003F));
        assert_ne!(neg_rip_m1.find_range(&code), Some(0x3F));

        // Negative `rip_off = i16::MIN` -> `+0xFFFF_8000` with `disp = -4`.
        assert_eq!(
            neg_rip_min_deref.find(&img_ref),
            Some(0x0000_0000_FFFF_824C)
        );
        assert_eq!(
            neg_rip_min_deref.addr(&img_ref),
            Some(0x0000_0000_FFFF_824C)
        );
        assert_eq!(
            neg_rip_min_deref.find_range(&code),
            Some(0x0000_0000_FFFF_804C)
        );
        assert_eq!(neg_rip_min_noderef.find(&img_ref), Some(0x250));
        assert_eq!(
            neg_rip_min_noderef.addr(&img_ref),
            Some(0x0000_0000_FFFF_824C)
        );

        let img_mut = ImageMut::from_bytes(&mut pe_bytes).expect("valid mutable PE32+");
        assert_eq!(pos_ctrl.find_mut(&img_mut), Some(0x245));
        assert_eq!(neg_rva_deref.find_mut(&img_mut), None);
        assert_eq!(neg_rva_deref.addr_mut(&img_mut), None);
        assert_eq!(neg_rva_noderef.find_mut(&img_mut), Some(0x220));
        assert_eq!(neg_rva_noderef.addr_mut(&img_mut), None);
        assert_eq!(neg_rip_m1.find_mut(&img_mut), Some(0x0000_0001_0000_023F));
        assert_eq!(
            neg_rip_min_noderef.addr_mut(&img_mut),
            Some(0x0000_0000_FFFF_824C)
        );

        // Large-buffer witness distinguishing exact C++ `i16::MIN -> 0xFFFF_8000u32`
        // from an erroneous zero-extension (`0x0000_8000u32`). Both a `0x8010`-byte
        // heap range and a `0x8210`-byte PE32+ image (`.text` at RVA `0x200`) keep
        // `base + 0x8000..base + 0x8004` readable and disjoint from the positive
        // `i16::MAX` (`0x7FFF`) displacement window.
        let mut large_range = vec![0x90u8; 0x8010];
        // Match A at range offset 0x0000 (PE RVA 0x0200): `pat_call` (`E8 ? ? ? ? C3`).
        // Positive `i16::MAX` (`0x7FFF`) reads `large_range[0x7FFF..0x8003]` (PE `0x81FF..0x8203`).
        large_range[0x0000..0x0006].copy_from_slice(&[0xE8, 0x11, 0x22, 0x33, 0x44, 0xC3]);
        large_range[0x7FFF..0x8003].copy_from_slice(&[0x78, 0x56, 0x34, 0x12]);

        // Match B at range offset 0x0008 (PE RVA 0x0208): `pat_jmp_nop` (`E9 ? ? ? ? 90`).
        // Erroneous zero-extended `i16::MIN` (`0x8000`) would read
        // `large_range[0x8008..0x800C]` (PE `0x8208..0x820C`), completely disjoint
        // from Match A's `0x7FFF..0x8003` window.
        large_range[0x0008..0x000E].copy_from_slice(&[0xE9, 0x55, 0x66, 0x77, 0x88, 0x90]);
        large_range[0x8008..0x800C].copy_from_slice(&[0x21, 0x43, 0x65, 0x01]);

        let mut large_builder = SyntheticPeBuilder::new(0x8210, 0x44, PREFERRED_BASE);
        large_builder.add_section(
            b".text",
            0x200,
            0x8010,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_NOT_PAGED,
            &large_range,
        );
        let mut large_pe_bytes = large_builder.build();
        assert_eq!(large_pe_bytes.len(), 0x8210);

        let pos_rva_max_deref = Info::new(
            pat_call,
            Some(Rel {
                rva_off: i16::MAX,
                rip_off: 5,
                deref: true,
            }),
        );
        let pos_rva_max_noderef = Info::new(
            pat_call,
            Some(Rel {
                rva_off: i16::MAX,
                rip_off: 5,
                deref: false,
            }),
        );
        let neg_rva_min_deref = Info::new(
            pat_jmp_nop,
            Some(Rel {
                rva_off: i16::MIN,
                rip_off: 5,
                deref: true,
            }),
        );
        let neg_rva_min_noderef = Info::new(
            pat_jmp_nop,
            Some(Rel {
                rva_off: i16::MIN,
                rip_off: 5,
                deref: false,
            }),
        );

        // Prove the erroneous zero-extended `0x8000` window is genuinely viable on
        // the actual range slice (`0x0008 + 5 + 0x0165_4321 = 0x0165_432E`).
        assert_eq!(&large_range[0x7FFF..0x8003], &[0x78, 0x56, 0x34, 0x12]);
        assert_eq!(&large_range[0x8008..0x800C], &[0x21, 0x43, 0x65, 0x01]);
        assert_eq!(
            scan::resolve_rel_offset(&large_range, 0x0008, 0x8000, 5),
            Some(0x0165_432E)
        );

        // Range view (`find_range`):
        // - positive `i16::MAX`: `0x0000 + 5 + 0x1234_5678 = 0x1234_567D`
        // - negative `i16::MIN`: `0xFFFF_8000` exceeds buffer (`None` for `deref = true`,
        //   match offset `0x0008` for `deref = false`)
        assert_eq!(
            pos_rva_max_deref.find_range(&large_range),
            Some(0x1234_567D)
        );
        assert_eq!(pos_rva_max_noderef.find_range(&large_range), Some(0x0000));
        assert_eq!(neg_rva_min_deref.find_range(&large_range), None);
        assert_eq!(neg_rva_min_noderef.find_range(&large_range), Some(0x0008));

        // Read-only PE32+ view (`find` / `addr`):
        {
            let large_img_ref =
                ImageRef::from_bytes(&large_pe_bytes).expect("valid large synthetic PE32+");
            assert_eq!(
                &large_img_ref.as_bytes()[0x81FF..0x8203],
                &[0x78, 0x56, 0x34, 0x12]
            );
            assert_eq!(
                &large_img_ref.as_bytes()[0x8208..0x820C],
                &[0x21, 0x43, 0x65, 0x01]
            );
            // Erroneous zero-extended `0x8000` window is viable on the built `ImageRef`
            // (`0x0208 + 5 + 0x0165_4321 = 0x0165_452E`).
            assert_eq!(
                scan::resolve_rel_offset(large_img_ref.as_bytes(), 0x0208, 0x8000, 5),
                Some(0x0165_452E)
            );

            assert_eq!(pos_rva_max_deref.find(&large_img_ref), Some(0x1234_587D));
            assert_eq!(pos_rva_max_deref.addr(&large_img_ref), Some(0x1234_587D));
            assert_eq!(pos_rva_max_noderef.find(&large_img_ref), Some(0x0200));
            assert_eq!(pos_rva_max_noderef.addr(&large_img_ref), Some(0x1234_587D));

            assert_eq!(neg_rva_min_deref.find(&large_img_ref), None);
            assert_eq!(neg_rva_min_deref.addr(&large_img_ref), None);
            assert_eq!(neg_rva_min_noderef.find(&large_img_ref), Some(0x0208));
            assert_eq!(neg_rva_min_noderef.addr(&large_img_ref), None);
        }

        // Mutable PE32+ view (`find_mut` / `addr_mut`):
        {
            let large_img_mut =
                ImageMut::from_bytes(&mut large_pe_bytes).expect("valid large mutable PE32+");
            assert_eq!(
                scan::resolve_rel_offset(large_img_mut.as_bytes(), 0x0208, 0x8000, 5),
                Some(0x0165_452E)
            );

            assert_eq!(
                pos_rva_max_deref.find_mut(&large_img_mut),
                Some(0x1234_587D)
            );
            assert_eq!(
                pos_rva_max_deref.addr_mut(&large_img_mut),
                Some(0x1234_587D)
            );
            assert_eq!(pos_rva_max_noderef.find_mut(&large_img_mut), Some(0x0200));
            assert_eq!(
                pos_rva_max_noderef.addr_mut(&large_img_mut),
                Some(0x1234_587D)
            );

            assert_eq!(neg_rva_min_deref.find_mut(&large_img_mut), None);
            assert_eq!(neg_rva_min_deref.addr_mut(&large_img_mut), None);
            assert_eq!(neg_rva_min_noderef.find_mut(&large_img_mut), Some(0x0208));
            assert_eq!(neg_rva_min_noderef.addr_mut(&large_img_mut), None);
        }
    }

    #[test]
    fn find_vs_addr_across_rel_absent_deref_false_and_deref_true() {
        const PREFERRED_BASE: u64 = 0x0000_0001_4000_0000;
        let mut builder = SyntheticPeBuilder::new(0x400, 0x44, PREFERRED_BASE);
        let mut text = [0x90u8; 0x180];

        // 1. `rel = None` (`HVLOADER_LAUNCH_HV`) at section offset 0x10 -> RVA 0x210.
        text[0x10..0x24].copy_from_slice(&[
            0x48, 0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48,
            0x83, 0xEC, 0x28, 0x48, 0x89, 0x25,
        ]);

        // 2a. `rel = Some(..., deref: false)` (`INTEL_VMEXIT_HANDLER`, positive disp +0x35)
        // at section offset 0x40 -> RVA 0x240, resolved target = 0x240 + 5 + 0x35 = 0x27A.
        text[0x40..0x4C].copy_from_slice(&[
            0xE8, 0x35, 0x00, 0x00, 0x00, 0xE9, 0x11, 0x22, 0x33, 0x44, 0x74, 0x0D,
        ]);

        // 2b. `rel = Some(..., deref: false)` (`AMD_VMEXIT_HANDLER`, negative disp -0x35)
        // at section offset 0x60 -> RVA 0x260, resolved target = 0x260 + 5 - 0x35 = 0x230.
        text[0x60..0x6A]
            .copy_from_slice(&[0xE8, 0xCB, 0xFF, 0xFF, 0xFF, 0x48, 0x89, 0x04, 0x24, 0xE9]);

        // 2c. `rel = Some(..., deref: false)` (`CURR_CPU_ID_GS_OFF`, rip_off = 0, rva_off = 4)
        // at section offset 0x80 -> RVA 0x280, disp = +0x120 -> addr = 0x280 + 0 + 0x120 = 0x3A0.
        text[0x80..0x92].copy_from_slice(&[
            0x65, 0x8B, 0x14, 0x25, 0x20, 0x01, 0x00, 0x00, 0x48, 0x8D, 0x0D, 0xAA, 0xBB, 0xCC,
            0xDD, 0x44, 0x8B, 0x05,
        ]);

        // 3a. `rel = Some(..., deref: true)` (`LOAD_PE_IMG`, positive disp +0x26)
        // at section offset 0xB0 -> RVA 0x2B0, rip = 0x2BA, target = 0x2E0.
        text[0xB0..0xC5].copy_from_slice(&[
            0x48, 0x89, 0x44, 0x24, 0x30, 0xE8, 0x26, 0x00, 0x00, 0x00, 0x8B, 0xD8, 0xEB, 0x12,
            0xBB, 0x01, 0x02, 0x03, 0x04, 0x48, 0x8B,
        ]);
        // Plant an 8-byte poison pointer at the resolved target `0x2E0` (section `0xE0`)
        // to prove `deref = true` performs relative decoding, NOT indirect pointer loading.
        text[0xE0..0xE8].copy_from_slice(&0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes());

        // 3b. Custom `deref = true` with negative disp `-0x25` at section offset 0x110
        // (RVA 0x310): `rip = 0x315`, target = `0x315 - 0x25 = 0x2F0` (range `0xF0`).
        text[0x110..0x116].copy_from_slice(&[0xE9, 0xDB, 0xFF, 0xFF, 0xFF, 0xC3]);

        builder.add_section(
            b".text",
            0x200,
            0x180,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_NOT_PAGED,
            &text,
        );

        let mut pe_bytes = builder.build();
        let neg_deref_sig: Info<6> = Info::new(
            parse_sig("E9 ? ? ? ? C3"),
            Some(Rel {
                rva_off: 1,
                rip_off: 5,
                deref: true,
            }),
        );

        {
            let img_ref = ImageRef::from_bytes(&pe_bytes).expect("valid PE32+");
            assert_eq!(img_ref.image_base(), PREFERRED_BASE);

            // `rel = None`
            assert_eq!(HVLOADER_LAUNCH_HV.find(&img_ref), Some(0x210));
            assert_eq!(HVLOADER_LAUNCH_HV.addr(&img_ref), Some(0x210));
            assert_eq!(HVLOADER_LAUNCH_HV.find_range(&text), Some(0x10));

            // `rel = Some(..., deref: false)`: `find*` stays at match, `addr` follows `rel`.
            assert_eq!(INTEL_VMEXIT_HANDLER.find(&img_ref), Some(0x240));
            assert_eq!(INTEL_VMEXIT_HANDLER.addr(&img_ref), Some(0x27A));
            assert_eq!(INTEL_VMEXIT_HANDLER.find_range(&text), Some(0x40));

            assert_eq!(AMD_VMEXIT_HANDLER.find(&img_ref), Some(0x260));
            assert_eq!(AMD_VMEXIT_HANDLER.addr(&img_ref), Some(0x230));
            assert_eq!(AMD_VMEXIT_HANDLER.find_range(&text), Some(0x60));

            assert_eq!(CURR_CPU_ID_GS_OFF.find(&img_ref), Some(0x280));
            assert_eq!(CURR_CPU_ID_GS_OFF.addr(&img_ref), Some(0x3A0));
            assert_eq!(CURR_CPU_ID_GS_OFF.find_range(&text), Some(0x80));

            // `rel = Some(..., deref: true)`: both `find*` and `addr` decode target offset.
            assert_eq!(LOAD_PE_IMG.find(&img_ref), Some(0x2E0));
            assert_eq!(LOAD_PE_IMG.addr(&img_ref), Some(0x2E0));
            assert_ne!(LOAD_PE_IMG.find(&img_ref), Some(0x2B0));
            assert_ne!(LOAD_PE_IMG.find(&img_ref), Some(0xDEAD_BEEF_CAFE_BABEusize));
            assert_ne!(
                LOAD_PE_IMG.find(&img_ref),
                Some((PREFERRED_BASE as usize).wrapping_add(0x2E0))
            );
            assert_eq!(LOAD_PE_IMG.find_range(&text), Some(0xE0));

            assert_eq!(neg_deref_sig.find(&img_ref), Some(0x2F0));
            assert_eq!(neg_deref_sig.addr(&img_ref), Some(0x2F0));
            assert_eq!(neg_deref_sig.find_range(&text), Some(0xF0));
        }

        {
            let mut img_mut = ImageMut::from_bytes(&mut pe_bytes).expect("valid ImageMut");
            assert_eq!(HVLOADER_LAUNCH_HV.find_mut(&img_mut), Some(0x210));
            assert_eq!(HVLOADER_LAUNCH_HV.addr_mut(&img_mut), Some(0x210));

            assert_eq!(INTEL_VMEXIT_HANDLER.find_mut(&img_mut), Some(0x240));
            assert_eq!(INTEL_VMEXIT_HANDLER.addr_mut(&mut img_mut), Some(0x27A));

            assert_eq!(AMD_VMEXIT_HANDLER.find_mut(&img_mut), Some(0x260));
            assert_eq!(AMD_VMEXIT_HANDLER.addr_mut(&img_mut), Some(0x230));

            assert_eq!(CURR_CPU_ID_GS_OFF.find_mut(&img_mut), Some(0x280));
            assert_eq!(CURR_CPU_ID_GS_OFF.addr_mut(&img_mut), Some(0x3A0));

            assert_eq!(LOAD_PE_IMG.find_mut(&mut img_mut), Some(0x2E0));
            assert_eq!(LOAD_PE_IMG.addr_mut(&img_mut), Some(0x2E0));

            assert_eq!(neg_deref_sig.find_mut(&img_mut), Some(0x2F0));
            assert_eq!(neg_deref_sig.addr_mut(&img_mut), Some(0x2F0));
        }
    }

    #[test]
    fn all_seven_named_constants_scan_real_pe_and_code_range_with_section_filter_and_miss() {
        const PREFERRED_BASE: u64 = 0xFFFF_F800_7000_0000;

        // Build non-code `.data` section seeded with decoys for all 7 signatures.
        let mut data_sec = [0x90u8; 0x180];
        data_sec[0x04..0x19].copy_from_slice(&[
            0x48, 0x89, 0x44, 0x24, 0x77, 0xE8, 0x55, 0x00, 0x00, 0x00, 0x8B, 0xD8, 0xEB, 0x01,
            0xBB, 0x10, 0x20, 0x30, 0x40, 0x48, 0x8B,
        ]);
        data_sec[0x20..0x34].copy_from_slice(&[
            0x48, 0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48,
            0x83, 0xEC, 0x40, 0x48, 0x89, 0x25,
        ]);
        data_sec[0x40..0x4C].copy_from_slice(&[
            0xE8, 0x77, 0x00, 0x00, 0x00, 0xE9, 0x01, 0x02, 0x03, 0x04, 0x74, 0x0D,
        ]);
        data_sec[0x60..0x6A]
            .copy_from_slice(&[0xE8, 0x77, 0x00, 0x00, 0x00, 0x48, 0x89, 0x04, 0x24, 0xE9]);
        data_sec[0x80..0x99].copy_from_slice(&[
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x01, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x88, 0x02, 0x00,
            0x00, 0x00, 0x48, 0x8B, 0x81, 0x03, 0x00, 0x00, 0x00, 0x48, 0x8B,
        ]);
        data_sec[0xA0..0xB0].copy_from_slice(&[0xCC; 16]);
        data_sec[0xC0..0xD2].copy_from_slice(&[
            0x65, 0x8B, 0x14, 0x25, 0x99, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x0D, 0x01, 0x02, 0x03,
            0x04, 0x44, 0x8B, 0x05,
        ]);

        // Positive control on raw `.data` bytes: proves every decoy genuinely
        // matches so the PE `None` results below cannot be vacuous.
        assert_eq!(LOAD_PE_IMG.find_range(&data_sec), Some(0x63));
        assert_eq!(HVLOADER_LAUNCH_HV.find_range(&data_sec), Some(0x20));
        assert_eq!(INTEL_VMEXIT_HANDLER.find_range(&data_sec), Some(0x40));
        assert_eq!(AMD_VMEXIT_HANDLER.find_range(&data_sec), Some(0x60));
        assert_eq!(AMD_VMCB_GADGET.find_range(&data_sec), Some(0x80));
        assert_eq!(CODE_CAVE_16.find_range(&data_sec), Some(0xA0));
        assert_eq!(CURR_CPU_ID_GS_OFF.find_range(&data_sec), Some(0xC0));

        // Negative control: image with ONLY `.data` decoys must miss all 7 constants
        // under default `ScanOptions { skip_data: true, skip_pageable: false }`.
        {
            let mut data_only = SyntheticPeBuilder::new(0x400, 0x44, PREFERRED_BASE);
            data_only.add_section(
                b".data",
                0x200,
                0x180,
                SectionCharacteristics::CNT_INIT_DATA
                    | SectionCharacteristics::MEM_READ
                    | SectionCharacteristics::MEM_WRITE,
                &data_sec,
            );
            let mut raw = data_only.build();
            let img_ref = ImageRef::from_bytes(&raw).expect("valid data-only PE32+");
            let include_data = ScanOptions {
                skip_pageable: false,
                skip_data: false,
            };
            // Positive control on the built data-only PE32+ image itself: proves
            // every decoy is reachable via PE section scanning when `skip_data`
            // is disabled, before verifying default filtering returns `None`.
            assert_eq!(
                img_ref.sig_scan_with(LOAD_PE_IMG.pattern.as_slice(), include_data),
                Some(0x204)
            );
            assert_eq!(
                img_ref.sig_scan_with(HVLOADER_LAUNCH_HV.pattern.as_slice(), include_data),
                Some(0x220)
            );
            assert_eq!(
                img_ref.sig_scan_with(INTEL_VMEXIT_HANDLER.pattern.as_slice(), include_data),
                Some(0x240)
            );
            assert_eq!(
                img_ref.sig_scan_with(AMD_VMEXIT_HANDLER.pattern.as_slice(), include_data),
                Some(0x260)
            );
            assert_eq!(
                img_ref.sig_scan_with(AMD_VMCB_GADGET.pattern.as_slice(), include_data),
                Some(0x280)
            );
            assert_eq!(
                img_ref.sig_scan_with(CODE_CAVE_16.pattern.as_slice(), include_data),
                Some(0x2A0)
            );
            assert_eq!(
                img_ref.sig_scan_with(CURR_CPU_ID_GS_OFF.pattern.as_slice(), include_data),
                Some(0x2C0)
            );
            assert_eq!(LOAD_PE_IMG.find(&img_ref), None);
            assert_eq!(LOAD_PE_IMG.addr(&img_ref), None);
            assert_eq!(HVLOADER_LAUNCH_HV.find(&img_ref), None);
            assert_eq!(HVLOADER_LAUNCH_HV.addr(&img_ref), None);
            assert_eq!(INTEL_VMEXIT_HANDLER.find(&img_ref), None);
            assert_eq!(INTEL_VMEXIT_HANDLER.addr(&img_ref), None);
            assert_eq!(AMD_VMEXIT_HANDLER.find(&img_ref), None);
            assert_eq!(AMD_VMEXIT_HANDLER.addr(&img_ref), None);
            assert_eq!(AMD_VMCB_GADGET.find(&img_ref), None);
            assert_eq!(AMD_VMCB_GADGET.addr(&img_ref), None);
            assert_eq!(CODE_CAVE_16.find(&img_ref), None);
            assert_eq!(CODE_CAVE_16.addr(&img_ref), None);
            assert_eq!(CURR_CPU_ID_GS_OFF.find(&img_ref), None);
            assert_eq!(CURR_CPU_ID_GS_OFF.addr(&img_ref), None);

            let img_mut = ImageMut::from_bytes(&mut raw).expect("valid data-only ImageMut");
            assert_eq!(LOAD_PE_IMG.find_mut(&img_mut), None);
            assert_eq!(CODE_CAVE_16.addr_mut(&img_mut), None);
        }

        // Pageable code section (`CNT_CODE` without `MEM_NOT_PAGED`) at RVA 0x400:
        // must be scanned by default (`skip_pageable = false`).
        let mut page_code = [0x90u8; 0x180];

        // 1. `LOAD_PE_IMG` at 0x404, rip = 0x40E, disp = -0x0C (F4 FF FF FF) -> target 0x402.
        page_code[0x04..0x19].copy_from_slice(&[
            0x48, 0x89, 0x44, 0x24, 0x20, 0xE8, 0xF4, 0xFF, 0xFF, 0xFF, 0x8B, 0xD8, 0xEB, 0x08,
            0xBB, 0x05, 0x06, 0x07, 0x08, 0x48, 0x8B,
        ]);
        // 2. `HVLOADER_LAUNCH_HV` at 0x420.
        page_code[0x20..0x34].copy_from_slice(&[
            0x48, 0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48,
            0x83, 0xEC, 0x38, 0x48, 0x89, 0x25,
        ]);
        // 3. `INTEL_VMEXIT_HANDLER` at 0x440, rip = 0x445, disp = +0x1B -> addr = 0x460.
        page_code[0x40..0x4C].copy_from_slice(&[
            0xE8, 0x1B, 0x00, 0x00, 0x00, 0xE9, 0xAA, 0xBB, 0xCC, 0xDD, 0x74, 0x0D,
        ]);
        // 4. `AMD_VMEXIT_HANDLER` at 0x460, rip = 0x465, disp = -0x25 (DB FF FF FF) -> addr = 0x440.
        page_code[0x60..0x6A]
            .copy_from_slice(&[0xE8, 0xDB, 0xFF, 0xFF, 0xFF, 0x48, 0x89, 0x04, 0x24, 0xE9]);
        // 5. `AMD_VMCB_GADGET` at 0x480.
        page_code[0x80..0x99].copy_from_slice(&[
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x18, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x88, 0x30, 0x01,
            0x00, 0x00, 0x48, 0x8B, 0x81, 0x48, 0x02, 0x00, 0x00, 0x48, 0x8B,
        ]);
        // 6. `CODE_CAVE_16` at 0x4A0.
        page_code[0xA0..0xB0].copy_from_slice(&[0xCC; 16]);
        // 7. `CURR_CPU_ID_GS_OFF` at 0x4C0, rva_off = 4, rip_off = 0, disp = +0x38 -> addr = 0x4F8.
        page_code[0xC0..0xD2].copy_from_slice(&[
            0x65, 0x8B, 0x14, 0x25, 0x38, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x0D, 0x11, 0x22, 0x33,
            0x44, 0x44, 0x8B, 0x05,
        ]);

        let mut builder = SyntheticPeBuilder::new(0x600, 0x44, PREFERRED_BASE);
        builder.add_section(
            b".data",
            0x200,
            0x180,
            SectionCharacteristics::CNT_INIT_DATA
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_WRITE,
            &data_sec,
        );
        builder.add_section(
            b"PAGE",
            0x400,
            0x180,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ,
            &page_code,
        );
        let mut pe_bytes = builder.build();

        let miss_sig: Info<6> = Info::new(parse_sig("DE AD BE EF CA FE"), None);
        let empty_sig: Info<0> = Info::new(SigPattern([]), None);

        {
            let img_ref = ImageRef::from_bytes(&pe_bytes).expect("valid full PE32+");
            assert_eq!(img_ref.image_base(), PREFERRED_BASE);

            assert_eq!(LOAD_PE_IMG.find(&img_ref), Some(0x402));
            assert_eq!(LOAD_PE_IMG.addr(&img_ref), Some(0x402));
            assert_ne!(
                LOAD_PE_IMG.find(&img_ref),
                Some((PREFERRED_BASE as usize).wrapping_add(0x402))
            );
            assert_eq!(LOAD_PE_IMG.find_range(&page_code), Some(0x02));

            assert_eq!(HVLOADER_LAUNCH_HV.find(&img_ref), Some(0x420));
            assert_eq!(HVLOADER_LAUNCH_HV.addr(&img_ref), Some(0x420));
            assert_eq!(HVLOADER_LAUNCH_HV.find_range(&page_code), Some(0x20));

            assert_eq!(INTEL_VMEXIT_HANDLER.find(&img_ref), Some(0x440));
            assert_eq!(INTEL_VMEXIT_HANDLER.addr(&img_ref), Some(0x460));
            assert_eq!(INTEL_VMEXIT_HANDLER.find_range(&page_code), Some(0x40));

            assert_eq!(AMD_VMEXIT_HANDLER.find(&img_ref), Some(0x460));
            assert_eq!(AMD_VMEXIT_HANDLER.addr(&img_ref), Some(0x440));
            assert_eq!(AMD_VMEXIT_HANDLER.find_range(&page_code), Some(0x60));

            assert_eq!(AMD_VMCB_GADGET.find(&img_ref), Some(0x480));
            assert_eq!(AMD_VMCB_GADGET.addr(&img_ref), Some(0x480));
            assert_eq!(AMD_VMCB_GADGET.find_range(&page_code), Some(0x80));

            assert_eq!(CODE_CAVE_16.find(&img_ref), Some(0x4A0));
            assert_eq!(CODE_CAVE_16.addr(&img_ref), Some(0x4A0));
            assert_eq!(CODE_CAVE_16.find_range(&page_code), Some(0xA0));

            assert_eq!(CURR_CPU_ID_GS_OFF.find(&img_ref), Some(0x4C0));
            assert_eq!(CURR_CPU_ID_GS_OFF.addr(&img_ref), Some(0x4F8));
            assert_eq!(CURR_CPU_ID_GS_OFF.find_range(&page_code), Some(0xC0));

            assert_eq!(miss_sig.find(&img_ref), None);
            assert_eq!(miss_sig.addr(&img_ref), None);
            assert_eq!(miss_sig.find_range(&page_code), None);
            assert_eq!(empty_sig.find(&img_ref), None);
            assert_eq!(empty_sig.addr(&img_ref), None);
            assert_eq!(empty_sig.find_range(&page_code), None);
        }

        {
            let img_mut = ImageMut::from_bytes(&mut pe_bytes).expect("valid full ImageMut");
            assert_eq!(LOAD_PE_IMG.find_mut(&img_mut), Some(0x402));
            assert_eq!(LOAD_PE_IMG.addr_mut(&img_mut), Some(0x402));
            assert_eq!(HVLOADER_LAUNCH_HV.find_mut(&img_mut), Some(0x420));
            assert_eq!(INTEL_VMEXIT_HANDLER.find_mut(&img_mut), Some(0x440));
            assert_eq!(INTEL_VMEXIT_HANDLER.addr_mut(&img_mut), Some(0x460));
            assert_eq!(AMD_VMEXIT_HANDLER.find_mut(&img_mut), Some(0x460));
            assert_eq!(AMD_VMEXIT_HANDLER.addr_mut(&img_mut), Some(0x440));
            assert_eq!(AMD_VMCB_GADGET.find_mut(&img_mut), Some(0x480));
            assert_eq!(CODE_CAVE_16.find_mut(&img_mut), Some(0x4A0));
            assert_eq!(CURR_CPU_ID_GS_OFF.find_mut(&img_mut), Some(0x4C0));
            assert_eq!(CURR_CPU_ID_GS_OFF.addr_mut(&img_mut), Some(0x4F8));
            assert_eq!(miss_sig.find_mut(&img_mut), None);
            assert_eq!(miss_sig.addr_mut(&img_mut), None);
            assert_eq!(empty_sig.find_mut(&img_mut), None);
            assert_eq!(empty_sig.addr_mut(&img_mut), None);
        }

        // Corrupting a single literal byte in a 16-byte code cave turns a match into `None`.
        let mut short_cave = [0xCCu8; 16];
        short_cave[15] = 0x90;
        assert_eq!(CODE_CAVE_16.find_range(&short_cave), None);
    }

    #[test]
    fn offset_zero_distinct_from_miss_and_wraparound_offsets() {
        let pat: SigPattern<6> = parse_sig("E8 ? ? ? ? C3");
        let sig_none = Info::new(pat, None);
        let sig_noderef = Info::new(
            pat,
            Some(Rel {
                rva_off: 1,
                rip_off: 5,
                deref: false,
            }),
        );
        let sig_deref = Info::new(
            pat,
            Some(Rel {
                rva_off: 1,
                rip_off: 5,
                deref: true,
            }),
        );

        // Direct match at offset 0 AND relative resolution `0 + 5 + (-5) == 0`.
        let mut range = [0xE8, 0xFB, 0xFF, 0xFF, 0xFF, 0xC3];
        assert_eq!(sig_none.find_range(&range), Some(0));
        assert_eq!(sig_noderef.find_range(&range), Some(0));
        assert_eq!(sig_deref.find_range(&range), Some(0));

        // Perturbing byte 0 yields `None`, distinct from `Some(0)`.
        range[0] = 0xE9;
        assert_eq!(sig_none.find_range(&range), None);
        assert_eq!(sig_noderef.find_range(&range), None);
        assert_eq!(sig_deref.find_range(&range), None);

        // Negative wraparound in range: `0x10 + 5 + (-0x25) == -0x10 mod 2^64`.
        let mut wrap_buf = [0x90u8; 0x20];
        wrap_buf[0x10..0x16].copy_from_slice(&[0xE8, 0xDB, 0xFF, 0xFF, 0xFF, 0xC3]);
        assert_eq!(
            sig_deref.find_range(&wrap_buf),
            Some(0xFFFF_FFFF_FFFF_FFF0usize)
        );

        // Real PE32+ image where relative resolution lands on exact image offset 0,
        // wraps modulo 2^64 on `i32::MIN`, and resolves out-of-image on `i32::MAX`:
        // - match 1 at RVA 0x210, rip = 0x215, disp = -0x215 (EB FD FF FF) -> 0
        // - match 2 at RVA 0x220, rip = 0x225, disp = i32::MIN (00 00 00 80) -> 0xFFFF_FFFF_8000_0225
        // - match 3 at RVA 0x230, rip = 0x235, disp = i32::MAX (FF FF FF 7F) -> 0x0000_0000_8000_0234
        const PREFERRED_BASE: u64 = 0x0000_0001_8000_0000;
        let mut builder = SyntheticPeBuilder::new(0x300, 0x44, PREFERRED_BASE);
        let mut text = [0x90u8; 0x40];
        text[0x10..0x16].copy_from_slice(&[0xE8, 0xEB, 0xFD, 0xFF, 0xFF, 0xC3]);
        text[0x20..0x26].copy_from_slice(&[0xE9, 0x00, 0x00, 0x00, 0x80, 0xC3]);
        text[0x30..0x36].copy_from_slice(&[0xE9, 0xFF, 0xFF, 0xFF, 0x7F, 0x90]);
        builder.add_section(
            b".text",
            0x200,
            0x40,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_NOT_PAGED,
            &text,
        );
        let mut pe_bytes = builder.build();

        let sig_i32_min: Info<6> = Info::new(
            parse_sig("E9 ? ? ? ? C3"),
            Some(Rel {
                rva_off: 1,
                rip_off: 5,
                deref: true,
            }),
        );
        let sig_i32_max: Info<6> = Info::new(
            parse_sig("E9 ? ? ? ? 90"),
            Some(Rel {
                rva_off: 1,
                rip_off: 5,
                deref: true,
            }),
        );

        {
            let img_ref = ImageRef::from_bytes(&pe_bytes).expect("valid PE32+");
            assert_eq!(sig_deref.find(&img_ref), Some(0));
            assert_eq!(sig_deref.addr(&img_ref), Some(0));
            assert_ne!(sig_deref.find(&img_ref), Some(PREFERRED_BASE as usize));
            assert_eq!(sig_noderef.find(&img_ref), Some(0x210));
            assert_eq!(sig_noderef.addr(&img_ref), Some(0));

            // Exact 32-bit sign extension + 64-bit wraparound on `i32::MIN` (not zero-extended).
            assert_eq!(sig_i32_min.find(&img_ref), Some(0xFFFF_FFFF_8000_0225usize));
            assert_eq!(sig_i32_min.addr(&img_ref), Some(0xFFFF_FFFF_8000_0225usize));
            assert_ne!(sig_i32_min.find(&img_ref), Some(0x0000_0000_8000_0225usize));
            assert_eq!(
                sig_i32_min.find_range(&text),
                Some(0xFFFF_FFFF_8000_0025usize)
            );

            // Out-of-image positive `i32::MAX` displacement.
            assert_eq!(sig_i32_max.find(&img_ref), Some(0x0000_0000_8000_0234usize));
            assert_eq!(sig_i32_max.addr(&img_ref), Some(0x0000_0000_8000_0234usize));
            assert_eq!(
                sig_i32_max.find_range(&text),
                Some(0x0000_0000_8000_0034usize)
            );
        }

        {
            let img_mut = ImageMut::from_bytes(&mut pe_bytes).expect("valid ImageMut");
            assert_eq!(sig_deref.find_mut(&img_mut), Some(0));
            assert_eq!(sig_deref.addr_mut(&img_mut), Some(0));
            assert_eq!(sig_noderef.find_mut(&img_mut), Some(0x210));
            assert_eq!(sig_noderef.addr_mut(&img_mut), Some(0));
            assert_eq!(
                sig_i32_min.find_mut(&img_mut),
                Some(0xFFFF_FFFF_8000_0225usize)
            );
            assert_eq!(
                sig_i32_min.addr_mut(&img_mut),
                Some(0xFFFF_FFFF_8000_0225usize)
            );
            assert_eq!(
                sig_i32_max.find_mut(&img_mut),
                Some(0x0000_0000_8000_0234usize)
            );
            assert_eq!(
                sig_i32_max.addr_mut(&img_mut),
                Some(0x0000_0000_8000_0234usize)
            );
        }

        // Direct PE32+ base-0 match via a `CNT_CODE` section covering RVA `0..0x40`
        // with empty section data (preserving the valid `MZ` DOS header intact).
        let mut hdr_builder = SyntheticPeBuilder::new(0x200, 0x44, PREFERRED_BASE);
        hdr_builder.add_section(
            b".hdr",
            0,
            0x40,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_NOT_PAGED,
            &[],
        );
        let mut hdr_pe_bytes = hdr_builder.build();
        assert_eq!(hdr_pe_bytes.len(), 0x200);
        assert_eq!(&hdr_pe_bytes[0..2], &[0x4D, 0x5A]);
        assert_eq!(&hdr_pe_bytes[2..6], &[0x00, 0x00, 0x00, 0x00]);
        assert_eq!(&hdr_pe_bytes[0x3C..0x40], &[0x44, 0x00, 0x00, 0x00]);

        let mz_pat: SigPattern<2> = parse_sig("4D 5A");
        let mz_perturbed_pat: SigPattern<2> = parse_sig("4D 5B");
        let nz_hdr_pat: SigPattern<2> = parse_sig("5A 00");

        let mz_sig: Info<2> = Info::new(mz_pat, None);
        let mz_perturbed_sig: Info<2> = Info::new(mz_perturbed_pat, None);

        // `Some(Rel)` descriptors at match-site RVA 0 across `deref: true` AND `deref: false`
        // for both zero target (`rva_off: 2, rip_off: 0` -> intact DOS bytes `[2..6] == 0`) and
        // nonzero target (`rva_off: 0x3C, rip_off: 0` -> intact `lfanew == 0x44`).
        let mz_rel_zero_deref: Info<2> = Info::new(
            mz_pat,
            Some(Rel {
                rva_off: 2,
                rip_off: 0,
                deref: true,
            }),
        );
        let mz_rel_zero_noderef: Info<2> = Info::new(
            mz_pat,
            Some(Rel {
                rva_off: 2,
                rip_off: 0,
                deref: false,
            }),
        );
        let mz_rel_nz_deref: Info<2> = Info::new(
            mz_pat,
            Some(Rel {
                rva_off: 0x3C,
                rip_off: 0,
                deref: true,
            }),
        );
        let mz_rel_nz_noderef: Info<2> = Info::new(
            mz_pat,
            Some(Rel {
                rva_off: 0x3C,
                rip_off: 0,
                deref: false,
            }),
        );

        // Nonzero match-site controls on the same intact `.hdr` image (`5A 00` at RVA 1).
        let nz_hdr_rel_zero_deref: Info<2> = Info::new(
            nz_hdr_pat,
            Some(Rel {
                rva_off: 1,
                rip_off: 0,
                deref: true,
            }),
        );
        let nz_hdr_rel_nz_deref: Info<2> = Info::new(
            nz_hdr_pat,
            Some(Rel {
                rva_off: 0x3B,
                rip_off: 0,
                deref: true,
            }),
        );
        let nz_hdr_rel_nz_noderef: Info<2> = Info::new(
            nz_hdr_pat,
            Some(Rel {
                rva_off: 0x3B,
                rip_off: 0,
                deref: false,
            }),
        );

        // Perturbed MZ pattern (`4D 5B`) misses across all `Some(Rel)` `deref`/target combos.
        let mz_perturbed_rel_zero_deref: Info<2> = Info::new(
            mz_perturbed_pat,
            Some(Rel {
                rva_off: 2,
                rip_off: 0,
                deref: true,
            }),
        );
        let mz_perturbed_rel_zero_noderef: Info<2> = Info::new(
            mz_perturbed_pat,
            Some(Rel {
                rva_off: 2,
                rip_off: 0,
                deref: false,
            }),
        );
        let mz_perturbed_rel_nz_deref: Info<2> = Info::new(
            mz_perturbed_pat,
            Some(Rel {
                rva_off: 0x3C,
                rip_off: 0,
                deref: true,
            }),
        );
        let mz_perturbed_rel_nz_noderef: Info<2> = Info::new(
            mz_perturbed_pat,
            Some(Rel {
                rva_off: 0x3C,
                rip_off: 0,
                deref: false,
            }),
        );

        {
            let hdr_ref =
                ImageRef::from_bytes(&hdr_pe_bytes).expect("valid PE32+ with RVA-0 code section");
            assert_eq!(hdr_ref.image_base(), PREFERRED_BASE);
            assert_eq!(hdr_ref.lfanew(), 0x44);
            assert_eq!(mz_sig.find(&hdr_ref), Some(0));
            assert_eq!(mz_sig.addr(&hdr_ref), Some(0));
            assert_ne!(mz_sig.find(&hdr_ref), Some(PREFERRED_BASE as usize));
            // Perturbed pattern misses on the same intact PE32+ image without corrupting headers.
            assert_eq!(mz_perturbed_sig.find(&hdr_ref), None);
            assert_eq!(mz_perturbed_sig.addr(&hdr_ref), None);

            // `Some(Rel)` match-site 0 paths (`deref: true` and `deref: false`, zero & nonzero targets).
            assert_eq!(mz_rel_zero_deref.find(&hdr_ref), Some(0));
            assert_eq!(mz_rel_zero_deref.addr(&hdr_ref), Some(0));
            assert_ne!(
                mz_rel_zero_deref.find(&hdr_ref),
                Some(PREFERRED_BASE as usize)
            );
            assert_eq!(mz_rel_zero_noderef.find(&hdr_ref), Some(0));
            assert_eq!(mz_rel_zero_noderef.addr(&hdr_ref), Some(0));

            assert_eq!(mz_rel_nz_deref.find(&hdr_ref), Some(0x44));
            assert_eq!(mz_rel_nz_deref.addr(&hdr_ref), Some(0x44));
            assert_ne!(mz_rel_nz_deref.find(&hdr_ref), Some(0));
            assert_ne!(
                mz_rel_nz_deref.find(&hdr_ref),
                Some((PREFERRED_BASE as usize).wrapping_add(0x44))
            );
            assert_eq!(mz_rel_nz_noderef.find(&hdr_ref), Some(0));
            assert_eq!(mz_rel_nz_noderef.addr(&hdr_ref), Some(0x44));

            // Nonzero match-site controls on the intact `.hdr` section.
            assert_eq!(nz_hdr_rel_zero_deref.find(&hdr_ref), Some(1));
            assert_eq!(nz_hdr_rel_zero_deref.addr(&hdr_ref), Some(1));
            assert_eq!(nz_hdr_rel_nz_deref.find(&hdr_ref), Some(0x45));
            assert_eq!(nz_hdr_rel_nz_deref.addr(&hdr_ref), Some(0x45));
            assert_eq!(nz_hdr_rel_nz_noderef.find(&hdr_ref), Some(1));
            assert_eq!(nz_hdr_rel_nz_noderef.addr(&hdr_ref), Some(0x45));

            // Perturbed MZ misses across all `Some(Rel)` combinations.
            assert_eq!(mz_perturbed_rel_zero_deref.find(&hdr_ref), None);
            assert_eq!(mz_perturbed_rel_zero_deref.addr(&hdr_ref), None);
            assert_eq!(mz_perturbed_rel_zero_noderef.find(&hdr_ref), None);
            assert_eq!(mz_perturbed_rel_zero_noderef.addr(&hdr_ref), None);
            assert_eq!(mz_perturbed_rel_nz_deref.find(&hdr_ref), None);
            assert_eq!(mz_perturbed_rel_nz_deref.addr(&hdr_ref), None);
            assert_eq!(mz_perturbed_rel_nz_noderef.find(&hdr_ref), None);
            assert_eq!(mz_perturbed_rel_nz_noderef.addr(&hdr_ref), None);
        }

        {
            let mut hdr_mut = ImageMut::from_bytes(&mut hdr_pe_bytes)
                .expect("valid mutable PE32+ with RVA-0 code section");
            assert_eq!(mz_sig.find_mut(&hdr_mut), Some(0));
            assert_eq!(mz_sig.addr_mut(&hdr_mut), Some(0));
            assert_eq!(mz_perturbed_sig.find_mut(&hdr_mut), None);
            assert_eq!(mz_perturbed_sig.addr_mut(&hdr_mut), None);

            assert_eq!(mz_rel_zero_deref.find_mut(&hdr_mut), Some(0));
            assert_eq!(mz_rel_zero_deref.find_mut(&mut hdr_mut), Some(0));
            assert_eq!(mz_rel_zero_deref.addr_mut(&hdr_mut), Some(0));
            assert_eq!(mz_rel_zero_deref.addr_mut(&mut hdr_mut), Some(0));
            assert_ne!(
                mz_rel_zero_deref.find_mut(&hdr_mut),
                Some(PREFERRED_BASE as usize)
            );
            assert_eq!(mz_rel_zero_noderef.find_mut(&hdr_mut), Some(0));
            assert_eq!(mz_rel_zero_noderef.addr_mut(&mut hdr_mut), Some(0));

            assert_eq!(mz_rel_nz_deref.find_mut(&hdr_mut), Some(0x44));
            assert_eq!(mz_rel_nz_deref.addr_mut(&mut hdr_mut), Some(0x44));
            assert_ne!(mz_rel_nz_deref.find_mut(&hdr_mut), Some(0));
            assert_eq!(mz_rel_nz_noderef.find_mut(&hdr_mut), Some(0));
            assert_eq!(mz_rel_nz_noderef.addr_mut(&mut hdr_mut), Some(0x44));

            assert_eq!(nz_hdr_rel_zero_deref.find_mut(&hdr_mut), Some(1));
            assert_eq!(nz_hdr_rel_zero_deref.addr_mut(&hdr_mut), Some(1));
            assert_eq!(nz_hdr_rel_nz_deref.find_mut(&hdr_mut), Some(0x45));
            assert_eq!(nz_hdr_rel_nz_deref.addr_mut(&mut hdr_mut), Some(0x45));
            assert_eq!(nz_hdr_rel_nz_noderef.find_mut(&hdr_mut), Some(1));
            assert_eq!(nz_hdr_rel_nz_noderef.addr_mut(&hdr_mut), Some(0x45));

            assert_eq!(mz_perturbed_rel_zero_deref.find_mut(&hdr_mut), None);
            assert_eq!(mz_perturbed_rel_zero_deref.addr_mut(&hdr_mut), None);
            assert_eq!(mz_perturbed_rel_zero_noderef.find_mut(&hdr_mut), None);
            assert_eq!(mz_perturbed_rel_zero_noderef.addr_mut(&hdr_mut), None);
            assert_eq!(mz_perturbed_rel_nz_deref.find_mut(&hdr_mut), None);
            assert_eq!(mz_perturbed_rel_nz_deref.addr_mut(&hdr_mut), None);
            assert_eq!(mz_perturbed_rel_nz_noderef.find_mut(&hdr_mut), None);
            assert_eq!(mz_perturbed_rel_nz_noderef.addr_mut(&hdr_mut), None);
        }

        // One-byte-offset (`addr % 2 == 1`) backing check for match-site 0 + `Some(Rel)` paths.
        {
            let mut hdr_unaligned_buf = AlignedBuf([0u8; 0x208]);
            assert_eq!(hdr_unaligned_buf.0.as_ptr().addr() % 8, 0);
            hdr_unaligned_buf.0[1..1 + hdr_pe_bytes.len()].copy_from_slice(&hdr_pe_bytes);
            let hdr_unaligned = &mut hdr_unaligned_buf.0[1..1 + hdr_pe_bytes.len()];
            assert_eq!(hdr_unaligned.as_ptr().addr() % 2, 1);

            {
                let hdr_ref = ImageRef::from_bytes(hdr_unaligned)
                    .expect("valid unaligned PE32+ with RVA-0 code section");
                assert_eq!(mz_rel_zero_deref.find(&hdr_ref), Some(0));
                assert_eq!(mz_rel_zero_deref.addr(&hdr_ref), Some(0));
                assert_eq!(mz_rel_zero_noderef.find(&hdr_ref), Some(0));
                assert_eq!(mz_rel_zero_noderef.addr(&hdr_ref), Some(0));
                assert_eq!(mz_rel_nz_deref.find(&hdr_ref), Some(0x44));
                assert_eq!(mz_rel_nz_deref.addr(&hdr_ref), Some(0x44));
                assert_eq!(mz_rel_nz_noderef.find(&hdr_ref), Some(0));
                assert_eq!(mz_rel_nz_noderef.addr(&hdr_ref), Some(0x44));
                assert_eq!(mz_perturbed_rel_zero_deref.find(&hdr_ref), None);
                assert_eq!(mz_perturbed_rel_zero_deref.addr(&hdr_ref), None);
                assert_eq!(mz_perturbed_rel_zero_noderef.find(&hdr_ref), None);
                assert_eq!(mz_perturbed_rel_zero_noderef.addr(&hdr_ref), None);
                assert_eq!(mz_perturbed_rel_nz_deref.find(&hdr_ref), None);
                assert_eq!(mz_perturbed_rel_nz_deref.addr(&hdr_ref), None);
                assert_eq!(mz_perturbed_rel_nz_noderef.find(&hdr_ref), None);
                assert_eq!(mz_perturbed_rel_nz_noderef.addr(&hdr_ref), None);
            }

            {
                let mut hdr_mut = ImageMut::from_bytes(hdr_unaligned)
                    .expect("valid unaligned ImageMut with RVA-0 code section");
                assert_eq!(mz_rel_zero_deref.find_mut(&hdr_mut), Some(0));
                assert_eq!(mz_rel_zero_deref.addr_mut(&mut hdr_mut), Some(0));
                assert_eq!(mz_rel_zero_noderef.find_mut(&hdr_mut), Some(0));
                assert_eq!(mz_rel_zero_noderef.addr_mut(&hdr_mut), Some(0));
                assert_eq!(mz_rel_nz_deref.find_mut(&hdr_mut), Some(0x44));
                assert_eq!(mz_rel_nz_deref.addr_mut(&mut hdr_mut), Some(0x44));
                assert_eq!(mz_rel_nz_noderef.find_mut(&hdr_mut), Some(0));
                assert_eq!(mz_rel_nz_noderef.addr_mut(&hdr_mut), Some(0x44));
                assert_eq!(mz_perturbed_rel_zero_deref.find_mut(&hdr_mut), None);
                assert_eq!(mz_perturbed_rel_zero_deref.addr_mut(&hdr_mut), None);
                assert_eq!(mz_perturbed_rel_zero_noderef.find_mut(&hdr_mut), None);
                assert_eq!(mz_perturbed_rel_zero_noderef.addr_mut(&hdr_mut), None);
                assert_eq!(mz_perturbed_rel_nz_deref.find_mut(&hdr_mut), None);
                assert_eq!(mz_perturbed_rel_nz_deref.addr_mut(&hdr_mut), None);
                assert_eq!(mz_perturbed_rel_nz_noderef.find_mut(&hdr_mut), None);
                assert_eq!(mz_perturbed_rel_nz_noderef.addr_mut(&hdr_mut), None);
            }
        }
    }

    #[test]
    fn last_valid_match_and_malformed_displacement_read_bounds() {
        const PREFERRED_BASE: u64 = 0xFFFF_F800_1234_0000;
        // `.text` occupies `[0x200, 0x220)` right up to `buf.len() == 0x220`.
        let mut builder = SyntheticPeBuilder::new(0x220, 0x44, PREFERRED_BASE);
        let mut text = [0x90u8; 0x20];

        // 5-byte `call rel32` at exact final valid offset `0x20 - 5 = 0x1B` (RVA `0x21B`):
        // `rip = 0x220`, `disp = -0x1B` (E5 FF FF FF) -> target `0x205` (range `0x05`).
        text[0x1B..0x20].copy_from_slice(&[0xE8, 0xE5, 0xFF, 0xFF, 0xFF]);

        builder.add_section(
            b".text",
            0x200,
            0x20,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_NOT_PAGED,
            &text,
        );
        let mut pe_bytes = builder.build();

        let pat: SigPattern<5> = parse_sig("E8 ? ? ? ?");
        let tail_none = Info::new(pat, None);
        let tail_deref_ok = Info::new(
            pat,
            Some(Rel {
                rva_off: 1,
                rip_off: 5,
                deref: true,
            }),
        );
        let tail_noderef_ok = Info::new(
            pat,
            Some(Rel {
                rva_off: 1,
                rip_off: 5,
                deref: false,
            }),
        );
        // Shift `rva_off` by 1 byte (`0x21B + 2 + 4 = 0x221 > 0x220`): displacement overflows EOF.
        let tail_deref_oob = Info::new(
            pat,
            Some(Rel {
                rva_off: 2,
                rip_off: 6,
                deref: true,
            }),
        );
        let tail_noderef_oob = Info::new(
            pat,
            Some(Rel {
                rva_off: 2,
                rip_off: 6,
                deref: false,
            }),
        );
        let tail_deref_max = Info::new(
            pat,
            Some(Rel {
                rva_off: i16::MAX,
                rip_off: 5,
                deref: true,
            }),
        );
        let tail_deref_neg = Info::new(
            pat,
            Some(Rel {
                rva_off: -1,
                rip_off: 5,
                deref: true,
            }),
        );

        // Haystack shorter than pattern (no underflow).
        assert_eq!(tail_none.find_range(&text[0x1B..0x1F]), None);
        assert_eq!(tail_none.find_range(&[]), None);

        {
            let img_ref = ImageRef::from_bytes(&pe_bytes).expect("valid tail PE32+");

            // Positive controls at exact last valid offset.
            assert_eq!(tail_none.find(&img_ref), Some(0x21B));
            assert_eq!(tail_none.addr(&img_ref), Some(0x21B));
            assert_eq!(tail_none.find_range(&text), Some(0x1B));

            assert_eq!(tail_deref_ok.find(&img_ref), Some(0x205));
            assert_eq!(tail_deref_ok.addr(&img_ref), Some(0x205));
            assert_eq!(tail_deref_ok.find_range(&text), Some(0x05));

            assert_eq!(tail_noderef_ok.find(&img_ref), Some(0x21B));
            assert_eq!(tail_noderef_ok.addr(&img_ref), Some(0x205));
            assert_eq!(tail_noderef_ok.find_range(&text), Some(0x1B));

            // Malformed displacement read bounds rejected cleanly.
            assert_eq!(tail_deref_oob.find(&img_ref), None);
            assert_eq!(tail_deref_oob.addr(&img_ref), None);
            assert_eq!(tail_deref_oob.find_range(&text), None);

            // `deref = false` still succeeds on `find*`, while `addr` rejects OOB displacement.
            assert_eq!(tail_noderef_oob.find(&img_ref), Some(0x21B));
            assert_eq!(tail_noderef_oob.find_range(&text), Some(0x1B));
            assert_eq!(tail_noderef_oob.addr(&img_ref), None);

            assert_eq!(tail_deref_max.find(&img_ref), None);
            assert_eq!(tail_deref_max.addr(&img_ref), None);
            assert_eq!(tail_deref_max.find_range(&text), None);

            assert_eq!(tail_deref_neg.find(&img_ref), None);
            assert_eq!(tail_deref_neg.addr(&img_ref), None);
            assert_eq!(tail_deref_neg.find_range(&text), None);
        }

        {
            let img_mut = ImageMut::from_bytes(&mut pe_bytes).expect("valid tail ImageMut");
            assert_eq!(tail_deref_ok.find_mut(&img_mut), Some(0x205));
            assert_eq!(tail_deref_ok.addr_mut(&img_mut), Some(0x205));
            assert_eq!(tail_deref_oob.find_mut(&img_mut), None);
            assert_eq!(tail_deref_oob.addr_mut(&img_mut), None);
            assert_eq!(tail_noderef_oob.find_mut(&img_mut), Some(0x21B));
            assert_eq!(tail_noderef_oob.addr_mut(&img_mut), None);
        }
    }

    #[test]
    fn unaligned_one_byte_offset_safe_view_and_provenance_invariants() {
        const PREFERRED_BASE: u64 = 0x0000_7FF6_5555_0000;
        let mut builder = SyntheticPeBuilder::new(0x300, 0x44, PREFERRED_BASE);
        let mut text = [0x90u8; 0x80];

        // `LOAD_PE_IMG` at section offset 0x10 (RVA 0x210): rip = 0x21A, disp = +0x26 -> RVA 0x240.
        text[0x10..0x25].copy_from_slice(&[
            0x48, 0x89, 0x44, 0x24, 0x28, 0xE8, 0x26, 0x00, 0x00, 0x00, 0x8B, 0xD8, 0xEB, 0x04,
            0xBB, 0xAA, 0xBB, 0xCC, 0xDD, 0x48, 0x8B,
        ]);
        // Distinct target sentinel flanked by guard bytes at section 0x3F..=0x41 (RVA 0x23F..=0x241).
        text[0x3F] = 0x3C;
        text[0x40] = 0x7E;
        text[0x41] = 0xC3;

        // Second match whose resolved target (`0x265 + 0x1000 = 0x1265`) lies past `buf.len()`.
        text[0x60..0x66].copy_from_slice(&[0xE9, 0x00, 0x10, 0x00, 0x00, 0xC3]);

        builder.add_section(
            b".text",
            0x200,
            0x80,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_NOT_PAGED,
            &text,
        );
        let pe_bytes = builder.build();
        let oob_target_sig: Info<6> = Info::new(
            parse_sig("E9 ? ? ? ? C3"),
            Some(Rel {
                rva_off: 1,
                rip_off: 5,
                deref: true,
            }),
        );

        // Place PE inside an explicitly 8-byte-aligned backing buffer at odd offset +1.
        let mut backing = AlignedBuf([0x5Au8; 0x310]);
        backing.0[0] = 0xA5;
        assert_eq!(backing.0.as_ptr().addr() % 8, 0);

        {
            let unaligned = &mut backing.0[1..1 + pe_bytes.len()];
            unaligned.copy_from_slice(&pe_bytes);
            assert_eq!(unaligned.as_ptr().addr() % 2, 1);

            // Read-only `ImageRef` and odd-aligned range scan return exact offsets.
            {
                let img_ref =
                    ImageRef::from_bytes(unaligned).expect("valid odd-aligned PE32+ image");
                assert_eq!(img_ref.image_base(), PREFERRED_BASE);
                assert_eq!(LOAD_PE_IMG.find(&img_ref), Some(0x240));
                assert_eq!(LOAD_PE_IMG.addr(&img_ref), Some(0x240));
                assert_ne!(
                    LOAD_PE_IMG.find(&img_ref),
                    Some((PREFERRED_BASE as usize).wrapping_add(0x240))
                );

                let text_slice = &unaligned[0x200..0x280];
                assert_eq!(text_slice.as_ptr().addr() % 2, 1);
                assert_eq!(LOAD_PE_IMG.find_range(text_slice), Some(0x40));

                // Out-of-image resolved offset is decoded numerically without dereferencing;
                // bounds validation happens at the caller boundary.
                assert_eq!(oob_target_sig.find(&img_ref), Some(0x1265));
                assert_eq!(oob_target_sig.addr(&img_ref), Some(0x1265));
                assert_eq!(img_ref.as_bytes().get(0x1265), None);
            }

            // Mutable `ImageMut` returns offsets without reinterpreting `&[u8]` as `&mut`;
            // caller consumes `ImageMut` to write through its own mutable slice provenance.
            {
                let img_mut =
                    ImageMut::from_bytes(unaligned).expect("valid odd-aligned ImageMut view");
                let target_off = LOAD_PE_IMG
                    .find_mut(&img_mut)
                    .expect("LOAD_PE_IMG must match");
                let addr_off = LOAD_PE_IMG
                    .addr_mut(&img_mut)
                    .expect("LOAD_PE_IMG addr must match");
                assert_eq!(target_off, 0x240);
                assert_eq!(addr_off, 0x240);

                let bytes_mut = img_mut.into_bytes_mut();
                assert_eq!(bytes_mut[target_off], 0x7E);
                bytes_mut[target_off] = 0x42;
                assert_eq!(bytes_mut[target_off - 1], 0x3C);
                assert_eq!(bytes_mut[target_off + 1], 0xC3);
            }
        }

        // Outer flanking sentinels untouched; target mutation persisted at exact offset.
        assert_eq!(backing.0[0], 0xA5);
        assert_eq!(backing.0[1 + pe_bytes.len()], 0x5A);
        assert_eq!(backing.0[1 + 0x240], 0x42);

        // Exercise every displacement alignment (0, 1, 2, 3 mod 4) via `find_range`
        // with distinct little-endian bytes flanked by guard sentinels.
        let unaligned_sig: Info<6> = Info::new(
            parse_sig("E8 ? ? ? ? C3"),
            Some(Rel {
                rva_off: 1,
                rip_off: 5,
                deref: true,
            }),
        );
        for align_off in 0usize..4usize {
            let mut scratch = AlignedBuf([0xAAu8; 16]);
            assert_eq!(scratch.0.as_ptr().addr() % 8, 0);
            let slice = &mut scratch.0[align_off..align_off + 8];
            slice[0] = 0x55;
            slice[1..7].copy_from_slice(&[0xE8, 0x78, 0x56, 0x34, 0x12, 0xC3]);
            slice[7] = 0x33;
            // Match at slice offset 1, rip = 1 + 5 = 6, disp = +0x1234_5678 -> 0x1234_567E.
            assert_eq!(unaligned_sig.find_range(slice), Some(0x1234_567E));
        }
    }
}
