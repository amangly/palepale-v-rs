#![cfg_attr(not(test), no_std)]

//! Bounds-checked, unaligned-safe PE32+ parser, base relocations, exports, and const IDA
//! signature scanner.
//!
//! Reference source: `reference-hyper-reV/vendor/pe/include/pe/`.

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod export;
pub mod headers;
pub mod image;
pub mod reloc;
pub mod section;
pub mod sig;

pub use export::{ExportBytesInfo, ExportBytesIter, ExportDirectory, ExportInfo, ExportIter};
pub use headers::{
    DataDirectories, DataDirectory, DosHeader, FileHeader, NtHeaders, OptionalHeader64,
};
pub use image::{ImageMut, ImageRef, ScanOptions};
pub use reloc::{RelocBlock, RelocEntry, RelocError, RelocInfo, RelocIter, RelocType};
pub use section::{SectionCharacteristics, SectionHeader, SectionIter, SectionMut, SectionMutIter};
#[cfg(feature = "alloc")]
pub use sig::parse_sig_alloc;
pub use sig::{SigPattern, count_tokens, parse_sig, parse_sig_into, scan_range};
