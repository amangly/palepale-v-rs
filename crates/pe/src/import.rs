use core::fmt;
use core::iter::FusedIterator;
use core::mem::{offset_of, size_of};

use crate::headers::{DataDirectory, Pod, read_pod, read_u16_le, read_u64_le};

/// Maximum number of PE import descriptors yielded before returning
/// [`ImportError::DescriptorLimitExceeded`].
pub const MAX_IMPORT_DESCRIPTORS: usize = 512;

/// Maximum number of PE import thunks yielded per module before returning
/// [`ImportError::ImportLimitExceeded`].
pub const MAX_IMPORTS_PER_MODULE: usize = 16_384;

/// Bit 63 (`IMAGE_ORDINAL_FLAG64`): indicates a PE32+ thunk imports by 16-bit ordinal.
pub const ORDINAL_FLAG64: u64 = 1u64 << 63;

/// PE import directory table descriptor (`IMAGE_IMPORT_DESCRIPTOR`, 20 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportDescriptor {
    /// RVA of the Import Lookup Table (ILT / `OriginalFirstThunk`). May be `0`, in which case
    /// `first_thunk` (IAT) carries the lookup entries.
    pub original_first_thunk: u32,
    /// Bound-import timestamp (`0` if not bound, `0xFFFF_FFFF` for new-style bound imports).
    pub time_date_stamp: u32,
    /// Index of first forwarder reference (`0` or `0xFFFF_FFFF` if none).
    pub forwarder_chain: u32,
    /// RVA of the NUL-terminated ASCII imported DLL name.
    pub name: u32,
    /// RVA of the Import Address Table (IAT / `FirstThunk`).
    pub first_thunk: u32,
}

impl ImportDescriptor {
    /// Exact serialized size of an `ImportDescriptor` in bytes (`0x14` = 20 bytes).
    pub const SIZE: usize = size_of::<Self>();

    /// Returns `true` if all five descriptor fields are zero (standard import-table terminator).
    #[inline]
    pub const fn is_null(&self) -> bool {
        self.original_first_thunk == 0
            && self.time_date_stamp == 0
            && self.forwarder_chain == 0
            && self.name == 0
            && self.first_thunk == 0
    }

    /// Returns the RVA of the lookup thunk table: `original_first_thunk` if non-zero, otherwise
    /// falling back to `first_thunk`.
    #[inline]
    pub const fn lookup_table_rva(&self) -> u32 {
        if self.original_first_thunk != 0 {
            self.original_first_thunk
        } else {
            self.first_thunk
        }
    }
}

// SAFETY: `ImportDescriptor` is `#[repr(C)]`, consists exclusively of five `u32` fields with
// zero implicit padding (`0x14` bytes), and every byte pattern is valid.
unsafe impl Pod for ImportDescriptor {}

/// Validated PE import descriptor paired with its resolved ASCII DLL name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportDescriptorInfo<'a> {
    pub descriptor: ImportDescriptor,
    pub name: &'a str,
}

impl ImportDescriptorInfo<'_> {
    /// Returns the lookup table RVA (`original_first_thunk`, or `first_thunk` when `0`).
    #[inline]
    pub const fn lookup_table_rva(&self) -> u32 {
        self.descriptor.lookup_table_rva()
    }

    /// Returns the IAT RVA (`first_thunk`).
    #[inline]
    pub const fn iat_rva(&self) -> u32 {
        self.descriptor.first_thunk
    }
}

/// Decoded PE32+ import lookup entry from an ILT/IAT 64-bit thunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportLookup<'a> {
    /// Import by 16-bit ordinal (`IMAGE_ORDINAL_FLAG64` set).
    Ordinal(u16),
    /// Import by hint and NUL-terminated ASCII symbol name (`IMAGE_IMPORT_BY_NAME`).
    Name { hint: u16, name: &'a str },
}

/// Validated PE32+ import thunk paired with its index and target IAT slot RVA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportThunkInfo<'a> {
    /// Zero-based index within the module's thunk table.
    pub index: usize,
    /// RVA of the corresponding 8-byte IAT slot (`first_thunk + index * 8`).
    pub iat_rva: u32,
    /// Decoded import lookup (ordinal or hint+name).
    pub lookup: ImportLookup<'a>,
}

/// Error yielded by [`ImportDescriptorIter`] or [`ImportThunkIter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportError {
    /// Import directory or descriptor is truncated, extends past image bounds, or reaches the end
    /// of the directory without a terminating null descriptor.
    TruncatedDescriptor {
        /// Byte offset/RVA where the truncated descriptor or directory was encountered.
        offset: usize,
    },
    /// Non-null import descriptor has a zero `name` or zero `first_thunk` RVA.
    InvalidDescriptor {
        /// Byte offset/RVA of the malformed descriptor.
        offset: usize,
    },
    /// Import descriptor count exceeded [`MAX_IMPORT_DESCRIPTORS`].
    DescriptorLimitExceeded,
    /// Thunk table (ILT or IAT) has a zero RVA, overflows, or extends past image bounds without a
    /// terminating zero thunk.
    TruncatedThunkTable {
        /// RVA of the offending thunk table or slot.
        rva: u32,
    },
    /// Import thunk count for a single module exceeded [`MAX_IMPORTS_PER_MODULE`].
    ImportLimitExceeded,
    /// Name-import thunk has non-zero upper bits (`bits [62:31] != 0`) or its 2-byte `hint` header
    /// extends past image bounds.
    InvalidNameThunk {
        /// Raw 64-bit thunk value.
        thunk: u64,
        /// RVA of the corresponding IAT slot.
        iat_rva: u32,
    },
    /// NUL-terminated string at `rva` is out of image bounds or lacks a NUL terminator before the
    /// end of the image.
    TruncatedString {
        /// RVA where the string begins.
        rva: u32,
    },
    /// NUL-terminated string at `rva` is empty or contains non-ASCII bytes (`>= 0x80`).
    InvalidString {
        /// RVA where the string begins.
        rva: u32,
    },
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TruncatedDescriptor { offset } => {
                write!(f, "truncated PE import descriptor at offset 0x{offset:X}")
            }
            Self::InvalidDescriptor { offset } => {
                write!(f, "invalid PE import descriptor at offset 0x{offset:X}")
            }
            Self::DescriptorLimitExceeded => write!(
                f,
                "PE import descriptor count exceeded cap ({MAX_IMPORT_DESCRIPTORS})"
            ),
            Self::TruncatedThunkTable { rva } => {
                write!(f, "truncated PE import thunk table at RVA 0x{rva:08X}")
            }
            Self::ImportLimitExceeded => write!(
                f,
                "PE import thunk count for module exceeded cap ({MAX_IMPORTS_PER_MODULE})"
            ),
            Self::InvalidNameThunk { thunk, iat_rva } => write!(
                f,
                "invalid PE32+ name import thunk 0x{thunk:016X} for IAT RVA 0x{iat_rva:08X}"
            ),
            Self::TruncatedString { rva } => {
                write!(f, "truncated or unterminated PE import string at RVA 0x{rva:08X}")
            }
            Self::InvalidString { rva } => {
                write!(f, "empty or non-ASCII PE import string at RVA 0x{rva:08X}")
            }
        }
    }
}

impl core::error::Error for ImportError {}

/// Reads a non-empty, NUL-terminated ASCII string starting at `rva` inside `image`.
fn read_ascii_cstr(image: &[u8], rva: u32) -> Result<&str, ImportError> {
    let Ok(offset) = usize::try_from(rva) else {
        return Err(ImportError::TruncatedString { rva });
    };
    let Some(tail) = image.get(offset..) else {
        return Err(ImportError::TruncatedString { rva });
    };
    let Some(nul_pos) = tail.iter().position(|&b| b == 0) else {
        return Err(ImportError::TruncatedString { rva });
    };
    let raw = &tail[..nul_pos];
    if raw.is_empty() || !raw.is_ascii() {
        return Err(ImportError::InvalidString { rva });
    }
    core::str::from_utf8(raw).map_err(|_| ImportError::InvalidString { rva })
}

/// Bounds-checked, unaligned-safe iterator over PE import descriptors.
///
/// Enforces directory bounds, null-descriptor termination, non-empty ASCII DLL names, non-zero
/// `first_thunk`, and the [`MAX_IMPORT_DESCRIPTORS`] cap. Fuses immediately after the terminating
/// null descriptor or the first error.
#[derive(Debug, Clone)]
pub struct ImportDescriptorIter<'a> {
    image: &'a [u8],
    pos: usize,
    dir_end: usize,
    count: usize,
    pending_err: Option<ImportError>,
    done: bool,
}

impl<'a> ImportDescriptorIter<'a> {
    #[inline]
    pub(crate) fn empty() -> Self {
        Self {
            image: &[],
            pos: 0,
            dir_end: 0,
            count: 0,
            pending_err: None,
            done: true,
        }
    }

    #[inline]
    fn from_error(err: ImportError) -> Self {
        Self {
            image: &[],
            pos: 0,
            dir_end: 0,
            count: 0,
            pending_err: Some(err),
            done: false,
        }
    }

    /// Creates a bounds-checked import descriptor iterator for `dir` within `image`.
    pub fn new(image: &'a [u8], dir: DataDirectory) -> Self {
        if dir.virtual_address == 0 && dir.size == 0 {
            return Self::empty();
        }
        if dir.virtual_address == 0 || dir.size == 0 {
            let offset = usize::try_from(dir.virtual_address).unwrap_or(usize::MAX);
            return Self::from_error(ImportError::TruncatedDescriptor { offset });
        }

        let Ok(dir_start) = usize::try_from(dir.virtual_address) else {
            return Self::from_error(ImportError::TruncatedDescriptor { offset: usize::MAX });
        };
        let Ok(dir_size) = usize::try_from(dir.size) else {
            return Self::from_error(ImportError::TruncatedDescriptor { offset: dir_start });
        };
        if dir_size < ImportDescriptor::SIZE {
            return Self::from_error(ImportError::TruncatedDescriptor { offset: dir_start });
        }
        let Some(dir_end) = dir_start.checked_add(dir_size) else {
            return Self::from_error(ImportError::TruncatedDescriptor { offset: dir_start });
        };
        if dir_end > image.len() {
            return Self::from_error(ImportError::TruncatedDescriptor { offset: dir_start });
        }

        Self {
            image,
            pos: dir_start,
            dir_end,
            count: 0,
            pending_err: None,
            done: false,
        }
    }
}

impl<'a> Iterator for ImportDescriptorIter<'a> {
    type Item = Result<ImportDescriptorInfo<'a>, ImportError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        if let Some(err) = self.pending_err.take() {
            self.done = true;
            return Some(Err(err));
        }

        let remaining = self.dir_end.saturating_sub(self.pos);
        if remaining < ImportDescriptor::SIZE {
            let offset = self.pos;
            self.done = true;
            return Some(Err(ImportError::TruncatedDescriptor { offset }));
        }

        let Some(desc) = read_pod::<ImportDescriptor>(self.image, self.pos) else {
            let offset = self.pos;
            self.done = true;
            return Some(Err(ImportError::TruncatedDescriptor { offset }));
        };

        if desc.is_null() {
            self.done = true;
            return None;
        }

        if self.count >= MAX_IMPORT_DESCRIPTORS {
            self.done = true;
            return Some(Err(ImportError::DescriptorLimitExceeded));
        }

        let desc_offset = self.pos;
        self.pos += ImportDescriptor::SIZE;
        self.count += 1;

        if desc.name == 0 || desc.first_thunk == 0 {
            self.done = true;
            return Some(Err(ImportError::InvalidDescriptor {
                offset: desc_offset,
            }));
        }

        match read_ascii_cstr(self.image, desc.name) {
            Ok(name) => Some(Ok(ImportDescriptorInfo {
                descriptor: desc,
                name,
            })),
            Err(err) => {
                self.done = true;
                Some(Err(err))
            }
        }
    }
}

impl FusedIterator for ImportDescriptorIter<'_> {}

/// Bounds-checked, unaligned-safe iterator over PE32+ (64-bit) import thunks for one module.
///
/// Uses `descriptor.original_first_thunk` (ILT) when non-zero, falling back to
/// `descriptor.first_thunk` (IAT) when `original_first_thunk == 0`. Validates both ILT and IAT
/// bounds for every yielded thunk, rejects malformed name thunks / truncated or non-ASCII names,
/// and enforces the [`MAX_IMPORTS_PER_MODULE`] cap. Fuses immediately on terminator or error.
#[derive(Debug, Clone)]
pub struct ImportThunkIter<'a> {
    image: &'a [u8],
    ilt_base: u32,
    iat_base: u32,
    index: usize,
    pending_err: Option<ImportError>,
    done: bool,
}

impl<'a> ImportThunkIter<'a> {
    /// Creates a bounds-checked PE32+ thunk iterator for `descriptor` within `image`.
    pub fn new(image: &'a [u8], descriptor: ImportDescriptor) -> Self {
        let iat_base = descriptor.first_thunk;
        let ilt_base = descriptor.lookup_table_rva();
        if iat_base == 0 || ilt_base == 0 {
            return Self {
                image,
                ilt_base: 0,
                iat_base: 0,
                index: 0,
                pending_err: Some(ImportError::TruncatedThunkTable { rva: 0 }),
                done: false,
            };
        }

        Self {
            image,
            ilt_base,
            iat_base,
            index: 0,
            pending_err: None,
            done: false,
        }
    }
}

impl<'a> Iterator for ImportThunkIter<'a> {
    type Item = Result<ImportThunkInfo<'a>, ImportError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        if let Some(err) = self.pending_err.take() {
            self.done = true;
            return Some(Err(err));
        }

        let Some(byte_off) = self.index.checked_mul(size_of::<u64>()) else {
            self.done = true;
            return Some(Err(ImportError::TruncatedThunkTable { rva: self.ilt_base }));
        };

        let Some(ilt_rva) = u32::try_from(byte_off)
            .ok()
            .and_then(|d| self.ilt_base.checked_add(d))
        else {
            self.done = true;
            return Some(Err(ImportError::TruncatedThunkTable { rva: self.ilt_base }));
        };

        let Some(ilt_off) = usize::try_from(ilt_rva).ok() else {
            self.done = true;
            return Some(Err(ImportError::TruncatedThunkTable { rva: ilt_rva }));
        };

        let Some(raw_thunk) = read_u64_le(self.image, ilt_off) else {
            self.done = true;
            return Some(Err(ImportError::TruncatedThunkTable { rva: ilt_rva }));
        };

        if raw_thunk == 0 {
            self.done = true;
            return None;
        }

        if self.index >= MAX_IMPORTS_PER_MODULE {
            self.done = true;
            return Some(Err(ImportError::ImportLimitExceeded));
        }

        let Some(iat_rva) = u32::try_from(byte_off)
            .ok()
            .and_then(|d| self.iat_base.checked_add(d))
        else {
            self.done = true;
            return Some(Err(ImportError::TruncatedThunkTable { rva: self.iat_base }));
        };

        let iat_in_bounds = usize::try_from(iat_rva)
            .ok()
            .and_then(|off| off.checked_add(size_of::<u64>()))
            .is_some_and(|end| end <= self.image.len());
        if !iat_in_bounds {
            self.done = true;
            return Some(Err(ImportError::TruncatedThunkTable { rva: iat_rva }));
        }

        let cur_index = self.index;
        self.index += 1;

        if (raw_thunk & ORDINAL_FLAG64) != 0 {
            let ordinal = (raw_thunk & 0xFFFF) as u16;
            return Some(Ok(ImportThunkInfo {
                index: cur_index,
                iat_rva,
                lookup: ImportLookup::Ordinal(ordinal),
            }));
        }

        // PE32+ import-by-name thunk: bits [62:31] must be zero, bits [30:0] are the RVA of
        // `IMAGE_IMPORT_BY_NAME { hint: u16, name: [u8] }`.
        if (raw_thunk >> 31) != 0 {
            self.done = true;
            return Some(Err(ImportError::InvalidNameThunk {
                thunk: raw_thunk,
                iat_rva,
            }));
        }

        let hint_name_rva = raw_thunk as u32;
        let Some(hint_off) = usize::try_from(hint_name_rva).ok() else {
            self.done = true;
            return Some(Err(ImportError::InvalidNameThunk {
                thunk: raw_thunk,
                iat_rva,
            }));
        };
        let Some(hint) = read_u16_le(self.image, hint_off) else {
            self.done = true;
            return Some(Err(ImportError::InvalidNameThunk {
                thunk: raw_thunk,
                iat_rva,
            }));
        };

        let Some(name_rva) = hint_name_rva.checked_add(size_of::<u16>() as u32) else {
            self.done = true;
            return Some(Err(ImportError::InvalidNameThunk {
                thunk: raw_thunk,
                iat_rva,
            }));
        };

        match read_ascii_cstr(self.image, name_rva) {
            Ok(name) => Some(Ok(ImportThunkInfo {
                index: cur_index,
                iat_rva,
                lookup: ImportLookup::Name { hint, name },
            })),
            Err(err) => {
                self.done = true;
                Some(Err(err))
            }
        }
    }
}

impl FusedIterator for ImportThunkIter<'_> {}

const _: () = {
    assert!(size_of::<ImportDescriptor>() == 0x14);
    assert!(ImportDescriptor::SIZE == 0x14);
    assert!(offset_of!(ImportDescriptor, original_first_thunk) == 0x00);
    assert!(offset_of!(ImportDescriptor, time_date_stamp) == 0x04);
    assert!(offset_of!(ImportDescriptor, forwarder_chain) == 0x08);
    assert!(offset_of!(ImportDescriptor, name) == 0x0C);
    assert!(offset_of!(ImportDescriptor, first_thunk) == 0x10);
};
