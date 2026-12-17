use core::iter::FusedIterator;
use core::mem::{offset_of, size_of};

use crate::headers::{DataDirectory, Pod, read_pod, read_u16_le, read_u32_le};

/// PE export directory table header (`IMAGE_EXPORT_DIRECTORY`, 40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExportDirectory {
    pub characteristics: u32,
    pub time_date_stamp: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub name: u32,
    pub base: u32,
    pub number_of_functions: u32,
    pub number_of_names: u32,
    pub address_of_functions: u32,
    pub address_of_names: u32,
    pub address_of_name_ordinals: u32,
}

// SAFETY: `ExportDirectory` is `#[repr(C)]`, has zero implicit padding (`0x28` bytes), and every
// byte pattern is valid.
unsafe impl Pod for ExportDirectory {}

/// Resolved information for a named PE export entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportInfo<'a> {
    pub is_ordinal: bool,
    pub forwarded: bool,
    pub ordinal: u32,
    pub name: &'a str,
    pub rva: u32,
}

/// Resolved information for a named PE export entry with exact raw name bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportBytesInfo<'a> {
    pub is_ordinal: bool,
    pub forwarded: bool,
    pub ordinal: u32,
    pub name: &'a [u8],
    pub rva: u32,
}

/// Resolved information for a PE export looked up directly by ordinal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportOrdinalInfo {
    /// `true` if `rva` falls within `[dir.virtual_address, dir.virtual_address + dir.size)`.
    pub forwarded: bool,
    /// Export ordinal number.
    pub ordinal: u16,
    /// Target RVA from `AddressOfFunctions[ordinal - base]`, or forwarder string RVA when
    /// `forwarded` is `true`.
    pub rva: u32,
}

/// Looks up a PE export directly by 16-bit `ordinal` in `AddressOfFunctions[ordinal - base]`.
///
/// Supports ordinal-only export tables (`number_of_names == 0`, zero name/ordinal-name table RVAs).
/// Returns `None` if the export directory or export address table is absent/out-of-bounds, if
/// `ordinal < base`, if `ordinal - base >= number_of_functions`, or if the EAT slot RVA is `0`
/// (unused sparse ordinal slot).
pub(crate) fn find_export_by_ordinal(
    image: &[u8],
    dir: DataDirectory,
    ordinal: u16,
) -> Option<ExportOrdinalInfo> {
    if !dir.used() {
        return None;
    }

    let dir_start = usize::try_from(dir.virtual_address).ok()?;
    let dir_size = usize::try_from(dir.size).ok()?;
    if dir_size < size_of::<ExportDirectory>() {
        return None;
    }
    let dir_end = dir_start.checked_add(dir_size)?;
    if dir_end > image.len() {
        return None;
    }

    let exp_dir = read_pod::<ExportDirectory>(image, dir_start)?;
    if exp_dir.number_of_functions == 0 || exp_dir.address_of_functions == 0 {
        return None;
    }

    let funcs_rva = usize::try_from(exp_dir.address_of_functions).ok()?;
    let funcs_len = usize::try_from(exp_dir.number_of_functions)
        .ok()?
        .checked_mul(size_of::<u32>())?;
    if funcs_rva.checked_add(funcs_len)? > image.len() {
        return None;
    }

    let func_index = u32::from(ordinal).checked_sub(exp_dir.base)?;
    if func_index >= exp_dir.number_of_functions {
        return None;
    }

    let func_off = usize::try_from(func_index)
        .ok()?
        .checked_mul(size_of::<u32>())
        .and_then(|d| funcs_rva.checked_add(d))?;
    let rva = read_u32_le(image, func_off)?;
    if rva == 0 {
        return None;
    }

    let dir_end_u64 = u64::from(dir.virtual_address) + u64::from(dir.size);
    let forwarded = rva >= dir.virtual_address && u64::from(rva) < dir_end_u64;

    Some(ExportOrdinalInfo {
        forwarded,
        ordinal,
        rva,
    })
}

/// Bounds-checked, unaligned-safe iterator over named PE exports with exact raw name bytes.
///
/// Mirrors `vendor/pe`'s `image::exports()`: walks `AddressOfNames` / `AddressOfNameOrdinals`,
/// so ordinal-only exports without a name entry are skipped.
///
/// Yields empty iteration if the export directory is absent, smaller than `ExportDirectory`
/// (`0x28`), out of image bounds, or has zero RVAs / out-of-bounds table spans for nonempty
/// named export tables. NUL-terminated non-UTF-8 names are preserved as exact byte slices and
/// iteration continues. If an export name RVA on a valid function index is zero, out of bounds,
/// or unterminated before image end, the iterator terminates and fuses immediately.
#[derive(Debug, Clone)]
pub struct ExportBytesIter<'a> {
    image: &'a [u8],
    dir_begin: u32,
    dir_size: u32,
    ord_base: u32,
    num_functions: u32,
    num_names: u32,
    funcs_rva: usize,
    names_rva: usize,
    ords_rva: usize,
    index: u32,
}

impl<'a> ExportBytesIter<'a> {
    #[inline]
    pub(crate) fn empty(image: &'a [u8]) -> Self {
        Self {
            image,
            dir_begin: 0,
            dir_size: 0,
            ord_base: 0,
            num_functions: 0,
            num_names: 0,
            funcs_rva: 0,
            names_rva: 0,
            ords_rva: 0,
            index: 0,
        }
    }

    fn try_new(image: &'a [u8], dir: DataDirectory) -> Option<Self> {
        if !dir.used() {
            return None;
        }

        let dir_start = usize::try_from(dir.virtual_address).ok()?;
        let dir_size = usize::try_from(dir.size).ok()?;
        if dir_size < size_of::<ExportDirectory>() {
            return None;
        }
        let dir_end = dir_start.checked_add(dir_size)?;
        if dir_end > image.len() {
            return None;
        }

        let exp_dir = read_pod::<ExportDirectory>(image, dir_start)?;
        if exp_dir.number_of_names == 0 {
            return None;
        }

        if exp_dir.number_of_functions == 0
            || exp_dir.address_of_functions == 0
            || exp_dir.address_of_names == 0
            || exp_dir.address_of_name_ordinals == 0
        {
            return None;
        }

        let funcs_rva = usize::try_from(exp_dir.address_of_functions).ok()?;
        let funcs_len = usize::try_from(exp_dir.number_of_functions)
            .ok()?
            .checked_mul(size_of::<u32>())?;
        if funcs_rva.checked_add(funcs_len)? > image.len() {
            return None;
        }

        let names_rva = usize::try_from(exp_dir.address_of_names).ok()?;
        let names_len = usize::try_from(exp_dir.number_of_names)
            .ok()?
            .checked_mul(size_of::<u32>())?;
        if names_rva.checked_add(names_len)? > image.len() {
            return None;
        }

        let ords_rva = usize::try_from(exp_dir.address_of_name_ordinals).ok()?;
        let ords_len = usize::try_from(exp_dir.number_of_names)
            .ok()?
            .checked_mul(size_of::<u16>())?;
        if ords_rva.checked_add(ords_len)? > image.len() {
            return None;
        }

        Some(Self {
            image,
            dir_begin: dir.virtual_address,
            dir_size: dir.size,
            ord_base: exp_dir.base,
            num_functions: exp_dir.number_of_functions,
            num_names: exp_dir.number_of_names,
            funcs_rva,
            names_rva,
            ords_rva,
            index: 0,
        })
    }

    pub(crate) fn new(image: &'a [u8], dir: DataDirectory) -> Self {
        Self::try_new(image, dir).unwrap_or_else(|| Self::empty(image))
    }

    #[inline]
    fn mark_fused(&mut self) {
        self.index = self.num_names;
    }
}

/// Reads a NUL-terminated raw byte C string starting at `offset` inside `bytes`.
#[inline]
fn read_cstr_bytes(bytes: &[u8], offset: usize) -> Option<&[u8]> {
    let tail = bytes.get(offset..)?;
    let nul_pos = tail.iter().position(|&b| b == 0)?;
    Some(&tail[..nul_pos])
}

impl<'a> Iterator for ExportBytesIter<'a> {
    type Item = ExportBytesInfo<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.index < self.num_names {
            let k = self.index as usize;
            self.index += 1;

            let Some(ord_off) = k.checked_mul(2).and_then(|d| self.ords_rva.checked_add(d)) else {
                self.mark_fused();
                return None;
            };
            let Some(name_off) = k.checked_mul(4).and_then(|d| self.names_rva.checked_add(d))
            else {
                self.mark_fused();
                return None;
            };

            let Some(func_index) = read_u16_le(self.image, ord_off) else {
                self.mark_fused();
                return None;
            };
            let Some(name_rva) = read_u32_le(self.image, name_off) else {
                self.mark_fused();
                return None;
            };

            let func_index_u32 = u32::from(func_index);
            if func_index_u32 >= self.num_functions {
                continue;
            }

            let Some(func_off) = (func_index_u32 as usize)
                .checked_mul(4)
                .and_then(|d| self.funcs_rva.checked_add(d))
            else {
                continue;
            };
            let Some(rva) = read_u32_le(self.image, func_off) else {
                continue;
            };
            if name_rva == 0 {
                self.mark_fused();
                return None;
            }
            let Some(name_offset) = usize::try_from(name_rva).ok() else {
                self.mark_fused();
                return None;
            };
            let Some(name) = read_cstr_bytes(self.image, name_offset) else {
                self.mark_fused();
                return None;
            };

            let dir_end_u64 = u64::from(self.dir_begin) + u64::from(self.dir_size);
            let forwarded = rva >= self.dir_begin && u64::from(rva) < dir_end_u64;

            return Some(ExportBytesInfo {
                is_ordinal: false,
                forwarded,
                ordinal: self.ord_base.wrapping_add(func_index_u32),
                name,
                rva,
            });
        }
        None
    }
}

impl FusedIterator for ExportBytesIter<'_> {}

/// Bounds-checked, unaligned-safe iterator over named PE exports.
///
/// Mirrors `vendor/pe`'s `image::exports()`: walks `AddressOfNames` / `AddressOfNameOrdinals`,
/// so ordinal-only exports without a name entry are skipped.
///
/// Yields empty iteration if the export directory is absent, smaller than `ExportDirectory`
/// (`0x28`), out of image bounds, or has zero RVAs / out-of-bounds table spans for nonempty
/// named export tables. If an export name RVA is zero, out of bounds, unterminated, or invalid
/// UTF-8, the iterator terminates and fuses immediately to avoid repeated scans over malformed
/// tails.
#[derive(Debug, Clone)]
pub struct ExportIter<'a> {
    inner: ExportBytesIter<'a>,
}

impl<'a> ExportIter<'a> {
    #[inline]
    pub(crate) fn empty(image: &'a [u8]) -> Self {
        Self {
            inner: ExportBytesIter::empty(image),
        }
    }

    #[inline]
    pub(crate) fn new(image: &'a [u8], dir: DataDirectory) -> Self {
        Self {
            inner: ExportBytesIter::new(image, dir),
        }
    }
}

impl<'a> Iterator for ExportIter<'a> {
    type Item = ExportInfo<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let entry = self.inner.next()?;
        let Ok(name) = core::str::from_utf8(entry.name) else {
            self.inner.mark_fused();
            return None;
        };

        Some(ExportInfo {
            is_ordinal: entry.is_ordinal,
            forwarded: entry.forwarded,
            ordinal: entry.ordinal,
            name,
            rva: entry.rva,
        })
    }
}

impl FusedIterator for ExportIter<'_> {}

const _: () = {
    assert!(size_of::<ExportDirectory>() == 0x28);
    assert!(offset_of!(ExportDirectory, characteristics) == 0x00);
    assert!(offset_of!(ExportDirectory, time_date_stamp) == 0x04);
    assert!(offset_of!(ExportDirectory, major_version) == 0x08);
    assert!(offset_of!(ExportDirectory, minor_version) == 0x0A);
    assert!(offset_of!(ExportDirectory, name) == 0x0C);
    assert!(offset_of!(ExportDirectory, base) == 0x10);
    assert!(offset_of!(ExportDirectory, number_of_functions) == 0x14);
    assert!(offset_of!(ExportDirectory, number_of_names) == 0x18);
    assert!(offset_of!(ExportDirectory, address_of_functions) == 0x1C);
    assert!(offset_of!(ExportDirectory, address_of_names) == 0x20);
    assert!(offset_of!(ExportDirectory, address_of_name_ordinals) == 0x24);
};
