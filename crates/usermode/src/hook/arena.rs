//! Owned stub allocator over a shadowed executable `Pad` section (`hook::arena`).
//!
//! Reference source: `reference-hyper-reV/usermode/src/hook/arena.{hpp,cpp}`.
//!
//! Enforces `docs/PORTING.md` §5 #2, #16, and #67:
//! - No global `static` owners with `Drop`.
//! - Owns its [`Shadow`] page, base virtual address, and sorted non-adjacent free list inside
//!   [`HookArena`] so `AppState` drops `HookManager` before tearing down `HookArena`.

use std::collections::VecDeque;

use crate::arch::PAGE_SIZE;
use crate::hook::shadow::Shadow;
use crate::sys::kernel::KernelState;

const PAGE_SIZE_USIZE: usize = PAGE_SIZE as usize;

/// Default FIFO quarantine depth (number of recently freed stub slots held back from
/// immediate reuse to allow remote vCPUs to drain out of retired trampolines after shootdown).
pub const DEFAULT_QUARANTINE_LEN: usize = 8;

const _: () = {
    assert!(core::mem::size_of::<usize>() == 8);
    assert!(PAGE_SIZE == 0x1000);
    assert!(PAGE_SIZE_USIZE == 4096);
};

/// A mutable stub slot allocated inside the shadowed padding page.
#[derive(Debug)]
pub struct Slot<'a> {
    pub va: usize,
    pub bytes: &'a mut [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Hole {
    off: usize,
    len: usize,
}

#[inline]
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Returns `true` if `section` is a genuine executable, discardable, uninitialized padding
/// section carrying zero raw file data and no code or initialized-data markers.
///
/// Matches Windows `ntoskrnl.exe` large-page padding sections such as `Pad2`
/// (`SizeOfRawData == 0`, `MEM_EXECUTE | CNT_UNINIT_DATA | MEM_DISCARDABLE`, and neither
/// `CNT_CODE` nor `CNT_INIT_DATA`) while rejecting real code/data sections whose names happen
/// to contain `"Pad"`.
#[inline]
fn is_valid_pad_section(section: &pe::SectionHeader) -> bool {
    let chars = section.characteristics;
    section.virtual_address != 0
        && section.size_of_raw_data == 0
        && chars.mem_execute()
        && chars.cnt_uninit_data()
        && chars.mem_discardable()
        && !chars.cnt_code()
        && !chars.cnt_init_data()
        && contains_bytes(section.name(), b"Pad")
}

/// Finds the first genuine executable, discardable, uninitialized padding PE section
/// (`SizeOfRawData == 0`, `MEM_EXECUTE | CNT_UNINIT_DATA | MEM_DISCARDABLE`, `!CNT_CODE`,
/// `!CNT_INIT_DATA`, non-zero RVA) whose NUL-trimmed short name contains the case-sensitive
/// ASCII substring `"Pad"`.
///
/// Returns `(virtual_address, virtual_size)` on match.
pub fn find_pad_section(image: &pe::ImageRef<'_>) -> Option<(u32, u32)> {
    for section in image.sections() {
        if is_valid_pad_section(&section) {
            return Some((section.virtual_address, section.virtual_size));
        }
    }
    None
}

/// Owned first-fit allocator managing stub slots within a shadowed executable `Pad` page,
/// backed by a bounded FIFO quarantine so just-freed stub slots are not immediately reused
/// before a shootdown grace period.
#[derive(Debug)]
pub struct HookArena {
    pad: Shadow,
    pad_va: usize,
    pad_len: usize,
    /// Free ranges sorted ascending by `off`, mutually disjoint and never adjacent.
    holes: Vec<Hole>,
    /// FIFO quarantine of recently freed stub ranges waiting out a shootdown grace period
    /// before being returned to `holes` and coalesced.
    quarantine: VecDeque<Hole>,
    /// Maximum number of slots retained in `quarantine` before the oldest entry is evicted
    /// back into `holes` (FIFO).
    quarantine_cap: usize,
}

impl Default for HookArena {
    fn default() -> Self {
        Self {
            pad: Shadow::default(),
            pad_va: 0,
            pad_len: 0,
            holes: Vec::new(),
            quarantine: VecDeque::new(),
            quarantine_cap: DEFAULT_QUARANTINE_LEN,
        }
    }
}

impl HookArena {
    /// Creates an uninitialized, empty [`HookArena`] with [`DEFAULT_QUARANTINE_LEN`].
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an uninitialized, empty [`HookArena`] with an explicit FIFO quarantine depth.
    #[inline]
    pub fn with_quarantine_cap(quarantine_cap: usize) -> Self {
        Self {
            pad: Shadow::default(),
            pad_va: 0,
            pad_len: 0,
            holes: Vec::new(),
            quarantine: VecDeque::new(),
            quarantine_cap,
        }
    }

    /// Returns the configured FIFO quarantine capacity (in stub slots).
    #[inline]
    pub fn quarantine_cap(&self) -> usize {
        self.quarantine_cap
    }

    /// Returns the number of freed stub slots currently held in FIFO quarantine.
    #[inline]
    pub fn quarantine_len(&self) -> usize {
        self.quarantine.len()
    }

    /// Returns the total bytes currently held in FIFO quarantine.
    #[inline]
    pub fn quarantine_bytes(&self) -> usize {
        self.quarantine.iter().map(|h| h.len).sum()
    }

    /// Releases every currently quarantined slot back to the reusable sorted free list in FIFO
    /// order (coalescing adjacent holes) and returns the number of slots drained.
    pub fn drain_quarantine(&mut self) -> usize {
        let mut drained = 0usize;
        while let Some(slot) = self.quarantine.pop_front() {
            self.insert_hole(slot.off, slot.len);
            drained += 1;
        }
        drained
    }

    /// Returns `true` when the arena currently owns an active shadowed padding page.
    #[inline]
    pub fn is_initialized(&self) -> bool {
        self.pad.is_active()
    }

    /// Returns the base virtual address of the shadowed padding region, or `0` if uninitialized.
    #[inline]
    pub fn base_va(&self) -> usize {
        self.pad_va
    }

    /// Returns the usable byte capacity (`min(PAGE_SIZE, section.virtual_size)`), or `0` if uninitialized.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.pad_len
    }

    /// Returns a read-only view of the underlying 4 KiB shadow page, or `None` if uninitialized.
    #[inline]
    pub fn shadow_bytes(&self) -> Option<&[u8]> {
        self.pad.as_slice()
    }

    /// Tears down the shadowed padding page (removing its SLAT hook in Ring -1 for deferred
    /// hidden-heap reclamation) and clears all arena metadata and quarantined slots.
    pub fn reset(&mut self) {
        self.pad.reset();
        self.pad_va = 0;
        self.pad_len = 0;
        self.holes.clear();
        self.quarantine.clear();
    }

    /// Dumps `ntoskrnl.exe` from `kernel`, locates its executable `Pad` section, creates a
    /// shadow page for it, and initializes the free list.
    ///
    /// Enforces init-once semantics: if already initialized, returns `false` immediately without
    /// installing a duplicate `Shadow` or dropping the live `Pad` shadow (call [`HookArena::reset`]
    /// first to re-initialize, or use [`HookArena::ensure_init`] for idempotent initialization).
    ///
    /// # Safety
    /// - Compatible `hyperv-attachment` must be active in Ring -1.
    /// - `kernel.kernel_cr3` and `kernel.nt()` must reflect valid, live guest kernel mappings.
    /// - Caller must uphold the contracts of [`KernelState::read_bytes_curr`] and [`Shadow::create`].
    pub unsafe fn init(&mut self, kernel: &KernelState) -> bool {
        self.init_with(
            kernel,
            |va, out| {
                // SAFETY: Forwarded to `HookArena::init` caller contract.
                unsafe { kernel.read_bytes_curr(va, out) }
            },
            |kernel_cr3, page_va, off, patch| {
                // SAFETY: Forwarded to `HookArena::init` caller contract.
                unsafe { Shadow::create(kernel_cr3, page_va, off, patch) }
            },
        )
    }

    /// Injectable initialization core shared by [`HookArena::init`] and host/Miri unit tests.
    ///
    /// Enforces init-once semantics: returns `false` without mutating `self` or calling
    /// `read_mem`/`create_shadow` if `self.is_initialized()` is already `true` (preventing a
    /// duplicate `hook_add` followed by old-`Shadow::drop` calling Ring -1 `hook_remove(pad_gpa)`
    /// and wiping the live `Pad` hook).
    ///
    /// Transactional on failure: leaves `self` unchanged if `ntoskrnl.exe` is missing, dumping
    /// fails, no executable `Pad` section exists, address arithmetic overflows, or shadow
    /// creation fails.
    pub fn init_with<ReadMem, CreateShadow>(
        &mut self,
        kernel: &KernelState,
        mut read_mem: ReadMem,
        create_shadow: CreateShadow,
    ) -> bool
    where
        ReadMem: FnMut(u64, &mut [u8]) -> bool,
        CreateShadow: FnOnce(u64, u64, usize, &[u8]) -> Option<Shadow>,
    {
        if self.is_initialized() {
            crate::log_err!("hook::arena: already initialized");
            return false;
        }

        let Some(ntos) = kernel.nt() else {
            crate::log_err!("hook::arena: no ntoskrnl");
            return false;
        };

        let Some(image) = crate::sys::dump::run(ntos.base, &mut read_mem) else {
            crate::log_err!("hook::arena: dump failed");
            return false;
        };

        let img_ref = image.image();
        let Some((sec_va, sec_vsize)) = find_pad_section(&img_ref) else {
            crate::log_err!("hook::arena: no Pad section");
            return false;
        };

        let Some(va) = ntos.base.checked_add(u64::from(sec_va)) else {
            crate::log_err!("hook::arena: Pad section VA overflow");
            return false;
        };

        let Some(mapped) = create_shadow(kernel.kernel_cr3, va, 0, &[]) else {
            return false;
        };

        let pad_len = PAGE_SIZE_USIZE.min(sec_vsize as usize);
        self.pad = mapped;
        self.pad_va = va as usize;
        self.pad_len = pad_len;
        self.holes = if pad_len > 0 {
            vec![Hole {
                off: 0,
                len: pad_len,
            }]
        } else {
            Vec::new()
        };
        self.quarantine.clear();
        true
    }

    /// Returns `true` immediately if already initialized; otherwise delegates to [`HookArena::init`].
    ///
    /// # Safety
    /// Same preconditions as [`HookArena::init`] when not yet initialized.
    pub unsafe fn ensure_init(&mut self, kernel: &KernelState) -> bool {
        if self.is_initialized() {
            return true;
        }
        // SAFETY: Forwarded to `HookArena::ensure_init` caller contract.
        unsafe { self.init(kernel) }
    }

    /// Injectable variant of [`HookArena::ensure_init`] for host/Miri unit tests.
    pub fn ensure_init_with<ReadMem, CreateShadow>(
        &mut self,
        kernel: &KernelState,
        read_mem: ReadMem,
        create_shadow: CreateShadow,
    ) -> bool
    where
        ReadMem: FnMut(u64, &mut [u8]) -> bool,
        CreateShadow: FnOnce(u64, u64, usize, &[u8]) -> Option<Shadow>,
    {
        if self.is_initialized() {
            return true;
        }
        self.init_with(kernel, read_mem, create_shadow)
    }

    /// Searches `self.holes` for the first contiguous free hole with `len >= size`.
    #[inline]
    fn find_hole(&self, size: usize) -> Option<usize> {
        self.holes.iter().position(|h| h.len >= size)
    }

    /// Plans a first-fit allocation of `size` bytes without mutating `self`.
    ///
    /// - Fast path: if `self.holes` already contains a hole `>= size`, returns
    ///   `Some((idx, 0, None))` leaving `self.quarantine` untouched.
    /// - Exhaustion fallback: speculatively FIFO-evicts entries from `self.quarantine` into a
    ///   cloned sorted hole list (coalescing adjacent holes) until a hole `>= size` becomes
    ///   available, returning the minimal eviction count and resulting hole list.
    /// - Returns `None` without mutating `self.holes` or `self.quarantine` if no fitting hole
    ///   exists even after evicting the entire quarantine.
    fn plan_alloc_hole(&self, size: usize) -> Option<(usize, usize, Option<Vec<Hole>>)> {
        if let Some(idx) = self.find_hole(size) {
            return Some((idx, 0, None));
        }
        if size > self.pad_len || self.quarantine.is_empty() {
            return None;
        }

        let mut trial_holes = self.holes.clone();
        for (i, &slot) in self.quarantine.iter().enumerate() {
            Self::insert_hole_into(&mut trial_holes, slot.off, slot.len);
            if let Some(idx) = trial_holes.iter().position(|h| h.len >= size) {
                return Some((idx, i + 1, Some(trial_holes)));
            }
        }
        None
    }

    /// Commits a planned hole allocation (applying any FIFO quarantine evictions) and carves
    /// `size` bytes from the start of `self.holes[idx]`.
    fn commit_alloc_hole(
        &mut self,
        idx: usize,
        evicted: usize,
        next_holes: Option<Vec<Hole>>,
        end: usize,
        size: usize,
    ) {
        if let Some(holes) = next_holes {
            let _ = self.quarantine.drain(..evicted);
            self.holes = holes;
        }
        let hole = &mut self.holes[idx];
        hole.off = end;
        hole.len -= size;
        if hole.len == 0 {
            self.holes.remove(idx);
        }
    }

    /// Allocates a `size`-byte stub slot in the local working image using first-fit search over
    /// the sorted free list.
    ///
    /// When no hole in `self.holes` fits `size`, FIFO-evicts entries from `self.quarantine` into
    /// `self.holes` (coalescing adjacent holes) until a hole `>= size` is available, leaving both
    /// lists untouched if no fitting hole exists even after checking the full quarantine.
    ///
    /// Note: because live `Pad` shadow backing resides in the Ring -1 hidden heap, callers writing
    /// directly through [`Slot::bytes`] must publish the updated image with [`HookArena::sync_pad`]
    /// (or prefer [`HookArena::alloc_and_publish`]) before redirecting execution into the stub.
    ///
    /// Returns `None` if `size == 0`, the arena is uninitialized, or no contiguous hole has
    /// at least `size` bytes.
    pub fn alloc(&mut self, size: usize) -> Option<Slot<'_>> {
        if size == 0 || !self.is_initialized() {
            return None;
        }

        let Some((idx, evicted, next_holes)) = self.plan_alloc_hole(size) else {
            crate::log_err!("hook::arena: no slot for {} bytes", size);
            return None;
        };

        let off = next_holes.as_deref().unwrap_or(&self.holes)[idx].off;
        let Some(end) = off.checked_add(size) else {
            crate::log_err!("hook::arena: no slot for {} bytes", size);
            return None;
        };
        let Some(va) = self.pad_va.checked_add(off) else {
            crate::log_err!("hook::arena: no slot for {} bytes", size);
            return None;
        };
        let Some(page_len) = self.pad.as_slice().map(<[u8]>::len) else {
            crate::log_err!("hook::arena: no slot for {} bytes", size);
            return None;
        };
        if end > self.pad_len || end > page_len {
            crate::log_err!("hook::arena: no slot for {} bytes", size);
            return None;
        }

        self.commit_alloc_hole(idx, evicted, next_holes, end, size);

        let page = self.pad.as_mut_slice()?;
        Some(Slot {
            va,
            bytes: &mut page[off..end],
        })
    }

    /// Reserves a first-fit `size`-byte stub slot, invokes `fill(stub_va, buf)` offline to encode
    /// and relocate the trampoline, publishes the updated `Pad` page into Ring -1's hidden heap
    /// via `HcType::HookSwap`, and commits the hole allocation strictly on success.
    ///
    /// When no hole in `self.holes` fits `size`, FIFO-evicts entries from `self.quarantine` into
    /// `self.holes` (coalescing adjacent holes) until a hole `>= size` is available.
    ///
    /// Transactional on failure: if no hole fits (even after checking the full quarantine), `fill`
    /// returns `false`, or `HookSwap` fails, leaves `self.holes`, `self.quarantine`, and the
    /// local/Ring -1 `Pad` shadow images completely untouched and returns `None`.
    pub fn alloc_and_publish<F>(&mut self, size: usize, fill: F) -> Option<usize>
    where
        F: FnOnce(usize, &mut [u8]) -> bool,
    {
        if size == 0 || !self.is_initialized() {
            return None;
        }

        let Some((idx, evicted, next_holes)) = self.plan_alloc_hole(size) else {
            crate::log_err!("hook::arena: no slot for {} bytes", size);
            return None;
        };

        let off = next_holes.as_deref().unwrap_or(&self.holes)[idx].off;
        let Some(end) = off.checked_add(size) else {
            crate::log_err!("hook::arena: no slot for {} bytes", size);
            return None;
        };
        let Some(va) = self.pad_va.checked_add(off) else {
            crate::log_err!("hook::arena: no slot for {} bytes", size);
            return None;
        };
        let mut buf = {
            let Some(page) = self.pad.as_slice() else {
                crate::log_err!("hook::arena: no slot for {} bytes", size);
                return None;
            };
            if end > self.pad_len || end > page.len() {
                crate::log_err!("hook::arena: no slot for {} bytes", size);
                return None;
            }
            page[off..end].to_vec()
        };

        if !fill(va, &mut buf) {
            return None;
        }

        // Publish the newly assembled stub into Ring -1's hidden-heap `Pad` shadow page via
        // `HookSwap` strictly before committing the hole removal or redirecting target code.
        if self.pad.replace_patch(off, &buf).is_none() {
            crate::log_err!("hook::arena: failed to publish Pad swap for stub VA {:#x}", va);
            return None;
        }

        self.commit_alloc_hole(idx, evicted, next_holes, end, size);

        Some(va)
    }

    /// Publishes the entire current local `Pad` working image to Ring -1's hidden heap via
    /// `HcType::HookSwap`.
    pub fn sync_pad(&mut self) -> bool {
        let Some(snapshot) = self.pad.as_slice().map(<[u8]>::to_vec) else {
            return false;
        };
        self.pad.replace_patch(0, &snapshot).is_some()
    }

    /// Validates that `[va, va + size)` is a non-empty in-bounds span disjoint from every
    /// currently free hole AND every currently quarantined slot.
    fn validate_free_span(&self, va: usize, size: usize) -> Option<(usize, usize)> {
        if size == 0 || !self.is_initialized() {
            return None;
        }

        let off = va.checked_sub(self.pad_va)?;
        let end = off.checked_add(size)?;
        if end > self.pad_len {
            return None;
        }

        let pos = self.holes.partition_point(|h| h.off <= off);
        if pos > 0 {
            let prev = self.holes[pos - 1];
            if prev.off + prev.len > off {
                return None;
            }
        }
        if pos < self.holes.len() && end > self.holes[pos].off {
            return None;
        }

        if self
            .quarantine
            .iter()
            .any(|q| off < q.off + q.len && q.off < end)
        {
            return None;
        }

        Some((off, size))
    }

    /// Inserts a validated non-overlapping `[off, off + len)` range into `holes` and coalesces
    /// with adjacent right and left holes.
    fn insert_hole_into(holes: &mut Vec<Hole>, off: usize, len: usize) {
        let pos = holes.partition_point(|h| h.off <= off);
        holes.insert(pos, Hole { off, len });

        if pos + 1 < holes.len() && holes[pos].off + holes[pos].len == holes[pos + 1].off {
            let next_len = holes[pos + 1].len;
            holes[pos].len += next_len;
            holes.remove(pos + 1);
        }

        if pos > 0 && holes[pos - 1].off + holes[pos - 1].len == holes[pos].off {
            let cur_len = holes[pos].len;
            holes[pos - 1].len += cur_len;
            holes.remove(pos);
        }
    }

    /// Inserts a validated non-overlapping `[off, off + len)` range into `self.holes` and
    /// coalesces with adjacent right and left holes.
    fn insert_hole(&mut self, off: usize, len: usize) {
        Self::insert_hole_into(&mut self.holes, off, len);
    }

    /// Returns a previously allocated, potentially executed `[va, va + size)` stub slot into the
    /// bounded FIFO quarantine so it is not immediately reused before a shootdown grace period.
    ///
    /// Once the quarantine exceeds `quarantine_cap`, the oldest quarantined slot is evicted FIFO
    /// into the sorted free list and coalesced with adjacent holes.
    ///
    /// Safely ignores `size == 0`, uninitialized arenas, out-of-range spans, or spans that
    /// overlap an already-free hole or an already-quarantined slot.
    pub fn free(&mut self, va: usize, size: usize) {
        let Some((off, len)) = self.validate_free_span(va, size) else {
            return;
        };

        if self.quarantine_cap == 0 {
            self.insert_hole(off, len);
            return;
        }

        self.quarantine.push_back(Hole { off, len });
        while self.quarantine.len() > self.quarantine_cap {
            if let Some(oldest) = self.quarantine.pop_front() {
                self.insert_hole(oldest.off, oldest.len);
            }
        }
    }

    /// Immediately returns a **never-published** `[va, va + size)` stub slot (for example on a
    /// failed hook install before any shadow patch referenced `va`) directly to the sorted free
    /// list without consuming quarantine capacity.
    ///
    /// Applies the exact same bounds and overlap guards as [`HookArena::free`].
    pub(crate) fn free_unpublished(&mut self, va: usize, size: usize) {
        let Some((off, len)) = self.validate_free_span(va, size) else {
            return;
        };
        self.insert_hole(off, len);
    }

    #[cfg(test)]
    pub(crate) fn from_test_shadow(pad: Shadow, pad_va: usize, pad_len: usize) -> Self {
        let clamped = pad_len.min(PAGE_SIZE_USIZE);
        let holes = if clamped > 0 {
            vec![Hole {
                off: 0,
                len: clamped,
            }]
        } else {
            Vec::new()
        };
        Self {
            pad,
            pad_va,
            pad_len: clamped,
            holes,
            quarantine: VecDeque::new(),
            quarantine_cap: DEFAULT_QUARANTINE_LEN,
        }
    }

    #[cfg(test)]
    pub(crate) fn hole_pairs(&self) -> Vec<(usize, usize)> {
        self.holes.iter().map(|h| (h.off, h.len)).collect()
    }

    #[cfg(test)]
    pub(crate) fn quarantine_pairs(&self) -> Vec<(usize, usize)> {
        self.quarantine.iter().map(|h| (h.off, h.len)).collect()
    }
}

impl Drop for HookArena {
    fn drop(&mut self) {
        self.reset();
    }
}

#[cfg(test)]
mod tests {
    use core::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use std::rc::Rc;

    use pe::{ImageRef, SectionCharacteristics};

    use super::{HookArena, PAGE_SIZE_USIZE, find_pad_section};
    use crate::hook::shadow::{Shadow, TestShadowOps, TestShadowPage};
    use crate::sys::kernel::{KernelModule, KernelState};

    const NTOS_BASE: u64 = 0xFFFF_F801_1000_0000;
    const TEST_USER_CR3: u64 = 0x0000_0001_1111_0000;
    const TEST_CR3: u64 = 0x0000_0001_AABB_0000;
    const PAD_GPA: u64 = 0x0000_0000_4444_1000;

    const VALID_PAD_CHARS: u32 = SectionCharacteristics::MEM_EXECUTE
        | SectionCharacteristics::MEM_READ
        | SectionCharacteristics::MEM_DISCARDABLE
        | SectionCharacteristics::CNT_UNINIT_DATA;

    #[derive(Clone, Copy)]
    struct TestSection {
        short_name: [u8; 8],
        virtual_size: u32,
        virtual_address: u32,
        size_of_raw_data: u32,
        pointer_to_raw_data: u32,
        characteristics: u32,
    }

    impl TestSection {
        const fn pad(short_name: [u8; 8], virtual_address: u32, virtual_size: u32) -> Self {
            Self {
                short_name,
                virtual_size,
                virtual_address,
                size_of_raw_data: 0,
                pointer_to_raw_data: 0,
                characteristics: VALID_PAD_CHARS,
            }
        }
    }

    fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
        buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }

    fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn write_i32_le(buf: &mut [u8], off: usize, val: i32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn build_pe_probe(lfanew: usize, image_size: u32, sections: &[TestSection]) -> [u8; 4096] {
        let mut buf = [0u8; 4096];
        write_u16_le(&mut buf, 0x00, 0x5A4D);
        write_i32_le(&mut buf, 0x3C, lfanew as i32);

        write_u32_le(&mut buf, lfanew, 0x0000_4550);
        write_u16_le(&mut buf, lfanew + 0x04, 0x8664);
        write_u16_le(&mut buf, lfanew + 0x06, sections.len() as u16);
        write_u16_le(&mut buf, lfanew + 0x14, 0x00F0);
        write_u16_le(&mut buf, lfanew + 0x16, 0x0022);

        let opt = lfanew + 0x18;
        write_u16_le(&mut buf, opt, 0x020B);
        write_u32_le(&mut buf, opt + 0x38, image_size);
        write_u32_le(&mut buf, opt + 0x3C, 0x0400);
        write_u32_le(&mut buf, opt + 0x6C, 16);

        let sec_table = opt + 0x00F0;
        for (idx, sec) in sections.iter().enumerate() {
            let slot = sec_table + idx * 40;
            buf[slot..slot + 8].copy_from_slice(&sec.short_name);
            write_u32_le(&mut buf, slot + 0x08, sec.virtual_size);
            write_u32_le(&mut buf, slot + 0x0C, sec.virtual_address);
            write_u32_le(&mut buf, slot + 0x10, sec.size_of_raw_data);
            write_u32_le(&mut buf, slot + 0x14, sec.pointer_to_raw_data);
            write_u32_le(&mut buf, slot + 0x24, sec.characteristics);
        }

        buf
    }

    fn make_kernel_with_ntos(base: u64, size: u32) -> KernelState {
        KernelState {
            user_cr3: TEST_USER_CR3,
            kernel_cr3: TEST_CR3,
            modules_list: HashMap::from([(
                b"ntoskrnl.exe".to_vec(),
                KernelModule {
                    base,
                    size,
                    exports: HashMap::new(),
                },
            )]),
        }
    }

    fn make_test_shadow_with_swap(
        page_va: u64,
        gpa: u64,
        events: Option<&Rc<RefCell<Vec<(&'static str, u64)>>>>,
        swap_ok: Option<&Rc<Cell<bool>>>,
        published_pad: Option<&Rc<RefCell<Vec<u8>>>>,
    ) -> Shadow {
        let ev_free = events.map(Rc::clone);
        let ev_rem = events.map(Rc::clone);
        let mut shadow = Shadow::create_with(
            TEST_CR3,
            page_va,
            0,
            &[],
            move |size| {
                let on_free = ev_free.map(|log| -> Box<dyn FnOnce(*mut u8)> {
                    Box::new(move |ptr| {
                        log.borrow_mut().push(("free_staging", ptr.addr() as u64));
                    })
                });
                TestShadowPage::new(size, None, on_free)
            },
            |_cr3, _va, dst| {
                dst.fill(0xCC);
                true
            },
            |_cr3, va| {
                assert_eq!(va, page_va);
                gpa
            },
            |_t, _va, _len| true,
            Some(Box::new(move |removed_gpa| {
                if let Some(log) = ev_rem {
                    log.borrow_mut().push(("hook_remove", removed_gpa));
                }
                true
            })),
        )
        .expect("synthetic test shadow must succeed");

        let ev_alloc = events.map(Rc::clone);
        let ev_swap = events.map(Rc::clone);
        let ok_flag = swap_ok.map(Rc::clone);
        let pub_buf = published_pad.map(Rc::clone);
        shadow.set_test_ops(TestShadowOps {
            alloc_staging: Box::new(move |size| {
                let on_free = ev_alloc.as_ref().map(|log| -> Box<dyn FnOnce(*mut u8)> {
                    let log = Rc::clone(log);
                    Box::new(move |ptr| {
                        log.borrow_mut().push(("free_staging", ptr.addr() as u64));
                    })
                });
                TestShadowPage::new(size, None, on_free)
            }),
            hook_swap: Box::new(move |target_gpa, staging_va, staging_len| {
                assert_eq!(staging_len, PAGE_SIZE_USIZE as u64);
                if let Some(log) = &ev_swap {
                    log.borrow_mut().push(("hook_swap", target_gpa));
                }
                let ok = ok_flag.as_ref().is_none_or(|f| f.get());
                if ok && let Some(dst) = &pub_buf {
                    let ptr = core::ptr::with_exposed_provenance::<u8>(staging_va as usize);
                    // SAFETY: `staging_va` points to the live 4 KiB staging page during swap.
                    let copied =
                        unsafe { core::slice::from_raw_parts(ptr, PAGE_SIZE_USIZE).to_vec() };
                    *dst.borrow_mut() = copied;
                }
                ok
            }),
            hook_swap_pair: None,
        });
        shadow
    }

    fn make_test_shadow(
        page_va: u64,
        gpa: u64,
        events: Option<&Rc<RefCell<Vec<(&'static str, u64)>>>>,
    ) -> Shadow {
        make_test_shadow_with_swap(page_va, gpa, events, None, None)
    }

    #[test]
    fn find_pad_section_enforces_case_sensitive_substring_and_execute_flag() {
        let valid_pad = VALID_PAD_CHARS;
        let rw_no_exec = SectionCharacteristics::MEM_READ
            | SectionCharacteristics::MEM_WRITE
            | SectionCharacteristics::MEM_DISCARDABLE
            | SectionCharacteristics::CNT_UNINIT_DATA;

        // Rejected set: non-executable "Pad", lowercase "pad", uppercase "PAD", mixed "PaD",
        // NUL-split "Pa\0d" where `name()` stops at the first NUL, and zero-RVA "Pad".
        let non_matching_probe = build_pe_probe(
            0x44,
            0x7000,
            &[
                TestSection {
                    short_name: *b"Pad\0\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x1000,
                    size_of_raw_data: 0,
                    pointer_to_raw_data: 0,
                    characteristics: rw_no_exec,
                },
                TestSection::pad(*b"pad\0\0\0\0\0", 0x2000, 0x1000),
                TestSection::pad(*b"PAD\0\0\0\0\0", 0x3000, 0x1000),
                TestSection::pad(*b"PaD\0\0\0\0\0", 0x4000, 0x1000),
                TestSection::pad(*b"Pa\0d\0\0\0\0", 0x5000, 0x1000),
                TestSection::pad(*b"Pad\0\0\0\0\0", 0x0000, 0x1000),
            ],
        );
        let non_matching_img =
            ImageRef::from_bytes(&non_matching_probe).expect("valid PE probe");
        assert_eq!(find_pad_section(&non_matching_img), None);

        // Positive ordering: skips non-exec "Pad" and lowercase "pad", returns FIRST valid
        // executable/discardable/uninitialized zero-raw section whose name contains exact "Pad"
        // (even before another later matching section).
        let matching_probe = build_pe_probe(
            0x80,
            0x6000,
            &[
                TestSection {
                    short_name: *b"Pad\0\0\0\0\0",
                    virtual_size: 0x0800,
                    virtual_address: 0x1000,
                    size_of_raw_data: 0,
                    pointer_to_raw_data: 0,
                    characteristics: rw_no_exec,
                },
                TestSection::pad(*b".pad\0\0\0\0", 0x2000, 0x0900),
                TestSection {
                    short_name: *b"INITPad\0",
                    virtual_size: 0x0A00,
                    virtual_address: 0x3000,
                    size_of_raw_data: 0,
                    pointer_to_raw_data: 0,
                    characteristics: valid_pad,
                },
                TestSection::pad(*b".Pad2\0\0\0", 0x4000, 0x0B00),
            ],
        );
        let matching_img = ImageRef::from_bytes(&matching_probe).expect("valid PE probe");
        assert_eq!(find_pad_section(&matching_img), Some((0x3000, 0x0A00)));

        // Non-UTF8 section name bytes still match exact b"Pad" substring when flags/raw size match.
        let non_utf8_probe = build_pe_probe(
            0x80,
            0x3000,
            &[TestSection::pad(*b"\xFFPad\xFE\0\0\0", 0x2000, 0x0500)],
        );
        let non_utf8_img = ImageRef::from_bytes(&non_utf8_probe).expect("valid PE probe");
        assert_eq!(find_pad_section(&non_utf8_img), Some((0x2000, 0x0500)));
    }

    #[test]
    fn find_pad_section_rejects_code_or_raw_backed_pad_and_accepts_ntoskrnl_style_pad2() {
        let code_chars = SectionCharacteristics::MEM_EXECUTE
            | SectionCharacteristics::MEM_READ
            | SectionCharacteristics::CNT_CODE;
        let discardable_code_chars = code_chars | SectionCharacteristics::MEM_DISCARDABLE;
        let ro_pad1_chars = SectionCharacteristics::MEM_READ
            | SectionCharacteristics::MEM_DISCARDABLE
            | SectionCharacteristics::CNT_UNINIT_DATA;
        let rw_pad3_chars = SectionCharacteristics::MEM_READ
            | SectionCharacteristics::MEM_WRITE
            | SectionCharacteristics::MEM_DISCARDABLE
            | SectionCharacteristics::CNT_UNINIT_DATA;

        // Every individual weakened/code-bearing variant MUST be rejected:
        let rejected_cases: &[(&str, TestSection)] = &[
            (
                "real code section named PadCode (CNT_CODE + SizeOfRawData > 0)",
                TestSection {
                    short_name: *b"PadCode\0",
                    virtual_size: 0x2000,
                    virtual_address: 0x1000,
                    size_of_raw_data: 0x2000,
                    pointer_to_raw_data: 0x0400,
                    characteristics: code_chars,
                },
            ),
            (
                "discardable INIT-like code section named INITPad (CNT_CODE + SizeOfRawData > 0)",
                TestSection {
                    short_name: *b"INITPad\0",
                    virtual_size: 0x2000,
                    virtual_address: 0x1000,
                    size_of_raw_data: 0x2000,
                    pointer_to_raw_data: 0x0400,
                    characteristics: discardable_code_chars,
                },
            ),
            (
                "plain MEM_EXECUTE|MEM_READ Pad missing CNT_UNINIT_DATA and MEM_DISCARDABLE",
                TestSection {
                    short_name: *b"Pad\0\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x1000,
                    size_of_raw_data: 0,
                    pointer_to_raw_data: 0,
                    characteristics: SectionCharacteristics::MEM_EXECUTE
                        | SectionCharacteristics::MEM_READ,
                },
            ),
            (
                "uninitialized executable Pad missing MEM_DISCARDABLE",
                TestSection {
                    short_name: *b"Pad2\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x1000,
                    size_of_raw_data: 0,
                    pointer_to_raw_data: 0,
                    characteristics: SectionCharacteristics::MEM_EXECUTE
                        | SectionCharacteristics::MEM_READ
                        | SectionCharacteristics::CNT_UNINIT_DATA,
                },
            ),
            (
                "discardable executable Pad missing CNT_UNINIT_DATA",
                TestSection {
                    short_name: *b"Pad2\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x1000,
                    size_of_raw_data: 0,
                    pointer_to_raw_data: 0,
                    characteristics: SectionCharacteristics::MEM_EXECUTE
                        | SectionCharacteristics::MEM_READ
                        | SectionCharacteristics::MEM_DISCARDABLE,
                },
            ),
            (
                "Pad with non-zero SizeOfRawData despite valid characteristics",
                TestSection {
                    short_name: *b"Pad2\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x1000,
                    size_of_raw_data: 0x0200,
                    pointer_to_raw_data: 0x0400,
                    characteristics: VALID_PAD_CHARS,
                },
            ),
            (
                "zero-raw Pad with CNT_CODE also set",
                TestSection {
                    short_name: *b"Pad2\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x1000,
                    size_of_raw_data: 0,
                    pointer_to_raw_data: 0,
                    characteristics: VALID_PAD_CHARS | SectionCharacteristics::CNT_CODE,
                },
            ),
            (
                "zero-raw Pad with CNT_INIT_DATA also set",
                TestSection {
                    short_name: *b"Pad2\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x1000,
                    size_of_raw_data: 0,
                    pointer_to_raw_data: 0,
                    characteristics: VALID_PAD_CHARS | SectionCharacteristics::CNT_INIT_DATA,
                },
            ),
            (
                "non-executable Pad1 (MEM_READ | MEM_DISCARDABLE | CNT_UNINIT_DATA)",
                TestSection {
                    short_name: *b"Pad1\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x1000,
                    size_of_raw_data: 0,
                    pointer_to_raw_data: 0,
                    characteristics: ro_pad1_chars,
                },
            ),
            (
                "non-executable Pad3 (MEM_READ | MEM_WRITE | MEM_DISCARDABLE | CNT_UNINIT_DATA)",
                TestSection {
                    short_name: *b"Pad3\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x1000,
                    size_of_raw_data: 0,
                    pointer_to_raw_data: 0,
                    characteristics: rw_pad3_chars,
                },
            ),
        ];

        for (label, section) in rejected_cases {
            let probe = build_pe_probe(0x80, 0x4000, &[*section]);
            let img = ImageRef::from_bytes(&probe).expect("valid synthetic PE");
            assert_eq!(
                find_pad_section(&img),
                None,
                "must reject synthetic section: {label}"
            );
        }

        // Realistic Windows 11 ntoskrnl.exe section sequence: skips Pad1 (non-exec), real code
        // `.text` and a code section containing "Pad" (`PadCode`), skips `INIT` (discardable code),
        // and selects `Pad2` (`SizeOfRawData=0`, `Chars=0x6200_0080`), ignoring later `Pad3`.
        let ntos_like_probe = build_pe_probe(
            0x80,
            0x9000,
            &[
                TestSection {
                    short_name: *b"Pad1\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x1000,
                    size_of_raw_data: 0,
                    pointer_to_raw_data: 0,
                    characteristics: ro_pad1_chars,
                },
                TestSection {
                    short_name: *b".text\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x2000,
                    size_of_raw_data: 0x1000,
                    pointer_to_raw_data: 0x0400,
                    characteristics: code_chars,
                },
                TestSection {
                    short_name: *b"PadCode\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x3000,
                    size_of_raw_data: 0x1000,
                    pointer_to_raw_data: 0x1400,
                    characteristics: discardable_code_chars,
                },
                TestSection {
                    short_name: *b"INIT\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x4000,
                    size_of_raw_data: 0x1000,
                    pointer_to_raw_data: 0x2400,
                    characteristics: discardable_code_chars,
                },
                TestSection {
                    short_name: *b"Pad2\0\0\0\0",
                    virtual_size: 0x2000,
                    virtual_address: 0x5000,
                    size_of_raw_data: 0,
                    pointer_to_raw_data: 0,
                    characteristics: 0x6200_0080,
                },
                TestSection {
                    short_name: *b"Pad3\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x7000,
                    size_of_raw_data: 0,
                    pointer_to_raw_data: 0,
                    characteristics: rw_pad3_chars,
                },
            ],
        );
        let ntos_like_img = ImageRef::from_bytes(&ntos_like_probe).expect("valid ntos-like PE");
        assert_eq!(find_pad_section(&ntos_like_img), Some((0x5000, 0x2000)));

        // Non-paged variant (e.g., hvix64/hvax64 `Pad2` with `0x6A00_0080`) is also accepted.
        let nonpaged_pad_probe = build_pe_probe(
            0x80,
            0x4000,
            &[TestSection {
                short_name: *b"Pad2\0\0\0\0",
                virtual_size: 0x1000,
                virtual_address: 0x2000,
                size_of_raw_data: 0,
                pointer_to_raw_data: 0,
                characteristics: 0x6A00_0080,
            }],
        );
        let nonpaged_img = ImageRef::from_bytes(&nonpaged_pad_probe).expect("valid PE");
        assert_eq!(find_pad_section(&nonpaged_img), Some((0x2000, 0x1000)));

        // End-to-end `HookArena::init_with` rejects an image whose only "Pad" section is real code
        // without calling `create_shadow`.
        let code_only_pad = build_pe_probe(
            0x80,
            0x3000,
            &[TestSection {
                short_name: *b"PadCode\0",
                virtual_size: 0x1000,
                virtual_address: 0x1000,
                size_of_raw_data: 0x1000,
                pointer_to_raw_data: 0x0400,
                characteristics: discardable_code_chars,
            }],
        );
        let kernel = make_kernel_with_ntos(NTOS_BASE, 0x3000);
        let mut arena = HookArena::new();
        assert!(!arena.init_with(
            &kernel,
            |va, out| {
                if va == NTOS_BASE {
                    out.copy_from_slice(&code_only_pad);
                }
                true
            },
            |_cr3, _va, _off, _patch| {
                panic!("create_shadow must not run when only code-bearing Pad section exists")
            },
        ));
        assert!(!arena.is_initialized());
    }

    #[test]
    fn init_with_and_ensure_init_with_handle_success_failures_and_size_caps() {
        let exec = SectionCharacteristics::MEM_EXECUTE | SectionCharacteristics::MEM_READ;

        // 1. Missing ntoskrnl.exe.
        let mut arena = HookArena::new();
        let empty_kernel = KernelState::new();
        assert!(!arena.init_with(
            &empty_kernel,
            |_va, _out| panic!("dump must not run when ntoskrnl is absent"),
            |_cr3, _va, _off, _patch| panic!("shadow must not run when ntoskrnl is absent"),
        ));
        assert!(!arena.is_initialized());

        // 2. Dump failure.
        let kernel = make_kernel_with_ntos(NTOS_BASE, 0x8000);
        assert!(!arena.init_with(
            &kernel,
            |_va, _out| false,
            |_cr3, _va, _off, _patch| panic!("shadow must not run when dump fails"),
        ));
        assert!(!arena.is_initialized());

        // 3. No Pad section.
        let no_pad = build_pe_probe(
            0x80,
            0x3000,
            &[TestSection {
                short_name: *b".text\0\0\0",
                virtual_size: 0x1000,
                virtual_address: 0x1000,
                size_of_raw_data: 0x1000,
                pointer_to_raw_data: 0x0400,
                characteristics: exec | SectionCharacteristics::CNT_CODE,
            }],
        );
        assert!(!arena.init_with(
            &kernel,
            |va, out| {
                if va == NTOS_BASE {
                    out.copy_from_slice(&no_pad);
                    true
                } else {
                    true
                }
            },
            |_cr3, _va, _off, _patch| panic!("shadow must not run without Pad section"),
        ));
        assert!(!arena.is_initialized());

        // 4. Shadow creation failure.
        let big_pad = build_pe_probe(
            0x80,
            0x5000,
            &[TestSection::pad(*b"Pad\0\0\0\0\0", 0x2000, 0x2000)],
        );
        assert!(!arena.init_with(
            &kernel,
            |va, out| {
                if va == NTOS_BASE {
                    out.copy_from_slice(&big_pad);
                }
                true
            },
            |_cr3, _va, _off, _patch| None,
        ));
        assert!(!arena.is_initialized());

        // 5. VA addition overflow rejected before creating shadow (virtual_size == 0 lets
        // `sys::dump::run` succeed while `ntos.base + sec_va` overflows u64 in `init_with`).
        let overflow_base = u64::MAX - 0x1FFF;
        let overflow_kernel = make_kernel_with_ntos(overflow_base, 0x1000);
        let overflow_pad = build_pe_probe(
            0x80,
            0x1000,
            &[TestSection::pad(*b"Pad\0\0\0\0\0", 0x2000, 0)],
        );
        let overflow_read_called = Cell::new(false);
        assert!(!arena.init_with(
            &overflow_kernel,
            |va, out| {
                if va == overflow_base {
                    overflow_read_called.set(true);
                    out.copy_from_slice(&overflow_pad);
                    true
                } else {
                    false
                }
            },
            |_cr3, _va, _off, _patch| panic!("shadow must not run when Pad VA overflows"),
        ));
        assert!(overflow_read_called.get());
        assert!(!arena.is_initialized());

        // 6. Happy path with `virtual_size = 0x2000 > PAGE_SIZE`: capacity capped at 4096.
        let shadow_args = RefCell::new(None::<(u64, u64, usize, usize)>);
        assert!(arena.init_with(
            &kernel,
            |va, out| {
                if va == NTOS_BASE {
                    out.copy_from_slice(&big_pad);
                }
                true
            },
            |cr3, page_va, off, patch| {
                *shadow_args.borrow_mut() = Some((cr3, page_va, off, patch.len()));
                Some(make_test_shadow(page_va, PAD_GPA, None))
            },
        ));
        assert!(arena.is_initialized());
        assert_eq!(arena.base_va(), (NTOS_BASE + 0x2000) as usize);
        assert_eq!(arena.capacity(), PAGE_SIZE_USIZE);
        assert_eq!(arena.hole_pairs(), vec![(0, PAGE_SIZE_USIZE)]);
        assert_eq!(
            *shadow_args.borrow(),
            Some((TEST_CR3, NTOS_BASE + 0x2000, 0, 0))
        );

        // 7. `ensure_init_with` short-circuits immediately when already initialized.
        let called = Cell::new(false);
        assert!(arena.ensure_init_with(
            &kernel,
            |_va, _out| {
                called.set(true);
                true
            },
            |_cr3, _va, _off, _patch| {
                called.set(true);
                None
            },
        ));
        assert!(!called.get());

        // 8. Smaller-than-page section (`virtual_size = 0x180`) caps capacity at 0x180.
        let small_pad = build_pe_probe(
            0x80,
            0x3000,
            &[TestSection::pad(*b"Pad\0\0\0\0\0", 0x1000, 0x0180)],
        );
        let mut small_arena = HookArena::new();
        assert!(small_arena.ensure_init_with(
            &kernel,
            |va, out| {
                if va == NTOS_BASE {
                    out.copy_from_slice(&small_pad);
                }
                true
            },
            |_cr3, page_va, _off, _patch| Some(make_test_shadow(page_va, PAD_GPA, None)),
        ));
        assert_eq!(small_arena.capacity(), 0x0180);
        assert!(small_arena.alloc(0x0181).is_none());
        assert!(small_arena.alloc(0x0180).is_some());

        // 9. Zero-size Pad section initializes cleanly with zero allocatable bytes.
        let zero_pad = build_pe_probe(
            0x80,
            0x2000,
            &[TestSection::pad(*b"Pad\0\0\0\0\0", 0x1000, 0)],
        );
        let mut zero_arena = HookArena::new();
        assert!(zero_arena.init_with(
            &kernel,
            |va, out| {
                if va == NTOS_BASE {
                    out.copy_from_slice(&zero_pad);
                }
                true
            },
            |_cr3, page_va, _off, _patch| Some(make_test_shadow(page_va, PAD_GPA, None)),
        ));
        assert!(zero_arena.is_initialized());
        assert_eq!(zero_arena.capacity(), 0);
        assert!(zero_arena.hole_pairs().is_empty());
        assert!(zero_arena.alloc(1).is_none());

        // Non-invoked native codegen retention for `HookArena::init` and `ensure_init`.
        #[cfg(not(miri))]
        {
            let init_fn: unsafe fn(&mut HookArena, &KernelState) -> bool = HookArena::init;
            let ensure_fn: unsafe fn(&mut HookArena, &KernelState) -> bool = HookArena::ensure_init;
            let _ = core::hint::black_box(init_fn as *const ());
            let _ = core::hint::black_box(ensure_fn as *const ());
        }
    }

    #[test]
    fn alloc_uses_first_fit_and_rejects_zero_uninitialized_and_out_of_space() {
        let mut uninit = HookArena::new();
        assert!(!uninit.is_initialized());
        assert!(uninit.alloc(0).is_none());
        assert!(uninit.alloc(16).is_none());

        let base = (NTOS_BASE + 0x2000) as usize;
        let mut arena =
            HookArena::from_test_shadow(make_test_shadow(base as u64, PAD_GPA, None), base, 256);

        // Zero-size allocation rejected without altering holes.
        assert!(arena.alloc(0).is_none());
        assert_eq!(arena.hole_pairs(), vec![(0, 256)]);

        let a_va = {
            let s = arena.alloc(64).expect("alloc A");
            assert_eq!(s.va, base);
            assert_eq!(s.bytes.len(), 64);
            s.bytes.fill(0x11);
            s.va
        };
        let _b_va = {
            let s = arena.alloc(32).expect("alloc B");
            assert_eq!(s.va, base + 64);
            s.bytes.fill(0x22);
            s.va
        };
        let c_va = {
            let s = arena.alloc(64).expect("alloc C");
            assert_eq!(s.va, base + 96);
            s.bytes.fill(0x33);
            s.va
        };
        let _d_va = {
            let s = arena.alloc(96).expect("alloc D");
            assert_eq!(s.va, base + 160);
            s.bytes.fill(0x44);
            s.va
        };

        assert!(arena.hole_pairs().is_empty());
        assert!(arena.alloc(1).is_none());

        // Free A [0..64) and C [96..160): held in quarantine until drained or exhausted.
        arena.free(a_va, 64);
        arena.free(c_va, 64);
        assert!(arena.hole_pairs().is_empty());
        assert_eq!(arena.quarantine_pairs(), vec![(0, 64), (96, 64)]);
        // Even checking both disjoint 64-byte quarantined slots cannot satisfy 65 contiguous bytes,
        // so the unsatisfiable allocation fails without needlessly emptying quarantine.
        assert!(arena.alloc(65).is_none());
        assert!(arena.hole_pairs().is_empty());
        assert_eq!(arena.quarantine_pairs(), vec![(0, 64), (96, 64)]);

        // After grace-period drain, holes become reusable in sorted order.
        assert_eq!(arena.drain_quarantine(), 2);
        assert_eq!(arena.quarantine_len(), 0);
        assert_eq!(arena.hole_pairs(), vec![(0, 64), (96, 64)]);

        // First-fit must select the earlier [0..64) hole for 16 bytes -> [0..16), leaving [16..64).
        let e_va = {
            let s = arena.alloc(16).expect("alloc E");
            assert_eq!(s.va, base);
            s.bytes.fill(0x55);
            s.va
        };
        assert_eq!(e_va, base);
        assert_eq!(arena.hole_pairs(), vec![(16, 48), (96, 64)]);

        // 60 bytes does not fit in [16..64) (48B), so first-fit skips to [96..160).
        let f_va = {
            let s = arena.alloc(60).expect("alloc F");
            assert_eq!(s.va, base + 96);
            s.bytes.fill(0x66);
            s.va
        };
        assert_eq!(f_va, base + 96);
        assert_eq!(arena.hole_pairs(), vec![(16, 48), (156, 4)]);

        // Total free is 52 bytes across two holes, but 49 bytes cannot fit contiguously.
        assert!(arena.alloc(49).is_none());
        assert_eq!(arena.hole_pairs(), vec![(16, 48), (156, 4)]);

        // Verify shadow page retained exact written bytes at exact offsets.
        let bytes = arena.shadow_bytes().expect("shadow bytes");
        assert!(bytes[0..16].iter().all(|&b| b == 0x55));
        assert!(bytes[64..96].iter().all(|&b| b == 0x22));
        assert!(bytes[96..156].iter().all(|&b| b == 0x66));
        assert!(bytes[160..256].iter().all(|&b| b == 0x44));
    }

    #[test]
    fn free_coalesces_left_right_and_both_sides_bridge() {
        let base = (NTOS_BASE + 0x4000) as usize;
        let mut arena =
            HookArena::from_test_shadow(make_test_shadow(base as u64, PAD_GPA, None), base, 160);

        let a = arena.alloc(32).expect("A").va;
        let b = arena.alloc(32).expect("B").va;
        let c = arena.alloc(32).expect("C").va;
        let d = arena.alloc(32).expect("D").va;
        let e = arena.alloc(32).expect("E").va;
        assert_eq!([a, b, c, d, e], [base, base + 32, base + 64, base + 96, base + 128]);
        assert!(arena.hole_pairs().is_empty());

        // Isolated hole at [32..64).
        arena.free(b, 32);
        assert_eq!(arena.quarantine_len(), 1);
        assert_eq!(arena.drain_quarantine(), 1);
        assert_eq!(arena.hole_pairs(), vec![(32, 32)]);

        // Right-coalesce: freeing A [0..32) merges with next hole [32..64) -> [0..64).
        arena.free(a, 32);
        assert_eq!(arena.drain_quarantine(), 1);
        assert_eq!(arena.hole_pairs(), vec![(0, 64)]);

        // Non-adjacent hole at [96..128).
        arena.free(d, 32);
        assert_eq!(arena.drain_quarantine(), 1);
        assert_eq!(arena.hole_pairs(), vec![(0, 64), (96, 32)]);

        // Left-coalesce: freeing E [128..160) merges with previous hole [96..128) -> [96..160).
        arena.free(e, 32);
        assert_eq!(arena.drain_quarantine(), 1);
        assert_eq!(arena.hole_pairs(), vec![(0, 64), (96, 64)]);

        // Both-sides bridge coalesce: freeing C [64..96) merges [0..64) + [64..96) + [96..160) -> [0..160).
        arena.free(c, 32);
        assert_eq!(arena.drain_quarantine(), 1);
        assert_eq!(arena.hole_pairs(), vec![(0, 160)]);

        // Proves full 160-byte slot is now allocatable contiguously.
        let full = arena.alloc(160).expect("full coalesced slot");
        assert_eq!(full.va, base);
        assert_eq!(full.bytes.len(), 160);
    }

    #[test]
    fn free_guards_zero_size_out_of_range_and_double_free_overlap() {
        let mut uninit = HookArena::new();
        uninit.free(0, 16);
        uninit.free(0x1000, 0);
        assert!(uninit.hole_pairs().is_empty());

        let base = (NTOS_BASE + 0x6000) as usize;
        let mut arena =
            HookArena::from_test_shadow(make_test_shadow(base as u64, PAD_GPA, None), base, 128);

        let a = arena.alloc(32).expect("A").va;
        let b = arena.alloc(32).expect("B").va;
        assert_eq!(arena.hole_pairs(), vec![(64, 64)]);

        // Zero-size free must not insert a zero-length hole.
        arena.free(a, 0);
        arena.free(b, 0);
        arena.free(base + 16, 0);
        assert_eq!(arena.hole_pairs(), vec![(64, 64)]);

        // Below base, beyond capacity, overflow, and overlapping already-free [64..128).
        arena.free(base - 1, 16);
        arena.free(base + 128, 1);
        arena.free(base + 100, 32);
        arena.free(usize::MAX, 16);
        arena.free(base + 64, 32);
        arena.free(base + 48, 32);
        assert_eq!(arena.hole_pairs(), vec![(64, 64)]);

        // Valid frees enter quarantine; double-free/overlap against quarantined slots is ignored.
        arena.free(b, 32);
        arena.free(b, 32);
        arena.free(base + 16, 32);
        arena.free(a, 32);
        arena.free(a, 16);
        assert_eq!(arena.quarantine_pairs(), vec![(32, 32), (0, 32)]);
        assert_eq!(arena.drain_quarantine(), 2);
        assert_eq!(arena.hole_pairs(), vec![(0, 128)]);
    }

    #[test]
    fn drop_and_reset_remove_pad_shadow_hook_without_virtual_freeing_live_backing() {
        let base = (NTOS_BASE + 0x8000) as usize;

        // Explicit `reset()` removes pad hook with ZERO `VirtualFree` of live backing (transient
        // staging was already freed during `Shadow::create`), and subsequent `Drop` is no-op.
        let events = Rc::new(RefCell::new(Vec::new()));
        let pad = make_test_shadow(base as u64, PAD_GPA, Some(&events));
        assert_eq!(events.borrow().len(), 1);
        assert_eq!(events.borrow()[0].0, "free_staging");
        events.borrow_mut().clear();

        let mut arena = HookArena::from_test_shadow(pad, base, 512);
        assert!(arena.is_initialized());

        arena.reset();
        assert!(!arena.is_initialized());
        assert_eq!(arena.base_va(), 0);
        assert_eq!(arena.capacity(), 0);
        assert!(arena.shadow_bytes().is_none());
        assert!(arena.hole_pairs().is_empty());
        assert_eq!(*events.borrow(), vec![("hook_remove", PAD_GPA)]);
        drop(arena);
        assert_eq!(events.borrow().len(), 1);

        // Direct `Drop` without prior `reset()` removes pad hook with ZERO `VirtualFree`.
        let drop_events = Rc::new(RefCell::new(Vec::new()));
        let pad2 = make_test_shadow(base as u64, PAD_GPA + 0x1000, Some(&drop_events));
        drop_events.borrow_mut().clear();
        let arena2 = HookArena::from_test_shadow(pad2, base, 512);
        drop(arena2);
        assert_eq!(*drop_events.borrow(), vec![("hook_remove", PAD_GPA + 0x1000)]);
    }

    #[test]
    fn alloc_and_publish_swaps_pad_in_ring1_and_rolls_back_on_fill_or_swap_failure() {
        let base = (NTOS_BASE + 0x9000) as usize;
        let events = Rc::new(RefCell::new(Vec::new()));
        let swap_ok = Rc::new(Cell::new(true));
        let published = Rc::new(RefCell::new(Vec::<u8>::new()));
        let pad = make_test_shadow_with_swap(
            base as u64,
            PAD_GPA,
            Some(&events),
            Some(&swap_ok),
            Some(&published),
        );
        events.borrow_mut().clear();
        let mut arena = HookArena::from_test_shadow(pad, base, 256);

        // 1. Happy path: encodes stub offline, publishes via HookSwap(PAD_GPA), frees transient
        //    staging immediately, and updates both Ring -1 published bytes and local holes.
        let stub_va = arena
            .alloc_and_publish(16, |va, buf| {
                assert_eq!(va, base);
                assert_eq!(buf.len(), 16);
                buf.fill(0x90);
                buf[15] = 0xC3;
                true
            })
            .expect("alloc_and_publish must succeed");
        assert_eq!(stub_va, base);
        assert_eq!(arena.hole_pairs(), vec![(16, 240)]);
        assert_eq!(&arena.shadow_bytes().unwrap()[..16], &published.borrow()[..16]);
        assert_eq!(published.borrow()[0], 0x90);
        assert_eq!(published.borrow()[15], 0xC3);
        assert_eq!(published.borrow()[16], 0xCC);
        assert_eq!(events.borrow().len(), 2);
        assert_eq!(events.borrow()[0], ("hook_swap", PAD_GPA));
        assert_eq!(events.borrow()[1].0, "free_staging");

        // 2. `fill` failure aborts before `HookSwap`, leaving holes and bytes untouched.
        events.borrow_mut().clear();
        let bytes_before = arena.shadow_bytes().unwrap().to_vec();
        assert!(arena.alloc_and_publish(32, |_va, buf| {
            buf.fill(0x55);
            false
        }).is_none());
        assert!(events.borrow().is_empty());
        assert_eq!(arena.hole_pairs(), vec![(16, 240)]);
        assert_eq!(arena.shadow_bytes().unwrap(), bytes_before.as_slice());

        // 3. `HookSwap` failure frees transient staging and leaves holes & working image intact.
        swap_ok.set(false);
        assert!(arena.alloc_and_publish(32, |_va, buf| {
            buf.fill(0xAA);
            true
        }).is_none());
        assert_eq!(events.borrow().len(), 2);
        assert_eq!(events.borrow()[0], ("hook_swap", PAD_GPA));
        assert_eq!(events.borrow()[1].0, "free_staging");
        assert_eq!(arena.hole_pairs(), vec![(16, 240)]);
        assert_eq!(arena.shadow_bytes().unwrap(), bytes_before.as_slice());

        // 4. `sync_pad()` publishes direct local working-image mutations cleanly.
        swap_ok.set(true);
        events.borrow_mut().clear();
        {
            let slot = arena.alloc(8).expect("local alloc");
            slot.bytes.fill(0x42);
        }
        assert!(arena.sync_pad());
        assert_eq!(&published.borrow()[16..24], &[0x42; 8]);
    }

    #[test]
    fn init_with_rejects_reinit_preserving_live_shadow_and_slots() {
        let kernel = make_kernel_with_ntos(NTOS_BASE, 0x5000);
        let pad_img = build_pe_probe(
            0x80,
            0x5000,
            &[TestSection::pad(*b"Pad\0\0\0\0\0", 0x2000, 0x0400)],
        );

        let events: Rc<RefCell<Vec<(&'static str, u64)>>> = Rc::new(RefCell::new(Vec::new()));
        let mut arena = HookArena::new();

        // First init installs exactly one Shadow on Pad.
        let ev_init = Rc::clone(&events);
        assert!(arena.init_with(
            &kernel,
            |va, out| {
                if va == NTOS_BASE {
                    out.copy_from_slice(&pad_img);
                }
                true
            },
            move |_cr3, page_va, _off, _patch| {
                ev_init.borrow_mut().push(("hook_add", PAD_GPA));
                Some(make_test_shadow(page_va, PAD_GPA, Some(&ev_init)))
            },
        ));
        assert!(arena.is_initialized());
        assert_eq!(events.borrow().len(), 2);
        assert_eq!(events.borrow()[0], ("hook_add", PAD_GPA));
        assert_eq!(events.borrow()[1].0, "free_staging");
        events.borrow_mut().clear();

        let orig_va = arena.base_va();
        let orig_cap = arena.capacity();
        let orig_ptr = arena.shadow_bytes().expect("live shadow bytes").as_ptr().addr();

        // Allocate a stub slot and write a sentinel trampoline into the live Pad shadow.
        {
            let slot = arena.alloc(32).expect("stub slot allocation");
            assert_eq!(slot.va, orig_va);
            slot.bytes.fill(0x90);
        }
        let orig_holes = arena.hole_pairs();

        // Re-calling `init_with` on an already-initialized arena MUST return `false` without
        // reading memory, creating a duplicate Shadow (`hook_add`), or dropping the live Shadow
        // (`hook_remove`).
        let read_called = Cell::new(false);
        let shadow_called = Cell::new(false);
        assert!(!arena.init_with(
            &kernel,
            |_va, _out| {
                read_called.set(true);
                true
            },
            |_cr3, _page_va, _off, _patch| {
                shadow_called.set(true);
                None
            },
        ));
        assert!(!read_called.get(), "re-init must not dump ntoskrnl");
        assert!(!shadow_called.get(), "re-init must not install a duplicate Shadow");
        assert!(arena.is_initialized(), "live arena must remain initialized");
        assert_eq!(arena.base_va(), orig_va);
        assert_eq!(arena.capacity(), orig_cap);
        assert_eq!(arena.hole_pairs(), orig_holes);
        let bytes = arena.shadow_bytes().expect("live shadow bytes preserved");
        assert_eq!(bytes.as_ptr().addr(), orig_ptr);
        assert!(bytes[0..32].iter().all(|&b| b == 0x90));
        assert!(
            events.borrow().is_empty(),
            "re-init must not trigger duplicate hook_add or hook_remove"
        );

        // After an explicit `reset()`, tearing down cleanly removes the hook (ZERO VirtualFree),
        // and a subsequent `init_with` is permitted again.
        arena.reset();
        assert!(!arena.is_initialized());
        assert_eq!(*events.borrow(), vec![("hook_remove", PAD_GPA)]);

        let ev_reinit = Rc::clone(&events);
        assert!(arena.init_with(
            &kernel,
            |va, out| {
                if va == NTOS_BASE {
                    out.copy_from_slice(&pad_img);
                }
                true
            },
            move |_cr3, page_va, _off, _patch| {
                ev_reinit.borrow_mut().push(("hook_add", PAD_GPA));
                Some(make_test_shadow(page_va, PAD_GPA, Some(&ev_reinit)))
            },
        ));
        assert!(arena.is_initialized());
        assert_eq!(events.borrow().len(), 3);
        assert_eq!(events.borrow()[1], ("hook_add", PAD_GPA));
        assert_eq!(events.borrow()[2].0, "free_staging");
    }

    #[test]
    fn fifo_quarantine_defers_slot_reuse_evicts_oldest_first_and_clears_on_reset() {
        let base = (NTOS_BASE + 0xA000) as usize;
        let mut arena = HookArena::from_test_shadow(
            make_test_shadow(base as u64, PAD_GPA, None),
            base,
            1024,
        );
        assert_eq!(arena.quarantine_cap(), super::DEFAULT_QUARANTINE_LEN);
        assert_eq!(arena.quarantine_len(), 0);
        assert_eq!(arena.quarantine_bytes(), 0);

        // Allocate a stub slot at [0..32) and free it: the VERY NEXT alloc must NOT reuse [0..32).
        let s0 = arena.alloc(32).expect("slot 0").va;
        assert_eq!(s0, base);
        arena.free(s0, 32);
        assert_eq!(arena.quarantine_len(), 1);
        assert_eq!(arena.quarantine_bytes(), 32);
        assert_eq!(arena.quarantine_pairs(), vec![(0, 32)]);

        let s1 = arena.alloc(32).expect("slot 1").va;
        assert_ne!(
            s1, s0,
            "just-freed stub slot must stay quarantined and not be immediately reused"
        );
        assert_eq!(s1, base + 32);

        // Fill remaining quarantine slots (2..=DEFAULT_QUARANTINE_LEN): none of s0..s7 return to
        // `holes` yet, so every new allocation continues advancing into fresh unused space.
        let mut vas = vec![s0, s1];
        for i in 1..super::DEFAULT_QUARANTINE_LEN {
            let va = vas[i];
            arena.free(va, 32);
            assert_eq!(arena.quarantine_len(), i + 1);
            assert_eq!(arena.hole_pairs(), vec![((i + 1) * 32, 1024 - (i + 1) * 32)]);

            let next = arena.alloc(32).expect("fresh slot").va;
            assert_eq!(next, base + (i + 1) * 32);
            vas.push(next);
        }
        assert_eq!(arena.quarantine_len(), super::DEFAULT_QUARANTINE_LEN);
        assert_eq!(
            arena.quarantine_bytes(),
            super::DEFAULT_QUARANTINE_LEN * 32
        );

        // Freeing one more slot (exceeding DEFAULT_QUARANTINE_LEN) evicts strictly the OLDEST
        // quarantined slot (`s0 = [0..32)`) back into `holes` (FIFO) while newer slots stay
        // quarantined!
        let last_va = *vas.last().unwrap();
        arena.free(last_va, 32);
        assert_eq!(arena.quarantine_len(), super::DEFAULT_QUARANTINE_LEN);
        assert_eq!(arena.quarantine_pairs()[0], (32, 32));
        assert_eq!(
            arena.quarantine_pairs().last().copied(),
            Some((super::DEFAULT_QUARANTINE_LEN * 32, 32))
        );
        assert_eq!(arena.hole_pairs()[0], (0, 32));

        // Now `alloc(32)` first-fits the aged-out oldest slot `s0` (`base`), while `s1..s8`
        // remain quarantined and untouched!
        let reused = arena.alloc(32).expect("reused oldest slot").va;
        assert_eq!(reused, s0);
        assert_eq!(arena.quarantine_len(), super::DEFAULT_QUARANTINE_LEN);

        // `reset()` clears both holes and quarantine cleanly.
        arena.reset();
        assert!(!arena.is_initialized());
        assert_eq!(arena.quarantine_len(), 0);
        assert_eq!(arena.quarantine_bytes(), 0);
        assert!(arena.hole_pairs().is_empty());
        assert!(arena.quarantine_pairs().is_empty());
    }

    #[test]
    fn alloc_evicts_quarantine_fifo_and_coalesces_on_exhaustion() {
        // 1. <= DEFAULT_QUARANTINE_LEN freed slots locking ALL 4096 bytes of a full Pad page
        //    must NOT wedge subsequent allocations: `alloc` FIFO-evicts only as many entries as
        //    needed (coalescing adjacent holes) while keeping younger entries quarantined.
        let base = (NTOS_BASE + 0xB000) as usize;
        let mut full_pad = HookArena::from_test_shadow(
            make_test_shadow(base as u64, PAD_GPA, None),
            base,
            PAGE_SIZE_USIZE,
        );

        // Allocate and free 4 x 1024-byte slots (4 < DEFAULT_QUARANTINE_LEN = 8), locking 4096B.
        let mut slots = Vec::new();
        for i in 0..4 {
            let va = full_pad.alloc(1024).expect("1024B slot").va;
            assert_eq!(va, base + i * 1024);
            slots.push(va);
        }
        assert!(full_pad.hole_pairs().is_empty());
        // Free out of address order: [0..1024), [2048..3072), [1024..2048), [3072..4096).
        full_pad.free(slots[0], 1024);
        full_pad.free(slots[2], 1024);
        full_pad.free(slots[1], 1024);
        full_pad.free(slots[3], 1024);
        assert!(full_pad.hole_pairs().is_empty());
        assert_eq!(full_pad.quarantine_len(), 4);

        // Requesting 512 bytes FIFO-evicts ONLY the oldest entry `[0..1024)` -> allocates `[0..512)`,
        // leaves `[512..1024)` in `holes`, and preserves the other 3 younger slots in quarantine.
        let s_a = full_pad.alloc(512).expect("evict oldest 1024B slot").va;
        assert_eq!(s_a, base);
        assert_eq!(full_pad.hole_pairs(), vec![(512, 512)]);
        assert_eq!(
            full_pad.quarantine_pairs(),
            vec![(2048, 1024), (1024, 1024), (3072, 1024)]
        );

        // Requesting 2048 bytes cannot fit in `[512..1024)` (512B).
        // FIFO-evicting `[2048..3072)` yields holes `[512..1024), [2048..3072)` (max 1024 < 2048).
        // FIFO-evicting `[1024..2048)` bridges `[512..1024) + [1024..2048) + [2048..3072)` into
        // `[512..3072)` (2560B >= 2048B)! The newest slot `[3072..4096)` remains quarantined!
        let s_b = full_pad
            .alloc(2048)
            .expect("FIFO eviction + bridge coalescing must satisfy 2048B")
            .va;
        assert_eq!(s_b, base + 512);
        assert_eq!(full_pad.hole_pairs(), vec![(2560, 512)]);
        assert_eq!(full_pad.quarantine_pairs(), vec![(3072, 1024)]);

        // Requesting 1536 bytes coalesces `[2560..3072)` (512B) with the final quarantined
        // `[3072..4096)` (1024B) -> `[2560..4096)` (1536B).
        let s_c = full_pad
            .alloc(1536)
            .expect("coalesce hole + last quarantined slot")
            .va;
        assert_eq!(s_c, base + 2560);
        assert!(full_pad.hole_pairs().is_empty());
        assert!(full_pad.quarantine_pairs().is_empty());

        // 2. Repeated alloc+free of 8 x 512-byte slots (exact DEFAULT_QUARANTINE_LEN locking all
        //    4096B) must sustain arbitrary churn without ever getting stuck.
        full_pad.free(s_a, 512);
        full_pad.free(s_b, 2048);
        full_pad.free(s_c, 1536);
        assert_eq!(full_pad.drain_quarantine(), 3);
        assert_eq!(full_pad.hole_pairs(), vec![(0, PAGE_SIZE_USIZE)]);

        for cycle in 0..3 {
            let mut batch = Vec::new();
            for _ in 0..super::DEFAULT_QUARANTINE_LEN {
                let va = full_pad
                    .alloc(512)
                    .unwrap_or_else(|| panic!("cycle {cycle} must not wedge on quarantine"))
                    .va;
                batch.push(va);
            }
            for va in batch {
                full_pad.free(va, 512);
            }
            assert_eq!(full_pad.quarantine_len(), super::DEFAULT_QUARANTINE_LEN);
        }

        // 3. Unsatisfiable request (disjoint quarantined holes cannot coalesce to requested size)
        //    must return `None` without mutating `holes` or `quarantine`.
        let small_base = (NTOS_BASE + 0xC000) as usize;
        let mut frag = HookArena::from_test_shadow(
            make_test_shadow(small_base as u64, PAD_GPA, None),
            small_base,
            192,
        );
        let p0 = frag.alloc(64).expect("p0").va;
        let _p1_live = frag.alloc(64).expect("p1").va;
        let p2 = frag.alloc(64).expect("p2").va;
        frag.free(p0, 64);
        frag.free(p2, 64);
        assert!(frag.hole_pairs().is_empty());
        assert_eq!(frag.quarantine_pairs(), vec![(0, 64), (128, 64)]);

        assert!(frag.alloc(65).is_none());
        assert!(frag.hole_pairs().is_empty());
        assert_eq!(frag.quarantine_pairs(), vec![(0, 64), (128, 64)]);

        // A 64-byte request still succeeds via FIFO eviction of `p0` while keeping `p2` quarantined.
        let reused = frag.alloc(64).expect("64B request succeeds").va;
        assert_eq!(reused, p0);
        assert!(frag.hole_pairs().is_empty());
        assert_eq!(frag.quarantine_pairs(), vec![(128, 64)]);
    }

    #[test]
    fn alloc_and_publish_evicts_quarantine_fifo_on_exhaustion_and_stays_transactional_on_failure() {
        let base = (NTOS_BASE + 0xD000) as usize;
        let events = Rc::new(RefCell::new(Vec::new()));
        let swap_ok = Rc::new(Cell::new(true));
        let published = Rc::new(RefCell::new(Vec::<u8>::new()));
        let pad = make_test_shadow_with_swap(
            base as u64,
            PAD_GPA,
            Some(&events),
            Some(&swap_ok),
            Some(&published),
        );
        let mut arena = HookArena::from_test_shadow(pad, base, 256);

        // Exhaust all 256 bytes with 4 x 64-byte slots (< DEFAULT_QUARANTINE_LEN) and free them
        // out of address order into quarantine: [0..64), [128..192), [64..128), [192..256).
        let s0 = arena.alloc_and_publish(64, |_, b| { b.fill(0x11); true }).expect("s0");
        let s1 = arena.alloc_and_publish(64, |_, b| { b.fill(0x22); true }).expect("s1");
        let s2 = arena.alloc_and_publish(64, |_, b| { b.fill(0x33); true }).expect("s2");
        let s3 = arena.alloc_and_publish(64, |_, b| { b.fill(0x44); true }).expect("s3");
        arena.free(s0, 64);
        arena.free(s2, 64);
        arena.free(s1, 64);
        arena.free(s3, 64);
        assert!(arena.hole_pairs().is_empty());
        assert_eq!(
            arena.quarantine_pairs(),
            vec![(0, 64), (128, 64), (64, 64), (192, 64)]
        );
        events.borrow_mut().clear();

        // 1. If `fill` fails during an exhaustion-triggered eviction, neither `holes` nor
        //    `quarantine` nor Ring -1 `Pad` is mutated.
        let bytes_before = arena.shadow_bytes().unwrap().to_vec();
        assert!(
            arena
                .alloc_and_publish(128, |va, buf| {
                    assert_eq!(va, base);
                    assert_eq!(buf.len(), 128);
                    buf.fill(0xAA);
                    false
                })
                .is_none()
        );
        assert!(events.borrow().is_empty());
        assert!(arena.hole_pairs().is_empty());
        assert_eq!(
            arena.quarantine_pairs(),
            vec![(0, 64), (128, 64), (64, 64), (192, 64)]
        );
        assert_eq!(arena.shadow_bytes().unwrap(), bytes_before.as_slice());

        // 2. If `HookSwap` fails during an exhaustion-triggered eviction, `holes`, `quarantine`,
        //    and `working_image` remain completely untouched.
        swap_ok.set(false);
        assert!(
            arena
                .alloc_and_publish(128, |va, buf| {
                    assert_eq!(va, base);
                    buf.fill(0xBB);
                    true
                })
                .is_none()
        );
        assert_eq!(events.borrow().len(), 2);
        assert_eq!(events.borrow()[0], ("hook_swap", PAD_GPA));
        assert_eq!(events.borrow()[1].0, "free_staging");
        assert!(arena.hole_pairs().is_empty());
        assert_eq!(
            arena.quarantine_pairs(),
            vec![(0, 64), (128, 64), (64, 64), (192, 64)]
        );
        assert_eq!(arena.shadow_bytes().unwrap(), bytes_before.as_slice());

        // 3. On `HookSwap` success for 128 bytes: FIFO-evicts the first 3 quarantined entries
        //    `[0..64), [128..192), [64..128)` -> coalesces `[0..192)` -> allocates `[0..128)` ->
        //    leaves `[128..192)` in `holes` and preserves newest `[192..256)` in `quarantine`.
        swap_ok.set(true);
        events.borrow_mut().clear();
        let pub_va = arena
            .alloc_and_publish(128, |va, buf| {
                assert_eq!(va, base);
                buf.fill(0x90);
                buf[127] = 0xC3;
                true
            })
            .expect("exhaustion eviction + publish must succeed");
        assert_eq!(pub_va, base);
        assert_eq!(arena.hole_pairs(), vec![(128, 64)]);
        assert_eq!(arena.quarantine_pairs(), vec![(192, 64)]);
        assert!(published.borrow()[..127].iter().all(|&b| b == 0x90));
        assert_eq!(published.borrow()[127], 0xC3);
        assert_eq!(&arena.shadow_bytes().unwrap()[..128], &published.borrow()[..128]);
    }
}
