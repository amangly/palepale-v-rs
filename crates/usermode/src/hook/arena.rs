//! Owned stub allocator over a shadowed executable `Pad` section (`hook::arena`).
//!
//! Reference source: `reference-hyper-reV/usermode/src/hook/arena.{hpp,cpp}`.
//!
//! Enforces `docs/PORTING.md` §5 #2, #16, and #67:
//! - No global `static` owners with `Drop`.
//! - Owns its [`Shadow`] page, base virtual address, and sorted non-adjacent free list inside
//!   [`HookArena`] so `AppState` drops `HookManager` before tearing down `HookArena`.

use crate::arch::PAGE_SIZE;
use crate::hook::shadow::Shadow;
use crate::sys::kernel::KernelState;

const PAGE_SIZE_USIZE: usize = PAGE_SIZE as usize;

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

/// Finds the first executable PE section whose NUL-trimmed short name contains the
/// case-sensitive ASCII substring `"Pad"`.
///
/// Returns `(virtual_address, virtual_size)` on match, matching `arena.cpp:28-37`.
pub fn find_pad_section(image: &pe::ImageRef<'_>) -> Option<(u32, u32)> {
    for section in image.sections() {
        if section.characteristics.mem_execute() && contains_bytes(section.name(), b"Pad") {
            return Some((section.virtual_address, section.virtual_size));
        }
    }
    None
}

/// Owned first-fit allocator managing stub slots within a shadowed executable `Pad` page.
#[derive(Debug, Default)]
pub struct HookArena {
    pad: Shadow,
    pad_va: usize,
    pad_len: usize,
    /// Free ranges sorted ascending by `off`, mutually disjoint and never adjacent.
    holes: Vec<Hole>,
}

impl HookArena {
    /// Creates an uninitialized, empty [`HookArena`].
    #[inline]
    pub fn new() -> Self {
        Self::default()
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

    /// Tears down the shadowed padding page (removing its SLAT hook before freeing backing)
    /// and clears all arena metadata.
    pub fn reset(&mut self) {
        self.pad.reset();
        self.pad_va = 0;
        self.pad_len = 0;
        self.holes.clear();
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
    /// - `kernel.curr_cr3` and `kernel.nt()` must reflect valid, live guest kernel mappings.
    /// - Caller must uphold the contracts of [`KernelState::read_bytes_curr`] and [`Shadow::create`].
    pub unsafe fn init(&mut self, kernel: &KernelState) -> bool {
        self.init_with(
            kernel,
            |va, out| {
                // SAFETY: Forwarded to `HookArena::init` caller contract.
                unsafe { kernel.read_bytes_curr(va, out) }
            },
            |curr_cr3, page_va, off, patch| {
                // SAFETY: Forwarded to `HookArena::init` caller contract.
                unsafe { Shadow::create(curr_cr3, page_va, off, patch) }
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

        let Some(mapped) = create_shadow(kernel.curr_cr3, va, 0, &[]) else {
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

    /// Allocates a `size`-byte stub slot using first-fit search over the sorted free list.
    ///
    /// Returns `None` if `size == 0`, the arena is uninitialized, or no contiguous hole has
    /// at least `size` bytes.
    pub fn alloc(&mut self, size: usize) -> Option<Slot<'_>> {
        if size == 0 || !self.is_initialized() {
            return None;
        }

        let Some(idx) = self.holes.iter().position(|h| h.len >= size) else {
            crate::log_err!("hook::arena: no slot for {} bytes", size);
            return None;
        };

        let off = self.holes[idx].off;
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

        let hole = &mut self.holes[idx];
        hole.off = end;
        hole.len -= size;
        if hole.len == 0 {
            self.holes.remove(idx);
        }

        let page = self.pad.as_mut_slice()?;
        Some(Slot {
            va,
            bytes: &mut page[off..end],
        })
    }

    /// Returns a previously allocated `[va, va + size)` slot to the sorted free list and
    /// coalesces with adjacent right and left holes.
    ///
    /// Safely ignores `size == 0`, uninitialized arenas, out-of-range spans, or spans that
    /// overlap an already-free hole.
    pub fn free(&mut self, va: usize, size: usize) {
        if size == 0 || !self.is_initialized() {
            return;
        }

        let Some(off) = va.checked_sub(self.pad_va) else {
            return;
        };
        let Some(end) = off.checked_add(size) else {
            return;
        };
        if end > self.pad_len {
            return;
        }

        let pos = self.holes.partition_point(|h| h.off <= off);
        if pos > 0 {
            let prev = self.holes[pos - 1];
            if prev.off + prev.len > off {
                return;
            }
        }
        if pos < self.holes.len() && end > self.holes[pos].off {
            return;
        }

        self.holes.insert(pos, Hole { off, len: size });

        if pos + 1 < self.holes.len()
            && self.holes[pos].off + self.holes[pos].len == self.holes[pos + 1].off
        {
            let next_len = self.holes[pos + 1].len;
            self.holes[pos].len += next_len;
            self.holes.remove(pos + 1);
        }

        if pos > 0 && self.holes[pos - 1].off + self.holes[pos - 1].len == self.holes[pos].off {
            let cur_len = self.holes[pos].len;
            self.holes[pos - 1].len += cur_len;
            self.holes.remove(pos);
        }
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
        }
    }

    #[cfg(test)]
    pub(crate) fn hole_pairs(&self) -> Vec<(usize, usize)> {
        self.holes.iter().map(|h| (h.off, h.len)).collect()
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
    use crate::hook::shadow::{Shadow, TestShadowPage};
    use crate::sys::kernel::{KernelModule, KernelState};

    const NTOS_BASE: u64 = 0xFFFF_F801_1000_0000;
    const TEST_CR3: u64 = 0x0000_0001_AABB_0000;
    const PAD_GPA: u64 = 0x0000_0000_4444_1000;
    const SHADOW_GPA: u64 = 0x0000_0000_5555_2000;

    #[derive(Clone, Copy)]
    struct TestSection {
        short_name: [u8; 8],
        virtual_size: u32,
        virtual_address: u32,
        characteristics: u32,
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
            write_u32_le(&mut buf, slot + 0x24, sec.characteristics);
        }

        buf
    }

    fn make_kernel_with_ntos(base: u64, size: u32) -> KernelState {
        KernelState {
            curr_cr3: TEST_CR3,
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

    fn make_test_shadow(
        page_va: u64,
        gpa: u64,
        events: Option<&Rc<RefCell<Vec<(&'static str, u64)>>>>,
    ) -> Shadow {
        let ev_free = events.map(Rc::clone);
        let ev_rem = events.map(Rc::clone);
        Shadow::create_with(
            TEST_CR3,
            page_va,
            0,
            &[],
            move |size| {
                let on_free = ev_free.map(|log| -> Box<dyn FnOnce(*mut u8)> {
                    Box::new(move |ptr| {
                        log.borrow_mut().push(("virtual_free", ptr.addr() as u64));
                    })
                });
                TestShadowPage::new(size, None, on_free)
            },
            |_cr3, _va, dst| {
                dst.fill(0xCC);
                true
            },
            |_cr3, va| if va == page_va { gpa } else { SHADOW_GPA },
            |_t, _s| true,
            Some(Box::new(move |removed_gpa| {
                if let Some(log) = ev_rem {
                    log.borrow_mut().push(("hook_remove", removed_gpa));
                }
                true
            })),
        )
        .expect("synthetic test shadow must succeed")
    }

    #[test]
    fn find_pad_section_enforces_case_sensitive_substring_and_execute_flag() {
        let exec = SectionCharacteristics::MEM_EXECUTE | SectionCharacteristics::MEM_READ;
        let rw_no_exec = SectionCharacteristics::MEM_READ | SectionCharacteristics::MEM_WRITE;

        // Rejected set: non-executable "Pad", lowercase "pad", uppercase "PAD", mixed "PaD",
        // ordinary ".text", and NUL-split "Pa\0d" where `name()` stops at the first NUL.
        let non_matching_probe = build_pe_probe(
            0x44,
            0x6000,
            &[
                TestSection {
                    short_name: *b"Pad\0\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x1000,
                    characteristics: rw_no_exec,
                },
                TestSection {
                    short_name: *b"pad\0\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x2000,
                    characteristics: exec,
                },
                TestSection {
                    short_name: *b"PAD\0\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x3000,
                    characteristics: exec,
                },
                TestSection {
                    short_name: *b"PaD\0\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x4000,
                    characteristics: exec,
                },
                TestSection {
                    short_name: *b"Pa\0d\0\0\0\0",
                    virtual_size: 0x1000,
                    virtual_address: 0x5000,
                    characteristics: exec,
                },
            ],
        );
        let non_matching_img =
            ImageRef::from_bytes(&non_matching_probe).expect("valid PE probe");
        assert_eq!(find_pad_section(&non_matching_img), None);

        // Positive ordering: skips non-exec "Pad" and lowercase "pad", returns FIRST exec
        // section whose name contains exact "Pad" (even before another later matching section).
        let matching_probe = build_pe_probe(
            0x80,
            0x6000,
            &[
                TestSection {
                    short_name: *b"Pad\0\0\0\0\0",
                    virtual_size: 0x0800,
                    virtual_address: 0x1000,
                    characteristics: rw_no_exec,
                },
                TestSection {
                    short_name: *b".pad\0\0\0\0",
                    virtual_size: 0x0900,
                    virtual_address: 0x2000,
                    characteristics: exec,
                },
                TestSection {
                    short_name: *b"INITPad\0",
                    virtual_size: 0x0A00,
                    virtual_address: 0x3000,
                    characteristics: exec,
                },
                TestSection {
                    short_name: *b".Pad2\0\0\0",
                    virtual_size: 0x0B00,
                    virtual_address: 0x4000,
                    characteristics: exec,
                },
            ],
        );
        let matching_img = ImageRef::from_bytes(&matching_probe).expect("valid PE probe");
        assert_eq!(find_pad_section(&matching_img), Some((0x3000, 0x0A00)));

        // Non-UTF8 section name bytes still match exact b"Pad" substring.
        let non_utf8_probe = build_pe_probe(
            0x80,
            0x3000,
            &[TestSection {
                short_name: *b"\xFFPad\xFE\0\0\0",
                virtual_size: 0x0500,
                virtual_address: 0x2000,
                characteristics: exec,
            }],
        );
        let non_utf8_img = ImageRef::from_bytes(&non_utf8_probe).expect("valid PE probe");
        assert_eq!(find_pad_section(&non_utf8_img), Some((0x2000, 0x0500)));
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
                characteristics: exec,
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
            &[TestSection {
                short_name: *b"Pad\0\0\0\0\0",
                virtual_size: 0x2000,
                virtual_address: 0x2000,
                characteristics: exec,
            }],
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
            &[TestSection {
                short_name: *b"Pad\0\0\0\0\0",
                virtual_size: 0,
                virtual_address: 0x2000,
                characteristics: exec,
            }],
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
            &[TestSection {
                short_name: *b"Pad\0\0\0\0\0",
                virtual_size: 0x0180,
                virtual_address: 0x1000,
                characteristics: exec,
            }],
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
            &[TestSection {
                short_name: *b"Pad\0\0\0\0\0",
                virtual_size: 0,
                virtual_address: 0x1000,
                characteristics: exec,
            }],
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

        // Free A [0..64) and C [96..160).
        arena.free(a_va, 64);
        arena.free(c_va, 64);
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
        assert_eq!(arena.hole_pairs(), vec![(32, 32)]);

        // Right-coalesce: freeing A [0..32) merges with next hole [32..64) -> [0..64).
        arena.free(a, 32);
        assert_eq!(arena.hole_pairs(), vec![(0, 64)]);

        // Non-adjacent hole at [96..128).
        arena.free(d, 32);
        assert_eq!(arena.hole_pairs(), vec![(0, 64), (96, 32)]);

        // Left-coalesce: freeing E [128..160) merges with previous hole [96..128) -> [96..160).
        arena.free(e, 32);
        assert_eq!(arena.hole_pairs(), vec![(0, 64), (96, 64)]);

        // Both-sides bridge coalesce: freeing C [64..96) merges [0..64) + [64..96) + [96..160) -> [0..160).
        arena.free(c, 32);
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

        // Valid frees still succeed normally afterwards.
        arena.free(b, 32);
        arena.free(a, 32);
        assert_eq!(arena.hole_pairs(), vec![(0, 128)]);
    }

    #[test]
    fn drop_and_reset_remove_pad_shadow_hook_before_freeing_page() {
        let base = (NTOS_BASE + 0x8000) as usize;

        // Explicit `reset()` removes pad hook before freeing page, and subsequent `Drop` is no-op.
        let events = Rc::new(RefCell::new(Vec::new()));
        let pad = make_test_shadow(base as u64, PAD_GPA, Some(&events));
        let pad_ptr = pad.as_ptr().addr() as u64;
        let mut arena = HookArena::from_test_shadow(pad, base, 512);
        assert!(arena.is_initialized());

        arena.reset();
        assert!(!arena.is_initialized());
        assert_eq!(arena.base_va(), 0);
        assert_eq!(arena.capacity(), 0);
        assert!(arena.shadow_bytes().is_none());
        assert!(arena.hole_pairs().is_empty());
        assert_eq!(
            *events.borrow(),
            vec![("hook_remove", PAD_GPA), ("virtual_free", pad_ptr)]
        );
        drop(arena);
        assert_eq!(events.borrow().len(), 2);

        // Direct `Drop` without prior `reset()` removes pad hook strictly before freeing page.
        let drop_events = Rc::new(RefCell::new(Vec::new()));
        let pad2 = make_test_shadow(base as u64, PAD_GPA + 0x1000, Some(&drop_events));
        let pad2_ptr = pad2.as_ptr().addr() as u64;
        let arena2 = HookArena::from_test_shadow(pad2, base, 512);
        drop(arena2);
        assert_eq!(
            *drop_events.borrow(),
            vec![
                ("hook_remove", PAD_GPA + 0x1000),
                ("virtual_free", pad2_ptr)
            ]
        );
    }

    #[test]
    fn init_with_rejects_reinit_preserving_live_shadow_and_slots() {
        let exec = SectionCharacteristics::MEM_EXECUTE | SectionCharacteristics::MEM_READ;
        let kernel = make_kernel_with_ntos(NTOS_BASE, 0x5000);
        let pad_img = build_pe_probe(
            0x80,
            0x5000,
            &[TestSection {
                short_name: *b"Pad\0\0\0\0\0",
                virtual_size: 0x0400,
                virtual_address: 0x2000,
                characteristics: exec,
            }],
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
        assert_eq!(*events.borrow(), vec![("hook_add", PAD_GPA)]);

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
        // (`hook_remove` / `virtual_free`).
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
        assert_eq!(
            *events.borrow(),
            vec![("hook_add", PAD_GPA)],
            "re-init must not trigger duplicate hook_add, hook_remove, or virtual_free"
        );

        // After an explicit `reset()`, tearing down cleanly removes the hook before freeing,
        // and a subsequent `init_with` is permitted again.
        arena.reset();
        assert!(!arena.is_initialized());
        assert_eq!(
            *events.borrow(),
            vec![
                ("hook_add", PAD_GPA),
                ("hook_remove", PAD_GPA),
                ("virtual_free", orig_ptr as u64),
            ]
        );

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
        assert_eq!(events.borrow().len(), 4);
    }
}
