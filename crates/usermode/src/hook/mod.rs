//! Kernel hook encoding, relocation, shadow pages, stub arena, and owned hook manager.
//!
//! Reference source: `reference-hyper-reV/usermode/src/hook/`.
//!
//! Enforces `docs/PORTING.md` §5 #2, #16, and #67:
//! - Zero global `static` owners with `Drop`; [`HookManager`] and [`HookArena`] are owned
//!   by `AppState` with `hooks` declared before `arena`.
//! - Stub layout matches `hook.cpp:31-55`: `pre` -> optional `monitor` -> relocated
//!   `orig_bytes` -> `post` -> absolute jump back to `target_va + consumed`.
//! - [`HookManager::remove`] drops the [`HookRecord`] (removing target and optional overflow
//!   [`Shadow`] hooks before freeing their pages) strictly BEFORE returning the stub slot to
//!   [`HookArena`].

pub mod arena;
pub mod encode;
pub mod orig_bytes;
pub mod shadow;

pub use arena::{HookArena, Slot};
pub use shadow::Shadow;

use std::collections::HashMap;

use crate::arch;
use crate::sys::kernel::KernelState;

const PAGE_SIZE_USIZE: usize = arch::PAGE_SIZE as usize;

const _: () = {
    assert!(core::mem::size_of::<usize>() == 8);
    assert!(PAGE_SIZE_USIZE == 4096);
};

/// Active inline hook record owning its primary target shadow page, optional cross-page
/// overflow shadow page, and stub allocation metadata inside [`HookArena`].
///
/// Fields drop top-to-bottom: `target` unhooks and frees first, then `overflow` (if present).
#[derive(Debug)]
pub struct HookRecord {
    pub target: Shadow,
    pub overflow: Option<Shadow>,
    pub stub_va: usize,
    pub stub_size: usize,
}

/// Assembles the trampoline stub bytes matching `hook.cpp:31-55`:
/// `pre` + optional `monitor` + relocated `orig_bytes` + `post` + `abs_jmp(return_va)`.
fn collect_stub_bytes(
    pre: &[u8],
    orig_bytes: &[u8],
    post: &[u8],
    return_va: usize,
    monitor: bool,
) -> Option<Vec<u8>> {
    let monitor_len = if monitor {
        encode::MONITOR_STUB_SIZE
    } else {
        0
    };
    let total = pre
        .len()
        .checked_add(monitor_len)?
        .checked_add(orig_bytes.len())?
        .checked_add(post.len())?
        .checked_add(encode::ABS_JMP_SIZE)?;

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(pre);
    if monitor {
        out.extend_from_slice(&encode::encode_monitor_stub());
    }
    out.extend_from_slice(orig_bytes);
    out.extend_from_slice(post);
    out.extend_from_slice(&encode::encode_abs_jmp(return_va));
    Some(out)
}

/// Installs the 14-byte entry jump on `target_va`, splitting across two shadow pages when
/// `target_va & 0xFFF > PAGE_SIZE - ABS_JMP_SIZE`.
///
/// If creating the overflow shadow page fails, `target` drops automatically on `None` return,
/// removing the page-0 SLAT hook before freeing its backing page.
fn redirect_entry<CreateShadow>(
    target_va: usize,
    stub_va: usize,
    create_shadow: &mut CreateShadow,
) -> Option<HookRecord>
where
    CreateShadow: FnMut(u64, usize, &[u8]) -> Option<Shadow>,
{
    let entry = encode::encode_abs_jmp(stub_va);
    let page = arch::page_base(target_va);
    let off = target_va & (PAGE_SIZE_USIZE - 1);
    let first = entry.len().min(PAGE_SIZE_USIZE - off);

    let target = create_shadow(page as u64, off, &entry[..first])?;

    let overflow = if first < entry.len() {
        let next_page = page.checked_add(PAGE_SIZE_USIZE)?;
        Some(create_shadow(next_page as u64, 0, &entry[first..])?)
    } else {
        None
    };

    Some(HookRecord {
        target,
        overflow,
        stub_va: 0,
        stub_size: 0,
    })
}

/// Owned manager of all installed inline kernel SLAT hooks.
///
/// Replaces the reference file-static `hook::list` so deterministic `Drop` runs before
/// [`HookArena`] teardown (`PORTING.md` §5 #2 & #16).
#[derive(Debug, Default)]
pub struct HookManager {
    records: HashMap<usize, HookRecord>,
}

impl HookManager {
    /// Creates an empty [`HookManager`].
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `target_va` currently has an installed hook.
    #[inline]
    pub fn is_hooked(&self, target_va: usize) -> bool {
        self.records.contains_key(&target_va)
    }

    /// Returns the number of currently active hooks.
    #[inline]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` when no hooks are installed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Returns a read-only reference to the [`HookRecord`] installed at `target_va`, if any.
    #[inline]
    pub fn get(&self, target_va: usize) -> Option<&HookRecord> {
        self.records.get(&target_va)
    }

    /// Installs an inline SLAT shadow hook at `target_va`, placing the trampoline stub into
    /// `arena` and patching the target entry page(s) under `kernel.curr_cr3`.
    ///
    /// # Safety
    /// - Compatible `hyperv-attachment` must be active in Ring -1.
    /// - `kernel.curr_cr3` must reflect valid, live guest kernel mappings for `target_va`.
    /// - `pre` and `post` must contain valid x86-64 machine code safe to execute in kernel
    ///   context at `target_va`.
    pub unsafe fn install(
        &mut self,
        arena: &mut HookArena,
        kernel: &KernelState,
        target_va: usize,
        pre: &[u8],
        post: &[u8],
        monitor: bool,
    ) -> bool {
        let curr_cr3 = kernel.curr_cr3;
        self.install_with(
            arena,
            target_va,
            pre,
            post,
            monitor,
            |va, out| {
                // SAFETY: Forwarded to `HookManager::install` caller contract.
                unsafe { kernel.read_bytes_curr(va, out) }
            },
            |page_va, off, patch| {
                // SAFETY: Forwarded to `HookManager::install` caller contract.
                unsafe { Shadow::create(curr_cr3, page_va, off, patch) }
            },
        )
    }

    /// Injectable hook-installation core shared by [`HookManager::install`] and host/Miri tests.
    ///
    /// Rolls back cleanly on every failure path: frees any allocated `arena` slot and drops
    /// any partially created page-0 [`Shadow`] before returning `false`.
    pub fn install_with<ReadMem, CreateShadow>(
        &mut self,
        arena: &mut HookArena,
        target_va: usize,
        pre: &[u8],
        post: &[u8],
        monitor: bool,
        read_mem: ReadMem,
        mut create_shadow: CreateShadow,
    ) -> bool
    where
        ReadMem: FnMut(u64, &mut [u8]) -> bool,
        CreateShadow: FnMut(u64, usize, &[u8]) -> Option<Shadow>,
    {
        if self.records.contains_key(&target_va) {
            crate::log_err!("hook::install: already hooked");
            return false;
        }

        let Some(orig) = orig_bytes::collect_orig_bytes(target_va, encode::ABS_JMP_SIZE, read_mem)
        else {
            return false;
        };

        let Some(return_va) = target_va.checked_add(orig.consumed) else {
            crate::log_err!("hook::install: return VA overflow");
            return false;
        };

        let Some(stub) = collect_stub_bytes(pre, &orig.bytes, post, return_va, monitor) else {
            crate::log_err!("hook::install: stub size overflow");
            return false;
        };
        let stub_size = stub.len();

        let Some(slot) = arena.alloc(stub_size) else {
            return false;
        };
        let stub_va = slot.va;
        slot.bytes.copy_from_slice(&stub);

        // Relocated original bytes sit immediately after `pre` and the optional monitor stub
        // (`hook.cpp:122-123`).
        let orig_off = pre.len() + if monitor { encode::MONITOR_STUB_SIZE } else { 0 };

        if !orig_bytes::resolve_fixups(slot.bytes, orig_off, &orig.fixups, stub_va) {
            arena.free(stub_va, stub_size);
            return false;
        }

        let Some(mut rec) = redirect_entry(target_va, stub_va, &mut create_shadow) else {
            arena.free(stub_va, stub_size);
            return false;
        };

        rec.stub_va = stub_va;
        rec.stub_size = stub_size;
        self.records.insert(target_va, rec);
        true
    }

    /// Removes the hook installed at `target_va`, dropping its [`HookRecord`] (and removing
    /// its target + optional overflow SLAT shadows) strictly BEFORE freeing its stub slot in
    /// `arena` (`PORTING.md` §5 #2, #16, and #67).
    pub fn remove(&mut self, arena: &mut HookArena, target_va: usize) -> bool {
        self.remove_with(arena, target_va, |arena, stub_va, stub_size| {
            arena.free(stub_va, stub_size);
        })
    }

    /// Injectable hook-removal core verifying that [`HookRecord`] drops strictly BEFORE
    /// `free_slot` returns the trampoline slot to `arena`.
    pub fn remove_with<F>(
        &mut self,
        arena: &mut HookArena,
        target_va: usize,
        free_slot: F,
    ) -> bool
    where
        F: FnOnce(&mut HookArena, usize, usize),
    {
        let Some(rec) = self.records.remove(&target_va) else {
            crate::log_err!("hook::remove: not hooked");
            return false;
        };

        let stub_va = rec.stub_va;
        let stub_size = rec.stub_size;
        drop(rec);
        free_slot(arena, stub_va, stub_size);
        true
    }
}

#[cfg(test)]
mod tests {
    use core::cell::{Cell, RefCell};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;

    use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic, Register};

    use super::{HookArena, HookManager, PAGE_SIZE_USIZE, Shadow, encode};
    use crate::hook::shadow::TestShadowPage;

    const TEST_CR3: u64 = 0x0000_0001_5555_0000;
    const PAD_BASE: usize = 0xFFFF_F801_2010_0000;
    const PAD_GPA: u64 = 0x0000_0000_1111_0000;
    const SHADOW_GPA_BASE: u64 = 0x0000_0000_2222_0000;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum HookEvent {
        ShadowCreate {
            page_va: u64,
            off: usize,
            patch_len: usize,
            gpa: u64,
        },
        HookRemove(u64),
        VirtualFree(usize),
        ArenaFree {
            stub_va: usize,
            stub_size: usize,
        },
    }

    fn make_recorded_shadow(
        events: &Rc<RefCell<Vec<HookEvent>>>,
        page_va: u64,
        off: usize,
        patch: &[u8],
        gpa: u64,
        fill_byte: u8,
    ) -> Shadow {
        events.borrow_mut().push(HookEvent::ShadowCreate {
            page_va,
            off,
            patch_len: patch.len(),
            gpa,
        });
        let ev_free = Rc::clone(events);
        let ev_rem = Rc::clone(events);
        Shadow::create_with(
            TEST_CR3,
            page_va,
            off,
            patch,
            move |size| {
                let fl = Rc::clone(&ev_free);
                TestShadowPage::new(
                    size,
                    None,
                    Some(Box::new(move |ptr| {
                        fl.borrow_mut().push(HookEvent::VirtualFree(ptr.addr()));
                    })),
                )
            },
            move |_cr3, _va, dst| {
                dst.fill(fill_byte);
                true
            },
            move |_cr3, va| {
                if va == page_va {
                    gpa
                } else {
                    SHADOW_GPA_BASE + (gpa & 0xFFFF)
                }
            },
            |_t, _s| true,
            Some(Box::new(move |removed_gpa| {
                ev_rem.borrow_mut().push(HookEvent::HookRemove(removed_gpa));
                true
            })),
        )
        .expect("recorded test shadow must succeed")
    }

    fn make_test_arena(events: &Rc<RefCell<Vec<HookEvent>>>, capacity: usize) -> HookArena {
        let pad = make_recorded_shadow(events, PAD_BASE as u64, 0, &[], PAD_GPA, 0xCC);
        HookArena::from_test_shadow(pad, PAD_BASE, capacity)
    }

    fn decode_all(bytes: &[u8], ip: usize) -> Vec<iced_x86::Instruction> {
        let mut decoder = Decoder::with_ip(64, bytes, ip as u64, DecoderOptions::NONE);
        let mut out = Vec::new();
        while decoder.can_decode() {
            let insn = decoder.decode();
            assert!(!insn.is_invalid(), "decoded invalid instruction at {ip:#x}");
            out.push(insn);
        }
        assert_eq!(decoder.position(), bytes.len());
        out
    }

    #[test]
    fn install_with_single_page_builds_exact_stub_relocates_fixups_and_patches_target() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut arena = make_test_arena(&events, 512);
        let mut hooks = HookManager::new();
        assert!(hooks.is_empty());
        assert_eq!(hooks.len(), 0);

        // Mixed 14-byte kernel prologue:
        //   0..5:   mov [rsp+8], rbx          (5B verbatim)
        //   5..12:  mov rax, [rip + 0x1000]   (7B RIP-relative load)
        //   12..14: je short +0x10            (2B short branch widened to 6B rel32)
        // Consumed = 14B, relocated = 18B.
        let prologue: [u8; 14] = [
            0x48, 0x89, 0x5C, 0x24, 0x08, // mov [rsp+8], rbx
            0x48, 0x8B, 0x05, 0x00, 0x10, 0x00, 0x00, // mov rax, [rip + 0x1000]
            0x74, 0x10, // je short +0x10
        ];

        let target_va: usize = 0xFFFF_F801_2000_1200;
        let target_gpa: u64 = 0x0000_0000_3333_1000;
        let pre: [u8; 2] = [0x90, 0x50];
        let post: [u8; 3] = [0x58, 0x90, 0x90];

        let ok = hooks.install_with(
            &mut arena,
            target_va,
            &pre,
            &post,
            true,
            |va, out| {
                assert_eq!(va, target_va as u64);
                out.fill(0x90);
                out[..prologue.len()].copy_from_slice(&prologue);
                true
            },
            |page_va, off, patch| {
                assert_eq!(page_va, 0xFFFF_F801_2000_1000);
                assert_eq!(off, 0x200);
                assert_eq!(patch.len(), encode::ABS_JMP_SIZE);
                Some(make_recorded_shadow(
                    &events, page_va, off, patch, target_gpa, 0xA5,
                ))
            },
        );
        assert!(ok);
        assert!(hooks.is_hooked(target_va));
        assert_eq!(hooks.len(), 1);
        assert!(!hooks.is_empty());

        let rec = hooks.get(target_va).expect("installed HookRecord");
        assert!(rec.target.is_active());
        assert_eq!(rec.target.gpa(), target_gpa);
        assert!(rec.overflow.is_none());
        assert_eq!(rec.stub_va, PAD_BASE);
        // 2 (pre) + 14 (monitor) + 18 (reloc orig) + 3 (post) + 14 (abs jmp) = 51 bytes.
        assert_eq!(rec.stub_size, 51);

        // Verify target shadow page received exact 14-byte jump to `stub_va` at offset 0x200.
        let expected_entry_jmp = encode::encode_abs_jmp(PAD_BASE);
        let target_page = rec.target.as_slice().expect("target shadow slice");
        assert!(target_page[..0x200].iter().all(|&b| b == 0xA5));
        assert_eq!(&target_page[0x200..0x20E], &expected_entry_jmp);
        assert!(target_page[0x20E..].iter().all(|&b| b == 0xA5));

        // Verify exact byte-for-byte stub layout matching `hook.cpp:31-55`:
        // pre -> monitor -> relocated orig_bytes -> post -> abs_jmp(target_va + 14).
        let stub = &arena.shadow_bytes().expect("arena shadow")[..51];
        let mut expected_stub = Vec::new();
        expected_stub.extend_from_slice(&pre);
        expected_stub.extend_from_slice(&encode::encode_monitor_stub());
        expected_stub.extend_from_slice(&[0x48, 0x89, 0x5C, 0x24, 0x08]);
        // `mov rax, [rip + disp1]`: target = target_va + 12 + 0x1000, end = PAD_BASE + 16 + 12.
        let disp1: i32 = -0x000F_DE10;
        expected_stub.extend_from_slice(&[0x48, 0x8B, 0x05]);
        expected_stub.extend_from_slice(&disp1.to_le_bytes());
        // `je rel32`: target = target_va + 14 + 0x10, end = PAD_BASE + 16 + 18.
        let disp2: i32 = -0x000F_EE04;
        expected_stub.extend_from_slice(&[0x0F, 0x84]);
        expected_stub.extend_from_slice(&disp2.to_le_bytes());
        expected_stub.extend_from_slice(&post);
        expected_stub.extend_from_slice(&encode::encode_abs_jmp(target_va + 14));
        assert_eq!(stub, expected_stub.as_slice());

        // Independently decode relocated original bytes at `stub_va + 16` via iced-x86.
        let decoded = decode_all(&stub[16..34], PAD_BASE + 16);
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded[0].mnemonic(), Mnemonic::Mov);
        assert_eq!(decoded[1].mnemonic(), Mnemonic::Mov);
        assert_eq!(decoded[1].memory_base(), Register::RIP);
        assert_eq!(
            decoded[1].ip_rel_memory_address(),
            (target_va + 12 + 0x1000) as u64
        );
        assert_eq!(decoded[2].code(), Code::Je_rel32_64);
        assert_eq!(decoded[2].near_branch_target(), (target_va + 14 + 0x10) as u64);

        // Second hook with `monitor = false`: omits 14-byte monitor stub and resolves fixups at `orig_off = pre.len()`.
        let target_va_2: usize = 0xFFFF_F801_2000_1300;
        let target_gpa_2: u64 = 0x0000_0000_3333_2000;
        let pre_2: [u8; 1] = [0x90];
        let ok2 = hooks.install_with(
            &mut arena,
            target_va_2,
            &pre_2,
            &[],
            false,
            |_va, out| {
                out.fill(0x90);
                out[..prologue.len()].copy_from_slice(&prologue);
                true
            },
            |page_va, off, patch| {
                Some(make_recorded_shadow(
                    &events,
                    page_va,
                    off,
                    patch,
                    target_gpa_2,
                    0xB4,
                ))
            },
        );
        assert!(ok2);
        assert_eq!(hooks.len(), 2);

        let rec2 = hooks.get(target_va_2).expect("second HookRecord");
        assert_eq!(rec2.stub_va, PAD_BASE + 51);
        assert_eq!(rec2.stub_size, 33); // 1 (pre) + 18 (reloc orig) + 14 (abs jmp)
        let stub2 = &arena.shadow_bytes().expect("arena shadow")[51..84];
        let mut expected_stub2 = Vec::new();
        expected_stub2.extend_from_slice(&pre_2);
        expected_stub2.extend_from_slice(&[0x48, 0x89, 0x5C, 0x24, 0x08]);
        let disp1_2: i32 = -0x000F_DD34;
        expected_stub2.extend_from_slice(&[0x48, 0x8B, 0x05]);
        expected_stub2.extend_from_slice(&disp1_2.to_le_bytes());
        let disp2_2: i32 = -0x000F_ED28;
        expected_stub2.extend_from_slice(&[0x0F, 0x84]);
        expected_stub2.extend_from_slice(&disp2_2.to_le_bytes());
        expected_stub2.extend_from_slice(&encode::encode_abs_jmp(target_va_2 + 14));
        assert_eq!(stub2, expected_stub2.as_slice());

        // Non-invoked native codegen retention for production `HookManager::install`.
        #[cfg(not(miri))]
        {
            let install_fn: unsafe fn(
                &mut HookManager,
                &mut HookArena,
                &super::KernelState,
                usize,
                &[u8],
                &[u8],
                bool,
            ) -> bool = HookManager::install;
            let _ = core::hint::black_box(install_fn as *const ());
        }
    }

    #[test]
    fn install_with_cross_page_splits_14_byte_jump_across_two_shadows() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut arena = make_test_arena(&events, 512);
        let mut hooks = HookManager::new();

        // 16 plain `nop` bytes (consumed = 14).
        let read_nops = |_va: u64, out: &mut [u8]| {
            out.fill(0x90);
            true
        };

        // Case 1: `off = 0xFF8` -> 8 bytes on page 0 (`0xFF8..0x1000`) + 6 bytes on page 1 (`0x000..0x006`).
        let cross_va: usize = 0xFFFF_F801_2000_1FF8;
        let page0_va: u64 = 0xFFFF_F801_2000_1000;
        let page1_va: u64 = 0xFFFF_F801_2000_2000;
        let page0_gpa: u64 = 0x0000_0000_4444_1000;
        let page1_gpa: u64 = 0x0000_0000_4444_2000;

        let ok = hooks.install_with(
            &mut arena,
            cross_va,
            &[],
            &[],
            false,
            read_nops,
            |page_va, off, patch| {
                let (gpa, fill) = if page_va == page0_va {
                    assert_eq!(off, 0xFF8);
                    assert_eq!(patch.len(), 8);
                    (page0_gpa, 0x11)
                } else {
                    assert_eq!(page_va, page1_va);
                    assert_eq!(off, 0);
                    assert_eq!(patch.len(), 6);
                    (page1_gpa, 0x22)
                };
                Some(make_recorded_shadow(&events, page_va, off, patch, gpa, fill))
            },
        );
        assert!(ok);

        let rec = hooks.get(cross_va).expect("cross-page HookRecord");
        assert!(rec.target.is_active());
        let overflow = rec.overflow.as_ref().expect("overflow shadow must exist");
        assert!(overflow.is_active());
        assert_eq!(rec.target.gpa(), page0_gpa);
        assert_eq!(overflow.gpa(), page1_gpa);

        let expected_jmp = encode::encode_abs_jmp(rec.stub_va);
        let p0 = rec.target.as_slice().expect("page 0 slice");
        let p1 = overflow.as_slice().expect("page 1 slice");
        assert!(p0[..0xFF8].iter().all(|&b| b == 0x11));
        assert_eq!(&p0[0xFF8..PAGE_SIZE_USIZE], &expected_jmp[..8]);
        assert_eq!(&p1[..6], &expected_jmp[8..14]);
        assert!(p1[6..].iter().all(|&b| b == 0x22));

        // Case 2: Exact boundary `off = 4096 - 14 = 0xFF2` fits in single shadow (NO overflow).
        let exact_fit_va: usize = 0xFFFF_F801_2000_3FF2;
        assert!(hooks.install_with(
            &mut arena,
            exact_fit_va,
            &[],
            &[],
            false,
            read_nops,
            |page_va, off, patch| {
                assert_eq!(page_va, 0xFFFF_F801_2000_3000);
                assert_eq!(off, 0xFF2);
                assert_eq!(patch.len(), 14);
                Some(make_recorded_shadow(
                    &events,
                    page_va,
                    off,
                    patch,
                    0x0000_0000_4444_3000,
                    0x33,
                ))
            },
        ));
        assert!(
            hooks
                .get(exact_fit_va)
                .expect("exact-fit record")
                .overflow
                .is_none()
        );

        // Case 3: One byte over (`off = 0xFF3`) splits 13 bytes + 1 byte across two shadows.
        let one_over_va: usize = 0xFFFF_F801_2000_4FF3;
        assert!(hooks.install_with(
            &mut arena,
            one_over_va,
            &[],
            &[],
            false,
            read_nops,
            |page_va, off, patch| {
                let gpa = if page_va == 0xFFFF_F801_2000_4000 {
                    assert_eq!(off, 0xFF3);
                    assert_eq!(patch.len(), 13);
                    0x0000_0000_4444_4000
                } else {
                    assert_eq!(page_va, 0xFFFF_F801_2000_5000);
                    assert_eq!(off, 0);
                    assert_eq!(patch.len(), 1);
                    0x0000_0000_4444_5000
                };
                Some(make_recorded_shadow(&events, page_va, off, patch, gpa, 0x44))
            },
        ));
        let rec3 = hooks.get(one_over_va).expect("13+1 record");
        let ov3 = rec3.overflow.as_ref().expect("1-byte overflow shadow");
        let jmp3 = encode::encode_abs_jmp(rec3.stub_va);
        assert_eq!(&rec3.target.as_slice().unwrap()[0xFF3..], &jmp3[..13]);
        assert_eq!(ov3.as_slice().unwrap()[0], jmp3[13]);
    }

    #[test]
    fn install_with_rejects_duplicate_target_without_mutating_state_or_arena() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut arena = make_test_arena(&events, 256);
        let mut hooks = HookManager::new();
        let target_va: usize = 0xFFFF_F801_2000_6000;

        assert!(hooks.install_with(
            &mut arena,
            target_va,
            &[0x90],
            &[],
            false,
            |_va, out| {
                out.fill(0x90);
                true
            },
            |page_va, off, patch| {
                Some(make_recorded_shadow(
                    &events,
                    page_va,
                    off,
                    patch,
                    0x0000_0000_6666_0000,
                    0x90,
                ))
            },
        ));

        let holes_before = arena.hole_pairs();
        let read_called = Cell::new(false);
        let shadow_called = Cell::new(false);

        let dup = hooks.install_with(
            &mut arena,
            target_va,
            &[0xCC],
            &[],
            true,
            |_va, _out| {
                read_called.set(true);
                true
            },
            |_page_va, _off, _patch| {
                shadow_called.set(true);
                None
            },
        );
        assert!(!dup);
        assert!(!read_called.get());
        assert!(!shadow_called.get());
        assert_eq!(hooks.len(), 1);
        assert_eq!(arena.hole_pairs(), holes_before);
    }

    #[test]
    fn install_with_rolls_back_arena_and_page0_shadow_on_overflow_or_fixup_failure() {
        // Subcase A: Cross-page page-1 shadow creation failure rolls back BOTH page-0 shadow
        // (hook_remove BEFORE VirtualFree) AND the allocated arena slot.
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut arena = make_test_arena(&events, 256);
        events.borrow_mut().clear();

        let mut hooks = HookManager::new();
        let cross_va: usize = 0xFFFF_F801_2000_1FF9;
        let page0_va: u64 = 0xFFFF_F801_2000_1000;
        let page0_gpa: u64 = 0x0000_0000_7777_1000;
        let page0_ptr = Cell::new(0usize);

        let ok = hooks.install_with(
            &mut arena,
            cross_va,
            &[0x90, 0x90],
            &[0x90],
            true,
            |_va, out| {
                out.fill(0x90);
                true
            },
            |page_va, off, patch| {
                if page_va == page0_va {
                    let s = make_recorded_shadow(&events, page_va, off, patch, page0_gpa, 0xEE);
                    page0_ptr.set(s.as_ptr().addr());
                    Some(s)
                } else {
                    None
                }
            },
        );
        assert!(!ok);
        assert!(!hooks.is_hooked(cross_va));
        assert!(hooks.is_empty());
        assert_eq!(arena.hole_pairs(), vec![(0, 256)]);

        let captured = events.borrow();
        assert_eq!(captured.len(), 3);
        assert_eq!(
            captured[0],
            HookEvent::ShadowCreate {
                page_va: page0_va,
                off: 0xFF9,
                patch_len: 7,
                gpa: page0_gpa,
            }
        );
        assert_eq!(captured[1], HookEvent::HookRemove(page0_gpa));
        assert_eq!(captured[2], HookEvent::VirtualFree(page0_ptr.get()));
        drop(captured);

        // Subcase B: Page-0 shadow failure frees the allocated arena slot cleanly.
        let ok_p0 = hooks.install_with(
            &mut arena,
            0xFFFF_F801_2000_8000,
            &[],
            &[],
            false,
            |_va, out| {
                out.fill(0x90);
                true
            },
            |_page_va, _off, _patch| None,
        );
        assert!(!ok_p0);
        assert!(hooks.is_empty());
        assert_eq!(arena.hole_pairs(), vec![(0, 256)]);

        // Subcase C: Out-of-range RIP-relative fixup (> 2 GiB from stub VA) rejects before
        // creating any shadow and returns the arena slot.
        let far_target: usize = PAD_BASE.wrapping_add(0x1_0000_0000); // +4 GiB > i32::MAX
        let rip_prologue: [u8; 14] = [
            0x48, 0x8B, 0x05, 0x00, 0x10, 0x00, 0x00, // mov rax, [rip + 0x1000] (7B)
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 7x nop
        ];
        let shadow_invoked = Cell::new(false);
        let ok_far = hooks.install_with(
            &mut arena,
            far_target,
            &[],
            &[],
            false,
            |_va, out| {
                out.fill(0x90);
                out[..rip_prologue.len()].copy_from_slice(&rip_prologue);
                true
            },
            |_page_va, _off, _patch| {
                shadow_invoked.set(true);
                None
            },
        );
        assert!(!ok_far);
        assert!(!shadow_invoked.get());
        assert!(hooks.is_empty());
        assert_eq!(arena.hole_pairs(), vec![(0, 256)]);

        // Subcase D: `return_va = target_va + consumed` overflow rejects cleanly before arena alloc.
        let ok_wrap = hooks.install_with(
            &mut arena,
            usize::MAX - 5,
            &[],
            &[],
            false,
            |_va, out| {
                out.fill(0x90);
                true
            },
            |_page_va, _off, _patch| panic!("shadow must not run on return VA overflow"),
        );
        assert!(!ok_wrap);
        assert!(hooks.is_empty());
        assert_eq!(arena.hole_pairs(), vec![(0, 256)]);
    }

    #[test]
    fn remove_drops_hook_record_shadows_strictly_before_arena_free() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut arena = make_test_arena(&events, 256);
        let mut hooks = HookManager::new();

        // Install a cross-page hook owning BOTH `target` and `overflow` shadows.
        let cross_va: usize = 0xFFFF_F801_2000_9FFA;
        let page0_va: u64 = 0xFFFF_F801_2000_9000;
        let page1_va: u64 = 0xFFFF_F801_2000_A000;
        let page0_gpa: u64 = 0x0000_0000_8888_1000;
        let page1_gpa: u64 = 0x0000_0000_8888_2000;

        assert!(hooks.install_with(
            &mut arena,
            cross_va,
            &[0x90],
            &[0x90],
            true,
            |_va, out| {
                out.fill(0x90);
                true
            },
            |page_va, off, patch| {
                let gpa = if page_va == page0_va {
                    page0_gpa
                } else {
                    assert_eq!(page_va, page1_va);
                    page1_gpa
                };
                Some(make_recorded_shadow(&events, page_va, off, patch, gpa, 0xCC))
            },
        ));

        let (target_ptr, overflow_ptr, stub_va, stub_size) = {
            let rec = hooks.get(cross_va).expect("cross-page record");
            (
                rec.target.as_ptr().addr(),
                rec.overflow.as_ref().expect("overflow").as_ptr().addr(),
                rec.stub_va,
                rec.stub_size,
            )
        };
        events.borrow_mut().clear();

        let ev_free_slot = Rc::clone(&events);
        assert!(hooks.remove_with(&mut arena, cross_va, move |arena, va, size| {
            ev_free_slot.borrow_mut().push(HookEvent::ArenaFree {
                stub_va: va,
                stub_size: size,
            });
            arena.free(va, size);
        }));

        assert!(!hooks.is_hooked(cross_va));
        assert!(hooks.is_empty());
        assert_eq!(arena.hole_pairs(), vec![(0, 256)]);

        // Exact drop-before-arena-free witness:
        // target unhook -> target free -> overflow unhook -> overflow free -> arena.free!
        assert_eq!(
            *events.borrow(),
            vec![
                HookEvent::HookRemove(page0_gpa),
                HookEvent::VirtualFree(target_ptr),
                HookEvent::HookRemove(page1_gpa),
                HookEvent::VirtualFree(overflow_ptr),
                HookEvent::ArenaFree { stub_va, stub_size },
            ]
        );

        // Removing a non-existent or already-removed hook returns false without mutating state.
        assert!(!hooks.remove(&mut arena, cross_va));
        assert!(!hooks.remove(&mut arena, 0xFFFF_F801_DEAD_BEEF));
    }

    #[test]
    fn app_state_drop_order_unhooks_all_hooks_before_pad_arena_teardown() {
        /// Models `AppState` field order mandated by `PORTING.md` §5 #2 & #16:
        /// `hooks` declared BEFORE `arena` so every SLAT hook unhooks before Pad teardown.
        struct TestAppState {
            hooks: HookManager,
            arena: HookArena,
        }

        for unwind_via_panic in [false, true] {
            let events = Rc::new(RefCell::new(Vec::new()));
            let pad = make_recorded_shadow(&events, PAD_BASE as u64, 0, &[], PAD_GPA, 0xCC);
            let pad_ptr = pad.as_ptr().addr();
            let mut state = TestAppState {
                hooks: HookManager::new(),
                arena: HookArena::from_test_shadow(pad, PAD_BASE, 512),
            };

            let single_va: usize = 0xFFFF_F801_2000_B100;
            let single_gpa: u64 = 0x0000_0000_9999_1000;
            assert!(state.hooks.install_with(
                &mut state.arena,
                single_va,
                &[],
                &[],
                false,
                |_va, out| {
                    out.fill(0x90);
                    true
                },
                |page_va, off, patch| {
                    Some(make_recorded_shadow(
                        &events, page_va, off, patch, single_gpa, 0xAA,
                    ))
                },
            ));

            let cross_va: usize = 0xFFFF_F801_2000_CFF8;
            let cross0_gpa: u64 = 0x0000_0000_9999_2000;
            let cross1_gpa: u64 = 0x0000_0000_9999_3000;
            assert!(state.hooks.install_with(
                &mut state.arena,
                cross_va,
                &[],
                &[],
                false,
                |_va, out| {
                    out.fill(0x90);
                    true
                },
                |page_va, off, patch| {
                    let gpa = if page_va == 0xFFFF_F801_2000_C000 {
                        cross0_gpa
                    } else {
                        cross1_gpa
                    };
                    Some(make_recorded_shadow(&events, page_va, off, patch, gpa, 0xBB))
                },
            ));

            let single_ptr = state
                .hooks
                .get(single_va)
                .expect("single hook")
                .target
                .as_ptr()
                .addr();
            let cross0_ptr = state
                .hooks
                .get(cross_va)
                .expect("cross hook")
                .target
                .as_ptr()
                .addr();
            let cross1_ptr = state
                .hooks
                .get(cross_va)
                .expect("cross hook")
                .overflow
                .as_ref()
                .expect("cross overflow")
                .as_ptr()
                .addr();

            events.borrow_mut().clear();

            if unwind_via_panic {
                let res = catch_unwind(AssertUnwindSafe(move || {
                    let _owned = state;
                    panic!("simulated panic unwind");
                }));
                assert!(res.is_err());
            } else {
                drop(state);
            }

            let log = events.borrow();
            assert_eq!(log.len(), 8);

            let pos = |ev: HookEvent| {
                log.iter()
                    .position(|x| *x == ev)
                    .unwrap_or_else(|| panic!("missing event {ev:?} in {log:?}"))
            };

            // Every shadow removes its hook strictly before freeing its own backing page.
            let p_single_rem = pos(HookEvent::HookRemove(single_gpa));
            let p_single_free = pos(HookEvent::VirtualFree(single_ptr));
            assert!(p_single_rem < p_single_free);

            let p_cross0_rem = pos(HookEvent::HookRemove(cross0_gpa));
            let p_cross0_free = pos(HookEvent::VirtualFree(cross0_ptr));
            let p_cross1_rem = pos(HookEvent::HookRemove(cross1_gpa));
            let p_cross1_free = pos(HookEvent::VirtualFree(cross1_ptr));
            assert!(p_cross0_rem < p_cross0_free);
            assert!(p_cross1_rem < p_cross1_free);
            assert!(p_cross0_free < p_cross1_rem);

            // Pad arena shadow teardown MUST be strictly last (indices 6 and 7).
            let p_pad_rem = pos(HookEvent::HookRemove(PAD_GPA));
            let p_pad_free = pos(HookEvent::VirtualFree(pad_ptr));
            assert_eq!(p_pad_rem, 6);
            assert_eq!(p_pad_free, 7);
        }
    }
}
