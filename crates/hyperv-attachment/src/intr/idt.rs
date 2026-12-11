//! Host IDT NMI (vector 2) gate patching and original handler publication.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/intr/idt.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/intr/idt.cpp`
//!
//! # Hardware & Memory-Ordering Contract
//!
//! - All reads from IDT\[2\] use raw field-level volatile loads (`addr_of!` + `read_volatile`),
//!   never forming Rust `&` or `&mut` references to hardware-walked IDT memory.
//! - Publishing an IDT\[2\] descriptor (`write_gate_volatile`) uses a single atomic 16-byte
//!   commit (`LOCK CMPXCHG16B` on native `x86_64`, or a single 16-byte `u128` volatile store
//!   fallback under `#[cfg(miri)]`) on an explicitly verified 16-byte-aligned `&IDT[2]`
//!   (`GATE_ATOMIC_ALIGN == 16`), resolving `docs/PORTING.md` §5 #34 so an update to an
//!   already-present live Hyper-V NMI gate never exposes an intermediate torn 64-bit handler
//!   address to concurrent NMI fetches.
//! - If `gates` / `&IDT[2]` is null or not 16-byte aligned, [`hook_nmi_in_table`],
//!   [`hook_nmi_at_idtr`], and `hook_nmi_gate_with` fail closed without reading/writing IDT
//!   memory or modifying `ORIGINAL_NMI_HANDLER`; `write_gate_volatile` additionally asserts
//!   16-byte alignment fail-closed so `LOCK CMPXCHG16B` can never `#GP(0)` on a misaligned gate.
//! - When an existing present NMI gate is hooked (the live Intel VMX root Hyper-V NMI gate
//!   reached via `vmexit::first::handle` -> `intr::nmi::init` -> `intr::idt::hook_nmi`), its
//!   original 64-bit handler address is stored into the internal `ORIGINAL_NMI_HANDLER` slot
//!   with `Ordering::Release` followed by `fence(Ordering::SeqCst)` strictly **before** the
//!   single atomic 16-byte publish updates IDT\[2\], guaranteeing that an NMI entering
//!   [`super::nmi_entry::nmi_entry`] observes the published handler address before executing
//!   `jmp qword ptr [rip + {orig}]`.
//! - `ORIGINAL_NMI_HANDLER` is intentionally non-public (module-private inner `AtomicU64` exposed
//!   only as an opaque `pub(super)` symbol for `nmi_entry`'s `global_asm!` `sym` operand); public
//!   callers have read-only inspection via [`original_nmi_handler`].
//! - When IDT\[2\] is not present (`present == 0`), the gate is initialized as a 64-bit interrupt
//!   gate (`type = 0x0E`, `segment_selector = SegmentSelector::from_index(1)` = `0x0008`,
//!   `present = 1`) targeting [`super::nmi_entry::nmi_standalone_entry`], committed atomically
//!   in a single 16-byte publish, and `ORIGINAL_NMI_HANDLER` is left unmodified.

use super::nmi_entry::{nmi_entry_addr, nmi_standalone_entry_addr};
use core::mem::{align_of, offset_of, size_of};
use core::ptr::addr_of;
use core::sync::atomic::{AtomicU64, Ordering, fence};
use ia32::idt::{
    SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE, SegmentDescriptorInterruptGate64,
    SegmentDescriptorRegister64, SegmentSelector,
};

/// Architectural x86-64 Non-Maskable Interrupt vector index (`IDT[2]`).
pub const NMI_VECTOR: usize = 2;

/// GDT code-segment index used when synthesizing a standalone NMI interrupt gate (`0x0008`).
pub const NMI_STANDALONE_CS_INDEX: u16 = 1;

/// Required byte alignment of `&IDT[2]` for atomic 16-byte descriptor publication
/// (`LOCK CMPXCHG16B` raises `#GP(0)` on any non-16-byte-aligned operand).
pub const GATE_ATOMIC_ALIGN: usize = 16;

/// Minimum `IDTR.limit` byte offset required for `IDT[NMI_VECTOR]` (`bytes 32..=47`, limit `>= 47`).
pub const MIN_NMI_IDT_LIMIT: usize =
    (NMI_VECTOR + 1) * size_of::<SegmentDescriptorInterruptGate64>() - 1;

const _: () = {
    // Packed 128-bit qword encoding assumes little-endian x86-64 descriptor byte order.
    assert!(cfg!(target_endian = "little"));
    // `hook_nmi_at_idtr` converts the 64-bit `IDTR.base_address` to `usize` losslessly.
    assert!(size_of::<usize>() == 8);
    assert!(size_of::<*mut SegmentDescriptorInterruptGate64>() == 8);
    assert!(GATE_ATOMIC_ALIGN == size_of::<SegmentDescriptorInterruptGate64>());
    assert!(GATE_ATOMIC_ALIGN.is_power_of_two());
    assert!(align_of::<u128>() <= GATE_ATOMIC_ALIGN);

    assert!(size_of::<SegmentDescriptorRegister64>() == 10);
    assert!(align_of::<SegmentDescriptorRegister64>() == 1);
    assert!(offset_of!(SegmentDescriptorRegister64, limit) == 0);
    assert!(offset_of!(SegmentDescriptorRegister64, base_address) == 2);

    assert!(size_of::<SegmentDescriptorInterruptGate64>() == 16);
    assert!(align_of::<SegmentDescriptorInterruptGate64>() == 4);
    assert!(offset_of!(SegmentDescriptorInterruptGate64, offset_low) == 0);
    assert!(offset_of!(SegmentDescriptorInterruptGate64, segment_selector) == 2);
    assert!(offset_of!(SegmentDescriptorInterruptGate64, flags) == 4);
    assert!(offset_of!(SegmentDescriptorInterruptGate64, offset_high) == 8);
    assert!(offset_of!(SegmentDescriptorInterruptGate64, reserved) == 12);

    assert!(size_of::<SegmentSelector>() == 2);
    assert!(SegmentSelector::from_index(NMI_STANDALONE_CS_INDEX).raw() == 0x0008);
    assert!(MIN_NMI_IDT_LIMIT == 47);

    // `nmi_entry` executes `jmp qword ptr [rip + {orig}]` directly on `ORIGINAL_NMI_HANDLER`.
    assert!(size_of::<AtomicU64>() == 8);
    assert!(align_of::<AtomicU64>() == 8);
    assert!(size_of::<OriginalNmiHandlerSlot>() == 8);
    assert!(align_of::<OriginalNmiHandlerSlot>() == 8);
};

/// Opaque 8-byte-aligned slot holding the saved original IDT\[2\] NMI handler address.
///
/// Wrapping `AtomicU64` in a `#[repr(transparent)]` struct with a private field keeps the exact
/// 8-byte ABI required by `nmi_entry`'s RIP-relative `jmp qword ptr [rip + {orig}]` while
/// preventing unrestricted safe mutation from outside `intr::idt` (`docs/PORTING.md` §5 #7).
#[repr(transparent)]
pub(super) struct OriginalNmiHandlerSlot(AtomicU64);

impl OriginalNmiHandlerSlot {
    const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    #[inline]
    fn load(&self, order: Ordering) -> u64 {
        self.0.load(order)
    }

    #[inline]
    fn store(&self, val: u64, order: Ordering) {
        self.0.store(val, order);
    }
}

/// Saved original IDT\[2\] NMI handler virtual address, published with `Ordering::Release`
/// strictly before patching the hardware IDT\[2\] gate to [`super::nmi_entry::nmi_entry`].
///
/// Visible only within `crate::intr` so [`super::nmi_entry`] can bind it via
/// `orig = sym super::idt::ORIGINAL_NMI_HANDLER` without exporting it or allowing safe mutation.
pub(super) static ORIGINAL_NMI_HANDLER: OriginalNmiHandlerSlot = OriginalNmiHandlerSlot::new();

/// Returns the currently published original NMI handler address (`0` if unhooked or standalone).
#[inline]
pub fn original_nmi_handler() -> u64 {
    ORIGINAL_NMI_HANDLER.load(Ordering::Acquire)
}

/// Reads the current logical processor's packed 10-byte `IDTR` via `sidt`.
///
/// # Safety
/// - **Fail-closed path (non-`x86_64` or Miri):** Deterministically panics without executing
///   hardware assembly or fabricating an `IDTR` value.
/// - **Native `x86_64` hardware path (`#[cfg(all(target_arch = "x86_64", not(miri)))]`):**
///   Caller must execute in an architectural context where `sidt` is permitted (Ring 0 /
///   Ring -1 VMX root in production; `UMIP` faults in Ring 3) and must not rely on the returned
///   `IDTR` across uncoordinated CPU migration.
#[inline]
pub unsafe fn sidt() -> SegmentDescriptorRegister64 {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        let mut idtr = SegmentDescriptorRegister64::default();
        let idtr_ptr: *mut SegmentDescriptorRegister64 = &mut idtr;
        // SAFETY: `idtr_ptr` points to a valid writable 10-byte `SegmentDescriptorRegister64` on
        // the stack (`#[repr(C, packed)]`). Caller guarantees `sidt` is permitted here.
        unsafe {
            core::arch::asm!(
                "sidt [{ptr}]",
                ptr = in(reg) idtr_ptr,
                options(nostack, preserves_flags),
            );
        }
        idtr
    }
    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    {
        panic!("intr::idt::sidt requires x86_64 hardware and is unavailable under Miri")
    }
}

/// Reads all five ABI fields of a 16-byte IDT interrupt gate via raw volatile loads without
/// forming a Rust `&SegmentDescriptorInterruptGate64` reference.
///
/// # Safety
/// `gate` must be non-null, 4-byte aligned, live, initialized, and readable without data races
/// or conflicting Rust `&mut` references for the duration of the read.
#[inline]
unsafe fn read_gate_volatile(
    gate: *const SegmentDescriptorInterruptGate64,
) -> SegmentDescriptorInterruptGate64 {
    // SAFETY: Caller guarantees `gate` is non-null, 4-byte aligned, live, initialized, and
    // race-free; each field is naturally aligned within the `#[repr(C)]` 16-byte descriptor.
    unsafe {
        SegmentDescriptorInterruptGate64 {
            offset_low: addr_of!((*gate).offset_low).read_volatile(),
            segment_selector: addr_of!((*gate).segment_selector).read_volatile(),
            flags: addr_of!((*gate).flags).read_volatile(),
            offset_high: addr_of!((*gate).offset_high).read_volatile(),
            reserved: addr_of!((*gate).reserved).read_volatile(),
        }
    }
}

/// Packs a 16-byte x86-64 interrupt gate descriptor into its little-endian `(low_qword, high_qword)`
/// representation matching `SegmentDescriptorInterruptGate64`'s exact `#[repr(C)]` layout:
/// - `lo`: `offset_low` (`[15:0]`) | `segment_selector` (`[31:16]`) | `flags` (`[63:32]`)
/// - `hi`: `offset_high` (`[31:0]`) | `reserved` (`[63:32]`)
#[inline]
const fn gate_to_qwords(val: SegmentDescriptorInterruptGate64) -> (u64, u64) {
    let lo = (val.offset_low as u64)
        | ((val.segment_selector as u64) << 16)
        | ((val.flags as u64) << 32);
    let hi = (val.offset_high as u64) | ((val.reserved as u64) << 32);
    (lo, hi)
}

/// Returns `true` iff `gate` is non-null and 16-byte aligned (`(gate as usize) % 16 == 0`),
/// satisfying the architectural alignment requirement of `LOCK CMPXCHG16B`.
#[inline]
fn is_gate_16b_aligned(gate: *const SegmentDescriptorInterruptGate64) -> bool {
    !gate.is_null() && (gate.addr() & (GATE_ATOMIC_ALIGN - 1)) == 0
}

/// Native `x86_64` 16-byte atomic publish via the stable `core::arch::x86_64::cmpxchg16b`
/// intrinsic (`LOCK CMPXCHG16B`), letting LLVM perform all register allocation and `rbx`
/// preservation without hand-rolled `xchg rbx` inline assembly.
///
/// # Safety
/// - `dst` must be non-null, **16-byte aligned**, live, initialized, and mapped writable in
///   cacheable RAM covering all 16 bytes with valid raw write provenance.
/// - The logical processor must support `CMPXCHG16B` (`CPUID.01H:ECX.CX16 == 1`, mandated by
///   64-bit Windows and Hyper-V).
/// - Single-writer software contract: no concurrent software writers or conflicting Rust
///   `&`/`&mut` references may access `*dst`.
#[cfg(all(target_arch = "x86_64", not(miri)))]
#[target_feature(enable = "cmpxchg16b")]
#[inline]
unsafe fn write_gate_cmpxchg16b(dst: *mut u128, new_val: u128) {
    // SAFETY: Caller guarantees `dst` is non-null, 16-byte aligned, live, initialized, and
    // writable in cacheable RAM under single-writer software ownership, and that
    // `CPUID.01H:ECX.CX16 == 1` holds. Seeding `cur` via a volatile 128-bit read avoids forming
    // any Rust reference to hardware-walked IDT memory and lets the unconditional `SeqCst` CAS
    // loop terminate in 1 iteration under single-writer ownership (at most 2 if the initial read
    // observed a stale value).
    unsafe {
        let mut cur = dst.read_volatile();
        loop {
            let prev = core::arch::x86_64::cmpxchg16b(
                dst,
                cur,
                new_val,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
            if prev == cur {
                break;
            }
            cur = prev;
        }
    }
}

/// Atomically publishes a complete 16-byte IDT gate `(lo, hi)` at `gate` using a single
/// `LOCK CMPXCHG16B` memory transaction via `core::arch::x86_64::cmpxchg16b` on native `x86_64`
/// (or a single 16-byte aligned `u128` volatile store under `#[cfg(miri)]`).
///
/// # Safety
/// - `gate` must be non-null, **16-byte aligned** (`gate.addr() % 16 == 0`; checked fail-closed
///   via assertion before issuing any hardware instruction), live, initialized, and mapped
///   writable in cacheable RAM covering all 16 bytes with valid raw write provenance.
/// - On native `x86_64`, the logical processor must support `CMPXCHG16B`
///   (`CPUID.01H:ECX.CX16 == 1`, mandated by 64-bit Windows and Hyper-V).
/// - Single-writer software contract: no concurrent software writers or conflicting Rust
///   `&`/`&mut` references may exist on `*gate`. Concurrent hardware NMI descriptor fetches are
///   read-only and observe only the complete old or complete new 16-byte descriptor (resolving
///   `docs/PORTING.md` §5 #34's 5-store torn-address window; live hardware interrupt-controller
///   coherence remains a Tier-5 validation boundary).
#[inline]
unsafe fn write_gate_atomic_128(
    gate: *mut SegmentDescriptorInterruptGate64,
    lo: u64,
    hi: u64,
) {
    assert!(
        is_gate_16b_aligned(gate),
        "IDT gate pointer must be non-null and 16-byte aligned for atomic 128-bit publish"
    );

    let packed: u128 = u128::from(lo) | (u128::from(hi) << 64);

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        // SAFETY: `gate` is verified non-null and 16-byte aligned (`>= align_of::<u128>()`);
        // caller guarantees 16 live, initialized, writable bytes in cacheable RAM under
        // single-writer software ownership and `CPUID.01H:ECX.CX16 == 1` (required by 64-bit
        // Windows and Hyper-V) for the `#[target_feature(enable = "cmpxchg16b")]` helper.
        unsafe {
            write_gate_cmpxchg16b(gate.cast::<u128>(), packed);
        }
    }

    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    {
        // SAFETY: `gate` is verified non-null and 16-byte aligned (`>= align_of::<u128>()`);
        // caller guarantees 16 live, writable bytes with valid raw write provenance.
        unsafe {
            gate.cast::<u128>().write_volatile(packed);
        }
    }
}

/// Injectable single-16-byte publication core for [`write_gate_volatile`].
///
/// Verifies `gate` is non-null and 16-byte aligned strictly before packing `val` into
/// `(lo, hi)` and invoking `publish_128` **exactly once**.
///
/// # Safety
/// Same 16-byte alignment, live writable mapping, and single-writer contract as
/// [`write_gate_volatile`].
#[inline]
unsafe fn write_gate_volatile_with<S>(
    gate: *mut SegmentDescriptorInterruptGate64,
    val: SegmentDescriptorInterruptGate64,
    publish_128: S,
) where
    S: FnOnce(*mut SegmentDescriptorInterruptGate64, u64, u64),
{
    assert!(
        is_gate_16b_aligned(gate),
        "IDT gate pointer must be non-null and 16-byte aligned for atomic 128-bit publish"
    );
    let (lo, hi) = gate_to_qwords(val);
    publish_128(gate, lo, hi);
}

/// Atomically publishes a complete 16-byte IDT interrupt gate descriptor at `gate` without
/// forming a Rust `&mut SegmentDescriptorInterruptGate64` reference (`docs/PORTING.md` §5 #34).
///
/// Executes a single `LOCK CMPXCHG16B` commit on native `x86_64` (single 16-byte `u128` volatile
/// store under `#[cfg(miri)]`) instead of 5 separate field-level volatile stores, so an update to
/// an already-present live NMI gate never writes an intermediate torn handler address.
///
/// # Safety
/// - `gate` must be non-null, **16-byte aligned** (`gate.addr() % 16 == 0`; checked fail-closed),
///   live, initialized, and mapped writable in cacheable RAM covering all 16 bytes with valid raw
///   write provenance.
/// - On native `x86_64`, the CPU must support `CMPXCHG16B` (`CPUID.01H:ECX.CX16 == 1`).
/// - Single-writer software contract: no concurrent software writers or conflicting Rust
///   `&`/`&mut` references may access `*gate`. Concurrent hardware NMI descriptor fetches are
///   supported by the single 16-byte atomic commit (provided `ORIGINAL_NMI_HANDLER` was already
///   published with `Release` + `SeqCst` fence beforehand when hooking a present gate).
#[inline]
unsafe fn write_gate_volatile(
    gate: *mut SegmentDescriptorInterruptGate64,
    val: SegmentDescriptorInterruptGate64,
) {
    // SAFETY: Caller upholds `write_gate_atomic_128`'s 16-byte alignment, `CX16`, live writable
    // mapping, and single-writer software preconditions.
    unsafe {
        write_gate_volatile_with(gate, val, |ptr, lo, hi| write_gate_atomic_128(ptr, lo, hi));
    }
}

/// Core IDT\[2\] gate-patching routine parameterized by the final single-descriptor gate-publish
/// sink so tests can observe exact publication ordering and single-16-byte commit behavior.
///
/// # Publication Order (`docs/PORTING.md` §5 #7 & #34)
/// 1. **Fail-closed alignment guard:** If `nmi_gate` is null or not 16-byte aligned
///    (`nmi_gate.addr() % 16 != 0`), returns immediately without reading/writing memory,
///    modifying `ORIGINAL_NMI_HANDLER`, or invoking `write_gate`.
/// 2. Reads the existing 16-byte gate via raw volatile field loads (`read_gate_volatile`).
/// 3. If the gate is already present (`present == 1`, the live Intel Hyper-V NMI gate case),
///    publishes its original 64-bit handler address to `ORIGINAL_NMI_HANDLER` with
///    `Ordering::Release` followed by `fence(Ordering::SeqCst)` strictly **before** mutating
///    IDT\[2\]. If absent (`present == 0`), synthesizes a standalone interrupt gate targeting
///    `standalone_addr` without touching `ORIGINAL_NMI_HANDLER`.
/// 4. Invokes `write_gate(nmi_gate, new_gate)` **exactly once** to publish all 16 bytes
///    atomically (via `LOCK CMPXCHG16B` in production) so no concurrent NMI can observe a torn
///    handler address.
///
/// # Safety
/// - **Checked-null / checked-misaligned exemption:** If `nmi_gate` is null or not 16-byte
///   aligned, this function returns immediately without dereferencing memory or mutating state.
/// - Otherwise, `nmi_gate` must be 16-byte aligned, live, initialized, and writable for all 16
///   bytes with no concurrent software writers or conflicting Rust `&`/`&mut` references.
#[inline]
unsafe fn hook_nmi_gate_with<W>(
    nmi_gate: *mut SegmentDescriptorInterruptGate64,
    entry_addr: u64,
    standalone_addr: u64,
    write_gate: W,
) where
    W: FnOnce(*mut SegmentDescriptorInterruptGate64, SegmentDescriptorInterruptGate64),
{
    if !is_gate_16b_aligned(nmi_gate) {
        return;
    }

    // SAFETY: Caller guarantees `nmi_gate` is valid for raw volatile field reads.
    let mut new_gate = unsafe { read_gate_volatile(nmi_gate) };

    let mut new_handler = entry_addr;

    if !new_gate.present() {
        const SEL: SegmentSelector = SegmentSelector::from_index(NMI_STANDALONE_CS_INDEX);

        new_gate.segment_selector = SEL.raw();
        new_gate.set_gate_type(SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE);
        new_gate.set_present(true);

        new_handler = standalone_addr;
    } else {
        let orig = new_gate.handler_address();
        ORIGINAL_NMI_HANDLER.store(orig, Ordering::Release);
        // Prevent compiler or hardware reordering of the subsequent atomic 16-byte IDT gate
        // publish above the `ORIGINAL_NMI_HANDLER` publication store.
        fence(Ordering::SeqCst);
    }

    new_gate.set_handler_address(new_handler);

    write_gate(nmi_gate, new_gate);
}

/// Hooks vector 2 (NMI) inside the IDT descriptor table at `gates`.
///
/// If `gates` is null or not 16-byte aligned (`gates.addr() % 16 != 0`), returns immediately
/// without dereferencing memory or modifying `ORIGINAL_NMI_HANDLER` (fail-closed guard matching
/// `idt.cpp`'s null-base check plus the `LOCK CMPXCHG16B` alignment requirement of
/// `docs/PORTING.md` §5 #34).
///
/// # Safety
/// - **Checked-null / checked-misaligned exemption:** If `gates.is_null()` or
///   `(gates.addr() & 0xF) != 0`, this function returns immediately without accessing memory or
///   modifying `ORIGINAL_NMI_HANDLER`.
/// - **Non-null, 16-byte-aligned IDT contract:**
///   - `gates` must be **16-byte aligned** (which implies `&gates[NMI_VECTOR]` is 16-byte aligned
///     since each gate is 16 bytes) and point to a live, initialized, writable IDT table in
///     cacheable RAM containing at least `NMI_VECTOR + 1` (`3`) entries with valid raw provenance
///     covering `gates[0..3]`.
///   - On native `x86_64`, the logical processor must support `CMPXCHG16B`
///     (`CPUID.01H:ECX.CX16 == 1`).
///   - `gates[NMI_VECTOR]` must have single-writer software ownership for the duration of the
///     call (no concurrent software writers and no conflicting Rust `&`/`&mut` references).
///     Concurrent hardware NMI descriptor fetches are handled by publishing `ORIGINAL_NMI_HANDLER`
///     (`Release` + `SeqCst` fence) strictly before committing all 16 bytes of `IDT[2]` with a
///     single `LOCK CMPXCHG16B` (`docs/PORTING.md` §5 #34).
///   - Write-once in production: must execute at most once under `vmexit::first::handle`'s
///     3-state `Once` strictly before remote NMI broadcasts rely on `ORIGINAL_NMI_HANDLER` or
///     the hooked IDT\[2\] gate.
/// - **Immediately reachable NMI handler prerequisites (`docs/PORTING.md` §5 #7):** Whenever
///   the patched IDT is live (or becomes active on any logical processor), caller must already
///   satisfy every prerequisite of [`super::nmi_entry::nmi_entry`] /
///   [`super::nmi_entry::nmi_standalone_entry`] and [`super::nmi::process`] on every logical
///   processor that can vector through IDT\[2\]:
///   - [`crate::vcpu::init`] and [`crate::arch::init`] must already have completed and been
///     published to every such logical processor before the patched gate becomes reachable.
///   - Each such logical processor must maintain a valid, stable `GS` base readable at
///     `curr_cpu_id_gs_off` yielding an in-bounds CPU ID `< vcpu::count()`, and must satisfy
///     [`crate::arch::flush_slat_cache`] hardware preconditions (Intel VMX root at CPL 0 with
///     all-context `INVEPT` support, or AMD SVM host with valid initialized `VMCB_GADGET` and
///     live exclusively accessible per-vCPU `Vmcb`).
///   - Hardware NMI delivery must enter 64-bit mode with the standard 5-qword (`0x28`-byte) CPU
///     interrupt frame (`RSP % 16 == 8` at entry), sufficient live writable stack headroom for
///     [`super::nmi_entry::FRAME_SIZE`] (`0x198`) plus `nmi_process`'s call frame, SSE/XMM
///     enabled (`CR0.EM == 0`, `CR0.TS == 0`, `CR4.OSFXSR == 1`), and `nmi_entry` /
///     `nmi_standalone_entry` + `ORIGINAL_NMI_HANDLER` mapped executable/readable for the
///     lifetime of the hook.
///   - If the original gate is present (`present == 1`), its handler address must be a valid,
///     live, distinct Ring 0 / Ring -1 NMI handler (distinct from `nmi_entry` and
///     `nmi_standalone_entry` to prevent infinite tail-jump recursion) accepting the unmodified
///     hardware interrupt frame, registers, and `RSP`.
///   - If the original gate is absent (`present == 0`), host GDT selector `0x0008`
///     (`NMI_STANDALONE_CS_INDEX == 1`) must describe a valid 64-bit Ring 0 code segment.
#[inline]
pub unsafe fn hook_nmi_in_table(gates: *mut SegmentDescriptorInterruptGate64) {
    if !is_gate_16b_aligned(gates) {
        return;
    }

    // SAFETY: Caller guarantees `gates` points to a live, 16-byte-aligned IDT table of at least
    // `NMI_VECTOR + 1` (3) entries with valid provenance. Adding `NMI_VECTOR` (2 * 16 bytes)
    // preserves 16-byte alignment.
    let nmi_gate = unsafe { gates.add(NMI_VECTOR) };
    let write_gate = |ptr: *mut SegmentDescriptorInterruptGate64,
                      gate: SegmentDescriptorInterruptGate64| {
        // SAFETY: `ptr` is 16-byte aligned and caller upholds `write_gate_volatile`'s live
        // writable mapping, `CX16`, and single-writer software contract.
        unsafe { write_gate_volatile(ptr, gate) };
    };
    // SAFETY: Caller guarantees `nmi_gate` is 16-byte aligned, live, initialized, and writable
    // for all 16 bytes under single-writer software ownership.
    unsafe {
        hook_nmi_gate_with(
            nmi_gate,
            nmi_entry_addr(),
            nmi_standalone_entry_addr(),
            write_gate,
        );
    }
}

/// Hooks vector 2 (NMI) inside the IDT described by the packed 10-byte `idtr`.
///
/// Returns immediately without dereferencing memory if `idtr.base_address() == 0`,
/// `(idtr.base_address() & 0xF) != 0` (not 16-byte aligned), or
/// `(idtr.limit() as usize) < MIN_NMI_IDT_LIMIT` (`47`, the last byte of `IDT[2]`).
///
/// # Safety
/// - **Checked-empty/short/misaligned exemption:** If `idtr.base_address() == 0`,
///   `idtr.base_address() % 16 != 0`, or `idtr.limit() < 47`, this function returns immediately
///   without accessing memory or modifying `ORIGINAL_NMI_HANDLER`.
/// - **Valid IDTR contract:** Otherwise, `idtr.base_address()` must be the **16-byte-aligned**
///   virtual address of a live, initialized, writable IDT in cacheable RAM covering `IDT[0..=2]`
///   (`48` bytes) with previously exposed raw provenance (or permanent hardware virtual mapping
///   in Ring -1), satisfying every non-null, `CX16`, and immediately-reachable-handler
///   precondition of [`hook_nmi_in_table`].
#[inline]
pub unsafe fn hook_nmi_at_idtr(idtr: SegmentDescriptorRegister64) {
    let base = idtr.base_address();
    if base == 0
        || (base as usize & (GATE_ATOMIC_ALIGN - 1)) != 0
        || (idtr.limit() as usize) < MIN_NMI_IDT_LIMIT
    {
        return;
    }

    let gates: *mut SegmentDescriptorInterruptGate64 =
        core::ptr::with_exposed_provenance_mut(base as usize);
    // SAFETY: Caller guarantees `idtr.base_address()` addresses a live, 16-byte-aligned,
    // writable IDT table covering `IDT[2]` with valid hardware/exposed provenance.
    unsafe {
        hook_nmi_in_table(gates);
    }
}

/// Reads the current logical processor's `IDTR` via [`sidt`] and hooks host IDT\[2\] (NMI).
///
/// Mirrors `intr::idt::hook_nmi` in `reference-hyper-reV/hyperv-attachment/src/intr/idt.cpp`,
/// hardened with an atomic 16-byte `LOCK CMPXCHG16B` descriptor commit (`docs/PORTING.md` §5 #34).
///
/// # Safety
/// - **Privilege & CPU serialization:** Caller must execute at Ring 0 / Ring -1 (Intel VMX root
///   in production) where `sidt` is permitted and `CPUID.01H:ECX.CX16 == 1`, without CPU
///   migration across `sidt` and the IDT\[2\] gate update.
/// - **Write-once publication contract:** Must execute at most once during initialization inside
///   `vmexit::first::handle`'s 3-state `Once` strictly before releasing secondary vCPUs or
///   broadcasting NMIs. `ORIGINAL_NMI_HANDLER` is published (`Release` + `SeqCst` fence) strictly
///   before the single atomic 16-byte `LOCK CMPXCHG16B` commit of IDT\[2\], so concurrent NMI
///   descriptor fetches cannot observe a torn 64-bit handler address (`docs/PORTING.md` §5 #34).
/// - **IDT & immediately reachable handler validity:** If `idtr.base_address() != 0`,
///   `idtr.base_address() % 16 == 0`, and `idtr.limit() >= 47`, the active host IDT must be
///   mapped writable in cacheable RAM in the current address space, live, initialized, and
///   satisfy every non-null, 16-byte-aligned, single-writer, `CX16`, and
///   immediately-reachable-handler precondition of [`hook_nmi_in_table`] (including already
///   initialized and published `vcpu` and `arch`, valid `GS`/CPU ID, SSE/stack/frame invariants,
///   and a valid distinct original NMI handler or GDT selector `0x0008`).
pub unsafe fn hook_nmi() {
    // SAFETY: Caller upholds `sidt` privilege and CPU-serialization preconditions.
    let idtr = unsafe { sidt() };
    // SAFETY: Caller guarantees the active host IDTR (when non-null and >= 47 bytes) points to a
    // live, mapped, writable host IDT satisfying `hook_nmi_at_idtr`.
    unsafe {
        hook_nmi_at_idtr(idtr);
    }
}

/// Test-only cross-module opaque getter observers for [`super::nmi_entry`] identity regressions.
///
/// Invokes `nmi_entry_addr` and `nmi_standalone_entry_addr` from the sibling `intr::idt` module
/// through an opaque `fn() -> u64` pointer without mutating IDT state or claiming cross-CGU
/// partitioning guarantees.
#[cfg(test)]
pub(super) mod test_observer {
    use super::{nmi_entry_addr, nmi_standalone_entry_addr};

    #[inline(never)]
    pub(in crate::intr) fn observe_nmi_entry_addr_opaque() -> u64 {
        let getter: fn() -> u64 = core::hint::black_box(nmi_entry_addr as fn() -> u64);
        core::hint::black_box(getter())
    }

    #[inline(never)]
    pub(in crate::intr) fn observe_nmi_standalone_entry_addr_opaque() -> u64 {
        let getter: fn() -> u64 = core::hint::black_box(nmi_standalone_entry_addr as fn() -> u64);
        core::hint::black_box(getter())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::UnsafeCell;
    use core::sync::atomic::AtomicBool;
    use std::sync::{Mutex, MutexGuard};

    static IDT_TEST_LOCK: Mutex<()> = Mutex::new(());

    /// Serializes tests that touch the process-global `ORIGINAL_NMI_HANDLER`, asserting clean
    /// zeroed state strictly before installing the unwind-safe reset guard.
    struct OriginalNmiHandlerGuard {
        _lock: MutexGuard<'static, ()>,
    }

    impl OriginalNmiHandlerGuard {
        fn acquire() -> Self {
            let lock = IDT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(
                ORIGINAL_NMI_HANDLER.load(Ordering::Acquire),
                0,
                "ORIGINAL_NMI_HANDLER must be 0 on fixture entry"
            );
            Self { _lock: lock }
        }
    }

    impl Drop for OriginalNmiHandlerGuard {
        fn drop(&mut self) {
            // `Drop::drop` runs before struct fields drop, keeping `_lock` held across teardown.
            ORIGINAL_NMI_HANDLER.store(0, Ordering::Release);
        }
    }

    /// Non-zero reserved bit pattern inside `SegmentDescriptorInterruptGate64::flags`
    /// (`bits [7:3]` = `0b10101`, `bit 12` = `1`).
    const FLAGS_RESERVED_MASK: u32 = (0b1_1111u32 << 3) | (1u32 << 12);
    const FLAGS_RESERVED_PATTERN_A: u32 = (0b1_0101u32 << 3) | (1u32 << 12);
    const FLAGS_RESERVED_PATTERN_B: u32 = (0b1_1010u32 << 3) | (1u32 << 12);

    fn make_sentinel_gate(
        seed: u64,
        selector: u16,
        gate_type: u8,
        flags_reserved: u32,
        present: bool,
    ) -> SegmentDescriptorInterruptGate64 {
        let mut g = SegmentDescriptorInterruptGate64::new();
        g.set_handler_address(seed);
        g.segment_selector = selector;
        g.set_ist(5);
        g.set_gate_type(gate_type);
        g.set_dpl(2);
        g.set_present(present);
        g.flags |= flags_reserved & FLAGS_RESERVED_MASK;
        g.reserved = 0x1357_2468;
        g
    }

    /// Explicitly 16-byte-aligned synthetic IDT backing satisfying `LOCK CMPXCHG16B` alignment
    /// (`GATE_ATOMIC_ALIGN == 16`) without relying on `SegmentDescriptorInterruptGate64`'s 4-byte
    /// Rust struct alignment.
    #[repr(C, align(16))]
    struct AlignedIdt<const N: usize>(UnsafeCell<[SegmentDescriptorInterruptGate64; N]>);

    impl<const N: usize> AlignedIdt<N> {
        const fn new(gates: [SegmentDescriptorInterruptGate64; N]) -> Self {
            Self(UnsafeCell::new(gates))
        }

        fn as_mut_ptr(&self) -> *mut SegmentDescriptorInterruptGate64 {
            self.0.get().cast()
        }
    }

    fn raw_gate_bytes(gate: SegmentDescriptorInterruptGate64) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..2].copy_from_slice(&gate.offset_low.to_le_bytes());
        out[2..4].copy_from_slice(&gate.segment_selector.to_le_bytes());
        out[4..8].copy_from_slice(&gate.flags.to_le_bytes());
        out[8..12].copy_from_slice(&gate.offset_high.to_le_bytes());
        out[12..16].copy_from_slice(&gate.reserved.to_le_bytes());
        out
    }

    #[test]
    fn hook_nmi_present_gate_publishes_original_strictly_before_gate_write() {
        let _guard = OriginalNmiHandlerGuard::acquire();

        // Use a non-0x0E gate type (`0x0F` trap gate) and non-zero reserved bits in `flags`
        // (`bits [7:3]` and `bit 12`) to verify the present-gate path modifies ONLY handler
        // address fields and preserves type and reserved bits verbatim.
        let orig_handler: u64 = 0xFFFF_F807_9ABC_DEF0;
        let orig_gate =
            make_sentinel_gate(orig_handler, 0x0010, 0x0F, FLAGS_RESERVED_PATTERN_A, true);
        let neighbor0 = make_sentinel_gate(
            0xFFFF_F800_1111_2222,
            0x0010,
            SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE,
            0,
            true,
        );
        let neighbor1 = make_sentinel_gate(
            0xFFFF_F800_3333_4444,
            0x0010,
            SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE,
            0,
            true,
        );
        let neighbor3 = make_sentinel_gate(
            0xFFFF_F800_5555_6666,
            0x0010,
            SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE,
            0,
            true,
        );

        let table = AlignedIdt::new([neighbor0, neighbor1, orig_gate, neighbor3]);
        let table_ptr: *mut SegmentDescriptorInterruptGate64 = table.as_mut_ptr();
        // SAFETY: Index 2 is within the 4-entry synthetic IDT allocation.
        let nmi_gate_ptr = unsafe { table_ptr.add(NMI_VECTOR) };

        let observed_before_write = AtomicBool::new(false);
        let expected_new_handler = nmi_entry_addr();

        let write_sink = |ptr: *mut SegmentDescriptorInterruptGate64,
                          patched_gate: SegmentDescriptorInterruptGate64| {
            assert_eq!(ptr, nmi_gate_ptr);
            // At the instant the gate write begins, ORIGINAL_NMI_HANDLER MUST ALREADY hold
            // the original handler address...
            assert_eq!(
                ORIGINAL_NMI_HANDLER.load(Ordering::Acquire),
                orig_handler,
                "ORIGINAL_NMI_HANDLER must be published strictly before patching IDT[2]"
            );
            // ...and IDT[2] in memory MUST STILL hold the untouched original gate bytes!
            // SAFETY: Exclusive single-threaded access via raw pointer into `UnsafeCell`.
            let current_in_mem = unsafe { read_gate_volatile(ptr) };
            assert_eq!(
                current_in_mem, orig_gate,
                "IDT[2] must still be unpatched when ORIGINAL_NMI_HANDLER is checked"
            );
            assert_eq!(patched_gate.handler_address(), expected_new_handler);
            observed_before_write.store(true, Ordering::Relaxed);
            // Now commit the actual atomic 16-byte gate publish.
            // SAFETY: Same exclusive raw-pointer provenance.
            unsafe { write_gate_volatile(ptr, patched_gate) };
        };

        // SAFETY: `nmi_gate_ptr` points to a live, aligned, exclusively accessible synthetic gate.
        unsafe {
            hook_nmi_gate_with(
                nmi_gate_ptr,
                expected_new_handler,
                nmi_standalone_entry_addr(),
                write_sink,
            );
        }

        assert!(
            observed_before_write.load(Ordering::Relaxed),
            "write_gate callback must execute"
        );
        assert_eq!(original_nmi_handler(), orig_handler);

        // SAFETY: All indices 0..4 lie inside `table`; read exclusively through raw pointers.
        let (g0, g1, g2, g3) = unsafe {
            (
                read_gate_volatile(table_ptr.add(0)),
                read_gate_volatile(table_ptr.add(1)),
                read_gate_volatile(table_ptr.add(2)),
                read_gate_volatile(table_ptr.add(3)),
            )
        };
        assert_eq!(g0, neighbor0, "IDT[0] must remain untouched");
        assert_eq!(g1, neighbor1, "IDT[1] must remain untouched");
        assert_eq!(g3, neighbor3, "IDT[3] must remain untouched");

        assert_eq!(g2.handler_address(), expected_new_handler);
        assert_eq!(g2.offset_low, (expected_new_handler & 0xFFFF) as u16);
        assert_eq!(
            g2.offset_middle(),
            ((expected_new_handler >> 16) & 0xFFFF) as u16
        );
        assert_eq!(g2.offset_high, (expected_new_handler >> 32) as u32);
        // Existing present gate's selector, IST, non-0x0E gate_type, DPL, reserved flags bits,
        // present bit, and reserved u32 must all be preserved verbatim.
        assert_eq!(g2.segment_selector, 0x0010);
        assert_eq!(g2.ist(), 5);
        assert_eq!(g2.gate_type(), 0x0F);
        assert_eq!(g2.dpl(), 2);
        assert!(g2.present());
        assert_eq!(g2.flags & FLAGS_RESERVED_MASK, FLAGS_RESERVED_PATTERN_A);
        assert_eq!(g2.flags & 0xFFFF, orig_gate.flags & 0xFFFF);
        assert_eq!(g2.reserved, 0x1357_2468);

        // Verify exact 16-byte little-endian hardware descriptor byte layout in memory.
        // SAFETY: `nmi_gate_ptr` points to 16 initialized bytes inside `table`.
        let mem_bytes: [u8; 16] = unsafe { nmi_gate_ptr.cast::<[u8; 16]>().read() };
        assert_eq!(mem_bytes, raw_gate_bytes(g2));
    }

    #[test]
    fn hook_nmi_absent_gate_installs_standalone_handler_and_preserves_original_atomic() {
        let _guard = OriginalNmiHandlerGuard::acquire();

        // Seed ORIGINAL_NMI_HANDLER with a sentinel to prove absent-gate path does not clobber it.
        let prior_sentinel: u64 = 0xDEAD_BEEF_CAFE_BABE;
        ORIGINAL_NMI_HANDLER.store(prior_sentinel, Ordering::Release);

        let mut absent_gate = SegmentDescriptorInterruptGate64::new();
        absent_gate.set_handler_address(0x1122_3344_5566_7788);
        absent_gate.segment_selector = 0x0033;
        absent_gate.set_ist(3);
        absent_gate.set_gate_type(0x0F); // Trap gate before patching; must become 0x0E interrupt gate.
        absent_gate.set_dpl(1);
        absent_gate.set_present(false);
        absent_gate.flags |= FLAGS_RESERVED_PATTERN_B;
        absent_gate.reserved = 0xAABB_CCDD;

        let neighbor0 = make_sentinel_gate(
            0x0102_0304_0506_0708,
            0x0008,
            SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE,
            0,
            true,
        );
        let neighbor1 = make_sentinel_gate(
            0x1112_1314_1516_1718,
            0x0008,
            SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE,
            0,
            true,
        );
        let neighbor3 = make_sentinel_gate(
            0x2122_2324_2526_2728,
            0x0008,
            SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE,
            0,
            true,
        );

        let table = AlignedIdt::new([neighbor0, neighbor1, absent_gate, neighbor3]);
        let table_ptr: *mut SegmentDescriptorInterruptGate64 = table.as_mut_ptr();

        // SAFETY: `table_ptr` points to a live, aligned 4-entry synthetic IDT.
        unsafe {
            hook_nmi_in_table(table_ptr);
        }

        // Absent gate must NOT overwrite ORIGINAL_NMI_HANDLER.
        assert_eq!(original_nmi_handler(), prior_sentinel);

        // SAFETY: All indices 0..4 lie inside `table`.
        let (g0, g1, g2, g3) = unsafe {
            (
                read_gate_volatile(table_ptr.add(0)),
                read_gate_volatile(table_ptr.add(1)),
                read_gate_volatile(table_ptr.add(2)),
                read_gate_volatile(table_ptr.add(3)),
            )
        };
        assert_eq!(g0, neighbor0);
        assert_eq!(g1, neighbor1);
        assert_eq!(g3, neighbor3);

        let expected_standalone = nmi_standalone_entry_addr();
        assert_eq!(g2.handler_address(), expected_standalone);
        assert_eq!(g2.segment_selector, 0x0008);
        assert_eq!(g2.gate_type(), SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE);
        assert!(g2.present());
        // Untouched fields (including reserved bits in `flags`) from `auto new_gate = *nmi_gate`
        // stay intact.
        assert_eq!(g2.ist(), 3);
        assert_eq!(g2.dpl(), 1);
        assert_eq!(g2.flags & FLAGS_RESERVED_MASK, FLAGS_RESERVED_PATTERN_B);
        assert_eq!(g2.reserved, 0xAABB_CCDD);

        // Verify exact 16-byte raw memory image matches expected interrupt gate bitfield layout.
        let expected_flags: u32 = ((expected_standalone >> 16) as u32 & 0xFFFF) << 16
            | (1u32 << 15)
            | (1u32 << 13)
            | (u32::from(SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE) << 8)
            | FLAGS_RESERVED_PATTERN_B
            | 3u32;
        assert_eq!(g2.flags, expected_flags);
        // SAFETY: Index 2 lies inside `table`.
        let mem_bytes: [u8; 16] = unsafe { table_ptr.add(NMI_VECTOR).cast::<[u8; 16]>().read() };
        assert_eq!(mem_bytes, raw_gate_bytes(g2));
    }

    #[test]
    fn hook_nmi_null_table_and_idtr_bounds_checks() {
        let _guard = OriginalNmiHandlerGuard::acquire();

        // Seed ORIGINAL_NMI_HANDLER with a non-zero sentinel so any unintended clear or write on
        // the early-return paths is immediately observable.
        const SENTINEL_ORIG: u64 = 0xCAFE_BABE_1234_5678;
        ORIGINAL_NMI_HANDLER.store(SENTINEL_ORIG, Ordering::Release);

        // 1. Null table pointer is a safe no-op leaving ORIGINAL_NMI_HANDLER untouched.
        // SAFETY: Checked-null exemption on `hook_nmi_in_table`.
        unsafe {
            hook_nmi_in_table(core::ptr::null_mut());
        }
        assert_eq!(original_nmi_handler(), SENTINEL_ORIG);

        // 2. Null IDTR base with full limit is a safe no-op leaving ORIGINAL_NMI_HANDLER untouched.
        let null_idtr = SegmentDescriptorRegister64::new(0x0FFF, 0);
        // SAFETY: Checked-empty/short exemption on `hook_nmi_at_idtr`.
        unsafe {
            hook_nmi_at_idtr(null_idtr);
        }
        assert_eq!(original_nmi_handler(), SENTINEL_ORIG);

        // 3. Undersized IDTR limit (46 == one byte short of IDT[2]) leaves table and atomic untouched.
        let orig_handler: u64 = 0xFFFF_F801_2345_6789;
        let orig_gate = make_sentinel_gate(
            orig_handler,
            0x0010,
            SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE,
            FLAGS_RESERVED_PATTERN_A,
            true,
        );
        let table = AlignedIdt::new([
            SegmentDescriptorInterruptGate64::new(),
            SegmentDescriptorInterruptGate64::new(),
            orig_gate,
        ]);
        let table_ptr: *mut SegmentDescriptorInterruptGate64 = table.as_mut_ptr();
        let exposed_base = table_ptr.expose_provenance() as u64;

        let short_idtr =
            SegmentDescriptorRegister64::new((MIN_NMI_IDT_LIMIT - 1) as u16, exposed_base);
        // SAFETY: Checked-short exemption (`limit == 46 < 47`) does not dereference `base_address`.
        unsafe {
            hook_nmi_at_idtr(short_idtr);
        }
        assert_eq!(original_nmi_handler(), SENTINEL_ORIG);
        // SAFETY: Index 2 lies inside `table`.
        assert_eq!(
            unsafe { read_gate_volatile(table_ptr.add(NMI_VECTOR)) },
            orig_gate
        );

        // 4. Positive control: exact minimum limit (47 == 3 * 16 - 1) hooks IDT[2] cleanly and
        //    replaces the sentinel with `orig_handler`.
        let exact_idtr = SegmentDescriptorRegister64::new(MIN_NMI_IDT_LIMIT as u16, exposed_base);
        // SAFETY: `exposed_base` has exposed raw provenance to live 3-entry `table` (48 bytes).
        unsafe {
            hook_nmi_at_idtr(exact_idtr);
        }
        assert_eq!(original_nmi_handler(), orig_handler);
        // SAFETY: Index 2 lies inside `table`.
        let patched = unsafe { read_gate_volatile(table_ptr.add(NMI_VECTOR)) };
        assert_eq!(patched.handler_address(), nmi_entry_addr());
        assert_eq!(patched.segment_selector, 0x0010);
        assert_eq!(
            patched.flags & FLAGS_RESERVED_MASK,
            FLAGS_RESERVED_PATTERN_A
        );
        assert!(patched.present());
    }

    #[test]
    fn original_nmi_handler_fixture_resets_cleanly_on_unwind_and_reentry() {
        let unwound = std::panic::catch_unwind(|| {
            let _guard = OriginalNmiHandlerGuard::acquire();
            let orig_gate = make_sentinel_gate(
                0xFFFF_F809_ABCD_EF01,
                0x0010,
                SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE,
                0,
                true,
            );
            let table = AlignedIdt::new([
                SegmentDescriptorInterruptGate64::new(),
                SegmentDescriptorInterruptGate64::new(),
                orig_gate,
            ]);
            let table_ptr: *mut SegmentDescriptorInterruptGate64 = table.as_mut_ptr();
            // SAFETY: Live, aligned, exclusively accessible 3-entry synthetic IDT.
            unsafe {
                hook_nmi_in_table(table_ptr);
            }
            assert_eq!(original_nmi_handler(), 0xFFFF_F809_ABCD_EF01);
            panic!("intentional unwind to verify OriginalNmiHandlerGuard teardown");
        });
        assert!(unwound.is_err());

        // Re-acquiring the fixture proves teardown reset `ORIGINAL_NMI_HANDLER` to `0` before
        // releasing the lock (no dirty state leaked across unwind).
        let _reentered = OriginalNmiHandlerGuard::acquire();
        assert_eq!(original_nmi_handler(), 0);
    }

    #[test]
    fn hook_nmi_atomic_16b_publish_and_alignment_precondition() {
        use core::cell::RefCell;

        let _guard = OriginalNmiHandlerGuard::acquire();

        // 1. Single atomic 16-byte publish (not 5 field writes) on a 16-byte-aligned present gate,
        //    with ORIGINAL_NMI_HANDLER published strictly before the single 16-byte commit.
        let orig_handler: u64 = 0xFFFF_F805_1122_3344;
        let new_handler: u64 = 0xFFFF_F80A_AABB_CCDD;
        let orig_gate = make_sentinel_gate(
            orig_handler,
            0x0010,
            SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE,
            FLAGS_RESERVED_PATTERN_A,
            true,
        );
        let neighbor0 = make_sentinel_gate(
            0xFFFF_F800_0001_0002,
            0x0010,
            SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE,
            0,
            true,
        );
        let neighbor1 = make_sentinel_gate(
            0xFFFF_F800_0003_0004,
            0x0010,
            SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE,
            0,
            true,
        );
        let neighbor3 = make_sentinel_gate(
            0xFFFF_F800_0005_0006,
            0x0010,
            SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE,
            0,
            true,
        );

        let table = AlignedIdt::new([neighbor0, neighbor1, orig_gate, neighbor3]);
        let table_ptr = table.as_mut_ptr();
        assert_eq!(table_ptr.addr() % GATE_ATOMIC_ALIGN, 0);
        // SAFETY: Index 2 lies inside the 4-entry 16-byte-aligned synthetic IDT.
        let nmi_gate_ptr = unsafe { table_ptr.add(NMI_VECTOR) };
        assert_eq!(nmi_gate_ptr.addr() % GATE_ATOMIC_ALIGN, 0);

        let publish_events: RefCell<Vec<(*mut SegmentDescriptorInterruptGate64, u64, u64)>> =
            RefCell::new(Vec::new());

        let write_sink = |ptr: *mut SegmentDescriptorInterruptGate64,
                          patched_gate: SegmentDescriptorInterruptGate64| {
            assert_eq!(ptr, nmi_gate_ptr);
            assert_eq!(
                ORIGINAL_NMI_HANDLER.load(Ordering::Acquire),
                orig_handler,
                "ORIGINAL_NMI_HANDLER must be published strictly before atomic 16-byte gate commit"
            );
            // Memory must still contain the complete untouched original gate before commit.
            // SAFETY: Single-threaded raw read inside `AlignedIdt`.
            assert_eq!(unsafe { read_gate_volatile(ptr) }, orig_gate);

            // Route through `write_gate_volatile_with` so the sink observes every atomic publish
            // call and commits via the real `write_gate_atomic_128` (`LOCK CMPXCHG16B` on native).
            // SAFETY: `ptr` is 16-byte aligned and points to live writable `AlignedIdt` backing.
            unsafe {
                write_gate_volatile_with(ptr, patched_gate, |p, lo, hi| {
                    publish_events.borrow_mut().push((p, lo, hi));
                    write_gate_atomic_128(p, lo, hi);
                });
            }
        };

        // SAFETY: `nmi_gate_ptr` is 16-byte aligned and points to live writable `AlignedIdt`.
        unsafe {
            hook_nmi_gate_with(
                nmi_gate_ptr,
                new_handler,
                nmi_standalone_entry_addr(),
                write_sink,
            );
        }

        let mut expected_gate = orig_gate;
        expected_gate.set_handler_address(new_handler);
        let expected_bytes = raw_gate_bytes(expected_gate);
        let expected_lo = u64::from_le_bytes(expected_bytes[0..8].try_into().unwrap());
        let expected_hi = u64::from_le_bytes(expected_bytes[8..16].try_into().unwrap());

        let recorded = publish_events.borrow();
        assert_eq!(
            recorded.len(),
            1,
            "live IDT[2] update must commit in exactly 1 atomic 16-byte publish, not 5 field stores"
        );
        assert_eq!(recorded[0], (nmi_gate_ptr, expected_lo, expected_hi));
        drop(recorded);

        // SAFETY: All 4 indices lie inside `table`.
        let mem_bytes: [u8; 16] = unsafe { nmi_gate_ptr.cast::<[u8; 16]>().read() };
        assert_eq!(mem_bytes, expected_bytes);
        assert_eq!(unsafe { read_gate_volatile(table_ptr.add(0)) }, neighbor0);
        assert_eq!(unsafe { read_gate_volatile(table_ptr.add(1)) }, neighbor1);
        assert_eq!(unsafe { read_gate_volatile(table_ptr.add(3)) }, neighbor3);

        // Negative control for §5 #34's eliminated 5-store torn-address window: prove that the
        // chosen `(orig_handler, new_handler)` pair genuinely differs in all three offset fields
        // (`offset_low`, `offset_middle` in `flags`, `offset_high`), so an old 5-store sequence
        // writing `offset_low` and `offset_high` before `flags` exposes a live (`present == 1`)
        // torn handler address distinct from both `orig_handler` and `new_handler`.
        assert_ne!(orig_gate.offset_low, expected_gate.offset_low);
        assert_ne!(orig_gate.offset_middle(), expected_gate.offset_middle());
        assert_ne!(orig_gate.offset_high, expected_gate.offset_high);
        {
            let torn_table = AlignedIdt::new([orig_gate]);
            let torn_ptr = torn_table.as_mut_ptr();
            // SAFETY: Single-threaded raw field writes inside `AlignedIdt` reproducing the old
            // pre-#34 sequence up to `offset_high` (before `flags` is written).
            unsafe {
                core::ptr::addr_of_mut!((*torn_ptr).offset_low)
                    .write_volatile(expected_gate.offset_low);
                core::ptr::addr_of_mut!((*torn_ptr).segment_selector)
                    .write_volatile(expected_gate.segment_selector);
                core::ptr::addr_of_mut!((*torn_ptr).offset_high)
                    .write_volatile(expected_gate.offset_high);
                let torn_snapshot = read_gate_volatile(torn_ptr);
                assert!(torn_snapshot.present());
                let torn_addr = torn_snapshot.handler_address();
                assert_ne!(torn_addr, orig_handler);
                assert_ne!(torn_addr, new_handler);
                let expected_torn = (expected_gate.offset_low as u64)
                    | ((orig_gate.offset_middle() as u64) << 16)
                    | ((expected_gate.offset_high as u64) << 32);
                assert_eq!(torn_addr, expected_torn);
            }
        }

        // Direct native/Miri atomic-128 roundtrip under live register pressure: repeatedly toggle
        // `write_gate_atomic_128` directly across distinct 16-byte-aligned slots with opaque live
        // operands across each call (catching any callee-saved / `rbx` clobber or pointer aliasing).
        #[inline(never)]
        fn exercise_direct_atomic_128_under_pressure(
            slots: &[AlignedIdt<1>; 2],
            lo_a: u64,
            hi_a: u64,
            lo_b: u64,
            hi_b: u64,
            bytes_a: [u8; 16],
            bytes_b: [u8; 16],
        ) {
            let p0 = core::hint::black_box(slots[0].as_mut_ptr());
            let p1 = core::hint::black_box(slots[1].as_mut_ptr());
            let mut acc: u64 = core::hint::black_box(0xA5A5_5A5A_1234_5678);
            for round in 0..8u64 {
                let (lo, hi, expected) = if round & 1 == 0 {
                    (lo_b, hi_b, bytes_b)
                } else {
                    (lo_a, hi_a, bytes_a)
                };
                // SAFETY: `p0` and `p1` are 16-byte-aligned live writable `AlignedIdt<1>` slots.
                unsafe {
                    write_gate_atomic_128(p0, core::hint::black_box(lo), core::hint::black_box(hi));
                    write_gate_atomic_128(p1, core::hint::black_box(lo), core::hint::black_box(hi));
                }
                acc = acc.wrapping_add(core::hint::black_box(lo ^ hi));
                // SAFETY: `p0` and `p1` each hold 16 initialized bytes.
                let b0: [u8; 16] = unsafe { p0.cast::<[u8; 16]>().read() };
                let b1: [u8; 16] = unsafe { p1.cast::<[u8; 16]>().read() };
                assert_eq!(b0, expected);
                assert_eq!(b1, expected);
            }
            assert_eq!(
                acc,
                0xA5A5_5A5A_1234_5678u64
                    .wrapping_add((lo_b ^ hi_b).wrapping_mul(4))
                    .wrapping_add((lo_a ^ hi_a).wrapping_mul(4))
            );
        }

        let orig_bytes_all = raw_gate_bytes(orig_gate);
        let orig_lo = u64::from_le_bytes(orig_bytes_all[0..8].try_into().unwrap());
        let orig_hi = u64::from_le_bytes(orig_bytes_all[8..16].try_into().unwrap());
        let pressure_slots = [AlignedIdt::new([orig_gate]), AlignedIdt::new([orig_gate])];
        exercise_direct_atomic_128_under_pressure(
            &pressure_slots,
            orig_lo,
            orig_hi,
            expected_lo,
            expected_hi,
            orig_bytes_all,
            expected_bytes,
        );

        // 2. Alignment precondition enforcement: odd (+1) and 4-byte-aligned (+4, +8, +12)
        //    non-16-byte-aligned pointers from a 16-byte-aligned buffer must be rejected
        //    fail-closed without mutating ORIGINAL_NMI_HANDLER, IDT[2], or invoking the sink,
        //    and `write_gate_atomic_128`'s own alignment assert must fail closed directly.
        #[repr(C, align(16))]
        struct RawAlignedBacking(UnsafeCell<[u8; 80]>);

        const SENTINEL_ORIG: u64 = 0xDEAD_BEEF_1122_3344;

        // Direct null-pointer rejection in `write_gate_atomic_128`.
        let caught_atomic_null = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: Intentionally exercising `write_gate_atomic_128`'s fail-closed null check.
            unsafe {
                write_gate_atomic_128(core::ptr::null_mut(), expected_lo, expected_hi);
            }
        }));
        assert!(
            caught_atomic_null.is_err(),
            "write_gate_atomic_128 must panic directly on null gate pointer"
        );

        for byte_offset in [1usize, 4, 8, 12] {
            ORIGINAL_NMI_HANDLER.store(SENTINEL_ORIG, Ordering::Release);

            let backing = RawAlignedBacking(UnsafeCell::new([0u8; 80]));
            // SAFETY: `byte_offset` in {1, 4, 8, 12} leaves `80 - 12 = 68 >= 48` bytes (3 gates)
            // inside `backing`.
            let misaligned_table: *mut SegmentDescriptorInterruptGate64 = unsafe {
                backing
                    .0
                    .get()
                    .cast::<u8>()
                    .add(byte_offset)
                    .cast::<SegmentDescriptorInterruptGate64>()
            };
            if byte_offset % align_of::<SegmentDescriptorInterruptGate64>() == 0 {
                assert_eq!(
                    misaligned_table.addr() % align_of::<SegmentDescriptorInterruptGate64>(),
                    0
                );
            } else {
                assert_eq!(misaligned_table.addr() % GATE_ATOMIC_ALIGN, byte_offset);
            }
            assert_ne!(misaligned_table.addr() % GATE_ATOMIC_ALIGN, 0);

            // Seed IDT[2] at the misaligned offset with a live present gate using byte-aligned
            // raw copies so odd-byte offsets (+1) never form an unaligned struct access.
            // SAFETY: `byte_offset + 2 * 16 + 16 <= 12 + 48 = 60 <= 80` bytes inside `backing`.
            let misaligned_gate: *mut SegmentDescriptorInterruptGate64 = unsafe {
                misaligned_table
                    .cast::<u8>()
                    .add(NMI_VECTOR * size_of::<SegmentDescriptorInterruptGate64>())
                    .cast::<SegmentDescriptorInterruptGate64>()
            };
            let orig_bytes = raw_gate_bytes(orig_gate);
            // SAFETY: 16 bytes starting at `misaligned_gate` lie inside `backing`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    orig_bytes.as_ptr(),
                    misaligned_gate.cast::<u8>(),
                    16,
                );
            }

            let read_raw_16 = |p: *const SegmentDescriptorInterruptGate64| -> [u8; 16] {
                let mut buf = [0u8; 16];
                // SAFETY: `p` points to 16 initialized bytes inside `backing`.
                unsafe {
                    core::ptr::copy_nonoverlapping(p.cast::<u8>(), buf.as_mut_ptr(), 16);
                }
                buf
            };

            // 2a. `hook_nmi_in_table` fails closed without modifying ORIGINAL_NMI_HANDLER or gate.
            // SAFETY: Checked-misaligned exemption on `hook_nmi_in_table`.
            unsafe {
                hook_nmi_in_table(misaligned_table);
            }
            assert_eq!(original_nmi_handler(), SENTINEL_ORIG);
            assert_eq!(read_raw_16(misaligned_gate), orig_bytes);

            // 2b. `hook_nmi_at_idtr` fails closed without modifying ORIGINAL_NMI_HANDLER or gate
            //     (including odd-byte IDTR base +1).
            let misaligned_idtr = SegmentDescriptorRegister64::new(
                MIN_NMI_IDT_LIMIT as u16,
                misaligned_table.expose_provenance() as u64,
            );
            // SAFETY: Checked-misaligned exemption on `hook_nmi_at_idtr`.
            unsafe {
                hook_nmi_at_idtr(misaligned_idtr);
            }
            assert_eq!(original_nmi_handler(), SENTINEL_ORIG);
            assert_eq!(read_raw_16(misaligned_gate), orig_bytes);

            // 2c. `hook_nmi_gate_with` fails closed without invoking the write sink.
            let sink_called = AtomicBool::new(false);
            // SAFETY: Checked-misaligned exemption on `hook_nmi_gate_with`.
            unsafe {
                hook_nmi_gate_with(
                    misaligned_gate,
                    new_handler,
                    nmi_standalone_entry_addr(),
                    |_ptr, _gate| {
                        sink_called.store(true, Ordering::Relaxed);
                    },
                );
            }
            assert!(
                !sink_called.load(Ordering::Relaxed),
                "misaligned gate (offset +{byte_offset}) must not invoke write_gate sink"
            );
            assert_eq!(original_nmi_handler(), SENTINEL_ORIG);
            assert_eq!(read_raw_16(misaligned_gate), orig_bytes);

            // 2d. Low-level `write_gate_volatile_with`, `write_gate_volatile`, AND
            //     `write_gate_atomic_128` directly all panic fail-closed before issuing any
            //     16-byte publish instruction.
            let publish_called = AtomicBool::new(false);
            let caught_with = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                // SAFETY: Intentionally exercising fail-closed alignment assertion.
                unsafe {
                    write_gate_volatile_with(misaligned_gate, expected_gate, |_p, _lo, _hi| {
                        publish_called.store(true, Ordering::Relaxed);
                    });
                }
            }));
            assert!(
                caught_with.is_err(),
                "write_gate_volatile_with must panic on misaligned gate (offset +{byte_offset})"
            );
            assert!(!publish_called.load(Ordering::Relaxed));

            let caught_direct = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                // SAFETY: Intentionally exercising fail-closed alignment assertion.
                unsafe {
                    write_gate_volatile(misaligned_gate, expected_gate);
                }
            }));
            assert!(
                caught_direct.is_err(),
                "write_gate_volatile must panic on misaligned gate (offset +{byte_offset})"
            );

            let caught_atomic_direct = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                // SAFETY: Intentionally exercising `write_gate_atomic_128`'s own alignment assert.
                unsafe {
                    write_gate_atomic_128(misaligned_gate, expected_lo, expected_hi);
                }
            }));
            assert!(
                caught_atomic_direct.is_err(),
                "write_gate_atomic_128 must panic directly on misaligned gate (offset +{byte_offset})"
            );
            assert_eq!(read_raw_16(misaligned_gate), orig_bytes);
            if byte_offset % align_of::<SegmentDescriptorInterruptGate64>() == 0 {
                // SAFETY: 4-byte-aligned offset inside `backing`.
                assert_eq!(unsafe { read_gate_volatile(misaligned_gate) }, orig_gate);
            }
        }

        // 2e. Positive control on the identical `RawAlignedBacking` at offset +0 (16-byte aligned):
        //     both direct `write_gate_atomic_128` and `hook_nmi_at_idtr` succeed cleanly.
        {
            ORIGINAL_NMI_HANDLER.store(SENTINEL_ORIG, Ordering::Release);
            let backing = RawAlignedBacking(UnsafeCell::new([0u8; 80]));
            let aligned_table: *mut SegmentDescriptorInterruptGate64 =
                backing.0.get().cast::<SegmentDescriptorInterruptGate64>();
            assert_eq!(aligned_table.addr() % GATE_ATOMIC_ALIGN, 0);
            // SAFETY: Index 2 lies inside the 80-byte (`5 * 16`) `RawAlignedBacking`.
            let aligned_gate = unsafe { aligned_table.add(NMI_VECTOR) };
            let orig_bytes = raw_gate_bytes(orig_gate);
            // SAFETY: 16 bytes at `aligned_gate` lie inside `backing`.
            unsafe {
                core::ptr::copy_nonoverlapping(orig_bytes.as_ptr(), aligned_gate.cast::<u8>(), 16);
                write_gate_atomic_128(aligned_gate, expected_lo, expected_hi);
            }
            let after_direct: [u8; 16] = unsafe { aligned_gate.cast::<[u8; 16]>().read() };
            assert_eq!(after_direct, expected_bytes);

            // Restore `orig_gate` and confirm `hook_nmi_at_idtr` at aligned offset +0 succeeds.
            // SAFETY: `aligned_table` is 16-byte aligned with 48+ live bytes and exposed provenance.
            unsafe {
                core::ptr::copy_nonoverlapping(orig_bytes.as_ptr(), aligned_gate.cast::<u8>(), 16);
                let valid_idtr = SegmentDescriptorRegister64::new(
                    MIN_NMI_IDT_LIMIT as u16,
                    aligned_table.expose_provenance() as u64,
                );
                hook_nmi_at_idtr(valid_idtr);
            }
            assert_eq!(original_nmi_handler(), orig_handler);
            // SAFETY: `aligned_gate` is 16-byte aligned and initialized.
            let hooked_gate = unsafe { read_gate_volatile(aligned_gate) };
            assert_eq!(hooked_gate.handler_address(), nmi_entry_addr());
            assert!(hooked_gate.present());
        }
    }
}
