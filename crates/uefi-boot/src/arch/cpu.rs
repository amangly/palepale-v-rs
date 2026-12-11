//! x86-64 virtual/physical address primitives, control register helpers (`CR0`/`CR3`),
//! RAII `CR0.WP` write-protection guard, and `CR0.WP`-guarded raw-pointer copy/fill helpers.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/arch/cpu.hpp`
//! - `reference-hyper-reV/uefi-boot/src/deps/cstd_crt.cpp` (lines 28-38: `wp_guard` +
//!   `__movsb` / `__stosb` semantics)
//! - `docs/PORTING.md` §5 #1 (`uefi-boot` `CR0.WP` Write Protection Trap)

#[cfg(not(target_arch = "x86_64"))]
compile_error!("uefi-boot::arch::cpu is x86_64-only");

use core::arch::asm;
use core::ffi::c_void;
use core::fmt;
use core::marker::PhantomData;
use core::mem::{align_of, needs_drop, offset_of, size_of};
use core::ptr;

use ia32::{Cr0, Cr3};

/// 64-bit physical address (`phys_addr` in `uefi-boot/src/arch/cpu.hpp:7`).
pub type PhysAddr = u64;

/// 4-KiB architectural page size in bytes (`page_size = 0x1000`).
pub const PAGE_SIZE: usize = 0x1000;

/// Bitmask for the 12-bit byte offset within a 4-KiB page (`page_mask = page_size - 1`).
pub const PAGE_MASK: usize = PAGE_SIZE - 1;

/// Bit shift corresponding to [`PAGE_SIZE`] (`page_shift = 12`).
pub const PAGE_SHIFT: usize = 12;

/// Number of 64-bit entries in a 4-KiB x86-64 paging table (`pte_count = 512`).
pub const PTE_COUNT: usize = 512;

/// 64-bit x86-64 4-level virtual address bitfield decomposition.
///
/// Mechanical port of `union virt_addr` (`uefi-boot/src/arch/cpu.hpp:11-24`):
/// - `off`: bits `[11:0]` (12 bits)
/// - `pte`: bits `[20:12]` (9 bits)
/// - `pde`: bits `[29:21]` (9 bits)
/// - `pdpte`: bits `[38:30]` (9 bits)
/// - `pml4e`: bits `[47:39]` (9 bits)
/// - `reserved`: bits `[63:48]` (16 bits; canonical sign-extension bits on 4-level x86-64)
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct VirtAddr(pub u64);

impl VirtAddr {
    const OFF_SHIFT: u32 = 0;
    const OFF_MASK: u64 = 0x0FFF;

    const PTE_SHIFT: u32 = 12;
    const PTE_MASK: u64 = 0x01FF;

    const PDE_SHIFT: u32 = 21;
    const PDE_MASK: u64 = 0x01FF;

    const PDPTE_SHIFT: u32 = 30;
    const PDPTE_MASK: u64 = 0x01FF;

    const PML4E_SHIFT: u32 = 39;
    const PML4E_MASK: u64 = 0x01FF;

    const RESERVED_SHIFT: u32 = 48;
    const RESERVED_MASK: u64 = 0xFFFF;

    /// Constructs a zeroed virtual address (`0`).
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self(0)
    }

    /// Constructs a [`VirtAddr`] from a raw 64-bit address value.
    #[must_use]
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw 64-bit virtual address value.
    #[must_use]
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Observes the numeric address of `ptr` as a [`VirtAddr`].
    ///
    /// Performs an address observation only (`ptr.addr()`) and does not retain
    /// pointer provenance.
    #[must_use]
    #[inline]
    pub fn from_ptr<T: ?Sized>(ptr: *const T) -> Self {
        Self(ptr.addr() as u64)
    }

    /// Returns the 12-bit page offset (`bits [11:0]`).
    #[must_use]
    #[inline]
    pub const fn off(self) -> u64 {
        (self.0 >> Self::OFF_SHIFT) & Self::OFF_MASK
    }

    /// Sets the 12-bit page offset (`bits [11:0]`), masking `value` to 12 bits
    /// and preserving bits `[63:12]`.
    #[inline]
    pub const fn set_off(&mut self, value: u64) {
        self.0 = (self.0 & !(Self::OFF_MASK << Self::OFF_SHIFT))
            | ((value & Self::OFF_MASK) << Self::OFF_SHIFT);
    }

    /// Returns the 9-bit PT index (`bits [20:12]`).
    #[must_use]
    #[inline]
    pub const fn pte(self) -> u64 {
        (self.0 >> Self::PTE_SHIFT) & Self::PTE_MASK
    }

    /// Sets the 9-bit PT index (`bits [20:12]`), masking `value` to 9 bits and
    /// preserving all other bits.
    #[inline]
    pub const fn set_pte(&mut self, value: u64) {
        self.0 = (self.0 & !(Self::PTE_MASK << Self::PTE_SHIFT))
            | ((value & Self::PTE_MASK) << Self::PTE_SHIFT);
    }

    /// Returns the 9-bit PD index (`bits [29:21]`).
    #[must_use]
    #[inline]
    pub const fn pde(self) -> u64 {
        (self.0 >> Self::PDE_SHIFT) & Self::PDE_MASK
    }

    /// Sets the 9-bit PD index (`bits [29:21]`), masking `value` to 9 bits and
    /// preserving all other bits.
    #[inline]
    pub const fn set_pde(&mut self, value: u64) {
        self.0 = (self.0 & !(Self::PDE_MASK << Self::PDE_SHIFT))
            | ((value & Self::PDE_MASK) << Self::PDE_SHIFT);
    }

    /// Returns the 9-bit PDPT index (`bits [38:30]`).
    #[must_use]
    #[inline]
    pub const fn pdpte(self) -> u64 {
        (self.0 >> Self::PDPTE_SHIFT) & Self::PDPTE_MASK
    }

    /// Sets the 9-bit PDPT index (`bits [38:30]`), masking `value` to 9 bits and
    /// preserving all other bits.
    #[inline]
    pub const fn set_pdpte(&mut self, value: u64) {
        self.0 = (self.0 & !(Self::PDPTE_MASK << Self::PDPTE_SHIFT))
            | ((value & Self::PDPTE_MASK) << Self::PDPTE_SHIFT);
    }

    /// Returns the 9-bit PML4 index (`bits [47:39]`).
    #[must_use]
    #[inline]
    pub const fn pml4e(self) -> u64 {
        (self.0 >> Self::PML4E_SHIFT) & Self::PML4E_MASK
    }

    /// Sets the 9-bit PML4 index (`bits [47:39]`), masking `value` to 9 bits and
    /// preserving all other bits.
    #[inline]
    pub const fn set_pml4e(&mut self, value: u64) {
        self.0 = (self.0 & !(Self::PML4E_MASK << Self::PML4E_SHIFT))
            | ((value & Self::PML4E_MASK) << Self::PML4E_SHIFT);
    }

    /// Returns the upper 16 canonical/reserved bits (`bits [63:48]`).
    #[must_use]
    #[inline]
    pub const fn reserved(self) -> u64 {
        (self.0 >> Self::RESERVED_SHIFT) & Self::RESERVED_MASK
    }

    /// Sets the upper 16 canonical/reserved bits (`bits [63:48]`), masking
    /// `value` to 16 bits and preserving bits `[47:0]`.
    #[inline]
    pub const fn set_reserved(&mut self, value: u64) {
        self.0 = (self.0 & !(Self::RESERVED_MASK << Self::RESERVED_SHIFT))
            | ((value & Self::RESERVED_MASK) << Self::RESERVED_SHIFT);
    }
}

impl From<u64> for VirtAddr {
    #[inline]
    fn from(raw: u64) -> Self {
        Self::from_raw(raw)
    }
}

impl From<VirtAddr> for u64 {
    #[inline]
    fn from(val: VirtAddr) -> Self {
        val.raw()
    }
}

/// Reads the current logical processor's `CR0` register (`arch::cr0()`).
///
/// # Safety
/// - Must execute on an `x86_64` CPU at privilege level CPL 0 (e.g., UEFI boot
///   context) where `mov reg, cr0` does not fault (`#GP`).
/// - The returned snapshot reflects only the current logical processor; callers
///   relying on it remaining current must remain on the same CPU without
///   interfering concurrent or asynchronous `CR0` updates.
#[must_use]
#[inline]
pub unsafe fn cr0() -> Cr0 {
    let flags: u64;
    // SAFETY: Caller guarantees x86-64 CPL 0 execution where reading CR0 is
    // legal. Omitting `nomem`, `readonly`, `pure`, and `preserves_flags`
    // prevents the compiler from eliminating/reordering memory operations across
    // the read and respects Intel SDM Vol. 2B (OF/SF/ZF/AF/PF/CF undefined).
    unsafe {
        asm!("mov {}, cr0", out(reg) flags, options(nostack));
    }
    Cr0::from_raw(flags)
}

/// Writes `val` to the current logical processor's `CR0` register (`arch::set_cr0()`).
///
/// The inline assembly intentionally omits `nomem` and `readonly` so the
/// compiler treats the serializing `mov cr0` instruction as a full memory
/// barrier and cannot hoist or sink protected writes across a `CR0.WP` change.
///
/// # Safety
/// - Must execute on an `x86_64` CPU at privilege level CPL 0 where `mov cr0, reg`
///   is permitted.
/// - `val` must be a legal `CR0` configuration for the active CPU mode (e.g.,
///   must not clear required long-mode bits, set reserved bits, or violate
///   control-register constraints such as `CR4.CET` when clearing `CR0.WP`).
/// - Caller must hold exclusive control over `CR0` on the current logical
///   processor (no preempting threads, interrupts, or callbacks concurrently
///   modifying `CR0`).
#[inline]
pub unsafe fn set_cr0(val: Cr0) {
    // SAFETY: Caller guarantees x86-64 CPL 0 execution, a legal CR0 value for
    // the active CPU mode, and exclusive CR0 control on this CPU. Omitting
    // `nomem`, `readonly`, and `preserves_flags` enforces a full compiler memory
    // barrier around the serializing `mov cr0` instruction and respects Intel
    // SDM Vol. 2B (OF/SF/ZF/AF/PF/CF undefined).
    unsafe {
        asm!("mov cr0, {}", in(reg) val.raw(), options(nostack));
    }
}

/// Reads the current logical processor's `CR3` register (`arch::cr3()`).
///
/// # Safety
/// - Must execute on an `x86_64` CPU at privilege level CPL 0 where `mov reg, cr3`
///   does not fault (`#GP`).
/// - The returned value reflects only the current logical processor; callers
///   relying on it remaining current must remain on the same CPU without
///   interfering address-space switches.
#[must_use]
#[inline]
pub unsafe fn cr3() -> Cr3 {
    let flags: u64;
    // SAFETY: Caller guarantees x86-64 CPL 0 execution where reading CR3 is
    // legal. Omitting `nomem`, `readonly`, `pure`, and `preserves_flags`
    // prevents reordering across CR3 changes and respects Intel SDM Vol. 2B.
    unsafe {
        asm!("mov {}, cr3", out(reg) flags, options(nostack));
    }
    Cr3::from_raw(flags)
}

/// Writes `val` to the current logical processor's `CR3` register (`arch::set_cr3()`).
///
/// The inline assembly intentionally omits `nomem` and `readonly` so the
/// compiler cannot reorder memory accesses across the address-space switch.
///
/// # Safety
/// - Must execute on an `x86_64` CPU at privilege level CPL 0 where `mov cr3, reg`
///   is permitted.
/// - `val` must encode a valid, live, properly aligned PML4 physical root (and
///   legal control/PCID/LAM bits for the active CPU mode) that maps currently
///   executing code, active stack, accessed static/heap memory, and any enabled
///   interrupt/exception handlers compatibly across the switch, remaining live
///   while installed in `CR3`.
/// - Caller must remain serialized on the current logical processor with no
///   conflicting concurrent or asynchronous `CR3` switches.
#[inline]
pub unsafe fn set_cr3(val: Cr3) {
    // SAFETY: Caller guarantees x86-64 CPL 0 execution and a valid, live target
    // CR3 mapping the active execution context. Omitting `nomem`, `readonly`,
    // and `preserves_flags` prevents memory reordering across the CR3 switch and
    // respects Intel SDM Vol. 2B.
    unsafe {
        asm!("mov cr3, {}", in(reg) val.raw(), options(nostack));
    }
}

/// Internal seam over `CR0` read/write primitives so host tests exercise the
/// exact same `disable_wp`, `WpGuard`, and protected write/fill core against a
/// mock `CR0` without introducing a fake production backend.
trait Cr0Ops {
    unsafe fn read_cr0(&self) -> Cr0;
    unsafe fn write_cr0(&self, val: Cr0);
}

struct HardwareCr0;

impl Cr0Ops for HardwareCr0 {
    #[inline]
    unsafe fn read_cr0(&self) -> Cr0 {
        // SAFETY: Forwarded from the caller's hardware CR0 contract.
        unsafe { cr0() }
    }

    #[inline]
    unsafe fn write_cr0(&self, val: Cr0) {
        // SAFETY: Forwarded from the caller's hardware CR0 contract.
        unsafe { set_cr0(val) }
    }
}

#[inline]
unsafe fn disable_wp_with<O: Cr0Ops>(ops: &O) -> Cr0 {
    // SAFETY: Caller upholds the CR0 read/write contract for `ops`.
    let orig_val = unsafe { ops.read_cr0() };
    let mut new_val = orig_val;
    new_val.set_write_protect(false);
    // SAFETY: Caller upholds the CR0 write contract for `ops`; only bit 16
    // (`WP`) is cleared while all other bits of `orig_val` are preserved.
    unsafe { ops.write_cr0(new_val) };
    orig_val
}

struct WpGuardCore<O: Cr0Ops> {
    ops: O,
    orig_val: Cr0,
    /// Inhibits `Send` and `Sync` so the guard cannot cross threads/CPUs.
    _not_send_sync: PhantomData<*mut ()>,
}

impl<O: Cr0Ops> WpGuardCore<O> {
    #[inline]
    unsafe fn new(ops: O) -> Self {
        // SAFETY: Caller upholds the `WpGuard` hardware/mock contract for `ops`.
        let orig_val = unsafe { disable_wp_with(&ops) };
        Self {
            ops,
            orig_val,
            _not_send_sync: PhantomData,
        }
    }

    #[must_use]
    #[inline]
    const fn orig_val(&self) -> Cr0 {
        self.orig_val
    }
}

impl<O: Cr0Ops> Drop for WpGuardCore<O> {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: Construction's unsafe contract guarantees that this guard
        // drops on the same logical processor, that `orig_val` remains legal to
        // restore, and that no interfering CR0 updates occurred outside LIFO
        // nested guards.
        unsafe {
            self.ops.write_cr0(self.orig_val);
        }
    }
}

/// Clears `CR0.WP` (bit 16) while preserving all other bits of `CR0`, returning
/// the original `CR0` value (`arch::disable_wp()`).
///
/// # Safety
/// - Must execute on an `x86_64` CPU at privilege level CPL 0 where reading and
///   writing `CR0` is permitted.
/// - Clearing `CR0.WP` must be legal for the active CPU configuration (e.g., not
///   incompatible with `CR4.CET`).
/// - Execution must remain on the same logical processor with no interfering
///   concurrent or asynchronous `CR0` updates between the read, the write, and
///   the caller's subsequent restoration via [`set_cr0`].
#[must_use]
#[inline]
pub unsafe fn disable_wp() -> Cr0 {
    // SAFETY: Caller upholds the `disable_wp` hardware contract.
    unsafe { disable_wp_with(&HardwareCr0) }
}

/// Scoped RAII guard that clears `CR0.WP` (bit 16) on construction and restores
/// the saved `CR0` value on [`Drop`].
///
/// Mechanical port of `arch::wp_guard` (`uefi-boot/src/arch/cpu.hpp:56-72`).
///
/// Intentionally non-`Copy`, non-`Clone`, `!Send`, and `!Sync` so the guard
/// cannot be duplicated or transferred to another thread/CPU.
#[must_use = "dropping WpGuard immediately restores CR0.WP before any protected write"]
pub struct WpGuard {
    inner: WpGuardCore<HardwareCr0>,
}

impl WpGuard {
    /// Clears `CR0.WP` (bit 16) and returns a guard that restores the original
    /// `CR0` value when dropped.
    ///
    /// # Safety
    /// - All [`disable_wp`] preconditions hold at construction time (`x86_64`
    ///   CPL 0 execution context, clearing `CR0.WP` is legal for the active CPU
    ///   mode, and no interfering `CR0` mutations occur).
    /// - Until this guard's [`Drop::drop`] completes:
    ///   - Execution must stay on the **same logical processor** (no CPU
    ///     migration; `WpGuard` is `!Send` and `!Sync`, and the caller must
    ///     also prevent firmware/OS migration across cores).
    ///   - No interfering `CR0` modifications may occur outside strictly LIFO
    ///     nested `WpGuard` scopes.
    ///   - Restoring `orig_val` on drop must remain legal for the active CPU mode.
    /// - Leaking the guard (e.g., via `core::mem::forget`) skips `Drop` and
    ///   leaves `CR0.WP` cleared; callers must ensure scoped LIFO drop.
    #[inline]
    pub unsafe fn new() -> Self {
        // SAFETY: Caller upholds the `WpGuard::new` hardware contract.
        Self {
            inner: unsafe { WpGuardCore::new(HardwareCr0) },
        }
    }

    /// Returns the original `CR0` value captured before clearing `CR0.WP`.
    #[must_use]
    #[inline]
    pub const fn orig_val(&self) -> Cr0 {
        self.inner.orig_val()
    }
}

impl fmt::Debug for WpGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WpGuard")
            .field("orig_val", &self.inner.orig_val())
            .finish()
    }
}

/// Shared `CR0.WP`-guarded ascending byte-copy core used by [`write_protected`]
/// and host/Miri tests.
///
/// Mirrors `cstd::crt::memcpy` (`uefi-boot/src/deps/cstd_crt.cpp:28-32`):
/// enters a `WpGuard` unconditionally, then copies `len` bytes strictly in
/// ascending order `0..len` (matching `__movsb` with `DF == 0`) via raw-pointer
/// volatile byte accesses so the compiler neither manufactures Rust references
/// over RO/live/overlapping bytes nor rewrites the loop into a non-overlapping
/// or whole-range `memmove` call.
#[inline]
unsafe fn write_protected_with<O: Cr0Ops>(ops: O, dst: *mut u8, src: *const u8, len: usize) {
    // SAFETY: Caller upholds the `WpGuard` hardware/mock contract for `ops`.
    let _guard = unsafe { WpGuardCore::new(ops) };

    let mut i = 0usize;
    while i < len {
        // SAFETY: For `len > 0`, caller guarantees `len <= isize::MAX as usize`,
        // non-wrapping ranges `[src, src + len)` and `[dst, dst + len)`, valid
        // initialized reads at `src.add(i)`, valid writes at `dst.add(i)` with
        // `CR0.WP` cleared, compatible raw provenance if ranges overlap, and no
        // racing accesses or conflicting Rust references.
        unsafe {
            let byte = ptr::read_volatile(src.add(i));
            ptr::write_volatile(dst.add(i), byte);
        }
        i += 1;
    }

    drop(_guard);
}

/// Shared `CR0.WP`-guarded ascending byte-fill core used by [`fill_protected`]
/// and host/Miri tests.
///
/// Mirrors `cstd::crt::memset` (`uefi-boot/src/deps/cstd_crt.cpp:34-38`):
/// enters a `WpGuard` unconditionally, then writes `value` to `len` bytes
/// strictly in ascending order `0..len` (matching `__stosb` with `DF == 0`) via
/// raw-pointer volatile byte stores.
#[inline]
unsafe fn fill_protected_with<O: Cr0Ops>(ops: O, dst: *mut u8, value: u8, len: usize) {
    // SAFETY: Caller upholds the `WpGuard` hardware/mock contract for `ops`.
    let _guard = unsafe { WpGuardCore::new(ops) };

    let mut i = 0usize;
    while i < len {
        // SAFETY: For `len > 0`, caller guarantees `len <= isize::MAX as usize`,
        // non-wrapping range `[dst, dst + len)`, valid writes at `dst.add(i)`
        // with `CR0.WP` cleared, and no racing accesses or conflicting Rust
        // references.
        unsafe {
            ptr::write_volatile(dst.add(i), value);
        }
        i += 1;
    }

    drop(_guard);
}

/// Copies `len` bytes from `src` to `dst` while `CR0.WP` (bit 16) is cleared via
/// [`WpGuard`], then restores the original `CR0` before returning.
///
/// Mandatory `PORTING.md` §5 #1 replacement for `cstd::crt::memcpy`
/// (`uefi-boot/src/deps/cstd_crt.cpp:28-32`) when patching read-only code or
/// data pages in `uefi-boot`.
///
/// Copies strictly in ascending byte order (`0..len`) via raw-pointer accesses,
/// matching reference `__movsb` with `DF == 0` (NOT whole-range `memmove`: if
/// `dst > src` and the ranges overlap, bytes written at lower offsets are read
/// by later iterations).
///
/// # Safety
/// - **Hardware / `CR0.WP` contract (always required, including `len == 0`):**
///   all [`WpGuard::new`] preconditions hold on the current `x86_64` CPL 0
///   logical processor.
/// - **Zero-length rule (`len == 0`):** neither `dst` nor `src` is dereferenced
///   (they may be null or dangling), while `WpGuard` still reads, clears
///   `CR0.WP`, and restores `CR0`.
/// - **Non-zero range contract (`len > 0`):**
///   - `len <= isize::MAX as usize`, and neither `[dst, dst + len)` nor
///     `[src, src + len)` wraps the address space.
///   - `[src, src + len)` must be valid for reads of `len` contiguous
///     **initialized** bytes with valid read provenance.
///   - `[dst, dst + len)` must be valid for writes of `len` contiguous bytes
///     once `CR0.WP` is cleared (mapped present memory with write provenance;
///     page-table read-only protection is bypassed by `WpGuard`).
///   - Overlapping ranges are permitted only when `src` and `dst` carry
///     compatible raw-pointer provenance over the shared allocation/mapping
///     (never writing through `dst` over bytes whose `src` pointer was derived
///     from an immutable `&[u8]` borrow).
///   - No active Rust references (`&` or `&mut`) or concurrent CPU/DMA accesses
///     may race with `[src, src + len)` or `[dst, dst + len)` during the call.
#[inline]
pub unsafe fn write_protected(dst: *mut u8, src: *const u8, len: usize) {
    // SAFETY: Caller upholds all `write_protected` hardware and memory contracts.
    unsafe { write_protected_with(HardwareCr0, dst, src, len) }
}

/// Fills `len` bytes starting at `dst` with `value` while `CR0.WP` (bit 16) is
/// cleared via [`WpGuard`], then restores the original `CR0` before returning.
///
/// Guarded convenience counterpart to `cstd::crt::memset`
/// (`uefi-boot/src/deps/cstd_crt.cpp:34-38`), writing strictly in ascending
/// byte order (`0..len`) via raw-pointer accesses (matching `__stosb` with
/// `DF == 0`).
///
/// # Safety
/// - **Hardware / `CR0.WP` contract (always required, including `len == 0`):**
///   all [`WpGuard::new`] preconditions hold on the current `x86_64` CPL 0
///   logical processor.
/// - **Zero-length rule (`len == 0`):** `dst` is never dereferenced (it may be
///   null or dangling), while `WpGuard` still reads, clears `CR0.WP`, and
///   restores `CR0`.
/// - **Non-zero range contract (`len > 0`):**
///   - `len <= isize::MAX as usize`, and `[dst, dst + len)` does not wrap the
///     address space.
///   - `[dst, dst + len)` must be valid for writes of `len` contiguous bytes
///     once `CR0.WP` is cleared (mapped present memory with write provenance).
///   - No active Rust references (`&` or `&mut`) or concurrent CPU/DMA accesses
///     may race with `[dst, dst + len)` during the call.
#[inline]
pub unsafe fn fill_protected(dst: *mut u8, value: u8, len: usize) {
    // SAFETY: Caller upholds all `fill_protected` hardware and memory contracts.
    unsafe { fill_protected_with(HardwareCr0, dst, value, len) }
}

// Compile-time layout, constant, and const-API pins.
const _: () = {
    assert!(size_of::<PhysAddr>() == 8);
    assert!(align_of::<PhysAddr>() == 8);

    assert!(size_of::<VirtAddr>() == 8);
    assert!(align_of::<VirtAddr>() == 8);
    assert!(offset_of!(VirtAddr, 0) == 0);
    assert!(size_of::<VirtAddr>() == size_of::<*mut c_void>());
    assert!(align_of::<VirtAddr>() == align_of::<*mut c_void>());

    assert!(size_of::<WpGuard>() == 8);
    assert!(align_of::<WpGuard>() == 8);
    assert!(needs_drop::<WpGuard>());

    assert!(PAGE_SIZE == 4096);
    assert!(PAGE_MASK == 4095);
    assert!(PAGE_SHIFT == 12);
    assert!(PTE_COUNT == 512);
    assert!(PAGE_MASK == PAGE_SIZE - 1);
    assert!((1usize << PAGE_SHIFT) == PAGE_SIZE);
    assert!(PTE_COUNT * size_of::<u64>() == PAGE_SIZE);

    let mut va = VirtAddr::new();
    va.set_off(0xABC);
    va.set_pte(0x155);
    va.set_pde(0x0AA);
    va.set_pdpte(0x133);
    va.set_pml4e(0x0FF);
    va.set_reserved(0xCAFE);
    assert!(va.raw() == 0xCAFE_7FCC_D555_5ABC);
    assert!(va.off() == 0xABC);
    assert!(va.pte() == 0x155);
    assert!(va.pde() == 0x0AA);
    assert!(va.pdpte() == 0x133);
    assert!(va.pml4e() == 0x0FF);
    assert!(va.reserved() == 0xCAFE);
};

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::panic::{AssertUnwindSafe, catch_unwind};
    use self::std::vec::Vec;
    use super::*;
    use core::cell::{RefCell, UnsafeCell};

    const CR0_WP_BIT: u64 = 0x0001_0000;
    const CR0_LONG_MODE_WP_SET: u64 = 0x8005_0033;
    const CR0_LONG_MODE_WP_CLEAR: u64 = 0x8004_0033;

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Cr0Event {
        Read(u64),
        Write {
            val: u64,
            watched_bytes: Option<Vec<u8>>,
        },
        Op(&'static str),
    }

    struct MockCr0Inner {
        current: Cr0,
        events: Vec<Cr0Event>,
        watch: Option<(*const u8, usize)>,
    }

    struct MockCr0State {
        inner: RefCell<MockCr0Inner>,
    }

    impl MockCr0State {
        fn new(initial: Cr0) -> Self {
            Self {
                inner: RefCell::new(MockCr0Inner {
                    current: initial,
                    events: Vec::new(),
                    watch: None,
                }),
            }
        }

        /// Registers a raw buffer slice to be snapshotted on every `write_cr0`
        /// event so tests can prove memory mutations occur strictly after
        /// `CR0.WP` is cleared and strictly before `CR0` is restored.
        ///
        /// # Safety
        /// `ptr` must remain valid for reads of `len` initialized bytes (with
        /// compatible raw-pointer provenance and no conflicting Rust references)
        /// for every `write_cr0` observed while the watch is installed.
        unsafe fn with_watch(initial: Cr0, ptr: *const u8, len: usize) -> Self {
            Self {
                inner: RefCell::new(MockCr0Inner {
                    current: initial,
                    events: Vec::new(),
                    watch: Some((ptr, len)),
                }),
            }
        }

        fn ops(&self) -> MockCr0<'_> {
            MockCr0 { state: self }
        }

        fn current_cr0(&self) -> Cr0 {
            self.inner.borrow().current
        }

        fn record_op(&self, label: &'static str) {
            self.inner.borrow_mut().events.push(Cr0Event::Op(label));
        }

        fn events(&self) -> Vec<Cr0Event> {
            self.inner.borrow().events.clone()
        }
    }

    #[derive(Copy, Clone)]
    struct MockCr0<'a> {
        state: &'a MockCr0State,
    }

    impl Cr0Ops for MockCr0<'_> {
        unsafe fn read_cr0(&self) -> Cr0 {
            let mut inner = self.state.inner.borrow_mut();
            let val = inner.current;
            inner.events.push(Cr0Event::Read(val.raw()));
            val
        }

        unsafe fn write_cr0(&self, val: Cr0) {
            let mut inner = self.state.inner.borrow_mut();
            let watched_bytes = inner.watch.map(|(ptr, len)| {
                let mut snap = Vec::with_capacity(len);
                let mut i = 0usize;
                while i < len {
                    // SAFETY: `with_watch` contract guarantees `ptr.add(i)` is
                    // valid for raw reads with compatible provenance.
                    snap.push(unsafe { ptr::read(ptr.add(i)) });
                    i += 1;
                }
                snap
            });
            inner.current = val;
            inner.events.push(Cr0Event::Write {
                val: val.raw(),
                watched_bytes,
            });
        }
    }

    #[repr(align(8))]
    struct AlignedBacking<const N: usize>(UnsafeCell<[u8; N]>);

    impl<const N: usize> AlignedBacking<N> {
        const fn new(bytes: [u8; N]) -> Self {
            Self(UnsafeCell::new(bytes))
        }

        fn as_mut_ptr(&self) -> *mut u8 {
            self.0.get().cast::<u8>()
        }

        fn snapshot(&self) -> [u8; N] {
            let mut out = [0u8; N];
            let base = self.as_mut_ptr().cast_const();
            let mut i = 0usize;
            while i < N {
                // SAFETY: `self.0` is a live initialized `[u8; N]` accessed
                // solely through raw pointers derived from `UnsafeCell::get`.
                out[i] = unsafe { ptr::read(base.add(i)) };
                i += 1;
            }
            out
        }
    }

    #[test]
    fn layout_and_constants_match_reference_x86_64() {
        assert_eq!(size_of::<PhysAddr>(), 8);
        assert_eq!(align_of::<PhysAddr>(), 8);

        assert_eq!(size_of::<VirtAddr>(), 8);
        assert_eq!(align_of::<VirtAddr>(), 8);
        assert_eq!(offset_of!(VirtAddr, 0), 0);
        assert_eq!(size_of::<VirtAddr>(), size_of::<*mut c_void>());
        assert_eq!(align_of::<VirtAddr>(), align_of::<*mut c_void>());

        assert_eq!(size_of::<WpGuard>(), 8);
        assert_eq!(align_of::<WpGuard>(), 8);
        assert!(needs_drop::<WpGuard>());

        assert_eq!(PAGE_SIZE, 4096);
        assert_eq!(PAGE_MASK, 4095);
        assert_eq!(PAGE_SHIFT, 12);
        assert_eq!(PTE_COUNT, 512);
    }

    #[test]
    fn virt_addr_independent_literal_masks_and_goldens() {
        // Pin each individual field's exact bit position with independent literals.
        let mut off_only = VirtAddr::new();
        off_only.set_off(0x0FFF);
        assert_eq!(off_only.raw(), 0x0000_0000_0000_0FFF);
        assert_eq!(off_only.off(), 0x0FFF);
        assert_eq!(off_only.pte(), 0);
        assert_eq!(off_only.pde(), 0);
        assert_eq!(off_only.pdpte(), 0);
        assert_eq!(off_only.pml4e(), 0);
        assert_eq!(off_only.reserved(), 0);

        let mut pte_only = VirtAddr::new();
        pte_only.set_pte(0x01FF);
        assert_eq!(pte_only.raw(), 0x0000_0000_001F_F000);
        assert_eq!(pte_only.off(), 0);
        assert_eq!(pte_only.pte(), 0x01FF);
        assert_eq!(pte_only.pde(), 0);
        assert_eq!(pte_only.pdpte(), 0);
        assert_eq!(pte_only.pml4e(), 0);
        assert_eq!(pte_only.reserved(), 0);

        let mut pde_only = VirtAddr::new();
        pde_only.set_pde(0x01FF);
        assert_eq!(pde_only.raw(), 0x0000_0000_3FE0_0000);
        assert_eq!(pde_only.off(), 0);
        assert_eq!(pde_only.pte(), 0);
        assert_eq!(pde_only.pde(), 0x01FF);
        assert_eq!(pde_only.pdpte(), 0);
        assert_eq!(pde_only.pml4e(), 0);
        assert_eq!(pde_only.reserved(), 0);

        let mut pdpte_only = VirtAddr::new();
        pdpte_only.set_pdpte(0x01FF);
        assert_eq!(pdpte_only.raw(), 0x0000_007F_C000_0000);
        assert_eq!(pdpte_only.off(), 0);
        assert_eq!(pdpte_only.pte(), 0);
        assert_eq!(pdpte_only.pde(), 0);
        assert_eq!(pdpte_only.pdpte(), 0x01FF);
        assert_eq!(pdpte_only.pml4e(), 0);
        assert_eq!(pdpte_only.reserved(), 0);

        let mut pml4e_only = VirtAddr::new();
        pml4e_only.set_pml4e(0x01FF);
        assert_eq!(pml4e_only.raw(), 0x0000_FF80_0000_0000);
        assert_eq!(pml4e_only.off(), 0);
        assert_eq!(pml4e_only.pte(), 0);
        assert_eq!(pml4e_only.pde(), 0);
        assert_eq!(pml4e_only.pdpte(), 0);
        assert_eq!(pml4e_only.pml4e(), 0x01FF);
        assert_eq!(pml4e_only.reserved(), 0);

        let mut reserved_only = VirtAddr::new();
        reserved_only.set_reserved(0xFFFF);
        assert_eq!(reserved_only.raw(), 0xFFFF_0000_0000_0000);
        assert_eq!(reserved_only.off(), 0);
        assert_eq!(reserved_only.pte(), 0);
        assert_eq!(reserved_only.pde(), 0);
        assert_eq!(reserved_only.pdpte(), 0);
        assert_eq!(reserved_only.pml4e(), 0);
        assert_eq!(reserved_only.reserved(), 0xFFFF);

        // Full partition coverage with zero overlap.
        let masks = [
            off_only.raw(),
            pte_only.raw(),
            pde_only.raw(),
            pdpte_only.raw(),
            pml4e_only.raw(),
            reserved_only.raw(),
        ];
        let mut union = 0u64;
        for &m in &masks {
            assert_eq!(union & m, 0);
            union |= m;
        }
        assert_eq!(union, u64::MAX);

        // Asymmetric multi-field golden vector.
        let mut golden = VirtAddr::new();
        golden.set_off(0xABC);
        golden.set_pte(0x155);
        golden.set_pde(0x0AA);
        golden.set_pdpte(0x133);
        golden.set_pml4e(0x0FF);
        golden.set_reserved(0xCAFE);
        assert_eq!(golden.raw(), 0xCAFE_7FCC_D555_5ABC);
        assert_eq!(golden.off(), 0xABC);
        assert_eq!(golden.pte(), 0x155);
        assert_eq!(golden.pde(), 0x0AA);
        assert_eq!(golden.pdpte(), 0x133);
        assert_eq!(golden.pml4e(), 0x0FF);
        assert_eq!(golden.reserved(), 0xCAFE);

        // Identity-map PML4[255] golden (matches shared::identity_map).
        let mut id_base = VirtAddr::new();
        id_base.set_pml4e(255);
        assert_eq!(id_base.raw(), 0x0000_7F80_0000_0000);

        // Pointer address observation round-trip.
        let local: u64 = 0x1122_3344_5566_7788;
        let ptr: *const u64 = &raw const local;
        let va_ptr = VirtAddr::from_ptr(ptr);
        assert_eq!(va_ptr.raw(), ptr.addr() as u64);
        assert_eq!(va_ptr.off() % 8, 0);
        assert_eq!(
            (va_ptr.reserved() << 48)
                | (va_ptr.pml4e() << 39)
                | (va_ptr.pdpte() << 30)
                | (va_ptr.pde() << 21)
                | (va_ptr.pte() << 12)
                | va_ptr.off(),
            va_ptr.raw()
        );
    }

    #[test]
    fn virt_addr_setters_preserve_mixed_bits_idempotence_and_truncation() {
        type Getter = fn(VirtAddr) -> u64;
        type Setter = fn(&mut VirtAddr, u64);

        let fields: &[(u64, u32, u64, u64, Getter, Setter)] = &[
            (
                0x0000_0000_0000_0FFF,
                0,
                0x05A3,
                0x0C1E,
                VirtAddr::off,
                VirtAddr::set_off,
            ),
            (
                0x0000_0000_001F_F000,
                12,
                0x012B,
                0x00D4,
                VirtAddr::pte,
                VirtAddr::set_pte,
            ),
            (
                0x0000_0000_3FE0_0000,
                21,
                0x01A5,
                0x005A,
                VirtAddr::pde,
                VirtAddr::set_pde,
            ),
            (
                0x0000_007F_C000_0000,
                30,
                0x013C,
                0x00C3,
                VirtAddr::pdpte,
                VirtAddr::set_pdpte,
            ),
            (
                0x0000_FF80_0000_0000,
                39,
                0x0171,
                0x008E,
                VirtAddr::pml4e,
                VirtAddr::set_pml4e,
            ),
            (
                0xFFFF_0000_0000_0000,
                48,
                0xA55A,
                0x5AA5,
                VirtAddr::reserved,
                VirtAddr::set_reserved,
            ),
        ];

        let seeds = [
            0x0000_0000_0000_0000u64,
            u64::MAX,
            0xA5A5_5A5A_C3C3_3C3Cu64,
            0xBEEF_0000_0000_0000u64,
        ];

        for &seed in &seeds {
            for &(shifted_mask, shift, val_a, val_b, get, set) in fields {
                let unshifted_mask = shifted_mask >> shift;
                let outside = seed & !shifted_mask;

                let mut va = VirtAddr::from_raw(seed);

                // First mixed write: preserves every bit outside the field.
                set(&mut va, val_a);
                assert_eq!(va.raw() & !shifted_mask, outside);
                assert_eq!(get(va), val_a);
                assert_eq!(va.raw(), outside | (val_a << shift));

                // Repeated identical write: idempotent (catches XOR/toggle bugs).
                set(&mut va, val_a);
                assert_eq!(va.raw(), outside | (val_a << shift));
                assert_eq!(get(va), val_a);

                // Overwrite with complementary mixed pattern (catches OR-only bugs).
                set(&mut va, val_b);
                assert_eq!(va.raw() & !shifted_mask, outside);
                assert_eq!(get(va), val_b);
                assert_eq!(va.raw(), outside | (val_b << shift));

                // Clear to zero and repeat clear (catches already-clear toggles).
                set(&mut va, 0);
                assert_eq!(va.raw(), outside);
                assert_eq!(get(va), 0);
                set(&mut va, 0);
                assert_eq!(va.raw(), outside);
                assert_eq!(get(va), 0);

                // Oversized input `u64::MAX` truncates cleanly with no spillover.
                set(&mut va, u64::MAX);
                assert_eq!(va.raw() & !shifted_mask, outside);
                assert_eq!(get(va), unshifted_mask);
                assert_eq!(va.raw(), outside | shifted_mask);

                // Oversized input with upper garbage bits + low payload truncates to payload.
                let oversized = (!unshifted_mask) | val_a;
                set(&mut va, oversized);
                assert_eq!(va.raw() & !shifted_mask, outside);
                assert_eq!(get(va), val_a);
                assert_eq!(va.raw(), outside | (val_a << shift));
            }
        }

        // Trait round-trips.
        let def = VirtAddr::default();
        assert_eq!(def, VirtAddr::new());
        let from_raw = VirtAddr::from(0xFFFF_8000_1234_5678u64);
        assert_eq!(u64::from(from_raw), 0xFFFF_8000_1234_5678u64);
        let copied = from_raw;
        assert_eq!(copied, from_raw);
    }

    #[test]
    fn virt_addr_const_api_witnesses() {
        const fn build_va() -> VirtAddr {
            let mut va = VirtAddr::from_raw(0xFFFF_FFFF_FFFF_FFFF);
            va.set_off(0x123);
            va.set_pte(0x045);
            va.set_pde(0x067);
            va.set_pdpte(0x089);
            va.set_pml4e(0x0AB);
            va.set_reserved(0xCDEF);
            va
        }

        const VA: VirtAddr = build_va();
        const FIELDS: (u64, u64, u64, u64, u64, u64) = (
            VA.off(),
            VA.pte(),
            VA.pde(),
            VA.pdpte(),
            VA.pml4e(),
            VA.reserved(),
        );
        assert_eq!(FIELDS, (0x123, 0x045, 0x067, 0x089, 0x0AB, 0xCDEF));
        assert_eq!(VA.raw(), 0xCDEF_55A2_4CE4_5123);
    }

    #[test]
    fn wp_guard_is_non_copy_non_clone_not_send_not_sync() {
        trait FallbackSend {
            const IS_SEND: bool = false;
        }
        struct SendProbe<T: ?Sized> {
            _marker: PhantomData<T>,
        }
        impl<T: ?Sized> FallbackSend for SendProbe<T> {}
        impl<T: ?Sized + Send> SendProbe<T> {
            const IS_SEND: bool = true;
        }

        trait FallbackSync {
            const IS_SYNC: bool = false;
        }
        struct SyncProbe<T: ?Sized> {
            _marker: PhantomData<T>,
        }
        impl<T: ?Sized> FallbackSync for SyncProbe<T> {}
        impl<T: ?Sized + Sync> SyncProbe<T> {
            const IS_SYNC: bool = true;
        }

        trait FallbackCopy {
            const IS_COPY: bool = false;
        }
        struct CopyProbe<T: ?Sized> {
            _marker: PhantomData<T>,
        }
        impl<T: ?Sized> FallbackCopy for CopyProbe<T> {}
        impl<T: ?Sized + Copy> CopyProbe<T> {
            const IS_COPY: bool = true;
        }

        trait FallbackClone {
            const IS_CLONE: bool = false;
        }
        struct CloneProbe<T: ?Sized> {
            _marker: PhantomData<T>,
        }
        impl<T: ?Sized> FallbackClone for CloneProbe<T> {}
        impl<T: ?Sized + Clone> CloneProbe<T> {
            const IS_CLONE: bool = true;
        }

        // Positive controls prove the probes detect implemented traits.
        assert!(SendProbe::<VirtAddr>::IS_SEND);
        assert!(SyncProbe::<VirtAddr>::IS_SYNC);
        assert!(CopyProbe::<VirtAddr>::IS_COPY);
        assert!(CloneProbe::<VirtAddr>::IS_CLONE);

        // Negative controls prove the probes detect unimplemented traits.
        struct NonCopyNonClone;
        assert!(!SendProbe::<*mut ()>::IS_SEND);
        assert!(!SyncProbe::<*mut ()>::IS_SYNC);
        assert!(!CopyProbe::<NonCopyNonClone>::IS_COPY);
        assert!(!CloneProbe::<NonCopyNonClone>::IS_CLONE);

        // Actual assertions on WpGuard.
        assert!(!SendProbe::<WpGuard>::IS_SEND);
        assert!(!SyncProbe::<WpGuard>::IS_SYNC);
        assert!(!CopyProbe::<WpGuard>::IS_COPY);
        assert!(!CloneProbe::<WpGuard>::IS_CLONE);
    }

    #[test]
    fn disable_wp_and_wp_guard_preserve_all_other_cr0_bits_and_restore_order() {
        let vectors: &[(u64, u64)] = &[
            (CR0_LONG_MODE_WP_SET, CR0_LONG_MODE_WP_CLEAR),
            (u64::MAX, 0xFFFF_FFFF_FFFE_FFFF),
            (CR0_WP_BIT, 0x0000_0000_0000_0000),
            (CR0_LONG_MODE_WP_CLEAR, CR0_LONG_MODE_WP_CLEAR),
            (0x0000_0000_0000_0000, 0x0000_0000_0000_0000),
            (0xDEAD_BEEF_8005_0033, 0xDEAD_BEEF_8004_0033),
            (0xDEAD_BEEF_8004_0033, 0xDEAD_BEEF_8004_0033),
            (0xA55A_5AA5_C003_8015, 0xA55A_5AA5_C002_8015),
            (0xA55A_5AA5_C002_8015, 0xA55A_5AA5_C002_8015),
        ];

        for &(orig_raw, expected_cleared_raw) in vectors {
            // Exercise standalone `disable_wp_with`.
            let state = MockCr0State::new(Cr0::from_raw(orig_raw));
            let ops = state.ops();
            // SAFETY: Single-threaded mock CR0 state.
            let returned_orig = unsafe { disable_wp_with(&ops) };
            assert_eq!(returned_orig.raw(), orig_raw);
            assert_eq!(state.current_cr0().raw(), expected_cleared_raw);
            assert!(!state.current_cr0().write_protect());
            assert_eq!(
                state.current_cr0().raw() & !CR0_WP_BIT,
                orig_raw & !CR0_WP_BIT
            );
            assert_eq!(
                state.events(),
                [
                    Cr0Event::Read(orig_raw),
                    Cr0Event::Write {
                        val: expected_cleared_raw,
                        watched_bytes: None,
                    },
                ]
            );

            // Exercise `WpGuardCore` with explicit operation observation between
            // WP clear and drop restoration.
            let guard_state = MockCr0State::new(Cr0::from_raw(orig_raw));
            {
                // SAFETY: Single-threaded mock CR0 state.
                let guard = unsafe { WpGuardCore::new(guard_state.ops()) };
                assert_eq!(guard.orig_val().raw(), orig_raw);
                assert_eq!(guard_state.current_cr0().raw(), expected_cleared_raw);
                assert!(!guard_state.current_cr0().write_protect());
                guard_state.record_op("protected_region");
            }
            assert_eq!(guard_state.current_cr0().raw(), orig_raw);
            assert_eq!(
                guard_state.events(),
                [
                    Cr0Event::Read(orig_raw),
                    Cr0Event::Write {
                        val: expected_cleared_raw,
                        watched_bytes: None,
                    },
                    Cr0Event::Op("protected_region"),
                    Cr0Event::Write {
                        val: orig_raw,
                        watched_bytes: None,
                    },
                ]
            );
        }
    }

    #[test]
    fn wp_guard_nesting_lifo_keeps_wp_clear_until_outer_drops() {
        let state = MockCr0State::new(Cr0::from_raw(CR0_LONG_MODE_WP_SET));
        {
            // SAFETY: Single-threaded mock CR0 state.
            let outer = unsafe { WpGuardCore::new(state.ops()) };
            assert_eq!(outer.orig_val().raw(), CR0_LONG_MODE_WP_SET);
            assert_eq!(state.current_cr0().raw(), CR0_LONG_MODE_WP_CLEAR);
            state.record_op("outer_before_inner");

            {
                // SAFETY: Properly nested inner guard on same mock CR0 state.
                let inner = unsafe { WpGuardCore::new(state.ops()) };
                assert_eq!(inner.orig_val().raw(), CR0_LONG_MODE_WP_CLEAR);
                assert_eq!(state.current_cr0().raw(), CR0_LONG_MODE_WP_CLEAR);
                state.record_op("inner_body");
            }

            // Inner drop must restore CR0 with WP still clear for outer scope.
            assert_eq!(state.current_cr0().raw(), CR0_LONG_MODE_WP_CLEAR);
            assert!(!state.current_cr0().write_protect());
            state.record_op("outer_after_inner");
        }

        // Outer drop restores original CR0 with WP set.
        assert_eq!(state.current_cr0().raw(), CR0_LONG_MODE_WP_SET);
        assert!(state.current_cr0().write_protect());
        assert_eq!(
            state.events(),
            [
                Cr0Event::Read(CR0_LONG_MODE_WP_SET),
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_CLEAR,
                    watched_bytes: None,
                },
                Cr0Event::Op("outer_before_inner"),
                Cr0Event::Read(CR0_LONG_MODE_WP_CLEAR),
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_CLEAR,
                    watched_bytes: None,
                },
                Cr0Event::Op("inner_body"),
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_CLEAR,
                    watched_bytes: None,
                },
                Cr0Event::Op("outer_after_inner"),
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_SET,
                    watched_bytes: None,
                },
            ]
        );
    }

    #[test]
    fn wp_guard_restores_cr0_on_panic_unwind_single_and_nested() {
        // Single guard unwind.
        let single = MockCr0State::new(Cr0::from_raw(CR0_LONG_MODE_WP_SET));
        let res = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Single-threaded mock CR0 state.
            let _guard = unsafe { WpGuardCore::new(single.ops()) };
            assert_eq!(single.current_cr0().raw(), CR0_LONG_MODE_WP_CLEAR);
            single.record_op("before_single_panic");
            panic!("intentional single-guard unwind");
        }));
        assert!(res.is_err());
        assert_eq!(single.current_cr0().raw(), CR0_LONG_MODE_WP_SET);
        assert_eq!(
            single.events(),
            [
                Cr0Event::Read(CR0_LONG_MODE_WP_SET),
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_CLEAR,
                    watched_bytes: None,
                },
                Cr0Event::Op("before_single_panic"),
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_SET,
                    watched_bytes: None,
                },
            ]
        );

        // Nested guards unwind in LIFO order (inner restores WP=0, outer restores WP=1).
        let nested = MockCr0State::new(Cr0::from_raw(CR0_LONG_MODE_WP_SET));
        let res_nested = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Single-threaded mock CR0 state.
            let _outer = unsafe { WpGuardCore::new(nested.ops()) };
            nested.record_op("outer_entered");
            // SAFETY: Properly nested inner guard on same mock CR0 state.
            let _inner = unsafe { WpGuardCore::new(nested.ops()) };
            nested.record_op("inner_entered");
            panic!("intentional nested-guard unwind");
        }));
        assert!(res_nested.is_err());
        assert_eq!(nested.current_cr0().raw(), CR0_LONG_MODE_WP_SET);
        assert_eq!(
            nested.events(),
            [
                Cr0Event::Read(CR0_LONG_MODE_WP_SET),
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_CLEAR,
                    watched_bytes: None,
                },
                Cr0Event::Op("outer_entered"),
                Cr0Event::Read(CR0_LONG_MODE_WP_CLEAR),
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_CLEAR,
                    watched_bytes: None,
                },
                Cr0Event::Op("inner_entered"),
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_CLEAR,
                    watched_bytes: None,
                },
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_SET,
                    watched_bytes: None,
                },
            ]
        );
    }

    #[test]
    fn write_protected_orders_cr0_around_copy_and_preserves_adjacent_bytes() {
        let initial_dst = [0xCCu8; 32];
        let dst_backing = AlignedBacking::new(initial_dst);
        // 14-byte jump-thunk shaped payload copied at an unaligned offset (+5).
        let src_bytes: [u8; 14] = [
            0x68, 0xEF, 0xCD, 0xAB, 0x89, 0xC7, 0x44, 0x24, 0x04, 0x67, 0x45, 0x23, 0x01, 0xC3,
        ];
        let src_backing = AlignedBacking::new(src_bytes);

        let dst_base = dst_backing.as_mut_ptr();
        let src_base = src_backing.as_mut_ptr().cast_const();

        // SAFETY: `dst_base` points to live initialized `AlignedBacking<32>`
        // accessed strictly through raw pointers derived from `UnsafeCell::get`.
        let state = unsafe {
            MockCr0State::with_watch(
                Cr0::from_raw(CR0_LONG_MODE_WP_SET),
                dst_base.cast_const(),
                32,
            )
        };

        // SAFETY: Disjoint valid buffers; mock CR0 state is single-threaded.
        let (): () = unsafe {
            write_protected_with(state.ops(), dst_base.add(5), src_base, src_bytes.len())
        };

        let mut expected_dst = initial_dst;
        expected_dst[5..19].copy_from_slice(&src_bytes);

        assert_eq!(dst_backing.snapshot(), expected_dst);
        assert_eq!(src_backing.snapshot(), src_bytes);
        assert_eq!(state.current_cr0().raw(), CR0_LONG_MODE_WP_SET);

        // Non-vacuous ordering witness:
        // - At `Write(WP_CLEAR)`, destination is STILL untouched (`initial_dst`).
        // - At `Write(WP_SET)`, destination ALREADY holds `expected_dst`.
        let events = state.events();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0], Cr0Event::Read(CR0_LONG_MODE_WP_SET));
        assert_eq!(
            events[1],
            Cr0Event::Write {
                val: CR0_LONG_MODE_WP_CLEAR,
                watched_bytes: Some(Vec::from(initial_dst)),
            }
        );
        assert_eq!(
            events[2],
            Cr0Event::Write {
                val: CR0_LONG_MODE_WP_SET,
                watched_bytes: Some(Vec::from(expected_dst)),
            }
        );

        // Already-clear WP control: copy still succeeds and WP stays clear.
        let dst2 = AlignedBacking::new([0x55u8; 8]);
        let src2 = AlignedBacking::new([0x11, 0x22, 0x33, 0x44]);
        let state2 = MockCr0State::new(Cr0::from_raw(CR0_LONG_MODE_WP_CLEAR));
        // SAFETY: Disjoint valid buffers; single-threaded mock CR0 state.
        unsafe {
            write_protected_with(
                state2.ops(),
                dst2.as_mut_ptr().add(2),
                src2.as_mut_ptr().cast_const(),
                4,
            );
        }
        assert_eq!(
            dst2.snapshot(),
            [0x55, 0x55, 0x11, 0x22, 0x33, 0x44, 0x55, 0x55]
        );
        assert_eq!(src2.snapshot(), [0x11, 0x22, 0x33, 0x44]);
        assert_eq!(state2.current_cr0().raw(), CR0_LONG_MODE_WP_CLEAR);
    }

    #[test]
    fn write_protected_zero_length_leaves_buffers_untouched_and_allows_null() {
        let dst_backing = AlignedBacking::new([0xA1, 0xB2, 0xC3, 0xD4]);
        let src_backing = AlignedBacking::new([0x10, 0x20, 0x30, 0x40]);
        let state = MockCr0State::new(Cr0::from_raw(CR0_LONG_MODE_WP_SET));

        // SAFETY: `len == 0` performs zero dereferences; mock CR0 state is single-threaded.
        unsafe {
            write_protected_with(
                state.ops(),
                dst_backing.as_mut_ptr(),
                src_backing.as_mut_ptr().cast_const(),
                0,
            );
        }
        assert_eq!(dst_backing.snapshot(), [0xA1, 0xB2, 0xC3, 0xD4]);
        assert_eq!(src_backing.snapshot(), [0x10, 0x20, 0x30, 0x40]);
        assert_eq!(state.current_cr0().raw(), CR0_LONG_MODE_WP_SET);
        assert_eq!(
            state.events(),
            [
                Cr0Event::Read(CR0_LONG_MODE_WP_SET),
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_CLEAR,
                    watched_bytes: None,
                },
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_SET,
                    watched_bytes: None,
                },
            ]
        );

        // Null pointers are valid when `len == 0` (verified under Miri).
        let null_state = MockCr0State::new(Cr0::from_raw(CR0_LONG_MODE_WP_SET));
        // SAFETY: `len == 0` performs zero memory accesses; mock CR0 state is single-threaded.
        unsafe {
            write_protected_with(null_state.ops(), ptr::null_mut(), ptr::null(), 0);
        }
        assert_eq!(null_state.current_cr0().raw(), CR0_LONG_MODE_WP_SET);
        assert_eq!(
            null_state.events(),
            [
                Cr0Event::Read(CR0_LONG_MODE_WP_SET),
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_CLEAR,
                    watched_bytes: None,
                },
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_SET,
                    watched_bytes: None,
                },
            ]
        );
    }

    #[test]
    fn write_protected_overlap_matches_ascending_movsb_not_memmove() {
        // Case 1: identical address (`dst == src`) preserves all bytes and guard sentinels.
        let same_init = [0xAA, 0x10, 0x21, 0x32, 0x43, 0xBB];
        let same_buf = AlignedBacking::new(same_init);
        let same_base = same_buf.as_mut_ptr();
        let same_state = MockCr0State::new(Cr0::from_raw(CR0_LONG_MODE_WP_SET));
        // SAFETY: Both pointers share raw provenance from `same_buf`; single-threaded mock CR0.
        unsafe {
            write_protected_with(
                same_state.ops(),
                same_base.add(1),
                same_base.add(1).cast_const(),
                4,
            );
        }
        assert_eq!(same_buf.snapshot(), same_init);
        assert_eq!(same_state.current_cr0().raw(), CR0_LONG_MODE_WP_SET);

        // Case 2: left overlap (`dst < src`) shifts bytes down in ascending order.
        let left_init = [0xAA, 0x01, 0x02, 0x03, 0x04, 0x05, 0xBB];
        let left_buf = AlignedBacking::new(left_init);
        let left_base = left_buf.as_mut_ptr();
        // SAFETY: `left_base` stays valid across mock CR0 watch reads.
        let left_state = unsafe {
            MockCr0State::with_watch(
                Cr0::from_raw(CR0_LONG_MODE_WP_SET),
                left_base.cast_const(),
                left_init.len(),
            )
        };
        // SAFETY: Shared raw provenance from `left_buf`; valid in-bounds 4-byte overlap.
        unsafe {
            write_protected_with(
                left_state.ops(),
                left_base.add(1),
                left_base.add(2).cast_const(),
                4,
            );
        }
        let left_expected = [0xAA, 0x02, 0x03, 0x04, 0x05, 0x05, 0xBB];
        assert_eq!(left_buf.snapshot(), left_expected);
        assert_eq!(
            left_state.events()[1],
            Cr0Event::Write {
                val: CR0_LONG_MODE_WP_CLEAR,
                watched_bytes: Some(Vec::from(left_init)),
            }
        );
        assert_eq!(
            left_state.events()[2],
            Cr0Event::Write {
                val: CR0_LONG_MODE_WP_SET,
                watched_bytes: Some(Vec::from(left_expected)),
            }
        );

        // Case 3a: right overlap (`dst > src`, stride 1) — distinguishes ascending
        // `__movsb` (`DF == 0`) from whole-range `memmove`.
        // `memmove` would yield `[0xAA, 0x11, 0x11, 0x22, 0x33, 0x44, 0xBB]`.
        let right1_init = [0xAA, 0x11, 0x22, 0x33, 0x44, 0x55, 0xBB];
        let right1_buf = AlignedBacking::new(right1_init);
        let right1_base = right1_buf.as_mut_ptr();
        let right1_state = MockCr0State::new(Cr0::from_raw(CR0_LONG_MODE_WP_SET));
        // SAFETY: Shared raw provenance from `right1_buf`; valid in-bounds 4-byte overlap.
        unsafe {
            write_protected_with(
                right1_state.ops(),
                right1_base.add(2),
                right1_base.add(1).cast_const(),
                4,
            );
        }
        assert_eq!(
            right1_buf.snapshot(),
            [0xAA, 0x11, 0x11, 0x11, 0x11, 0x11, 0xBB]
        );
        assert_eq!(right1_state.current_cr0().raw(), CR0_LONG_MODE_WP_SET);

        // Case 3b: right overlap (`dst > src`, stride 2) repeats the 2-byte prefix.
        // `memmove` would yield `[0xAA, 0x11, 0x22, 0x11, 0x22, 0x33, 0x44, 0xBB]`.
        let right2_init = [0xAA, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0xBB];
        let right2_buf = AlignedBacking::new(right2_init);
        let right2_base = right2_buf.as_mut_ptr();
        let right2_state = MockCr0State::new(Cr0::from_raw(CR0_LONG_MODE_WP_SET));
        // SAFETY: Shared raw provenance from `right2_buf`; valid in-bounds 4-byte overlap.
        unsafe {
            write_protected_with(
                right2_state.ops(),
                right2_base.add(3),
                right2_base.add(1).cast_const(),
                4,
            );
        }
        assert_eq!(
            right2_buf.snapshot(),
            [0xAA, 0x11, 0x22, 0x11, 0x22, 0x11, 0x22, 0xBB]
        );
        assert_eq!(right2_state.current_cr0().raw(), CR0_LONG_MODE_WP_SET);
    }

    #[test]
    fn fill_protected_orders_cr0_handles_zero_and_preserves_adjacent_bytes() {
        let initial = [0xEEu8; 24];
        let buf = AlignedBacking::new(initial);
        let base = buf.as_mut_ptr();

        // SAFETY: `base` points to live initialized `AlignedBacking<24>`
        // accessed strictly through raw pointers derived from `UnsafeCell::get`.
        let state = unsafe {
            MockCr0State::with_watch(
                Cr0::from_raw(CR0_LONG_MODE_WP_SET),
                base.cast_const(),
                initial.len(),
            )
        };

        // SAFETY: Valid in-bounds slice `[4..17]`; single-threaded mock CR0 state.
        let (): () = unsafe { fill_protected_with(state.ops(), base.add(4), 0x90, 13) };

        let mut expected = initial;
        expected[4..17].fill(0x90);
        assert_eq!(buf.snapshot(), expected);
        assert_eq!(state.current_cr0().raw(), CR0_LONG_MODE_WP_SET);
        assert_eq!(
            state.events(),
            [
                Cr0Event::Read(CR0_LONG_MODE_WP_SET),
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_CLEAR,
                    watched_bytes: Some(Vec::from(initial)),
                },
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_SET,
                    watched_bytes: Some(Vec::from(expected)),
                },
            ]
        );

        // Zero-byte fill (`0x00`) and all-ones fill (`0xFF`) preserve adjacent bytes
        // and already-clear WP stays clear on restore.
        let zbuf = AlignedBacking::new([0xAA, 0xBB, 0xCC, 0xDD, 0xEE]);
        let zstate = MockCr0State::new(Cr0::from_raw(CR0_LONG_MODE_WP_SET));
        // SAFETY: Valid in-bounds range `[1..4]`; single-threaded mock CR0 state.
        unsafe {
            fill_protected_with(zstate.ops(), zbuf.as_mut_ptr().add(1), 0x00, 3);
        }
        assert_eq!(zbuf.snapshot(), [0xAA, 0x00, 0x00, 0x00, 0xEE]);
        assert_eq!(zstate.current_cr0().raw(), CR0_LONG_MODE_WP_SET);

        let fstate = MockCr0State::new(Cr0::from_raw(CR0_LONG_MODE_WP_CLEAR));
        // SAFETY: Valid in-bounds range `[2..4]`; single-threaded mock CR0 state.
        unsafe {
            fill_protected_with(fstate.ops(), zbuf.as_mut_ptr().add(2), 0xFF, 2);
        }
        assert_eq!(zbuf.snapshot(), [0xAA, 0x00, 0xFF, 0xFF, 0xEE]);
        assert_eq!(fstate.current_cr0().raw(), CR0_LONG_MODE_WP_CLEAR);

        // Zero-length fill leaves live buffer unchanged and accepts null pointer.
        let zero_len_state = MockCr0State::new(Cr0::from_raw(CR0_LONG_MODE_WP_SET));
        // SAFETY: `len == 0` performs zero dereferences; single-threaded mock CR0 state.
        unsafe {
            fill_protected_with(zero_len_state.ops(), zbuf.as_mut_ptr(), 0x55, 0);
        }
        assert_eq!(zbuf.snapshot(), [0xAA, 0x00, 0xFF, 0xFF, 0xEE]);
        assert_eq!(zero_len_state.current_cr0().raw(), CR0_LONG_MODE_WP_SET);

        let null_state = MockCr0State::new(Cr0::from_raw(CR0_LONG_MODE_WP_SET));
        // SAFETY: `len == 0` performs zero dereferences; single-threaded mock CR0 state.
        unsafe {
            fill_protected_with(null_state.ops(), ptr::null_mut(), 0xFF, 0);
        }
        assert_eq!(null_state.current_cr0().raw(), CR0_LONG_MODE_WP_SET);
        assert_eq!(
            null_state.events(),
            [
                Cr0Event::Read(CR0_LONG_MODE_WP_SET),
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_CLEAR,
                    watched_bytes: None,
                },
                Cr0Event::Write {
                    val: CR0_LONG_MODE_WP_SET,
                    watched_bytes: None,
                },
            ]
        );
    }
}
