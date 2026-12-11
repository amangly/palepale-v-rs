//! Local APIC controller supporting both xAPIC (MMIO) and x2APIC (MSR) modes.
//!
//! Reference sources:
//! - `reference-hyper-reV/vendor/apic/src/apic.h`
//! - `reference-hyper-reV/vendor/apic/src/apic.cpp`

use core::mem::size_of;

use crate::intrin;
use crate::regs::{
    APIC_ID_REG, BASE_MSR, Base, CURRENT_COUNT_REG, Cpuid01, DEFAULT_APIC_PFN, DIVIDE_CONFIG_REG,
    DivideConfig, EOI_REG, Field, ICR_REG, INITIAL_COUNT_REG, Icr, IcrDeliveryMode,
    IcrDestinationMode, IcrDestinationShorthand, IcrLevel, IcrLow, IcrTriggerMode, LVT_LINT0_REG,
    LVT_LINT1_REG, LVT_TIMER_REG, LvtDeliveryMode, LvtLint, LvtPinPolarity, LvtTimer,
    LvtTriggerMode, SVR_ENABLE_BIT, SVR_REG, TimerDivide, TimerMode,
};

/// Internal hardware bus abstraction enabling zero-overhead production execution
/// (`HardwareIo`) and deterministic ordered recording in unit/Miri tests.
pub(crate) trait ApicIo {
    /// Reads a 32-bit xAPIC MMIO register at `base + offset` with volatile semantics.
    ///
    /// # Safety
    /// `base` must be non-null, `offset` must satisfy `offset < 0x1000 && offset % 4 == 0`,
    /// and `base.add(offset as usize)` must point to a valid, 4-byte-aligned 32-bit MMIO
    /// register (or live single-threaded test backing without conflicting Rust references).
    unsafe fn mmio_read32(&self, base: *mut u8, offset: u16) -> u32;

    /// Writes a 32-bit xAPIC MMIO register at `base + offset` with volatile semantics.
    ///
    /// # Safety
    /// `base` must be non-null, `offset` must satisfy `offset < 0x1000 && offset % 4 == 0`,
    /// and `base.add(offset as usize)` must point to a valid, 4-byte-aligned 32-bit MMIO
    /// register (or live single-threaded test backing without conflicting Rust references).
    unsafe fn mmio_write32(&self, base: *mut u8, offset: u16, value: u32);

    /// Reads a 64-bit MSR.
    ///
    /// # Safety
    /// Caller must be privileged to read `msr` in the current CPU/APIC operating mode.
    unsafe fn rdmsr(&self, msr: u32) -> u64;

    /// Writes a 64-bit MSR.
    ///
    /// # Safety
    /// Caller must be privileged to write `msr` with `value` in the current CPU/APIC mode.
    unsafe fn wrmsr(&self, msr: u32, value: u64);

    /// Executes `CPUID` leaf `0x01`.
    fn cpuid_01(&self) -> Cpuid01;
}

/// Zero-sized production hardware I/O backend using volatile MMIO and x86-64 intrinsics.
pub(crate) struct HardwareIo;

impl ApicIo for HardwareIo {
    #[inline]
    unsafe fn mmio_read32(&self, base: *mut u8, offset: u16) -> u32 {
        debug_assert!(offset < 0x1000 && (offset & 0x3) == 0);
        // SAFETY: Caller guarantees `base` is non-null, `offset < 0x1000` is 4-byte aligned,
        // and `base + offset` is a valid 4-byte-aligned 32-bit MMIO register or live test word.
        unsafe { core::ptr::read_volatile(base.add(offset as usize).cast::<u32>()) }
    }

    #[inline]
    unsafe fn mmio_write32(&self, base: *mut u8, offset: u16, value: u32) {
        debug_assert!(offset < 0x1000 && (offset & 0x3) == 0);
        // SAFETY: Caller guarantees `base` is non-null, `offset < 0x1000` is 4-byte aligned,
        // and `base + offset` is a valid 4-byte-aligned 32-bit MMIO register or live test word.
        unsafe { core::ptr::write_volatile(base.add(offset as usize).cast::<u32>(), value) }
    }

    #[inline]
    unsafe fn rdmsr(&self, msr: u32) -> u64 {
        // SAFETY: Caller guarantees Ring 0 / VMX-root execution and valid readable MSR index.
        unsafe { intrin::rdmsr(msr) }
    }

    #[inline]
    unsafe fn wrmsr(&self, msr: u32, value: u64) {
        // SAFETY: Caller guarantees Ring 0 / VMX-root execution and valid writable MSR/value.
        unsafe { intrin::wrmsr(msr, value) }
    }

    #[inline]
    fn cpuid_01(&self) -> Cpuid01 {
        intrin::cpuid_01()
    }
}

/// Memory-mapped xAPIC controller (`mapped_base` points to the 4 KiB local APIC MMIO page).
///
/// All methods that dereference `mapped_base` are `unsafe` and require the caller to
/// uphold mapping validity, aliasing, mode, and same-CPU interrupt/reentrancy invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XApic {
    mapped_base: *mut u8,
}

// SAFETY: `XApic` stores only an immutable raw pointer value; no safe method dereferences
// `mapped_base`. On hardware, each CPU's xAPIC MMIO accesses target its own local APIC bank,
// and every `unsafe` MMIO method requires callers to uphold mapping validity and non-racing
// access invariants.
unsafe impl Send for XApic {}

// SAFETY: `XApic` stores only an immutable raw pointer value; no safe method dereferences
// `mapped_base`. Concurrent vCPU access to hardware xAPIC MMIO uses volatile 32-bit raw
// pointer operations without Rust `&mut` aliasing, and callers of `unsafe` MMIO methods must
// ensure single-threaded non-aliasing access for any non-hardware test backing.
unsafe impl Sync for XApic {}

impl XApic {
    /// Creates an `XApic` controller from an already-mapped APIC MMIO base pointer.
    ///
    /// # Safety
    /// Either `mapped_base` is null (in which case MMIO reads return `0` and writes are
    /// no-ops), or:
    /// - `mapped_base` is 4-byte aligned (4 KiB-aligned for architectural xAPIC MMIO) and
    ///   points to a valid 4 KiB (`0x1000`-byte) local APIC MMIO mapping — or, in strictly
    ///   single-threaded tests, a live 4 KiB backing allocation accessed exclusively through
    ///   raw pointers with no conflicting Rust references — that remains valid for every
    ///   MMIO operation performed through this `XApic` or any `Copy` of it.
    ///
    /// ```compile_fail,E0133
    /// use apic::XApic;
    /// let _xapic = XApic::from_mapped_base(core::ptr::null_mut());
    /// ```
    #[inline]
    pub const unsafe fn from_mapped_base(mapped_base: *mut u8) -> Self {
        Self { mapped_base }
    }

    /// Creates an `XApic` controller by reading `IA32_APIC_BASE` and mapping its physical page.
    ///
    /// # Safety
    /// - Caller must execute at Ring 0 / VMX root where `rdmsr(0x1B)` (`IA32_APIC_BASE`) is valid.
    /// - If `IA32_APIC_BASE != 0` and `map_phys` returns a non-null pointer, that pointer must
    ///   satisfy the [`XApic::from_mapped_base`] safety contract.
    ///
    /// ```compile_fail,E0133
    /// use apic::XApic;
    /// let _xapic = XApic::new(|_| core::ptr::null_mut());
    /// ```
    pub unsafe fn new(map_phys: impl FnOnce(u64) -> *mut u8) -> Self {
        // SAFETY: Caller upholds Ring 0 privilege for `rdmsr(BASE_MSR)` and `map_phys` contract.
        unsafe { Self::new_with_io(&HardwareIo, map_phys) }
    }

    pub(crate) unsafe fn new_with_io(
        io: &impl ApicIo,
        map_phys: impl FnOnce(u64) -> *mut u8,
    ) -> Self {
        // SAFETY: Caller guarantees `io.rdmsr(BASE_MSR)` is valid.
        let apic_base = unsafe { Controller::read_apic_base_with_io(io) };
        let mapped_base = if apic_base.raw() != 0 {
            map_phys(apic_base.apic_physical_address())
        } else {
            core::ptr::null_mut()
        };
        Self { mapped_base }
    }

    /// Returns the mapped MMIO base pointer (may be null if `IA32_APIC_BASE` was zero).
    #[inline]
    pub const fn mapped_base(&self) -> *mut u8 {
        self.mapped_base
    }

    #[inline]
    unsafe fn do_read_with_io(&self, io: &impl ApicIo, offset: u16) -> u32 {
        if self.mapped_base.is_null() {
            return 0;
        }
        // SAFETY: `mapped_base` is non-null; caller guarantees `offset < 0x1000` is 4-byte
        // aligned and `mapped_base` satisfies the `XApic` mapping/aliasing contract for `io`.
        unsafe { io.mmio_read32(self.mapped_base, offset) }
    }

    #[inline]
    unsafe fn do_write_with_io(&self, io: &impl ApicIo, offset: u16, value: u32) {
        if !self.mapped_base.is_null() {
            // SAFETY: `mapped_base` is non-null; caller guarantees `offset < 0x1000` is 4-byte
            // aligned and `mapped_base` satisfies the `XApic` mapping/aliasing contract for `io`.
            unsafe { io.mmio_write32(self.mapped_base, offset, value) }
        }
    }

    /// Writes the Interrupt Command Register (`ICR_HIGH` at `+0x310` strictly BEFORE `ICR_LOW` at `+0x300`).
    ///
    /// # Safety
    /// - If `mapped_base` is non-null, it must remain valid per [`XApic::from_mapped_base`]
    ///   with no conflicting Rust references or data races.
    /// - On hardware: caller must execute at Ring 0 / VMX root with xAPIC mode active;
    ///   `command` must be a valid ICR encoding whose interrupt/NMI/SMI/INIT/SIPI side effects
    ///   are sound for the target CPU(s).
    /// - Same-CPU interrupt/reentrancy coordination: caller must prevent CPU migration and
    ///   same-CPU interrupt/NMI reentrancy between the `ICR_HIGH` and `ICR_LOW` writes.
    ///
    /// ```compile_fail,E0133
    /// use apic::{Icr, XApic};
    /// fn f(xapic: &XApic) {
    ///     xapic.write_icr(Icr::new());
    /// }
    /// ```
    #[inline]
    pub unsafe fn write_icr(&self, command: Icr) {
        // SAFETY: Caller upholds mapping, privilege, xAPIC mode, and reentrancy invariants.
        unsafe { self.write_icr_with_io(&HardwareIo, command) };
    }

    pub(crate) unsafe fn write_icr_with_io(&self, io: &impl ApicIo, command: Icr) {
        const XAPIC_ICR: u16 = ICR_REG.xapic();
        // Hardware triggers IPI/NMI delivery when ICR_LOW (+0x300) is written,
        // so ICR_HIGH (+0x310) MUST be written strictly first.
        // SAFETY: Both `0x310` and `0x300` are `< 0x1000` and 16-byte aligned; caller
        // upholds `mapped_base` validity and hardware/reentrancy preconditions.
        unsafe {
            self.do_write_with_io(io, XAPIC_ICR + 0x10, command.high().raw());
            self.do_write_with_io(io, XAPIC_ICR, command.low().raw());
        }
    }

    /// Sets the 8-bit xAPIC destination field (`ICR_HIGH[31:24]`), preserving bits `[23:0]`.
    #[inline]
    pub fn set_icr_longhand_destination(command: &mut Icr, destination: u32) {
        let mut high = command.high();
        high.set_xapic_destination((destination & 0xFF) as u8);
        command.set_high(high);
    }

    /// Dispatches an ICR template to an 8-bit xAPIC flat logical destination mask.
    ///
    /// Higher bits (`>= 8`) cannot be addressed by flat xAPIC hardware and are ignored.
    ///
    /// # Safety
    /// Same preconditions as [`XApic::write_icr`].
    #[inline]
    pub unsafe fn write_icr_to_mask(&self, command_template: Icr, apic_id_mask: u64) {
        // SAFETY: Caller upholds mapping, privilege, xAPIC mode, and reentrancy invariants.
        unsafe { self.write_icr_to_mask_with_io(&HardwareIo, command_template, apic_id_mask) };
    }

    pub(crate) unsafe fn write_icr_to_mask_with_io(
        &self,
        io: &impl ApicIo,
        mut command_template: Icr,
        apic_id_mask: u64,
    ) {
        let mut high = command_template.high();
        high.set_xapic_destination((apic_id_mask & 0xFF) as u8);
        command_template.set_high(high);
        // SAFETY: Caller upholds `write_icr_with_io` invariants.
        unsafe { self.write_icr_with_io(io, command_template) };
    }

    /// Returns the current processor's 8-bit initial xAPIC ID via `CPUID.01H:EBX[31:24]`.
    #[inline]
    pub fn current_apic_id(&self) -> u32 {
        self.current_apic_id_with_io(&HardwareIo)
    }

    pub(crate) fn current_apic_id_with_io(&self, io: &impl ApicIo) -> u32 {
        io.cpuid_01().initial_apic_id() as u32
    }

    /// Reads a 32-bit xAPIC MMIO register via `read_volatile`.
    ///
    /// # Safety
    /// - If `mapped_base` is non-null, it must remain valid per [`XApic::from_mapped_base`]
    ///   with no conflicting Rust references or data races.
    /// - On hardware: caller must execute at Ring 0 / VMX root with xAPIC mode active;
    ///   `reg` must name a valid readable xAPIC register offset; caller must coordinate
    ///   against same-CPU interrupt/NMI reentrancy for side-effecting or RMW sequences.
    ///
    /// ```compile_fail,E0133
    /// use apic::{CURRENT_COUNT_REG, XApic};
    /// fn f(xapic: &XApic) -> u32 {
    ///     xapic.read_register(CURRENT_COUNT_REG)
    /// }
    /// ```
    #[inline]
    pub unsafe fn read_register(&self, reg: Field) -> u32 {
        // SAFETY: Caller upholds mapping, privilege, mode, register, and reentrancy invariants.
        unsafe { self.read_register_with_io(&HardwareIo, reg) }
    }

    pub(crate) unsafe fn read_register_with_io(&self, io: &impl ApicIo, reg: Field) -> u32 {
        // SAFETY: `Field` guarantees `reg.xapic() < 0x1000` and 16-byte alignment; caller
        // upholds mapping/hardware invariants.
        unsafe { self.do_read_with_io(io, reg.xapic()) }
    }

    /// Writes a 32-bit xAPIC MMIO register via `write_volatile`.
    ///
    /// # Safety
    /// - If `mapped_base` is non-null, it must remain valid per [`XApic::from_mapped_base`]
    ///   with no conflicting Rust references or data races.
    /// - On hardware: caller must execute at Ring 0 / VMX root with xAPIC mode active;
    ///   `reg` must name a valid writable xAPIC register offset and `value` must be valid;
    ///   caller must ensure side effects and same-CPU interrupt/reentrancy coordination are sound.
    ///
    /// ```compile_fail,E0133
    /// use apic::{EOI_REG, XApic};
    /// fn f(xapic: &XApic) {
    ///     xapic.write_register(EOI_REG, 0);
    /// }
    /// ```
    #[inline]
    pub unsafe fn write_register(&self, reg: Field, value: u32) {
        // SAFETY: Caller upholds mapping, privilege, mode, register, and reentrancy invariants.
        unsafe { self.write_register_with_io(&HardwareIo, reg, value) };
    }

    pub(crate) unsafe fn write_register_with_io(&self, io: &impl ApicIo, reg: Field, value: u32) {
        // SAFETY: `Field` guarantees `reg.xapic() < 0x1000` and 16-byte alignment; caller
        // upholds mapping/hardware invariants.
        unsafe { self.do_write_with_io(io, reg.xapic(), value) };
    }
}

/// MSR-based x2APIC controller (inert zero-sized type; accesses per-CPU MSRs `0x800..=0x8FF`).
///
/// Constructing `X2Apic` performs no hardware I/O; every effectful register/MSR method
/// is `unsafe` and requires Ring 0 / VMX root privilege and active x2APIC mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct X2Apic;

impl X2Apic {
    #[inline]
    unsafe fn do_read_with_io(io: &impl ApicIo, msr: u32) -> u64 {
        // SAFETY: Caller guarantees Ring 0 / VMX-root privilege, active x2APIC mode,
        // and a valid readable x2APIC MSR index (`0x800..=0x8FF`).
        unsafe { io.rdmsr(msr) }
    }

    #[inline]
    unsafe fn do_write_with_io(io: &impl ApicIo, msr: u32, value: u64) {
        // SAFETY: Caller guarantees Ring 0 / VMX-root privilege, active x2APIC mode,
        // and a valid writable x2APIC MSR index/value (`0x800..=0x8FF`).
        unsafe { io.wrmsr(msr, value) }
    }

    /// Writes the full 64-bit x2APIC Interrupt Command Register (`MSR 0x830`) in a single `wrmsr`.
    ///
    /// # Safety
    /// - Caller must execute at Ring 0 / VMX root with the local APIC globally enabled in
    ///   x2APIC mode (`IA32_APIC_BASE[11:10] == 0b11`).
    /// - `command` must be a valid x2APIC ICR encoding whose interrupt/NMI/SMI/INIT/SIPI
    ///   delivery side effects are sound for the target CPU(s).
    /// - Caller must coordinate against conflicting same-CPU interrupt/NMI reentrancy.
    ///
    /// ```compile_fail,E0133
    /// use apic::{Icr, X2Apic};
    /// X2Apic.write_icr(Icr::new());
    /// ```
    #[inline]
    pub unsafe fn write_icr(&self, command: Icr) {
        // SAFETY: Caller upholds Ring 0 privilege, x2APIC mode, valid ICR, and reentrancy invariants.
        unsafe { self.write_icr_with_io(&HardwareIo, command) };
    }

    pub(crate) unsafe fn write_icr_with_io(&self, io: &impl ApicIo, command: Icr) {
        // SAFETY: `ICR_REG.x2apic() == 0x830`; caller upholds x2APIC hardware invariants.
        unsafe { Self::do_write_with_io(io, ICR_REG.x2apic(), command.raw()) };
    }

    /// Sets the 32-bit x2APIC destination field (`ICR_HIGH[31:0]`).
    #[inline]
    pub fn set_icr_longhand_destination(command: &mut Icr, destination: u32) {
        let mut high = command.high();
        high.set_x2apic_destination(destination);
        command.set_high(high);
    }

    /// Dispatches an ICR template across all non-empty 16-core x2APIC logical clusters in `apic_id_mask`.
    ///
    /// Intel SDM Vol. 3 §12.12.10.2:
    /// `LDR = (cluster_id << 16) | (1 << (apic_id & 0xF))`, `cluster_id = apic_id >> 4`.
    ///
    /// # Safety
    /// Same preconditions as [`X2Apic::write_icr`], plus caller must prevent CPU migration
    /// and conflicting same-CPU interrupt/NMI reentrancy across the multi-cluster write loop.
    #[inline]
    pub unsafe fn write_icr_to_mask(&self, command_template: Icr, apic_id_mask: u64) {
        // SAFETY: Caller upholds Ring 0 privilege, x2APIC mode, and reentrancy invariants.
        unsafe { self.write_icr_to_mask_with_io(&HardwareIo, command_template, apic_id_mask) };
    }

    pub(crate) unsafe fn write_icr_to_mask_with_io(
        &self,
        io: &impl ApicIo,
        mut command_template: Icr,
        apic_id_mask: u64,
    ) {
        let mut remaining_mask = apic_id_mask;
        let mut cluster_id: u32 = 0;

        while remaining_mask != 0 {
            let cluster_bits = (remaining_mask & 0xFFFF) as u32;
            if cluster_bits != 0 {
                let mut high = command_template.high();
                high.set_x2apic_destination((cluster_id << 16) | cluster_bits);
                command_template.set_high(high);
                // SAFETY: Caller upholds `write_icr_with_io` invariants.
                unsafe { self.write_icr_with_io(io, command_template) };
            }
            cluster_id += 1;
            remaining_mask >>= 16;
        }
    }

    /// Returns the current processor's full 32-bit x2APIC ID (`MSR 0x802`).
    ///
    /// # Safety
    /// Caller must execute at Ring 0 / VMX root with the local APIC globally enabled in
    /// x2APIC mode (`IA32_APIC_BASE[11:10] == 0b11`) so `rdmsr(0x802)` does not `#GP`.
    ///
    /// ```compile_fail,E0133
    /// use apic::X2Apic;
    /// let _id = X2Apic.current_apic_id();
    /// ```
    #[inline]
    pub unsafe fn current_apic_id(&self) -> u32 {
        // SAFETY: Caller upholds Ring 0 privilege and active x2APIC mode.
        unsafe { self.current_apic_id_with_io(&HardwareIo) }
    }

    pub(crate) unsafe fn current_apic_id_with_io(&self, io: &impl ApicIo) -> u32 {
        // SAFETY: `APIC_ID_REG.x2apic() == 0x802`; caller upholds x2APIC hardware invariants.
        unsafe { Self::do_read_with_io(io, APIC_ID_REG.x2apic()) as u32 }
    }

    /// Reads a 32-bit x2APIC register via `rdmsr`.
    ///
    /// # Safety
    /// - Caller must execute at Ring 0 / VMX root with the local APIC globally enabled in
    ///   x2APIC mode (`IA32_APIC_BASE[11:10] == 0b11`).
    /// - `reg` must map to a valid, readable x2APIC MSR (reading write-only or reserved
    ///   x2APIC MSRs such as EOI raises `#GP`).
    /// - Caller must coordinate against same-CPU interrupt/NMI reentrancy when needed.
    ///
    /// ```compile_fail,E0133
    /// use apic::{CURRENT_COUNT_REG, X2Apic};
    /// let _ = X2Apic.read_register(CURRENT_COUNT_REG);
    /// ```
    #[inline]
    pub unsafe fn read_register(&self, reg: Field) -> u32 {
        // SAFETY: Caller upholds Ring 0 privilege, x2APIC mode, and readable MSR invariants.
        unsafe { self.read_register_with_io(&HardwareIo, reg) }
    }

    pub(crate) unsafe fn read_register_with_io(&self, io: &impl ApicIo, reg: Field) -> u32 {
        // SAFETY: `Field` restricts `reg.x2apic()` to `0x800..=0x8FF`; caller guarantees
        // `reg` is readable in active x2APIC mode.
        unsafe { Self::do_read_with_io(io, reg.x2apic()) as u32 }
    }

    /// Writes a 32-bit x2APIC register via `wrmsr` (zero-extended to 64 bits).
    ///
    /// # Safety
    /// - Caller must execute at Ring 0 / VMX root with the local APIC globally enabled in
    ///   x2APIC mode (`IA32_APIC_BASE[11:10] == 0b11`).
    /// - `reg` must map to a valid, writable x2APIC MSR and `value` must satisfy architectural
    ///   reserved-bit rules (e.g., EOI requires `0`).
    /// - Caller must ensure side effects and same-CPU interrupt/reentrancy coordination are sound.
    ///
    /// ```compile_fail,E0133
    /// use apic::{EOI_REG, X2Apic};
    /// X2Apic.write_register(EOI_REG, 0);
    /// ```
    #[inline]
    pub unsafe fn write_register(&self, reg: Field, value: u32) {
        // SAFETY: Caller upholds Ring 0 privilege, x2APIC mode, and writable MSR invariants.
        unsafe { self.write_register_with_io(&HardwareIo, reg, value) };
    }

    pub(crate) unsafe fn write_register_with_io(&self, io: &impl ApicIo, reg: Field, value: u32) {
        // SAFETY: `Field` restricts `reg.x2apic()` to `0x800..=0x8FF`; caller guarantees
        // `reg` is writable with `value` in active x2APIC mode.
        unsafe { Self::do_write_with_io(io, reg.x2apic(), value as u64) };
    }
}

/// Static-dispatch local APIC controller replacing C++ virtual dispatch and placement-`new`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Controller {
    XApic(XApic),
    X2Apic(X2Apic),
}

impl Controller {
    /// Reads the `IA32_APIC_BASE` MSR (`0x1B`).
    ///
    /// # Safety
    /// Caller must execute at Ring 0 / VMX root where `rdmsr(0x1B)` (`IA32_APIC_BASE`) is valid.
    ///
    /// ```compile_fail,E0133
    /// use apic::Controller;
    /// let _base = Controller::read_apic_base();
    /// ```
    #[inline]
    pub unsafe fn read_apic_base() -> Base {
        // SAFETY: Caller upholds Ring 0 / VMX-root privilege for `rdmsr(0x1B)`.
        unsafe { Self::read_apic_base_with_io(&HardwareIo) }
    }

    pub(crate) unsafe fn read_apic_base_with_io(io: &impl ApicIo) -> Base {
        // SAFETY: Caller guarantees `io.rdmsr(BASE_MSR)` is valid.
        Base::from_raw(unsafe { io.rdmsr(BASE_MSR) })
    }

    /// Returns `true` if the local APIC is globally enabled (`IA32_APIC_BASE[11]`).
    #[inline]
    pub const fn is_any_enabled(apic_base: Base) -> bool {
        apic_base.is_apic_globally_enabled()
    }

    /// Returns `true` if the local APIC is globally enabled AND in x2APIC mode (`bits 11 & 10`).
    #[inline]
    pub const fn is_x2apic_enabled(apic_base: Base) -> bool {
        Self::is_any_enabled(apic_base) && apic_base.is_x2apic()
    }

    /// Returns `true` if the processor advertises x2APIC support (`CPUID.01H:ECX[21]`).
    #[inline]
    pub fn is_x2apic_supported() -> bool {
        Self::is_x2apic_supported_with_io(&HardwareIo)
    }

    pub(crate) fn is_x2apic_supported_with_io(io: &impl ApicIo) -> bool {
        io.cpuid_01().x2apic_supported()
    }

    /// Globally enables the local APIC in xAPIC or x2APIC mode via `IA32_APIC_BASE`.
    ///
    /// If `apic_pfn` is zero, initializes it to `DEFAULT_APIC_PFN` (`0xFEE00`).
    ///
    /// # Safety
    /// - Caller must execute at Ring 0 / VMX root where `IA32_APIC_BASE` (`MSR 0x1B`) is
    ///   readable and writable.
    /// - **Legal mode-transition precondition:** Matching reference C++, this performs a
    ///   single `rdmsr` + `wrmsr` setting `(EN=1, EXTD=use_x2apic)`. Per Intel SDM Vol. 3
    ///   §12.12.5.1, direct transitions `(0,0) -> (1,1)` and `(1,1) -> (1,0)` raise `#GP`;
    ///   caller must guarantee the transition is architecturally legal from the current
    ///   `IA32_APIC_BASE` state (and x2APIC is supported if `use_x2apic` is `true`).
    /// - Caller must prevent CPU migration and same-CPU interrupt/NMI reentrancy between
    ///   `rdmsr` and `wrmsr`.
    ///
    /// ```compile_fail,E0133
    /// use apic::Controller;
    /// let _ = Controller::enable(true);
    /// ```
    pub unsafe fn enable(use_x2apic: bool) -> bool {
        // SAFETY: Caller upholds Ring 0 privilege, legal transition, and reentrancy invariants.
        unsafe { Self::enable_with_io(&HardwareIo, use_x2apic) }
    }

    pub(crate) unsafe fn enable_with_io(io: &impl ApicIo, use_x2apic: bool) -> bool {
        // SAFETY: Caller guarantees `io.rdmsr`/`io.wrmsr` on `BASE_MSR` are valid.
        let mut apic_base = unsafe { Self::read_apic_base_with_io(io) };

        if apic_base.apic_pfn() == 0 {
            apic_base.set_apic_pfn(DEFAULT_APIC_PFN);
        }

        apic_base.set_apic_globally_enabled(true);
        apic_base.set_x2apic(use_x2apic);

        // SAFETY: Caller guarantees Ring 0 privilege and legal single-write transition on `BASE_MSR`.
        unsafe { io.wrmsr(BASE_MSR, apic_base.raw()) };

        true
    }

    /// Constructs a base ICR command with `trigger_mode = Edge` and `level = Assert`.
    #[inline]
    pub const fn make_base_icr(
        vector: u32,
        delivery_mode: IcrDeliveryMode,
        destination_mode: IcrDestinationMode,
    ) -> Icr {
        let mut low = IcrLow::new();
        low.set_vector((vector & 0xFF) as u8);
        low.set_delivery_mode(delivery_mode);
        low.set_destination_mode(destination_mode);
        low.set_trigger_mode(IcrTriggerMode::Edge);
        low.set_level(IcrLevel::Assert);

        Icr::from_parts(low, crate::regs::IcrHigh::new())
    }

    /// Detects (or enables) the active APIC mode and constructs the matching `Controller`.
    ///
    /// `map_phys` is invoked only when xAPIC mode is selected and `IA32_APIC_BASE != 0`.
    ///
    /// # Safety
    /// - Caller must execute at Ring 0 / VMX root where `IA32_APIC_BASE` (`MSR 0x1B`) is
    ///   readable (and writable if currently globally disabled).
    /// - **Mode-transition precondition:** If the APIC is globally disabled (`EN=0`) and
    ///   x2APIC is supported, this calls [`Controller::enable(true)`](Self::enable) in a
    ///   single `wrmsr` (inherited C++ parity); caller must ensure the APIC is already
    ///   enabled or that the platform permits that single-write transition.
    /// - If xAPIC mode is selected and `map_phys` returns a non-null pointer, that pointer
    ///   must satisfy the [`XApic::from_mapped_base`] safety contract.
    /// - Caller must prevent CPU migration and same-CPU interrupt/NMI reentrancy during
    ///   mode detection and initialization.
    ///
    /// ```compile_fail,E0133
    /// use apic::Controller;
    /// let _ctrl = Controller::create(|_| core::ptr::null_mut());
    /// ```
    pub unsafe fn create(map_phys: impl FnOnce(u64) -> *mut u8) -> Self {
        // SAFETY: Caller upholds privilege, mode-transition, mapping, and reentrancy invariants.
        unsafe { Self::create_with_io(&HardwareIo, map_phys) }
    }

    pub(crate) unsafe fn create_with_io(
        io: &impl ApicIo,
        map_phys: impl FnOnce(u64) -> *mut u8,
    ) -> Self {
        // SAFETY: Caller guarantees `io.rdmsr(BASE_MSR)` is valid.
        let apic_base = unsafe { Self::read_apic_base_with_io(io) };

        let use_x2apic = if Self::is_any_enabled(apic_base) {
            Self::is_x2apic_enabled(apic_base)
        } else {
            let supported = Self::is_x2apic_supported_with_io(io);
            // SAFETY: Caller upholds `enable_with_io` legal-transition and privilege invariants.
            unsafe { Self::enable_with_io(io, supported) };
            supported
        };

        if use_x2apic {
            Self::X2Apic(X2Apic)
        } else {
            // SAFETY: Caller upholds `XApic::new_with_io` privilege and `map_phys` contract.
            Self::XApic(unsafe { XApic::new_with_io(io, map_phys) })
        }
    }

    /// Writes the Interrupt Command Register.
    ///
    /// # Safety
    /// Caller must uphold [`XApic::write_icr`] (if `XApic`) or [`X2Apic::write_icr`] (if
    /// `X2Apic`), including privilege, active mode matching `self`, mapping/aliasing
    /// validity, valid ICR encoding, and same-CPU interrupt/reentrancy coordination.
    #[inline]
    pub unsafe fn write_icr(&self, command: Icr) {
        // SAFETY: Caller upholds variant-specific `write_icr` invariants.
        unsafe { self.write_icr_with_io(&HardwareIo, command) };
    }

    pub(crate) unsafe fn write_icr_with_io(&self, io: &impl ApicIo, command: Icr) {
        // SAFETY: Caller upholds variant-specific `write_icr_with_io` invariants.
        unsafe {
            match self {
                Self::XApic(xapic) => xapic.write_icr_with_io(io, command),
                Self::X2Apic(x2apic) => x2apic.write_icr_with_io(io, command),
            }
        }
    }

    /// Populates the mode-appropriate longhand destination field in `command`.
    #[inline]
    pub fn set_icr_longhand_destination(&self, command: &mut Icr, destination: u32) {
        match self {
            Self::XApic(_) => XApic::set_icr_longhand_destination(command, destination),
            Self::X2Apic(_) => X2Apic::set_icr_longhand_destination(command, destination),
        }
    }

    /// Dispatches an ICR template to all APIC IDs set in `apic_id_mask`.
    ///
    /// # Safety
    /// Caller must uphold [`XApic::write_icr_to_mask`] (if `XApic`) or
    /// [`X2Apic::write_icr_to_mask`] (if `X2Apic`).
    #[inline]
    pub unsafe fn write_icr_to_mask(&self, command_template: Icr, apic_id_mask: u64) {
        // SAFETY: Caller upholds variant-specific `write_icr_to_mask` invariants.
        unsafe { self.write_icr_to_mask_with_io(&HardwareIo, command_template, apic_id_mask) };
    }

    pub(crate) unsafe fn write_icr_to_mask_with_io(
        &self,
        io: &impl ApicIo,
        command_template: Icr,
        apic_id_mask: u64,
    ) {
        // SAFETY: Caller upholds variant-specific `write_icr_to_mask_with_io` invariants.
        unsafe {
            match self {
                Self::XApic(xapic) => {
                    xapic.write_icr_to_mask_with_io(io, command_template, apic_id_mask)
                }
                Self::X2Apic(x2apic) => {
                    x2apic.write_icr_to_mask_with_io(io, command_template, apic_id_mask)
                }
            }
        }
    }

    /// Reads a 32-bit APIC register.
    ///
    /// # Safety
    /// Caller must uphold [`XApic::read_register`] (if `XApic`) or [`X2Apic::read_register`]
    /// (if `X2Apic`), including privilege, active mode matching `self`, valid readable `reg`,
    /// mapping/aliasing validity, and same-CPU interrupt/reentrancy coordination.
    #[inline]
    pub unsafe fn read_register(&self, reg: Field) -> u32 {
        // SAFETY: Caller upholds variant-specific `read_register` invariants.
        unsafe { self.read_register_with_io(&HardwareIo, reg) }
    }

    pub(crate) unsafe fn read_register_with_io(&self, io: &impl ApicIo, reg: Field) -> u32 {
        // SAFETY: Caller upholds variant-specific `read_register_with_io` invariants.
        unsafe {
            match self {
                Self::XApic(xapic) => xapic.read_register_with_io(io, reg),
                Self::X2Apic(x2apic) => x2apic.read_register_with_io(io, reg),
            }
        }
    }

    /// Writes a 32-bit APIC register.
    ///
    /// # Safety
    /// Caller must uphold [`XApic::write_register`] (if `XApic`) or
    /// [`X2Apic::write_register`] (if `X2Apic`), including privilege, active mode matching
    /// `self`, valid writable `reg`/`value`, mapping/aliasing validity, and same-CPU
    /// interrupt/reentrancy coordination.
    #[inline]
    pub unsafe fn write_register(&self, reg: Field, value: u32) {
        // SAFETY: Caller upholds variant-specific `write_register` invariants.
        unsafe { self.write_register_with_io(&HardwareIo, reg, value) };
    }

    pub(crate) unsafe fn write_register_with_io(&self, io: &impl ApicIo, reg: Field, value: u32) {
        // SAFETY: Caller upholds variant-specific `write_register_with_io` invariants.
        unsafe {
            match self {
                Self::XApic(xapic) => xapic.write_register_with_io(io, reg, value),
                Self::X2Apic(x2apic) => x2apic.write_register_with_io(io, reg, value),
            }
        }
    }

    /// Returns the current processor's APIC ID (8-bit via `CPUID.01H` in xAPIC, 32-bit via `MSR 0x802` in x2APIC).
    ///
    /// # Safety
    /// When `self` is [`Controller::X2Apic`], caller must uphold [`X2Apic::current_apic_id`]
    /// (Ring 0 / VMX root privilege with x2APIC mode active).
    ///
    /// ```compile_fail,E0133
    /// use apic::Controller;
    /// fn f(ctrl: &Controller) -> u32 {
    ///     ctrl.current_apic_id()
    /// }
    /// ```
    #[inline]
    pub unsafe fn current_apic_id(&self) -> u32 {
        // SAFETY: Caller upholds `X2Apic::current_apic_id` invariants when `self` is `X2Apic`.
        unsafe { self.current_apic_id_with_io(&HardwareIo) }
    }

    pub(crate) unsafe fn current_apic_id_with_io(&self, io: &impl ApicIo) -> u32 {
        match self {
            Self::XApic(xapic) => xapic.current_apic_id_with_io(io),
            // SAFETY: Caller upholds `X2Apic::current_apic_id_with_io` invariants.
            Self::X2Apic(x2apic) => unsafe { x2apic.current_apic_id_with_io(io) },
        }
    }

    // -------------------------------------------------------------------------
    // Single-target and shorthand IPI / NMI / SMI / INIT / SIPI dispatch
    // -------------------------------------------------------------------------

    /// Sends a fixed or lowest-priority IPI to a single physical APIC ID.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_icr`] invariants (privilege, active mode
    /// matching `self`, mapping/aliasing validity, safe interrupt delivery, and same-CPU
    /// interrupt/reentrancy coordination).
    #[inline]
    pub unsafe fn send_ipi(&self, vector: u32, apic_id: u32, is_lowest_priority: bool) {
        // SAFETY: Caller upholds `write_icr` invariants.
        unsafe { self.send_ipi_with_io(&HardwareIo, vector, apic_id, is_lowest_priority) };
    }

    pub(crate) unsafe fn send_ipi_with_io(
        &self,
        io: &impl ApicIo,
        vector: u32,
        apic_id: u32,
        is_lowest_priority: bool,
    ) {
        let delivery_mode = if is_lowest_priority {
            IcrDeliveryMode::LowestPriority
        } else {
            IcrDeliveryMode::Fixed
        };
        let mut command = Self::make_base_icr(vector, delivery_mode, IcrDestinationMode::Physical);
        self.set_icr_longhand_destination(&mut command, apic_id);
        // SAFETY: Caller upholds `write_icr_with_io` invariants.
        unsafe { self.write_icr_with_io(io, command) };
    }

    /// Sends a fixed or lowest-priority IPI using a destination shorthand.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_icr`] invariants (privilege, active mode
    /// matching `self`, mapping/aliasing validity, safe interrupt delivery, and same-CPU
    /// interrupt/reentrancy coordination).
    #[inline]
    pub unsafe fn send_ipi_shorthand(
        &self,
        vector: u32,
        destination_shorthand: IcrDestinationShorthand,
        is_lowest_priority: bool,
    ) {
        // SAFETY: Caller upholds `write_icr` invariants.
        unsafe {
            self.send_ipi_shorthand_with_io(
                &HardwareIo,
                vector,
                destination_shorthand,
                is_lowest_priority,
            );
        }
    }

    pub(crate) unsafe fn send_ipi_shorthand_with_io(
        &self,
        io: &impl ApicIo,
        vector: u32,
        destination_shorthand: IcrDestinationShorthand,
        is_lowest_priority: bool,
    ) {
        let delivery_mode = if is_lowest_priority {
            IcrDeliveryMode::LowestPriority
        } else {
            IcrDeliveryMode::Fixed
        };
        let mut command = Self::make_base_icr(vector, delivery_mode, IcrDestinationMode::Physical);
        let mut low = command.low();
        low.set_destination_shorthand(destination_shorthand);
        command.set_low(low);
        // SAFETY: Caller upholds `write_icr_with_io` invariants.
        unsafe { self.write_icr_with_io(io, command) };
    }

    /// Sends an NMI to a single physical APIC ID.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_icr`] invariants (privilege, active mode
    /// matching `self`, mapping/aliasing validity, safe NMI delivery, and same-CPU
    /// interrupt/reentrancy coordination).
    #[inline]
    pub unsafe fn send_nmi(&self, apic_id: u32) {
        // SAFETY: Caller upholds `write_icr` invariants.
        unsafe { self.send_nmi_with_io(&HardwareIo, apic_id) };
    }

    pub(crate) unsafe fn send_nmi_with_io(&self, io: &impl ApicIo, apic_id: u32) {
        let mut command =
            Self::make_base_icr(0, IcrDeliveryMode::Nmi, IcrDestinationMode::Physical);
        self.set_icr_longhand_destination(&mut command, apic_id);
        // SAFETY: Caller upholds `write_icr_with_io` invariants.
        unsafe { self.write_icr_with_io(io, command) };
    }

    /// Sends an NMI using a destination shorthand.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_icr`] invariants (privilege, active mode
    /// matching `self`, mapping/aliasing validity, safe NMI delivery, and same-CPU
    /// interrupt/reentrancy coordination).
    ///
    /// ```compile_fail,E0133
    /// use apic::{Controller, IcrDestinationShorthand};
    /// fn f(ctrl: &Controller) {
    ///     ctrl.send_nmi_shorthand(IcrDestinationShorthand::AllButSelf);
    /// }
    /// ```
    #[inline]
    pub unsafe fn send_nmi_shorthand(&self, destination_shorthand: IcrDestinationShorthand) {
        // SAFETY: Caller upholds `write_icr` invariants.
        unsafe { self.send_nmi_shorthand_with_io(&HardwareIo, destination_shorthand) };
    }

    pub(crate) unsafe fn send_nmi_shorthand_with_io(
        &self,
        io: &impl ApicIo,
        destination_shorthand: IcrDestinationShorthand,
    ) {
        let mut command =
            Self::make_base_icr(0, IcrDeliveryMode::Nmi, IcrDestinationMode::Physical);
        let mut low = command.low();
        low.set_destination_shorthand(destination_shorthand);
        command.set_low(low);
        // SAFETY: Caller upholds `write_icr_with_io` invariants.
        unsafe { self.write_icr_with_io(io, command) };
    }

    /// Sends an SMI to a single physical APIC ID.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_icr`] invariants (privilege, active mode
    /// matching `self`, mapping/aliasing validity, safe SMI delivery, and same-CPU
    /// interrupt/reentrancy coordination).
    #[inline]
    pub unsafe fn send_smi(&self, apic_id: u32) {
        // SAFETY: Caller upholds `write_icr` invariants.
        unsafe { self.send_smi_with_io(&HardwareIo, apic_id) };
    }

    pub(crate) unsafe fn send_smi_with_io(&self, io: &impl ApicIo, apic_id: u32) {
        let mut command =
            Self::make_base_icr(0, IcrDeliveryMode::Smi, IcrDestinationMode::Physical);
        self.set_icr_longhand_destination(&mut command, apic_id);
        // SAFETY: Caller upholds `write_icr_with_io` invariants.
        unsafe { self.write_icr_with_io(io, command) };
    }

    /// Sends an SMI using a destination shorthand.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_icr`] invariants (privilege, active mode
    /// matching `self`, mapping/aliasing validity, safe SMI delivery, and same-CPU
    /// interrupt/reentrancy coordination).
    #[inline]
    pub unsafe fn send_smi_shorthand(&self, destination_shorthand: IcrDestinationShorthand) {
        // SAFETY: Caller upholds `write_icr` invariants.
        unsafe { self.send_smi_shorthand_with_io(&HardwareIo, destination_shorthand) };
    }

    pub(crate) unsafe fn send_smi_shorthand_with_io(
        &self,
        io: &impl ApicIo,
        destination_shorthand: IcrDestinationShorthand,
    ) {
        let mut command =
            Self::make_base_icr(0, IcrDeliveryMode::Smi, IcrDestinationMode::Physical);
        let mut low = command.low();
        low.set_destination_shorthand(destination_shorthand);
        command.set_low(low);
        // SAFETY: Caller upholds `write_icr_with_io` invariants.
        unsafe { self.write_icr_with_io(io, command) };
    }

    /// Sends an INIT IPI to a single physical APIC ID.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_icr`] invariants (privilege, active mode
    /// matching `self`, mapping/aliasing validity, safe INIT delivery, and same-CPU
    /// interrupt/reentrancy coordination).
    #[inline]
    pub unsafe fn send_init_ipi(&self, apic_id: u32) {
        // SAFETY: Caller upholds `write_icr` invariants.
        unsafe { self.send_init_ipi_with_io(&HardwareIo, apic_id) };
    }

    pub(crate) unsafe fn send_init_ipi_with_io(&self, io: &impl ApicIo, apic_id: u32) {
        let mut command =
            Self::make_base_icr(0, IcrDeliveryMode::Init, IcrDestinationMode::Physical);
        self.set_icr_longhand_destination(&mut command, apic_id);
        // SAFETY: Caller upholds `write_icr_with_io` invariants.
        unsafe { self.write_icr_with_io(io, command) };
    }

    /// Sends an INIT IPI using a destination shorthand.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_icr`] invariants (privilege, active mode
    /// matching `self`, mapping/aliasing validity, safe INIT delivery, and same-CPU
    /// interrupt/reentrancy coordination).
    #[inline]
    pub unsafe fn send_init_ipi_shorthand(&self, destination_shorthand: IcrDestinationShorthand) {
        // SAFETY: Caller upholds `write_icr` invariants.
        unsafe { self.send_init_ipi_shorthand_with_io(&HardwareIo, destination_shorthand) };
    }

    pub(crate) unsafe fn send_init_ipi_shorthand_with_io(
        &self,
        io: &impl ApicIo,
        destination_shorthand: IcrDestinationShorthand,
    ) {
        let mut command =
            Self::make_base_icr(0, IcrDeliveryMode::Init, IcrDestinationMode::Physical);
        let mut low = command.low();
        low.set_destination_shorthand(destination_shorthand);
        command.set_low(low);
        // SAFETY: Caller upholds `write_icr_with_io` invariants.
        unsafe { self.write_icr_with_io(io, command) };
    }

    /// Sends a Start-Up IPI (SIPI) with 4 KiB page `vector` to a single physical APIC ID.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_icr`] invariants (privilege, active mode
    /// matching `self`, mapping/aliasing validity, valid startup trampoline at `vector << 12`,
    /// and same-CPU interrupt/reentrancy coordination).
    #[inline]
    pub unsafe fn send_startup_ipi(&self, vector: u8, apic_id: u32) {
        // SAFETY: Caller upholds `write_icr` invariants.
        unsafe { self.send_startup_ipi_with_io(&HardwareIo, vector, apic_id) };
    }

    pub(crate) unsafe fn send_startup_ipi_with_io(
        &self,
        io: &impl ApicIo,
        vector: u8,
        apic_id: u32,
    ) {
        let mut command = Self::make_base_icr(
            vector as u32,
            IcrDeliveryMode::StartUp,
            IcrDestinationMode::Physical,
        );
        self.set_icr_longhand_destination(&mut command, apic_id);
        // SAFETY: Caller upholds `write_icr_with_io` invariants.
        unsafe { self.write_icr_with_io(io, command) };
    }

    /// Sends a Start-Up IPI (SIPI) using a destination shorthand.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_icr`] invariants (privilege, active mode
    /// matching `self`, mapping/aliasing validity, valid startup trampoline at `vector << 12`,
    /// and same-CPU interrupt/reentrancy coordination).
    #[inline]
    pub unsafe fn send_startup_ipi_shorthand(
        &self,
        vector: u8,
        destination_shorthand: IcrDestinationShorthand,
    ) {
        // SAFETY: Caller upholds `write_icr` invariants.
        unsafe {
            self.send_startup_ipi_shorthand_with_io(&HardwareIo, vector, destination_shorthand)
        };
    }

    pub(crate) unsafe fn send_startup_ipi_shorthand_with_io(
        &self,
        io: &impl ApicIo,
        vector: u8,
        destination_shorthand: IcrDestinationShorthand,
    ) {
        let mut command = Self::make_base_icr(
            vector as u32,
            IcrDeliveryMode::StartUp,
            IcrDestinationMode::Physical,
        );
        let mut low = command.low();
        low.set_destination_shorthand(destination_shorthand);
        command.set_low(low);
        // SAFETY: Caller upholds `write_icr_with_io` invariants.
        unsafe { self.write_icr_with_io(io, command) };
    }

    // -------------------------------------------------------------------------
    // Multi-target logical-mask dispatch
    // -------------------------------------------------------------------------

    /// Sends fixed or lowest-priority IPIs to all logical destinations in `apic_id_mask`.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_icr_to_mask`] invariants (privilege, active
    /// mode matching `self`, mapping/aliasing validity, safe interrupt delivery, and same-CPU
    /// interrupt/reentrancy coordination).
    #[inline]
    pub unsafe fn send_mult_ipis(&self, vector: u32, apic_id_mask: u64, is_lowest_priority: bool) {
        // SAFETY: Caller upholds `write_icr_to_mask` invariants.
        unsafe {
            self.send_mult_ipis_with_io(&HardwareIo, vector, apic_id_mask, is_lowest_priority)
        };
    }

    pub(crate) unsafe fn send_mult_ipis_with_io(
        &self,
        io: &impl ApicIo,
        vector: u32,
        apic_id_mask: u64,
        is_lowest_priority: bool,
    ) {
        let delivery_mode = if is_lowest_priority {
            IcrDeliveryMode::LowestPriority
        } else {
            IcrDeliveryMode::Fixed
        };
        let command = Self::make_base_icr(vector, delivery_mode, IcrDestinationMode::Logical);
        // SAFETY: Caller upholds `write_icr_to_mask_with_io` invariants.
        unsafe { self.write_icr_to_mask_with_io(io, command, apic_id_mask) };
    }

    /// Sends NMIs to all logical destinations in `apic_id_mask`.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_icr_to_mask`] invariants.
    #[inline]
    pub unsafe fn send_mult_nmis(&self, apic_id_mask: u64) {
        // SAFETY: Caller upholds `write_icr_to_mask` invariants.
        unsafe { self.send_mult_nmis_with_io(&HardwareIo, apic_id_mask) };
    }

    pub(crate) unsafe fn send_mult_nmis_with_io(&self, io: &impl ApicIo, apic_id_mask: u64) {
        let command = Self::make_base_icr(0, IcrDeliveryMode::Nmi, IcrDestinationMode::Logical);
        // SAFETY: Caller upholds `write_icr_to_mask_with_io` invariants.
        unsafe { self.write_icr_to_mask_with_io(io, command, apic_id_mask) };
    }

    /// Sends SMIs to all logical destinations in `apic_id_mask`.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_icr_to_mask`] invariants.
    #[inline]
    pub unsafe fn send_mult_smis(&self, apic_id_mask: u64) {
        // SAFETY: Caller upholds `write_icr_to_mask` invariants.
        unsafe { self.send_mult_smis_with_io(&HardwareIo, apic_id_mask) };
    }

    pub(crate) unsafe fn send_mult_smis_with_io(&self, io: &impl ApicIo, apic_id_mask: u64) {
        let command = Self::make_base_icr(0, IcrDeliveryMode::Smi, IcrDestinationMode::Logical);
        // SAFETY: Caller upholds `write_icr_to_mask_with_io` invariants.
        unsafe { self.write_icr_to_mask_with_io(io, command, apic_id_mask) };
    }

    /// Sends INIT IPIs to all logical destinations in `apic_id_mask`.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_icr_to_mask`] invariants.
    #[inline]
    pub unsafe fn send_mult_init_ipis(&self, apic_id_mask: u64) {
        // SAFETY: Caller upholds `write_icr_to_mask` invariants.
        unsafe { self.send_mult_init_ipis_with_io(&HardwareIo, apic_id_mask) };
    }

    pub(crate) unsafe fn send_mult_init_ipis_with_io(&self, io: &impl ApicIo, apic_id_mask: u64) {
        let command = Self::make_base_icr(0, IcrDeliveryMode::Init, IcrDestinationMode::Logical);
        // SAFETY: Caller upholds `write_icr_to_mask_with_io` invariants.
        unsafe { self.write_icr_to_mask_with_io(io, command, apic_id_mask) };
    }

    /// Sends Start-Up IPIs (SIPIs) to all logical destinations in `apic_id_mask`.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_icr_to_mask`] invariants and ensure a valid
    /// startup trampoline at `vector << 12`.
    #[inline]
    pub unsafe fn send_mult_startup_ipis(&self, vector: u8, apic_id_mask: u64) {
        // SAFETY: Caller upholds `write_icr_to_mask` invariants.
        unsafe { self.send_mult_startup_ipis_with_io(&HardwareIo, vector, apic_id_mask) };
    }

    pub(crate) unsafe fn send_mult_startup_ipis_with_io(
        &self,
        io: &impl ApicIo,
        vector: u8,
        apic_id_mask: u64,
    ) {
        let command = Self::make_base_icr(
            vector as u32,
            IcrDeliveryMode::StartUp,
            IcrDestinationMode::Logical,
        );
        // SAFETY: Caller upholds `write_icr_to_mask_with_io` invariants.
        unsafe { self.write_icr_to_mask_with_io(io, command, apic_id_mask) };
    }

    // -------------------------------------------------------------------------
    // Timer, LINT0/1, EOI, and Spurious Vector Register
    // -------------------------------------------------------------------------

    /// Configures the local APIC timer divide register (`DCR`) and `LVT_TIMER`.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_register`] invariants for `DIVIDE_CONFIG_REG`
    /// and `LVT_TIMER_REG`, and prevent CPU migration and same-CPU interrupt/NMI reentrancy
    /// between the two register writes.
    #[inline]
    pub unsafe fn configure_timer(
        &self,
        vector: u8,
        mode: TimerMode,
        divide: TimerDivide,
        masked: bool,
    ) {
        // SAFETY: Caller upholds `write_register` and multi-write reentrancy invariants.
        unsafe { self.configure_timer_with_io(&HardwareIo, vector, mode, divide, masked) };
    }

    pub(crate) unsafe fn configure_timer_with_io(
        &self,
        io: &impl ApicIo,
        vector: u8,
        mode: TimerMode,
        divide: TimerDivide,
        masked: bool,
    ) {
        let dcr = DivideConfig::from_divide(divide);
        // SAFETY: Caller upholds `write_register_with_io` invariants.
        unsafe { self.write_register_with_io(io, DIVIDE_CONFIG_REG, dcr.raw()) };

        let mut lvt = LvtTimer::new();
        lvt.set_vector(vector);
        lvt.set_mode(mode);
        lvt.set_masked(masked);
        // SAFETY: Caller upholds `write_register_with_io` invariants.
        unsafe { self.write_register_with_io(io, LVT_TIMER_REG, lvt.raw()) };
    }

    /// Programs the local APIC timer Initial Count register (`INITIAL_COUNT_REG`).
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_register`] invariants for `INITIAL_COUNT_REG`.
    #[inline]
    pub unsafe fn set_timer_initial_count(&self, count: u32) {
        // SAFETY: Caller upholds `write_register` invariants.
        unsafe { self.set_timer_initial_count_with_io(&HardwareIo, count) };
    }

    pub(crate) unsafe fn set_timer_initial_count_with_io(&self, io: &impl ApicIo, count: u32) {
        // SAFETY: Caller upholds `write_register_with_io` invariants.
        unsafe { self.write_register_with_io(io, INITIAL_COUNT_REG, count) };
    }

    /// Masks `LVT_TIMER` (read-modify-write) and clears `INITIAL_COUNT_REG` to `0`.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::read_register`] and [`Controller::write_register`]
    /// invariants for `LVT_TIMER_REG` and `INITIAL_COUNT_REG`, and prevent CPU migration and
    /// same-CPU interrupt/NMI reentrancy across the read-modify-write sequence.
    ///
    /// ```compile_fail,E0133
    /// use apic::Controller;
    /// fn f(ctrl: &Controller) {
    ///     ctrl.stop_timer();
    /// }
    /// ```
    #[inline]
    pub unsafe fn stop_timer(&self) {
        // SAFETY: Caller upholds register I/O and RMW reentrancy invariants.
        unsafe { self.stop_timer_with_io(&HardwareIo) };
    }

    pub(crate) unsafe fn stop_timer_with_io(&self, io: &impl ApicIo) {
        // SAFETY: Caller upholds register I/O and RMW reentrancy invariants.
        unsafe {
            let mut lvt = LvtTimer::from_raw(self.read_register_with_io(io, LVT_TIMER_REG));
            lvt.set_masked(true);
            self.write_register_with_io(io, LVT_TIMER_REG, lvt.raw());
            self.write_register_with_io(io, INITIAL_COUNT_REG, 0);
        }
    }

    /// Reads the local APIC timer Current Count register (`CURRENT_COUNT_REG`).
    ///
    /// # Safety
    /// Caller must uphold [`Controller::read_register`] invariants for `CURRENT_COUNT_REG`.
    #[inline]
    pub unsafe fn read_timer_current_count(&self) -> u32 {
        // SAFETY: Caller upholds `read_register` invariants.
        unsafe { self.read_timer_current_count_with_io(&HardwareIo) }
    }

    pub(crate) unsafe fn read_timer_current_count_with_io(&self, io: &impl ApicIo) -> u32 {
        // SAFETY: Caller upholds `read_register_with_io` invariants.
        unsafe { self.read_register_with_io(io, CURRENT_COUNT_REG) }
    }

    /// Configures the `LVT_LINT0` register.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_register`] invariants for `LVT_LINT0_REG`.
    #[inline]
    pub unsafe fn configure_lint0(
        &self,
        vector: u8,
        mode: LvtDeliveryMode,
        trigger: LvtTriggerMode,
        polarity: LvtPinPolarity,
        masked: bool,
    ) {
        // SAFETY: Caller upholds `write_register` invariants.
        unsafe {
            self.configure_lint0_with_io(&HardwareIo, vector, mode, trigger, polarity, masked)
        };
    }

    pub(crate) unsafe fn configure_lint0_with_io(
        &self,
        io: &impl ApicIo,
        vector: u8,
        mode: LvtDeliveryMode,
        trigger: LvtTriggerMode,
        polarity: LvtPinPolarity,
        masked: bool,
    ) {
        let mut lvt = LvtLint::new();
        lvt.set_vector(vector);
        lvt.set_delivery_mode(mode);
        lvt.set_trigger_mode(trigger);
        lvt.set_pin_polarity(polarity);
        lvt.set_masked(masked);
        // SAFETY: Caller upholds `write_register_with_io` invariants.
        unsafe { self.write_register_with_io(io, LVT_LINT0_REG, lvt.raw()) };
    }

    /// Configures the `LVT_LINT1` register.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_register`] invariants for `LVT_LINT1_REG`.
    #[inline]
    pub unsafe fn configure_lint1(
        &self,
        vector: u8,
        mode: LvtDeliveryMode,
        trigger: LvtTriggerMode,
        polarity: LvtPinPolarity,
        masked: bool,
    ) {
        // SAFETY: Caller upholds `write_register` invariants.
        unsafe {
            self.configure_lint1_with_io(&HardwareIo, vector, mode, trigger, polarity, masked)
        };
    }

    pub(crate) unsafe fn configure_lint1_with_io(
        &self,
        io: &impl ApicIo,
        vector: u8,
        mode: LvtDeliveryMode,
        trigger: LvtTriggerMode,
        polarity: LvtPinPolarity,
        masked: bool,
    ) {
        let mut lvt = LvtLint::new();
        lvt.set_vector(vector);
        lvt.set_delivery_mode(mode);
        lvt.set_trigger_mode(trigger);
        lvt.set_pin_polarity(polarity);
        lvt.set_masked(masked);
        // SAFETY: Caller upholds `write_register_with_io` invariants.
        unsafe { self.write_register_with_io(io, LVT_LINT1_REG, lvt.raw()) };
    }

    /// Signals End-of-Interrupt (`EOI_REG = 0`).
    ///
    /// # Safety
    /// Caller must uphold [`Controller::write_register`] invariants for `EOI_REG` and
    /// invoke this only when signaling EOI is architecturally appropriate for the active
    /// interrupt handler.
    ///
    /// ```compile_fail,E0133
    /// use apic::Controller;
    /// fn f(ctrl: &Controller) {
    ///     ctrl.signal_eoi();
    /// }
    /// ```
    #[inline]
    pub unsafe fn signal_eoi(&self) {
        // SAFETY: Caller upholds `write_register` and EOI context invariants.
        unsafe { self.signal_eoi_with_io(&HardwareIo) };
    }

    pub(crate) unsafe fn signal_eoi_with_io(&self, io: &impl ApicIo) {
        // SAFETY: Caller upholds `write_register_with_io` invariants.
        unsafe { self.write_register_with_io(io, EOI_REG, 0) };
    }

    /// Software-enables the local APIC in `SVR_REG` (read-modify-write) with `spurious_vector`.
    ///
    /// # Safety
    /// Caller must uphold [`Controller::read_register`] and [`Controller::write_register`]
    /// invariants for `SVR_REG`, and prevent CPU migration and same-CPU interrupt/NMI
    /// reentrancy across the read-modify-write sequence.
    ///
    /// ```compile_fail,E0133
    /// use apic::Controller;
    /// fn f(ctrl: &Controller) {
    ///     ctrl.software_enable(0xFF);
    /// }
    /// ```
    #[inline]
    pub unsafe fn software_enable(&self, spurious_vector: u8) {
        // SAFETY: Caller upholds register I/O and RMW reentrancy invariants.
        unsafe { self.software_enable_with_io(&HardwareIo, spurious_vector) };
    }

    pub(crate) unsafe fn software_enable_with_io(&self, io: &impl ApicIo, spurious_vector: u8) {
        // SAFETY: Caller upholds register I/O and RMW reentrancy invariants.
        unsafe {
            let mut svr = self.read_register_with_io(io, SVR_REG);
            svr |= SVR_ENABLE_BIT;
            svr = (svr & !0xFF) | (spurious_vector as u32);
            self.write_register_with_io(io, SVR_REG, svr);
        }
    }
}

const _: () = {
    assert!(size_of::<X2Apic>() == 0);
    assert!(size_of::<XApic>() == size_of::<*mut u8>());
};
