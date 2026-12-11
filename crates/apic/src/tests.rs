//! Locked Tier 1 & Tier 2 tests for `crates/apic` (`docs/TESTING.md` §2.3).

use std::cell::{RefCell, UnsafeCell};
use std::collections::BTreeMap;
use std::mem::{align_of, offset_of, size_of};
use std::vec::Vec;

use crate::controller::ApicIo;
use crate::*;

/// 4 KiB-aligned interior-mutable MMIO page backing for deterministic host & Miri tests.
///
/// Accessed exclusively through raw pointers derived from `UnsafeCell::get()` so that
/// retaining an `XApic` pointer across test reads/writes never creates aliasing `&`/`&mut`
/// references under Stacked Borrows / Tree Borrows.
#[repr(align(4096))]
struct AlignedMmioPage(UnsafeCell<[u32; 1024]>);

impl AlignedMmioPage {
    const fn new() -> Self {
        Self(UnsafeCell::new([0u32; 1024]))
    }

    fn as_mut_u8_ptr(&self) -> *mut u8 {
        self.0.get().cast::<u8>()
    }

    /// Reads a 32-bit word at `byte_offset` via volatile raw pointer derived from `UnsafeCell`.
    unsafe fn read_word(&self, byte_offset: usize) -> u32 {
        debug_assert!(byte_offset < 0x1000 && byte_offset.is_multiple_of(4));
        // SAFETY: Single-threaded test access; `self.0.get()` yields a valid 4 KiB-aligned
        // `[u32; 1024]` raw pointer with SharedReadWrite provenance.
        unsafe { core::ptr::read_volatile(self.0.get().cast::<u32>().add(byte_offset / 4)) }
    }

    /// Writes a 32-bit word at `byte_offset` via volatile raw pointer derived from `UnsafeCell`.
    unsafe fn write_word(&self, byte_offset: usize, value: u32) {
        debug_assert!(byte_offset < 0x1000 && byte_offset.is_multiple_of(4));
        // SAFETY: Single-threaded test access; `self.0.get()` yields a valid 4 KiB-aligned
        // `[u32; 1024]` raw pointer with SharedReadWrite provenance.
        unsafe {
            core::ptr::write_volatile(self.0.get().cast::<u32>().add(byte_offset / 4), value);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IoEvent {
    MmioRead { offset: u16, value: u32 },
    MmioWrite { offset: u16, value: u32 },
    RdMsr { msr: u32, value: u64 },
    WrMsr { msr: u32, value: u64 },
    Cpuid01,
}

struct MockIo {
    events: RefCell<Vec<IoEvent>>,
    mmio: RefCell<BTreeMap<u16, u32>>,
    msrs: RefCell<BTreeMap<u32, u64>>,
    cpuid: Cpuid01,
}

impl MockIo {
    fn new() -> Self {
        Self {
            events: RefCell::new(Vec::new()),
            mmio: RefCell::new(BTreeMap::new()),
            msrs: RefCell::new(BTreeMap::new()),
            cpuid: Cpuid01::default(),
        }
    }

    fn with_cpuid(mut self, cpuid: Cpuid01) -> Self {
        self.cpuid = cpuid;
        self
    }

    fn set_msr(&self, msr: u32, value: u64) {
        self.msrs.borrow_mut().insert(msr, value);
    }

    fn set_mmio(&self, offset: u16, value: u32) {
        self.mmio.borrow_mut().insert(offset, value);
    }

    fn events(&self) -> Vec<IoEvent> {
        self.events.borrow().clone()
    }
}

impl ApicIo for MockIo {
    unsafe fn mmio_read32(&self, _base: *mut u8, offset: u16) -> u32 {
        let value = *self.mmio.borrow().get(&offset).unwrap_or(&0);
        self.events
            .borrow_mut()
            .push(IoEvent::MmioRead { offset, value });
        value
    }

    unsafe fn mmio_write32(&self, _base: *mut u8, offset: u16, value: u32) {
        self.mmio.borrow_mut().insert(offset, value);
        self.events
            .borrow_mut()
            .push(IoEvent::MmioWrite { offset, value });
    }

    unsafe fn rdmsr(&self, msr: u32) -> u64 {
        let value = *self.msrs.borrow().get(&msr).unwrap_or(&0);
        self.events.borrow_mut().push(IoEvent::RdMsr { msr, value });
        value
    }

    unsafe fn wrmsr(&self, msr: u32, value: u64) {
        self.msrs.borrow_mut().insert(msr, value);
        self.events.borrow_mut().push(IoEvent::WrMsr { msr, value });
    }

    fn cpuid_01(&self) -> Cpuid01 {
        self.events.borrow_mut().push(IoEvent::Cpuid01);
        self.cpuid
    }
}

#[test]
fn abi_sizes_and_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<XApic>();
    assert_send_sync::<X2Apic>();
    assert_send_sync::<Controller>();

    assert_eq!(size_of::<IcrLow>(), 4);
    assert_eq!(size_of::<IcrHigh>(), 4);
    assert_eq!(size_of::<Icr>(), 8);
    assert_eq!(size_of::<LvtTimer>(), 4);
    assert_eq!(size_of::<LvtLint>(), 4);
    assert_eq!(size_of::<DivideConfig>(), 4);
    assert_eq!(size_of::<Base>(), 8);
    assert_eq!(size_of::<Field>(), 2);
    assert_eq!(size_of::<Cpuid01>(), 16);
    assert_eq!(align_of::<Cpuid01>(), 4);
    assert_eq!(offset_of!(Cpuid01, eax), 0);
    assert_eq!(offset_of!(Cpuid01, ebx), 4);
    assert_eq!(offset_of!(Cpuid01, ecx), 8);
    assert_eq!(offset_of!(Cpuid01, edx), 12);
    assert_eq!(size_of::<X2Apic>(), 0);
}

#[test]
fn enum_try_from_roundtrip_and_invalid_values() {
    assert_eq!(IcrDeliveryMode::try_from(0b000), Ok(IcrDeliveryMode::Fixed));
    assert_eq!(
        IcrDeliveryMode::try_from(0b001),
        Ok(IcrDeliveryMode::LowestPriority)
    );
    assert_eq!(IcrDeliveryMode::try_from(0b010), Ok(IcrDeliveryMode::Smi));
    assert_eq!(IcrDeliveryMode::try_from(0b011), Err(0b011));
    assert_eq!(IcrDeliveryMode::try_from(0b100), Ok(IcrDeliveryMode::Nmi));
    assert_eq!(IcrDeliveryMode::try_from(0b101), Ok(IcrDeliveryMode::Init));
    assert_eq!(
        IcrDeliveryMode::try_from(0b110),
        Ok(IcrDeliveryMode::StartUp)
    );
    assert_eq!(IcrDeliveryMode::try_from(0b111), Err(0b111));

    assert_eq!(
        IcrDestinationMode::try_from(0),
        Ok(IcrDestinationMode::Physical)
    );
    assert_eq!(
        IcrDestinationMode::try_from(1),
        Ok(IcrDestinationMode::Logical)
    );
    assert_eq!(IcrDestinationMode::try_from(2), Err(2));

    assert_eq!(IcrDeliveryStatus::try_from(0), Ok(IcrDeliveryStatus::Idle));
    assert_eq!(
        IcrDeliveryStatus::try_from(1),
        Ok(IcrDeliveryStatus::SendPending)
    );
    assert_eq!(IcrDeliveryStatus::try_from(2), Err(2));

    assert_eq!(IcrLevel::try_from(0), Ok(IcrLevel::DeAssert));
    assert_eq!(IcrLevel::try_from(1), Ok(IcrLevel::Assert));
    assert_eq!(IcrLevel::try_from(2), Err(2));

    assert_eq!(IcrTriggerMode::try_from(0), Ok(IcrTriggerMode::Edge));
    assert_eq!(IcrTriggerMode::try_from(1), Ok(IcrTriggerMode::Level));
    assert_eq!(IcrTriggerMode::try_from(2), Err(2));

    assert_eq!(
        IcrDestinationShorthand::try_from(0b00),
        Ok(IcrDestinationShorthand::NoShorthand)
    );
    assert_eq!(
        IcrDestinationShorthand::try_from(0b01),
        Ok(IcrDestinationShorthand::Self_)
    );
    assert_eq!(
        IcrDestinationShorthand::try_from(0b10),
        Ok(IcrDestinationShorthand::AllIncludingSelf)
    );
    assert_eq!(
        IcrDestinationShorthand::try_from(0b11),
        Ok(IcrDestinationShorthand::AllButSelf)
    );
    assert_eq!(IcrDestinationShorthand::try_from(4), Err(4));

    assert_eq!(TimerMode::try_from(0b00), Ok(TimerMode::OneShot));
    assert_eq!(TimerMode::try_from(0b01), Ok(TimerMode::Periodic));
    assert_eq!(TimerMode::try_from(0b10), Err(0b10));

    assert_eq!(LvtDeliveryMode::try_from(0b000), Ok(LvtDeliveryMode::Fixed));
    assert_eq!(LvtDeliveryMode::try_from(0b001), Err(0b001));
    assert_eq!(LvtDeliveryMode::try_from(0b010), Ok(LvtDeliveryMode::Smi));
    assert_eq!(LvtDeliveryMode::try_from(0b100), Ok(LvtDeliveryMode::Nmi));
    assert_eq!(LvtDeliveryMode::try_from(0b101), Ok(LvtDeliveryMode::Init));
    assert_eq!(
        LvtDeliveryMode::try_from(0b111),
        Ok(LvtDeliveryMode::ExtInt)
    );

    assert_eq!(LvtPinPolarity::try_from(0), Ok(LvtPinPolarity::ActiveHigh));
    assert_eq!(LvtPinPolarity::try_from(1), Ok(LvtPinPolarity::ActiveLow));
    assert_eq!(LvtPinPolarity::try_from(2), Err(2));

    assert_eq!(LvtTriggerMode::try_from(0), Ok(LvtTriggerMode::Edge));
    assert_eq!(LvtTriggerMode::try_from(1), Ok(LvtTriggerMode::Level));
    assert_eq!(LvtTriggerMode::try_from(2), Err(2));

    for (raw, expected) in [
        (0b0000, TimerDivide::By2),
        (0b0001, TimerDivide::By4),
        (0b0010, TimerDivide::By8),
        (0b0011, TimerDivide::By16),
        (0b1000, TimerDivide::By32),
        (0b1001, TimerDivide::By64),
        (0b1010, TimerDivide::By128),
        (0b1011, TimerDivide::By1),
    ] {
        assert_eq!(TimerDivide::try_from(raw), Ok(expected));
    }
    assert_eq!(TimerDivide::try_from(0b0100), Err(0b0100));
}

#[test]
fn bitfield_golden_vectors() {
    // IcrLow
    let mut low = IcrLow::new();
    low.set_vector(0xE1);
    low.set_delivery_mode(IcrDeliveryMode::StartUp); // 0b110 << 8 = 0x600
    low.set_destination_mode(IcrDestinationMode::Logical); // 1 << 11 = 0x800
    low.set_delivery_status(IcrDeliveryStatus::SendPending); // 1 << 12 = 0x1000
    low.set_level(IcrLevel::Assert); // 1 << 14 = 0x4000
    low.set_trigger_mode(IcrTriggerMode::Level); // 1 << 15 = 0x8000
    low.set_destination_shorthand(IcrDestinationShorthand::AllIncludingSelf); // 0b10 << 18 = 0x8_0000
    assert_eq!(
        low.raw(),
        0xE1 | (0b110 << 8) | (1 << 11) | (1 << 12) | (1 << 14) | (1 << 15) | (0b10 << 18)
    );
    assert_eq!(low.vector(), 0xE1);
    assert_eq!(low.delivery_mode(), Ok(IcrDeliveryMode::StartUp));
    assert_eq!(low.destination_mode(), IcrDestinationMode::Logical);
    assert_eq!(low.delivery_status(), IcrDeliveryStatus::SendPending);
    assert_eq!(low.level(), IcrLevel::Assert);
    assert_eq!(low.trigger_mode(), IcrTriggerMode::Level);
    assert_eq!(
        low.destination_shorthand(),
        IcrDestinationShorthand::AllIncludingSelf
    );

    // IcrHigh (xAPIC [31:24] vs x2APIC [31:0])
    let mut high = IcrHigh::new();
    high.set_xapic_destination(0xAB);
    assert_eq!(high.raw(), 0xAB00_0000);
    assert_eq!(high.xapic_destination(), 0xAB);
    high.set_x2apic_destination(0xDEAD_BEEF);
    assert_eq!(high.raw(), 0xDEAD_BEEF);
    assert_eq!(high.x2apic_destination(), 0xDEAD_BEEF);
    assert_eq!(high.xapic_destination(), 0xDE);

    // Icr 64-bit union parity
    let icr = Icr::from_parts(
        IcrLow::from_raw(0x1122_3344),
        IcrHigh::from_raw(0x5566_7788),
    );
    assert_eq!(icr.raw(), 0x5566_7788_1122_3344);
    assert_eq!(icr.low().raw(), 0x1122_3344);
    assert_eq!(icr.high().raw(), 0x5566_7788);

    // LvtTimer
    let mut timer = LvtTimer::new();
    timer.set_vector(0x40);
    timer.set_delivery_status(true); // bit 12
    timer.set_masked(true); // bit 16
    timer.set_mode(TimerMode::Periodic); // 0b01 << 17
    assert_eq!(timer.raw(), 0x40 | (1 << 12) | (1 << 16) | (1 << 17));
    assert_eq!(timer.vector(), 0x40);
    assert!(timer.delivery_status());
    assert!(timer.is_masked());
    assert_eq!(timer.mode(), Ok(TimerMode::Periodic));

    // LvtLint
    let mut lint = LvtLint::new();
    lint.set_vector(0x2F);
    lint.set_delivery_mode(LvtDeliveryMode::ExtInt); // 0b111 << 8
    lint.set_delivery_status(true); // bit 12
    lint.set_pin_polarity(LvtPinPolarity::ActiveLow); // bit 13
    lint.set_remote_irr(true); // bit 14
    lint.set_trigger_mode(LvtTriggerMode::Level); // bit 15
    lint.set_masked(true); // bit 16
    assert_eq!(
        lint.raw(),
        0x2F | (0b111 << 8) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 15) | (1 << 16)
    );
    assert_eq!(lint.vector(), 0x2F);
    assert_eq!(lint.delivery_mode(), Ok(LvtDeliveryMode::ExtInt));
    assert!(lint.delivery_status());
    assert_eq!(lint.pin_polarity(), LvtPinPolarity::ActiveLow);
    assert!(lint.remote_irr());
    assert_eq!(lint.trigger_mode(), LvtTriggerMode::Level);
    assert!(lint.is_masked());

    // DivideConfig (bit 2 always 0)
    for (div, expected_raw) in [
        (TimerDivide::By2, 0b0000),
        (TimerDivide::By4, 0b0001),
        (TimerDivide::By8, 0b0010),
        (TimerDivide::By16, 0b0011),
        (TimerDivide::By32, 0b1000),
        (TimerDivide::By64, 0b1001),
        (TimerDivide::By128, 0b1010),
        (TimerDivide::By1, 0b1011),
    ] {
        let dcr = DivideConfig::from_divide(div);
        assert_eq!(dcr.raw(), expected_raw);
        assert_eq!(dcr.raw() & (1 << 2), 0);
        assert_eq!(dcr.divide(), Ok(div));
    }

    // Base (IA32_APIC_BASE MSR 0x1B)
    let mut base = Base::new();
    base.set_boot_strap_processor(true); // bit 8
    base.set_x2apic(true); // bit 10
    base.set_apic_globally_enabled(true); // bit 11
    base.set_apic_pfn(DEFAULT_APIC_PFN); // 0xFEE00 << 12 = 0xFEE0_0000
    assert_eq!(base.raw(), 0xFEE0_0D00);
    assert!(base.is_boot_strap_processor());
    assert!(base.is_x2apic());
    assert!(base.is_apic_globally_enabled());
    assert_eq!(base.apic_pfn(), DEFAULT_APIC_PFN);
    assert_eq!(base.apic_physical_address(), 0xFEE0_0000);

    // Cpuid01
    let cpuid = Cpuid01 {
        eax: 0x0009_06EA,
        ebx: 0x0710_0800, // initial_apic_id = 0x07
        ecx: 1 << 21,     // x2apic_supported = 1
        edx: 0xBFEB_FBFF,
    };
    assert_eq!(cpuid.initial_apic_id(), 0x07);
    assert!(cpuid.x2apic_supported());
    assert!(!(Cpuid01 { ecx: 0, ..cpuid }).x2apic_supported());
}

#[test]
fn field_x2apic_msr_mapping() {
    assert_eq!(BASE_MSR, 0x1B);
    assert_eq!(DEFAULT_APIC_PFN, 0xFEE00);
    assert_eq!(SVR_ENABLE_BIT, 0x100);

    assert_eq!(APIC_ID_REG.xapic(), 0x020);
    assert_eq!(APIC_ID_REG.x2apic(), 0x802);

    assert_eq!(EOI_REG.xapic(), 0x0B0);
    assert_eq!(EOI_REG.x2apic(), 0x80B);

    assert_eq!(SVR_REG.xapic(), 0x0F0);
    assert_eq!(SVR_REG.x2apic(), 0x80F);

    assert_eq!(ICR_REG.xapic(), 0x300);
    assert_eq!(ICR_REG.x2apic(), 0x830);

    assert_eq!(LVT_TIMER_REG.xapic(), 0x320);
    assert_eq!(LVT_TIMER_REG.x2apic(), 0x832);

    assert_eq!(LVT_LINT0_REG.xapic(), 0x350);
    assert_eq!(LVT_LINT0_REG.x2apic(), 0x835);

    assert_eq!(LVT_LINT1_REG.xapic(), 0x360);
    assert_eq!(LVT_LINT1_REG.x2apic(), 0x836);

    assert_eq!(INITIAL_COUNT_REG.xapic(), 0x380);
    assert_eq!(INITIAL_COUNT_REG.x2apic(), 0x838);

    assert_eq!(CURRENT_COUNT_REG.xapic(), 0x390);
    assert_eq!(CURRENT_COUNT_REG.x2apic(), 0x839);

    assert_eq!(DIVIDE_CONFIG_REG.xapic(), 0x3E0);
    assert_eq!(DIVIDE_CONFIG_REG.x2apic(), 0x83E);
}

#[test]
fn send_nmi_all_but_self_golden_encoding() {
    let mut cmd = Controller::make_base_icr(0, IcrDeliveryMode::Nmi, IcrDestinationMode::Physical);
    let mut low = cmd.low();
    low.set_destination_shorthand(IcrDestinationShorthand::AllButSelf);
    cmd.set_low(low);

    assert_eq!(cmd.low().raw(), 0x000C_4400);
    assert_eq!(cmd.high().raw(), 0);
    assert_eq!(cmd.raw(), 0x0000_0000_000C_4400);

    // Also verify end-to-end through Controller::send_nmi_shorthand on both xAPIC & x2APIC
    let io = MockIo::new();
    let page = AlignedMmioPage::new();
    // SAFETY: `page` is a live 4 KiB-aligned backing and `MockIo` performs no real hardware IO.
    let xapic = Controller::XApic(unsafe { XApic::from_mapped_base(page.as_mut_u8_ptr()) });
    // SAFETY: `MockIo` records events in-memory without touching hardware.
    unsafe { xapic.send_nmi_shorthand_with_io(&io, IcrDestinationShorthand::AllButSelf) };
    assert_eq!(
        io.events(),
        vec![
            IoEvent::MmioWrite {
                offset: 0x310,
                value: 0,
            },
            IoEvent::MmioWrite {
                offset: 0x300,
                value: 0x000C_4400,
            },
        ]
    );

    let io2 = MockIo::new();
    let x2apic = Controller::X2Apic(X2Apic);
    // SAFETY: `MockIo` records events in-memory without executing real MSRs.
    unsafe { x2apic.send_nmi_shorthand_with_io(&io2, IcrDestinationShorthand::AllButSelf) };
    assert_eq!(
        io2.events(),
        vec![IoEvent::WrMsr {
            msr: 0x830,
            value: 0x0000_0000_000C_4400,
        }]
    );
}

#[test]
fn xapic_write_icr_writes_high_strictly_before_low() {
    let io = MockIo::new();
    let page = AlignedMmioPage::new();
    // SAFETY: `page` is a live 4 KiB-aligned backing and `MockIo` performs no real hardware IO.
    let ctrl = Controller::XApic(unsafe { XApic::from_mapped_base(page.as_mut_u8_ptr()) });

    // SAFETY: `MockIo` records events in-memory without touching hardware.
    unsafe { ctrl.send_ipi_with_io(&io, 0x55, 0x0A, false) };

    let events = io.events();
    assert_eq!(events.len(), 2);
    assert_eq!(
        events[0],
        IoEvent::MmioWrite {
            offset: 0x310,
            value: 0x0A00_0000,
        }
    );
    assert_eq!(
        events[1],
        IoEvent::MmioWrite {
            offset: 0x300,
            value: 0x0000_4055,
        }
    );
}

#[test]
fn xapic_volatile_mmio_real_aligned_buffer() {
    // Exercises actual `HardwareIo` (`read_volatile` / `write_volatile`) under host & Miri!
    let page = AlignedMmioPage::new();
    let base_ptr = page.as_mut_u8_ptr();
    // SAFETY: `page` is a live 4 KiB-aligned `UnsafeCell` backing accessed strictly on this
    // single thread exclusively through raw pointers derived from `page.0.get()`.
    let xapic = unsafe { XApic::from_mapped_base(base_ptr) };
    let ctrl = Controller::XApic(xapic);

    let mut cmd =
        Controller::make_base_icr(0x42, IcrDeliveryMode::Fixed, IcrDestinationMode::Physical);
    XApic::set_icr_longhand_destination(&mut cmd, 0x03);
    // SAFETY: Strictly single-threaded access to live 4 KiB `UnsafeCell` test backing.
    unsafe {
        ctrl.write_icr(cmd);

        assert_eq!(page.read_word(0x310), 0x0300_0000);
        assert_eq!(page.read_word(0x300), 0x0000_4042);

        // Register read/write round-trip through volatile MMIO
        ctrl.set_timer_initial_count(0x1234_5678);
        assert_eq!(page.read_word(0x380), 0x1234_5678);

        page.write_word(0x390, 0x0000_ABCD);
        assert_eq!(ctrl.read_timer_current_count(), 0x0000_ABCD);

        page.write_word(0x0F0, 0x0000_0010);
        ctrl.software_enable(0xFF);
        assert_eq!(page.read_word(0x0F0), 0x0000_01FF);

        ctrl.signal_eoi();
        assert_eq!(page.read_word(0x0B0), 0);
    }
}

#[test]
fn xapic_null_base_is_safe_noop() {
    // SAFETY: Null base is explicitly permitted and turns MMIO operations into no-ops.
    let xapic = unsafe { XApic::from_mapped_base(core::ptr::null_mut()) };
    assert!(xapic.mapped_base().is_null());
    // SAFETY: Null `mapped_base` returns `0` / performs no-op without dereferencing memory.
    unsafe {
        assert_eq!(xapic.read_register(CURRENT_COUNT_REG), 0);
        xapic.write_register(EOI_REG, 0);
        xapic.write_icr(Icr::new());
    }
}

#[test]
fn x2apic_write_icr_to_mask_splits_clusters_and_skips_empty() {
    let io = MockIo::new();
    let ctrl = Controller::X2Apic(X2Apic);

    // Bits set in cluster 0 (APIC 0, 3), cluster 1 EMPTY, cluster 2 (APIC 32, 47), cluster 3 (APIC 63)
    let mask: u64 = (1u64 << 0) | (1u64 << 3) | (1u64 << 32) | (1u64 << 47) | (1u64 << 63);
    // SAFETY: `MockIo` records events in-memory without executing real MSRs.
    unsafe { ctrl.send_mult_nmis_with_io(&io, mask) };

    // Expected low: vector=0, delivery_mode=Nmi (0b100 << 8), destination_mode=Logical (1 << 11),
    // level=Assert (1 << 14), trigger=Edge => 0x0000_4C00
    let expected_low: u64 = 0x0000_4C00;

    assert_eq!(
        io.events(),
        vec![
            IoEvent::WrMsr {
                msr: 0x830,
                value: (0x0000_0009u64 << 32) | expected_low,
            },
            IoEvent::WrMsr {
                msr: 0x830,
                value: (0x0002_8001u64 << 32) | expected_low,
            },
            IoEvent::WrMsr {
                msr: 0x830,
                value: (0x0003_8000u64 << 32) | expected_low,
            },
        ]
    );

    // Zero mask produces zero writes.
    let io_empty = MockIo::new();
    // SAFETY: `MockIo` records events in-memory without executing real MSRs.
    unsafe { ctrl.send_mult_nmis_with_io(&io_empty, 0) };
    assert!(io_empty.events().is_empty());
}

#[test]
fn xapic_write_icr_to_mask_truncates_to_8_bits() {
    let io = MockIo::new();
    let page = AlignedMmioPage::new();
    // SAFETY: `page` is a live 4 KiB-aligned backing and `MockIo` performs no real hardware IO.
    let ctrl = Controller::XApic(unsafe { XApic::from_mapped_base(page.as_mut_u8_ptr()) });

    // SAFETY: `MockIo` records events in-memory without touching hardware.
    unsafe { ctrl.send_mult_ipis_with_io(&io, 0x33, 0xFFFF_00A5, true) };

    // LowestPriority (0b001 << 8) | Logical (1 << 11) | Assert (1 << 14) | vector 0x33 = 0x4933
    assert_eq!(
        io.events(),
        vec![
            IoEvent::MmioWrite {
                offset: 0x310,
                value: 0xA500_0000,
            },
            IoEvent::MmioWrite {
                offset: 0x300,
                value: 0x0000_4933,
            },
        ]
    );
}

#[test]
fn controller_create_and_enable_all_paths() {
    // 1. Already enabled in x2APIC mode -> returns X2Apic without calling map_phys
    let io = MockIo::new();
    let mut base = Base::new();
    base.set_apic_pfn(DEFAULT_APIC_PFN);
    base.set_apic_globally_enabled(true);
    base.set_x2apic(true);
    io.set_msr(BASE_MSR, base.raw());

    let mut mapped_called = false;
    // SAFETY: `MockIo` performs no real hardware MSR reads/writes.
    let ctrl = unsafe {
        Controller::create_with_io(&io, |_| {
            mapped_called = true;
            core::ptr::null_mut()
        })
    };
    assert_eq!(ctrl, Controller::X2Apic(X2Apic));
    assert!(!mapped_called);

    // 2. Already enabled in xAPIC mode -> maps physical address from IA32_APIC_BASE
    let io = MockIo::new();
    let mut base = Base::new();
    base.set_apic_pfn(0xFEE01);
    base.set_apic_globally_enabled(true);
    base.set_x2apic(false);
    io.set_msr(BASE_MSR, base.raw());

    let mut mapped_phys = 0u64;
    let fake_page = AlignedMmioPage::new();
    let fake_ptr = fake_page.as_mut_u8_ptr();
    // SAFETY: `MockIo` performs no real hardware IO; `fake_ptr` points to a live 4 KiB page.
    let ctrl = unsafe {
        Controller::create_with_io(&io, |phys| {
            mapped_phys = phys;
            fake_ptr
        })
    };
    assert_eq!(mapped_phys, 0xFEE0_1000);
    // SAFETY: `fake_ptr` points to a live 4 KiB-aligned `UnsafeCell` backing.
    assert_eq!(
        ctrl,
        Controller::XApic(unsafe { XApic::from_mapped_base(fake_ptr) })
    );

    // 3. Disabled with zero PFN, x2APIC supported -> sets DEFAULT_APIC_PFN + enables x2APIC
    let io = MockIo::new().with_cpuid(Cpuid01 {
        ecx: 1 << 21,
        ..Default::default()
    });
    io.set_msr(BASE_MSR, 0);
    // SAFETY: `MockIo` performs no real hardware MSR reads/writes.
    let ctrl =
        unsafe { Controller::create_with_io(&io, |_| panic!("should not map MMIO for x2APIC")) };
    assert_eq!(ctrl, Controller::X2Apic(X2Apic));
    let written_base = Base::from_raw(*io.msrs.borrow().get(&BASE_MSR).unwrap());
    assert_eq!(written_base.apic_pfn(), DEFAULT_APIC_PFN);
    assert!(Controller::is_any_enabled(written_base));
    assert!(Controller::is_x2apic_enabled(written_base));

    // 4. Disabled with zero PFN, x2APIC NOT supported -> enables xAPIC with DEFAULT_APIC_PFN and maps 0xFEE0_0000
    let io = MockIo::new().with_cpuid(Cpuid01 {
        ecx: 0,
        ..Default::default()
    });
    io.set_msr(BASE_MSR, 0);
    let mut mapped_phys = 0u64;
    // SAFETY: `MockIo` performs no real hardware IO; `fake_ptr` points to a live 4 KiB page.
    let ctrl = unsafe {
        Controller::create_with_io(&io, |phys| {
            mapped_phys = phys;
            fake_ptr
        })
    };
    assert_eq!(mapped_phys, 0xFEE0_0000);
    // SAFETY: `fake_ptr` points to a live 4 KiB-aligned `UnsafeCell` backing.
    assert_eq!(
        ctrl,
        Controller::XApic(unsafe { XApic::from_mapped_base(fake_ptr) })
    );
    let written_base = Base::from_raw(*io.msrs.borrow().get(&BASE_MSR).unwrap());
    assert_eq!(written_base.apic_pfn(), DEFAULT_APIC_PFN);
    assert!(Controller::is_any_enabled(written_base));
    assert!(!Controller::is_x2apic_enabled(written_base));
}

#[test]
fn current_apic_id_xapic_vs_x2apic() {
    let io = MockIo::new().with_cpuid(Cpuid01 {
        ebx: 0x2A00_0000,
        ..Default::default()
    });
    io.set_msr(APIC_ID_REG.x2apic(), 0x0000_0123);

    // SAFETY: Null base is permitted.
    let xapic = Controller::XApic(unsafe { XApic::from_mapped_base(core::ptr::null_mut()) });
    // SAFETY: `MockIo` performs no real hardware IO.
    assert_eq!(unsafe { xapic.current_apic_id_with_io(&io) }, 0x2A);

    let x2apic = Controller::X2Apic(X2Apic);
    // SAFETY: `MockIo` performs no real hardware MSR read.
    assert_eq!(unsafe { x2apic.current_apic_id_with_io(&io) }, 0x0123);
}

#[test]
fn high_level_ipi_timer_lint_eoi_svr_operations() {
    let io = MockIo::new();
    let ctrl = Controller::X2Apic(X2Apic);

    // send_smi, send_init_ipi, send_startup_ipi (apic_id and shorthand), send_mult_*
    // SAFETY: `MockIo` records events in-memory without executing real MSRs.
    unsafe {
        ctrl.send_smi_with_io(&io, 0x10);
        ctrl.send_smi_shorthand_with_io(&io, IcrDestinationShorthand::Self_);
        ctrl.send_init_ipi_with_io(&io, 0x11);
        ctrl.send_init_ipi_shorthand_with_io(&io, IcrDestinationShorthand::AllIncludingSelf);
        ctrl.send_startup_ipi_with_io(&io, 0x08, 0x12);
        ctrl.send_startup_ipi_shorthand_with_io(&io, 0x09, IcrDestinationShorthand::AllButSelf);
        ctrl.send_mult_smis_with_io(&io, 0x01);
        ctrl.send_mult_init_ipis_with_io(&io, 0x02);
        ctrl.send_mult_startup_ipis_with_io(&io, 0x0A, 0x04);
    }

    let events = io.events();
    assert_eq!(events.len(), 9);
    // send_smi(0x10): delivery=Smi (0x200), level=Assert (0x4000), high=0x10
    assert_eq!(
        events[0],
        IoEvent::WrMsr {
            msr: 0x830,
            value: (0x10u64 << 32) | 0x4200
        }
    );
    // send_smi_shorthand(Self_): shorthand=0b01 << 18 = 0x4_0000
    assert_eq!(
        events[1],
        IoEvent::WrMsr {
            msr: 0x830,
            value: 0x0004_4200
        }
    );
    // send_init_ipi(0x11): delivery=Init (0x500), level=Assert (0x4000)
    assert_eq!(
        events[2],
        IoEvent::WrMsr {
            msr: 0x830,
            value: (0x11u64 << 32) | 0x4500
        }
    );
    // send_init_ipi_shorthand(AllIncludingSelf): shorthand=0b10 << 18 = 0x8_0000
    assert_eq!(
        events[3],
        IoEvent::WrMsr {
            msr: 0x830,
            value: 0x0008_4500
        }
    );
    // send_startup_ipi(0x08, 0x12): delivery=StartUp (0x600), vector=0x08
    assert_eq!(
        events[4],
        IoEvent::WrMsr {
            msr: 0x830,
            value: (0x12u64 << 32) | 0x4608
        }
    );
    // send_startup_ipi_shorthand(0x09, AllButSelf): shorthand=0b11 << 18 = 0xC_0000
    assert_eq!(
        events[5],
        IoEvent::WrMsr {
            msr: 0x830,
            value: 0x000C_4609
        }
    );
    // send_mult_smis(0x01): Logical (0x800) | Smi (0x200) | Assert (0x4000) = 0x4A00
    assert_eq!(
        events[6],
        IoEvent::WrMsr {
            msr: 0x830,
            value: (0x01u64 << 32) | 0x4A00
        }
    );
    // send_mult_init_ipis(0x02): Logical (0x800) | Init (0x500) | Assert (0x4000) = 0x4D00
    assert_eq!(
        events[7],
        IoEvent::WrMsr {
            msr: 0x830,
            value: (0x02u64 << 32) | 0x4D00
        }
    );
    // send_mult_startup_ipis(0x0A, 0x04): Logical (0x800) | StartUp (0x600) | Assert (0x4000) | 0x0A = 0x4E0A
    assert_eq!(
        events[8],
        IoEvent::WrMsr {
            msr: 0x830,
            value: (0x04u64 << 32) | 0x4E0A
        }
    );

    // Timer configure, initial count, read current count, stop
    let io_t = MockIo::new();
    io_t.set_msr(CURRENT_COUNT_REG.x2apic(), 0x7777);
    // SAFETY: `MockIo` records events in-memory without executing real MSRs.
    unsafe {
        ctrl.configure_timer_with_io(&io_t, 0x30, TimerMode::Periodic, TimerDivide::By16, false);
        ctrl.set_timer_initial_count_with_io(&io_t, 0x1000);
        assert_eq!(ctrl.read_timer_current_count_with_io(&io_t), 0x7777);
        ctrl.stop_timer_with_io(&io_t);
    }

    assert_eq!(
        io_t.events(),
        vec![
            IoEvent::WrMsr {
                msr: 0x83E,
                value: 0b0011,
            },
            IoEvent::WrMsr {
                msr: 0x832,
                value: 0x30 | (1 << 17),
            },
            IoEvent::WrMsr {
                msr: 0x838,
                value: 0x1000,
            },
            IoEvent::RdMsr {
                msr: 0x839,
                value: 0x7777,
            },
            IoEvent::RdMsr {
                msr: 0x832,
                value: 0x30 | (1 << 17),
            },
            IoEvent::WrMsr {
                msr: 0x832,
                value: 0x30 | (1 << 17) | (1 << 16),
            },
            IoEvent::WrMsr {
                msr: 0x838,
                value: 0,
            },
        ]
    );

    // LINT0, LINT1, EOI, SVR
    let io_l = MockIo::new();
    io_l.set_msr(SVR_REG.x2apic(), 0x0000_1200);
    // SAFETY: `MockIo` records events in-memory without executing real MSRs.
    unsafe {
        ctrl.configure_lint0_with_io(
            &io_l,
            0x20,
            LvtDeliveryMode::ExtInt,
            LvtTriggerMode::Level,
            LvtPinPolarity::ActiveLow,
            false,
        );
        ctrl.configure_lint1_with_io(
            &io_l,
            0x00,
            LvtDeliveryMode::Nmi,
            LvtTriggerMode::Edge,
            LvtPinPolarity::ActiveHigh,
            true,
        );
        ctrl.signal_eoi_with_io(&io_l);
        ctrl.software_enable_with_io(&io_l, DEFAULT_SPURIOUS_VECTOR);
    }

    assert_eq!(
        io_l.events(),
        vec![
            IoEvent::WrMsr {
                msr: 0x835,
                value: 0x20 | (0b111 << 8) | (1 << 13) | (1 << 15),
            },
            IoEvent::WrMsr {
                msr: 0x836,
                value: (0b100 << 8) | (1 << 16),
            },
            IoEvent::WrMsr {
                msr: 0x80B,
                value: 0,
            },
            IoEvent::RdMsr {
                msr: 0x80F,
                value: 0x0000_1200,
            },
            IoEvent::WrMsr {
                msr: 0x80F,
                value: 0x0000_13FF,
            },
        ]
    );

    // Verify xAPIC MMIO read-modify-write for stop_timer & software_enable,
    // plus send_ipi_shorthand and send_nmi(apic_id)
    let io_x = MockIo::new();
    io_x.set_mmio(LVT_TIMER_REG.xapic(), 0x0002_0030);
    io_x.set_mmio(SVR_REG.xapic(), 0x0000_0010);
    let page = AlignedMmioPage::new();
    // SAFETY: `page` is a live 4 KiB-aligned backing and `MockIo` performs no real hardware IO.
    let xapic = Controller::XApic(unsafe { XApic::from_mapped_base(page.as_mut_u8_ptr()) });
    // SAFETY: `MockIo` records events in-memory without touching hardware.
    unsafe {
        xapic.stop_timer_with_io(&io_x);
        xapic.software_enable_with_io(&io_x, 0xFE);
        xapic.send_ipi_shorthand_with_io(&io_x, 0x77, IcrDestinationShorthand::Self_, true);
        xapic.send_nmi_with_io(&io_x, 0x04);
    }
    assert_eq!(
        io_x.events(),
        vec![
            IoEvent::MmioRead {
                offset: 0x320,
                value: 0x0002_0030,
            },
            IoEvent::MmioWrite {
                offset: 0x320,
                value: 0x0003_0030,
            },
            IoEvent::MmioWrite {
                offset: 0x380,
                value: 0,
            },
            IoEvent::MmioRead {
                offset: 0x0F0,
                value: 0x0000_0010,
            },
            IoEvent::MmioWrite {
                offset: 0x0F0,
                value: 0x0000_01FE,
            },
            IoEvent::MmioWrite {
                offset: 0x310,
                value: 0,
            },
            IoEvent::MmioWrite {
                offset: 0x300,
                value: 0x0004_4177,
            },
            IoEvent::MmioWrite {
                offset: 0x310,
                value: 0x0400_0000,
            },
            IoEvent::MmioWrite {
                offset: 0x300,
                value: 0x0000_4400,
            },
        ]
    );
}

// =============================================================================
// Regression tests for review findings & edge-case coverage
// =============================================================================

#[test]
fn field_validation_try_new_and_const_new() {
    // Valid boundary offsets: 0x000 and 0xFF0 (16-byte aligned, < 0x1000)
    const FIRST: Field = Field::new(0x000);
    const LAST: Field = Field::new(0xFF0);
    assert_eq!(Field::try_new(0x000), Some(FIRST));
    assert_eq!(FIRST.xapic(), 0x000);
    assert_eq!(FIRST.x2apic(), 0x800);

    assert_eq!(Field::try_new(0xFF0), Some(LAST));
    assert_eq!(LAST.xapic(), 0xFF0);
    assert_eq!(LAST.x2apic(), 0x8FF);

    assert_eq!(Field::try_new(0x300), Some(ICR_REG));

    // Unaligned and out-of-bounds offsets must be rejected
    for bad in [
        0x001, 0x004, 0x008, 0x00F, 0x021, 0x314, 0xFF4, 0xFFF, 0x1000, 0x1010, 0xFFF0, 0xFFFF,
    ] {
        assert_eq!(
            Field::try_new(bad),
            None,
            "expected None for offset {bad:#x}"
        );
    }
}

#[test]
#[should_panic(expected = "APIC register offset must be < 0x1000 and 16-byte aligned")]
fn field_new_panics_on_oob() {
    let _ = Field::new(0x1000);
}

#[test]
#[should_panic(expected = "APIC register offset must be < 0x1000 and 16-byte aligned")]
fn field_new_panics_on_unaligned() {
    let _ = Field::new(0x004);
}

#[test]
fn divide_config_reserved_bits_ignored_and_preserved() {
    // Retained C++ parity (apic_def.h:188-191): `divide_low` [1:0] and `divide_high` [3]
    // are separate fields excluding reserved bit 2 and upper bits [31:4]. `divide()` decodes
    // only those two fields (ignoring reserved bits) and setters preserve reserved bits.
    for (div, expected_raw) in [
        (TimerDivide::By2, 0b0000),
        (TimerDivide::By4, 0b0001),
        (TimerDivide::By8, 0b0010),
        (TimerDivide::By16, 0b0011),
        (TimerDivide::By32, 0b1000),
        (TimerDivide::By64, 0b1001),
        (TimerDivide::By128, 0b1010),
        (TimerDivide::By1, 0b1011),
    ] {
        let with_reserved = DivideConfig::from_raw(expected_raw | (1 << 2) | 0xDEAD_BEE0);
        assert_eq!(with_reserved.divide(), Ok(div));
    }

    let mut dcr = DivideConfig::from_raw(0xABCD_EF04); // bit 2 and upper reserved bits set
    dcr.set_divide_low(0b10);
    dcr.set_divide_high(0b1);
    assert_eq!(dcr.raw(), 0xABCD_EF0E); // bit 2 (0x4) and [31:4] preserved
    assert_eq!(dcr.divide(), Ok(TimerDivide::By128));
}

#[test]
fn vector_and_destination_truncation() {
    // `make_base_icr` truncates vector > 0xFF to low 8 bits without bleeding into delivery_mode
    let icr = Controller::make_base_icr(
        0x1234_56AB,
        IcrDeliveryMode::Fixed,
        IcrDestinationMode::Physical,
    );
    assert_eq!(icr.low().vector(), 0xAB);
    assert_eq!(icr.low().delivery_mode(), Ok(IcrDeliveryMode::Fixed));
    assert_eq!(icr.low().raw(), 0x0000_40AB);
    assert_eq!(icr.high().raw(), 0);

    // xAPIC `send_ipi`, `send_ipi_shorthand`, `send_mult_ipis` truncate vector to 8 bits and
    // destination to 8 bits
    let io = MockIo::new();
    let page = AlignedMmioPage::new();
    // SAFETY: `page` is a live 4 KiB-aligned backing and `MockIo` performs no real hardware IO.
    let xapic = Controller::XApic(unsafe { XApic::from_mapped_base(page.as_mut_u8_ptr()) });
    // SAFETY: `MockIo` records events in-memory without touching hardware.
    unsafe {
        xapic.send_ipi_with_io(&io, 0xFFFF_FF55, 0x1234_560A, false);
        xapic.send_ipi_shorthand_with_io(&io, 0xABCD_EF77, IcrDestinationShorthand::Self_, true);
        xapic.send_mult_ipis_with_io(&io, 0xDEAD_BE33, 0xFFFF_FFFF_FFFF_00A5, false);
    }
    assert_eq!(
        io.events(),
        vec![
            IoEvent::MmioWrite {
                offset: 0x310,
                value: 0x0A00_0000,
            },
            IoEvent::MmioWrite {
                offset: 0x300,
                value: 0x0000_4055,
            },
            IoEvent::MmioWrite {
                offset: 0x310,
                value: 0,
            },
            IoEvent::MmioWrite {
                offset: 0x300,
                value: 0x0004_4177,
            },
            IoEvent::MmioWrite {
                offset: 0x310,
                value: 0xA500_0000,
            },
            IoEvent::MmioWrite {
                offset: 0x300,
                value: 0x0000_4833,
            },
        ]
    );
}

#[test]
fn xapic_icr_high_preserves_low_24_bits() {
    // Direct IcrHigh::set_xapic_destination preserves bits [23:0]
    let mut high = IcrHigh::from_raw(0x1234_5678);
    high.set_xapic_destination(0xCD);
    assert_eq!(high.raw(), 0xCD34_5678);
    assert_eq!(high.xapic_destination(), 0xCD);

    // XApic::set_icr_longhand_destination preserves bits [23:0] and truncates destination > 0xFF
    let mut icr = Icr::from_parts(
        IcrLow::from_raw(0x0000_4042),
        IcrHigh::from_raw(0x00AB_CDEF),
    );
    XApic::set_icr_longhand_destination(&mut icr, 0x1234_56EF);
    assert_eq!(icr.high().raw(), 0xEFAB_CDEF);
    assert_eq!(icr.low().raw(), 0x0000_4042);

    // XApic::write_icr_to_mask_with_io preserves bits [23:0] of command_template.high
    let io = MockIo::new();
    let page = AlignedMmioPage::new();
    // SAFETY: `page` is a live 4 KiB-aligned backing and `MockIo` performs no real hardware IO.
    let xapic = unsafe { XApic::from_mapped_base(page.as_mut_u8_ptr()) };
    // SAFETY: `MockIo` records events in-memory without touching hardware.
    unsafe { xapic.write_icr_to_mask_with_io(&io, icr, 0x9999_0042) };
    assert_eq!(
        io.events(),
        vec![
            IoEvent::MmioWrite {
                offset: 0x310,
                value: 0x42AB_CDEF,
            },
            IoEvent::MmioWrite {
                offset: 0x300,
                value: 0x0000_4042,
            },
        ]
    );
}

#[test]
fn x2apic_full_32bit_destination_and_apic_id() {
    let mut cmd =
        Controller::make_base_icr(0x42, IcrDeliveryMode::Fixed, IcrDestinationMode::Physical);
    X2Apic::set_icr_longhand_destination(&mut cmd, 0xDEAD_BEEF);
    assert_eq!(cmd.high().raw(), 0xDEAD_BEEF);
    assert_eq!(cmd.high().x2apic_destination(), 0xDEAD_BEEF);

    let io = MockIo::new();
    io.set_msr(APIC_ID_REG.x2apic(), 0xFEDC_BA98);
    let ctrl = Controller::X2Apic(X2Apic);
    // SAFETY: `MockIo` records events in-memory without executing real MSRs.
    unsafe {
        assert_eq!(ctrl.current_apic_id_with_io(&io), 0xFEDC_BA98);
        ctrl.send_ipi_with_io(&io, 0x42, 0xFEDC_BA98, false);
        ctrl.send_nmi_with_io(&io, 0x8000_0123);
    }
    assert_eq!(
        io.events(),
        vec![
            IoEvent::RdMsr {
                msr: 0x802,
                value: 0xFEDC_BA98,
            },
            IoEvent::WrMsr {
                msr: 0x830,
                value: (0xFEDC_BA98u64 << 32) | 0x0000_4042,
            },
            IoEvent::WrMsr {
                msr: 0x830,
                value: (0x8000_0123u64 << 32) | 0x0000_4400,
            },
        ]
    );
}

#[test]
fn mode_flag_without_global_enable_is_false() {
    let mut base = Base::new();
    base.set_x2apic(true);
    base.set_apic_globally_enabled(false);
    assert!(!Controller::is_any_enabled(base));
    assert!(!Controller::is_x2apic_enabled(base));

    base.set_boot_strap_processor(true);
    base.set_apic_pfn(DEFAULT_APIC_PFN);
    assert!(!Controller::is_any_enabled(base));
    assert!(!Controller::is_x2apic_enabled(base));
}

#[test]
fn enable_preserves_nonzero_pfn_and_bsp() {
    // Nonzero custom PFN + BSP flag must both be preserved across enable(true)
    let io = MockIo::new();
    let mut initial = Base::new();
    initial.set_boot_strap_processor(true);
    initial.set_apic_pfn(0xABCDE);
    initial.set_apic_globally_enabled(false);
    initial.set_x2apic(false);
    io.set_msr(BASE_MSR, initial.raw());

    // SAFETY: `MockIo` records MSR operations in-memory without touching hardware.
    assert!(unsafe { Controller::enable_with_io(&io, true) });
    let written = Base::from_raw(*io.msrs.borrow().get(&BASE_MSR).unwrap());
    assert!(written.is_boot_strap_processor());
    assert_eq!(written.apic_pfn(), 0xABCDE);
    assert!(written.is_apic_globally_enabled());
    assert!(written.is_x2apic());

    // Switching use_x2apic=false clears bit 10 while preserving BSP, EN, and nonzero PFN
    // SAFETY: `MockIo` records MSR operations in-memory without touching hardware.
    assert!(unsafe { Controller::enable_with_io(&io, false) });
    let written2 = Base::from_raw(*io.msrs.borrow().get(&BASE_MSR).unwrap());
    assert!(written2.is_boot_strap_processor());
    assert_eq!(written2.apic_pfn(), 0xABCDE);
    assert!(written2.is_apic_globally_enabled());
    assert!(!written2.is_x2apic());

    // Zero PFN with BSP set populates DEFAULT_APIC_PFN while preserving BSP
    let io_zero_pfn = MockIo::new();
    let mut bsp_only = Base::new();
    bsp_only.set_boot_strap_processor(true);
    io_zero_pfn.set_msr(BASE_MSR, bsp_only.raw());
    // SAFETY: `MockIo` records MSR operations in-memory without touching hardware.
    assert!(unsafe { Controller::enable_with_io(&io_zero_pfn, false) });
    let written3 = Base::from_raw(*io_zero_pfn.msrs.borrow().get(&BASE_MSR).unwrap());
    assert!(written3.is_boot_strap_processor());
    assert_eq!(written3.apic_pfn(), DEFAULT_APIC_PFN);
    assert!(written3.is_apic_globally_enabled());
    assert!(!written3.is_x2apic());
}

#[test]
fn xapic_new_with_zero_base_skips_map_callback() {
    let io = MockIo::new();
    io.set_msr(BASE_MSR, 0);

    let mut map_called = false;
    // SAFETY: `MockIo` performs no real hardware MSR read.
    let xapic = unsafe {
        XApic::new_with_io(&io, |_| {
            map_called = true;
            core::ptr::null_mut()
        })
    };
    assert!(!map_called);
    assert!(xapic.mapped_base().is_null());
    assert_eq!(
        io.events(),
        vec![IoEvent::RdMsr {
            msr: BASE_MSR,
            value: 0,
        }]
    );
}

#[test]
fn xapic_null_base_with_mock_emits_no_events() {
    let io = MockIo::new();
    // SAFETY: Null base is explicitly permitted and turns MMIO ops into no-ops.
    let xapic = unsafe { XApic::from_mapped_base(core::ptr::null_mut()) };
    let ctrl = Controller::XApic(xapic);

    // SAFETY: `MockIo` performs no real hardware IO; null base skips all MMIO ops.
    unsafe {
        assert_eq!(xapic.read_register_with_io(&io, CURRENT_COUNT_REG), 0);
        xapic.write_register_with_io(&io, EOI_REG, 0);
        xapic.write_icr_with_io(&io, Icr::new());
        xapic.write_icr_to_mask_with_io(&io, Icr::new(), 0xFF);
        ctrl.send_nmi_shorthand_with_io(&io, IcrDestinationShorthand::AllButSelf);
        ctrl.stop_timer_with_io(&io);
        ctrl.software_enable_with_io(&io, 0xFF);
        ctrl.signal_eoi_with_io(&io);
    }
    assert!(io.events().is_empty());
}

#[test]
fn bitfield_clearing_and_oversize_masks() {
    // IcrLow: clearing every field preserves reserved bits [13], [17:16], [31:20]
    let mut low = IcrLow::from_raw(0xFFFF_FFFF);
    assert_eq!(low.delivery_mode(), Err(0b111));
    low.set_vector(0);
    low.set_delivery_mode(IcrDeliveryMode::Fixed);
    low.set_destination_mode(IcrDestinationMode::Physical);
    low.set_delivery_status(IcrDeliveryStatus::Idle);
    low.set_level(IcrLevel::DeAssert);
    low.set_trigger_mode(IcrTriggerMode::Edge);
    low.set_destination_shorthand(IcrDestinationShorthand::NoShorthand);
    assert_eq!(low.raw(), (1 << 13) | (0b11 << 16) | 0xFFF0_0000);

    // Icr: set_low / set_high preserve the opposite 32-bit half
    let mut icr = Icr::from_raw(0xDEAD_BEEF_1234_5678);
    icr.set_low(IcrLow::new());
    assert_eq!(icr.raw(), 0xDEAD_BEEF_0000_0000);
    icr.set_low(IcrLow::from_raw(0xCAFE_BABE));
    icr.set_high(IcrHigh::new());
    assert_eq!(icr.raw(), 0x0000_0000_CAFE_BABE);

    // LvtTimer: clearing all fields preserves reserved bits [11:8], [15:13], [31:19]
    let mut timer = LvtTimer::from_raw(0xFFFF_FFFF);
    assert_eq!(timer.mode(), Err(0b11));
    timer.set_vector(0);
    timer.set_delivery_status(false);
    timer.set_masked(false);
    timer.set_mode(TimerMode::OneShot);
    assert_eq!(timer.raw(), (0xF << 8) | (0b111 << 13) | (0x1FFF << 19));

    // LvtLint: clearing all fields preserves reserved bits [11], [31:17]
    let mut lint = LvtLint::from_raw(0xFFFF_FFFF);
    assert_eq!(lint.delivery_mode(), Ok(LvtDeliveryMode::ExtInt));
    lint.set_vector(0);
    lint.set_delivery_mode(LvtDeliveryMode::Fixed);
    lint.set_delivery_status(false);
    lint.set_pin_polarity(LvtPinPolarity::ActiveHigh);
    lint.set_remote_irr(false);
    lint.set_trigger_mode(LvtTriggerMode::Edge);
    lint.set_masked(false);
    assert_eq!(lint.raw(), (1 << 11) | (0x7FFF << 17));
    assert_eq!(LvtLint::from_raw(0b011 << 8).delivery_mode(), Err(0b011));

    // DivideConfig: oversize masks cannot bleed outside [1:0] or [3], and clearing preserves [2] and [31:4]
    let mut dcr = DivideConfig::new();
    dcr.set_divide_low(0xFFFF_FFFF);
    assert_eq!(dcr.raw(), 0b0011);
    dcr.set_divide_high(0xFFFF_FFFF);
    assert_eq!(dcr.raw(), 0b1011);
    let mut dcr_all = DivideConfig::from_raw(0xFFFF_FFFF);
    dcr_all.set_divide_low(0);
    dcr_all.set_divide_high(0);
    assert_eq!(dcr_all.raw(), 0xFFFF_FFF4);

    // Base: oversize PFN masked to 24 bits [35:12]; clearing preserves reserved [7:0], [9], [63:36]
    let mut base = Base::new();
    base.set_apic_pfn(0xFFFF_FFFF_FFFF_FFFF);
    assert_eq!(base.raw(), 0x0000_000F_FFFF_F000);
    assert_eq!(base.apic_pfn(), 0x00FF_FFFF);

    let mut base_all = Base::from_raw(0xFFFF_FFFF_FFFF_FFFF);
    base_all.set_boot_strap_processor(false);
    base_all.set_x2apic(false);
    base_all.set_apic_globally_enabled(false);
    base_all.set_apic_pfn(0);
    assert_eq!(base_all.raw(), 0xFFFF_FFF0_0000_02FF);
}
