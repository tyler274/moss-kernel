//! x86_64 Local APIC / x2APIC and IOAPIC interrupt controller driver.

use alloc::{boxed::Box, sync::Arc};
use core::{
    ptr,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence},
};

use libkernel::{
    error::{KernelError, Result},
    memory::{
        PAGE_SIZE,
        address::PA,
        address_space::{KernAddressSpace, VirtualMemory},
        region::PhysMemoryRegion,
    },
};
use log::info;

use crate::{
    drivers::mmio::{MmioRegion, map_mmio_region},
    interrupts::{
        InterruptConfig, InterruptContext, InterruptController, InterruptDescriptor,
        InterruptManager, TriggerMode, get_interrupt_root, set_interrupt_root,
    },
    sync::SpinLock,
};

use super::{
    X86_64, acpi,
    cpu_ops::{self, IA32_APIC_BASE},
    percpu,
};

/// First IDT vector assigned to IOAPIC external IRQs (`Spi(0..IRQ_SPI_COUNT)`).
pub const IRQ_SPI_BASE_VECTOR: u8 = 0x20;
/// Number of IOAPIC IRQ vectors routed (`0x20..=0x37`, covering all 24 IOAPIC pins).
pub const IRQ_SPI_COUNT: usize = 24;
/// First IDT vector dynamically allocated for PCIe MSI / MSI-X interrupts.
pub const IRQ_MSI_BASE_VECTOR: u8 = 0x40;
/// Number of PCIe MSI / MSI-X vectors (`0x40..=0x5F`).
pub const IRQ_MSI_COUNT: usize = 32;
/// Local APIC one-shot timer interrupt vector (`InterruptDescriptor::Ppi(0)`).
pub const APIC_TIMER_VECTOR: u8 = 0xEC;
/// Local APIC performance-monitoring counter overflow vector (Fixed PMI).
pub const APIC_PERF_VECTOR: u8 = 0xEE;
/// Cross-CPU kernel IPI vector (`InterruptDescriptor::Ipi(0)` for `cpu_messenger`).
pub const APIC_IPI_VECTOR: u8 = 0xF0;
/// Fast lock-free cross-CPU TLB shootdown IPI vector (handled directly in IDT).
pub const APIC_TLB_SHOOTDOWN_VECTOR: u8 = 0xF1;
/// Local APIC spurious interrupt vector (must NOT send EOI).
pub const APIC_SPURIOUS_VECTOR: u8 = 0xFF;

// IA32_APIC_BASE MSR control bits.
const APIC_BASE_ENABLE: u64 = 1 << 11;
const APIC_BASE_X2APIC: u64 = 1 << 10;

// Local APIC MMIO offsets (x2APIC MSR = 0x800 + (offset >> 4)).
const LAPIC_REG_ID: u32 = 0x020;
const LAPIC_REG_TPR: u32 = 0x080;
const LAPIC_REG_EOI: u32 = 0x0B0;
const LAPIC_REG_SVR: u32 = 0x0F0;
const LAPIC_REG_ICR_LOW: u32 = 0x300;
const LAPIC_REG_ICR_HIGH: u32 = 0x310;
const LAPIC_REG_LVT_TIMER: u32 = 0x320;
const LAPIC_REG_LVT_PERF: u32 = 0x340;
const LAPIC_REG_LVT_LINT0: u32 = 0x350;
const LAPIC_REG_LVT_LINT1: u32 = 0x360;
const LAPIC_REG_LVT_ERROR: u32 = 0x370;
const LAPIC_REG_TIMER_ICR: u32 = 0x380;
const LAPIC_REG_TIMER_CCR: u32 = 0x390;
const LAPIC_REG_TIMER_DCR: u32 = 0x3E0;

const X2APIC_MSR_BASE: u32 = 0x800;
const X2APIC_MSR_ICR: u32 = 0x830;

const LVT_MASKED: u32 = 1 << 16;
const SVR_APIC_ENABLE: u32 = 1 << 8;

/// Local APIC timer divide-by-16 configuration (`TDCR = 0x3`).
pub const APIC_TIMER_DIV_16: u32 = 0x3;

// IOAPIC indirect registers.
const IOAPIC_IOREGSEL: usize = 0x00;
const IOAPIC_IOWIN: usize = 0x10;
const IOAPIC_REG_VER: u32 = 0x01;
const IOAPIC_REG_REDIR_BASE: u32 = 0x10;
const IOAPIC_REDIR_MASK: u32 = 1 << 16;
const IOAPIC_REDIR_LEVEL: u32 = 1 << 15;
const IOAPIC_REDIR_LOW_ACTIVE: u32 = 1 << 13;

/// Global lock-free Local APIC transport mode (shared read-only after BSP init).
static X2APIC_ACTIVE: AtomicBool = AtomicBool::new(false);
static LAPIC_MMIO_VA: AtomicUsize = AtomicUsize::new(0);
static SPURIOUS_IRQS: AtomicU64 = AtomicU64::new(0);

/// Returns `true` if x2APIC MSR mode is active.
#[inline]
pub fn is_x2apic() -> bool {
    X2APIC_ACTIVE.load(Ordering::Acquire)
}

/// Returns total spurious APIC interrupts observed across all CPUs.
#[allow(dead_code)]
pub fn spurious_irqs() -> u64 {
    SPURIOUS_IRQS.load(Ordering::Relaxed)
}

#[inline]
fn x2apic_supported() -> bool {
    (cpu_ops::cpuid(1, 0).ecx & (1 << 21)) != 0
}

/// Masks all lines on any legacy 8259 PIC (safe no-op on PIC-less Firecracker).
unsafe fn mask_legacy_8259_pic() {
    unsafe {
        cpu_ops::outb(0xA1, 0xFF);
        cpu_ops::outb(0x21, 0xFF);
    }
}

#[inline]
unsafe fn lapic_read(reg_offset: u32) -> u32 {
    if is_x2apic() {
        let msr = X2APIC_MSR_BASE + (reg_offset >> 4);
        unsafe { cpu_ops::rdmsr(msr) as u32 }
    } else {
        let base = LAPIC_MMIO_VA.load(Ordering::Acquire);
        debug_assert!(base != 0, "xAPIC MMIO base not mapped");
        let ptr = ptr::with_exposed_provenance::<u32>(base + reg_offset as usize);
        unsafe { ptr.read_volatile() }
    }
}

#[inline]
unsafe fn lapic_write(reg_offset: u32, val: u32) {
    if is_x2apic() {
        let msr = X2APIC_MSR_BASE + (reg_offset >> 4);
        unsafe { cpu_ops::wrmsr(msr, val as u64) };
    } else {
        let base = LAPIC_MMIO_VA.load(Ordering::Acquire);
        debug_assert!(base != 0, "xAPIC MMIO base not mapped");
        let ptr = ptr::with_exposed_provenance_mut::<u32>(base + reg_offset as usize);
        unsafe { ptr.write_volatile(val) };
    }
}

/// Signals Local APIC End-of-Interrupt (lock-free, safe in interrupt context).
#[inline]
pub fn send_eoi() {
    unsafe {
        lapic_write(LAPIC_REG_EOI, 0);
    }
}

/// Reads the current CPU's Local APIC ID directly from the Local APIC.
#[inline]
pub fn current_apic_id() -> u32 {
    let raw = unsafe { lapic_read(LAPIC_REG_ID) };
    if is_x2apic() { raw } else { raw >> 24 }
}

/// Enables the Local APIC (in x2APIC or xAPIC mode) on the current CPU.
pub fn enable_local_apic_on_current_cpu() {
    unsafe {
        let mut apic_base = cpu_ops::rdmsr(IA32_APIC_BASE);
        if (apic_base & APIC_BASE_ENABLE) == 0 {
            apic_base |= APIC_BASE_ENABLE;
            cpu_ops::wrmsr(IA32_APIC_BASE, apic_base);
        }
        if is_x2apic() && (apic_base & APIC_BASE_X2APIC) == 0 {
            apic_base |= APIC_BASE_X2APIC;
            cpu_ops::wrmsr(IA32_APIC_BASE, apic_base);
        }

        // Accept all interrupt priorities and enable APIC with spurious vector 0xFF.
        lapic_write(LAPIC_REG_TPR, 0);
        lapic_write(
            LAPIC_REG_SVR,
            SVR_APIC_ENABLE | (APIC_SPURIOUS_VECTOR as u32),
        );

        // Mask local interrupt lines until explicitly configured.
        lapic_write(LAPIC_REG_LVT_LINT0, LVT_MASKED);
        lapic_write(LAPIC_REG_LVT_LINT1, LVT_MASKED);
        lapic_write(LAPIC_REG_LVT_ERROR, LVT_MASKED);
        lapic_write(LAPIC_REG_LVT_TIMER, LVT_MASKED | (APIC_TIMER_VECTOR as u32));
        lapic_write(LAPIC_REG_LVT_PERF, LVT_MASKED | (APIC_PERF_VECTOR as u32));
        lapic_write(LAPIC_REG_TIMER_DCR, APIC_TIMER_DIV_16);
        lapic_write(LAPIC_REG_TIMER_ICR, 0);
    }
}

/// Sends a raw Local APIC Interrupt Command Register (ICR) command to `dest_apic_id`.
unsafe fn send_icr(dest_apic_id: u32, icr_low: u32) {
    // Ensure all prior shared-memory writes (mailboxes, AP boot params) are visible
    // before delivering the IPI.
    fence(Ordering::SeqCst);

    if is_x2apic() {
        let value = ((dest_apic_id as u64) << 32) | (icr_low as u64);
        unsafe { cpu_ops::wrmsr(X2APIC_MSR_ICR, value) };
    } else {
        unsafe {
            while (lapic_read(LAPIC_REG_ICR_LOW) & (1 << 12)) != 0 {
                cpu_ops::pause();
            }
            lapic_write(LAPIC_REG_ICR_HIGH, (dest_apic_id & 0xFF) << 24);
            lapic_write(LAPIC_REG_ICR_LOW, icr_low);
            while (lapic_read(LAPIC_REG_ICR_LOW) & (1 << 12)) != 0 {
                cpu_ops::pause();
            }
        }
    }
}

/// Sends a Fixed-delivery IPI for `vector` to hardware `dest_apic_id`.
pub fn send_fixed_ipi(dest_apic_id: u32, vector: u8) {
    // Delivery mode = 000b (Fixed), Level = 1 (Assert), Trigger = 0 (Edge).
    let icr_low = (vector as u32) | (1 << 14);
    unsafe { send_icr(dest_apic_id, icr_low) };
}

/// Sends an INIT IPI to `dest_apic_id` (SMP AP reset sequence).
pub fn send_init_ipi(dest_apic_id: u32) {
    if is_x2apic() {
        // Intel SDM Vol. 3A §10.12.9: x2APIC INIT assert (level=1, trigger=edge).
        unsafe { send_icr(dest_apic_id, 0x0000_4500) };
    } else {
        // xAPIC INIT level assert followed by level deassert.
        unsafe {
            send_icr(dest_apic_id, 0x0000_C500);
            send_icr(dest_apic_id, 0x0000_8500);
        }
    }
}

/// Sends a Startup IPI (SIPI) to `dest_apic_id` targeting real-mode page `vector_page`
/// (physical start address `vector_page * 4096`).
pub fn send_sipi(dest_apic_id: u32, vector_page: u8) {
    // Delivery mode = 110b (Start-Up), vector = physical page number < 0x100.
    let icr_low = 0x0000_0600 | (vector_page as u32);
    unsafe { send_icr(dest_apic_id, icr_low) };
}

/// Programs the current CPU's Local APIC timer in one-shot mode (divide-by-16).
pub fn arm_timer_oneshot(initial_count: u32) {
    unsafe {
        lapic_write(LAPIC_REG_TIMER_DCR, APIC_TIMER_DIV_16);
        lapic_write(LAPIC_REG_LVT_TIMER, APIC_TIMER_VECTOR as u32);
        lapic_write(LAPIC_REG_TIMER_ICR, initial_count.max(1));
    }
}

/// Programs the current CPU's Local APIC timer in `IA32_TSC_DEADLINE` one-shot
/// mode (Intel/KVM CPUs advertising `CPUID.01H:ECX[24]`).
pub fn arm_timer_tsc_deadline(deadline_tsc: u64) {
    const LVT_TIMER_MODE_TSC_DEADLINE: u32 = 2 << 17;
    unsafe {
        lapic_write(
            LAPIC_REG_LVT_TIMER,
            LVT_TIMER_MODE_TSC_DEADLINE | (APIC_TIMER_VECTOR as u32),
        );
        // SDM Vol. 3A §10.5.4.1: serialize LVT write before WRMSR to IA32_TSC_DEADLINE.
        core::sync::atomic::fence(Ordering::SeqCst);
        cpu_ops::wrmsr(cpu_ops::IA32_TSC_DEADLINE, deadline_tsc.max(1));
    }
}

/// Masks and disarms the current CPU's Local APIC timer in TSC-Deadline mode.
pub fn mask_timer_tsc_deadline() {
    unsafe {
        cpu_ops::wrmsr(cpu_ops::IA32_TSC_DEADLINE, 0);
        lapic_write(LAPIC_REG_LVT_TIMER, LVT_MASKED | (APIC_TIMER_VECTOR as u32));
    }
}

/// Masks and stops the current CPU's Local APIC timer.
pub fn mask_timer() {
    unsafe {
        lapic_write(LAPIC_REG_LVT_TIMER, LVT_MASKED | (APIC_TIMER_VECTOR as u32));
        lapic_write(LAPIC_REG_TIMER_ICR, 0);
    }
}

/// Unmasks the current CPU's Local APIC performance-monitoring overflow vector
/// (`APIC_PERF_VECTOR`, Fixed delivery mode).
pub fn unmask_perf_lvt() {
    unsafe {
        lapic_write(LAPIC_REG_LVT_PERF, APIC_PERF_VECTOR as u32);
    }
}

/// Masks the current CPU's Local APIC performance-monitoring overflow vector.
pub fn mask_perf_lvt() {
    unsafe {
        lapic_write(LAPIC_REG_LVT_PERF, LVT_MASKED | (APIC_PERF_VECTOR as u32));
    }
}

/// Starts a masked countdown with `initial_count` (divide-by-16) for calibration.
pub fn start_timer_calibration(initial_count: u32) {
    unsafe {
        lapic_write(LAPIC_REG_TIMER_DCR, APIC_TIMER_DIV_16);
        lapic_write(LAPIC_REG_LVT_TIMER, LVT_MASKED | (APIC_TIMER_VECTOR as u32));
        lapic_write(LAPIC_REG_TIMER_ICR, initial_count);
    }
}

/// Reads the current Local APIC timer countdown register (`TCCR`).
#[inline]
pub fn read_timer_current_count() -> u32 {
    unsafe { lapic_read(LAPIC_REG_TIMER_CCR) }
}

struct IoApic {
    mmio: MmioRegion,
    gsi_base: u32,
    max_redirs: u32,
}

impl IoApic {
    fn new(mmio: MmioRegion, gsi_base: u32) -> Self {
        let mut ioapic = Self {
            mmio,
            gsi_base,
            max_redirs: 0,
        };
        let ver = ioapic.read_reg(IOAPIC_REG_VER);
        ioapic.max_redirs = ((ver >> 16) & 0xFF) + 1;
        for pin in 0..ioapic.max_redirs {
            ioapic.mask_pin(pin);
        }
        ioapic
    }

    // IOREGSEL and IOWIN are fixed, aligned offsets inside the one-page
    // window `init_bsp` maps, so these accesses cannot fail.
    fn read_reg(&self, reg: u32) -> u32 {
        self.mmio
            .write::<u32>(IOAPIC_IOREGSEL, reg)
            .and_then(|()| self.mmio.read::<u32>(IOAPIC_IOWIN))
            .expect("IOAPIC registers lie inside the mapped page")
    }

    fn write_reg(&self, reg: u32, val: u32) {
        self.mmio
            .write::<u32>(IOAPIC_IOREGSEL, reg)
            .and_then(|()| self.mmio.write::<u32>(IOAPIC_IOWIN, val))
            .expect("IOAPIC registers lie inside the mapped page");
    }

    fn mask_pin(&self, pin: u32) {
        if pin >= self.max_redirs {
            return;
        }
        let reg_lo = IOAPIC_REG_REDIR_BASE + pin * 2;
        let cur = self.read_reg(reg_lo);
        self.write_reg(reg_lo, cur | IOAPIC_REDIR_MASK);
    }

    fn route_gsi(&self, gsi: u32, vector: u8, dest_apic_id: u32, trigger: TriggerMode) {
        if gsi < self.gsi_base {
            return;
        }
        let pin = gsi - self.gsi_base;
        if pin >= self.max_redirs {
            return;
        }

        let mut lo = vector as u32;
        match trigger {
            TriggerMode::EdgeRising => {}
            TriggerMode::EdgeFalling => lo |= IOAPIC_REDIR_LOW_ACTIVE,
            TriggerMode::LevelHigh => lo |= IOAPIC_REDIR_LEVEL,
            TriggerMode::LevelLow => lo |= IOAPIC_REDIR_LEVEL | IOAPIC_REDIR_LOW_ACTIVE,
        }
        let hi = (dest_apic_id & 0xFF) << 24;

        let reg_lo = IOAPIC_REG_REDIR_BASE + pin * 2;
        self.write_reg(reg_lo + 1, hi);
        self.write_reg(reg_lo, lo);
    }
}

struct X86_64InterruptContext {
    desc: InterruptDescriptor,
}

impl InterruptContext for X86_64InterruptContext {
    fn descriptor(&self) -> InterruptDescriptor {
        self.desc
    }
}

impl Drop for X86_64InterruptContext {
    fn drop(&mut self) {
        send_eoi();
    }
}

/// Moss `InterruptController` backed by x2APIC/xAPIC + IOAPIC.
pub struct X86_64ApicController {
    ioapic: Option<IoApic>,
    bsp_apic_id: u32,
}

// SAFETY: `IoApic` contains a kernel MMIO virtual address serialized by `InterruptManager`'s `SpinLock`.
unsafe impl Send for X86_64ApicController {}
unsafe impl Sync for X86_64ApicController {}

impl InterruptController for X86_64ApicController {
    fn enable_interrupt(&mut self, i: InterruptConfig) {
        match i.descriptor {
            InterruptDescriptor::Spi(gsi) => {
                if gsi < IRQ_SPI_COUNT
                    && let Some(ioapic) = &self.ioapic
                {
                    let vector = IRQ_SPI_BASE_VECTOR + gsi as u8;
                    ioapic.route_gsi(gsi as u32, vector, self.bsp_apic_id, i.trigger);
                }
            }
            InterruptDescriptor::Ppi(0) => {
                // Local APIC timer LVT is unmasked when `arm_timer_oneshot` programs a deadline.
            }
            InterruptDescriptor::Ppi(_) => {}
            InterruptDescriptor::Ipi(_) => {
                // Fixed-vector IPIs are always deliverable once LAPIC SVR is enabled.
            }
        }
    }

    fn disable_interrupt(&mut self, i: InterruptDescriptor) {
        match i {
            InterruptDescriptor::Spi(gsi) => {
                if let Some(ioapic) = &self.ioapic
                    && (gsi as u32) >= ioapic.gsi_base
                {
                    ioapic.mask_pin(gsi as u32 - ioapic.gsi_base);
                }
            }
            InterruptDescriptor::Ppi(0) => mask_timer(),
            InterruptDescriptor::Ppi(_) | InterruptDescriptor::Ipi(_) => {}
        }
    }

    fn read_active_interrupt(&mut self) -> Option<Box<dyn InterruptContext>> {
        let local = percpu::current();
        let vec = local.active_irq_vector.swap(0, Ordering::AcqRel);
        if vec == 0 {
            return None;
        }

        let desc = match vec {
            APIC_TIMER_VECTOR => {
                local.timer_irqs.fetch_add(1, Ordering::Relaxed);
                InterruptDescriptor::Ppi(0)
            }
            APIC_IPI_VECTOR => {
                local.ipi_irqs.fetch_add(1, Ordering::Relaxed);
                InterruptDescriptor::Ipi(0)
            }
            v if (IRQ_SPI_BASE_VECTOR..IRQ_SPI_BASE_VECTOR + IRQ_SPI_COUNT as u8).contains(&v) => {
                InterruptDescriptor::Spi((v - IRQ_SPI_BASE_VECTOR) as usize)
            }
            _ => {
                send_eoi();
                return None;
            }
        };

        Some(Box::new(X86_64InterruptContext { desc }))
    }

    fn raise_ipi(&mut self, target_cpu_id: usize) {
        if let Some(apic_id) = acpi::topology().apic_id_for_cpu(target_cpu_id) {
            send_fixed_ipi(apic_id, APIC_IPI_VECTOR);
        }
    }

    fn enable_core(&mut self, _cpu_id: usize) {
        enable_local_apic_on_current_cpu();
    }

    fn parse_fdt_interrupt_regs(
        &self,
        _iter: &mut dyn Iterator<Item = u32>,
    ) -> Result<InterruptConfig> {
        Err(KernelError::NotSupported)
    }
}

/// Initializes the BSP Local APIC (x2APIC preferred, xAPIC MMIO fallback) and
/// IOAPIC, and registers `X86_64ApicController` as Moss's root interrupt manager.
pub fn init_bsp() -> Result<()> {
    let topo = acpi::topology();

    unsafe { mask_legacy_8259_pic() };

    let use_x2apic = x2apic_supported();
    if use_x2apic {
        X2APIC_ACTIVE.store(true, Ordering::Release);
    } else {
        let lapic_va =
            X86_64::kern_address_space()
                .lock_save_irq()
                .map_mmio(PhysMemoryRegion::new(
                    PA::from_value(topo.lapic_phys as usize),
                    PAGE_SIZE,
                ))?;
        LAPIC_MMIO_VA.store(lapic_va.value(), Ordering::Release);
    }

    enable_local_apic_on_current_cpu();

    let ioapic = if topo.ioapic_phys != 0 {
        let ioapic_regs = map_mmio_region(PA::from_value(topo.ioapic_phys as usize), PAGE_SIZE)?;
        Some(IoApic::new(ioapic_regs, topo.ioapic_gsi_base))
    } else {
        None
    };

    let ioapic_redirs = ioapic.as_ref().map_or(0, |io| io.max_redirs);
    let controller = Arc::new(SpinLock::new(X86_64ApicController {
        ioapic,
        bsp_apic_id: topo.bsp_apic_id,
    }));
    let manager = InterruptManager::new(
        if use_x2apic {
            "x86_64 x2APIC + IOAPIC"
        } else {
            "x86_64 xAPIC + IOAPIC"
        },
        controller,
    );
    set_interrupt_root(manager);

    info!(
        "x86_64 APIC online: mode={}, bsp_apic_id={}, lapic=0x{:x}, ioapic=0x{:x} ({} redirs)",
        if use_x2apic { "x2APIC" } else { "xAPIC" },
        current_apic_id(),
        topo.lapic_phys,
        topo.ioapic_phys,
        ioapic_redirs,
    );

    Ok(())
}

type MsiHandlerFn = fn(u8);

static MSI_ALLOC_MASK: AtomicU64 = AtomicU64::new(0);
static MSI_IRQ_COUNTS: [AtomicU64; IRQ_MSI_COUNT] = [const { AtomicU64::new(0) }; IRQ_MSI_COUNT];
static MSI_HANDLERS: SpinLock<[Option<MsiHandlerFn>; IRQ_MSI_COUNT]> =
    SpinLock::new([None; IRQ_MSI_COUNT]);

/// Allocates a free x86_64 MSI / MSI-X IDT vector in `0x40..=0x5F` and
/// optionally registers a fast IRQ callback invoked before EOI.
pub fn alloc_msi_vector(handler: Option<MsiHandlerFn>) -> Option<u8> {
    loop {
        let cur = MSI_ALLOC_MASK.load(Ordering::Acquire);
        let free_idx = (0..IRQ_MSI_COUNT).find(|&i| (cur & (1u64 << i)) == 0)?;
        let next = cur | (1u64 << free_idx);
        if MSI_ALLOC_MASK
            .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            if let Some(h) = handler {
                MSI_HANDLERS.lock_save_irq()[free_idx] = Some(h);
            }
            return Some(IRQ_MSI_BASE_VECTOR + free_idx as u8);
        }
    }
}

/// Returns the number of MSI / MSI-X interrupts delivered on `vector`.
pub fn msi_irq_count(vector: u8) -> u64 {
    if vector < IRQ_MSI_BASE_VECTOR {
        return 0;
    }
    let idx = (vector - IRQ_MSI_BASE_VECTOR) as usize;
    if idx < IRQ_MSI_COUNT {
        MSI_IRQ_COUNTS[idx].load(Ordering::Acquire)
    } else {
        0
    }
}

/// Hardware IRQ entry point invoked from `x86_64_exception_handler` for vectors `>= 32`.
pub fn dispatch_irq(vector: u8) {
    if vector == APIC_SPURIOUS_VECTOR {
        SPURIOUS_IRQS.fetch_add(1, Ordering::Relaxed);
        return;
    }

    if vector == APIC_PERF_VECTOR {
        crate::kernel::memguard::on_overflow_irq();
        send_eoi();
        return;
    }

    if vector >= IRQ_MSI_BASE_VECTOR && ((vector - IRQ_MSI_BASE_VECTOR) as usize) < IRQ_MSI_COUNT {
        let idx = (vector - IRQ_MSI_BASE_VECTOR) as usize;
        MSI_IRQ_COUNTS[idx].fetch_add(1, Ordering::Release);
        let handler = MSI_HANDLERS.lock_save_irq()[idx];
        if let Some(cb) = handler {
            cb(vector);
        }
        send_eoi();
        return;
    }

    let local = percpu::current();
    local.active_irq_vector.store(vector, Ordering::Release);

    if let Some(root) = get_interrupt_root() {
        root.handle_interrupt();
    }

    // If no handler consumed the vector (e.g. unclaimed IRQ), still issue EOI so
    // the Local APIC ISR bit does not wedge subsequent interrupts.
    if local.active_irq_vector.swap(0, Ordering::AcqRel) != 0 {
        send_eoi();
    }
}
