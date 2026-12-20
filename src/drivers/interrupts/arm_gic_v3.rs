//! ARM GICv3 interrupt controller driver.
//!
//! Uses [`moss_ostd::typed_io`] (`mmio_regs!` over [`MmioRegion`]) for all
//! Distributor (`GICD`), Redistributor (`GICR`), and SGI/PPI MMIO accesses —
//! eliminating `&mut` references to device memory.

use crate::{
    arch::ArchImpl,
    drivers::{
        Driver, DriverManager, fdt_prober,
        init::PlatformBus,
        probe::{DeviceDescriptor, DeviceMatchType},
    },
    interrupts::{
        InterruptConfig, InterruptContext, InterruptController, InterruptDescriptor,
        InterruptManager, TriggerMode, set_interrupt_root,
    },
    kernel_driver,
    sync::SpinLock,
};
use aarch64_cpu::registers::{MPIDR_EL1, Readable};
use alloc::{boxed::Box, sync::Arc};
use core::arch::asm;
use libkernel::{
    error::{KernelError, Result},
    memory::{
        address::{PA, VA},
        address_space::{KernAddressSpace, VirtualMemory},
        region::PhysMemoryRegion,
    },
};
use log::{info, warn};
use moss_ostd::{mmio::MmioRegion, mmio_regs};

use super::arm_gic_v2::GicInterruptID;

/// Minimum byte size covering the GICv3 Distributor register map through `IROUTER[987]`.
const GICD_MIN_SIZE: usize = 0x7FE0;
/// Size of one GICv3 Redistributor control (`RD_base`) or `SGI_base` frame (`64 KiB`).
const GICR_FRAME_SIZE: usize = 0x1_0000;

// GICv3 Distributor array register base offsets and counts.
const GICD_IGROUPR_OFFSET: usize = 0x0080;
const GICD_ISENABLER_OFFSET: usize = 0x0100;
const GICD_ICENABLER_OFFSET: usize = 0x0180;
const GICD_ICPENDR_OFFSET: usize = 0x0280;
const GICD_IPRIORITYR_OFFSET: usize = 0x0400;
const GICD_ICFGR_OFFSET: usize = 0x0C00;
const GICD_IROUTER_OFFSET: usize = 0x6100;

const GICD_BITMAP_COUNT: usize = 0x20;
const GICD_IPRIORITYR_COUNT: usize = 0x100;
const GICD_ICFGR_COUNT: usize = 0x40;
const GICD_IROUTER_COUNT: usize = 988;

// GICv3 Redistributor SGI/PPI priority array base offset and count.
const GICR_IPRIORITYR_OFFSET: usize = 0x0400;
const GICR_IPRIORITYR_COUNT: usize = 8;

mmio_regs! {
    /// GICv3 Distributor fixed scalar registers.
    struct GicDistRegs<0x000C> {
        /// Distributor Control Register (`GICD_CTLR`).
        0x0000 => ctlr: u32 [Rw],
        /// Interrupt Controller Type Register (`GICD_TYPER`).
        0x0004 => typer: u32 [Ro],
        /// Distributor Implementer Identification Register (`GICD_IIDR`).
        0x0008 => iidr: u32 [Ro],
    }
}

mmio_regs! {
    /// GICv3 Redistributor control registers (`RD_base` frame).
    struct GicRdRegs<0x0018> {
        /// Redistributor Control Register (`GICR_CTLR`).
        0x0000 => ctlr: u32 [Rw],
        /// Implementer Identification Register (`GICR_IIDR`).
        0x0004 => iidr: u32 [Ro],
        /// Redistributor Type Register (`GICR_TYPER`).
        0x0008 => typer: u64 [Ro],
        /// Error Reporting Status Register (`GICR_STATUSR`).
        0x0010 => statusr: u32 [Rw],
        /// Redistributor Wake Register (`GICR_WAKER`).
        0x0014 => waker: u32 [Rw],
    }
}

mmio_regs! {
    /// GICv3 Redistributor SGI/PPI scalar registers (`SGI_base` frame).
    struct GicSgiPpiRegs<0x0C04> {
        /// Interrupt Group Register 0 (`GICR_IGROUPR0`).
        0x0080 => igroupr0: u32 [Rw],
        /// Interrupt Set-Enable Register 0 (`GICR_ISENABLER0`).
        0x0100 => isenabler0: u32 [Rw],
        /// Interrupt Clear-Enable Register 0 (`GICR_ICENABLER0`).
        0x0180 => icenabler0: u32 [Rw],
        /// Interrupt Clear-Pending Register 0 (`GICR_ICPENDR0`).
        0x0280 => icpendr0: u32 [Rw],
        /// Interrupt Configuration Register 1 for PPIs (`GICR_ICFGR1`).
        0x0C00 => icfgr1: u32 [Rw],
    }
}

#[inline(always)]
fn get_icc_iar1_el1() -> u64 {
    let iar: u64;
    // SAFETY: Reading `ICC_IAR1_EL1` is valid at EL1 once `ICC_SRE_EL1.SRE` is set.
    unsafe { asm!("mrs {}, ICC_IAR1_EL1", out(reg) iar, options(nostack, nomem)) };
    iar
}

#[inline(always)]
fn set_icc_pmr_el1(priority: u8) {
    // SAFETY: Writing `ICC_PMR_EL1` sets the EL1 interrupt priority mask.
    unsafe { asm!("msr ICC_PMR_EL1, {}", in(reg) priority as u64, options(nostack, nomem)) };
}

#[inline(always)]
fn set_icc_igrpen1_el1(enable: u64) {
    // SAFETY: Writing `ICC_IGRPEN1_EL1` enables/disables Group 1 interrupts at EL1.
    unsafe { asm!("msr ICC_IGRpen1_EL1, {}", in(reg) enable, options(nostack, nomem)) };
}

#[inline(always)]
fn set_icc_sgi1r_el1(value: u64) {
    // SAFETY: Writing `ICC_SGI1R_EL1` dispatches a Group 1 software-generated interrupt.
    unsafe { asm!("msr ICC_SGI1R_EL1, {}", in(reg) value, options(nostack, nomem)) };
}

#[derive(Debug)]
struct ArmGicV3InterruptContext {
    raw_id: u64,
    desc: InterruptDescriptor,
}

impl InterruptContext for ArmGicV3InterruptContext {
    fn descriptor(&self) -> InterruptDescriptor {
        self.desc
    }
}

impl Drop for ArmGicV3InterruptContext {
    fn drop(&mut self) {
        // SAFETY: Completing the active interrupt ID previously read from `ICC_IAR1_EL1`.
        unsafe {
            asm!("msr ICC_EOIR1_EL1, {}", in(reg) self.raw_id);
        }
    }
}

/// Bounds-checked volatile accessor over a GICv3 Distributor MMIO window.
struct GicDist {
    regs: GicDistRegs<MmioRegion>,
    mmio: MmioRegion,
}

impl GicDist {
    fn new(mmio: MmioRegion) -> Result<Self> {
        if mmio.len() < GICD_MIN_SIZE {
            return Err(KernelError::InvalidValue);
        }
        let regs = GicDistRegs::new(mmio.clone())?;
        Ok(Self { regs, mmio })
    }

    #[inline]
    fn write_u32_idx(&self, base: usize, count: usize, idx: usize, val: u32) {
        if idx >= count {
            return;
        }
        let Some(off) = idx.checked_mul(4).and_then(|o| base.checked_add(o)) else {
            return;
        };
        let _ = self.mmio.write::<u32>(off, val);
    }

    #[inline]
    fn read_u32_idx(&self, base: usize, count: usize, idx: usize) -> Option<u32> {
        if idx >= count {
            return None;
        }
        let off = idx.checked_mul(4).and_then(|o| base.checked_add(o))?;
        self.mmio.read::<u32>(off).ok()
    }

    #[inline]
    fn write_u64_idx(&self, base: usize, count: usize, idx: usize, val: u64) {
        if idx >= count {
            return;
        }
        let Some(off) = idx.checked_mul(8).and_then(|o| base.checked_add(o)) else {
            return;
        };
        let _ = self.mmio.write::<u64>(off, val);
    }

    #[inline]
    fn wait_rwp(&self) {
        while (self.regs.read_ctlr().unwrap_or(0) & (1 << 31)) != 0 {}
    }
}

pub struct ArmGicV3 {
    dist: GicDist,
    rdist_mmio: MmioRegion,
    rdist_stride: usize,
}

impl ArmGicV3 {
    /// Creates a new GICv3 driver instance over mapped MMIO regions.
    ///
    /// Performs one-time Distributor initialization. Per-core initialization
    /// must be performed separately via `init_core`.
    ///
    /// # Safety
    /// Caller must ensure `dist_mem..dist_mem + dist_size` and
    /// `rdist_mem..rdist_mem + rdist_size` are valid uncached GICv3 MMIO
    /// mappings that remain mapped for the lifetime of this driver.
    pub unsafe fn new(
        dist_mem: VA,
        dist_size: usize,
        rdist_mem: VA,
        rdist_size: usize,
        rdist_stride: usize,
    ) -> Result<Self> {
        // SAFETY: Caller guarantees both MMIO regions are valid device mappings.
        let dist_mmio = unsafe { MmioRegion::new(dist_mem, dist_size) };
        // SAFETY: Caller guarantees the redistributor region is a valid device mapping.
        let rdist_mmio = unsafe { MmioRegion::new(rdist_mem, rdist_size) };
        let dist = GicDist::new(dist_mmio)?;

        // Disable the distributor before configuration.
        let _ = dist.regs.write_ctlr(0);
        dist.wait_rwp();

        // Configure SPIs.
        let it_lines = (dist.regs.read_typer().unwrap_or(0) & 0x1F) + 1;
        let num_spis = (it_lines * 32).saturating_sub(32) as usize;
        let bitmap_words = num_spis.div_ceil(32);

        // Set all SPIs to Group 1 (non-secure).
        for i in 1..bitmap_words.min(GICD_BITMAP_COUNT) {
            dist.write_u32_idx(GICD_IGROUPR_OFFSET, GICD_BITMAP_COUNT, i, 0xFFFF_FFFF);
        }

        // Disable and clear pending for all SPIs.
        for i in 1..bitmap_words.min(GICD_BITMAP_COUNT) {
            dist.write_u32_idx(GICD_ICENABLER_OFFSET, GICD_BITMAP_COUNT, i, 0xFFFF_FFFF);
            dist.write_u32_idx(GICD_ICPENDR_OFFSET, GICD_BITMAP_COUNT, i, 0xFFFF_FFFF);
        }

        // Set all priorities to 0 (highest).
        let prio_words = (num_spis + 31) / 4;
        for i in 8..prio_words.min(GICD_IPRIORITYR_COUNT) {
            dist.write_u32_idx(GICD_IPRIORITYR_OFFSET, GICD_IPRIORITYR_COUNT, i, 0);
        }

        // EnableGrp1ns: enable non-secure Group 1 interrupts.
        let _ = dist.regs.write_ctlr(1 << 1);
        dist.wait_rwp();

        Ok(Self {
            dist,
            rdist_mmio,
            rdist_stride,
        })
    }

    /// Initializes the GIC for the calling CPU core.
    pub fn init_core(&mut self, core_id: usize) -> Result<()> {
        let mpidr = MPIDR_EL1.get();

        // Locate this core's Redistributor and SGI/PPI frames.
        let (rdist, sgi_ppi) = self.rdist_frames_for_cpu(mpidr)?;

        // Wake up the Redistributor: clear ProcessorSleep and wait for ChildrenAsleep to clear.
        let _ = rdist.modify_waker(|w| w & !(1 << 1));
        while (rdist.read_waker().unwrap_or(0) & (1 << 2)) != 0 {}

        info!("GICv3: Redistributor for core {core_id} (MPIDR=0x{mpidr:x}) is awake.");

        // Configure PPIs and SGIs for this core.
        let _ = sgi_ppi.write_igroupr0(0xFFFF_FFFF);
        let _ = sgi_ppi.write_icenabler0(0xFFFF_FFFF);
        let _ = sgi_ppi.write_icpendr0(0xFFFF_FFFF);

        // Set default priorities.
        let sgi_mmio = sgi_ppi.bank().backend();
        for i in 0..GICR_IPRIORITYR_COUNT {
            let _ = sgi_mmio.write::<u32>(GICR_IPRIORITYR_OFFSET + i * 4, 0xA0A0_A0A0);
        }

        // Enable the CPU's system register interface to the GIC.
        // SAFETY: Enabling `ICC_SRE_EL1.SRE` is permitted at EL1 and followed by `isb`.
        unsafe {
            asm!("msr ICC_SRE_EL1, {val}", val = in(reg) 1u64);
            asm!("isb");
        }

        // Set priority mask register to allow all priorities.
        set_icc_pmr_el1(0xff);

        // Enable interrupt group 1 at the CPU interface.
        set_icc_igrpen1_el1(1);

        info!("GICv3: CPU interface for core {core_id} enabled.");
        Ok(())
    }

    /// Returns typed handles for a CPU's `RD_base` and `SGI_base` frames.
    fn rdist_frames_for_cpu(
        &self,
        mpidr: u64,
    ) -> Result<(GicRdRegs<MmioRegion>, GicSgiPpiRegs<MmioRegion>)> {
        let core_id = (mpidr & 0xFF) + ((mpidr >> 8) & 0xFF) * 4;
        let rdist_offset = usize::try_from(core_id)
            .ok()
            .and_then(|id| id.checked_mul(self.rdist_stride))
            .ok_or(KernelError::InvalidValue)?;
        let sgi_offset = rdist_offset
            .checked_add(GICR_FRAME_SIZE)
            .ok_or(KernelError::InvalidValue)?;

        let rd_mmio = self.rdist_mmio.subregion(rdist_offset, GICR_FRAME_SIZE)?;
        let sgi_mmio = self.rdist_mmio.subregion(sgi_offset, GICR_FRAME_SIZE)?;
        let rdist = GicRdRegs::new(rd_mmio)?;
        let sgi_ppi = GicSgiPpiRegs::new(sgi_mmio)?;

        assert_eq!(rdist.read_typer().unwrap_or(0) >> 32, core_id);

        Ok((rdist, sgi_ppi))
    }
}

impl InterruptController for ArmGicV3 {
    fn enable_interrupt(&mut self, cfg: InterruptConfig) {
        let Ok(GicInterruptID(id)) = GicInterruptID::try_from(cfg.descriptor) else {
            return;
        };

        match cfg.descriptor {
            // SPIs are handled by the Distributor.
            InterruptDescriptor::Spi(_) => {
                // Configure trigger mode (2 bits per interrupt).
                let icfgr_idx = id / 16;
                let bit_shift = (id % 16) * 2;
                if let Some(current_icfgr) =
                    self.dist
                        .read_u32_idx(GICD_ICFGR_OFFSET, GICD_ICFGR_COUNT, icfgr_idx)
                {
                    let new_icfgr = match cfg.trigger {
                        TriggerMode::EdgeRising | TriggerMode::EdgeFalling => {
                            current_icfgr | (0b10 << bit_shift)
                        }
                        TriggerMode::LevelHigh | TriggerMode::LevelLow => {
                            current_icfgr & !(0b11 << bit_shift)
                        }
                    };
                    self.dist.write_u32_idx(
                        GICD_ICFGR_OFFSET,
                        GICD_ICFGR_COUNT,
                        icfgr_idx,
                        new_icfgr,
                    );
                }

                // Route SPI to CPU affinity 0 (`GICD_IROUTER` starts at INTID 32).
                if let Some(spi_idx) = id.checked_sub(32) {
                    self.dist
                        .write_u64_idx(GICD_IROUTER_OFFSET, GICD_IROUTER_COUNT, spi_idx, 0);
                }

                // Enable the interrupt.
                self.dist.write_u32_idx(
                    GICD_ISENABLER_OFFSET,
                    GICD_BITMAP_COUNT,
                    id / 32,
                    1 << (id % 32),
                );
            }
            // PPIs and SGIs are handled by the per-core Redistributor.
            InterruptDescriptor::Ppi(_) | InterruptDescriptor::Ipi(_) => {
                let mpidr = MPIDR_EL1.get();

                if let Ok((_rdist, sgi_ppi)) = self.rdist_frames_for_cpu(mpidr) {
                    // Configure trigger for PPIs (SGIs are fixed edge-triggered).
                    if let InterruptDescriptor::Ppi(_) = cfg.descriptor {
                        let bit_shift = (id % 16) * 2;
                        let _ = sgi_ppi.modify_icfgr1(|current_icfgr| match cfg.trigger {
                            TriggerMode::EdgeRising | TriggerMode::EdgeFalling => {
                                current_icfgr | (0b10 << bit_shift)
                            }
                            TriggerMode::LevelHigh | TriggerMode::LevelLow => {
                                current_icfgr & !(0b10 << bit_shift)
                            }
                        });
                    }

                    // Enable the interrupt.
                    let _ = sgi_ppi.write_isenabler0(1 << (id % 32));
                }
            }
        }
    }

    fn disable_interrupt(&mut self, i: InterruptDescriptor) {
        let Ok(GicInterruptID(id)) = GicInterruptID::try_from(i) else {
            return;
        };

        match i {
            InterruptDescriptor::Spi(_) => {
                self.dist.write_u32_idx(
                    GICD_ICENABLER_OFFSET,
                    GICD_BITMAP_COUNT,
                    id / 32,
                    1 << (id % 32),
                );
            }
            InterruptDescriptor::Ppi(_) | InterruptDescriptor::Ipi(_) => {
                let mpidr = MPIDR_EL1.get();

                if let Ok((_rdist, sgi_ppi)) = self.rdist_frames_for_cpu(mpidr) {
                    let _ = sgi_ppi.write_icenabler0(1 << (id % 32));
                }
            }
        }
    }

    fn read_active_interrupt(&mut self) -> Option<Box<dyn InterruptContext>> {
        let int_id = get_icc_iar1_el1() as usize;

        let descriptor = match int_id {
            0..=15 => InterruptDescriptor::Ipi(int_id),
            16..=31 => InterruptDescriptor::Ppi(int_id - 16),
            32..=1019 => InterruptDescriptor::Spi(int_id - 32),
            // 1020-1023 are special interrupt IDs (e.g. spurious).
            _ => return None,
        };

        Some(Box::new(ArmGicV3InterruptContext {
            raw_id: int_id as u64,
            desc: descriptor,
        }))
    }

    fn raise_ipi(&mut self, target_cpu_id: usize) {
        set_icc_sgi1r_el1(1 << (target_cpu_id as u64 & 0xffff));
    }

    fn enable_core(&mut self, cpu_id: usize) {
        if let Err(e) = self.init_core(cpu_id) {
            warn!("Failed to enable interrupts for core {cpu_id}: {e}");
            return;
        }

        for i in 0..16 {
            self.enable_interrupt(InterruptConfig {
                descriptor: InterruptDescriptor::Ipi(i),
                trigger: TriggerMode::EdgeRising,
            });
        }

        // Also enable the timer PPI.
        self.enable_interrupt(InterruptConfig {
            descriptor: InterruptDescriptor::Ppi(14),
            trigger: TriggerMode::EdgeRising,
        });
    }

    fn parse_fdt_interrupt_regs(
        &self,
        iter: &mut dyn Iterator<Item = u32>,
    ) -> Result<InterruptConfig> {
        use TriggerMode::*;

        let int_type = iter.next().ok_or(KernelError::InvalidValue)?;
        let int_number = iter.next().ok_or(KernelError::InvalidValue)?;
        let flags = iter.next().ok_or(KernelError::InvalidValue)?;

        let descriptor = match int_type {
            0 => InterruptDescriptor::Spi(int_number as usize),
            1 => InterruptDescriptor::Ppi(int_number as usize),
            _ => return Err(KernelError::InvalidValue),
        };

        let trigger = match flags & 0xF {
            0x1 => EdgeRising,
            0x4 => LevelHigh,
            _ => {
                warn!("Unsupported GIC interrupt trigger flag: {flags}");
                LevelHigh
            }
        };

        Ok(InterruptConfig {
            descriptor,
            trigger,
        })
    }
}

pub fn gic_v3_probe(_dm: &mut DriverManager, d: DeviceDescriptor) -> Result<Arc<dyn Driver>> {
    match d {
        DeviceDescriptor::Fdt(fdt_node, _) => {
            use libkernel::error::ProbeError::*;

            let mut regs = fdt_node.reg().ok_or(NoReg)?;
            let dist_region = regs.next().ok_or(NoReg)?;
            let rdist_region = regs.next().ok_or(NoReg)?;
            let dist_size = dist_region.size.ok_or(NoRegSize)?;
            let rdist_size = rdist_region.size.ok_or(NoRegSize)?;

            let rdist_stride = fdt_node
                .find_property("redistributor-stride")
                .map(|p| p.u32())
                .unwrap_or(0) as usize
                + GICR_FRAME_SIZE * 2; // Two 64 KiB frames: RD and SGI

            let (dist_mem, rdist_mem) = {
                let addr_spc = <ArchImpl as VirtualMemory>::kern_address_space();
                let mut kern_addr_spc = addr_spc.lock_save_irq();

                let dist_mem = kern_addr_spc.map_mmio(PhysMemoryRegion::new(
                    PA::from_value(dist_region.address as usize),
                    dist_size,
                ))?;

                let rdist_mem = kern_addr_spc.map_mmio(PhysMemoryRegion::new(
                    PA::from_value(rdist_region.address as usize),
                    rdist_size,
                ))?;

                (dist_mem, rdist_mem)
            };

            info!(
                "ARM GICv3 found: dist @ {dist_region:?}, rdist @ {rdist_region:?} (stride=0x{rdist_stride:x})",
            );

            // SAFETY: Both regions were just mapped as uncached MMIO with sizes
            // `dist_size` and `rdist_size` and remain mapped for kernel lifetime.
            let mut gic =
                unsafe { ArmGicV3::new(dist_mem, dist_size, rdist_mem, rdist_size, rdist_stride)? };

            if let Err(e) = gic.init_core(0) {
                panic!("Failed to initialize GICv3 for boot core: {e:?}");
            }

            let gic = Arc::new(SpinLock::new(gic));
            let manager = InterruptManager::new(fdt_node.name, gic);

            if fdt_prober::is_intc_root(&fdt_node) {
                set_interrupt_root(manager.clone());
            }

            Ok(manager)
        }
    }
}

pub fn arm_gicv3_init(bus: &mut PlatformBus, _dm: &mut DriverManager) -> Result<()> {
    bus.register_platform_driver(
        DeviceMatchType::FdtCompatible("arm,gic-v3"),
        Box::new(gic_v3_probe),
    );

    Ok(())
}

kernel_driver!(arm_gicv3_init);
