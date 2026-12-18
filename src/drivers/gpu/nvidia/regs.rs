//! Safe volatile `BAR0` (UC MMIO) and `BAR1` (WC VRAM aperture) accessors
//! for NVIDIA GPUs (`AD102` / Ada / Ampere / Turing).

use core::sync::atomic::{Ordering, fence};

use libkernel::{
    error::{KernelError, Result},
    pci::{
        PciBar,
        gsp_r620::QueueRegs,
        nvidia::{
            NV_PFB_PRI_MMU_WPR2_ADDR_HI, NV_PFB_PRI_MMU_WPR2_ADDR_LO, NV_PGSP_FALCON_MAILBOX0,
            NV_PGSP_FALCON_MAILBOX1, NV_PGSP_MSGQ_HEAD0, NV_PGSP_MSGQ_TAIL0, NV_PGSP_QUEUE_HEAD0,
            NV_PGSP_QUEUE_TAIL0, NV_PMC_BOOT_0, NV_PMC_BOOT_42, NV_PMC_INTR_0, NV_PMC_INTR_EN_0,
            NvBarLayout, NvChipInfo, Wpr2Bounds,
        },
    },
};
use log::warn;

use crate::drivers::{
    mmio::MmioRegion,
    pci::{self, PciDevice},
};

/// Mapped `BAR0` (UC register space) and `BAR1` (WC VRAM aperture) handles.
pub struct NvidiaMmio {
    bar0: MmioRegion,
    bar1: MmioRegion,
}

impl NvidiaMmio {
    /// Validates and maps `BAR0` (UC) and `BAR1` (WC when prefetchable) of `dev`.
    pub fn map_from_pci(dev: &PciDevice) -> Result<(Self, NvBarLayout)> {
        let Some(PciBar::Memory {
            base: bar0_phys,
            size: bar0_size,
            prefetchable: bar0_pref,
            ..
        }) = dev.bars[0]
        else {
            return Err(KernelError::InvalidValue);
        };
        let Some(PciBar::Memory {
            base: bar1_phys,
            size: bar1_size,
            prefetchable: bar1_pref,
            ..
        }) = dev.bars[1]
        else {
            return Err(KernelError::InvalidValue);
        };

        let layout = NvBarLayout::validate(
            bar0_phys, bar0_size, bar0_pref, bar1_phys, bar1_size, bar1_pref,
        )
        .ok_or(KernelError::InvalidValue)?;

        let bar0 = pci::map_bar_region(dev.bars[0].ok_or(KernelError::InvalidValue)?)?;
        let bar1 = pci::map_bar_region(dev.bars[1].ok_or(KernelError::InvalidValue)?)?;

        Ok((Self { bar0, bar1 }, layout))
    }

    #[inline]
    pub fn read32_bar0(&self, offset: usize) -> Result<u32> {
        self.bar0.read(offset)
    }

    #[inline]
    pub fn write32_bar0(&self, offset: usize, val: u32) -> Result<()> {
        self.bar0.write(offset, val)
    }

    /// Reads `NV_PMC_BOOT_0` and `NV_PMC_BOOT_42` to decode GPU silicon identity.
    pub fn read_chip_info(&self) -> Option<NvChipInfo> {
        let boot0 = self.read32_bar0(NV_PMC_BOOT_0).ok()?;
        let boot42 = self.read32_bar0(NV_PMC_BOOT_42).ok().unwrap_or(0);
        NvChipInfo::decode(boot0, boot42)
    }

    /// Reads `WPR2` VRAM protection bounds from `NV_PFB_PRI_MMU_WPR2_ADDR_*`.
    pub fn read_wpr2(&self) -> Option<Wpr2Bounds> {
        let lo = self.read32_bar0(NV_PFB_PRI_MMU_WPR2_ADDR_LO).ok()?;
        let hi = self.read32_bar0(NV_PFB_PRI_MMU_WPR2_ADDR_HI).ok()?;
        Wpr2Bounds::from_regs(lo, hi)
    }

    /// Masks top-level GPU host interrupts (`NV_PMC_INTR_EN_0 = 0`).
    pub fn mask_all_interrupts(&self) -> Result<()> {
        self.write32_bar0(NV_PMC_INTR_EN_0, 0)
    }

    /// Reads top-level pending interrupt mask (`NV_PMC_INTR_0`).
    pub fn read_pending_interrupts(&self) -> Result<u32> {
        self.read32_bar0(NV_PMC_INTR_0)
    }

    /// The four GSP queue 0 ring pointer registers.
    pub fn gsp_queue_regs(&self) -> GspQueueRegs<'_> {
        GspQueueRegs { mmio: self }
    }

    /// Reads GSP Falcon `MAILBOX0` / `MAILBOX1`.
    pub fn read_gsp_mailboxes(&self) -> Result<(u32, u32)> {
        Ok((
            self.read32_bar0(NV_PGSP_FALCON_MAILBOX0)?,
            self.read32_bar0(NV_PGSP_FALCON_MAILBOX1)?,
        ))
    }

    /// Write-combined `BAR1` VRAM aperture.
    #[inline]
    pub fn bar1(&self) -> &MmioRegion {
        &self.bar1
    }
}

/// `NV_PGSP_{QUEUE,MSGQ}_{HEAD,TAIL}(0)` over `BAR0`. The offsets are fixed
/// in-bounds registers of a validated `BAR0`, so a failed access only logs.
pub struct GspQueueRegs<'a> {
    mmio: &'a NvidiaMmio,
}

impl GspQueueRegs<'_> {
    fn read(&self, offset: usize) -> u32 {
        self.mmio.read32_bar0(offset).unwrap_or_else(|e| {
            warn!("nvidia: BAR0 read 0x{offset:x} failed: {e}");
            0
        })
    }

    fn write(&self, offset: usize, val: u32) {
        // Queue memory writes must reach memory before the pointer.
        fence(Ordering::SeqCst);
        if let Err(e) = self.mmio.write32_bar0(offset, val) {
            warn!("nvidia: BAR0 write 0x{offset:x} failed: {e}");
        }
    }
}

impl QueueRegs for GspQueueRegs<'_> {
    fn write_cmd_head(&mut self, ptr: u32) {
        self.write(NV_PGSP_QUEUE_HEAD0, ptr);
    }

    fn read_cmd_tail(&mut self) -> u32 {
        self.read(NV_PGSP_QUEUE_TAIL0)
    }

    fn read_msg_head(&mut self) -> u32 {
        self.read(NV_PGSP_MSGQ_HEAD0)
    }

    fn write_msg_tail(&mut self, ptr: u32) {
        self.write(NV_PGSP_MSGQ_TAIL0, ptr);
    }
}
