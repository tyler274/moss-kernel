//! Safe volatile `BAR0` (UC MMIO) and `BAR1` (WC VRAM aperture) accessors
//! for NVIDIA GPUs (`AD102` / Ada / Ampere / Turing).

use core::{
    ptr,
    sync::atomic::{Ordering, fence},
};

use libkernel::{
    error::{KernelError, Result},
    memory::address::VA,
    pci::{
        PciBar,
        nvidia::{
            NV_PFB_PRI_MMU_WPR2_ADDR_HI, NV_PFB_PRI_MMU_WPR2_ADDR_LO, NV_PGSP_FALCON_MAILBOX0,
            NV_PGSP_FALCON_MAILBOX1, NV_PGSP_QUEUE_HEAD0, NV_PGSP_QUEUE_TAIL0, NV_PMC_BOOT_0,
            NV_PMC_BOOT_42, NV_PMC_INTR_0, NV_PMC_INTR_EN_0, NvBarLayout, NvChipInfo, Wpr2Bounds,
        },
    },
};

use crate::drivers::pci::{self, PciDevice};

/// Mapped `BAR0` (UC register space) and `BAR1` (WC VRAM aperture) handles.
pub struct NvidiaMmio {
    bar0_va: VA,
    bar0_size: usize,
    bar1_va: VA,
    bar1_size: usize,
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

        let (bar0_va, bar0_mapped) = pci::map_bar(dev.bars[0].ok_or(KernelError::InvalidValue)?)?;
        let (bar1_va, bar1_mapped) = pci::map_bar(dev.bars[1].ok_or(KernelError::InvalidValue)?)?;

        Ok((
            Self {
                bar0_va,
                bar0_size: bar0_mapped,
                bar1_va,
                bar1_size: bar1_mapped,
            },
            layout,
        ))
    }

    #[inline]
    pub fn read32_bar0(&self, offset: usize) -> Result<u32> {
        if (offset & 0x3) != 0 || offset.checked_add(4).is_none_or(|e| e > self.bar0_size) {
            return Err(KernelError::InvalidValue);
        }
        let addr = (self.bar0_va.value() + offset) as *const u32;
        // SAFETY: `offset + 4 <= self.bar0_size` and `bar0_va` is UC-mapped MMIO.
        Ok(unsafe { ptr::read_volatile(addr) })
    }

    #[inline]
    pub fn write32_bar0(&self, offset: usize, val: u32) -> Result<()> {
        if (offset & 0x3) != 0 || offset.checked_add(4).is_none_or(|e| e > self.bar0_size) {
            return Err(KernelError::InvalidValue);
        }
        let addr = (self.bar0_va.value() + offset) as *mut u32;
        // SAFETY: `offset + 4 <= self.bar0_size` and `bar0_va` is UC-mapped MMIO.
        unsafe { ptr::write_volatile(addr, val) };
        Ok(())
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

    /// Orders preceding DMA descriptor writes and rings `NV_PGSP_QUEUE_TAIL(0)`.
    pub fn ring_gsp_queue_tail0(&self, tail: u32) -> Result<()> {
        fence(Ordering::SeqCst);
        self.write32_bar0(NV_PGSP_QUEUE_TAIL0, tail)
    }

    /// Reads `NV_PGSP_QUEUE_HEAD(0)`.
    pub fn read_gsp_queue_head0(&self) -> Result<u32> {
        self.read32_bar0(NV_PGSP_QUEUE_HEAD0)
    }

    /// Reads GSP Falcon `MAILBOX0` / `MAILBOX1`.
    pub fn read_gsp_mailboxes(&self) -> Result<(u32, u32)> {
        Ok((
            self.read32_bar0(NV_PGSP_FALCON_MAILBOX0)?,
            self.read32_bar0(NV_PGSP_FALCON_MAILBOX1)?,
        ))
    }

    #[inline]
    pub fn bar1_va(&self) -> VA {
        self.bar1_va
    }

    #[inline]
    pub fn bar1_size(&self) -> usize {
        self.bar1_size
    }
}
