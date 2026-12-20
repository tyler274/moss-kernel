#![forbid(unsafe_code)]
#![cfg_attr(not(target_arch = "x86_64"), allow(unused_imports))]

//! Realtek RTL8126 5GbE (`10ec:8126`) PCIe driver.
//!
//! Re-exports the pure-safe register, PHY/MDIO, firmware validation, and
//! TX/RX descriptor-ring models from [`libkernel_rtl8126`] and, on `x86_64`,
//! wires them to live PCIe MMIO (`MmioRegion`), typestate coherent DMA rings
//! (`moss_ostd::dma_typed::DmaBuf`), and MSI-X / MSI interrupts. When no
//! `10ec:8126` NIC is present, [`probe_pci_rtl8126`] stays dormant.

pub use libkernel_rtl8126::*;

#[cfg(target_arch = "x86_64")]
mod live {
    use alloc::{sync::Arc, vec::Vec};
    use core::sync::atomic::{AtomicU64, Ordering};

    use libkernel::{
        error::{KernelError, Result},
        pci::{PciBar, PciBdf},
    };
    use log::{debug, info, warn};
    use moss_ostd::dma_typed::{CpuOwned, DeviceOwned, DmaBuf};

    use super::*;
    use crate::{
        drivers::{
            dma::DmaBuffer,
            mmio::MmioRegion,
            pci::{self, PciDevice, PciInterruptMode},
        },
        sync::SpinLock,
    };

    /// Hardware TX descriptor ring capacity (power of two).
    pub const RTL8126_TX_RING_LEN: usize = 64;
    /// Hardware RX descriptor ring capacity (power of two).
    pub const RTL8126_RX_RING_LEN: usize = 64;
    /// Size of one RTL8125/RTL8126 hardware descriptor (`opts1`, `opts2`, `addr_lo`, `addr_hi`).
    pub const RTL8126_DESC_BYTES: usize = 16;
    /// Size of each pre-posted RX DMA buffer in bytes (covers default MTU + Ethernet/VLAN overhead).
    pub const RTL8126_RX_BUF_BYTES: usize = 2048;

    static RTL8126_DEVICES: SpinLock<Vec<Arc<SpinLock<Rtl8126Device>>>> = SpinLock::new(Vec::new());
    static RTL8126_IRQ_HITS: AtomicU64 = AtomicU64::new(0);

    /// Read-only snapshot of an attached RTL8126 interface.
    #[derive(Clone, Copy, Debug)]
    pub struct Rtl8126Info {
        pub bdf: PciBdf,
        pub mac_addr: [u8; 6],
        pub is_asrock_board: bool,
        pub irq_mode: PciInterruptMode,
        pub link_status: PhyStatus,
        pub tx_ring_len: usize,
        pub rx_ring_len: usize,
    }

    /// Live attached Realtek RTL8126 5GbE PCIe controller.
    pub struct Rtl8126Device {
        pub bdf: PciBdf,
        pub subsystem_vendor_id: u16,
        pub subsystem_device_id: u16,
        pub is_asrock_board: bool,
        pub mac_addr: [u8; 6],
        regs: MmioRegion,
        core: Rtl8126Core<RTL8126_TX_RING_LEN, RTL8126_RX_RING_LEN, 1>,
        tx_desc_dma: DmaBuf<DmaBuffer, CpuOwned>,
        rx_desc_dma: DmaBuf<DmaBuffer, CpuOwned>,
        _rx_bufs: Vec<DmaBuf<DmaBuffer, DeviceOwned>>,
        pub irq_mode: PciInterruptMode,
        pub link_status: PhyStatus,
    }

    fn rtl8126_irq_handler(_vector: u8) {
        RTL8126_IRQ_HITS.fetch_add(1, Ordering::Relaxed);
    }

    fn select_mmio_bar(dev: &PciDevice) -> Option<PciBar> {
        // Realtek RTL8125/RTL8126 maps its 64 KiB MMIO register block in BAR2;
        // fall back to any memory BAR covering at least 4 KiB.
        if let Some(Some(
            bar @ PciBar::Memory {
                base,
                size,
                prefetchable: false,
                ..
            },
        )) = dev.bars.get(2)
            && *base != 0
            && *size >= 0x1000
        {
            return Some(*bar);
        }
        dev.bars.iter().flatten().copied().find(|b| {
            matches!(
                b,
                PciBar::Memory {
                    base,
                    size,
                    prefetchable: false,
                    ..
                } if *base != 0 && *size >= 0x1000
            )
        })
    }

    fn write_hw_desc(
        ring: &mut DmaBuf<DmaBuffer, CpuOwned>,
        slot: usize,
        opts1: u32,
        opts2: u32,
        dma_addr: u64,
    ) -> Result<()> {
        let base = slot
            .checked_mul(RTL8126_DESC_BYTES)
            .ok_or(KernelError::InvalidValue)?;
        let mut raw = [0u8; RTL8126_DESC_BYTES];
        raw[0..4].copy_from_slice(&opts1.to_le_bytes());
        raw[4..8].copy_from_slice(&opts2.to_le_bytes());
        raw[8..12].copy_from_slice(&(dma_addr as u32).to_le_bytes());
        raw[12..16].copy_from_slice(&((dma_addr >> 32) as u32).to_le_bytes());
        ring.fill_from(base, &raw)
    }

    fn read_mac_address(mmio: &MmioRegion) -> Result<[u8; 6]> {
        let lo = mmio.read::<u32>(regs::MAC0)?.to_le_bytes();
        let hi = mmio.read::<u32>(regs::MAC4)?.to_le_bytes();
        Ok([lo[0], lo[1], lo[2], lo[3], hi[0], hi[1]])
    }

    impl Rtl8126Device {
        /// Attaches, resets, allocates typestate DMA rings, configures MSI-X/MSI,
        /// and stages RX buffers on a discovered RTL8126 PCIe device.
        pub fn attach_pci(dev: &PciDevice) -> Result<Arc<SpinLock<Self>>> {
            let mmio_bar = select_mmio_bar(dev).ok_or(KernelError::InvalidValue)?;
            let bar_pa = match mmio_bar {
                PciBar::Memory { base, .. } => base,
                PciBar::Io { .. } => return Err(KernelError::InvalidValue),
            };
            pci::enable_bus_master(dev.bdf);

            let mmio = pci::map_bar_region(mmio_bar)?;
            let mac_addr = read_mac_address(&mmio)?;
            let is_asrock_board =
                is_asrock_rtl8126(dev.subsystem_vendor_id, dev.subsystem_device_id);

            let mut core =
                Rtl8126Core::<RTL8126_TX_RING_LEN, RTL8126_RX_RING_LEN, 1>::new(DEFAULT_MTU)
                    .map_err(|_| KernelError::InvalidValue)?;

            // Unlock configuration registers and mask all interrupts before reset.
            mmio.write::<u8>(regs::CFG9346, regs::CFG9346_UNLOCK)?;
            mmio.write::<u32>(regs::IMR0_8125, 0)?;

            let rst_cmd = core.begin_reset();
            mmio.write::<u8>(regs::CHIP_CMD, rst_cmd)?;
            let mut reset_done = false;
            for _ in 0..MAX_RESET_POLLS {
                let cmd = mmio.read::<u8>(regs::CHIP_CMD)?;
                if core
                    .poll_reset(cmd)
                    .map_err(|_| KernelError::TimedOut)?
                    .is_some()
                {
                    reset_done = true;
                    break;
                }
            }
            if !reset_done {
                let _ = mmio.write::<u8>(regs::CFG9346, regs::CFG9346_LOCK);
                return Err(KernelError::TimedOut);
            }

            // Re-unlock after reset clears CFG9346.
            mmio.write::<u8>(regs::CFG9346, regs::CFG9346_UNLOCK)?;

            let tx_desc_bytes = RTL8126_TX_RING_LEN * RTL8126_DESC_BYTES;
            let rx_desc_bytes = RTL8126_RX_RING_LEN * RTL8126_DESC_BYTES;
            let mut tx_desc_dma = DmaBuf::new_cpu_owned(DmaBuffer::alloc_zeroed(tx_desc_bytes)?);
            let mut rx_desc_dma = DmaBuf::new_cpu_owned(DmaBuffer::alloc_zeroed(rx_desc_bytes)?);

            // Mark final TX descriptor with end-of-ring flag.
            write_hw_desc(&mut tx_desc_dma, RTL8126_TX_RING_LEN - 1, DESC_EOR, 0, 0)?;

            // Pre-post RX DMA buffers and transfer ownership to hardware with Release fence.
            let mut rx_bufs = Vec::with_capacity(RTL8126_RX_RING_LEN);
            for _ in 0..RTL8126_RX_RING_LEN {
                let buf = DmaBuf::new_cpu_owned(DmaBuffer::alloc_zeroed(RTL8126_RX_BUF_BYTES)?);
                let pa = buf.phys_addr();
                let owned_slot = core
                    .rx
                    .post_buffer(pa, RTL8126_RX_BUF_BYTES)
                    .map_err(|_| KernelError::InvalidValue)?;
                let mut opts1 = DESC_OWN | (RTL8126_RX_BUF_BYTES as u32 & RX_LEN_MASK);
                if owned_slot == RTL8126_RX_RING_LEN - 1 {
                    opts1 |= DESC_EOR;
                }
                write_hw_desc(&mut rx_desc_dma, owned_slot, opts1, 0, pa)?;
                rx_bufs.push(buf.hand_to_device());
            }

            let tx_pa = tx_desc_dma.phys_addr();
            let rx_pa = rx_desc_dma.phys_addr();
            mmio.write::<u32>(regs::TNPDS_LO, tx_pa as u32)?;
            mmio.write::<u32>(regs::TNPDS_HI, (tx_pa >> 32) as u32)?;
            mmio.write::<u32>(regs::RDSAR_LO, rx_pa as u32)?;
            mmio.write::<u32>(regs::RDSAR_HI, (rx_pa >> 32) as u32)?;
            mmio.write::<u16>(regs::RX_MAX_SIZE, (DEFAULT_MTU + ETH_OVERHEAD_BYTES) as u16)?;
            mmio.write::<u8>(regs::CFG9346, regs::CFG9346_LOCK)?;

            let irq_mode = pci::configure_msi_or_msix(dev, Some(rtl8126_irq_handler));
            let phy_raw = mmio.read::<u32>(regs::PHY_STATUS)?;
            let link_status = decode_phy_status(phy_raw);

            // Acknowledge stale interrupt status and enable RX/TX/link events.
            let _ = mmio.write::<u32>(regs::ISR0_8125, u32::MAX);
            mmio.write::<u32>(
                regs::IMR0_8125,
                regs::INTR_ROK
                    | regs::INTR_RER
                    | regs::INTR_TOK
                    | regs::INTR_TER
                    | regs::INTR_LINK_CHG,
            )?;
            core::sync::atomic::fence(Ordering::Release);
            mmio.write::<u8>(regs::CHIP_CMD, regs::CR_TE | regs::CR_RE)?;

            info!(
                "rtl8126: attached {:04x}:{:02x}:{:02x}.{} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} asrock={} bar=0x{:x} tx_pa=0x{:x} rx_pa=0x{:x} irq={:?} link={:?}",
                dev.bdf.segment,
                dev.bdf.bus,
                dev.bdf.device,
                dev.bdf.function,
                mac_addr[0],
                mac_addr[1],
                mac_addr[2],
                mac_addr[3],
                mac_addr[4],
                mac_addr[5],
                is_asrock_board,
                bar_pa,
                tx_pa,
                rx_pa,
                irq_mode,
                link_status,
            );

            Ok(Arc::new(SpinLock::new(Self {
                bdf: dev.bdf,
                subsystem_vendor_id: dev.subsystem_vendor_id,
                subsystem_device_id: dev.subsystem_device_id,
                is_asrock_board,
                mac_addr,
                regs: mmio,
                core,
                tx_desc_dma,
                rx_desc_dma,
                _rx_bufs: rx_bufs,
                irq_mode,
                link_status,
            })))
        }

        /// Returns a read-only summary snapshot of this RTL8126 controller.
        pub fn info(&self) -> Rtl8126Info {
            Rtl8126Info {
                bdf: self.bdf,
                mac_addr: self.mac_addr,
                is_asrock_board: self.is_asrock_board,
                irq_mode: self.irq_mode,
                link_status: self.link_status,
                tx_ring_len: self.tx_desc_dma.len() / RTL8126_DESC_BYTES,
                rx_ring_len: self.rx_desc_dma.len() / RTL8126_DESC_BYTES,
            }
        }

        /// Refreshes and returns the latest decoded `PHY_STATUS` snapshot.
        pub fn poll_link(&mut self) -> Result<PhyStatus> {
            let raw = self.regs.read::<u32>(regs::PHY_STATUS)?;
            let status = decode_phy_status(raw);
            let _ = self.core.link.update(status);
            self.link_status = status;
            Ok(status)
        }
    }

    /// Probes all discovered PCIe devices for Realtek RTL8126 (`10ec:8126`).
    ///
    /// Returns the number of attached controllers. Stays gracefully dormant
    /// (returning `0`) when no RTL8126 NIC is present.
    pub fn probe_pci_rtl8126() -> usize {
        let mut attached = 0usize;
        for dev in pci::devices() {
            if !is_rtl8126_device(dev.vendor_id, dev.device_id) {
                continue;
            }
            match Rtl8126Device::attach_pci(&dev) {
                Ok(nic) => {
                    RTL8126_DEVICES.lock_save_irq().push(nic);
                    attached += 1;
                }
                Err(err) => {
                    warn!(
                        "rtl8126: failed to attach {:04x}:{:02x}:{:02x}.{}: {err}",
                        dev.bdf.segment, dev.bdf.bus, dev.bdf.device, dev.bdf.function
                    );
                }
            }
        }
        if attached == 0 {
            debug!("rtl8126: no 10ec:8126 controller present; staying dormant");
        }
        attached
    }

    /// Returns the number of attached RTL8126 controllers.
    pub fn rtl8126_device_count() -> usize {
        RTL8126_DEVICES.lock_save_irq().len()
    }

    /// Returns snapshots for all attached RTL8126 controllers.
    pub fn rtl8126_devices() -> Vec<Rtl8126Info> {
        RTL8126_DEVICES
            .lock_save_irq()
            .iter()
            .map(|d| d.lock_save_irq().info())
            .collect()
    }

    /// Returns total interrupts observed by [`rtl8126_irq_handler`].
    pub fn rtl8126_irq_hits() -> u64 {
        RTL8126_IRQ_HITS.load(Ordering::Relaxed)
    }
}

#[cfg(target_arch = "x86_64")]
pub use live::*;

/// Non-x86_64 stub keeping the pure-safe RTL8126 model accessible with zero hardware probes.
#[cfg(not(target_arch = "x86_64"))]
#[allow(dead_code)]
pub fn probe_pci_rtl8126() -> usize {
    0
}
