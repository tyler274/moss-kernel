//! NVM Express (NVMe) PCIe block device driver implementing `BlockDevice`.
//!
//! Supports PCIe ECAM enumeration (`class 01:08:02`), 64-bit UC MMIO BAR0,
//! MSI-X/MSI interrupt delivery, Admin Identify Controller/Namespace, optional
//! Host Memory Buffer (`FID = 0x0D`) enablement, multi-controller registry
//! (`nvme0n1`..`nvme3n1`+), I/O queue creation, PRP1/PRP2/PRP-list DMA
//! transfers, and Flush.

pub mod gpt;
pub mod hmb;

use alloc::{boxed::Box, format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    mem::size_of,
    sync::atomic::{AtomicU64, Ordering, fence},
};

use async_trait::async_trait;
use libkernel::{
    error::{IoError, KernelError, Result},
    fs::BlockDevice,
    memory::PAGE_SIZE,
    pci::{NvmeQueueRing, PciBar},
};
use log::{info, warn};

use crate::{
    arch::x86_64::{apic, cpu_ops},
    drivers::{
        DM, Driver,
        dma::DmaBuffer,
        mmio::MmioRegion,
        pci::{self, PciDevice, PciInterruptMode},
    },
    sync::SpinLock,
};

const NVME_REG_CAP: usize = 0x00;
const NVME_REG_CC: usize = 0x14;
const NVME_REG_CSTS: usize = 0x1C;
const NVME_REG_AQA: usize = 0x24;
const NVME_REG_ASQ: usize = 0x28;
const NVME_REG_ACQ: usize = 0x30;
const NVME_REG_DBS: usize = 0x1000;

const QUEUE_DEPTH: u16 = 64;
const MAX_PRPS_PER_PAGE: usize = PAGE_SIZE / size_of::<u64>();
const MAX_DMA_BYTES: usize = 128 * 1024;
/// Maximum HMB segment size in 4 KiB pages (4 MiB, matching buddy `MAX_ORDER = 10`).
const MAX_HMB_SEGMENT_PAGES: u32 = 1024;
/// Maximum HMB descriptor entries fitting in a single 4 KiB descriptor-list page.
const MAX_HMB_DESCRIPTORS: usize = PAGE_SIZE / hmb::HMB_DESCRIPTOR_SIZE;

const _: () = {
    assert!(PAGE_SIZE == hmb::NVME_HMB_PAGE_SIZE);
};

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvmeSqe {
    cdw0: u32,
    nsid: u32,
    rsvd2: [u32; 2],
    mptr: u64,
    prp1: u64,
    prp2: u64,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
    cdw13: u32,
    cdw14: u32,
    cdw15: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvmeCqe {
    dw0: u32,
    rsvd: u32,
    sq_head_id: u32,
    cid_status: u32,
}

impl NvmeSqe {
    /// Encodes the entry as the 16 dwords the controller reads.
    fn to_dwords(self) -> [u32; 16] {
        [
            self.cdw0,
            self.nsid,
            self.rsvd2[0],
            self.rsvd2[1],
            self.mptr as u32,
            (self.mptr >> 32) as u32,
            self.prp1 as u32,
            (self.prp1 >> 32) as u32,
            self.prp2 as u32,
            (self.prp2 >> 32) as u32,
            self.cdw10,
            self.cdw11,
            self.cdw12,
            self.cdw13,
            self.cdw14,
            self.cdw15,
        ]
    }
}

const _: () = {
    assert!(size_of::<NvmeSqe>() == 64);
    assert!(size_of::<NvmeCqe>() == 16);
};

static NVME_DEVICES: SpinLock<Vec<Arc<NvmeDevice>>> = SpinLock::new(Vec::new());
static NVME_PARTITIONS: SpinLock<Vec<Arc<NvmePartitionHandle>>> = SpinLock::new(Vec::new());
static NVME_MSI_HOOK_HITS: AtomicU64 = AtomicU64::new(0);

fn on_nvme_msi(_vec: u8) {
    NVME_MSI_HOOK_HITS.fetch_add(1, Ordering::Relaxed);
}

struct NvmeQueuePair {
    qid: u16,
    sq_buf: DmaBuffer,
    cq_buf: DmaBuffer,
    ring: NvmeQueueRing,
}

impl NvmeQueuePair {
    fn new(qid: u16) -> Result<Self> {
        let sq_buf = DmaBuffer::alloc_zeroed(QUEUE_DEPTH as usize * size_of::<NvmeSqe>())?;
        let cq_buf = DmaBuffer::alloc_zeroed(QUEUE_DEPTH as usize * size_of::<NvmeCqe>())?;
        let ring = NvmeQueueRing::new(QUEUE_DEPTH).ok_or(KernelError::InvalidValue)?;
        Ok(Self {
            qid,
            sq_buf,
            cq_buf,
            ring,
        })
    }

    fn write_sqe(&mut self, slot: u16, sqe: NvmeSqe) -> Result<()> {
        self.sq_buf
            .write_volatile(slot as usize * size_of::<NvmeSqe>(), sqe.to_dwords())
    }

    fn read_cqe(&self, slot: u16) -> Result<NvmeCqe> {
        let dw: [u32; 4] = self
            .cq_buf
            .read_volatile(slot as usize * size_of::<NvmeCqe>())?;
        Ok(NvmeCqe {
            dw0: dw[0],
            rsvd: dw[1],
            sq_head_id: dw[2],
            cid_status: dw[3],
        })
    }
}

/// Owned DMA backing for an active controller Host Memory Buffer.
struct HmbAllocation {
    _desc_list: DmaBuffer,
    _segments: Vec<DmaBuffer>,
    total_pages: u32,
}

struct NvmeController {
    bar0: MmioRegion,
    db_stride_bytes: usize,
    admin_q: NvmeQueuePair,
    io_q: NvmeQueuePair,
    prp_list_buf: DmaBuffer,
    hmb: Option<HmbAllocation>,
}

impl NvmeController {
    #[inline]
    fn read32(&self, off: usize) -> Result<u32> {
        self.bar0.read::<u32>(off)
    }

    #[inline]
    fn write32(&self, off: usize, val: u32) -> Result<()> {
        self.bar0.write::<u32>(off, val)
    }

    #[inline]
    fn read64(&self, off: usize) -> Result<u64> {
        let lo = self.read32(off)? as u64;
        let hi = self.read32(off + 4)? as u64;
        Ok(lo | (hi << 32))
    }

    #[inline]
    fn write64(&self, off: usize, val: u64) -> Result<()> {
        self.write32(off, val as u32)?;
        self.write32(off + 4, (val >> 32) as u32)
    }

    /// Byte offset of the submission (`cq == false`) or completion queue
    /// doorbell for queue `qid`.
    #[inline]
    fn doorbell_offset(qid: u16, cq: bool, db_stride_bytes: usize) -> usize {
        NVME_REG_DBS + (2 * qid as usize + cq as usize) * db_stride_bytes
    }

    #[inline]
    fn ring_doorbell(
        bar0: &MmioRegion,
        db_stride_bytes: usize,
        qid: u16,
        cq: bool,
        val: u16,
    ) -> Result<()> {
        fence(Ordering::SeqCst);
        bar0.write::<u32>(Self::doorbell_offset(qid, cq, db_stride_bytes), val as u32)
    }

    fn wait_ready(&self, expect_ready: bool) -> Result<()> {
        for _ in 0..2_000_000u32 {
            let csts = self.read32(NVME_REG_CSTS)?;
            let rdy = (csts & 1) != 0;
            if (csts & (1 << 1)) != 0 {
                return Err(KernelError::Io(IoError::OutOfBounds));
            }
            if rdy == expect_ready {
                return Ok(());
            }
            cpu_ops::pause();
        }
        Err(KernelError::TimedOut)
    }

    fn submit_sync(
        q: &mut NvmeQueuePair,
        bar0: &MmioRegion,
        db_stride_bytes: usize,
        mut sqe: NvmeSqe,
    ) -> Result<NvmeCqe> {
        let (slot, cid) = q.ring.alloc_submission();
        sqe.cdw0 = (sqe.cdw0 & 0xFFFF) | ((cid as u32) << 16);
        q.write_sqe(slot, sqe)?;

        Self::ring_doorbell(bar0, db_stride_bytes, q.qid, false, q.ring.sq_tail)?;

        for _ in 0..5_000_000u32 {
            fence(Ordering::SeqCst);
            let cqe = q.read_cqe(q.ring.cq_head)?;
            let phase = ((cqe.cid_status >> 16) & 1) != 0;
            if phase == q.ring.cq_phase {
                let cqe_cid = (cqe.cid_status & 0xFFFF) as u16;
                let next_head = q.ring.advance_cq_head();
                Self::ring_doorbell(bar0, db_stride_bytes, q.qid, true, next_head)?;
                if cqe_cid != cid {
                    continue;
                }
                let status_code = (cqe.cid_status >> 17) & 0x7FFF;
                if status_code != 0 {
                    return Err(KernelError::Io(IoError::OutOfBounds));
                }
                return Ok(cqe);
            }
            cpu_ops::pause();
        }

        Err(KernelError::TimedOut)
    }

    fn admin_cmd(&mut self, sqe: NvmeSqe) -> Result<NvmeCqe> {
        Self::submit_sync(&mut self.admin_q, &self.bar0, self.db_stride_bytes, sqe)
    }

    fn io_cmd(&mut self, sqe: NvmeSqe) -> Result<NvmeCqe> {
        Self::submit_sync(&mut self.io_q, &self.bar0, self.db_stride_bytes, sqe)
    }

    /// Negotiates and enables HMB (`FID = 0x0D`) when the controller reports
    /// `HMPRE > 0`. Falls back cleanly to `None` on allocation failure or
    /// controller rejection so non-HMB devices remain unaffected.
    fn try_enable_hmb(
        &mut self,
        pci_dev: &PciDevice,
        identify_ctrl: &[u8],
    ) -> Option<HmbAllocation> {
        let caps = match hmb::HmbCapabilities::parse_identify_controller(identify_ctrl) {
            Ok(c) => c,
            Err(e) => {
                warn!("nvme: failed to parse HMB Identify fields: {e:?}");
                return None;
            }
        };
        if !caps.is_supported() {
            return None;
        }
        let target_pages = match hmb::negotiate_hmb_pages(caps, hmb::DEFAULT_HMB_BUDGET_BYTES) {
            Ok(hmb::HmbPlan::Enabled { pages, .. }) => pages,
            Ok(hmb::HmbPlan::Disabled) => return None,
            Err(e) => {
                warn!(
                    "nvme: HMB negotiation skipped for {:02x}:{:02x}.{} (hmpre={} hmmin={}): {e:?}",
                    pci_dev.bdf.bus,
                    pci_dev.bdf.device,
                    pci_dev.bdf.function,
                    caps.hmpre_pages,
                    caps.hmmin_pages,
                );
                return None;
            }
        };

        let max_descs = if caps.hmmaxd > 0 {
            (caps.hmmaxd as usize).min(MAX_HMB_DESCRIPTORS)
        } else {
            MAX_HMB_DESCRIPTORS
        };
        let min_seg = caps.hmminds_pages.max(1);

        let mut remaining = target_pages;
        let mut total_pages: u32 = 0;
        let mut segments: Vec<DmaBuffer> = Vec::new();
        let mut descriptors: Vec<hmb::HmbDescriptor> = Vec::new();

        while remaining >= min_seg && descriptors.len() < max_descs {
            // Pick the largest power-of-two chunk <= remaining and <= MAX_HMB_SEGMENT_PAGES
            // so the buddy allocator never wastes rounding slack.
            let max_chunk = remaining.min(MAX_HMB_SEGMENT_PAGES);
            let mut chunk_pages = 1u32 << (31 - max_chunk.leading_zeros());
            let mut allocated = None;
            while chunk_pages >= min_seg {
                let bytes = (chunk_pages as usize) * PAGE_SIZE;
                if let Ok(buf) = DmaBuffer::alloc_zeroed(bytes) {
                    allocated = Some((buf, chunk_pages));
                    break;
                }
                chunk_pages >>= 1;
            }
            let Some((buf, pages)) = allocated else {
                break;
            };
            let Ok(desc) = hmb::HmbDescriptor::new(buf.phys_addr(), pages) else {
                warn!(
                    "nvme: HMB DMA segment misaligned at 0x{:x}",
                    buf.phys_addr()
                );
                break;
            };
            segments.push(buf);
            descriptors.push(desc);
            total_pages = total_pages.saturating_add(pages);
            remaining = remaining.saturating_sub(pages);
        }

        if total_pages == 0 || total_pages < caps.hmmin_pages {
            warn!(
                "nvme: HMB fallback disabled for {:02x}:{:02x}.{} (allocated {} pages < hmmin {})",
                pci_dev.bdf.bus,
                pci_dev.bdf.device,
                pci_dev.bdf.function,
                total_pages,
                caps.hmmin_pages,
            );
            return None;
        }

        let mut desc_list = match DmaBuffer::alloc_zeroed(PAGE_SIZE) {
            Ok(b) => b,
            Err(e) => {
                warn!("nvme: HMB descriptor list allocation failed: {e}");
                return None;
            }
        };
        let encoded_pages = match hmb::HmbDescriptor::encode_list(
            &descriptors,
            caps.hmmaxd,
            caps.hmminds_pages,
            desc_list.as_mut_slice(),
        ) {
            Ok(p) => p,
            Err(e) => {
                warn!("nvme: HMB descriptor list encoding failed: {e:?}");
                return None;
            }
        };
        let cmd = match hmb::HmbSetFeaturesCmd::encode_enable(
            encoded_pages,
            desc_list.phys_addr(),
            descriptors.len() as u32,
            false,
        ) {
            Ok(c) => c,
            Err(e) => {
                warn!("nvme: HMB Set Features encoding failed: {e:?}");
                return None;
            }
        };

        fence(Ordering::SeqCst);
        if let Err(e) = self.admin_cmd(NvmeSqe {
            cdw0: cmd.cdw0,
            cdw10: cmd.cdw10,
            cdw11: cmd.cdw11,
            cdw12: cmd.cdw12,
            cdw13: cmd.cdw13,
            cdw14: cmd.cdw14,
            cdw15: cmd.cdw15,
            ..Default::default()
        }) {
            warn!(
                "nvme: HMB Set Features rejected by {:02x}:{:02x}.{}: {e}",
                pci_dev.bdf.bus, pci_dev.bdf.device, pci_dev.bdf.function
            );
            return None;
        }

        info!(
            "nvme: enabled HMB {} MiB ({} pages, {} descriptors{}) on {:02x}:{:02x}.{}",
            (encoded_pages as u64 * PAGE_SIZE as u64) / (1024 * 1024),
            encoded_pages,
            descriptors.len(),
            if hmb::is_crucial_p310(pci_dev.vendor_id, pci_dev.device_id) {
                ", crucial-p310"
            } else {
                ""
            },
            pci_dev.bdf.bus,
            pci_dev.bdf.device,
            pci_dev.bdf.function,
        );

        Some(HmbAllocation {
            _desc_list: desc_list,
            _segments: segments,
            total_pages: encoded_pages,
        })
    }

    fn encode_prps(&mut self, dma_phys: u64, byte_len: usize) -> Result<(u64, u64)> {
        if byte_len == 0 || byte_len > MAX_DMA_BYTES {
            return Err(KernelError::InvalidValue);
        }
        let first_page_bytes = PAGE_SIZE - (dma_phys as usize & (PAGE_SIZE - 1));
        let prp1 = dma_phys;
        if byte_len <= first_page_bytes {
            return Ok((prp1, 0));
        }

        let mut remaining = byte_len - first_page_bytes;
        let mut cur_pa = dma_phys + first_page_bytes as u64;
        if remaining <= PAGE_SIZE {
            return Ok((prp1, cur_pa));
        }

        let pages = remaining.div_ceil(PAGE_SIZE);
        if pages > MAX_PRPS_PER_PAGE {
            return Err(KernelError::TooLarge);
        }

        for i in 0..pages {
            self.prp_list_buf
                .write_volatile(i * size_of::<u64>(), cur_pa)?;
            cur_pa += PAGE_SIZE as u64;
            remaining = remaining.saturating_sub(PAGE_SIZE);
        }
        let _ = remaining;
        fence(Ordering::SeqCst);
        Ok((prp1, self.prp_list_buf.phys_addr()))
    }
}

/// Active PCIe NVMe namespace 1 block device.
pub struct NvmeDevice {
    ctrl: SpinLock<NvmeController>,
    dev_name: String,
    model: String,
    lba_size: usize,
    num_lbas: u64,
    nsid: u32,
    hmb_pages: u32,
    interrupt_mode: PciInterruptMode,
}

impl Driver for NvmeDevice {
    fn name(&self) -> &'static str {
        "nvme-blk"
    }
}

impl NvmeDevice {
    /// Returns the active interrupt routing (`MsiX`, `Msi`, `IntX`, or `Polled`).
    pub fn interrupt_mode(&self) -> PciInterruptMode {
        self.interrupt_mode
    }

    /// Returns the total delivered MSI/MSI-X interrupts for this NVMe controller.
    pub fn irq_count(&self) -> u64 {
        match self.interrupt_mode {
            PciInterruptMode::MsiX { vector, .. } | PciInterruptMode::Msi { vector } => {
                apic::msi_irq_count(vector)
            }
            _ => NVME_MSI_HOOK_HITS.load(Ordering::Relaxed),
        }
    }

    /// Returns the controller's parsed model name.
    pub fn model(&self) -> &str {
        &self.model
    }

    /// Returns the controller's logical namespace name (e.g. `"nvme0n1"`).
    pub fn device_name(&self) -> &str {
        &self.dev_name
    }

    /// Returns the active Host Memory Buffer size in 4 KiB pages (`0` if disabled).
    pub fn hmb_pages(&self) -> u32 {
        self.hmb_pages
    }

    /// Returns total logical blocks on namespace 1.
    pub fn block_count(&self) -> u64 {
        self.num_lbas
    }

    fn attach_pci(pci_dev: &PciDevice, ctrl_idx: usize) -> Result<Arc<Self>> {
        let Some(bar0 @ PciBar::Memory { .. }) = pci_dev.bars[0] else {
            return Err(KernelError::NoMemRegion);
        };
        let bar0 = pci::map_bar_region(bar0)?;
        let interrupt_mode = pci::configure_msi_or_msix(pci_dev, Some(on_nvme_msi));

        let mut ctrl = NvmeController {
            bar0,
            db_stride_bytes: 4,
            admin_q: NvmeQueuePair::new(0)?,
            io_q: NvmeQueuePair::new(1)?,
            prp_list_buf: DmaBuffer::alloc_zeroed(PAGE_SIZE)?,
            hmb: None,
        };

        let cap = ctrl.read64(NVME_REG_CAP)?;
        let dstrd = ((cap >> 32) & 0xF) as usize;
        ctrl.db_stride_bytes = 4usize << dstrd;

        // Disable controller and wait until CSTS.RDY == 0.
        let cc = ctrl.read32(NVME_REG_CC)?;
        if (cc & 1) != 0 {
            ctrl.write32(NVME_REG_CC, cc & !1)?;
        }
        ctrl.wait_ready(false)?;

        // Program Admin Queue Attributes, Submission Queue, and Completion Queue.
        let q_bits = (QUEUE_DEPTH as u32) - 1;
        ctrl.write32(NVME_REG_AQA, (q_bits << 16) | q_bits)?;
        ctrl.write64(NVME_REG_ASQ, ctrl.admin_q.sq_buf.phys_addr())?;
        ctrl.write64(NVME_REG_ACQ, ctrl.admin_q.cq_buf.phys_addr())?;

        // Enable controller: EN=1, CSS=0 (NVM), MPS=0 (4KiB), IOSQES=6 (64B), IOCQES=4 (16B).
        let cc_enable = 1u32 | (6u32 << 16) | (4u32 << 20);
        ctrl.write32(NVME_REG_CC, cc_enable)?;
        ctrl.wait_ready(true)?;
        NvmeController::ring_doorbell(&ctrl.bar0, ctrl.db_stride_bytes, 0, false, 0)?;
        NvmeController::ring_doorbell(&ctrl.bar0, ctrl.db_stride_bytes, 0, true, 0)?;

        let mut id_buf = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;

        // Admin Identify Controller (opcode 0x06, CNS=1).
        ctrl.admin_cmd(NvmeSqe {
            cdw0: 0x06,
            prp1: id_buf.phys_addr(),
            cdw10: 1,
            ..Default::default()
        })?;
        let model = core::str::from_utf8(&id_buf.as_slice()[24..64])
            .unwrap_or("NVMe Controller")
            .trim();
        let model = String::from(model);

        // Optional Host Memory Buffer setup (no-op when HMPRE == 0).
        let hmb_alloc = ctrl.try_enable_hmb(pci_dev, id_buf.as_slice());
        let hmb_pages = hmb_alloc.as_ref().map_or(0, |h| h.total_pages);
        ctrl.hmb = hmb_alloc;

        // Admin Identify Namespace 1 (opcode 0x06, NSID=1, CNS=0).
        id_buf.as_mut_slice().fill(0);
        let nsid = 1u32;
        ctrl.admin_cmd(NvmeSqe {
            cdw0: 0x06,
            nsid,
            prp1: id_buf.phys_addr(),
            cdw10: 0,
            ..Default::default()
        })?;

        let id_ns = id_buf.as_slice();
        let num_lbas = u64::from_le_bytes(id_ns[0..8].try_into().unwrap());
        let flbas = id_ns[26] & 0xF;
        let lbaf_off = 128 + (flbas as usize) * 4;
        let lbads = id_ns[lbaf_off + 2];
        if !(9..=16).contains(&lbads) {
            return Err(KernelError::InvalidValue);
        }
        let lba_size = 1usize << (lbads as usize);

        // Admin Create I/O Completion Queue (opcode 0x05): QID=1, QSIZE=63, IV=0, IEN=1, PC=1.
        let ien_bit = match interrupt_mode {
            PciInterruptMode::MsiX { .. } | PciInterruptMode::Msi { .. } => 1u32 << 1,
            _ => 0,
        };
        ctrl.admin_cmd(NvmeSqe {
            cdw0: 0x05,
            prp1: ctrl.io_q.cq_buf.phys_addr(),
            cdw10: (q_bits << 16) | 1,
            cdw11: 1 | ien_bit,
            ..Default::default()
        })?;

        // Admin Create I/O Submission Queue (opcode 0x01): QID=1, QSIZE=63, CQID=1, PC=1.
        ctrl.admin_cmd(NvmeSqe {
            cdw0: 0x01,
            prp1: ctrl.io_q.sq_buf.phys_addr(),
            cdw10: (q_bits << 16) | 1,
            cdw11: (1u32 << 16) | 1,
            ..Default::default()
        })?;

        let dev_name = format!("nvme{ctrl_idx}n1");
        let dev = Arc::new(Self {
            ctrl: SpinLock::new(ctrl),
            dev_name,
            model,
            lba_size,
            num_lbas,
            nsid,
            hmb_pages,
            interrupt_mode,
        });

        DM.lock_save_irq().insert_driver(dev.clone());
        info!(
            "nvme: attached {} at {:02x}:{:02x}.{} \"{}\" nsid={} lbas={} ({} MiB, lba_size={}) hmb_pages={} irq={:?}",
            dev.dev_name,
            pci_dev.bdf.bus,
            pci_dev.bdf.device,
            pci_dev.bdf.function,
            dev.model,
            dev.nsid,
            dev.num_lbas,
            (dev.num_lbas * dev.lba_size as u64) / (1024 * 1024),
            dev.lba_size,
            dev.hmb_pages,
            dev.interrupt_mode,
        );

        Ok(dev)
    }

    fn rw_blocks_sync(&self, is_write: bool, block_id: u64, buf: &mut [u8]) -> Result<()> {
        if !buf.len().is_multiple_of(self.lba_size) {
            return Err(KernelError::InvalidValue);
        }
        let blocks = (buf.len() / self.lba_size) as u64;
        if block_id
            .checked_add(blocks)
            .is_none_or(|end| end > self.num_lbas)
        {
            return Err(KernelError::Io(IoError::OutOfBounds));
        }
        if buf.is_empty() {
            return Ok(());
        }

        let mut offset = 0usize;
        let mut cur_lba = block_id;
        let mut ctrl = self.ctrl.lock_save_irq();

        while offset < buf.len() {
            let chunk_bytes = (buf.len() - offset).min(MAX_DMA_BYTES);
            let chunk_lbas = (chunk_bytes / self.lba_size) as u32;
            let mut dma = DmaBuffer::alloc_zeroed(chunk_bytes)?;
            if is_write {
                dma.as_mut_slice()
                    .copy_from_slice(&buf[offset..offset + chunk_bytes]);
            }

            let (prp1, prp2) = ctrl.encode_prps(dma.phys_addr(), chunk_bytes)?;
            ctrl.io_cmd(NvmeSqe {
                cdw0: if is_write { 0x01 } else { 0x02 },
                nsid: self.nsid,
                prp1,
                prp2,
                cdw10: cur_lba as u32,
                cdw11: (cur_lba >> 32) as u32,
                cdw12: chunk_lbas - 1,
                ..Default::default()
            })?;

            if !is_write {
                buf[offset..offset + chunk_bytes].copy_from_slice(dma.as_slice());
            }

            offset += chunk_bytes;
            cur_lba += chunk_lbas as u64;
        }

        Ok(())
    }
}

#[async_trait]
impl BlockDevice for NvmeDevice {
    async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
        self.rw_blocks_sync(false, block_id, buf)
    }

    async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
        let mut scratch = buf.to_vec();
        self.rw_blocks_sync(true, block_id, &mut scratch)
    }

    async fn sync(&self) -> Result<()> {
        self.ctrl.lock_save_irq().io_cmd(NvmeSqe {
            cdw0: 0x00,
            nsid: self.nsid,
            ..Default::default()
        })?;
        Ok(())
    }

    fn block_size(&self) -> usize {
        self.lba_size
    }

    fn size_bytes(&self) -> Option<u64> {
        Some(self.num_lbas * self.lba_size as u64)
    }
}

/// `BlockDevice` handle wrapping a shared `NvmeDevice`.
pub struct NvmeBlockHandle(pub Arc<NvmeDevice>);

#[async_trait]
impl BlockDevice for NvmeBlockHandle {
    async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
        self.0.read(block_id, buf).await
    }

    async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
        self.0.write(block_id, buf).await
    }

    async fn sync(&self) -> Result<()> {
        self.0.sync().await
    }

    fn block_size(&self) -> usize {
        self.0.block_size()
    }

    fn size_bytes(&self) -> Option<u64> {
        self.0.size_bytes()
    }
}

/// Bounds-checked `BlockDevice` handle covering one validated GPT partition
/// extent `[first_lba, last_lba]` on an [`NvmeDevice`].
pub struct NvmePartitionHandle {
    parent: Arc<NvmeDevice>,
    dev_name: String,
    first_lba: u64,
    last_lba: u64,
    lba_size: usize,
    kind: gpt::PartitionKind,
}

impl NvmePartitionHandle {
    /// Logical partition name (e.g. `"nvme0n1p2"`).
    pub fn dev_name(&self) -> &str {
        &self.dev_name
    }

    /// Decoded GPT partition type classification.
    pub fn kind(&self) -> gpt::PartitionKind {
        self.kind
    }

    /// Resolves a partition-relative I/O request to an absolute parent LBA.
    fn resolve_abs_lba(&self, rel_lba: u64, byte_len: usize) -> Result<u64> {
        gpt::resolve_partition_io(
            self.first_lba,
            self.last_lba,
            rel_lba,
            byte_len,
            self.lba_size,
        )
        .map_err(|err| match err {
            gpt::GptError::InvalidLbaSize { .. } => KernelError::InvalidValue,
            _ => KernelError::Io(IoError::OutOfBounds),
        })
    }
}

#[async_trait]
impl BlockDevice for NvmePartitionHandle {
    async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
        let abs_lba = self.resolve_abs_lba(block_id, buf.len())?;
        if buf.is_empty() {
            return Ok(());
        }
        self.parent.rw_blocks_sync(false, abs_lba, buf)
    }

    async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
        let abs_lba = self.resolve_abs_lba(block_id, buf.len())?;
        if buf.is_empty() {
            return Ok(());
        }
        let mut scratch = buf.to_vec();
        self.parent.rw_blocks_sync(true, abs_lba, &mut scratch)
    }

    async fn sync(&self) -> Result<()> {
        self.parent.sync().await
    }

    fn block_size(&self) -> usize {
        self.lba_size
    }

    fn size_bytes(&self) -> Option<u64> {
        self.last_lba
            .checked_sub(self.first_lba)
            .and_then(|diff| diff.checked_add(1))
            .and_then(|count| count.checked_mul(self.lba_size as u64))
    }
}

/// Boxed `BlockDevice` wrapper cloning a shared [`NvmePartitionHandle`].
struct NvmePartitionRef(Arc<NvmePartitionHandle>);

#[async_trait]
impl BlockDevice for NvmePartitionRef {
    async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
        self.0.read(block_id, buf).await
    }

    async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
        self.0.write(block_id, buf).await
    }

    async fn sync(&self) -> Result<()> {
        self.0.sync().await
    }

    fn block_size(&self) -> usize {
        self.0.block_size()
    }

    fn size_bytes(&self) -> Option<u64> {
        self.0.size_bytes()
    }
}

fn try_read_gpt_table(
    nvme: &NvmeDevice,
    header_lba: u64,
    source: gpt::GptHeaderSource,
) -> Option<gpt::GptTable> {
    if header_lba >= nvme.num_lbas {
        return None;
    }
    let lba_size = nvme.lba_size;
    let mut hdr_buf = vec![0u8; lba_size];
    nvme.rw_blocks_sync(false, header_lba, &mut hdr_buf).ok()?;
    let hdr = gpt::parse_gpt_header(&hdr_buf, lba_size, source).ok()?;
    let entry_count = usize::try_from(hdr.num_partition_entries).ok()?;
    let entry_size = usize::try_from(hdr.size_of_partition_entry).ok()?;
    let array_bytes = entry_count.checked_mul(entry_size)?;
    if array_bytes == 0 || array_bytes > gpt::MAX_GPT_ARRAY_BYTES {
        return None;
    }
    let array_lbas = array_bytes.div_ceil(lba_size);
    let array_end = hdr.partition_entry_lba.checked_add(array_lbas as u64)?;
    if array_end > nvme.num_lbas {
        return None;
    }
    let read_bytes = array_lbas.checked_mul(lba_size)?;
    let mut entries_buf = vec![0u8; read_bytes];
    nvme.rw_blocks_sync(false, hdr.partition_entry_lba, &mut entries_buf)
        .ok()?;
    gpt::parse_gpt(&hdr_buf, &entries_buf, lba_size, source).ok()
}

fn probe_partitions_for(nvme: &Arc<NvmeDevice>) -> Vec<Arc<NvmePartitionHandle>> {
    if nvme.lba_size < gpt::MIN_LBA_SIZE || !nvme.lba_size.is_power_of_two() || nvme.num_lbas < 3 {
        return Vec::new();
    }
    let mut mbr = vec![0u8; nvme.lba_size];
    if nvme.rw_blocks_sync(false, 0, &mut mbr).is_err() {
        return Vec::new();
    }
    if gpt::validate_protective_mbr(&mbr).is_err() {
        return Vec::new();
    }
    let Some(table) = try_read_gpt_table(nvme, 1, gpt::GptHeaderSource::Primary)
        .or_else(|| try_read_gpt_table(nvme, nvme.num_lbas - 1, gpt::GptHeaderSource::Backup))
    else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for part in table.partitions {
        if part.last_lba >= nvme.num_lbas || part.lba_count().is_none() {
            continue;
        }
        let Some(part_num) = part.slot_index.checked_add(1) else {
            continue;
        };
        let dev_name = format!("{}p{part_num}", nvme.dev_name);
        let size_mib = part
            .size_bytes(nvme.lba_size)
            .map_or(0, |b| b / (1024 * 1024));
        info!(
            "nvme: partition {dev_name} (lba {}..={}, {size_mib} MiB, kind={:?})",
            part.first_lba, part.last_lba, part.kind
        );
        out.push(Arc::new(NvmePartitionHandle {
            parent: Arc::clone(nvme),
            dev_name,
            first_lba: part.first_lba,
            last_lba: part.last_lba,
            lba_size: nvme.lba_size,
            kind: part.kind,
        }));
    }
    out
}

/// Returns the first attached NVMe namespace as a boxed VFS `BlockDevice`.
pub fn primary_nvme_block_device() -> Option<Box<dyn BlockDevice>> {
    primary_nvme_device().map(|dev| Box::new(NvmeBlockHandle(dev)) as Box<dyn BlockDevice>)
}

/// Looks up an attached NVMe device by name (e.g. `"nvme0n1"`, `"nvme1n1"`,
/// `"nvme2n1"`, `"nvme3n1"`, or `"/dev/nvme2n1"`).
pub fn nvme_device_by_name(name: &str) -> Option<Arc<NvmeDevice>> {
    let short = name.strip_prefix("/dev/").unwrap_or(name);
    NVME_DEVICES
        .lock_save_irq()
        .iter()
        .find(|dev| dev.dev_name == short)
        .cloned()
}

/// Looks up a discovered GPT partition on an attached NVMe namespace by name
/// (e.g. `"nvme0n1p2"` or `"/dev/nvme0n1p2"`).
pub fn nvme_partition_by_name(name: &str) -> Option<Arc<NvmePartitionHandle>> {
    let short = name.strip_prefix("/dev/").unwrap_or(name);
    NVME_PARTITIONS
        .lock_save_irq()
        .iter()
        .find(|part| part.dev_name == short)
        .cloned()
}

/// Looks up an attached NVMe namespace or GPT partition by name as a boxed
/// VFS `BlockDevice`.
pub fn nvme_block_device_by_name(name: &str) -> Option<Box<dyn BlockDevice>> {
    if let Some(dev) = nvme_device_by_name(name) {
        return Some(Box::new(NvmeBlockHandle(dev)) as Box<dyn BlockDevice>);
    }
    nvme_partition_by_name(name)
        .map(|part| Box::new(NvmePartitionRef(part)) as Box<dyn BlockDevice>)
}

/// Returns the logical names of all attached NVMe namespaces in probe order.
pub fn nvme_device_names() -> Vec<String> {
    NVME_DEVICES
        .lock_save_irq()
        .iter()
        .map(|dev| dev.dev_name.clone())
        .collect()
}

/// Returns the logical names of all discovered NVMe GPT partitions in probe order.
pub fn nvme_partition_names() -> Vec<String> {
    NVME_PARTITIONS
        .lock_save_irq()
        .iter()
        .map(|part| part.dev_name.clone())
        .collect()
}

/// Returns the number of attached NVMe controllers in the registry.
pub fn nvme_device_count() -> usize {
    NVME_DEVICES.lock_save_irq().len()
}

/// Probes all discovered PCIe devices for NVM Express controllers (`01:08:02`),
/// attaches each namespace 1 as `nvme0n1`, `nvme1n1`, ..., and registers any
/// validated GPT partitions as `nvme0n1p1`, `nvme0n1p2`, ...
pub fn probe_pci_nvme() {
    for dev in pci::devices() {
        if dev.class_code == 0x01 && dev.subclass == 0x08 && dev.prog_if == 0x02 {
            let next_idx = NVME_DEVICES.lock_save_irq().len();
            match NvmeDevice::attach_pci(&dev, next_idx) {
                Ok(nvme) => {
                    let parts = probe_partitions_for(&nvme);
                    NVME_DEVICES.lock_save_irq().push(nvme);
                    if !parts.is_empty() {
                        NVME_PARTITIONS.lock_save_irq().extend(parts);
                    }
                }
                Err(e) => warn!(
                    "nvme: failed to attach {:02x}:{:02x}.{}: {e}",
                    dev.bdf.bus, dev.bdf.device, dev.bdf.function
                ),
            }
        }
    }
}

/// Returns the first attached NVMe block device, if any.
pub fn primary_nvme_device() -> Option<Arc<NvmeDevice>> {
    NVME_DEVICES.lock_save_irq().first().cloned()
}
