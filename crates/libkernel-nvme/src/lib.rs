//! Pure-safe `#![no_std]` NVMe controller, queue-pair, PRP-list, and HMB
//! bring-up state machine.
//!
//! Hardware BAR0 MMIO access, coherent DMA page allocation, and CPU pause hints
//! are supplied by the kernel facade through [`NvmeDmaBuf`], [`NvmeMmio`], and
//! [`NvmePlatform`], keeping the entire protocol engine testable on the host
//! and under Miri Tree Borrows.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{string::String, vec::Vec};
use core::{
    mem::size_of,
    sync::atomic::{Ordering, fence},
};
use libkernel_core::{
    PAGE_SIZE,
    error::{IoError, KernelError, Result},
};
use libkernel_nvme_core::hmb;
use libkernel_pci::NvmeQueueRing;
use log::{info, warn};

/// Controller Capabilities register offset (`CAP`).
pub const NVME_REG_CAP: usize = 0x00;
/// Controller Configuration register offset (`CC`).
pub const NVME_REG_CC: usize = 0x14;
/// Controller Status register offset (`CSTS`).
pub const NVME_REG_CSTS: usize = 0x1C;
/// Admin Queue Attributes register offset (`AQA`).
pub const NVME_REG_AQA: usize = 0x24;
/// Admin Submission Queue Base Address register offset (`ASQ`).
pub const NVME_REG_ASQ: usize = 0x28;
/// Admin Completion Queue Base Address register offset (`ACQ`).
pub const NVME_REG_ACQ: usize = 0x30;
/// Queue 0 Submission Doorbell base offset (`DBL`).
pub const NVME_REG_DBS: usize = 0x1000;

/// Submission/Completion queue depth used for Admin and I/O queue pairs.
pub const QUEUE_DEPTH: u16 = 64;
/// Maximum PRP entries fitting in one 4 KiB PRP-list page.
pub const MAX_PRPS_PER_PAGE: usize = PAGE_SIZE / size_of::<u64>();
/// Maximum DMA transfer size per NVMe I/O command (128 KiB).
pub const MAX_DMA_BYTES: usize = 128 * 1024;
/// Maximum HMB segment size in 4 KiB pages (4 MiB, matching buddy `MAX_ORDER = 10`).
pub const MAX_HMB_SEGMENT_PAGES: u32 = 1024;
/// Maximum HMB descriptor entries fitting in a single 4 KiB descriptor-list page.
pub const MAX_HMB_DESCRIPTORS: usize = PAGE_SIZE / hmb::HMB_DESCRIPTOR_SIZE;

const _: () = {
    assert!(PAGE_SIZE == hmb::NVME_HMB_PAGE_SIZE);
};

/// 64-byte NVMe Submission Queue Entry (`SQE`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NvmeSqe {
    /// Command Dword 0 (opcode, fuse, PSDT, CID).
    pub cdw0: u32,
    /// Namespace Identifier (`NSID`).
    pub nsid: u32,
    /// Reserved dwords 2..=3.
    pub rsvd2: [u32; 2],
    /// Metadata pointer.
    pub mptr: u64,
    /// PRP Entry 1.
    pub prp1: u64,
    /// PRP Entry 2 (or PRP List pointer).
    pub prp2: u64,
    /// Command Dword 10.
    pub cdw10: u32,
    /// Command Dword 11.
    pub cdw11: u32,
    /// Command Dword 12.
    pub cdw12: u32,
    /// Command Dword 13.
    pub cdw13: u32,
    /// Command Dword 14.
    pub cdw14: u32,
    /// Command Dword 15.
    pub cdw15: u32,
}

/// 16-byte NVMe Completion Queue Entry (`CQE`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NvmeCqe {
    /// Command-specific completion dword 0.
    pub dw0: u32,
    /// Reserved dword 1.
    pub rsvd: u32,
    /// Submission Queue head pointer and identifier.
    pub sq_head_id: u32,
    /// Command identifier and status/phase bits.
    pub cid_status: u32,
}

impl NvmeSqe {
    /// Encodes the entry as the 16 dwords the controller reads.
    #[must_use]
    pub const fn to_dwords(self) -> [u32; 16] {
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

/// Coherent, zeroed, page-aligned DMA buffer used for NVMe queues, PRPs, and HMB.
pub trait NvmeDmaBuf: Sized {
    /// Allocates a zero-initialized coherent DMA buffer of `len` bytes.
    fn alloc_zeroed(len: usize) -> Result<Self>;
    /// Returns the buffer's DMA-visible physical base address.
    fn phys_addr(&self) -> u64;
    /// Returns a mutable byte slice covering the buffer.
    fn as_mut_slice(&mut self) -> &mut [u8];
    /// Writes a 64-byte SQE dword array at byte `offset`.
    fn write_sqe_dwords(&mut self, offset: usize, dwords: [u32; 16]) -> Result<()>;
    /// Reads a 16-byte CQE dword array at byte `offset`.
    fn read_cqe_dwords(&self, offset: usize) -> Result<[u32; 4]>;
    /// Writes one 64-bit PRP list entry at byte `offset`.
    fn write_prp_u64(&mut self, offset: usize, pa: u64) -> Result<()>;
}

/// Mapped NVMe BAR0 MMIO window.
pub trait NvmeMmio {
    /// Reads a 32-bit register at `offset`.
    fn read32(&self, offset: usize) -> Result<u32>;
    /// Writes a 32-bit register at `offset`.
    fn write32(&self, offset: usize, val: u32) -> Result<()>;
}

/// Platform operations for polling and constructing NVMe DMA/MMIO state.
pub trait NvmePlatform {
    /// Concrete DMA buffer type.
    type Dma: NvmeDmaBuf;
    /// Concrete BAR0 MMIO window type.
    type Mmio: NvmeMmio;

    /// Emits a CPU spin-loop pause hint.
    fn pause();
    /// Spin limit for `CSTS.RDY` polling.
    fn ready_spin_limit() -> u32 {
        2_000_000
    }
    /// Spin limit for CQE phase polling.
    fn cmd_spin_limit() -> u32 {
        5_000_000
    }
}

/// Paired NVMe submission and completion queues with ring tracking.
pub struct NvmeQueuePair<D: NvmeDmaBuf> {
    /// Queue identifier (`0` = Admin, `1+` = I/O).
    pub qid: u16,
    /// Submission queue DMA buffer.
    pub sq_buf: D,
    /// Completion queue DMA buffer.
    pub cq_buf: D,
    /// Pure-safe ring cursor state.
    pub ring: NvmeQueueRing,
}

impl<D: NvmeDmaBuf> NvmeQueuePair<D> {
    /// Allocates zeroed SQ/CQ DMA buffers and initializes a [`NvmeQueueRing`].
    pub fn new(qid: u16) -> Result<Self> {
        let sq_buf = D::alloc_zeroed(QUEUE_DEPTH as usize * size_of::<NvmeSqe>())?;
        let cq_buf = D::alloc_zeroed(QUEUE_DEPTH as usize * size_of::<NvmeCqe>())?;
        let ring = NvmeQueueRing::new(QUEUE_DEPTH).ok_or(KernelError::InvalidValue)?;
        Ok(Self {
            qid,
            sq_buf,
            cq_buf,
            ring,
        })
    }

    /// Writes `sqe` into queue slot `slot`.
    pub fn write_sqe(&mut self, slot: u16, sqe: NvmeSqe) -> Result<()> {
        self.sq_buf
            .write_sqe_dwords(slot as usize * size_of::<NvmeSqe>(), sqe.to_dwords())
    }

    /// Reads the CQE stored at queue slot `slot`.
    pub fn read_cqe(&self, slot: u16) -> Result<NvmeCqe> {
        let dw = self
            .cq_buf
            .read_cqe_dwords(slot as usize * size_of::<NvmeCqe>())?;
        Ok(NvmeCqe {
            dw0: dw[0],
            rsvd: dw[1],
            sq_head_id: dw[2],
            cid_status: dw[3],
        })
    }
}

/// Owned DMA backing for an active controller Host Memory Buffer.
pub struct HmbAllocation<D: NvmeDmaBuf> {
    _desc_list: D,
    _segments: Vec<D>,
    /// Total HMB backing size granted to the controller in 4 KiB pages.
    pub total_pages: u32,
}

/// Core NVMe controller state machine over platform DMA and MMIO traits.
pub struct NvmeController<P: NvmePlatform> {
    /// Mapped BAR0 MMIO window.
    pub bar0: P::Mmio,
    /// Doorbell register stride in bytes (`4 << CAP.DSTRD`).
    pub db_stride_bytes: usize,
    /// Admin queue pair (`QID = 0`).
    pub admin_q: NvmeQueuePair<P::Dma>,
    /// I/O queue pair (`QID = 1`).
    pub io_q: NvmeQueuePair<P::Dma>,
    /// Scratch 4 KiB PRP-list page.
    pub prp_list_buf: P::Dma,
    /// Optional active Host Memory Buffer allocation.
    pub hmb: Option<HmbAllocation<P::Dma>>,
}

impl<P: NvmePlatform> NvmeController<P> {
    /// Reads a 32-bit BAR0 register.
    #[inline]
    pub fn read32(&self, off: usize) -> Result<u32> {
        self.bar0.read32(off)
    }

    /// Writes a 32-bit BAR0 register.
    #[inline]
    pub fn write32(&self, off: usize, val: u32) -> Result<()> {
        self.bar0.write32(off, val)
    }

    /// Reads a 64-bit BAR0 register as two 32-bit accesses.
    #[inline]
    pub fn read64(&self, off: usize) -> Result<u64> {
        let lo = self.read32(off)? as u64;
        let hi = self.read32(off + 4)? as u64;
        Ok(lo | (hi << 32))
    }

    /// Writes a 64-bit BAR0 register as two 32-bit accesses.
    #[inline]
    pub fn write64(&self, off: usize, val: u64) -> Result<()> {
        self.write32(off, val as u32)?;
        self.write32(off + 4, (val >> 32) as u32)
    }

    /// Byte offset of the submission (`cq == false`) or completion queue
    /// doorbell for queue `qid`.
    #[inline]
    #[must_use]
    pub const fn doorbell_offset(qid: u16, cq: bool, db_stride_bytes: usize) -> usize {
        NVME_REG_DBS + (2 * qid as usize + cq as usize) * db_stride_bytes
    }

    /// Fences prior DMA writes and rings the requested NVMe doorbell.
    #[inline]
    pub fn ring_doorbell(
        bar0: &P::Mmio,
        db_stride_bytes: usize,
        qid: u16,
        cq: bool,
        val: u16,
    ) -> Result<()> {
        fence(Ordering::SeqCst);
        bar0.write32(Self::doorbell_offset(qid, cq, db_stride_bytes), val as u32)
    }

    /// Spins until `CSTS.RDY` matches `expect_ready` or `CSTS.CFS` faults.
    pub fn wait_ready(&self, expect_ready: bool) -> Result<()> {
        for _ in 0..P::ready_spin_limit() {
            let csts = self.read32(NVME_REG_CSTS)?;
            let rdy = (csts & 1) != 0;
            if (csts & (1 << 1)) != 0 {
                return Err(KernelError::Io(IoError::OutOfBounds));
            }
            if rdy == expect_ready {
                return Ok(());
            }
            P::pause();
        }
        Err(KernelError::TimedOut)
    }

    /// Submits `sqe` on `q`, rings the submission doorbell, and polls until its
    /// matching completion arrives.
    pub fn submit_sync(
        q: &mut NvmeQueuePair<P::Dma>,
        bar0: &P::Mmio,
        db_stride_bytes: usize,
        mut sqe: NvmeSqe,
    ) -> Result<NvmeCqe> {
        let (slot, cid) = q.ring.alloc_submission();
        sqe.cdw0 = (sqe.cdw0 & 0xFFFF) | ((cid as u32) << 16);
        q.write_sqe(slot, sqe)?;

        Self::ring_doorbell(bar0, db_stride_bytes, q.qid, false, q.ring.sq_tail)?;

        for _ in 0..P::cmd_spin_limit() {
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
            P::pause();
        }

        Err(KernelError::TimedOut)
    }

    /// Submits a synchronous command on the Admin queue (`QID = 0`).
    pub fn admin_cmd(&mut self, sqe: NvmeSqe) -> Result<NvmeCqe> {
        Self::submit_sync(&mut self.admin_q, &self.bar0, self.db_stride_bytes, sqe)
    }

    /// Submits a synchronous command on the I/O queue (`QID = 1`).
    pub fn io_cmd(&mut self, sqe: NvmeSqe) -> Result<NvmeCqe> {
        Self::submit_sync(&mut self.io_q, &self.bar0, self.db_stride_bytes, sqe)
    }

    /// Negotiates and enables Host Memory Buffer (`FID = 0x0D`) when the
    /// controller advertises `HMPRE > 0`, bounded by `hmb::DEFAULT_HMB_BUDGET_BYTES`.
    pub fn try_enable_hmb(
        &mut self,
        vendor_id: u16,
        device_id: u16,
        bus: u8,
        device: u8,
        function: u8,
        identify_ctrl: &[u8],
    ) -> Option<HmbAllocation<P::Dma>> {
        self.try_enable_hmb_with_budget(
            vendor_id,
            device_id,
            bus,
            device,
            function,
            identify_ctrl,
            hmb::DEFAULT_HMB_BUDGET_BYTES,
        )
    }

    /// Negotiates and enables Host Memory Buffer (`FID = 0x0D`) bounded by an
    /// explicit caller-supplied `host_budget_bytes` (used to share a host-wide
    /// DMA budget fairly across multiple DRAM-less NVMe drives).
    #[allow(clippy::too_many_arguments)]
    pub fn try_enable_hmb_with_budget(
        &mut self,
        vendor_id: u16,
        device_id: u16,
        bus: u8,
        device: u8,
        function: u8,
        identify_ctrl: &[u8],
        host_budget_bytes: u64,
    ) -> Option<HmbAllocation<P::Dma>> {
        if host_budget_bytes == 0 {
            return None;
        }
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
        let target_pages = match hmb::negotiate_hmb_pages(caps, host_budget_bytes) {
            Ok(hmb::HmbPlan::Enabled { pages, .. }) => pages,
            Ok(hmb::HmbPlan::Disabled) => return None,
            Err(e) => {
                warn!(
                    "nvme: HMB negotiation skipped for {:02x}:{:02x}.{} (hmpre={} hmmin={}): {e:?}",
                    bus, device, function, caps.hmpre_pages, caps.hmmin_pages,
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
        let mut segments: Vec<P::Dma> = Vec::new();
        let mut descriptors: Vec<hmb::HmbDescriptor> = Vec::new();

        while remaining >= min_seg && descriptors.len() < max_descs {
            let max_chunk = remaining.min(MAX_HMB_SEGMENT_PAGES);
            let mut chunk_pages = 1u32 << (31 - max_chunk.leading_zeros());
            let mut allocated = None;
            while chunk_pages >= min_seg {
                let bytes = (chunk_pages as usize) * PAGE_SIZE;
                if let Ok(buf) = P::Dma::alloc_zeroed(bytes) {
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
                bus, device, function, total_pages, caps.hmmin_pages,
            );
            return None;
        }

        let mut desc_list = match P::Dma::alloc_zeroed(PAGE_SIZE) {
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
            warn!("nvme: HMB Set Features rejected by {bus:02x}:{device:02x}.{function}: {e}");
            return None;
        }

        info!(
            "nvme: enabled HMB {} MiB ({} pages, {} descriptors{}) on {:02x}:{:02x}.{}",
            (encoded_pages as u64 * PAGE_SIZE as u64) / (1024 * 1024),
            encoded_pages,
            descriptors.len(),
            if hmb::is_crucial_p310(vendor_id, device_id) {
                ", crucial-p310"
            } else {
                ""
            },
            bus,
            device,
            function,
        );

        Some(HmbAllocation {
            _desc_list: desc_list,
            _segments: segments,
            total_pages: encoded_pages,
        })
    }

    /// Encodes `(PRP1, PRP2)` for a contiguous DMA buffer of `byte_len` bytes,
    /// populating `self.prp_list_buf` when more than two pages are spanned.
    pub fn encode_prps(&mut self, dma_phys: u64, byte_len: usize) -> Result<(u64, u64)> {
        if byte_len == 0 || byte_len > MAX_DMA_BYTES {
            return Err(KernelError::InvalidValue);
        }
        let first_page_bytes = PAGE_SIZE - (dma_phys as usize & (PAGE_SIZE - 1));
        let prp1 = dma_phys;
        if byte_len <= first_page_bytes {
            return Ok((prp1, 0));
        }

        let remaining = byte_len - first_page_bytes;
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
                .write_prp_u64(i * size_of::<u64>(), cur_pa)?;
            cur_pa += PAGE_SIZE as u64;
        }
        fence(Ordering::SeqCst);
        Ok((prp1, self.prp_list_buf.phys_addr()))
    }
}

/// Extracts the trimmed UTF-8 model string from an Identify Controller payload.
#[must_use]
pub fn parse_identify_controller_model(identify_ctrl: &[u8]) -> String {
    identify_ctrl
        .get(24..64)
        .and_then(|s| core::str::from_utf8(s).ok())
        .map_or("NVMe Controller", str::trim)
        .into()
}

/// Extracts `(num_lbas, lba_size)` from an Identify Namespace payload.
pub fn parse_identify_namespace(id_ns: &[u8]) -> Result<(u64, usize)> {
    let num_bytes: [u8; 8] = id_ns
        .get(0..8)
        .and_then(|s| s.try_into().ok())
        .ok_or(KernelError::InvalidValue)?;
    let num_lbas = u64::from_le_bytes(num_bytes);
    let flbas = *id_ns.get(26).ok_or(KernelError::InvalidValue)? & 0xF;
    let lbaf_off = 128 + (flbas as usize) * 4;
    let lbads = *id_ns.get(lbaf_off + 2).ok_or(KernelError::InvalidValue)?;
    if !(9..=16).contains(&lbads) {
        return Err(KernelError::InvalidValue);
    }
    Ok((num_lbas, 1usize << (lbads as usize)))
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::cell::RefCell;

    use super::*;

    struct MockDma {
        pa: u64,
        data: Vec<u8>,
    }

    impl NvmeDmaBuf for MockDma {
        fn alloc_zeroed(len: usize) -> Result<Self> {
            static NEXT_PA: core::sync::atomic::AtomicU64 =
                core::sync::atomic::AtomicU64::new(0x0200_0000);
            let pa = NEXT_PA.fetch_add(len.next_multiple_of(PAGE_SIZE) as u64, Ordering::Relaxed);
            Ok(Self {
                pa,
                data: vec![0u8; len],
            })
        }

        fn phys_addr(&self) -> u64 {
            self.pa
        }

        fn as_mut_slice(&mut self) -> &mut [u8] {
            &mut self.data
        }

        fn write_sqe_dwords(&mut self, offset: usize, dwords: [u32; 16]) -> Result<()> {
            let dst = self
                .data
                .get_mut(offset..offset + 64)
                .ok_or(KernelError::InvalidValue)?;
            for (i, dw) in dwords.iter().enumerate() {
                dst[i * 4..i * 4 + 4].copy_from_slice(&dw.to_le_bytes());
            }
            Ok(())
        }

        fn read_cqe_dwords(&self, offset: usize) -> Result<[u32; 4]> {
            let src = self
                .data
                .get(offset..offset + 16)
                .ok_or(KernelError::InvalidValue)?;
            let mut out = [0u32; 4];
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = u32::from_le_bytes([
                    src[i * 4],
                    src[i * 4 + 1],
                    src[i * 4 + 2],
                    src[i * 4 + 3],
                ]);
            }
            Ok(out)
        }

        fn write_prp_u64(&mut self, offset: usize, pa: u64) -> Result<()> {
            let dst = self
                .data
                .get_mut(offset..offset + 8)
                .ok_or(KernelError::InvalidValue)?;
            dst.copy_from_slice(&pa.to_le_bytes());
            Ok(())
        }
    }

    struct MockMmio {
        csts: RefCell<u32>,
        writes: RefCell<Vec<(usize, u32)>>,
    }

    impl NvmeMmio for MockMmio {
        fn read32(&self, offset: usize) -> Result<u32> {
            match offset {
                NVME_REG_CSTS => Ok(*self.csts.borrow()),
                _ => Ok(0),
            }
        }

        fn write32(&self, offset: usize, val: u32) -> Result<()> {
            self.writes.borrow_mut().push((offset, val));
            Ok(())
        }
    }

    struct MockPlatform;

    impl NvmePlatform for MockPlatform {
        type Dma = MockDma;
        type Mmio = MockMmio;

        fn pause() {}

        fn ready_spin_limit() -> u32 {
            4
        }

        fn cmd_spin_limit() -> u32 {
            4
        }
    }

    fn make_ctrl(csts: u32) -> NvmeController<MockPlatform> {
        NvmeController {
            bar0: MockMmio {
                csts: RefCell::new(csts),
                writes: RefCell::new(Vec::new()),
            },
            db_stride_bytes: 4,
            admin_q: NvmeQueuePair::new(0).expect("admin q"),
            io_q: NvmeQueuePair::new(1).expect("io q"),
            prp_list_buf: MockDma::alloc_zeroed(PAGE_SIZE).expect("prp buf"),
            hmb: None,
        }
    }

    #[test]
    fn sqe_dwords_and_doorbell_offsets() {
        let sqe = NvmeSqe {
            cdw0: 0x06,
            nsid: 1,
            prp1: 0x0001_0000_0000_2000,
            prp2: 0x0003_0000_0000_4000,
            cdw10: 9,
            ..Default::default()
        };
        let dw = sqe.to_dwords();
        assert_eq!(dw[0], 0x06);
        assert_eq!(dw[1], 1);
        assert_eq!(dw[6], 0x2000);
        assert_eq!(dw[7], 0x0001_0000);
        assert_eq!(dw[8], 0x4000);
        assert_eq!(dw[9], 0x0003_0000);
        assert_eq!(dw[10], 9);

        assert_eq!(
            NvmeController::<MockPlatform>::doorbell_offset(0, false, 4),
            0x1000
        );
        assert_eq!(
            NvmeController::<MockPlatform>::doorbell_offset(0, true, 4),
            0x1004
        );
        assert_eq!(
            NvmeController::<MockPlatform>::doorbell_offset(1, false, 8),
            0x1010
        );
    }

    #[test]
    fn wait_ready_handles_ready_fault_and_timeout() {
        let ctrl_ok = make_ctrl(1);
        assert_eq!(ctrl_ok.wait_ready(true), Ok(()));
        assert_eq!(ctrl_ok.wait_ready(false), Err(KernelError::TimedOut));

        let ctrl_cfs = make_ctrl(1 << 1);
        assert_eq!(
            ctrl_cfs.wait_ready(true),
            Err(KernelError::Io(IoError::OutOfBounds))
        );
    }

    #[test]
    fn encode_prps_handles_single_dual_list_and_errors() {
        let mut ctrl = make_ctrl(1);
        assert_eq!(ctrl.encode_prps(0x1000, 0), Err(KernelError::InvalidValue));
        assert_eq!(
            ctrl.encode_prps(0x1000, MAX_DMA_BYTES + 1),
            Err(KernelError::InvalidValue)
        );
        assert_eq!(ctrl.encode_prps(0x1000, 512), Ok((0x1000, 0)));
        assert_eq!(ctrl.encode_prps(0x1000, 8192), Ok((0x1000, 0x2000)));
        let (prp1, prp2) = ctrl.encode_prps(0x1000, 16384).expect("prp list");
        assert_eq!(prp1, 0x1000);
        assert_eq!(prp2, ctrl.prp_list_buf.phys_addr());
        assert_eq!(
            u64::from_le_bytes(ctrl.prp_list_buf.data[0..8].try_into().unwrap()),
            0x2000
        );
        assert_eq!(
            u64::from_le_bytes(ctrl.prp_list_buf.data[8..16].try_into().unwrap()),
            0x3000
        );
        assert_eq!(
            u64::from_le_bytes(ctrl.prp_list_buf.data[16..24].try_into().unwrap()),
            0x4000
        );
    }

    #[test]
    fn submit_sync_completes_matching_cqe_and_rejects_error_status() {
        let mut ctrl = make_ctrl(1);
        // Pre-seed CQE slot 0 with CID=1, phase=1, status=0.
        let cid_status_ok = 1u32 | (1u32 << 16);
        ctrl.admin_q.cq_buf.data[12..16].copy_from_slice(&cid_status_ok.to_le_bytes());
        let cqe = ctrl
            .admin_cmd(NvmeSqe {
                cdw0: 0x06,
                ..Default::default()
            })
            .expect("admin cmd");
        assert_eq!(cqe.cid_status, cid_status_ok);

        // Pre-seed CQE slot 1 with non-zero status code.
        let cid_status_err = 2u32 | (1u32 << 16) | (5u32 << 17);
        ctrl.admin_q.cq_buf.data[28..32].copy_from_slice(&cid_status_err.to_le_bytes());
        assert_eq!(
            ctrl.admin_cmd(NvmeSqe {
                cdw0: 0x06,
                ..Default::default()
            }),
            Err(KernelError::Io(IoError::OutOfBounds))
        );
    }

    #[test]
    fn identify_parsers_extract_model_and_lba_geometry() {
        let mut id_ctrl = vec![0u8; PAGE_SIZE];
        id_ctrl[24..64].fill(b' ');
        id_ctrl[24..37].copy_from_slice(b"Moss NVMe SSD");
        assert_eq!(parse_identify_controller_model(&id_ctrl), "Moss NVMe SSD");
        assert_eq!(parse_identify_controller_model(&[]), "NVMe Controller");

        let mut id_ns = vec![0u8; PAGE_SIZE];
        id_ns[0..8].copy_from_slice(&1024u64.to_le_bytes());
        id_ns[26] = 0; // FLBAS = 0
        id_ns[128 + 2] = 9; // 512 B blocks
        assert_eq!(parse_identify_namespace(&id_ns), Ok((1024, 512)));
        id_ns[128 + 2] = 4; // invalid lbads
        assert_eq!(
            parse_identify_namespace(&id_ns),
            Err(KernelError::InvalidValue)
        );
    }

    #[test]
    fn hmb_disabled_when_identify_reports_zero_hmpre() {
        let mut ctrl = make_ctrl(1);
        let id_ctrl = vec![0u8; PAGE_SIZE];
        assert!(
            ctrl.try_enable_hmb(0x15b7, 0x5017, 1, 0, 0, &id_ctrl)
                .is_none()
        );
    }

    #[test]
    fn hmb_with_zero_budget_is_disabled_and_explicit_budget_caps() {
        let mut ctrl = make_ctrl(1);
        let mut id_ctrl = vec![0u8; PAGE_SIZE];
        // HMPRE = 16 pages (64 KiB), HMMIN = 4 pages (16 KiB).
        id_ctrl[hmb::NVME_ID_CTRL_HMPRE_OFFSET..hmb::NVME_ID_CTRL_HMPRE_OFFSET + 4]
            .copy_from_slice(&16u32.to_le_bytes());
        id_ctrl[hmb::NVME_ID_CTRL_HMMIN_OFFSET..hmb::NVME_ID_CTRL_HMMIN_OFFSET + 4]
            .copy_from_slice(&4u32.to_le_bytes());
        assert!(
            ctrl.try_enable_hmb_with_budget(
                hmb::CRUCIAL_P310_VENDOR_ID,
                hmb::CRUCIAL_P310_DEVICE_ID,
                2,
                0,
                0,
                &id_ctrl,
                0,
            )
            .is_none()
        );
        // Budget smaller than HMMIN skips HMB cleanly.
        assert!(
            ctrl.try_enable_hmb_with_budget(
                hmb::CRUCIAL_P310_VENDOR_ID,
                hmb::CRUCIAL_P310_DEVICE_ID,
                2,
                0,
                0,
                &id_ctrl,
                (2 * PAGE_SIZE) as u64,
            )
            .is_none()
        );
    }
}
